# Plan de Implementación: Remediación de Auditoría de Sharding Dinámico con *Lazy Shards*

Este plan corrige en **100 % Rust** todos los hallazgos **Críticos (C-01 a C-06)**, **Altos (A-01 a A-05)**, **Medios (M-01 a M-04)** y **Bajos (B-01, B-02)** detectados en la auditoría de seguridad, ordenados por dependencias técnicas para que el repositorio compile y pase pruebas tras cada bloque.

> [!IMPORTANT]
> **Decisiones de diseño que requieren tu confirmación antes de ejecutar:**
> 1. **C-01 (`ReceiptBatchAir`):** ¿Implementamos la verificación Merkle **Poseidon2 sobre KoalaBear *in-circuit*** en `Plonky3` (cambiando `outgoing_receipts_root` a Poseidon2), o deshabilitamos temporalmente `ReceiptBatchAir` en consenso y usamos `MerkleProof` BLAKE3-512 verificados directamente en el validador?
> 2. **A-01 (`topic: u8` en P2P):** ¿Reemplazamos el uso legado `msg.message_type() as u8` en `IHave`/`IWant` para que `topic: u8` represente **exclusivamente `ShardId`** (`0..63`), o añadimos un campo `shard_id: u8` separado en el *wire format*?

---

## Bloque 1 — Estabilidad `Monolithic` ($S=1$), Persistencia y `StarkQcProof`
*(Corrige A-02, A-03, C-04, M-03, B-01, B-02)*

### 1.1. Orden canónico de pesos y simetría `_for_shard` en `QuorumCertificate` (**A-03**, **B-01**)
- **Archivo:** [qc.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-consensus-types/src/qc.rs)
- **Cambios:**
  - En `aggregate_to_stark_for_shard` (L240–L261): poblar primero `bitfield` desde `self.signatures` y luego construir `weights` iterando `validator_set.validators().iter().enumerate()` en el mismo orden canónico por índice que usa `verify_for_shard` (L115–L128).
  - Añadir `verify_stark_aggregated_for_shard(&self, proof, validator_set, shard_id)` y delegar `verify_stark_aggregated` a `ShardId::BEACON`.

### 1.2. Límites de peso y cantidad en `Block::new_sharded` (**M-03**)
- **Archivo:** [block.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-consensus-types/src/block.rs)
- **Cambios:**
  - Definir constantes `MAX_SHARD_ANCHORS_PER_BLOCK: usize = 64` y `MAX_INCOMING_RECEIPTS_PER_BLOCK: usize = 4_096`.
  - Validar ambos límites en `Block::new_sharded` y `Block::verify_merkle_root`.
  - Sumar a `total_weight` el tamaño de `incoming_receipts` (`len * CrossShardReceipt::SERIALIZED_LEN`) y el peso serializado de `shard_anchors`, validando `<= MAX_BLOCK_WEIGHT_BYTES` tanto en `new_sharded` como en `total_tx_weight_bytes`.

### 1.3. Serialización completa de bloques multi-shard en `StorageCodec` (**C-04**)
- **Archivo:** [codec.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-storage/src/codec.rs)
- **Cambios:**
  - En `encode_block`: tras el bloque opcional `BSG1`, serializar:
    - Tag `SHA1` + `u32` conteo + cada `ShardHeaderAnchor` (`shard_id`, `height`, `view`, `block_hash`, `state_root`, `outgoing_receipts_root`, `qc_len` + `encode_qc(&anchor.qc)`) solo si `!block.shard_anchors.is_empty()`.
    - Tag `IRC1` + `u32` conteo + cada `CrossShardReceipt` (160 B fijos + su `MerkleProof` asociada si se adopta C-03) solo si `!block.incoming_receipts.is_empty()`.
  - En `decode_block`: parsear `SHA1` e `IRC1` respetando límites anti-DoS (`MAX_SHARD_ANCHORS_PER_BLOCK`, `MAX_INCOMING_RECEIPTS_PER_BLOCK`) y reconstruir mediante `Block::new_sharded(...)`.
  - Retrocompatibilidad: en `Monolithic` (ambos vectores vacíos) no se emite ni un solo byte extra.

### 1.4. Snapshots UTXO completos (`account_index` + `consumed_receipts`) y WAL multi-shard (**A-02**, **B-02**)
- **Archivos:** [account_index.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/account_index.rs), [utxo_store.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-storage/src/utxo_store.rs), [database.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-storage/src/database.rs)
- **Cambios:**
  - En `AccountIndexRegistry::compute_root` ([account_index.rs:259-267](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/account_index.rs#L259-L267)): anteponer byte discriminador (`0u8` para `to_bytes()`, `1u8` para `to_bytes_v2()`) para inyectividad formal (**B-02**).
  - En `UtxoStore`: añadir versión de snapshot `UTX5` (comprimible con `UTX4`/zstd) que serialice tras `leaf_owners`:
    1. `AccountIndexRegistry` completo (`origin_shard`, `next_account_id`, `next_utxo_id`, `accounts_by_id`, `pos_to_outpoint`).
    2. `consumed_receipts` ordenados lexicográficamente.
  - En `UtxoStore::replay_wal_into_since`: aceptar `active_shards: u16` (con `replay_wal_into_since_for_shard` y wrapper retrocompatible `active_shards = 1`) e invocar `BlockApplicator::apply_block_for_shard` pasando `block.incoming_receipts`, `block.batch_sig_proof.as_ref()` y `ShardId::new(self.shard_id)`.

---

## Bloque 2 — Seguridad Criptográfica, Anti-Replay y Recibos Verificados
*(Corrige C-03, C-05, A-05, M-04)*

### 2.1. Activar `sighash_for_shard` en toda la cadena de validación (**C-05**)
- **Archivos:** [verifier.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/verifier.rs), [set.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/set.rs), [block_applicator.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/block_applicator.rs)
- **Cambios:**
  - Añadir `TxVerifier::verify_input_authorization_for_shard(..., shard_id: ShardId)` que calcule `tx.sighash_for_shard(input_index, shard_id.as_u16())` (manteniendo `verify_input_authorization_with_batch` delegando a `ShardId::BEACON`).
  - Añadir `UtxoSet::validate_transaction_for_shard(..., shard_id: ShardId)` y usarlo desde `apply_transaction_for_shard`.
  - En `BlockApplicator::apply_block_for_shard` ([block_applicator.rs:377](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/block_applicator.rs#L377)): sustituir `tx.sighash(in_idx)` por `tx.sighash_for_shard(in_idx, shard_id.as_u16())` al construir `BatchSigPublicItem`, y añadir `aggregate_xmss_block_transactions_for_shard(..., shard_id: ShardId)`.

### 2.2. Verificación criptográfica obligatoria de `incoming_receipts` (**C-03**, **M-04**)
- **Archivos:** [shard.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-consensus-types/src/shard.rs), [block.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-consensus-types/src/block.rs), [set.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/set.rs), [block_applicator.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/block_applicator.rs)
- **Cambios:**
  - En `UtxoSet::apply_incoming_receipt` ([set.rs:119-146](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/set.rs#L119-L146)): añadir parámetro `active_shards: u16` y exigir `shard_of_address(&receipt.recipient, active_shards) == expected_shard` (**M-04**).
  - Introducir estructura `ProvenCrossShardReceipt { pub receipt: CrossShardReceipt, pub merkle_proof: MerkleProof }` (o tabla de pruebas de inclusión por bloque) y exigir en `BlockApplicator::apply_block_for_shard` un proveedor de anclajes finalizados (`anchored_roots: &HashMap<(ShardId, BlockHeight), Hash512>`) que verifique `merkle_proof.verify(expected_root, &receipt.receipt_id())` **antes** de acreditar el UTXO.

### 2.3. Separación de dominio por `shard_id` en `TimeoutVote` y `TimeoutCertificate` (**A-05**)
- **Archivos:** `crates/rots-consensus-types/src/timeout.rs` (o donde resida `TimeoutVote`), [state.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-consensus-bft/src/state.rs), [engine.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-consensus-bft/src/engine.rs)
- **Cambios:**
  - Añadir `TimeoutVote::compute_digest_for_shard(..., shard_id: ShardId)` (retrocompatible en `ShardId::BEACON` = `0`, dominio dedicado `ROTS-BFT-TIMEOUT-VOTE-SHARD-V1` para `shard_id > 0`).
  - Añadir `verify_for_shard` en `TimeoutVote` y `TimeoutCertificate`, e invocarlo desde `ConsensusState::add_timeout_vote_for_shard` y `BftEngine`.

---

## Bloque 3 — Consenso Multi-Shard, `UtxoOverlay` y `ShardManager`
*(Corrige C-02, C-06, A-04, M-01, M-02)*

### 3.1. `resplit_utxo_sets` sin pérdida de privacidad ni `consumed_receipts` (**C-02**)
- **Archivos:** [shard_partition.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/shard_partition.rs), [shard_manager.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-node/src/cluster/shard_manager.rs)
- **Cambios:**
  - Implementar `pub fn resplit_utxo_sets(current_shards: &[&UtxoSet], target_shards: u16) -> Result<Vec<UtxoSet>, UtxoError>` en `shard_partition.rs`:
    1. Copia el 100 % del estado confidencial desde `current_shards[0]` (`copy_confidential_state_from`).
    2. Fusiona determinísticamente `entries`, `account_index` y `consumed_receipts` de **todos** los shards `0..prev_shards`.
    3. Invoca `split_utxo_set(&merged, target_shards)`.
  - Reemplazar el bloque L194–L217 de `ShardManager::on_beacon_block_finalized` por `resplit_utxo_sets`.
  - Re-enrutar todos los `pending_incoming_receipts` de los shards previos actualizando `dest_shard = shard_of_address(&r.recipient, new_shards)`.

### 3.2. Equivalencia multi-shard en `UtxoOverlay` (**A-04**)
- **Archivo:** [overlay.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-utxo/src/overlay.rs)
- **Cambios:**
  - Implementar `apply_incoming_receipt`, `apply_transaction_for_shard`, `update_account_index_for_shard_block` y `apply_block_for_shard` en `UtxoOverlay`, usando `sighash_for_shard`, `CompactInputRef::new_in_shard`, subsidio 0 para `shard_id > 0` y verificación Merkle contra `anchored_roots`.

### 3.3. `ConsensusWorker` consciente de `shard_id` y `active_shards` (**C-06**)
- **Archivo:** [consensus_worker.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-node/src/cluster/consensus_worker.rs)
- **Cambios:**
  - Añadir campos `pub active_shards: u16` (por defecto `1`) y `pub anchored_receipts_roots: HashMap<(ShardId, BlockHeight), Hash512>` a `ConsensusWorker`.
  - En `propose_and_vote`:
    - Usar `Vote::compute_digest_for_shard(..., self.engine.shard_id)`.
    - Calcular subsidio solo si `self.engine.shard_id.is_beacon()`; `Amount::ZERO` en shards secundarios.
    - Agregar firmas XMSS con `aggregate_xmss_block_transactions_for_shard(..., self.engine.shard_id)`.
  - En `execute_block_transition` y `execute_block_transition_overlay`: llamar a `apply_block_for_shard` cuando `active_shards > 1` o `!block.incoming_receipts.is_empty()`.
  - En `handle_proposal_observer`: usar `verify_proposer_signature_for_shard(..., self.engine.shard_id)`.
  - En `handle_vote`: usar `qc.into_stark_aggregated_for_shard(&self.engine.validator_set, self.engine.shard_id)`.

### 3.4. Eliminar stub de `ShardHeaderAnchor` en `ShardManager` y ajustar máquina de estados (**C-03**, **M-01**, **M-02**)
- **Archivos:** [shard.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-consensus-types/src/shard.rs), [shard_manager.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-node/src/cluster/shard_manager.rs)
- **Cambios:**
  - En `ShardControlState::on_shard_block_metrics` ([shard.rs:354](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-consensus-types/src/shard.rs#L354)): restringir el despertar inmediato a `m.activity == ShardActivity::Idle && (...)`, permitiendo que un shard `Active` con ocupación `u_h <= 1_500 bps` y sin recibos pendientes acumule `consecutive_low_blocks` hasta `K_IDLE_BLOCKS = 32` (**M-01**).
  - En `ShardControlState::on_beacon_block` ([shard.rs:241-268](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-consensus-types/src/shard.rs#L241-L268)): aceptar la ocupación máxima reportada por anclajes de shards `1..S-1` (`max_shard_occupancy_bps`) y calcular `u_global = u_beacon.max(max_shard_occupancy_bps)` para que splits $S=2 \to 4 \to 8$ respondan a congestión en cualquier shard (**M-02**).
  - En `ShardManager`: reemplazar el stub de `ShardHeaderAnchor` con `qc: QuorumCertificate::genesis()` por generación real desde un bloque finalizado con QC BFT mediante `ShardHeaderAnchor::new_stark_anchored(...)`, registrando sus `outgoing_receipts_root` verificados al finalizarse en Shard 0.

---

## Bloque 4 — Aislamiento Real P2P por Tópico de Shard
*(Corrige A-01)*

- **Archivos:** [types.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-network/src/message/types.rs), [codec.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-network/src/message/codec.rs), [engine.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-network/src/gossip/engine.rs), [server.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-network/src/service/server.rs), `crates/rots-network/src/peer/book.rs`
- **Cambios:**
  1. Añadir `subscribed_topics: HashSet<u8>` por peer en `PeerBook` (con `0` implícito por defecto) y actualizarlo al procesar `NetworkMessage::SubscribeTopics { topics }` en [server.rs:1696](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-network/src/service/server.rs#L1696).
  2. Eliminar la confusión `topic: msg.message_type() as u8` en [server.rs:758-769](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-network/src/service/server.rs#L758-L769) y el bypass `if topic < 0x10` en [server.rs:1658, 1682](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-network/src/service/server.rs#L1658): `topic: u8` representará estrictamente el `ShardId` (`0..=63`).
  3. Añadir `broadcast_message_for_topic(&self, topic: u8, msg: &NetworkMessage, exclude: Option<SocketAddr>)` filtrando `targets` únicamente a peers suscritos a `topic`, y registrar/consultar payloads en `GossipEngine` mediante `cache_payload_for_topic` / `get_cached_payload_for_topic` / `process_inbound_for_topic`.

---

## Bloque 5 — Solidez Criptográfica de `ReceiptBatchAir` (`Plonky3`)
*(Corrige C-01 — sujeto a tu decisión sobre las dos opciones)*

- **Archivo:** [receipt_air.rs](file:///c:/Users/faust/Downloads/R/Rots%202/crates/rots-crypto-zk/src/stark/receipt_air.rs)
- **Opción A (Completa *in-circuit*):**
  - Cambiar `outgoing_receipts_root` a árbol Merkle **Poseidon2-KoalaBear** (ancho 16, digest de 8 elementos de campo).
  - Reescribir `KoalaReceiptBatchAir` para que cada fila verifique una permutación Poseidon2 del camino Merkle (`left/right` seleccionado por columna booleana `is_right` con restricción `is_right * (1 - is_right) == 0`), encadenando el digest hasta la última fila del recibo y restringiendo `computed_root == public_outgoing_receipts_root` en las filas de frontera de recibo.
  - Exponer `receipt_ids` y `outgoing_receipts_root` como valores públicos del AIR para que un *prover* no pueda probar recibos inexistentes.
- **Opción B (Seguridad inmediata sin cambio de hash):**
  - Retirar `ReceiptBatchAir` del camino de consenso (o marcarlo como no apto para producción) y verificar los `MerkleProof` BLAKE3-512 directamente en `BlockApplicator::apply_block_for_shard`.

---

## Plan de Verificación (Pruebas Automatizadas en Rust)

Tras completar cada bloque, ejecutar `cargo test` en los crates afectados cubriendo los siguientes casos de regresión obligatorios:

1. **Bloque 1:**
   - Test de `StarkQcProof` con pesos **heterogéneos** (ej. `[100, 500, 250, 900]`) y firmas insertadas en orden inverso/desordenado → `into_stark_aggregated_for_shard` + `verify_for_shard` debe pasar (**A-03**).
   - Test de roundtrip `StorageCodec::encode_block` / `decode_block` con `shard_anchors` e `incoming_receipts` no vacíos → `verify_merkle_root()` y `block == decoded` deben pasar (**C-04**).
   - Test de rechazo de bloques que excedan `MAX_BLOCK_WEIGHT_BYTES` vía `incoming_receipts` o `shard_anchors` (**M-03**).
   - Test de roundtrip `UtxoStore::save_snapshot` + `load_snapshot` con `account_index` y `consumed_receipts` poblados → `state_root()` idéntico bit a bit tras recarga y rechazo de replay de recibo (**A-02**).
2. **Bloque 2:**
   - Test anti-replay cross-shard: una TX firmada para `ShardId(1)` (tanto firma individual como `BatchSignatureProof`) debe ser rechazada en `ShardId(0)` y `ShardId(2)` (**C-05**).
   - Test de rechazo de `CrossShardReceipt` fabricado sin `MerkleProof` válida contra `ShardHeaderAnchor` (**C-03**) y rechazo de recibo cuyo `recipient` pertenezca a otro shard (**M-04**).
   - Test anti-replay de `TimeoutVote` entre `ShardId(0)` y `ShardId(1)` (**A-05**).
3. **Bloque 3:**
   - Test de splits sucesivos `S=1 → 2 → 4` con UTXOs confidenciales en Shard 0 y recibos consumidos en Shard 1 → conservación exacta de `CommitmentTree`, `NullifierSet`, `leaf_commitments`, `leaf_owners`, `spent_leaf_indices`, `consumed_receipts` y `account_index` (**C-02**).
   - Test de equivalencia bit a bit `UtxoOverlay::state_root() == UtxoSet::state_root()` ejecutando `apply_block_for_shard` en `ShardId(1)` con recibos entrantes y salientes (**A-04**).
   - Test de `ConsensusWorker::propose_and_vote` en `ShardId(1)` verificando voto válido, subsidio `0` (solo fees) y `ShardHeaderAnchor` con QC real (**C-06**).
   - Test de `ShardControlState`: shard con 5 % de ocupación (< 15 %) pasa a `Idle` tras 32 bloques (**M-01**); congestión exclusiva en Shard 1 dispara split `S=2 → 4` (**M-02**).
4. **Bloque 4:**
   - Test de `NetworkServer` con 3 nodos (suscritos a `{0, 1}`, `{0, 1}` y `{0, 2}`) verificando que un bloque/TX de `ShardId(1)` y de `ShardId(16)` nunca se difunde al nodo suscrito solo a `{0, 2}` (**A-01**).
5. **Bloque 5:**
   - Test adversarial de `ReceiptBatchAir`: intentar construir manualmente una traza con un `receipt_id` ausente en `outgoing_receipts_root` debe ser rechazado por `verify_batch` (**C-01**).
