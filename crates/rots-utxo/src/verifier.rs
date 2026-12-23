//! Verificador criptográfico de firmas post-cuánticas para entradas UTXO.

use rots_consensus_types::ShardId;
use rots_crypto_hash::{hash512, Hash512};
use rots_crypto_zk::{XmssPublicKey, XmssSignature};
use rots_tx::{Transaction, TxInput};
use rots_types::BlockHeight;

use crate::entry::UtxoEntry;
use crate::error::UtxoError;
use crate::nullifier_set::NullifierSet;

/// Prefijo de 4 bytes que identifica una firma `Poseidon2-XMSS` sustituida por un `BatchSignatureProof` del bloque.
pub const XMSS_AGGREGATED_MAGIC: [u8; 4] = *b"XMSS";

/// Determina si una clave pública corresponde al esquema STARK-friendly `Poseidon2-XMSS` (49 bytes).
#[inline]
pub fn is_xmss_public_key(public_key: &[u8]) -> bool {
    public_key.len() == XmssPublicKey::SERIALIZED_LEN
}

/// Codifica el marcador compacto de 12 bytes (`"XMSS" || leaf_index_le || msg_nonce_le`) usado
/// dentro del bloque cuando la firma individual fue reemplazada por `BatchSignatureProof`.
#[inline]
pub fn encode_xmss_aggregated_marker(leaf_index: u32, msg_nonce: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&XMSS_AGGREGATED_MAGIC);
    out[4..8].copy_from_slice(&leaf_index.to_le_bytes());
    out[8..12].copy_from_slice(&msg_nonce.to_le_bytes());
    out
}

/// Decodifica el marcador compacto de 12 bytes (`(leaf_index, msg_nonce)`) de una firma XMSS agregada.
#[inline]
pub fn decode_xmss_aggregated_marker(signature: &[u8]) -> Option<(u32, u32)> {
    if signature.len() == 12 && signature[0..4] == XMSS_AGGREGATED_MAGIC {
        let leaf_index = u32::from_le_bytes(signature[4..8].try_into().unwrap());
        let msg_nonce = u32::from_le_bytes(signature[8..12].try_into().unwrap());
        Some((leaf_index, msg_nonce))
    } else {
        None
    }
}

/// Verificador de firmas y reglas de gasto para transacciones ROTS.
pub struct TxVerifier;

impl TxVerifier {
    /// Valida que la clave pública y la firma de la entrada sean auténticas y autoricen el gasto del UTXO.
    pub fn verify_input_authorization(
        tx: &Transaction,
        input_index: usize,
        input: &TxInput,
        utxo: &UtxoEntry,
        current_height: BlockHeight,
    ) -> Result<(), UtxoError> {
        Self::verify_input_authorization_with_batch(
            tx,
            input_index,
            input,
            utxo,
            current_height,
            false,
        )
    }

    /// Valida autorización de entrada soportando firmas `Poseidon2-XMSS` ya demostradas por el `BatchSignatureProof` del bloque (Shard 0 / Monolithic).
    pub fn verify_input_authorization_with_batch(
        tx: &Transaction,
        input_index: usize,
        input: &TxInput,
        utxo: &UtxoEntry,
        current_height: BlockHeight,
        batch_sig_verified: bool,
    ) -> Result<(), UtxoError> {
        Self::verify_input_authorization_for_shard(
            tx,
            input_index,
            input,
            utxo,
            current_height,
            batch_sig_verified,
            ShardId::BEACON,
        )
    }

    /// Valida autorización de entrada vinculada al dominio criptográfico de `shard_id`
    /// mediante `tx.sighash_for_shard(input_index, shard_id.as_u16())` (anti-replay cross-shard).
    pub fn verify_input_authorization_for_shard(
        tx: &Transaction,
        input_index: usize,
        input: &TxInput,
        utxo: &UtxoEntry,
        current_height: BlockHeight,
        batch_sig_verified: bool,
        shard_id: ShardId,
    ) -> Result<(), UtxoError> {
        // 1. Verificación de madurez si es Coinbase
        if !utxo.is_mature(current_height) {
            return Err(UtxoError::CoinbaseImmature {
                current_height: current_height.as_u64(),
                created_height: utxo.block_height.as_u64(),
                required_maturity: UtxoEntry::COINBASE_MATURITY,
            });
        }

        // 2. Comprobación del hash de la clave pública contra la dirección del UTXO
        let pubkey_hash = hash512(&input.public_key);
        if pubkey_hash != utxo.output.recipient_pubkey_hash {
            return Err(UtxoError::PublicKeyHashMismatch);
        }

        // Si la firma fue agregada y ya verificada en bloque mediante `BatchSigAir::verify`,
        // solo aceptamos el marcador compacto `"XMSS" || leaf_index` cuando `batch_sig_verified == true`.
        if batch_sig_verified
            && is_xmss_public_key(&input.public_key)
            && decode_xmss_aggregated_marker(&input.signature).is_some()
        {
            return Ok(());
        }

        // 3. Cálculo del digest determinista de firma (sighash vinculado al shard)
        let sighash = tx
            .sighash_for_shard(input_index, shard_id.as_u16())
            .map_err(|e| {
                UtxoError::SignatureVerificationFailed(format!("Error de sighash: {e}"))
            })?;

        // 4. Verificación criptográfica post-cuántica según la longitud de la clave
        Self::verify_pqc_signature(
            &input.public_key,
            &input.signature,
            sighash.as_bytes(),
        )
    }

    /// Verifica un gasto confidencial 100% Zero-Knowledge in-circuit (`ConfidentialSpendProof`):
    /// - Verifica en el STARK la pertenencia Merkle Poseidon2 de 32 niveles contra `anchor_root`
    ///   sin revelar `leaf_index` ni `public_key`.
    /// - Verifica en el STARK la derivación exacta `nullifier == Poseidon2(sk || C || DOMAIN_NULLIFIER)`.
    /// - Verifica que el nullifier no haya sido gastado en `NullifierSet` (cierra ZK-01 / C-UTXO-01).
    pub fn verify_zk_confidential_spend(
        spend_proof: &rots_crypto_zk::ConfidentialSpendProof,
        expected_anchor_limbs: &[rots_crypto_zk::GoldilocksField; 4],
        expected_nullifier: &rots_crypto_zk::PqcNullifier,
        expected_commitment: Option<&rots_crypto_zk::PedersenCommitment>,
        sighash: &[u8],
        nullifier_set: &NullifierSet,
    ) -> Result<(), UtxoError> {
        if *expected_nullifier == rots_crypto_zk::PqcNullifier::zero() {
            return Err(UtxoError::ConfidentialVerificationFailed(
                "Nullifier nulo rechazado en gasto ZK".into(),
            ));
        }
        if nullifier_set.is_spent(expected_nullifier) {
            return Err(UtxoError::NullifierAlreadySpent(*expected_nullifier));
        }
        let mut nf_limbs = [rots_crypto_zk::GoldilocksField::ZERO; 4];
        for i in 0..4 {
            nf_limbs[i] = rots_crypto_zk::GoldilocksField::try_from_le_bytes(
                expected_nullifier.as_bytes()[i * 8..(i + 1) * 8]
                    .try_into()
                    .unwrap(),
            )
            .map_err(|e| {
                UtxoError::ConfidentialVerificationFailed(format!(
                    "Nullifier no canónico en GoldilocksField: {e}"
                ))
            })?;
        }
        let comm_limbs = expected_commitment.map(|c| c.poseidon_limbs());
        spend_proof
            .verify(expected_anchor_limbs, &nf_limbs, comm_limbs, sighash)
            .map_err(|e| {
                UtxoError::ConfidentialVerificationFailed(format!(
                    "Prueba STARK de gasto anónimo (Merkle + Nullifier) inválida: {e}"
                ))
            })
    }

    /// Valida una entrada confidencial anónima post-cuántica:
    /// 1. Comprueba que el Nullifier no haya sido gastado en NullifierSet.
    /// 2. Comprueba que la hoja en el acumulador no haya sido previamente gastada (VULN-15).
    /// 3. Valida que el anchor_root sea una raíz reconocida en el CommitmentTree.
    /// Verifica criptográficamente una entrada confidencial anónima post-cuántica:
    /// 1. El Nullifier no debe haber sido gastado previamente.
    /// 2. La hoja del acumulador no debe haber sido gastada previamente.
    /// 3. La raíz de ancla debe ser una raíz histórica reciente válida en el árbol acumulador.
    /// 4. La rama Merkle debe autenticar la hoja contra el ancla.
    /// 5. Propiedad criptográfica estricta: `input.public_key` DEBE coincidir con `leaf_owner`
    ///    (directamente vía `hash512(pk) == leaf_owner` o vía apertura stealth
    ///    `derive_stealth_one_time_key_from_tag(key_tag, pk, out_idx) == leaf_owner`).
    /// 6. Firma digital post-cuántica válida sobre el sighash determinista.
    pub fn verify_pqc_confidential_input(
        tx: &Transaction,
        input_index: usize,
        input: &TxInput,
        tree: &rots_crypto_zk::CommitmentTree,
        nullifier_set: &NullifierSet,
        spent_leaf_indices: &std::collections::HashSet<u64>,
        leaf_owner: Hash512,
    ) -> Result<(), UtxoError> {
        let nullifier = input.nullifier.as_ref().ok_or_else(|| {
            UtxoError::ConfidentialVerificationFailed("Entrada confidencial carece de Nullifier".into())
        })?;

        // 1. Prevención de doble gasto post-cuántico por Nullifier (rechazar nullifier nulo)
        if *nullifier == rots_crypto_zk::PqcNullifier::zero() {
            return Err(UtxoError::ConfidentialVerificationFailed(
                "Nullifier nulo (todo ceros) rechazado".into(),
            ));
        }
        if nullifier_set.is_spent(nullifier) {
            return Err(UtxoError::NullifierAlreadySpent(*nullifier));
        }

        let branch = input.merkle_branch.as_ref().ok_or_else(|| {
            UtxoError::ConfidentialVerificationFailed("Entrada confidencial carece de MerkleBranch".into())
        })?;

        // 2. Prevención de doble gasto por re-utilización de hoja de acumulador (VULN-15)
        if spent_leaf_indices.contains(&branch.leaf_index) {
            return Err(UtxoError::ConfidentialVerificationFailed(format!(
                "La hoja #{} en el acumulador ya fue gastada",
                branch.leaf_index
            )));
        }

        let anchor = input.anchor_root.as_ref().ok_or_else(|| {
            UtxoError::ConfidentialVerificationFailed("Entrada confidencial carece de anchor_root".into())
        })?;

        // 3. Comprobación de validez de la raíz ancla en el acumulador
        if !tree.is_valid_root(anchor) {
            return Err(UtxoError::InvalidAnchorRoot(*anchor));
        }

        // 4. Comprobación de la prueba de pertenencia Merkle
        if branch.auth_path.len() != rots_crypto_zk::ACCUMULATOR_TREE_DEPTH {
            return Err(UtxoError::InvalidAccumulatorProof("Profundidad de auth_path incorrecta".into()));
        }

        let leaf_idx = branch.leaf_index as usize;
        if leaf_idx >= tree.leaves().len() {
            return Err(UtxoError::InvalidAccumulatorProof(format!(
                "leaf_index {leaf_idx} fuera de rango en árbol acumulador"
            )));
        }
        let leaf = tree.leaves()[leaf_idx];
        if !branch.verify(&leaf, anchor) {
            return Err(UtxoError::InvalidAccumulatorProof(
                "La prueba de autenticación Merkle no coincide con el ancla declarada".into(),
            ));
        }

        // 5. Verificación estricta de propiedad criptográfica contra el propietario registrado de la hoja (C-01)
        if input.public_key.is_empty() {
            return Err(UtxoError::SignatureVerificationFailed(
                "Entrada confidencial carece de clave pública de gasto".into(),
            ));
        }
        let derived_owner = if let Some((ref key_tag, out_idx)) = input.stealth_opening {
            rots_crypto_pqc::kem::derive_stealth_one_time_key_from_tag(
                key_tag,
                &input.public_key,
                out_idx,
            )
        } else {
            hash512(&input.public_key)
        };
        if derived_owner != leaf_owner {
            return Err(UtxoError::PublicKeyHashMismatch);
        }

        // 6. Verificación de firma post-cuántica sobre el sighash
        let sighash = tx.sighash(input_index).map_err(|e| {
            UtxoError::SignatureVerificationFailed(format!("Error calculando sighash: {e}"))
        })?;

        Self::verify_pqc_signature(
            &input.public_key,
            &input.signature,
            sighash.as_bytes(),
        )
    }

    /// AUD-A04: Verifica una entrada confidencial PQC fuera de lock usando únicamente los datos
    /// O(1) extraídos del acumulador (`nullifier_spent`, `leaf_spent`, `anchor_valid`, `leaf_value`, `leaf_owner`),
    /// evitando clonar `UtxoSet` completo.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_pqc_confidential_input_from_snapshot(
        tx: &Transaction,
        input_index: usize,
        input: &TxInput,
        nullifier_spent: bool,
        leaf_spent: bool,
        anchor_valid: bool,
        leaf_value: Option<Hash512>,
        leaf_owner: Hash512,
    ) -> Result<(), UtxoError> {
        let nullifier = input.nullifier.as_ref().ok_or_else(|| {
            UtxoError::ConfidentialVerificationFailed("Entrada confidencial carece de Nullifier".into())
        })?;
        if *nullifier == rots_crypto_zk::PqcNullifier::zero() {
            return Err(UtxoError::ConfidentialVerificationFailed(
                "Nullifier nulo (todo ceros) rechazado".into(),
            ));
        }
        if nullifier_spent {
            return Err(UtxoError::NullifierAlreadySpent(*nullifier));
        }
        let branch = input.merkle_branch.as_ref().ok_or_else(|| {
            UtxoError::ConfidentialVerificationFailed("Entrada confidencial carece de MerkleBranch".into())
        })?;
        if leaf_spent {
            return Err(UtxoError::ConfidentialVerificationFailed(format!(
                "La hoja #{} en el acumulador ya fue gastada",
                branch.leaf_index
            )));
        }
        let anchor = input.anchor_root.as_ref().ok_or_else(|| {
            UtxoError::ConfidentialVerificationFailed("Entrada confidencial carece de anchor_root".into())
        })?;
        if !anchor_valid {
            return Err(UtxoError::InvalidAnchorRoot(*anchor));
        }
        if branch.auth_path.len() != rots_crypto_zk::ACCUMULATOR_TREE_DEPTH {
            return Err(UtxoError::InvalidAccumulatorProof(
                "Profundidad de auth_path incorrecta".into(),
            ));
        }
        let leaf = leaf_value.ok_or_else(|| {
            UtxoError::InvalidAccumulatorProof(format!(
                "leaf_index {} fuera de rango en árbol acumulador",
                branch.leaf_index
            ))
        })?;
        if !branch.verify(&leaf, anchor) {
            return Err(UtxoError::InvalidAccumulatorProof(
                "La prueba de autenticación Merkle no coincide con el ancla declarada".into(),
            ));
        }
        if input.public_key.is_empty() {
            return Err(UtxoError::SignatureVerificationFailed(
                "Entrada confidencial carece de clave pública de gasto".into(),
            ));
        }
        let derived_owner = if let Some((ref key_tag, out_idx)) = input.stealth_opening {
            rots_crypto_pqc::kem::derive_stealth_one_time_key_from_tag(
                key_tag,
                &input.public_key,
                out_idx,
            )
        } else {
            hash512(&input.public_key)
        };
        if derived_owner != leaf_owner {
            return Err(UtxoError::PublicKeyHashMismatch);
        }
        let sighash = tx.sighash(input_index).map_err(|e| {
            UtxoError::SignatureVerificationFailed(format!("Error calculando sighash: {e}"))
        })?;
        Self::verify_pqc_signature(&input.public_key, &input.signature, sighash.as_bytes())
    }

    /// Despacha la verificación criptográfica a `Poseidon2-XMSS` (49 B), ML-DSA-87, Falcon-1024 o esquema Híbrido.
    pub fn verify_pqc_signature(
        public_key: &[u8],
        signature: &[u8],
        message: &[u8],
    ) -> Result<(), UtxoError> {
        if is_xmss_public_key(public_key) {
            let pk = XmssPublicKey::from_bytes(public_key)
                .map_err(|e| UtxoError::SignatureVerificationFailed(e.to_string()))?;
            let sig = XmssSignature::from_bytes(signature)
                .map_err(|e| UtxoError::SignatureVerificationFailed(e.to_string()))?;
            let msg_slice = if message.len() >= 32 {
                &message[..32]
            } else {
                message
            };
            return pk
                .verify(msg_slice, &sig)
                .map_err(|e| UtxoError::SignatureVerificationFailed(e.to_string()));
        }
        rots_crypto_pqc::verify_pqc_signature(public_key, signature, message)
            .map_err(|e| UtxoError::SignatureVerificationFailed(e.to_string()))
    }
}
