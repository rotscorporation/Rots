//! Particionamiento determinista de direcciones y división (*split*) de `UtxoSet` para Sharding Elástico.
//!
//! Reglas de diseño:
//! - Partición por bits menos significativos: `shard_of_address(addr, S) = ShardId((addr[0] as u16) & (S - 1))`.
//! - El 100 % de las transacciones confidenciales (`CommitmentTree`, `NullifierSet`, `leaf_commitments`,
//!   `leaf_owners`, `spent_leaf_indices`) permanecen exclusivamente en **Shard 0 (Beacon + Privacy Shard)**.
//! - `AccountId` conserva su namespace de 8 bits altos (`(origin_shard << 56) | local_seq_u56`) sin colisiones.

use rots_consensus_types::ShardId;
use rots_crypto_hash::Hash512;
use rots_tx::Transaction;

use crate::error::UtxoError;
use crate::set::UtxoSet;

/// Calcula de forma determinista el shard propietario de una dirección `addr` dado `active_shards` ($S = 2^k$).
///
/// Todos los UTXOs y el cambio de una misma dirección residen siempre en el mismo shard.
/// En modo `Monolithic` (`active_shards <= 1`), retorna siempre `ShardId::BEACON` (`ShardId(0)`).
#[inline]
pub fn shard_of_address(addr: &Hash512, active_shards: u16) -> ShardId {
    if active_shards <= 1 {
        return ShardId::BEACON;
    }
    debug_assert!(
        active_shards.is_power_of_two(),
        "active_shards debe ser potencia de 2"
    );
    let mask = active_shards - 1;
    let low_bits = u16::from_le_bytes([addr.as_bytes()[0], addr.as_bytes()[1]]);
    ShardId(low_bits & mask)
}

/// Valida que una transacción respete las reglas de particionamiento del shard `shard_id` cuando `active_shards > 1`:
/// - Transacciones confidenciales solo se permiten en Shard 0 (Beacon + Privacy Shard).
/// - Todas las entradas transparentes deben pertenecer a `shard_id`.
pub fn validate_tx_inputs_for_shard(
    tx: &Transaction,
    utxo_set: &UtxoSet,
    shard_id: ShardId,
    active_shards: u16,
) -> Result<(), UtxoError> {
    if active_shards <= 1 {
        return Ok(());
    }
    if (tx.is_confidential()
        || tx.inputs.iter().any(|i| i.is_confidential())
        || tx.outputs.iter().any(|o| o.is_confidential()))
        && !shard_id.is_beacon()
    {
        return Err(UtxoError::ConfidentialVerificationFailed(format!(
            "Transacciones confidenciales solo están permitidas en Shard 0 (recibida en {})",
            shard_id
        )));
    }
    for input in &tx.inputs {
        if input.is_confidential() {
            continue;
        }
        let utxo = utxo_set
            .get(&input.previous_outpoint)
            .ok_or(UtxoError::UtxoNotFound(input.previous_outpoint))?;
        // R2-C04: Toda salida confidencial clásica (Pedersen) reside en Shard 0 independientemente
        // de su recipient_pubkey_hash; eximirla al gastarla en Shard 0.
        if utxo.output.is_confidential() && shard_id.is_beacon() {
            continue;
        }
        let owner_shard = shard_of_address(&utxo.output.recipient_pubkey_hash, active_shards);
        if owner_shard != shard_id {
            return Err(UtxoError::SignatureVerificationFailed(format!(
                "Entrada {:?} pertenece a {} pero se intentó gastar en {}",
                input.previous_outpoint, owner_shard, shard_id
            )));
        }
    }
    Ok(())
}

/// Divide de forma determinista y sin pérdida un `UtxoSet` en `target_shards` particiones (`target_shards = 2^k`).
///
/// Garantías:
/// 1. Conservación exacta del suministro: $\sum_{s=0}^{S-1} \text{supply}(s) = \text{supply}(\text{original})$.
/// 2. Particionamiento sin colisiones: cada UTXO se asigna exactamente a `shard_of_address(recipient, S)`.
/// 3. Privacidad intacta: todo el acumulador confidencial (`CommitmentTree`, `NullifierSet`,
///    `leaf_commitments`, `leaf_owners`, `spent_leaf_indices`) permanece 100 % en Shard 0.
/// 4. `AccountIndexRegistry`: cada shard preserva los `AccountId` originales de sus cuentas y configura
///    `origin_shard = s as u8` para nuevas cuentas, garantizando cero colisiones cross-shard.
/// 5. `consumed_receipts`: se copian determinísticamente a cada shard destino para evitar replays post-split.
pub fn split_utxo_set(utxo_set: &UtxoSet, target_shards: u16) -> Result<Vec<UtxoSet>, UtxoError> {
    if target_shards == 0 || !target_shards.is_power_of_two() || target_shards > 256 {
        return Err(UtxoError::MonetaryError(format!(
            "target_shards ({target_shards}) debe ser potencia de 2 en 1..=256"
        )));
    }
    if target_shards == 1 {
        return Ok(vec![utxo_set.clone()]);
    }

    let mut shards: Vec<UtxoSet> = (0..target_shards)
        .map(|s| {
            let mut set = UtxoSet::new();
            set.account_index_mut().set_origin_shard(s as u8);
            set
        })
        .collect();

    // 1. Particionar todos los UTXOs determinísticamente (ordenados por OutPoint)
    let mut sorted_entries: Vec<_> = utxo_set.iter().collect();
    sorted_entries.sort_unstable_by(|(op_a, _), (op_b, _)| {
        op_a.tx_id
            .as_bytes()
            .cmp(op_b.tx_id.as_bytes())
            .then_with(|| op_a.index.cmp(&op_b.index))
    });

    for (outpoint, entry) in sorted_entries {
        // C-07: Toda salida confidencial (Pedersen o PQC) permanece exclusivamente en Shard 0
        let target = if entry.output.is_confidential() {
            ShardId::BEACON
        } else {
            shard_of_address(&entry.output.recipient_pubkey_hash, target_shards)
        };
        shards[target.as_u16() as usize].insert(*outpoint, entry.clone());
    }

    // 2. Preservar el 100% del estado confidencial exclusivamente en Shard 0 (Beacon + Privacy Shard)
    shards[0].copy_confidential_state_from(utxo_set);

    // 3. Particionar AccountIndexRegistry preservando AccountId existentes sin colisiones
    let origin = utxo_set.account_index().origin_shard() as usize;
    if origin < shards.len() {
        shards[origin]
            .account_index_mut()
            .advance_next_account_id(utxo_set.account_index().next_account_id());
    }
    for acc_entry in utxo_set.account_index().account_entries() {
        let target = shard_of_address(&acc_entry.address, target_shards);
        shards[target.as_u16() as usize]
            .account_index_mut()
            .insert_existing_account(acc_entry.clone());
        let acc_origin = acc_entry.account_id.origin_shard() as usize;
        if acc_origin < shards.len() {
            shards[acc_origin]
                .account_index_mut()
                .advance_next_account_id(acc_entry.account_id.local_seq().saturating_add(1));
        }
    }

    // 4. Reasignar posiciones UTXO activas (`CompactInputRef -> OutPoint`) al shard propietario del OutPoint
    for (&pos, &outpoint) in utxo_set.account_index().utxo_positions() {
        if let Some(entry) = utxo_set.get(&outpoint) {
            // R2-M07: Mantener alineación con paso 1 (salidas confidenciales siempre en Shard 0)
            let target = if entry.output.is_confidential() {
                ShardId::BEACON
            } else {
                shard_of_address(&entry.output.recipient_pubkey_hash, target_shards)
            };
            shards[target.as_u16() as usize]
                .account_index_mut()
                .register_utxo(pos, outpoint);
        }
    }

    // 5. Preservar `consumed_receipts` en todos los shards para impedir replays tras un split
    for receipt_id in utxo_set.consumed_receipts() {
        for shard in &mut shards {
            shard.mark_receipt_consumed(*receipt_id);
        }
    }

    Ok(shards)
}

/// Re-particiona determinísticamente un conjunto de shards previos (`0..prev_shards`) hacia
/// `target_shards` ($2^k$) preservando sin pérdida:
/// 1. El 100 % del estado confidencial desde `current_shards[0]` (`CommitmentTree`, `NullifierSet`,
///    `leaf_commitments`, `leaf_owners`, `spent_leaf_indices`).
/// 2. Todos los UTXOs, `AccountIndexRegistry` (`accounts_by_id` y `pos_to_outpoint`) y
///    `consumed_receipts` de **todos** los shards previos `0..prev_shards`.
pub fn resplit_utxo_sets(
    current_shards: &[&UtxoSet],
    target_shards: u16,
) -> Result<Vec<UtxoSet>, UtxoError> {
    if current_shards.is_empty() {
        return Err(UtxoError::MonetaryError(
            "resplit_utxo_sets requiere al menos el UtxoSet de Shard 0".into(),
        ));
    }
    if target_shards == 0 || !target_shards.is_power_of_two() || target_shards > 256 {
        return Err(UtxoError::MonetaryError(format!(
            "target_shards ({target_shards}) debe ser potencia de 2 en 1..=256"
        )));
    }

    let mut merged = UtxoSet::new();
    // 1. Copiar el 100 % del estado confidencial desde Shard 0 (Beacon + Privacy Shard)
    merged.copy_confidential_state_from(current_shards[0]);

    // 2. Fusionar determinísticamente entries, account_index y consumed_receipts de todos los shards
    let mut max_next_by_origin = [0u64; 256];
    for shard in current_shards {
        let shard_origin = shard.account_index().origin_shard() as usize;
        let shard_next = shard.account_index().next_account_id();
        if shard_next > max_next_by_origin[shard_origin] {
            max_next_by_origin[shard_origin] = shard_next;
        }
        let mut sorted_entries: Vec<_> = shard.iter().collect();
        sorted_entries.sort_unstable_by(|(op_a, _), (op_b, _)| {
            op_a.tx_id
                .as_bytes()
                .cmp(op_b.tx_id.as_bytes())
                .then_with(|| op_a.index.cmp(&op_b.index))
        });
        for (op, entry) in sorted_entries {
            merged.insert(*op, entry.clone());
        }
        for acc in shard.account_index().account_entries() {
            let acc_origin = acc.account_id.origin_shard() as usize;
            let acc_next = acc.account_id.local_seq().saturating_add(1);
            if acc_next > max_next_by_origin[acc_origin] {
                max_next_by_origin[acc_origin] = acc_next;
            }
            merged.account_index_mut().insert_existing_account(acc.clone());
        }
        for (&pos, &op) in shard.account_index().utxo_positions() {
            merged.account_index_mut().register_utxo(pos, op);
        }
        let mut sorted_consumed: Vec<Hash512> = shard.consumed_receipts().iter().copied().collect();
        sorted_consumed.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        for rid in sorted_consumed {
            merged.mark_receipt_consumed(rid);
        }
    }

    // 3. Particionar el estado consolidado en `target_shards`
    let mut out = split_utxo_set(&merged, target_shards)?;
    for (s, shard) in out.iter_mut().enumerate() {
        shard
            .account_index_mut()
            .advance_next_account_id(max_next_by_origin[s]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::UtxoEntry;
    use rots_tx::{CompactInputRef, OutPoint, TxOutput};
    use rots_types::{Amount, BlockHeight};

    #[test]
    fn test_shard_of_address_deterministic_and_power_of_two() {
        let mut raw = [0u8; 64];
        raw[0] = 0b0000_0101; // 5
        let addr = Hash512::from_bytes(raw);

        assert_eq!(shard_of_address(&addr, 1), ShardId(0));
        assert_eq!(shard_of_address(&addr, 2), ShardId(1)); // 5 & 1 = 1
        assert_eq!(shard_of_address(&addr, 4), ShardId(1)); // 5 & 3 = 1
        assert_eq!(shard_of_address(&addr, 8), ShardId(5)); // 5 & 7 = 5
    }

    #[test]
    fn test_split_utxo_set_conservation_and_no_account_collisions() {
        let mut set = UtxoSet::new();
        let mut total_supply = Amount::ZERO;

        for i in 0..16u8 {
            let mut addr_bytes = [0u8; 64];
            addr_bytes[0] = i;
            let addr = Hash512::from_bytes(addr_bytes);
            let mut tx_bytes = [0u8; 64];
            tx_bytes[0] = i;
            let op = OutPoint::new(Hash512::from_bytes(tx_bytes), 0);
            let amt = Amount::from_atomic(1_000 * (i as u128 + 1));
            total_supply = total_supply.saturating_add(amt);
            set.insert(op, UtxoEntry::new_regular(TxOutput::new(amt, addr), BlockHeight::new(1)));
            set.account_index_mut().register_address(addr);
            set.account_index_mut()
                .register_utxo(CompactInputRef::new(1, 0, i), op);
        }

        let mut shards = split_utxo_set(&set, 4).expect("split en 4 shards");
        assert_eq!(shards.len(), 4);

        // Conservación exacta del suministro y cantidad de UTXOs
        let sum_supply = shards
            .iter()
            .fold(Amount::ZERO, |acc, s| acc.saturating_add(s.total_circulating_supply()));
        assert_eq!(sum_supply, total_supply);
        let sum_len: usize = shards.iter().map(|s| s.len()).sum();
        assert_eq!(sum_len, 16);

        // Cada shard tiene exactamente 4 UTXOs y sus nuevas cuentas tienen namespace distinto (sin colisión)
        let mut new_ids = std::collections::HashSet::new();
        for (s_idx, shard) in shards.iter_mut().enumerate() {
            assert_eq!(shard.len(), 4);
            let mut fresh_addr = [0xAAu8; 64];
            fresh_addr[0] = s_idx as u8;
            let new_id = shard
                .account_index_mut()
                .register_address(Hash512::from_bytes(fresh_addr));
            assert_eq!(new_id.origin_shard(), s_idx as u8);
            assert!(new_ids.insert(new_id));
        }
    }

    #[test]
    fn test_resplit_s1_to_s2_to_s4_preserves_privacy_and_consumed_receipts() {
        use rots_crypto_zk::{PedersenCommitment, PqcNullifier};

        let mut base = UtxoSet::new();
        for i in 0..8u8 {
            let mut addr_bytes = [0u8; 64];
            addr_bytes[0] = i;
            let addr = Hash512::from_bytes(addr_bytes);
            let mut tx_bytes = [0u8; 64];
            tx_bytes[0] = i + 1;
            let op = OutPoint::new(Hash512::from_bytes(tx_bytes), 0);
            base.insert(
                op,
                UtxoEntry::new_regular(TxOutput::new(Amount::from_atomic(10_000), addr), BlockHeight::new(1)),
            );
            base.account_index_mut().register_address(addr);
            base.account_index_mut()
                .register_utxo(CompactInputRef::new(1, 0, i), op);
        }

        // Poblar estado confidencial en Shard 0
        let leaf0 = Hash512::from_bytes([0xE1; 64]);
        let leaf1 = Hash512::from_bytes([0xE2; 64]);
        base.commitment_tree_mut().append(leaf0).unwrap();
        base.commitment_tree_mut().append(leaf1).unwrap();
        base.append_leaf_commitment(PedersenCommitment::commit_public(100u64));
        base.append_leaf_commitment(PedersenCommitment::commit_public(200u64));
        base.append_leaf_owner(Hash512::from_bytes([0xF1; 64]));
        base.append_leaf_owner(Hash512::from_bytes([0xF2; 64]));
        base.mark_leaf_spent(0);
        let nf = PqcNullifier::from_bytes([0x99; 64]);
        base.nullifier_set_mut().mark_spent(nf).unwrap();

        // Split S=1 -> S=2
        let mut s2 = split_utxo_set(&base, 2).expect("S=1 -> S=2");
        assert_eq!(s2.len(), 2);

        // Registrar un recibo consumido exclusivamente en Shard 1 y una cuenta nueva en Shard 1
        let rid_s1 = Hash512::from_bytes([0xCC; 64]);
        s2[1].mark_receipt_consumed(rid_s1);
        let mut s1_new_addr = [0u8; 64];
        s1_new_addr[0] = 3; // Shard 1 en S=2, Shard 3 en S=4
        let s1_new_addr = Hash512::from_bytes(s1_new_addr);
        let acc_s1 = s2[1].account_index_mut().register_address(s1_new_addr);

        // Split S=2 -> S=4 mediante resplit_utxo_sets
        let refs: Vec<&UtxoSet> = s2.iter().collect();
        let s4 = resplit_utxo_sets(&refs, 4).expect("S=2 -> S=4");
        assert_eq!(s4.len(), 4);

        // Verificar conservación 100 % del estado confidencial en Shard 0
        assert_eq!(s4[0].commitment_tree().leaves(), &[leaf0, leaf1]);
        assert_eq!(s4[0].leaf_commitments().len(), 2);
        assert_eq!(s4[0].leaf_owners(), &[Hash512::from_bytes([0xF1; 64]), Hash512::from_bytes([0xF2; 64])]);
        assert!(s4[0].is_leaf_spent(0));
        assert!(s4[0].nullifier_set().is_spent(&nf));

        // Verificar conservación de consumed_receipts de Shard 1 en TODOS los shards de S=4
        for shard in &s4 {
            assert!(shard.is_receipt_consumed(&rid_s1));
        }

        // Verificar conservación de la cuenta creada en Shard 1 ahora en Shard 3
        assert_eq!(s4[3].account_index().lookup_account_id(&s1_new_addr), Some(acc_s1));
    }

    #[test]
    fn test_aud10_a05_resplit_preserves_compact_input_ref_bijection() {
        // Dos UTXOs en distintos shards (0 y 2) que comparten exactamente (height=5, tx_idx=1, out_idx=0)
        // pero conservan distinto `shard_id` de origen (0 vs 2). Al re-particionar 4 -> 2, ambos caen en
        // Shard 0; no deben colisionar en `pos_to_outpoint` y gastar uno no debe borrar al otro.
        let mut s4: Vec<UtxoSet> = (0..4u8)
            .map(|s| {
                let mut set = UtxoSet::new();
                set.account_index_mut().set_origin_shard(s);
                set
            })
            .collect();

        let mut addr0_bytes = [0u8; 64];
        addr0_bytes[0] = 0; // Shard 0 en S=4 y S=2
        let addr0 = Hash512::from_bytes(addr0_bytes);
        let op0 = OutPoint::new(Hash512::from_bytes([0x11; 64]), 0);
        let pos0 = CompactInputRef::new_in_shard(0, 5, 1, 0);
        s4[0].insert(
            op0,
            UtxoEntry::new_regular(TxOutput::new(Amount::from_atomic(5_000), addr0), BlockHeight::new(5)),
        );
        s4[0].account_index_mut().register_utxo(pos0, op0);

        let mut addr2_bytes = [0u8; 64];
        addr2_bytes[0] = 2; // Shard 2 en S=4, Shard 0 en S=2
        let addr2 = Hash512::from_bytes(addr2_bytes);
        let op2 = OutPoint::new(Hash512::from_bytes([0x22; 64]), 0);
        let pos2 = CompactInputRef::new_in_shard(2, 5, 1, 0);
        s4[2].insert(
            op2,
            UtxoEntry::new_regular(TxOutput::new(Amount::from_atomic(7_000), addr2), BlockHeight::new(5)),
        );
        s4[2].account_index_mut().register_utxo(pos2, op2);

        let refs: Vec<&UtxoSet> = s4.iter().collect();
        let mut s2 = resplit_utxo_sets(&refs, 2).expect("resplit 4 -> 2");
        assert_eq!(s2.len(), 2);

        // Ambos UTXOs deben preservar su CompactInputRef original sin sobrescribir shard_id
        assert_eq!(s2[0].account_index().lookup_utxo_position(&op0), Some(pos0));
        assert_eq!(s2[0].account_index().lookup_utxo_position(&op2), Some(pos2));
        assert_eq!(s2[0].account_index().resolve_outpoint(pos0), Some(op0));
        assert_eq!(s2[0].account_index().resolve_outpoint(pos2), Some(op2));

        // Gastar op0 no debe eliminar op2 ni su índice
        assert_eq!(s2[0].account_index_mut().remove_utxo(&op0), Some(pos0));
        assert_eq!(s2[0].account_index().resolve_outpoint(pos0), None);
        assert_eq!(s2[0].account_index().lookup_utxo_position(&op0), None);
        assert_eq!(s2[0].account_index().resolve_outpoint(pos2), Some(op2));
        assert_eq!(s2[0].account_index().lookup_utxo_position(&op2), Some(pos2));
    }

    #[test]
    fn test_aud10_a04_split_and_resplit_no_account_id_collision_or_xmss_overwrite() {
        use crate::account_index::AccountIndexEntry;

        let mut base = UtxoSet::new();
        let pk_a = vec![0xA1u8; 49];
        let pk_b = vec![0xB2u8; 49];
        let pk_c = vec![0xC3u8; 49];

        // Direcciones que caerán en distintos shards bajo S=4 (0, 1, 2, 3)
        let mut addr0_b = [0u8; 64];
        addr0_b[0] = 0; // shard 0 en S=4 y S=2
        let addr0 = Hash512::from_bytes(addr0_b);
        let mut addr1_b = [0u8; 64];
        addr1_b[0] = 1; // shard 1 en S=4 y S=2
        let addr1 = Hash512::from_bytes(addr1_b);
        let mut addr2_b = [0u8; 64];
        addr2_b[0] = 2; // shard 2 en S=4, shard 0 en S=2
        let addr2 = Hash512::from_bytes(addr2_b);

        let id0 = base.account_index_mut().register_address(addr0);
        let id1 = base.account_index_mut().register_address(addr1);
        let id2 = base.account_index_mut().register_address(addr2);
        base.account_index_mut().insert_existing_account(AccountIndexEntry {
            account_id: id0,
            address: addr0,
            xmss_pubkey: Some(pk_a.clone()),
        });
        base.account_index_mut().insert_existing_account(AccountIndexEntry {
            account_id: id1,
            address: addr1,
            xmss_pubkey: Some(pk_b.clone()),
        });
        base.account_index_mut().insert_existing_account(AccountIndexEntry {
            account_id: id2,
            address: addr2,
            xmss_pubkey: Some(pk_c.clone()),
        });

        // Split 1 -> 4
        let mut s4 = split_utxo_set(&base, 4).expect("split 1 -> 4");
        assert_eq!(s4.len(), 4);

        // Registrar nuevas cuentas en shards[0]; no deben colisionar con id0/id1/id2
        let mut fresh0_b = [0x44u8; 64];
        fresh0_b[0] = 0;
        let fresh0 = Hash512::from_bytes(fresh0_b);
        let fresh_id0 = s4[0].account_index_mut().register_address(fresh0);
        assert_ne!(fresh_id0, id0);
        assert_ne!(fresh_id0, id1);
        assert_ne!(fresh_id0, id2);
        assert!(fresh_id0.local_seq() >= 3);

        let mut fresh1_b = [0x55u8; 64];
        fresh1_b[0] = 0;
        let fresh1 = Hash512::from_bytes(fresh1_b);
        let fresh_id1 = s4[0].account_index_mut().register_address(fresh1);
        assert_ne!(fresh_id1, fresh_id0);
        assert_eq!(fresh_id1.local_seq(), fresh_id0.local_seq() + 1);

        // Resplit 4 -> 2
        let refs: Vec<&UtxoSet> = s4.iter().collect();
        let mut s2 = resplit_utxo_sets(&refs, 2).expect("resplit 4 -> 2");
        assert_eq!(s2.len(), 2);

        // Verificar que las cuentas y sus xmss_pubkey están intactas y sin colisiones
        let mut seen = std::collections::HashSet::new();
        for shard in &s2 {
            for entry in shard.account_index().account_entries() {
                assert!(
                    seen.insert(entry.account_id),
                    "Colisión de AccountId detectada: {:?}",
                    entry.account_id
                );
            }
        }
        assert_eq!(
            s2[0].account_index().resolve_xmss_pubkey(id0),
            Some(pk_a.as_slice())
        );
        assert_eq!(
            s2[1].account_index().resolve_xmss_pubkey(id1),
            Some(pk_b.as_slice())
        );
        assert_eq!(
            s2[0].account_index().resolve_xmss_pubkey(id2),
            Some(pk_c.as_slice())
        );
        assert_eq!(
            s2[0].account_index().lookup_account_id(&fresh0),
            Some(fresh_id0)
        );
        assert_eq!(
            s2[0].account_index().lookup_account_id(&fresh1),
            Some(fresh_id1)
        );

        // Registrar una nueva cuenta en s2[0] no debe reutilizar ningún AccountId previo
        let mut post_b = [0x66u8; 64];
        post_b[0] = 0;
        let post_id = s2[0]
            .account_index_mut()
            .register_address(Hash512::from_bytes(post_b));
        assert!(
            seen.insert(post_id),
            "Colisión post-resplit con AccountId existente: {post_id:?}"
        );
    }
}
