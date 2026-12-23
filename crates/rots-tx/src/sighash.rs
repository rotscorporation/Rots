//! Cálculo determinista de sighash para autorización criptográfica de transacciones.

use rots_crypto_hash::{hash512_with_domain, Hash512};
use crate::error::TxError;
use crate::input::TxInput;
use crate::output::TxOutput;

/// Dominio criptográfico exclusivo para sighash (Shard 0 / Monolithic, separado de tx_id y wtxid).
pub const DOMAIN_TX_SIGHASH: &[u8] = b"ROTS-TX-SIGHASH-V2";
/// Dominio criptográfico exclusivo para sighash en shards secundarios (`shard_id > 0`, anti-replay cross-shard).
pub const DOMAIN_TX_SIGHASH_SHARD: &[u8] = b"ROTS-TX-SIGHASH-SHARD-V1";

/// Calcula el digest canónico de firma (sighash) para una entrada específica (Shard 0 / Monolithic).
pub fn compute_sighash(
    version: u32,
    inputs: &[TxInput],
    outputs: &[TxOutput],
    lock_time: u64,
    input_index: usize,
) -> Result<Hash512, TxError> {
    compute_sighash_for_shard(version, inputs, outputs, lock_time, input_index, 0)
}

/// Calcula el digest canónico de firma (sighash) vinculado estrictamente a `shard_id`
/// para prevención absoluta de *cross-shard replay*.
/// En `shard_id == 0` (Monolithic / Beacon), es 100 % idéntico a `compute_sighash`.
pub fn compute_sighash_for_shard(
    version: u32,
    inputs: &[TxInput],
    outputs: &[TxOutput],
    lock_time: u64,
    input_index: usize,
    shard_id: u16,
) -> Result<Hash512, TxError> {
    if input_index >= inputs.len() {
        return Err(TxError::InputIndexOutOfBounds {
            index: input_index,
            total: inputs.len(),
        });
    }

    let mut buf = Vec::new();

    // Versión (4 bytes)
    buf.extend_from_slice(&version.to_le_bytes());

    // Número de entradas
    buf.extend_from_slice(&(inputs.len() as u32).to_le_bytes());

    // Serialización canónica de entradas (omitiendo firmas para evitar dependencia circular)
    for (idx, input) in inputs.iter().enumerate() {
        buf.extend_from_slice(input.previous_outpoint.tx_id.as_bytes());
        buf.extend_from_slice(&input.previous_outpoint.index.to_le_bytes());
        buf.extend_from_slice(&input.sequence.to_le_bytes());

        // Enlace de Nullifier y ancla en entradas confidenciales
        if let Some(ref nullifier) = input.nullifier {
            buf.push(1u8);
            buf.extend_from_slice(nullifier.as_bytes());
        } else {
            buf.push(0u8);
        }

        if let Some(ref anchor) = input.anchor_root {
            buf.push(1u8);
            buf.extend_from_slice(anchor.as_bytes());
        } else {
            buf.push(0u8);
        }

        // Enlace de rama Merkle y apertura stealth para evitar maleabilidad del tx_id
        if let Some(ref branch) = input.merkle_branch {
            buf.push(1u8);
            buf.extend_from_slice(&branch.to_bytes());
        } else {
            buf.push(0u8);
        }

        if let Some((ref tag, out_idx)) = input.stealth_opening {
            buf.push(1u8);
            buf.extend_from_slice(tag);
            buf.extend_from_slice(&out_idx.to_le_bytes());
        } else {
            buf.push(0u8);
        }

        // Se incluye la clave pública del firmante para la entrada que se está autorizando.
        // Si la clave de una entrada secundaria está vacía, se resuelve desde la primera entrada (deduplicación).
        if idx == input_index {
            let pk = if input.public_key.is_empty() && !inputs.is_empty() && !inputs[0].public_key.is_empty() {
                &inputs[0].public_key
            } else {
                &input.public_key
            };
            buf.extend_from_slice(&(pk.len() as u32).to_le_bytes());
            buf.extend_from_slice(pk);
        } else {
            buf.extend_from_slice(&0u32.to_le_bytes());
        }
    }

    // Número de salidas
    buf.extend_from_slice(&(outputs.len() as u32).to_le_bytes());

    // Serialización canónica de salidas
    for output in outputs {
        buf.extend_from_slice(&output.amount.as_atomic().to_le_bytes());
        buf.extend_from_slice(output.recipient_pubkey_hash.as_bytes());

        // Enlace de compromiso clásico de Pedersen (VULN-UTXO-04)
        if let Some(ref comm) = output.commitment {
            buf.push(1u8);
            buf.extend_from_slice(&comm.to_bytes());
        } else {
            buf.push(0u8);
        }

        // Enlace de prueba de rango RangeProof clásico (VULN-UTXO-04)
        if let Some(ref rp) = output.range_proof {
            buf.push(1u8);
            let rp_bytes = rp.to_bytes();
            buf.extend_from_slice(&(rp_bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(&rp_bytes);
        } else {
            buf.push(0u8);
        }

        // Enlace de compromisos y textos cifrados post-cuánticos
        if let Some(ref commitment) = output.pqc_commitment {
            buf.push(1u8);
            buf.extend_from_slice(commitment.as_bytes());
        } else {
            buf.push(0u8);
        }

        if let Some(ref kem_ct) = output.kem_ciphertext {
            buf.push(1u8);
            buf.extend_from_slice(&(kem_ct.len() as u32).to_le_bytes());
            buf.extend_from_slice(kem_ct);
        } else {
            buf.push(0u8);
        }

        if let Some(ref payload) = output.encrypted_payload {
            buf.push(1u8);
            buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            buf.extend_from_slice(payload);
        } else {
            buf.push(0u8);
        }
    }

    // Lock time (8 bytes)
    buf.extend_from_slice(&lock_time.to_le_bytes());

    // Índice de la entrada bajo firma (4 bytes)
    buf.extend_from_slice(&(input_index as u32).to_le_bytes());

    // Hashing canónico con separación de dominio dedicada para sighash (y shard_id si > 0)
    if shard_id == 0 {
        Ok(hash512_with_domain(DOMAIN_TX_SIGHASH, &buf))
    } else {
        buf.extend_from_slice(&shard_id.to_le_bytes());
        Ok(hash512_with_domain(DOMAIN_TX_SIGHASH_SHARD, &buf))
    }
}
