//! Cálculo determinista de sighash para autorización criptográfica de transacciones.

use rots_crypto_hash::{hash512_with_domain, Hash512, DOMAIN_TRANSACTION};
use crate::error::TxError;
use crate::input::TxInput;
use crate::output::TxOutput;

/// Calcula el digest canónico de firma (sighash) para una entrada específica.
pub fn compute_sighash(
    version: u32,
    inputs: &[TxInput],
    outputs: &[TxOutput],
    lock_time: u64,
    input_index: usize,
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

        // Se incluye la clave pública del firmante para la entrada que se está autorizando
        if idx == input_index {
            buf.extend_from_slice(&(input.public_key.len() as u32).to_le_bytes());
            buf.extend_from_slice(&input.public_key);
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
    }

    // Lock time (8 bytes)
    buf.extend_from_slice(&lock_time.to_le_bytes());

    // Índice de la entrada bajo firma (4 bytes)
    buf.extend_from_slice(&(input_index as u32).to_le_bytes());

    // Hashing canónico con separación de dominio
    Ok(hash512_with_domain(DOMAIN_TRANSACTION, &buf))
}
