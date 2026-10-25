//! Verificador criptográfico de firmas post-cuánticas para entradas UTXO.

use rots_crypto_hash::hash512;
use rots_tx::{Transaction, TxInput};
use rots_types::BlockHeight;

use crate::entry::UtxoEntry;
use crate::error::UtxoError;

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

        // 3. Cálculo del digest determinista de firma (sighash)
        let sighash = tx.sighash(input_index).map_err(|e| {
            UtxoError::SignatureVerificationFailed(format!("Error de sighash: {e}"))
        })?;

        // 4. Verificación criptográfica post-cuántica según la longitud de la clave
        Self::verify_pqc_signature(
            &input.public_key,
            &input.signature,
            sighash.as_bytes(),
        )
    }

    /// Despacha la verificación criptográfica a ML-DSA-87, Falcon-1024 o esquema Híbrido basándose en el byte de tipo/versión (type tag).
    pub fn verify_pqc_signature(
        public_key: &[u8],
        signature: &[u8],
        message: &[u8],
    ) -> Result<(), UtxoError> {
        rots_crypto_pqc::verify_pqc_signature(public_key, signature, message)
            .map_err(|e| UtxoError::SignatureVerificationFailed(e.to_string()))
    }
}
