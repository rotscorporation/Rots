//! Constructor y firmador criptográfico de transacciones para la billetera soberana.

use rots_crypto_hash::{hash512, Hash512};
use rots_crypto_pqc::MlDsa87KeyPair;
use rots_tx::{compute_sighash, OutPoint, Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_wallet::UnlockedWallet;

/// Constructor de transacciones para la billetera.
pub struct WalletTxBuilder;

impl WalletTxBuilder {
    /// Comisión mínima estándar por transacción (0.001 ROTS = 1.000 Sudaka = 10^15 Allianz).
    pub const DEFAULT_TX_FEE: Amount = Amount::from_allianz(1_000_000_000_000_000);

    /// Construye y firma criptográficamente una transacción de envío completa.
    pub fn build_and_sign(
        wallet: &UnlockedWallet,
        available_utxos: &[(OutPoint, Amount)],
        recipient_address: Hash512,
        send_amount: Amount,
        fee: Amount,
    ) -> Result<Transaction, String> {
        if send_amount.is_zero() {
            return Err("El monto a enviar debe ser mayor que cero".into());
        }
        if recipient_address.is_zero() {
            return Err("La dirección de destino no puede ser nula (0x00..00)".into());
        }
        if available_utxos.is_empty() {
            return Err("No hay UTXOs disponibles para financiar la transacción".into());
        }

        let total_required = send_amount
            .checked_add(fee)
            .map_err(|e| format!("Desbordamiento al calcular total necesario: {}", e))?;

        let mut selected_inputs = Vec::new();
        let mut accumulated_input_amount = Amount::ZERO;

        for (outpoint, amount) in available_utxos {
            selected_inputs.push(*outpoint);
            accumulated_input_amount = accumulated_input_amount
                .checked_add(*amount)
                .map_err(|e| format!("Desbordamiento al acumular entradas: {}", e))?;

            if accumulated_input_amount >= total_required {
                break;
            }
        }

        if accumulated_input_amount < total_required {
            return Err(format!(
                "Saldo insuficiente: requerido {} (monto + comisión), disponible {}",
                total_required, accumulated_input_amount
            ));
        }

        let change_amount = accumulated_input_amount
            .checked_sub(total_required)
            .unwrap_or(Amount::ZERO);

        // Crear salidas: destinatario y vuelto (si existe)
        let mut outputs = Vec::new();
        outputs.push(TxOutput::new(send_amount, recipient_address));

        if !change_amount.is_zero() {
            outputs.push(TxOutput::new(change_amount, wallet.address()));
        }

        // Construir entradas con la clave pública del firmante
        let mut inputs = Vec::with_capacity(selected_inputs.len());
        for outpoint in &selected_inputs {
            inputs.push(TxInput::new(*outpoint, Vec::new(), wallet.public_key().to_vec()));
        }

        let lock_time = BlockHeight::GENESIS;
        let version = 1u32;

        // Firmar cada entrada individualmente con la clave post-cuántica
        for i in 0..inputs.len() {
            let sighash = compute_sighash(
                version,
                &inputs,
                &outputs,
                lock_time.as_u64(),
                i,
            )
            .map_err(|e| format!("Error al calcular sighash para entrada {}: {}", i, e))?;

            let signature = wallet
                .sign_message(sighash.as_bytes())
                .map_err(|e| format!("Error al firmar entrada {}: {}", i, e))?;

            inputs[i].signature = signature;
        }

        Transaction::new(version, inputs, outputs, lock_time)
            .map_err(|e| format!("Fallo al validar estructura de transacción: {}", e))
    }

    /// Construye y firma criptográficamente una transacción usando directamente el `MlDsa87KeyPair` de un validador (`validator.key`).
    pub fn build_and_sign_with_mldsa(
        keypair: &MlDsa87KeyPair,
        available_utxos: &[(OutPoint, Amount)],
        recipient_address: Hash512,
        send_amount: Amount,
        fee: Amount,
    ) -> Result<Transaction, String> {
        if send_amount.is_zero() {
            return Err("El monto a enviar debe ser mayor que cero".into());
        }
        if recipient_address.is_zero() {
            return Err("La dirección de destino no puede ser nula (0x00..00)".into());
        }
        if available_utxos.is_empty() {
            return Err("No hay UTXOs disponibles para financiar la transacción".into());
        }

        let pk_bytes = keypair.public_key().as_bytes().to_vec();
        let sender_address = hash512(&pk_bytes);

        let total_required = send_amount
            .checked_add(fee)
            .map_err(|e| format!("Desbordamiento al calcular total necesario: {}", e))?;

        let mut selected_inputs = Vec::new();
        let mut accumulated_input_amount = Amount::ZERO;

        for (outpoint, amount) in available_utxos {
            selected_inputs.push(*outpoint);
            accumulated_input_amount = accumulated_input_amount
                .checked_add(*amount)
                .map_err(|e| format!("Desbordamiento al acumular entradas: {}", e))?;
            if accumulated_input_amount >= total_required {
                break;
            }
        }

        if accumulated_input_amount < total_required {
            return Err(format!(
                "Saldo insuficiente en validator.key: requerido {}, disponible {}",
                total_required, accumulated_input_amount
            ));
        }

        let change_amount = accumulated_input_amount
            .checked_sub(total_required)
            .unwrap_or(Amount::ZERO);

        let mut outputs = Vec::new();
        outputs.push(TxOutput::new(send_amount, recipient_address));
        if !change_amount.is_zero() {
            outputs.push(TxOutput::new(change_amount, sender_address));
        }

        let mut inputs = Vec::with_capacity(selected_inputs.len());
        for outpoint in &selected_inputs {
            inputs.push(TxInput::new(*outpoint, Vec::new(), pk_bytes.clone()));
        }

        let lock_time = BlockHeight::GENESIS;
        let version = 1u32;

        for i in 0..inputs.len() {
            let sighash = compute_sighash(version, &inputs, &outputs, lock_time.as_u64(), i)
                .map_err(|e| format!("Error al calcular sighash: {}", e))?;
            let signature = keypair
                .sign(sighash.as_bytes())
                .map_err(|e| format!("Error al firmar con validator.key: {}", e))?;
            inputs[i].signature = signature.as_bytes().to_vec();
        }

        Transaction::new(version, inputs, outputs, lock_time)
            .map_err(|e| format!("Fallo al validar estructura de transacción: {}", e))
    }
}
