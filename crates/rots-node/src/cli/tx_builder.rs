//! Constructor y firmador criptográfico de transacciones para la billetera soberana.

use rots_crypto_hash::{hash512, Hash512};
use rots_crypto_pqc::MlDsa87KeyPair;
use rots_tx::{compute_sighash_for_shard, OutPoint, Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_wallet::{PqcScheme, UnlockedWallet, WalletError};

/// Constructor de transacciones para la billetera.
pub struct WalletTxBuilder;

impl WalletTxBuilder {
    /// Comisión mínima estándar por transacción (0.001 ROTS = 1.000 Sudaka = 10^15 Allianz).
    pub const DEFAULT_TX_FEE: Amount = Amount::from_allianz(1_000_000_000_000_000);

    /// Construye y firma criptográficamente una transacción de envío para Shard 0 (esquemas stateless).
    /// Para cuentas `Poseidon2-XMSS`, utilizar `build_and_sign_for_shard_persisted`.
    pub fn build_and_sign(
        wallet: &UnlockedWallet,
        available_utxos: &[(OutPoint, Amount)],
        recipient_address: Hash512,
        send_amount: Amount,
        fee: Amount,
    ) -> Result<Transaction, String> {
        Self::build_and_sign_for_shard(wallet, available_utxos, recipient_address, send_amount, fee, 0)
    }

    /// Construye y firma criptográficamente una transacción de envío vinculada a `shard_id`
    /// (`compute_sighash_for_shard`). Rechaza XMSS sin callback de persistencia atómica.
    pub fn build_and_sign_for_shard(
        wallet: &UnlockedWallet,
        available_utxos: &[(OutPoint, Amount)],
        recipient_address: Hash512,
        send_amount: Amount,
        fee: Amount,
        shard_id: u16,
    ) -> Result<Transaction, String> {
        if wallet.scheme() == PqcScheme::Xmss {
            return Err(
                "Poseidon2-XMSS requiere build_and_sign_for_shard_persisted para persistir next_index antes de firmar".into(),
            );
        }
        let (version, mut inputs, outputs, lock_time) = Self::prepare_unsigned_tx(
            wallet.address(),
            wallet.public_key(),
            available_utxos,
            recipient_address,
            send_amount,
            fee,
        )?;
        for i in 0..inputs.len() {
            let sighash = compute_sighash_for_shard(
                version,
                &inputs,
                &outputs,
                lock_time.as_u64(),
                i,
                shard_id,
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

    /// Construye y firma criptográficamente una transacción vinculada a `shard_id`, soportando
    /// persistencia atómica previa a la firma (**write-ahead**) para `Poseidon2-XMSS`.
    pub fn build_and_sign_for_shard_persisted<F>(
        wallet: &mut UnlockedWallet,
        available_utxos: &[(OutPoint, Amount)],
        recipient_address: Hash512,
        send_amount: Amount,
        fee: Amount,
        shard_id: u16,
        mut persist_xmss_state: F,
    ) -> Result<Transaction, String>
    where
        F: FnMut(&[u8]) -> Result<(), WalletError>,
    {
        let (version, mut inputs, outputs, lock_time) = Self::prepare_unsigned_tx(
            wallet.address(),
            wallet.public_key(),
            available_utxos,
            recipient_address,
            send_amount,
            fee,
        )?;

        for i in 0..inputs.len() {
            let sighash = compute_sighash_for_shard(
                version,
                &inputs,
                &outputs,
                lock_time.as_u64(),
                i,
                shard_id,
            )
            .map_err(|e| format!("Error al calcular sighash para entrada {}: {}", i, e))?;

            let signature = wallet
                .sign_xmss_persisted(sighash.as_bytes(), &mut persist_xmss_state)
                .map_err(|e| format!("Error al firmar entrada {}: {}", i, e))?;

            inputs[i].signature = signature;
        }

        Transaction::new(version, inputs, outputs, lock_time)
            .map_err(|e| format!("Fallo al validar estructura de transacción: {}", e))
    }

    fn prepare_unsigned_tx(
        sender_address: Hash512,
        sender_pubkey: &[u8],
        available_utxos: &[(OutPoint, Amount)],
        recipient_address: Hash512,
        send_amount: Amount,
        fee: Amount,
    ) -> Result<(u32, Vec<TxInput>, Vec<TxOutput>, BlockHeight), String> {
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

        let mut outputs = Vec::new();
        outputs.push(TxOutput::new(send_amount, recipient_address));

        if !change_amount.is_zero() {
            outputs.push(TxOutput::new(change_amount, sender_address));
        }

        let mut inputs = Vec::with_capacity(selected_inputs.len());
        for outpoint in &selected_inputs {
            inputs.push(TxInput::new(*outpoint, Vec::new(), sender_pubkey.to_vec()));
        }

        Ok((1u32, inputs, outputs, BlockHeight::GENESIS))
    }

    /// Construye y firma criptográficamente una transacción usando directamente el `MlDsa87KeyPair` de un validador (`validator.key`) para Shard 0.
    pub fn build_and_sign_with_mldsa(
        keypair: &MlDsa87KeyPair,
        available_utxos: &[(OutPoint, Amount)],
        recipient_address: Hash512,
        send_amount: Amount,
        fee: Amount,
    ) -> Result<Transaction, String> {
        Self::build_and_sign_with_mldsa_for_shard(
            keypair,
            available_utxos,
            recipient_address,
            send_amount,
            fee,
            0,
        )
    }

    /// Construye y firma criptográficamente una transacción con `MlDsa87KeyPair` vinculada a `shard_id`.
    pub fn build_and_sign_with_mldsa_for_shard(
        keypair: &MlDsa87KeyPair,
        available_utxos: &[(OutPoint, Amount)],
        recipient_address: Hash512,
        send_amount: Amount,
        fee: Amount,
        shard_id: u16,
    ) -> Result<Transaction, String> {
        let pk_bytes = keypair.public_key().as_bytes().to_vec();
        let sender_address = hash512(&pk_bytes);
        let (version, mut inputs, outputs, lock_time) = Self::prepare_unsigned_tx(
            sender_address,
            &pk_bytes,
            available_utxos,
            recipient_address,
            send_amount,
            fee,
        )?;

        for i in 0..inputs.len() {
            let sighash = compute_sighash_for_shard(
                version,
                &inputs,
                &outputs,
                lock_time.as_u64(),
                i,
                shard_id,
            )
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
