//! Manejador del comando CLI para envío de transacciones desde la billetera soberana.

use std::path::Path;

use rots_crypto_hash::Hash512;
use rots_storage::StorageCodec;
use rots_tx::OutPoint;
use rots_types::Amount;
use rots_wallet::WalletStore;

use super::rpc_client::SimpleRpcClient;
use super::tx_builder::WalletTxBuilder;

pub struct WalletSendCmd;

impl WalletSendCmd {
    pub async fn execute(
        wallet_path: &Path,
        recipient_hex: &str,
        amount_tokens_str: &str,
        password_opt: Option<String>,
        rpc_url_opt: Option<String>,
    ) {
        println!("[Rots] Envío de Transacción Post-Cuántica");
        println!("--------------------------------------------------------------------------------");

        let keystore = match WalletStore::load(wallet_path) {
            Ok(k) => k,
            Err(e) => {
                println!("Error al leer billetera {}: {}", wallet_path.display(), e);
                return;
            }
        };

        let password = match password_opt {
            Some(p) => p,
            None => Self::prompt_password("Ingresa la contraseña para autorizar el envío: "),
        };

        let unlocked = match keystore.unlock(&password) {
            Ok(w) => w,
            Err(_) => {
                println!("Error: Contraseña incorrecta. Operación cancelada.");
                return;
            }
        };

        // Parsear dirección destinatario
        let recipient_address = match Self::parse_hash512(recipient_hex) {
            Some(a) => a,
            None => {
                println!("Error: La dirección del destinatario no es un Hash512 válido (debe tener 128 caracteres hexadecimales)");
                return;
            }
        };

        // Parsear monto
        let amount_tokens: f64 = match amount_tokens_str.parse() {
            Ok(a) if a > 0.0 => a,
            _ => {
                println!("Error: Monto inválido '{}'", amount_tokens_str);
                return;
            }
        };

        let atomic_units = (amount_tokens * (Amount::ATOMIC_UNITS_PER_TOKEN as f64)) as u64;
        let send_amount = Amount::from_atomic(atomic_units);

        let rpc_target = rpc_url_opt
            .as_deref()
            .unwrap_or("127.0.0.1:8545");

        println!("  • Remitente:         {}", unlocked.address());
        println!("  • Destinatario:      {}", recipient_address);
        println!("  • Monto:             {} tokens", amount_tokens_str);
        println!("  • Nodo RPC:          {}", rpc_target);
        println!("--------------------------------------------------------------------------------");
        println!(">> Consultando UTXOs disponibles en la red...");

        let sender_hex = Self::hex_encode(unlocked.address().as_bytes());
        let params_json = format!("[\"{}\"]", sender_hex);

        let rpc_response = match SimpleRpcClient::call_rpc(rpc_target, "rots_getUtxos", &params_json).await {
            Ok(res) => res,
            Err(e) => {
                println!("Error de conexión RPC: {}", e);
                return;
            }
        };

        let utxos = Self::parse_utxos_from_json(&rpc_response);
        if utxos.is_empty() {
            println!("Error: No se encontraron fondos no gastados (UTXOs) para la dirección del remitente.");
            println!("Asegúrate de que la dirección haya recibido fondos y que la transacción Coinbase haya madurado (100 bloques).");
            return;
        }

        let fee = WalletTxBuilder::DEFAULT_TX_FEE;
        println!(">> Construyendo y firmando transacción con {}...", unlocked.scheme().name());

        let tx = match WalletTxBuilder::build_and_sign(
            &unlocked,
            &utxos,
            recipient_address,
            send_amount,
            fee,
        ) {
            Ok(t) => t,
            Err(e) => {
                println!("Error al construir la transacción: {}", e);
                return;
            }
        };

        let tx_id = tx.tx_id();
        let tx_bytes = StorageCodec::encode_transaction(&tx);
        let raw_hex = Self::hex_encode(&tx_bytes);

        println!(">> Difundiendo transacción a la mempool...");
        let send_params = format!("[\"{}\"]", raw_hex);

        match SimpleRpcClient::call_rpc(rpc_target, "rots_sendRawTransaction", &send_params).await {
            Ok(res) if res.contains(&tx_id.to_string()) || res.contains("\"result\"") => {
                println!("¡Transacción transmitida exitosamente!");
                println!("--------------------------------------------------------------------------------");
                println!("  • TxID:              {}", tx_id);
                println!("  • Entradas firmadas: {}", tx.inputs.len());
                println!("  • Salidas creadas:   {}", tx.outputs.len());
                println!("  • Comisión pagada:   {} Rots", fee);
                println!("  • Estado en Red:     Pendiente en Mempool (inclusión en próximo bloque BFT)");
                println!("--------------------------------------------------------------------------------");
            }
            Ok(err_res) => {
                println!("Respuesta del nodo RPC: {}", err_res);
            }
            Err(e) => {
                println!("Fallo al emitir la transacción al nodo RPC: {}", e);
            }
        }
    }

    fn prompt_password(prompt: &str) -> String {
        use std::io::{self, Write};
        print!("{}", prompt);
        let _ = io::stdout().flush();
        let mut input = String::new();
        let _ = io::stdin().read_line(&mut input);
        input.trim().to_string()
    }

    fn parse_hash512(s: &str) -> Option<Hash512> {
        let clean = s.trim().trim_start_matches("0x");
        if clean.len() != 128 {
            return None;
        }
        let mut bytes = [0u8; 64];
        for i in 0..64 {
            let chunk = &clean[i * 2..i * 2 + 2];
            bytes[i] = u8::from_str_radix(chunk, 16).ok()?;
        }
        Some(Hash512::from_bytes(bytes))
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    fn parse_utxos_from_json(json: &str) -> Vec<(OutPoint, Amount)> {
        let mut results = Vec::new();
        let mut remaining = json;

        while let Some(start) = remaining.find("{\"tx_id\":\"") {
            remaining = &remaining[start + 10..];
            let end_id = match remaining.find('"') {
                Some(p) => p,
                None => break,
            };
            let tx_id_str = &remaining[..end_id];
            remaining = &remaining[end_id..];

            let tx_id = match Self::parse_hash512(tx_id_str) {
                Some(h) => h,
                None => continue,
            };

            let idx_pos = match remaining.find("\"index\":") {
                Some(p) => p + 8,
                None => break,
            };
            remaining = &remaining[idx_pos..];
            let idx_end = remaining.find(',').unwrap_or(remaining.len());
            let index: u32 = remaining[..idx_end].trim().parse().unwrap_or(0);
            remaining = &remaining[idx_end..];

            let amt_pos = match remaining.find("\"amount\":") {
                Some(p) => p + 9,
                None => break,
            };
            remaining = &remaining[amt_pos..];
            let amt_end = remaining.find('}').unwrap_or(remaining.len());
            let amount_u64: u64 = remaining[..amt_end].trim().parse().unwrap_or(0);
            remaining = &remaining[amt_end..];

            results.push((OutPoint::new(tx_id, index), Amount::from_atomic(amount_u64)));
        }

        results
    }
}
