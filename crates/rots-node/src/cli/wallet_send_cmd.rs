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

        // C-10 / R2-M12 / ALTA-08: Lock exclusivo del kernel sobre `<wallet_full_name>.lock`.
        // Jamás hacer `remove_file` en Drop para impedir TOCTOU sobre inodos (Unix) o SHARING_VIOLATION (Windows);
        // el kernel libera el lock atómicamente al cerrarse `_file`.
        let lock_path = std::path::PathBuf::from(format!("{}.lock", wallet_path.display()));
        let _wallet_lock_file = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
        {
            Ok(f) => f,
            Err(e) => {
                println!(
                    "Error: No se pudo abrir archivo de bloqueo para {}: {}",
                    wallet_path.display(),
                    e
                );
                return;
            }
        };
        if let Err(e) = _wallet_lock_file.try_lock() {
            println!(
                "Error: La billetera {} está bloqueada por otro proceso activo ({}).",
                wallet_path.display(),
                e
            );
            return;
        }

        let mut keystore = match WalletStore::load(wallet_path) {
            Ok(k) => k,
            Err(e) => {
                println!("Error al leer billetera {}: {}", wallet_path.display(), e);
                return;
            }
        };

        let password = zeroize::Zeroizing::new(match password_opt {
            Some(p) => p,
            None => Self::prompt_password("Ingresa la contraseña para autorizar el envío: "),
        });

        let mut unlocked = match keystore.unlock(&password) {
            Ok(w) => w,
            Err(_) => {
                println!("Error: Contraseña incorrecta. Operación cancelada.");
                return;
            }
        };

        // Parsear dirección destinatario
        let recipient_address = match Self::parse_hash512(recipient_hex) {
            Some(a) if !a.is_zero() => a,
            Some(_) => {
                println!("Error: La dirección del destinatario no puede ser nula (0x00..00)");
                return;
            }
            None => {
                println!("Error: La dirección del destinatario no es un Hash512 válido (debe tener 128 caracteres hexadecimales)");
                return;
            }
        };

        // Parsear monto canónico con 18 decimales
        let send_amount: Amount = match amount_tokens_str.parse::<Amount>() {
            Ok(amt) if !amt.is_zero() => amt,
            _ => {
                println!("Error: Monto inválido '{}'", amount_tokens_str);
                return;
            }
        };

        let rpc_target = rpc_url_opt
            .as_deref()
            .unwrap_or("127.0.0.1:8545");

        println!("  • Remitente:         {}", unlocked.address());
        println!("  • Destinatario:      {}", recipient_address);
        println!("  • Monto:             {} ROTS ({} Allianz)", send_amount, send_amount.as_allianz());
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
        // Consultar active_shards para firmar en el dominio del shard propietario del remitente
        let active_shards = match SimpleRpcClient::call_rpc(rpc_target, "rots_getNetworkInfo", "[]").await {
            Ok(info) => Self::parse_active_shards_from_json(&info).unwrap_or(1),
            Err(_) => 1,
        };
        let shard_id = rots_utxo::shard_of_address(&unlocked.address(), active_shards).as_u16();
        println!(
            ">> Construyendo y firmando transacción con {} (shard {}, active_shards={})...",
            unlocked.scheme().name(),
            shard_id,
            active_shards
        );

        let tx = match WalletTxBuilder::build_and_sign_for_shard_persisted(
            &mut unlocked,
            &utxos,
            recipient_address,
            send_amount,
            fee,
            shard_id,
            |new_sk| keystore.update_secret_key_and_save(wallet_path, new_sk, &password),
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
        let mut input = zeroize::Zeroizing::new(String::new());
        let _ = io::stdin().read_line(&mut input);
        let trimmed_len = input.trim_end_matches(&['\r', '\n'][..]).len();
        input.truncate(trimmed_len);
        input.trim().to_string()
    }

    fn parse_hash512(s: &str) -> Option<Hash512> {
        Hash512::parse_address(s).ok()
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    pub(crate) fn parse_utxos_from_json(json: &str) -> Vec<(OutPoint, Amount)> {
        let mut results = Vec::new();
        let Ok(root) = serde_json::from_str::<serde_json::Value>(json) else {
            return results;
        };
        let Some(items) = root.get("result").and_then(|v| v.as_array()) else {
            return results;
        };

        for item in items {
            let Some(tx_id_str) = item.get("tx_id").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(tx_id) = Self::parse_hash512(tx_id_str) else {
                continue;
            };
            let Some(index_u64) = item.get("index").and_then(|v| v.as_u64()) else {
                continue;
            };
            let Ok(index) = u32::try_from(index_u64) else {
                continue;
            };

            // Priorizar amount_str (precisión exacta de 128 bits sin truncado f64)
            let amount_u128 = item
                .get("amount_str")
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<u128>().ok())
                .or_else(|| {
                    item.get("amount")
                        .and_then(|v| v.as_u64())
                        .map(|n| n as u128)
                })
                .or_else(|| {
                    // Fallback para nodos antiguos cuando amount > u64::MAX en JSON numérico
                    Self::extract_raw_amount_for_outpoint(json, tx_id_str, index)
                });

            if let Some(amt) = amount_u128 {
                results.push((OutPoint::new(tx_id, index), Amount::from_allianz(amt)));
            }
        }

        results
    }

    fn parse_active_shards_from_json(json: &str) -> Option<u16> {
        let parsed: serde_json::Value = serde_json::from_str(json).ok()?;
        let val = parsed.get("result")?.get("active_shards")?.as_u64()?;
        u16::try_from(val).ok().filter(|&s| s >= 1 && s.is_power_of_two())
    }

    fn extract_raw_amount_for_outpoint(json: &str, tx_id_hex: &str, index: u32) -> Option<u128> {
        let needle = format!("\"tx_id\":\"{}\",\"index\":{},\"amount\":", tx_id_hex, index);
        let pos = json.find(&needle)?;
        let rest = &json[pos + needle.len()..];
        let digits: String = rest
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        digits.parse::<u128>().ok()
    }
}
