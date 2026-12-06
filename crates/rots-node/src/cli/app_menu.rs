//! Centro de Control interactivo 1-Clic para ROTS Network (sin necesidad de memorizar comandos).

use std::io::{self, IsTerminal, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rots_crypto_hash::{hash512, Hash512};
use rots_storage::StorageCodec;
use rots_types::Amount;
use rots_wallet::WalletStore;

use crate::cluster::{ClusterKeyManager, ClusterNodeConfig, ConfigLoader};

use super::{CurveCmd, SimpleRpcClient, StartCmd, WalletCmd, WalletSendCmd, WalletTxBuilder};

const DEFAULT_WALLET_PATH: &str = "./wallet.rots";
const DEFAULT_RPC_ADDR: &str = "127.0.0.1:8545";

/// Menú interactivo principal cuando se abre `rots-node.exe` sin argumentos.
pub struct AppMenu;

impl AppMenu {
    /// Ejecuta el bucle interactivo del Centro de Control ROTS.
    pub fn run() {
        // Si se lanzó sin terminal interactiva (ej. servicio/pipe), arrancar directamente el nodo 1-Clic.
        if !io::stdin().is_terminal() {
            StartCmd::execute(None, None, false);
            return;
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("Error al iniciar runtime asíncrono");

        loop {
            Self::print_header();
            let choice = Self::prompt("  Elige una opción [0-9]: ");
            println!();

            match choice.trim() {
                "1" => Self::action_wallet_menu(),
                "2" => Self::action_configure_reward_address(),
                "3" => rt.block_on(Self::action_staking()),
                "4" => Self::action_start_node(),
                "5" => rt.block_on(Self::action_balance_and_network()),
                "6" => rt.block_on(Self::action_send_rots()),
                "7" => rt.block_on(Self::action_all_balances()),
                "8" => {
                    CurveCmd::execute();
                    Self::pause();
                }
                "9" => {
                    Self::print_quick_guide();
                    Self::pause();
                }
                "0" | "q" | "Q" | "salir" => {
                    println!("  ¡Hasta pronto!");
                    break;
                }
                _ => {
                    println!("  [!] Opción no válida. Escribe un número del 0 al 9 y presiona ENTER.");
                    Self::pause();
                }
            }
        }
    }

    fn print_header() {
        let rpc_online = Self::is_rpc_online();
        let wallet_info = Self::detect_default_wallet_address();
        let conf_exists = Path::new("./rots.conf").exists();

        println!("\n================================================================================");
        println!("                    ROTS NETWORK — CENTRO DE CONTROL (1-CLIC)");
        println!("================================================================================");
        println!(
            "  • Nodo local (RPC):  {}",
            if rpc_online {
                "ACTIVO (http://127.0.0.1:8545)"
            } else {
                "APAGADO (usa opción 4 para encender)"
            }
        );
        match wallet_info {
            Some(addr) => println!("  • Tu Billetera:      {} ({}...)", DEFAULT_WALLET_PATH, &addr[..24]),
            None => println!("  • Tu Billetera:      No creada aún (usa opción 1)"),
        }
        println!(
            "  • Configuración:     {}",
            if conf_exists {
                "./rots.conf detectado"
            } else {
                "Modo automático Tor .onion + Cloudflare"
            }
        );
        println!("--------------------------------------------------------------------------------");
        println!("  1. Crear Billetera (o Restaurar / Ver mi dirección)");
        println!("  2. Configurar dónde van las recompensas de minado (reward_address)");
        println!("  3. Staking (Convertirse en Validador con 1 ROTS)");
        println!("  4. Iniciar Nodo (Modo 1-Clic Tor .onion + Cloudflare)");
        println!("  5. Ver Mi Saldo y Estado de la Blockchain");
        println!("  6. Enviar ROTS a otra dirección");
        println!("  7. Ver Todos los Saldos de la Blockchain");
        println!("  8. Ver Curva Monetaria (2026-2050)");
        println!("  9. Guía Rápida (¿Cómo funciona todo?)");
        println!("  0. Salir");
        println!("================================================================================");
    }

    fn action_start_node() {
        if Self::is_rpc_online() {
            println!("  [i] Ya hay un nodo ROTS activo escuchando en {}.", DEFAULT_RPC_ADDR);
            Self::pause();
            return;
        }

        println!("  ¿Cómo quieres iniciar el nodo?");
        println!("    1. En una ventana nueva (RECOMENDADO: deja este menú libre para usar billetera)");
        println!("    2. En esta misma ventana (ver logs en vivo aquí)");
        println!("    0. Volver");
        let mode = Self::prompt("  Elige [1/2/0]: ");

        match mode.trim() {
            "1" => Self::spawn_node_in_new_window(),
            "2" => StartCmd::execute(None, None, true),
            _ => {}
        }
    }

    fn spawn_node_in_new_window() {
        let Ok(exe) = std::env::current_exe() else {
            println!("  [!] No se pudo localizar el ejecutable actual. Iniciando en esta ventana...");
            StartCmd::execute(None, None, true);
            return;
        };

        let key_path = if Path::new("./rots.conf").exists() {
            ConfigLoader::load_from_file(Path::new("./rots.conf"))
                .map(|c| c.key_path)
                .unwrap_or_else(|_| PathBuf::from("./validator.key"))
        } else {
            PathBuf::from("./validator.key")
        };

        let mut pass_for_child: Option<String> = std::env::var("ROTS_KEY_PASSPHRASE").ok();
        if pass_for_child.is_none() {
            if !key_path.exists() {
                println!("  Primera ejecución: puedes proteger tu clave de nodo con una contraseña.");
                let p1 = Self::prompt("  Nueva contraseña [ENTER = sin cifrar]: ");
                if !p1.is_empty() {
                    let p2 = Self::prompt("  Confirma la contraseña: ");
                    if p1 != p2 {
                        println!("  [!] Las contraseñas no coinciden.");
                        Self::pause();
                        return;
                    }
                    pass_for_child = Some(p1);
                }
            } else if ClusterKeyManager::is_encrypted_file(&key_path) {
                let p = Self::prompt("  Ingresa la contraseña de tu nodo (validator.key): ");
                if !p.is_empty() {
                    pass_for_child = Some(p);
                }
            }
        }

        let mut cmd = if cfg!(windows) {
            let mut c = std::process::Command::new("cmd");
            c.args(["/C", "start", "ROTS Nodo", &exe.to_string_lossy(), "start"]);
            c
        } else {
            let mut c = std::process::Command::new(&exe);
            c.arg("start");
            c
        };

        if let Some(ref pw) = pass_for_child {
            cmd.env("ROTS_KEY_PASSPHRASE", pw);
        }

        match cmd.spawn() {
            Ok(_) => {
                println!("  ★ Nodo ROTS iniciado en segundo plano / ventana nueva.");
                println!("    Espera unos segundos a que abra Tor y podrás consultar saldos o enviar ROTS desde aquí.");
            }
            Err(e) => {
                println!("  [!] No se pudo abrir ventana nueva ({}). Iniciando aquí...", e);
                StartCmd::execute(None, None, true);
                return;
            }
        }
        Self::pause();
    }

    fn action_wallet_menu() {
        println!("  --- GESTIÓN DE BILLETERA ---");
        println!("    1. Crear una billetera nueva ({})", DEFAULT_WALLET_PATH);
        println!("    2. Restaurar billetera desde frase de 33 palabras");
        println!("    3. Ver dirección y detalles de mi billetera");
        println!("    0. Volver");
        let sub = Self::prompt("  Elige [1/2/3/0]: ");

        match sub.trim() {
            "1" => {
                let path = Self::ask_wallet_path();
                WalletCmd::execute("create", &path, "hybrid", None);
                Self::pause();
            }
            "2" => {
                let path = Self::ask_wallet_path();
                WalletCmd::execute("restore", &path, "hybrid", None);
                Self::pause();
            }
            "3" => {
                let path = Self::ask_wallet_path();
                if let Ok(ks) = WalletStore::load(Path::new(&path)) {
                    println!("  • Archivo:   {}", path);
                    println!("  • Dirección: {}", ks.address());
                    let ver = Self::prompt("  ¿Quieres desbloquearla con contraseña para verificar estado? [s/N]: ");
                    if ver.trim().eq_ignore_ascii_case("s") {
                        WalletCmd::execute("show", &path, "hybrid", None);
                    }
                } else {
                    println!("  [!] No se encontró billetera en {}.", path);
                }
                Self::pause();
            }
            _ => {}
        }
    }

    async fn action_balance_and_network() {
        if !Self::is_rpc_online() {
            println!("  [!] Tu nodo local no está corriendo en {}.", DEFAULT_RPC_ADDR);
            println!("      Usa primero la opción 4 para encender el nodo.");
            Self::pause();
            return;
        }

        if let Ok(raw_net) = SimpleRpcClient::call_rpc(DEFAULT_RPC_ADDR, "rots_getNetworkInfo", "[]").await {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw_net) {
                let r = &v["result"];
                println!("  --- ESTADO DE LA RED ---");
                println!("  • Red:            {}", r["chain_id"].as_str().unwrap_or("rots-mainnet-1"));
                println!("  • Bloque actual:  #{}", r["block_height"].as_u64().unwrap_or(0));
                println!("  • Época actual:   #{}", r["epoch"].as_u64().unwrap_or(0));
                println!("  • Validadores:    {}", r["committee_size"].as_u64().unwrap_or(0));
                println!("  • Mempool (TXs):  {}", r["mempool_size"].as_u64().unwrap_or(0));
            }
        }

        println!();
        let default_addr = Self::detect_default_wallet_address();
        let addr_to_check = match default_addr {
            Some(ref a) => {
                println!("  Tu dirección actual: {}", a);
                let custom = Self::prompt("  Presiona ENTER para ver su saldo (o pega otra dirección): ");
                if custom.trim().is_empty() {
                    a.clone()
                } else {
                    custom.trim().to_string()
                }
            }
            None => Self::prompt("  Pega la dirección ROTS (128 hex) a consultar: "),
        };

        if addr_to_check.is_empty() {
            Self::pause();
            return;
        }

        let params = format!("[\"{}\"]", addr_to_check);
        match SimpleRpcClient::call_rpc(DEFAULT_RPC_ADDR, "rots_getBalance", &params).await {
            Ok(raw) => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(formatted) = v["result"]["formatted"].as_str() {
                        println!("  ★ Saldo disponible: {} ROTS", formatted);
                    } else {
                        println!("  Respuesta RPC: {}", raw);
                    }
                } else {
                    println!("  Respuesta RPC: {}", raw);
                }
            }
            Err(e) => println!("  [!] Error consultando saldo: {}", e),
        }

        Self::pause();
    }

    async fn action_send_rots() {
        if !Self::is_rpc_online() {
            println!("  [!] Tu nodo local no está corriendo en {}.", DEFAULT_RPC_ADDR);
            println!("      Usa primero la opción 4 para encender el nodo.");
            Self::pause();
            return;
        }

        let path = Self::ask_wallet_path();
        if !WalletStore::exists(Path::new(&path)) {
            println!("  [!] No existe billetera en {}. Crea una con la opción 1.", path);
            Self::pause();
            return;
        }

        let recipient = Self::prompt("  Dirección ROTS de destino (128 hex): ");
        if recipient.trim().is_empty() {
            println!("  Operación cancelada.");
            Self::pause();
            return;
        }

        let amount = Self::prompt("  Cantidad a enviar en ROTS (ej. 10.5): ");
        if amount.trim().is_empty() {
            println!("  Operación cancelada.");
            Self::pause();
            return;
        }

        WalletSendCmd::execute(
            Path::new(&path),
            recipient.trim(),
            amount.trim(),
            None,
            Some(DEFAULT_RPC_ADDR.to_string()),
        )
        .await;
        Self::pause();
    }

    async fn action_staking() {
        if !Self::is_rpc_online() {
            println!("  [!] Tu nodo local no está corriendo en {}.", DEFAULT_RPC_ADDR);
            println!("      Usa primero la opción 4 para encender el nodo.");
            Self::pause();
            return;
        }

        let reserve_addr_hash = rots_staking::staking_reserve_address();
        let reserve_addr = reserve_addr_hash.to_hex();
        let blocks_per_epoch = rots_staking::EpochSchedule::default().blocks_per_epoch;
        println!("  --- STAKING Y VALIDACIÓN DESCENTRALIZADA ---");
        println!("  • Mínimo para ser Validador:  1 ROTS");
        println!("  • Rotación de comité:         Cada {} bloques", blocks_per_epoch);
        println!("  • Dirección de reserva stake: {}", reserve_addr);

        let mut next_epoch_block = blocks_per_epoch;
        if let Ok(raw) = SimpleRpcClient::call_rpc(DEFAULT_RPC_ADDR, "rots_getNetworkInfo", "[]").await {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                let r = &v["result"];
                let height = r["block_height"].as_u64().unwrap_or(0);
                let epoch = r["epoch"].as_u64().unwrap_or(0);
                let committee = r["committee_size"].as_u64().unwrap_or(0);
                next_epoch_block = ((height / blocks_per_epoch) + 1) * blocks_per_epoch;
                println!(
                    "  • Bloque actual: #{} | Época #{} | Validadores activos: {} | Próximo cambio: #{}",
                    height, epoch, committee, next_epoch_block
                );
            }
        }
        println!();

        let confirm = Self::prompt("  ¿Quieres hacer staking para que ESTE nodo entre como Validador? [s/N]: ");
        if !confirm.trim().eq_ignore_ascii_case("s") {
            return;
        }

        // 1. Cargar la clave del nodo (`validator.key`) que votará en el consenso BFT
        let key_path = if Path::new("./rots.conf").exists() {
            ConfigLoader::load_from_file(Path::new("./rots.conf"))
                .map(|c| c.key_path)
                .unwrap_or_else(|_| PathBuf::from("./validator.key"))
        } else {
            PathBuf::from("./validator.key")
        };

        if ClusterKeyManager::is_encrypted_file(&key_path) && std::env::var("ROTS_KEY_PASSPHRASE").is_err() {
            let pass = Self::prompt("  Ingresa la contraseña de tu nodo (validator.key): ");
            if !pass.is_empty() {
                std::env::set_var("ROTS_KEY_PASSPHRASE", &pass);
            }
        }

        let val_kp = match ClusterKeyManager::get_or_create(&key_path) {
            Ok(kp) => kp,
            Err(e) => {
                println!("  [!] No se pudo abrir {}: {}", key_path.display(), e);
                Self::pause();
                return;
            }
        };
        let val_id = hash512(val_kp.public_key().as_bytes());
        let val_id_hex = val_id.to_hex();
        println!("  • ID Validador de este nodo: {}", val_id_hex);

        let amount_str = Self::prompt("  Cantidad de ROTS a depositar (mínimo 1): ");
        let Ok(stake_amount) = amount_str.trim().parse::<Amount>() else {
            println!("  [!] Monto inválido.");
            Self::pause();
            return;
        };
        if stake_amount < rots_staking::MINIMUM_VALIDATOR_STAKE {
            println!("  [!] El monto mínimo para ser Validador es 1 ROTS.");
            Self::pause();
            return;
        }

        let fee = WalletTxBuilder::DEFAULT_TX_FEE;
        let needed_in_val = stake_amount
            .checked_add(fee)
            .unwrap_or(stake_amount);

        // 2. Verificar si `validator.key` ya tiene saldo UTXO suficiente; si no, fondearlo desde `wallet.rots`
        let mut val_utxos = Self::fetch_utxos(&val_id_hex).await;
        let val_balance: u128 = val_utxos.iter().map(|(_, a)| a.as_atomic()).sum();

        if val_balance < needed_in_val.as_atomic() {
            let path = Self::ask_wallet_path();
            if !WalletStore::exists(Path::new(&path)) {
                println!("  [!] No existe billetera en {}. Crea una con la opción 1.", path);
                Self::pause();
                return;
            }
            let fund_amount = needed_in_val
                .checked_add(fee)
                .unwrap_or(needed_in_val);
            println!(
                "\n  >> Paso 1/2: Transfiriendo {} ROTS desde tu billetera hacia la identidad del nodo...",
                fund_amount
            );
            WalletSendCmd::execute(
                Path::new(&path),
                &val_id_hex,
                &fund_amount.to_string(),
                None,
                Some(DEFAULT_RPC_ADDR.to_string()),
            )
            .await;

            println!("  >> Esperando confirmación en bloque (hasta 24 segundos)...");
            for _ in 0..12 {
                tokio::time::sleep(Duration::from_secs(2)).await;
                val_utxos = Self::fetch_utxos(&val_id_hex).await;
                let cur: u128 = val_utxos.iter().map(|(_, a)| a.as_atomic()).sum();
                if cur >= needed_in_val.as_atomic() {
                    break;
                }
            }
        }

        let final_val_balance: u128 = val_utxos.iter().map(|(_, a)| a.as_atomic()).sum();
        if final_val_balance < needed_in_val.as_atomic() {
            println!("  [!] El fondeo aún no se confirmó en bloque. Vuelve a intentar la opción 3 en unos segundos.");
            Self::pause();
            return;
        }

        // 3. Firmar el depósito de Staking directamente con `validator.key`
        println!("  >> Paso 2/2: Registrando depósito de Staking con la clave del nodo...");
        let stake_tx = match WalletTxBuilder::build_and_sign_with_mldsa(
            &val_kp,
            &val_utxos,
            reserve_addr_hash,
            stake_amount,
            fee,
        ) {
            Ok(tx) => tx,
            Err(e) => {
                println!("  [!] Error construyendo transacción de staking: {}", e);
                Self::pause();
                return;
            }
        };

        let tx_id = stake_tx.tx_id();
        let raw_hex = Self::hex_encode(&StorageCodec::encode_transaction(&stake_tx));
        let send_params = format!("[\"{}\"]", raw_hex);
        match SimpleRpcClient::call_rpc(DEFAULT_RPC_ADDR, "rots_sendRawTransaction", &send_params).await {
            Ok(res) if res.contains(&tx_id.to_string()) || res.contains("\"result\"") => {
                println!("  ★ ¡Depósito de Staking enviado con éxito!");
                println!("    • TxID: {}", tx_id);
                println!("    • Candidato registrado: {}", val_id_hex);
                println!(
                    "    • Tu nodo pasará automáticamente a Validador Activo en el bloque #{}",
                    next_epoch_block
                );
            }
            Ok(err_res) => println!("  [!] Respuesta del nodo RPC: {}", err_res),
            Err(e) => println!("  [!] Error enviando staking: {}", e),
        }
        Self::pause();
    }

    async fn action_all_balances() {
        if !Self::is_rpc_online() {
            println!("  [!] Tu nodo local no está corriendo en {}.", DEFAULT_RPC_ADDR);
            println!("      Usa primero la opción 4 para encender el nodo.");
            Self::pause();
            return;
        }

        match SimpleRpcClient::call_rpc(DEFAULT_RPC_ADDR, "rots_getAllBalances", "[]").await {
            Ok(raw) => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                    let total = v["result"]["total_wallets"].as_u64().unwrap_or(0);
                    println!("  --- TODOS LOS SALDOS DE LA BLOCKCHAIN ({} billeteras con saldo) ---", total);
                    if let Some(wallets) = v["result"]["wallets"].as_array() {
                        if wallets.is_empty() {
                            println!("  (Aún no hay saldos minados en la cadena)");
                        } else {
                            for (idx, w) in wallets.iter().enumerate() {
                                let addr = w["address"].as_str().unwrap_or("");
                                let fmt = w["formatted"].as_str().unwrap_or("0");
                                println!("  {:>3}. {}  =>  {} ROTS", idx + 1, addr, fmt);
                            }
                        }
                    } else {
                        println!("  Respuesta RPC: {}", raw);
                    }
                } else {
                    println!("  Respuesta RPC: {}", raw);
                }
            }
            Err(e) => println!("  [!] Error consultando saldos: {}", e),
        }
        Self::pause();
    }

    async fn fetch_utxos(addr_hex: &str) -> Vec<(rots_tx::OutPoint, Amount)> {
        let params = format!("[\"{}\"]", addr_hex);
        match SimpleRpcClient::call_rpc(DEFAULT_RPC_ADDR, "rots_getUtxos", &params).await {
            Ok(raw) => WalletSendCmd::parse_utxos_from_json(&raw),
            Err(_) => Vec::new(),
        }
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    fn action_configure_reward_address() {
        println!("  --- CONFIGURAR DIRECCIÓN DE RECOMPENSAS (reward_address) ---");
        let default_addr = Self::detect_default_wallet_address();
        let target_addr = match default_addr {
            Some(ref a) => {
                println!("  Se detectó tu billetera {} con dirección:\n    {}", DEFAULT_WALLET_PATH, a);
                let input = Self::prompt("  Presiona ENTER para usar esa dirección (o pega otra): ");
                if input.trim().is_empty() {
                    a.clone()
                } else {
                    input.trim().to_string()
                }
            }
            None => Self::prompt("  Pega la dirección ROTS (128 hex) donde quieres cobrar: "),
        };

        let parsed = match Hash512::parse_address(target_addr.trim()) {
            Ok(a) if !a.is_zero() => a,
            _ => {
                println!("  [!] Dirección inválida. Debe tener 128 caracteres hexadecimales.");
                Self::pause();
                return;
            }
        };

        let conf_path = Path::new("./rots.conf");
        let mut config = if conf_path.exists() {
            match ConfigLoader::load_from_file(conf_path) {
                Ok(c) => c,
                Err(e) => {
                    println!("  [!] Error leyendo ./rots.conf: {}", e);
                    Self::pause();
                    return;
                }
            }
        } else {
            ClusterNodeConfig::one_click_tor_cloudflare()
        };

        config.reward_address = Some(parsed);
        match ConfigLoader::save_to_file(conf_path, &config) {
            Ok(()) => {
                println!("  ★ Guardado en ./rots.conf: reward_address = {}", parsed);
                println!("    (Si tu nodo ya estaba encendido, reinícialo para aplicar el cambio).");
            }
            Err(e) => println!("  [!] Error guardando ./rots.conf: {}", e),
        }
        Self::pause();
    }

    fn print_quick_guide() {
        println!("  --- GUÍA RÁPIDA DE ROTS ---");
        println!("  1. Crea tu billetera con la Opción 1 y anota tus 33 palabras secretas.");
        println!("  2. Configura tu billetera en la Opción 2 (reward_address) para cobrar recompensas.");
        println!("  3. Cuando tengas al menos 1 ROTS, usa la Opción 3 (Staking) y espera el cambio");
        println!("     de época (cada 100 bloques) para entrar al comité y proponer bloques.");
        println!("  4. Inicia tu nodo con la Opción 4 (en ventana nueva). Se conecta solo por Tor.");
        println!("  5. Consulta tu saldo (Opción 5), envía ROTS (Opción 6) o ve todos los saldos (7).");
    }

    fn ask_wallet_path() -> String {
        let input = Self::prompt(&format!("  Archivo de billetera [ENTER = {}]: ", DEFAULT_WALLET_PATH));
        if input.trim().is_empty() {
            DEFAULT_WALLET_PATH.to_string()
        } else {
            input.trim().to_string()
        }
    }

    fn detect_default_wallet_address() -> Option<String> {
        let path = Path::new(DEFAULT_WALLET_PATH);
        WalletStore::load(path).ok().map(|ks| ks.address().to_string())
    }

    fn is_rpc_online() -> bool {
        let Ok(addr) = DEFAULT_RPC_ADDR.parse::<SocketAddr>() else {
            return false;
        };
        std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
    }

    fn prompt(msg: &str) -> String {
        print!("{}", msg);
        let _ = io::stdout().flush();
        let mut buf = String::new();
        let _ = io::stdin().read_line(&mut buf);
        buf.trim_end_matches(&['\r', '\n'][..]).to_string()
    }

    fn pause() {
        println!();
        let _ = Self::prompt("  Presiona ENTER para volver al menú...");
    }
}
