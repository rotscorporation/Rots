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

/// Idioma de la interfaz interactiva.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lang {
    Es,
    En,
}

impl Lang {
    #[inline]
    fn t<'a>(self, es: &'a str, en: &'a str) -> &'a str {
        match self {
            Lang::Es => es,
            Lang::En => en,
        }
    }
}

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

        let lang = Self::select_language();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("Error al iniciar runtime asíncrono");

        loop {
            Self::print_header(lang);
            let choice = Self::prompt(lang.t("  Elige una opción [0-9]: ", "  Choose an option [0-9]: "));
            println!();

            match choice.trim() {
                "1" => Self::action_wallet_menu(lang),
                "2" => Self::action_configure_reward_address(lang),
                "3" => rt.block_on(Self::action_staking(lang)),
                "4" => Self::action_start_node(lang),
                "5" => rt.block_on(Self::action_balance_and_network(lang)),
                "6" => rt.block_on(Self::action_send_rots(lang)),
                "7" => rt.block_on(Self::action_all_balances(lang)),
                "8" => {
                    CurveCmd::execute();
                    Self::pause(lang);
                }
                "9" => {
                    Self::print_quick_guide(lang);
                    Self::pause(lang);
                }
                "0" | "q" | "Q" | "salir" | "exit" => {
                    println!("{}", lang.t("  ¡Hasta pronto!", "  Goodbye!"));
                    break;
                }
                _ => {
                    println!(
                        "{}",
                        lang.t(
                            "  [!] Opción no válida. Escribe un número del 0 al 9 y presiona ENTER.",
                            "  [!] Invalid option. Enter a number from 0 to 9 and press ENTER."
                        )
                    );
                    Self::pause(lang);
                }
            }
        }
    }

    fn select_language() -> Lang {
        println!("\n================================================================================");
        println!("                     ROTS NETWORK — LANGUAGE / IDIOMA");
        println!("================================================================================");
        println!("  1. Español");
        println!("  2. English");
        println!("--------------------------------------------------------------------------------");
        loop {
            let input = Self::prompt("  Select / Elige [1-2] (ENTER = Español): ");
            match input.trim() {
                "" | "1" | "es" | "ES" => return Lang::Es,
                "2" | "en" | "EN" => return Lang::En,
                _ => println!("  [!] Please enter 1 (Español) or 2 (English)."),
            }
        }
    }

    fn print_header(lang: Lang) {
        let rpc_online = Self::is_rpc_online();
        let wallet_info = Self::detect_default_wallet_address();
        let conf_exists = Path::new("./rots.conf").exists();

        println!("\n================================================================================");
        println!(
            "{}",
            lang.t(
                "                    ROTS NETWORK — CENTRO DE CONTROL (1-CLIC)",
                "                     ROTS NETWORK — CONTROL CENTER (1-CLICK)"
            )
        );
        println!("================================================================================");
        println!(
            "{}{}",
            lang.t("  • Nodo local (RPC):  ", "  • Local Node (RPC):  "),
            if rpc_online {
                lang.t("ACTIVO (http://127.0.0.1:8545)", "ONLINE (http://127.0.0.1:8545)")
            } else {
                lang.t(
                    "APAGADO (usa opción 4 para encender)",
                    "OFFLINE (use option 4 to start)"
                )
            }
        );
        match wallet_info {
            Some(addr) => println!(
                "{}{} ({}...)",
                lang.t("  • Tu Billetera:      ", "  • Your Wallet:       "),
                DEFAULT_WALLET_PATH,
                &addr[..24]
            ),
            None => println!(
                "{}",
                lang.t(
                    "  • Tu Billetera:      No creada aún (usa opción 1)",
                    "  • Your Wallet:       Not created yet (use option 1)"
                )
            ),
        }
        println!(
            "{}{}",
            lang.t("  • Configuración:     ", "  • Configuration:     "),
            if conf_exists {
                lang.t("./rots.conf detectado", "./rots.conf detected")
            } else {
                lang.t(
                    "Modo automático Tor .onion + Cloudflare",
                    "Automatic Tor .onion + Cloudflare mode"
                )
            }
        );
        println!("--------------------------------------------------------------------------------");
        println!(
            "{}",
            lang.t(
                "  1. Crear Billetera (o Restaurar / Ver mi dirección)",
                "  1. Create Wallet (or Restore / Show my address)"
            )
        );
        println!(
            "{}",
            lang.t(
                "  2. Configurar dónde van las recompensas de minado (reward_address)",
                "  2. Set mining rewards destination (reward_address)"
            )
        );
        println!(
            "{}",
            lang.t(
                "  3. Staking (Convertirse en Validador con 1 ROTS)",
                "  3. Staking (Become a Validator with 1 ROTS)"
            )
        );
        println!(
            "{}",
            lang.t(
                "  4. Iniciar Nodo (Modo 1-Clic Tor .onion + Cloudflare)",
                "  4. Start Node (1-Click Tor .onion + Cloudflare)"
            )
        );
        println!(
            "{}",
            lang.t(
                "  5. Ver Mi Saldo y Estado de la Blockchain",
                "  5. View My Balance and Blockchain Status"
            )
        );
        println!(
            "{}",
            lang.t(
                "  6. Enviar ROTS a otra dirección",
                "  6. Send ROTS to another address"
            )
        );
        println!(
            "{}",
            lang.t(
                "  7. Ver Todos los Saldos de la Blockchain",
                "  7. View All Blockchain Wallet Balances"
            )
        );
        println!(
            "{}",
            lang.t(
                "  8. Ver Curva Monetaria (2026-2050)",
                "  8. View Monetary Curve (2026-2050)"
            )
        );
        println!(
            "{}",
            lang.t(
                "  9. Guía Rápida (¿Cómo funciona todo?)",
                "  9. Quick Guide (How does it work?)"
            )
        );
        println!("{}", lang.t("  0. Salir", "  0. Exit"));
        println!("================================================================================");
    }

    fn action_start_node(lang: Lang) {
        if Self::is_rpc_online() {
            println!(
                "{} {}.",
                lang.t(
                    "  [i] Ya hay un nodo ROTS activo escuchando en",
                    "  [i] A ROTS node is already active on"
                ),
                DEFAULT_RPC_ADDR
            );
            Self::pause(lang);
            return;
        }

        println!("{}", lang.t("  ¿Cómo quieres iniciar el nodo?", "  How do you want to start the node?"));
        println!(
            "{}",
            lang.t(
                "    1. En una ventana nueva (RECOMENDADO: deja este menú libre para usar billetera)",
                "    1. In a new window (RECOMMENDED: keeps this menu free for wallet operations)"
            )
        );
        println!(
            "{}",
            lang.t(
                "    2. En esta misma ventana (ver logs en vivo aquí)",
                "    2. In this same window (watch live logs here)"
            )
        );
        println!("{}", lang.t("    0. Volver", "    0. Back"));
        let mode = Self::prompt(lang.t("  Elige [1/2/0]: ", "  Choose [1/2/0]: "));

        match mode.trim() {
            "1" => Self::spawn_node_in_new_window(lang),
            "2" => StartCmd::execute(None, None, true),
            _ => {}
        }
    }

    fn spawn_node_in_new_window(lang: Lang) {
        let Ok(exe) = std::env::current_exe() else {
            println!(
                "{}",
                lang.t(
                    "  [!] No se pudo localizar el ejecutable actual. Iniciando en esta ventana...",
                    "  [!] Could not locate current executable. Starting in this window..."
                )
            );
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
                println!(
                    "{}",
                    lang.t(
                        "  Primera ejecución: puedes proteger tu clave de nodo con una contraseña.",
                        "  First run: you can protect your node key with a password."
                    )
                );
                let p1 = Self::prompt(lang.t(
                    "  Nueva contraseña [ENTER = sin cifrar]: ",
                    "  New password [ENTER = unencrypted]: "
                ));
                if !p1.is_empty() {
                    let p2 = Self::prompt(lang.t("  Confirma la contraseña: ", "  Confirm password: "));
                    if p1 != p2 {
                        println!(
                            "{}",
                            lang.t("  [!] Las contraseñas no coinciden.", "  [!] Passwords do not match.")
                        );
                        Self::pause(lang);
                        return;
                    }
                    pass_for_child = Some(p1);
                }
            } else if ClusterKeyManager::is_encrypted_file(&key_path) {
                let p = Self::prompt(lang.t(
                    "  Ingresa la contraseña de tu nodo (validator.key): ",
                    "  Enter your node password (validator.key): "
                ));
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
                println!(
                    "{}",
                    lang.t(
                        "  ★ Nodo ROTS iniciado en segundo plano / ventana nueva.",
                        "  ★ ROTS node started in background / new window."
                    )
                );
                println!(
                    "{}",
                    lang.t(
                        "    Espera unos segundos a que abra Tor y podrás consultar saldos o enviar ROTS desde aquí.",
                        "    Wait a few seconds for Tor to start, then you can check balances or send ROTS from here."
                    )
                );
            }
            Err(e) => {
                println!(
                    "{} ({}). {}",
                    lang.t("  [!] No se pudo abrir ventana nueva", "  [!] Could not open new window"),
                    e,
                    lang.t("Iniciando aquí...", "Starting here...")
                );
                StartCmd::execute(None, None, true);
                return;
            }
        }
        Self::pause(lang);
    }

    fn action_wallet_menu(lang: Lang) {
        println!("{}", lang.t("  --- GESTIÓN DE BILLETERA ---", "  --- WALLET MANAGEMENT ---"));
        println!(
            "{} ({})",
            lang.t("    1. Crear una billetera nueva", "    1. Create a new wallet"),
            DEFAULT_WALLET_PATH
        );
        println!(
            "{}",
            lang.t(
                "    2. Restaurar billetera desde frase de 33 palabras",
                "    2. Restore wallet from 33-word recovery phrase"
            )
        );
        println!(
            "{}",
            lang.t(
                "    3. Ver dirección y detalles de mi billetera",
                "    3. View my wallet address and details"
            )
        );
        println!("{}", lang.t("    0. Volver", "    0. Back"));
        let sub = Self::prompt(lang.t("  Elige [1/2/3/0]: ", "  Choose [1/2/3/0]: "));

        match sub.trim() {
            "1" => {
                let path = Self::ask_wallet_path(lang);
                let scheme = Self::ask_wallet_scheme(lang);
                WalletCmd::execute("create", &path, scheme, None);
                Self::pause(lang);
            }
            "2" => {
                let path = Self::ask_wallet_path(lang);
                let scheme = Self::ask_wallet_scheme(lang);
                WalletCmd::execute("restore", &path, scheme, None);
                Self::pause(lang);
            }
            "3" => {
                let path = Self::ask_wallet_path(lang);
                if let Ok(ks) = WalletStore::load(Path::new(&path)) {
                    println!("  • {}: {}", lang.t("Archivo", "File"), path);
                    println!("  • {}: {}", lang.t("Dirección", "Address"), ks.address());
                    let ver = Self::prompt(lang.t(
                        "  ¿Quieres desbloquearla con contraseña para verificar estado? [s/N]: ",
                        "  Unlock with password to verify status? [y/N]: "
                    ));
                    if ver.trim().eq_ignore_ascii_case("s") || ver.trim().eq_ignore_ascii_case("y") {
                        WalletCmd::execute("show", &path, "hybrid", None);
                    }
                } else {
                    println!(
                        "{} {}.",
                        lang.t("  [!] No se encontró billetera en", "  [!] No wallet found at"),
                        path
                    );
                }
                Self::pause(lang);
            }
            _ => {}
        }
    }

    fn ask_wallet_scheme(lang: Lang) -> &'static str {
        println!();
        println!(
            "{}",
            lang.t(
                "  Elige el perfil criptográfico post-cuántico:",
                "  Choose the post-quantum cryptographic profile:"
            )
        );
        println!(
            "{}",
            lang.t(
                "    1. hybrid : Bóveda / Máxima redundancia (ML-DSA-87 + Falcon-1024)",
                "    1. hybrid : Vault / Maximum redundancy (ML-DSA-87 + Falcon-1024)"
            )
        );
        println!(
            "{}",
            lang.t(
                "    2. falcon : Pagos rápidos sin estado (~3 KB/TX, 100 % NIST Nivel 5)",
                "    2. falcon : Fast stateless payments (~3 KB/TX, 100% NIST Level 5)"
            )
        );
        println!(
            "{}",
            lang.t(
                "    3. xmss   : Pagos agregables por STARK (~247 B/TX en bloque)",
                "    3. xmss   : STARK-aggregatable payments (~247 B/TX in block)"
            )
        );
        let choice = Self::prompt(lang.t("  Esquema [1/2/3, Enter=1]: ", "  Scheme [1/2/3, Enter=1]: "));
        match choice.trim().to_lowercase().as_str() {
            "2" | "falcon" => "falcon",
            "3" | "xmss" => "xmss",
            _ => "hybrid",
        }
    }

    async fn action_balance_and_network(lang: Lang) {
        if !Self::is_rpc_online() {
            println!(
                "{} {}.",
                lang.t("  [!] Tu nodo local no está corriendo en", "  [!] Your local node is not running on"),
                DEFAULT_RPC_ADDR
            );
            println!(
                "{}",
                lang.t(
                    "      Usa primero la opción 4 para encender el nodo.",
                    "      Use option 4 first to start the node."
                )
            );
            Self::pause(lang);
            return;
        }

        if let Ok(raw_net) = SimpleRpcClient::call_rpc(DEFAULT_RPC_ADDR, "rots_getNetworkInfo", "[]").await {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw_net) {
                let r = &v["result"];
                println!("{}", lang.t("  --- ESTADO DE LA RED ---", "  --- NETWORK STATUS ---"));
                println!(
                    "  • {}: {}",
                    lang.t("Red           ", "Network       "),
                    r["chain_id"].as_str().unwrap_or("rots-mainnet-1")
                );
                println!(
                    "  • {}: #{}",
                    lang.t("Bloque actual ", "Current block "),
                    r["block_height"].as_u64().unwrap_or(0)
                );
                println!(
                    "  • {}: #{}",
                    lang.t("Época actual  ", "Current epoch "),
                    r["epoch"].as_u64().unwrap_or(0)
                );
                println!(
                    "  • {}: {}",
                    lang.t("Validadores   ", "Validators    "),
                    r["committee_size"].as_u64().unwrap_or(0)
                );
                println!(
                    "  • {}: {}",
                    lang.t("Mempool (TXs) ", "Mempool (TXs) "),
                    r["mempool_size"].as_u64().unwrap_or(0)
                );
            }
        }

        println!();
        let default_addr = Self::detect_default_wallet_address();
        let addr_to_check = match default_addr {
            Some(ref a) => {
                println!("  {}: {}", lang.t("Tu dirección actual", "Your current address"), a);
                let custom = Self::prompt(lang.t(
                    "  Presiona ENTER para ver su saldo (o pega otra dirección): ",
                    "  Press ENTER to check its balance (or paste another address): "
                ));
                if custom.trim().is_empty() {
                    a.clone()
                } else {
                    custom.trim().to_string()
                }
            }
            None => Self::prompt(lang.t(
                "  Pega la dirección ROTS (128 hex) a consultar: ",
                "  Paste the ROTS address (128 hex) to check: "
            )),
        };

        if addr_to_check.is_empty() {
            Self::pause(lang);
            return;
        }

        let params = serde_json::to_string(&[&addr_to_check]).unwrap_or_else(|_| "[]".to_string());
        match SimpleRpcClient::call_rpc(DEFAULT_RPC_ADDR, "rots_getBalance", &params).await {
            Ok(raw) => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(formatted) = v["result"]["formatted"].as_str() {
                        println!(
                            "  ★ {}: {} ROTS",
                            lang.t("Saldo disponible", "Available balance"),
                            formatted
                        );
                    } else {
                        println!("  {}: {}", lang.t("Respuesta RPC", "RPC Response"), raw);
                    }
                } else {
                    println!("  {}: {}", lang.t("Respuesta RPC", "RPC Response"), raw);
                }
            }
            Err(e) => println!("  [!] {}: {}", lang.t("Error consultando saldo", "Error querying balance"), e),
        }

        Self::pause(lang);
    }

    async fn action_send_rots(lang: Lang) {
        if !Self::is_rpc_online() {
            println!(
                "{} {}.",
                lang.t("  [!] Tu nodo local no está corriendo en", "  [!] Your local node is not running on"),
                DEFAULT_RPC_ADDR
            );
            println!(
                "{}",
                lang.t(
                    "      Usa primero la opción 4 para encender el nodo.",
                    "      Use option 4 first to start the node."
                )
            );
            Self::pause(lang);
            return;
        }

        let path = Self::ask_wallet_path(lang);
        if !WalletStore::exists(Path::new(&path)) {
            println!(
                "{} {}. {}",
                lang.t("  [!] No existe billetera en", "  [!] No wallet found at"),
                path,
                lang.t("Crea una con la opción 1.", "Create one using option 1.")
            );
            Self::pause(lang);
            return;
        }

        let recipient = Self::prompt(lang.t(
            "  Dirección ROTS de destino (128 hex): ",
            "  Recipient ROTS address (128 hex): "
        ));
        if recipient.trim().is_empty() {
            println!("{}", lang.t("  Operación cancelada.", "  Operation cancelled."));
            Self::pause(lang);
            return;
        }

        let amount = Self::prompt(lang.t(
            "  Cantidad a enviar en ROTS (ej. 10.5): ",
            "  Amount to send in ROTS (e.g. 10.5): "
        ));
        if amount.trim().is_empty() {
            println!("{}", lang.t("  Operación cancelada.", "  Operation cancelled."));
            Self::pause(lang);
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
        Self::pause(lang);
    }

    async fn action_staking(lang: Lang) {
        if !Self::is_rpc_online() {
            println!(
                "{} {}.",
                lang.t("  [!] Tu nodo local no está corriendo en", "  [!] Your local node is not running on"),
                DEFAULT_RPC_ADDR
            );
            println!(
                "{}",
                lang.t(
                    "      Usa primero la opción 4 para encender el nodo.",
                    "      Use option 4 first to start the node."
                )
            );
            Self::pause(lang);
            return;
        }

        let reserve_addr_hash = rots_staking::staking_reserve_address();
        let reserve_addr = reserve_addr_hash.to_hex();
        let blocks_per_epoch = rots_staking::EpochSchedule::default().blocks_per_epoch;
        println!(
            "{}",
            lang.t(
                "  --- STAKING Y VALIDACIÓN DESCENTRALIZADA ---",
                "  --- STAKING & DECENTRALIZED VALIDATION ---"
            )
        );
        println!(
            "  • {}: 1 ROTS",
            lang.t("Mínimo para ser Validador ", "Minimum to be Validator   ")
        );
        println!(
            "  • {}: {} {}",
            lang.t("Rotación de comité        ", "Committee rotation        "),
            lang.t("Cada", "Every"),
            format!("{} {}", blocks_per_epoch, lang.t("bloques", "blocks"))
        );
        println!(
            "  • {}: {}",
            lang.t("Dirección de reserva stake", "Stake reserve address     "),
            reserve_addr
        );

        let mut next_epoch_block = blocks_per_epoch;
        if let Ok(raw) = SimpleRpcClient::call_rpc(DEFAULT_RPC_ADDR, "rots_getNetworkInfo", "[]").await {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                let r = &v["result"];
                let height = r["block_height"].as_u64().unwrap_or(0);
                let epoch = r["epoch"].as_u64().unwrap_or(0);
                let committee = r["committee_size"].as_u64().unwrap_or(0);
                next_epoch_block = ((height / blocks_per_epoch) + 1) * blocks_per_epoch;
                println!(
                    "  • {}: #{} | {}: #{} | {}: {} | {}: #{}",
                    lang.t("Bloque actual", "Current block"),
                    height,
                    lang.t("Época", "Epoch"),
                    epoch,
                    lang.t("Validadores activos", "Active validators"),
                    committee,
                    lang.t("Próximo cambio", "Next epoch change"),
                    next_epoch_block
                );
            }
        }
        println!();

        let confirm = Self::prompt(lang.t(
            "  ¿Quieres hacer staking para que ESTE nodo entre como Validador? [s/N]: ",
            "  Do you want to stake so THIS node joins as a Validator? [y/N]: "
        ));
        if !confirm.trim().eq_ignore_ascii_case("s") && !confirm.trim().eq_ignore_ascii_case("y") {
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
            let pass = Self::prompt(lang.t(
                "  Ingresa la contraseña de tu nodo (validator.key): ",
                "  Enter your node password (validator.key): "
            ));
            if !pass.is_empty() {
                std::env::set_var("ROTS_KEY_PASSPHRASE", &pass);
            }
        }

        let val_kp = match ClusterKeyManager::get_or_create(&key_path) {
            Ok(kp) => kp,
            Err(e) => {
                println!(
                    "  [!] {} {}: {}",
                    lang.t("No se pudo abrir", "Could not open"),
                    key_path.display(),
                    e
                );
                Self::pause(lang);
                return;
            }
        };
        let val_id = hash512(val_kp.public_key().as_bytes());
        let val_id_hex = val_id.to_hex();
        println!(
            "  • {}: {}",
            lang.t("ID Validador de este nodo", "Validator ID of this node"),
            val_id_hex
        );

        let amount_str = Self::prompt(lang.t(
            "  Cantidad de ROTS a depositar (mínimo 1): ",
            "  Amount of ROTS to stake (minimum 1): "
        ));
        let Ok(stake_amount) = amount_str.trim().parse::<Amount>() else {
            println!("{}", lang.t("  [!] Monto inválido.", "  [!] Invalid amount."));
            Self::pause(lang);
            return;
        };
        if stake_amount < rots_staking::MINIMUM_VALIDATOR_STAKE {
            println!(
                "{}",
                lang.t(
                    "  [!] El monto mínimo para ser Validador es 1 ROTS.",
                    "  [!] Minimum stake to become a Validator is 1 ROTS."
                )
            );
            Self::pause(lang);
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
            let path = Self::ask_wallet_path(lang);
            if !WalletStore::exists(Path::new(&path)) {
                println!(
                    "{} {}. {}",
                    lang.t("  [!] No existe billetera en", "  [!] No wallet found at"),
                    path,
                    lang.t("Crea una con la opción 1.", "Create one using option 1.")
                );
                Self::pause(lang);
                return;
            }
            let fund_amount = needed_in_val
                .checked_add(fee)
                .unwrap_or(needed_in_val);
            println!(
                "\n  >> {} {} ROTS {}...",
                lang.t("Paso 1/2: Transfiriendo", "Step 1/2: Transferring"),
                fund_amount,
                lang.t(
                    "desde tu billetera hacia la identidad del nodo",
                    "from your wallet to your node identity"
                )
            );
            WalletSendCmd::execute(
                Path::new(&path),
                &val_id_hex,
                &fund_amount.to_string(),
                None,
                Some(DEFAULT_RPC_ADDR.to_string()),
            )
            .await;

            println!(
                "{}",
                lang.t(
                    "  >> Esperando confirmación en bloque (hasta 24 segundos)...",
                    "  >> Waiting for block confirmation (up to 24 seconds)..."
                )
            );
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
            println!(
                "{}",
                lang.t(
                    "  [!] El fondeo aún no se confirmó en bloque. Vuelve a intentar la opción 3 en unos segundos.",
                    "  [!] Funding transaction is not confirmed yet. Retry option 3 in a few seconds."
                )
            );
            Self::pause(lang);
            return;
        }

        // 3. Firmar el depósito de Staking directamente con `validator.key`
        println!(
            "{}",
            lang.t(
                "  >> Paso 2/2: Registrando depósito de Staking con la clave del nodo...",
                "  >> Step 2/2: Submitting Staking deposit signed with node key..."
            )
        );
        let stake_tx = match WalletTxBuilder::build_and_sign_with_mldsa(
            &val_kp,
            &val_utxos,
            reserve_addr_hash,
            stake_amount,
            fee,
        ) {
            Ok(tx) => tx,
            Err(e) => {
                println!(
                    "  [!] {}: {}",
                    lang.t("Error construyendo transacción de staking", "Error building staking transaction"),
                    e
                );
                Self::pause(lang);
                return;
            }
        };

        let tx_id = stake_tx.tx_id();
        let raw_hex = Self::hex_encode(&StorageCodec::encode_transaction(&stake_tx));
        let send_params = format!("[\"{}\"]", raw_hex);
        match SimpleRpcClient::call_rpc(DEFAULT_RPC_ADDR, "rots_sendRawTransaction", &send_params).await {
            Ok(res) if res.contains(&tx_id.to_string()) || res.contains("\"result\"") => {
                println!(
                    "{}",
                    lang.t(
                        "  ★ ¡Depósito de Staking enviado con éxito!",
                        "  ★ Staking deposit submitted successfully!"
                    )
                );
                println!("    • TxID: {}", tx_id);
                println!(
                    "    • {}: {}",
                    lang.t("Candidato registrado", "Registered candidate"),
                    val_id_hex
                );
                println!(
                    "    • {} #{}",
                    lang.t(
                        "Tu nodo pasará automáticamente a Validador Activo en el bloque",
                        "Your node will automatically become an Active Validator at block"
                    ),
                    next_epoch_block
                );
            }
            Ok(err_res) => println!("  [!] {}: {}", lang.t("Respuesta del nodo RPC", "RPC Node Response"), err_res),
            Err(e) => println!("  [!] {}: {}", lang.t("Error enviando staking", "Error sending staking"), e),
        }
        Self::pause(lang);
    }

    async fn action_all_balances(lang: Lang) {
        if !Self::is_rpc_online() {
            println!(
                "{} {}.",
                lang.t("  [!] Tu nodo local no está corriendo en", "  [!] Your local node is not running on"),
                DEFAULT_RPC_ADDR
            );
            println!(
                "{}",
                lang.t(
                    "      Usa primero la opción 4 para encender el nodo.",
                    "      Use option 4 first to start the node."
                )
            );
            Self::pause(lang);
            return;
        }

        match SimpleRpcClient::call_rpc(DEFAULT_RPC_ADDR, "rots_getAllBalances", "[]").await {
            Ok(raw) => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                    let total = v["result"]["total_wallets"].as_u64().unwrap_or(0);
                    println!(
                        "  --- {} ({} {}) ---",
                        lang.t("TODOS LOS SALDOS DE LA BLOCKCHAIN", "ALL BLOCKCHAIN BALANCES"),
                        total,
                        lang.t("billeteras con saldo", "funded wallets")
                    );
                    if let Some(wallets) = v["result"]["wallets"].as_array() {
                        if wallets.is_empty() {
                            println!(
                                "{}",
                                lang.t(
                                    "  (Aún no hay saldos minados en la cadena)",
                                    "  (No mined balances on the chain yet)"
                                )
                            );
                        } else {
                            for (idx, w) in wallets.iter().enumerate() {
                                let addr = w["address"].as_str().unwrap_or("");
                                let fmt = w["formatted"].as_str().unwrap_or("0");
                                println!("  {:>3}. {}  =>  {} ROTS", idx + 1, addr, fmt);
                            }
                        }
                    } else {
                        println!("  {}: {}", lang.t("Respuesta RPC", "RPC Response"), raw);
                    }
                } else {
                    println!("  {}: {}", lang.t("Respuesta RPC", "RPC Response"), raw);
                }
            }
            Err(e) => println!("  [!] {}: {}", lang.t("Error consultando saldos", "Error querying balances"), e),
        }
        Self::pause(lang);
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

    fn action_configure_reward_address(lang: Lang) {
        println!(
            "{}",
            lang.t(
                "  --- CONFIGURAR DIRECCIÓN DE RECOMPENSAS (reward_address) ---",
                "  --- CONFIGURE MINING REWARD ADDRESS (reward_address) ---"
            )
        );
        let default_addr = Self::detect_default_wallet_address();
        let target_addr = match default_addr {
            Some(ref a) => {
                println!(
                    "  {} {} {}:\n    {}",
                    lang.t("Se detectó tu billetera", "Detected your wallet"),
                    DEFAULT_WALLET_PATH,
                    lang.t("con dirección", "with address"),
                    a
                );
                let input = Self::prompt(lang.t(
                    "  Presiona ENTER para usar esa dirección (o pega otra): ",
                    "  Press ENTER to use this address (or paste another): "
                ));
                if input.trim().is_empty() {
                    a.clone()
                } else {
                    input.trim().to_string()
                }
            }
            None => Self::prompt(lang.t(
                "  Pega la dirección ROTS (128 hex) donde quieres cobrar: ",
                "  Paste the ROTS address (128 hex) to receive rewards: "
            )),
        };

        let parsed = match Hash512::parse_address(target_addr.trim()) {
            Ok(a) if !a.is_zero() => a,
            _ => {
                println!(
                    "{}",
                    lang.t(
                        "  [!] Dirección inválida. Debe tener 128 caracteres hexadecimales.",
                        "  [!] Invalid address. It must be 128 hexadecimal characters."
                    )
                );
                Self::pause(lang);
                return;
            }
        };

        let conf_path = Path::new("./rots.conf");
        let mut config = if conf_path.exists() {
            match ConfigLoader::load_from_file(conf_path) {
                Ok(c) => c,
                Err(e) => {
                    println!("  [!] {} ./rots.conf: {}", lang.t("Error leyendo", "Error reading"), e);
                    Self::pause(lang);
                    return;
                }
            }
        } else {
            ClusterNodeConfig::one_click_tor_cloudflare()
        };

        config.reward_address = Some(parsed);
        match ConfigLoader::save_to_file(conf_path, &config) {
            Ok(()) => {
                println!(
                    "  ★ {} ./rots.conf: reward_address = {}",
                    lang.t("Guardado en", "Saved to"),
                    parsed
                );
                println!(
                    "{}",
                    lang.t(
                        "    (Si tu nodo ya estaba encendido, reinícialo para aplicar el cambio).",
                        "    (If your node was already running, restart it to apply changes)."
                    )
                );
            }
            Err(e) => println!("  [!] {} ./rots.conf: {}", lang.t("Error guardando", "Error saving"), e),
        }
        Self::pause(lang);
    }

    fn print_quick_guide(lang: Lang) {
        println!("{}", lang.t("  --- GUÍA RÁPIDA DE ROTS ---", "  --- ROTS QUICK GUIDE ---"));
        println!(
            "{}",
            lang.t(
                "  1. Crea tu billetera con la Opción 1 y anota tus 33 palabras secretas.",
                "  1. Create your wallet with Option 1 and write down your 33 secret words."
            )
        );
        println!(
            "{}",
            lang.t(
                "  2. Configura tu billetera en la Opción 2 (reward_address) para cobrar recompensas.",
                "  2. Set your wallet in Option 2 (reward_address) to collect mining rewards."
            )
        );
        println!(
            "{}",
            lang.t(
                "  3. Cuando tengas al menos 1 ROTS, usa la Opción 3 (Staking) y espera el cambio",
                "  3. Once you have at least 1 ROTS, use Option 3 (Staking) and wait for the"
            )
        );
        println!(
            "{}",
            lang.t(
                "     de época (cada 100 bloques) para entrar al comité y proponer bloques.",
                "     next epoch boundary (every 100 blocks) to join the validator committee."
            )
        );
        println!(
            "{}",
            lang.t(
                "  4. Inicia tu nodo con la Opción 4 (en ventana nueva). Se conecta solo por Tor.",
                "  4. Start your node with Option 4 (new window). It connects automatically via Tor."
            )
        );
        println!(
            "{}",
            lang.t(
                "  5. Consulta tu saldo (Opción 5), envía ROTS (Opción 6) o ve todos los saldos (7).",
                "  5. Check balance (Option 5), send ROTS (Option 6), or view all balances (7)."
            )
        );
    }

    fn ask_wallet_path(lang: Lang) -> String {
        let input = Self::prompt(&format!(
            "  {} [ENTER = {}]: ",
            lang.t("Archivo de billetera", "Wallet file"),
            DEFAULT_WALLET_PATH
        ));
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

    fn pause(lang: Lang) {
        println!();
        let _ = Self::prompt(lang.t(
            "  Presiona ENTER para volver al menú...",
            "  Press ENTER to return to the menu..."
        ));
    }
}
