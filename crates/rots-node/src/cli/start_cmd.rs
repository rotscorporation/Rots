//! Manejador del comando CLI para iniciar el demonio del servidor validador distribuido.

use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

use rots_crypto_hash::Hash512;
use crate::cluster::{ClusterKeyManager, ClusterNodeConfig, ConfigLoader, ServerDaemon};

pub struct StartCmd;

impl StartCmd {
    pub fn execute(
        config_path_opt: Option<String>,
        cli_reward_addr: Option<String>,
        interactive: bool,
    ) {
        let path = config_path_opt
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./rots.conf"));

        let mut config = if path.exists() {
            match ConfigLoader::load_from_file(&path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Error al cargar configuración desde {}: {}", path.display(), e);
                    if interactive {
                        Self::pause_before_exit();
                    }
                    return;
                }
            }
        } else {
            println!(
                "[Rots] Modo 1-Clic activado (sin {}): iniciando en modo Tor .onion + Cloudflare discovery...",
                path.display()
            );
            ClusterNodeConfig::one_click_tor_cloudflare()
        };

        // En modo 1-clic interactivo (doble clic en rots-node.exe), pedir contraseña solo si corresponde
        // y si hay una terminal interactiva (nunca bloquea ejecuciones en segundo plano / scripts).
        if interactive && io::stdin().is_terminal() && std::env::var("ROTS_KEY_PASSPHRASE").is_err() {
            Self::prompt_one_click_passphrase(&config);
        }

        // Si se suministró dirección de recompensa por CLI o por variable de entorno, anula la del archivo
        let target_reward = cli_reward_addr.or_else(|| std::env::var("ROTS_REWARD_ADDRESS").ok());
        if let Some(reward_str) = target_reward {
            match Hash512::parse_address(&reward_str) {
                Ok(addr) => {
                    if addr.is_zero() {
                        eprintln!("Error crítico: La dirección de recompensa no puede ser nula (0x00..00). Abortando.");
                        if interactive {
                            Self::pause_before_exit();
                        }
                        return;
                    }
                    config.reward_address = Some(addr);
                }
                Err(e) => {
                    eprintln!(
                        "Error crítico: La dirección de recompensa especificada '{}' es inválida ({}). Abortando.",
                        reward_str, e
                    );
                    if interactive {
                        Self::pause_before_exit();
                    }
                    return;
                }
            }
        }

        // Creamos un Tokio runtime multihilo con pila de 16 MiB por hilo para soportar ML-DSA-87 y STARKs
        let rt = tokio::runtime::Builder::new_multi_thread()
            .thread_stack_size(16 * 1024 * 1024)
            .enable_all()
            .build()
            .expect("Error al inicializar runtime asíncrono Tokio");

        if let Err(e) = rt.block_on(ServerDaemon::run(config)) {
            eprintln!("Error en el demonio del nodo: {}", e);
            if interactive {
                Self::pause_before_exit();
            }
        }
    }

    fn prompt_one_click_passphrase(config: &ClusterNodeConfig) {
        println!("================================================================================");
        println!("                      ROTS NETWORK — ARRANQUE EN 1 CLIC");
        println!("================================================================================");

        if !config.key_path.exists() {
            println!("  Primera ejecución detectada: se generará tu identidad post-cuántica (ML-DSA-87).");
            println!("  Opcionalmente, crea una contraseña para cifrar tu clave privada en disco.");
            println!("  (Presiona ENTER en blanco si prefieres iniciar sin contraseña).\n");
            loop {
                let p1 = Self::read_line_prompt("  Nueva contraseña [ENTER = sin cifrar]: ");
                if p1.is_empty() {
                    println!("  • Continuando sin contraseña en disco.\n");
                    break;
                }
                let p2 = Self::read_line_prompt("  Confirma la contraseña: ");
                if p1 == p2 {
                    std::env::set_var("ROTS_KEY_PASSPHRASE", &p1);
                    println!("  ★ Contraseña configurada: tus claves se cifrarán en disco automáticamente.\n");
                    break;
                }
                println!("  [!] Las contraseñas no coinciden. Inténtalo de nuevo.\n");
            }
        } else if ClusterKeyManager::is_encrypted_file(&config.key_path) {
            println!("  Tu clave privada ({}) está protegida con contraseña.", config.key_path.display());
            let pass = Self::read_line_prompt("  Ingresa tu contraseña para desbloquear el nodo: ");
            if !pass.is_empty() {
                std::env::set_var("ROTS_KEY_PASSPHRASE", &pass);
            }
            println!();
        }
    }

    fn read_line_prompt(prompt: &str) -> String {
        print!("{}", prompt);
        let _ = io::stdout().flush();
        let mut buf = String::new();
        let _ = io::stdin().read_line(&mut buf);
        buf.trim_end_matches(&['\r', '\n'][..]).to_string()
    }

    fn pause_before_exit() {
        println!("\nPresiona ENTER para cerrar esta ventana...");
        let mut pause = String::new();
        let _ = io::stdin().read_line(&mut pause);
    }
}
