//! Analizador de comandos y opciones de línea de comandos para ROTS.

/// Subcomandos disponibles en la interfaz CLI del nodo ROTS.
#[derive(Debug, PartialEq, Eq)]
pub enum CliCommand {
    /// Muestra la curva de tokenomics 2026-2050 y verifica los hitos matemáticos.
    Curve,
    /// Genera un par de claves post-cuánticas (ML-DSA-87, Falcon-1024 o Híbrida).
    Keygen { scheme: String },
    /// Inicializa la base de datos y genera el bloque Génesis.
    Init { data_dir: String },
    /// Ejecuta una ronda operativa completa del motor de consenso BFT.
    Run { data_dir: String, rounds: u64 },
    /// Operaciones de billetera soberana cifrada con contraseña y Argon2id.
    Wallet {
        action: String,
        path: String,
        scheme: String,
        password: Option<String>,
    },
    /// Envío de transacciones firmadas con claves post-cuánticas hacia el nodo RPC.
    WalletSend {
        wallet_path: String,
        recipient: String,
        amount: String,
        password: Option<String>,
        rpc_url: Option<String>,
    },
    /// Inicia el demonio del servidor validador distribuido conectado a la red P2P.
    Start {
        config_path: Option<String>,
        reward_address: Option<String>,
        interactive: bool,
    },
    /// Genera la configuración, claves y génesis para un clúster de N nodos.
    ClusterInit {
        num_nodes: usize,
        base_dir: String,
        base_port: u16,
    },
    /// Muestra la ayuda y opciones.
    Help,
}

impl CliCommand {
    /// Analiza los argumentos pasados al ejecutable.
    pub fn parse() -> Self {
        let args: Vec<String> = std::env::args().collect();
        if args.len() < 2 {
            // Modo 1 clic: al ejecutar `rots-node` sin argumentos, arranca directamente el nodo
            // en modo interactivo Tor .onion + Cloudflare discovery usando `./rots.conf` o defaults soberanos.
            return Self::Start {
                config_path: None,
                reward_address: None,
                interactive: true,
            };
        }

        match args[1].as_str() {
            "help" | "--help" | "-h" => Self::Help,
            "curve" => Self::Curve,
            "keygen" => {
                let scheme = args.get(2).cloned().unwrap_or_else(|| "mldsa".into());
                Self::Keygen { scheme }
            }
            "init" => {
                let data_dir = args.get(2).cloned().unwrap_or_else(|| "./rots_data".into());
                Self::Init { data_dir }
            }
            "run" => {
                let data_dir = args.get(2).cloned().unwrap_or_else(|| "./rots_data".into());
                let rounds: u64 = args
                    .get(3)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(2);
                Self::Run { data_dir, rounds }
            }
            "start" => {
                let config_path = args.get(2).cloned();
                let reward_address = args.get(3).cloned();
                Self::Start {
                    config_path,
                    reward_address,
                    interactive: false,
                }
            }
            "cluster-init" => {
                let num_nodes: usize = args
                    .get(2)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(10); // Por defecto 10 nodos para tolerar hasta f = 3 caídas o fallos bizantinos
                let base_dir = args.get(3).cloned().unwrap_or_else(|| "./cluster".into());
                let base_port: u16 = args
                    .get(4)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(9001);
                Self::ClusterInit {
                    num_nodes,
                    base_dir,
                    base_port,
                }
            }
            "wallet" => {
                let action = args.get(2).cloned().unwrap_or_else(|| "create".into());
                if action == "send" {
                    let wallet_path = args.get(3).cloned().unwrap_or_else(|| "./mi_billetera.rots".into());
                    let recipient = args.get(4).cloned().unwrap_or_default();
                    let amount = args.get(5).cloned().unwrap_or_else(|| "1.0".into());
                    let password = args.get(6).cloned();
                    let rpc_url = args.get(7).cloned();
                    Self::WalletSend {
                        wallet_path,
                        recipient,
                        amount,
                        password,
                        rpc_url,
                    }
                } else {
                    let path = args.get(3).cloned().unwrap_or_else(|| "./wallet.rots".into());
                    if action == "create" {
                        let scheme = args.get(4).cloned().unwrap_or_else(|| "hybrid".into());
                        let password = args.get(5).cloned();
                        Self::Wallet { action, path, scheme, password }
                    } else {
                        let password = args.get(4).cloned();
                        Self::Wallet { action, path, scheme: "hybrid".into(), password }
                    }
                }
            }
            _ => Self::Help,
        }
    }
}
