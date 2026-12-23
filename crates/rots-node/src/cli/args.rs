//! Analizador de comandos y opciones de línea de comandos para ROTS.

/// Subcomandos disponibles en la interfaz CLI del nodo ROTS.
#[derive(Debug, PartialEq, Eq)]
pub enum CliCommand {
    /// Muestra la curva de tokenomics 2026-2050 y verifica los hitos matemáticos.
    Curve,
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
    /// Menú interactivo principal (modo App 1-Clic sin argumentos).
    AppMenu,
    /// Muestra la ayuda y opciones.
    Help,
}

impl CliCommand {
    /// Analiza los argumentos pasados al ejecutable.
    pub fn parse() -> Self {
        let args: Vec<String> = std::env::args().collect();
        Self::parse_from(&args)
    }

    /// Analiza un slice de argumentos (incluyendo el nombre del binario en índice 0).
    pub fn parse_from(args: &[String]) -> Self {
        if args.len() < 2 {
            // Al abrir `rots-node.exe` sin argumentos (doble clic), mostrar la App interactiva guiada.
            return Self::AppMenu;
        }

        match args[1].as_str() {
            "help" | "--help" | "-h" => Self::Help,
            "curve" => Self::Curve,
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
                    let wallet_path = args.get(3).cloned().unwrap_or_else(|| "./wallet.rots".into());
                    let recipient = args.get(4).cloned().unwrap_or_default();
                    let amount = args.get(5).cloned().unwrap_or_else(|| "1.0".into());
                    let (password, rpc_url) = match (args.get(6), args.get(7)) {
                        (Some(s), None)
                            if {
                                let lower = s.to_ascii_lowercase();
                                lower.starts_with("http://") || lower.starts_with("https://")
                            } =>
                        {
                            (None, Some(s.clone()))
                        }
                        (p, r) => (p.cloned(), r.cloned()),
                    };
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

#[cfg(test)]
mod aud16_args_tests {
    use super::CliCommand;

    #[test]
    fn test_aud16_m04_wallet_send_rpc_url_not_treated_as_password() {
        let args: Vec<String> = [
            "rots-node",
            "wallet",
            "send",
            "./w.rots",
            "dest_hash",
            "10",
            "http://127.0.0.1:8545",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        assert_eq!(
            CliCommand::parse_from(&args),
            CliCommand::WalletSend {
                wallet_path: "./w.rots".into(),
                recipient: "dest_hash".into(),
                amount: "10".into(),
                password: None,
                rpc_url: Some("http://127.0.0.1:8545".into()),
            }
        );
    }
}
