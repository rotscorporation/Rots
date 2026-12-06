//! Punto de entrada ejecutable del nodo soberano ROTS.

pub mod cli;
pub mod cluster;
pub mod config;
pub mod service;

use cli::{AppMenu, CliCommand, ClusterInitCmd, CurveCmd, InitCmd, KeygenCmd, RunCmd, StartCmd, WalletCmd, WalletSendCmd};

/// Tamaño de pila asignado para operaciones criptográficas post-cuánticas de Nivel 5 (16 MiB).
const STACK_SIZE: usize = 16 * 1024 * 1024;

fn main() {
    // Los algoritmos post-cuánticos NIST Nivel 5 (ML-DSA-87 y Falcon-1024) operan con
    // matrices y polinomios de alta dimensión. En compilaciones de depuración (debug mode)
    // de Windows, la pila estándar por defecto (1 MB) es insuficiente.
    // Inicializamos un hilo con 16 MiB de pila para garantizar ejecución segura en cualquier entorno.
    let builder = std::thread::Builder::new()
        .name("rots-main".into())
        .stack_size(STACK_SIZE);

    let handler = builder
        .spawn(execute_cli)
        .expect("Error al inicializar el hilo principal de ROTS");

    handler.join().expect("Error en la ejecución del nodo ROTS");
}

fn execute_cli() {
    let command = CliCommand::parse();

    match command {
        CliCommand::Curve => {
            CurveCmd::execute();
        }
        CliCommand::Keygen { scheme } => {
            KeygenCmd::execute(&scheme);
        }
        CliCommand::Init { data_dir } => {
            InitCmd::execute(&data_dir);
        }
        CliCommand::Run { data_dir, rounds } => {
            RunCmd::execute(&data_dir, rounds);
        }
        CliCommand::Start {
            config_path,
            reward_address,
            interactive,
        } => {
            StartCmd::execute(config_path, reward_address, interactive);
        }
        CliCommand::ClusterInit {
            num_nodes,
            base_dir,
            base_port,
        } => {
            ClusterInitCmd::execute(num_nodes, &base_dir, base_port);
        }
        CliCommand::Wallet {
            action,
            path,
            scheme,
            password,
        } => {
            WalletCmd::execute(&action, &path, &scheme, password);
        }
        CliCommand::WalletSend {
            wallet_path,
            recipient,
            amount,
            password,
            rpc_url,
        } => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("Error al iniciar runtime asíncrono");
            rt.block_on(WalletSendCmd::execute(
                std::path::Path::new(&wallet_path),
                &recipient,
                &amount,
                password,
                rpc_url,
            ));
        }
        CliCommand::AppMenu => {
            AppMenu::run();
        }
        CliCommand::Help => {
            println!("[Rots] Nodo Soberano Ultra-Modular en Rust");
            println!("--------------------------------------------------------------------------------");
            println!("Uso: rots-node [COMANDO] [OPCIONES]\n");
            println!("  (sin argumentos)   Arranque 1-Clic en modo Tor .onion + Cloudflare discovery\n");
            println!("Comandos disponibles:");
            println!("  curve              Muestra los hitos de la curva monetaria (2026-2050)");
            println!("  keygen [ESQUEMA]   Genera claves PQC efímeras (mldsa | falcon | hybrid)");
            println!("  wallet create [RUTA] [ESQUEMA] [PASSWORD]  Crea y cifra una billetera en disco con Argon2id");
            println!("  wallet show   [RUTA] [PASSWORD]            Verifica el estado y la contraseña de la billetera");
            println!("  wallet export [RUTA] [PASSWORD]            Exporta la clave privada de forma autorizada");
            println!("  wallet send   [RUTA] [DESTINO] [CANTIDAD]  Firma y transmite una transacción a la red");
            println!("  init [DATA_DIR]    Inicializa la base de datos y el bloque Génesis");
            println!("  run [DATA_DIR] [N] Ejecuta N rondas operativas del motor BFT");
            println!("  start [CONFIG]     Inicia el daemon del nodo validador conectado a la red P2P");
            println!("  cluster-init [N]   Genera claves, génesis y configs para un clúster de N nodos");
            println!("  help               Muestra este mensaje de ayuda");
            println!("--------------------------------------------------------------------------------");
            println!("\nPresiona ENTER para cerrar esta ventana...");
            let mut pause = String::new();
            let _ = std::io::stdin().read_line(&mut pause);
        }
    }
}
