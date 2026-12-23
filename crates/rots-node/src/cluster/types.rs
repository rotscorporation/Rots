//! Tipos y estructuras de configuración para el clúster multi-servidor de ROTS.

use std::net::SocketAddr;
use std::path::PathBuf;

use rots_crypto_hash::Hash512;

/// URL oficial de descubrimiento de peers y bootstrap de comité sobre Cloudflare Pages.
pub const DEFAULT_CLOUDFLARE_DISCOVERY_URL: &str =
    "https://rots-rotscorporation.pages.dev/api/peers";

/// URL opcional de comité estático canónico en Cloudflare Pages (descargado automáticamente si `committee.txt` falta o está vacío).
pub const DEFAULT_CLOUDFLARE_COMMITTEE_URL: &str =
    "https://rots-rotscorporation.pages.dev/committee.txt";

/// Semillas P2P / Tor `.onion` fijas estilo Bitcoin (sin depender de servidores HTTP centrales).
/// Agrega aquí las direcciones IP o `.onion:puerto` de los nodos semilla oficiales de Mainnet antes de distribuir el binario.
pub const DEFAULT_P2P_SEEDS: &[&str] = &[];

/// Configuración operativa para un nodo validador distribuido en un clúster multi-servidor.
#[derive(Clone, Debug)]
pub struct ClusterNodeConfig {
    /// Identificador numérico del nodo dentro del clúster (ej. 1, 2, 3, 4).
    pub node_id: usize,
    /// Dirección de escucha TCP para el protocolo P2P (ej. 0.0.0.0:9001).
    pub listen_addr: SocketAddr,
    /// Direcciones de los nodos pares (peers) a los que conectarse (soporta IP, DNS y .onion).
    pub peers: Vec<String>,
    /// Ruta al directorio local de la base de datos de la cadena de bloques.
    pub data_dir: PathBuf,
    /// Ruta al archivo que contiene la clave privada del validador (ML-DSA-87).
    pub key_path: PathBuf,
    /// Dirección opcional personalizada de billetera para recibir las recompensas Coinbase de minado.
    pub reward_address: Option<Hash512>,
    /// Ruta al archivo descriptor del comité de validadores del clúster.
    pub committee_path: PathBuf,
    /// Intervalo de tiempo objetivo por bloque en segundos (10 segundos estándar de producción).
    pub block_time_secs: u64,
    /// Dirección opcional para el servidor API JSON-RPC 2.0 (ej. 127.0.0.1:8545).
    pub rpc_addr: Option<SocketAddr>,
    /// Límite máximo de peers concurrentes conectados a nivel P2P.
    pub max_peers: usize,
    /// URL de auto-descubrimiento HTTP/HTTPS de peers (ej. Cloudflare Pages /peers.json o API Worker).
    pub discovery_url: Option<String>,
    /// URLs adicionales de descubrimiento de peers para redundancia multi-semilla.
    pub discovery_urls: Vec<String>,
    /// Intervalo en segundos para refrescar la lista de peers desde discovery_url (ej. 300 segundos = 5 minutos).
    pub discovery_interval_secs: u64,
    /// Número máximo de rondas a ejecutar (None para ejecución continua como daemon).
    pub max_rounds: Option<u64>,
    /// Modo estricto Tor-only: escucha solo en loopback y enruta/acepta únicamente tráfico por Tor.
    pub tor_only: bool,
    /// Modo estricto I2P-only: escucha solo en loopback/SAMv3 y enruta/acepta únicamente `.b32.i2p`.
    pub i2p_only: bool,
    /// Habilita transporte anónimo I2Pd vía SAMv3 (en modo híbrido o `i2p_only`).
    pub i2p_enabled: bool,
    /// Dirección del puente SAMv3 de `i2pd` (por defecto `127.0.0.1:7656`).
    pub i2p_sam_addr: Option<String>,
    /// Contraseña opcional para `HashedControlPassword` del puerto de control de Tor.
    pub tor_control_password: Option<String>,
    /// Ticks de inactividad antes de disparar timeout de vista en el Pacemaker (None = automático: 3 directo, 6 en Tor).
    pub view_timeout_ticks: Option<u64>,
}

impl Default for ClusterNodeConfig {
    fn default() -> Self {
        Self {
            node_id: 1,
            listen_addr: "0.0.0.0:9001".parse().unwrap(),
            peers: Vec::new(),
            data_dir: PathBuf::from("./rots_data_node1"),
            key_path: PathBuf::from("./rots_data_node1/validator.key"),
            reward_address: None,
            committee_path: PathBuf::from("./rots_data_node1/committee.txt"),
            block_time_secs: 10,
            rpc_addr: Some("127.0.0.1:8545".parse().unwrap()),
            max_peers: 50,
            discovery_url: None,
            discovery_urls: Vec::new(),
            discovery_interval_secs: 300,
            max_rounds: None,
            tor_only: false,
            i2p_only: false,
            i2p_enabled: false,
            i2p_sam_addr: None,
            tor_control_password: None,
            view_timeout_ticks: None,
        }
    }
}

impl ClusterNodeConfig {
    /// Perfil estándar 1-clic: privacidad Tor `.onion` v3 + descubrimiento y descarga automática de `committee.txt` desde Cloudflare.
    pub fn one_click_tor_cloudflare() -> Self {
        Self {
            node_id: 1,
            listen_addr: "127.0.0.1:9001".parse().unwrap(),
            peers: Vec::new(),
            data_dir: PathBuf::from("./data"),
            key_path: PathBuf::from("./validator.key"),
            reward_address: None,
            committee_path: PathBuf::from("./committee.txt"),
            block_time_secs: 10,
            rpc_addr: Some("127.0.0.1:8545".parse().unwrap()),
            max_peers: 50,
            discovery_url: Some(DEFAULT_CLOUDFLARE_DISCOVERY_URL.to_string()),
            discovery_urls: Vec::new(),
            discovery_interval_secs: 60,
            max_rounds: None,
            tor_only: true,
            i2p_only: false,
            i2p_enabled: false,
            i2p_sam_addr: None,
            tor_control_password: None,
            view_timeout_ticks: None,
        }
    }

    /// Retorna todas las URLs de descubrimiento configuradas sin duplicados.
    pub fn all_discovery_urls(&self) -> Vec<String> {
        let mut urls = Vec::new();
        if let Some(ref primary) = self.discovery_url {
            if !primary.is_empty() && !urls.contains(primary) {
                urls.push(primary.clone());
            }
        }
        for u in &self.discovery_urls {
            if !u.is_empty() && !urls.contains(u) {
                urls.push(u.clone());
            }
        }
        urls
    }
}
