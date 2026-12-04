//! Configuración global del nodo soberano ROTS.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use rots_monetary::constants::TOTAL_BLOCKS_CANONICAL;
use rots_types::BlockHeight;

/// Puerto por defecto para el protocolo de red P2P (8333).
pub const DEFAULT_P2P_PORT: u16 = 8333;

/// Puerto por defecto para la interfaz de servicio JSON-RPC (8545).
pub const DEFAULT_RPC_PORT: u16 = 8545;

/// Límite máximo estándar de peers concurrentes conectados a nivel P2P.
pub const DEFAULT_MAX_PEERS: usize = 50;

/// Configuración operativa integral del nodo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeConfig {
    /// Directorio en disco para almacenamiento de la base de datos y estado.
    pub data_dir: PathBuf,
    /// Puerto de escucha para conexiones P2P.
    pub p2p_port: u16,
    /// Puerto de escucha para la interfaz JSON-RPC 2.0.
    pub rpc_port: u16,
    /// Límite máximo de conexiones peer simultáneas en la red P2P.
    pub max_peers: usize,
    /// Total de bloques proyectados para el ciclo monetario 2026-2050.
    pub total_emission_blocks: BlockHeight,
}

impl NodeConfig {
    /// Crea una nueva configuración operativa para el nodo.
    pub fn new(
        data_dir: PathBuf,
        p2p_port: u16,
        rpc_port: u16,
        max_peers: usize,
        total_emission_blocks: BlockHeight,
    ) -> Self {
        Self {
            data_dir,
            p2p_port,
            rpc_port,
            max_peers,
            total_emission_blocks,
        }
    }

    /// Retorna la dirección de socket local para el protocolo de red P2P.
    pub fn p2p_addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), self.p2p_port)
    }

    /// Retorna la dirección de socket local para el servicio JSON-RPC.
    pub fn rpc_addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.rpc_port)
    }
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./rots_data"),
            p2p_port: DEFAULT_P2P_PORT,
            rpc_port: DEFAULT_RPC_PORT,
            max_peers: DEFAULT_MAX_PEERS,
            total_emission_blocks: BlockHeight::new(TOTAL_BLOCKS_CANONICAL), // 8.700 días a 4s/bloque (whitepaper canónico)
        }
    }
}
