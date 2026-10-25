//! Libro de peers para gestión y reputación de nodos remotos.

use std::collections::HashMap;
use std::net::SocketAddr;
use rots_types::BlockHeight;

use super::state::{PeerInfo, PeerStatus};

/// Registro en memoria de todos los nodos conocidos, activos y baneados en la red.
#[derive(Clone, Debug, Default)]
pub struct PeerBook {
    peers: HashMap<SocketAddr, PeerInfo>,
}

impl PeerBook {
    /// Inicializa un libro de peers vacío.
    pub fn new() -> Self {
        Self {
            peers: HashMap::new(),
        }
    }

    /// Añade una dirección de peer conocida si no existe previamente.
    pub fn add_peer(&mut self, addr: SocketAddr) {
        self.peers.entry(addr).or_insert_with(|| PeerInfo::new(addr));
    }

    /// Marca un peer en estado de conexión activa tras un handshake exitoso.
    pub fn mark_active(&mut self, addr: SocketAddr, listen_port: u16, best_height: BlockHeight, timestamp: u64) {
        let entry = self.peers.entry(addr).or_insert_with(|| PeerInfo::new(addr));
        if entry.status != PeerStatus::Banned {
            entry.listen_port = Some(listen_port);
            entry.best_height = best_height;
            entry.last_seen = timestamp;
            entry.status = PeerStatus::Active;
            entry.ban_reason = None;
        }
    }

    /// Actualiza la altura reportada por un peer.
    pub fn update_height(&mut self, addr: &SocketAddr, height: BlockHeight) {
        if let Some(peer) = self.peers.get_mut(addr) {
            if height > peer.best_height {
                peer.best_height = height;
            }
        }
    }

    /// Actualiza la marca de tiempo de última actividad de un peer.
    pub fn update_last_seen(&mut self, addr: &SocketAddr, timestamp: u64) {
        if let Some(peer) = self.peers.get_mut(addr) {
            peer.last_seen = timestamp;
        }
    }

    /// Actualiza la latencia medida en milisegundos con el peer.
    pub fn update_latency(&mut self, addr: &SocketAddr, latency_ms: u64) {
        if let Some(peer) = self.peers.get_mut(addr) {
            peer.latency_ms = latency_ms;
        }
    }

    /// Marca un peer como desconectado.
    pub fn mark_disconnected(&mut self, addr: &SocketAddr) {
        if let Some(peer) = self.peers.get_mut(addr) {
            if peer.status != PeerStatus::Banned {
                peer.status = PeerStatus::Disconnected;
            }
        }
    }

    /// Banea un peer por comportamiento malicioso (ej. checksums inválidos, firmas corruptas).
    pub fn ban(&mut self, addr: SocketAddr, reason: String) {
        let entry = self.peers.entry(addr).or_insert_with(|| PeerInfo::new(addr));
        entry.status = PeerStatus::Banned;
        entry.ban_reason = Some(reason);
    }

    /// Comprueba si una dirección IP/puerto se encuentra actualmente baneada.
    pub fn is_banned(&self, addr: &SocketAddr) -> bool {
        self.peers
            .get(addr)
            .map(|p| p.status == PeerStatus::Banned)
            .unwrap_or(false)
    }

    /// Obtiene información de un peer específico.
    pub fn get_peer(&self, addr: &SocketAddr) -> Option<&PeerInfo> {
        self.peers.get(addr)
    }

    /// Retorna una lista con las direcciones de todos los peers actualmente activos.
    pub fn active_peers(&self) -> Vec<SocketAddr> {
        self.peers
            .iter()
            .filter(|(_, p)| p.status == PeerStatus::Active)
            .map(|(addr, _)| *addr)
            .collect()
    }

    /// Cuenta el número total de peers actualmente activos.
    pub fn count_active(&self) -> usize {
        self.peers
            .values()
            .filter(|p| p.status == PeerStatus::Active)
            .count()
    }

    /// Retorna todos los peers conocidos en cualquier estado excepto baneados.
    pub fn eligible_dial_peers(&self) -> Vec<SocketAddr> {
        self.peers
            .iter()
            .filter(|(_, p)| p.status != PeerStatus::Banned && p.status != PeerStatus::Active)
            .map(|(addr, _)| *addr)
            .collect()
    }
}
