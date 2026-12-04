//! Libro de peers para gestión, reputación, ban por IP y defensa anti-Eclipse/anti-OOM.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use rots_crypto_hash::Hash512;
use rots_types::BlockHeight;

use super::state::{PeerInfo, PeerStatus};

/// Límite máximo de entradas en memoria en `PeerBook` para prevenir OOM por rotación de puertos efímeros.
pub const MAX_PEER_BOOK_ENTRIES: usize = 4_096;

/// Límite máximo de IPs baneadas retenidas simultáneamente.
pub const MAX_BANNED_IPS: usize = 16_384;

/// Registro en memoria de todos los nodos conocidos, activos y baneados en la red.
#[derive(Clone, Debug, Default)]
pub struct PeerBook {
    peers: HashMap<SocketAddr, PeerInfo>,
    /// Baneos indexados por dirección IP (cierra el bypass de reconectar desde otro puerto efímero).
    banned_ips: HashMap<IpAddr, String>,
    /// Endpoints públicos o `.onion:puerto` conocidos para intercambio PEX descentralizado.
    known_endpoints: Vec<String>,
}

impl PeerBook {
    /// Inicializa un libro de peers vacío.
    pub fn new() -> Self {
        Self {
            peers: HashMap::new(),
            banned_ips: HashMap::new(),
            known_endpoints: Vec::new(),
        }
    }

    /// Purga entradas inactivas antiguas si `peers` alcanza `MAX_PEER_BOOK_ENTRIES`.
    fn enforce_capacity(&mut self) {
        if self.peers.len() < MAX_PEER_BOOK_ENTRIES {
            return;
        }
        let victim = self
            .peers
            .iter()
            .filter(|(_, p)| p.status != PeerStatus::Active)
            .min_by_key(|(_, p)| p.last_seen)
            .map(|(addr, _)| *addr);
        if let Some(addr) = victim {
            self.peers.remove(&addr);
        }
    }

    /// Registra un endpoint legible (IP/.onion:puerto) para compartir por PEX (acotado a 256 entradas).
    pub fn add_known_endpoint(&mut self, endpoint: String) {
        let trimmed = endpoint.trim().to_string();
        if trimmed.is_empty()
            || trimmed.len() > 255
            || trimmed.contains('\n')
            || trimmed.contains('\r')
        {
            return;
        }
        if !self.known_endpoints.contains(&trimmed) {
            if self.known_endpoints.len() >= 256 {
                self.known_endpoints.remove(0);
            }
            self.known_endpoints.push(trimmed);
        }
    }

    /// Retorna hasta `limit` endpoints conocidos (incluyendo peers activos no-loopback si faltan).
    pub fn known_endpoints(&self, limit: usize) -> Vec<String> {
        let mut out: Vec<String> = self.known_endpoints.iter().take(limit).cloned().collect();
        if out.len() < limit {
            for (addr, info) in &self.peers {
                if out.len() >= limit {
                    break;
                }
                if info.status == PeerStatus::Active && !addr.ip().is_loopback() {
                    let port = info.listen_port.unwrap_or(addr.port());
                    let ep = format!("{}:{}", addr.ip(), port);
                    if !out.contains(&ep) {
                        out.push(ep);
                    }
                }
            }
        }
        out
    }

    /// Añade una dirección de peer conocida si no existe previamente.
    pub fn add_peer(&mut self, addr: SocketAddr) {
        if !self.peers.contains_key(&addr) {
            self.enforce_capacity();
            self.peers.insert(addr, PeerInfo::new(addr));
        }
    }

    /// Marca un peer en estado de conexión activa tras un handshake exitoso.
    pub fn mark_active(
        &mut self,
        addr: SocketAddr,
        listen_port: u16,
        best_height: BlockHeight,
        timestamp: u64,
    ) {
        self.mark_active_with_meta(addr, listen_port, best_height, timestamp, false, None);
    }

    /// Marca un peer activo registrando si es entrante/saliente y su transcript ML-KEM-1024.
    pub fn mark_active_with_meta(
        &mut self,
        addr: SocketAddr,
        listen_port: u16,
        best_height: BlockHeight,
        timestamp: u64,
        is_inbound: bool,
        session_transcript: Option<Hash512>,
    ) {
        if self.is_banned(&addr) {
            return;
        }
        if !self.peers.contains_key(&addr) {
            self.enforce_capacity();
        }
        let entry = self.peers.entry(addr).or_insert_with(|| PeerInfo::new(addr));
        if entry.status != PeerStatus::Banned {
            entry.listen_port = Some(listen_port);
            entry.best_height = best_height;
            entry.last_seen = timestamp;
            entry.status = PeerStatus::Active;
            entry.ban_reason = None;
            entry.is_inbound = is_inbound;
            entry.session_transcript = session_transcript;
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
                peer.authenticated = false;
                peer.authenticated_validator_id = None;
                peer.session_transcript = None;
            }
        }
    }

    /// Marca un peer como autenticado criptográficamente tras superar el desafío de identidad.
    pub fn mark_authenticated(&mut self, addr: &SocketAddr) {
        if let Some(peer) = self.peers.get_mut(addr) {
            peer.authenticated = true;
        }
    }

    /// Marca un peer como autenticado criptográficamente registrando su `validator_id` verificado.
    pub fn mark_authenticated_with_id(&mut self, addr: &SocketAddr, validator_id: Hash512) {
        if let Some(peer) = self.peers.get_mut(addr) {
            peer.authenticated = true;
            peer.authenticated_validator_id = Some(validator_id);
        }
    }

    /// Retorna el `validator_id` autenticado de un peer si completó el desafío PQC.
    pub fn authenticated_validator_id(&self, addr: &SocketAddr) -> Option<Hash512> {
        self.peers
            .get(addr)
            .filter(|p| p.authenticated)
            .and_then(|p| p.authenticated_validator_id)
    }

    /// Consulta si un peer completó el desafío de autenticación PQC.
    pub fn is_authenticated(&self, addr: &SocketAddr) -> bool {
        self.peers
            .get(addr)
            .map(|p| p.authenticated)
            .unwrap_or(false)
    }

    /// Obtiene el hash de transcript ML-KEM-1024 asociado a un peer activo.
    pub fn session_transcript(&self, addr: &SocketAddr) -> Option<Hash512> {
        self.peers.get(addr).and_then(|p| p.session_transcript)
    }

    /// Registra el nonce de desafío enviado a un peer.
    pub fn set_challenge_nonce(&mut self, addr: &SocketAddr, nonce: Vec<u8>) {
        if let Some(peer) = self.peers.get_mut(addr) {
            peer.challenge_nonce = Some(nonce);
        }
    }

    /// Extrae y consume el nonce de desafío pendiente para un peer.
    pub fn take_challenge_nonce(&mut self, addr: &SocketAddr) -> Option<Vec<u8>> {
        self.peers.get_mut(addr).and_then(|p| p.challenge_nonce.take())
    }

    /// Determina si una IP pertenece al rango virtual asignado a servicios `.onion` (`127.128.0.0/10`).
    #[inline]
    fn is_virtual_onion_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                o[0] == 127 && (128..=191).contains(&o[1])
            }
            IpAddr::V6(_) => false,
        }
    }

    /// Banea un peer y su dirección IP subyacente por comportamiento malicioso.
    /// Para direcciones virtuales `.onion` (`127.128.0.0/10`) y externas, el baneo es por `IpAddr`
    /// para impedir reconexiones inmediatas; solo `127.0.0.1` local se banea por `SocketAddr`.
    pub fn ban(&mut self, addr: SocketAddr, reason: String) {
        if !addr.ip().is_loopback() || Self::is_virtual_onion_ip(addr.ip()) {
            if self.banned_ips.len() >= MAX_BANNED_IPS {
                if let Some(first_ip) = self.banned_ips.keys().next().copied() {
                    self.banned_ips.remove(&first_ip);
                }
            }
            self.banned_ips.insert(addr.ip(), reason.clone());
        }
        if !self.peers.contains_key(&addr) {
            self.enforce_capacity();
        }
        let entry = self.peers.entry(addr).or_insert_with(|| PeerInfo::new(addr));
        entry.status = PeerStatus::Banned;
        entry.ban_reason = Some(reason);
        entry.authenticated = false;
    }

    /// Comprueba si una dirección IP o `SocketAddr` se encuentra actualmente baneada.
    pub fn is_banned(&self, addr: &SocketAddr) -> bool {
        if (!addr.ip().is_loopback() || Self::is_virtual_onion_ip(addr.ip()))
            && self.banned_ips.contains_key(&addr.ip())
        {
            return true;
        }
        self.peers
            .get(addr)
            .map(|p| p.status == PeerStatus::Banned)
            .unwrap_or(false)
    }

    /// Cuenta cuántas conexiones activas existen desde una misma `IpAddr`.
    pub fn count_active_for_ip(&self, ip: IpAddr) -> usize {
        self.peers
            .iter()
            .filter(|(addr, p)| addr.ip() == ip && p.status == PeerStatus::Active)
            .count()
    }

    /// Cuenta cuántas conexiones activas entrantes existen actualmente (defensa anti-Eclipse).
    pub fn count_inbound_active(&self) -> usize {
        self.peers
            .values()
            .filter(|p| p.status == PeerStatus::Active && p.is_inbound)
            .count()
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
            .filter(|(addr, p)| !self.is_banned(addr) && p.status != PeerStatus::Active)
            .map(|(addr, _)| *addr)
            .collect()
    }
}
