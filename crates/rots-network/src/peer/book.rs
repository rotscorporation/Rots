//! Libro de peers para gestión, reputación, ban por IP y defensa anti-Eclipse/anti-OOM.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use rots_crypto_hash::Hash512;
use rots_types::BlockHeight;

use super::state::{PeerInfo, PeerStatus};

/// Límite máximo de entradas en memoria en `PeerBook` para prevenir OOM por rotación de puertos efímeros.
pub const MAX_PEER_BOOK_ENTRIES: usize = 4_096;

/// Límite máximo de IPs baneadas retenidas simultáneamente.
pub const MAX_BANNED_IPS: usize = 16_384;

/// Límite máximo de conexiones entrantes concurrentes por subred (`/24` IPv4 o `/48` IPv6) anti-Eclipse (AUD7-M07).
pub const MAX_INBOUND_PER_SUBNET: usize = 4;

/// Clave de subred canónica para cuota anti-Eclipse (`/24` IPv4, `/48` IPv6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum SubnetKey {
    V4([u8; 3]),
    V6([u16; 3]),
}

/// Registro en memoria de todos los nodos conocidos, activos y baneados en la red.
#[derive(Clone, Debug, Default)]
pub struct PeerBook {
    peers: HashMap<SocketAddr, PeerInfo>,
    /// Baneos indexados por dirección IP (cierra el bypass de reconectar desde otro puerto efímero).
    banned_ips: HashMap<IpAddr, String>,
    /// Orden FIFO determinista para evicción de `banned_ips` al alcanzar `MAX_BANNED_IPS` (AUD7-M07).
    banned_order: VecDeque<IpAddr>,
    /// Endpoints públicos o `.onion:puerto` conocidos para intercambio PEX descentralizado.
    known_endpoints: Vec<String>,
}

impl PeerBook {
    /// Inicializa un libro de peers vacío.
    pub fn new() -> Self {
        Self {
            peers: HashMap::new(),
            banned_ips: HashMap::new(),
            banned_order: VecDeque::new(),
            known_endpoints: Vec::new(),
        }
    }

    /// Normaliza direcciones IPv4 mapeadas en IPv6 (`::ffff:a.b.c.d`) a `IpAddr::V4(a.b.c.d)`.
    #[inline]
    pub fn canonical_ip(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    IpAddr::V4(v4)
                } else {
                    ip
                }
            }
            IpAddr::V4(_) => ip,
        }
    }

    #[inline]
    fn subnet_key(ip: IpAddr) -> Option<SubnetKey> {
        let cip = Self::canonical_ip(ip);
        if cip.is_loopback() || Self::is_virtual_overlay_ip(cip) {
            return None;
        }
        match cip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Some(SubnetKey::V4([o[0], o[1], o[2]]))
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                Some(SubnetKey::V6([s[0], s[1], s[2]]))
            }
        }
    }

    fn count_active_or_connecting_for_subnet(&self, subnet: SubnetKey) -> usize {
        self.peers
            .values()
            .filter(|p| {
                (p.status == PeerStatus::Active || p.status == PeerStatus::Connecting)
                    && Self::subnet_key(p.address.ip()) == Some(subnet)
            })
            .count()
    }

    /// Purga entradas inactivas antiguas si `peers` alcanza `MAX_PEER_BOOK_ENTRIES`.
    /// AUD-A03: Nunca evicta entradas `Active`, `Connecting` ni `Banned`.
    fn enforce_capacity(&mut self) {
        if self.peers.len() < MAX_PEER_BOOK_ENTRIES {
            return;
        }
        let victim = self
            .peers
            .iter()
            .filter(|(_, p)| {
                p.status != PeerStatus::Active
                    && p.status != PeerStatus::Connecting
                    && p.status != PeerStatus::Banned
            })
            .min_by_key(|(_, p)| p.last_seen)
            .map(|(addr, _)| *addr);
        if let Some(addr) = victim {
            self.peers.remove(&addr);
        }
    }

    /// Resuelve la IP canónica asociada a un endpoint string (`SocketAddr`, `.onion` o `.b32.i2p`).
    fn endpoint_canonical_ip(endpoint: &str) -> Option<IpAddr> {
        let trimmed = endpoint.trim();
        if let Ok(addr) = trimmed.parse::<SocketAddr>() {
            return Some(Self::canonical_ip(addr.ip()));
        }
        if let Ok((host, port, is_onion)) = crate::transport::PeerConnector::parse_endpoint(trimmed)
        {
            if is_onion {
                let vaddr = crate::transport::PeerConnector::derive_virtual_addr(&host, port);
                return Some(Self::canonical_ip(vaddr.ip()));
            } else if crate::transport::PeerConnector::is_valid_i2p_b32_host(&host) {
                let vaddr = crate::transport::PeerConnector::derive_i2p_virtual_addr(&host, port);
                return Some(Self::canonical_ip(vaddr.ip()));
            }
        }
        None
    }

    /// Registra un endpoint legible (IP/.onion:puerto) para compartir por PEX (acotado a 256 entradas).
    pub fn add_known_endpoint(&mut self, endpoint: String) {
        let trimmed = endpoint.trim().to_string();
        if trimmed.is_empty()
            || trimmed.len() > 255
            || trimmed.contains('\n')
            || trimmed.contains('\r')
            || !crate::transport::PeerConnector::is_valid_pex_endpoint(&trimmed)
        {
            return;
        }
        if let Some(cip) = Self::endpoint_canonical_ip(&trimmed) {
            if self.banned_ips.contains_key(&cip) {
                return;
            }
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
                let cip = Self::canonical_ip(addr.ip());
                if info.status == PeerStatus::Active && !cip.is_loopback() {
                    let port = info.listen_port.unwrap_or(addr.port());
                    // AUD9-M15: Usar `SocketAddr::to_string()` para incluir corchetes en IPv6 (`[addr]:port`).
                    let ep = SocketAddr::new(cip, port).to_string();
                    if crate::transport::PeerConnector::is_valid_pex_endpoint(&ep)
                        && !out.contains(&ep)
                    {
                        out.push(ep);
                    }
                }
            }
        }
        out
    }

    /// Añade una dirección de peer conocida si no existe previamente (cota estricta `MAX_PEER_BOOK_ENTRIES`, AUD5-A02).
    pub fn add_peer(&mut self, addr: SocketAddr) {
        if !self.peers.contains_key(&addr) {
            self.enforce_capacity();
            if self.peers.len() >= MAX_PEER_BOOK_ENTRIES {
                return;
            }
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
    /// AUD7-M02: Retorna `false` si el peer está baneado o el `PeerBook` está saturado,
    /// permitiendo a `run_peer_session` cerrar la carrera TOCTOU con `BanPeer`.
    pub fn mark_active_with_meta(
        &mut self,
        addr: SocketAddr,
        listen_port: u16,
        best_height: BlockHeight,
        timestamp: u64,
        is_inbound: bool,
        session_transcript: Option<Hash512>,
    ) -> bool {
        if self.is_banned(&addr) {
            return false;
        }
        // AUD9-A10: No sobrescribir metadatos ni transcript de una sesión ya `Active` ante conexión duplicada.
        if let Some(existing) = self.peers.get(&addr) {
            if existing.status == PeerStatus::Active {
                return false;
            }
        }
        if !self.peers.contains_key(&addr) {
            self.enforce_capacity();
            if self.peers.len() >= MAX_PEER_BOOK_ENTRIES {
                return false;
            }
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
            true
        } else {
            false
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
                peer.challenge_nonce = None;
                peer.subscribed_topics.clear();
                peer.subscribed_topics.insert(0u8);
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

    /// Actualiza los tópicos de shard (`0..=63`) a los que el peer está suscrito,
    /// asegurando siempre que el tópico `0` (Beacon) permanezca activo.
    pub fn set_peer_subscribed_topics(&mut self, addr: &SocketAddr, topics: &[u8]) {
        if let Some(peer) = self.peers.get_mut(addr) {
            peer.subscribed_topics.clear();
            peer.subscribed_topics.insert(0u8);
            for &t in topics {
                if t <= 63 {
                    peer.subscribed_topics.insert(t);
                }
            }
        }
    }

    /// Consulta si el peer está suscrito al tópico de shard `topic` (`0..=63`).
    pub fn is_peer_subscribed(&self, addr: &SocketAddr, topic: u8) -> bool {
        if topic == 0 {
            return true;
        }
        self.peers
            .get(addr)
            .map(|p| p.subscribed_topics.contains(&topic))
            .unwrap_or(false)
    }

    /// Extrae y consume el nonce de desafío pendiente para un peer.
    pub fn take_challenge_nonce(&mut self, addr: &SocketAddr) -> Option<Vec<u8>> {
        self.peers.get_mut(addr).and_then(|p| p.challenge_nonce.take())
    }

    /// Determina si una IP pertenece al rango virtual asignado a servicios `.onion` (`127.128.0.0/10`)
    /// o a servicios `.b32.i2p` (`127.192.0.0/10`).
    #[inline]
    pub fn is_virtual_overlay_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                o[0] == 127 && o[1] >= 128
            }
            IpAddr::V6(_) => false,
        }
    }

    /// Banea un peer y su dirección IP subyacente por comportamiento malicioso.
    /// Para direcciones virtuales `.onion` (`127.128.0.0/10`), `.b32.i2p` (`127.192.0.0/10`) y externas,
    /// el baneo es por `IpAddr` para impedir reconexiones inmediatas; solo `127.0.0.1` local se banea por `SocketAddr`.
    pub fn ban(&mut self, addr: SocketAddr, reason: String) {
        let cip = Self::canonical_ip(addr.ip());
        let ban_by_ip = !cip.is_loopback() || Self::is_virtual_overlay_ip(cip);
        if ban_by_ip {
            if !self.banned_ips.contains_key(&cip) {
                while self.banned_ips.len() >= MAX_BANNED_IPS {
                    if let Some(oldest_ip) = self.banned_order.pop_front() {
                        self.banned_ips.remove(&oldest_ip);
                    } else {
                        break;
                    }
                }
                self.banned_order.push_back(cip);
            }
            self.banned_ips.insert(cip, reason);
            // AUD5-A02 / AUD14-A01: Remover de `self.peers` TODAS las entradas cuya IP canónica
            // coincida con `cip` para no retener entradas `Banned` ni sesiones paralelas de la misma IP.
            self.peers.retain(|k, _| Self::canonical_ip(k.ip()) != cip);
            // AUD15-B01: Purgar también endpoints PEX cuya IP canónica coincida con la IP baneada.
            self.known_endpoints
                .retain(|ep| Self::endpoint_canonical_ip(ep) != Some(cip));
            return;
        }
        // Solo `127.0.0.1` local se banea por `SocketAddr`: normalizar clave y garantizar cota estricta `MAX_PEER_BOOK_ENTRIES`.
        let canonical_addr = SocketAddr::new(cip, addr.port());
        if !self.peers.contains_key(&canonical_addr) {
            self.enforce_capacity();
            if self.peers.len() >= MAX_PEER_BOOK_ENTRIES {
                let oldest_banned = self
                    .peers
                    .iter()
                    .filter(|(_, p)| p.status == PeerStatus::Banned)
                    .min_by_key(|(_, p)| p.last_seen)
                    .map(|(a, _)| *a);
                if let Some(victim) = oldest_banned {
                    self.peers.remove(&victim);
                } else {
                    return;
                }
            }
        }
        let entry = self
            .peers
            .entry(canonical_addr)
            .or_insert_with(|| PeerInfo::new(canonical_addr));
        entry.status = PeerStatus::Banned;
        entry.ban_reason = Some(reason);
        entry.authenticated = false;
    }

    /// Comprueba si una dirección IP o `SocketAddr` se encuentra actualmente baneada.
    pub fn is_banned(&self, addr: &SocketAddr) -> bool {
        let cip = Self::canonical_ip(addr.ip());
        if (!cip.is_loopback() || Self::is_virtual_overlay_ip(cip))
            && self.banned_ips.contains_key(&cip)
        {
            return true;
        }
        let canonical_addr = SocketAddr::new(cip, addr.port());
        self.peers
            .get(addr)
            .or_else(|| self.peers.get(&canonical_addr))
            .map(|p| p.status == PeerStatus::Banned)
            .unwrap_or(false)
    }

    /// A-01: Reserva atómicamente un cupo entrante (`PeerStatus::Connecting`, `is_inbound = true`)
    /// antes de hacer `tokio::spawn`, cerrando la condición de carrera TOCTOU bajo ráfagas concurrentes.
    pub fn try_reserve_inbound(
        &mut self,
        addr: SocketAddr,
        max_per_ip: usize,
        max_inbound_slots: usize,
        enforce_ip_limit: bool,
    ) -> bool {
        if self.is_banned(&addr) {
            return false;
        }
        // AUD9-A10: No sobrescribir metadatos ni transcript de una sesión ya `Active` ante conexión duplicada.
        if let Some(existing) = self.peers.get(&addr) {
            if existing.status == PeerStatus::Active {
                return false;
            }
        }
        if enforce_ip_limit && self.count_active_or_connecting_for_ip(addr.ip()) >= max_per_ip {
            return false;
        }
        if enforce_ip_limit {
            if let Some(subnet) = Self::subnet_key(addr.ip()) {
                let subnet_limit = MAX_INBOUND_PER_SUBNET.max(max_per_ip);
                if self.count_active_or_connecting_for_subnet(subnet) >= subnet_limit {
                    return false;
                }
            }
        }
        if self.count_inbound_active_or_connecting() >= max_inbound_slots {
            return false;
        }
        if !self.peers.contains_key(&addr) {
            self.enforce_capacity();
            if self.peers.len() >= MAX_PEER_BOOK_ENTRIES {
                return false;
            }
        }
        let entry = self.peers.entry(addr).or_insert_with(|| PeerInfo::new(addr));
        if entry.status == PeerStatus::Banned
            || entry.status == PeerStatus::Active
            || entry.status == PeerStatus::Connecting
        {
            return false;
        }
        entry.status = PeerStatus::Connecting;
        entry.is_inbound = true;
        true
    }

    /// Libera una reserva `PeerStatus::Connecting` si la negociación falló antes de promocionar a `Active`.
    pub fn release_connecting(&mut self, addr: &SocketAddr) {
        if let Some(peer) = self.peers.get_mut(addr) {
            if peer.status == PeerStatus::Connecting {
                peer.status = PeerStatus::Disconnected;
                peer.is_inbound = false;
            }
        }
    }

    /// Cuenta cuántas conexiones activas o en curso (`Connecting`) existen desde una misma `IpAddr`.
    pub fn count_active_or_connecting_for_ip(&self, ip: IpAddr) -> usize {
        let cip = Self::canonical_ip(ip);
        self.peers
            .iter()
            .filter(|(addr, p)| {
                Self::canonical_ip(addr.ip()) == cip
                    && (p.status == PeerStatus::Active || p.status == PeerStatus::Connecting)
            })
            .count()
    }

    /// Cuenta cuántas conexiones entrantes activas o en curso (`Connecting`) existen actualmente.
    pub fn count_inbound_active_or_connecting(&self) -> usize {
        self.peers
            .values()
            .filter(|p| {
                p.is_inbound
                    && (p.status == PeerStatus::Active || p.status == PeerStatus::Connecting)
            })
            .count()
    }

    /// Cuenta cuántas conexiones activas existen desde una misma `IpAddr`.
    pub fn count_active_for_ip(&self, ip: IpAddr) -> usize {
        let cip = Self::canonical_ip(ip);
        self.peers
            .iter()
            .filter(|(addr, p)| Self::canonical_ip(addr.ip()) == cip && p.status == PeerStatus::Active)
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

#[cfg(test)]
mod aud5_peer_book_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_aud5_a02_ban_and_add_peer_enforce_strict_capacity_cap() {
        let mut book = PeerBook::new();
        // Banear más de MAX_PEER_BOOK_ENTRIES IPs externas no debe llenar `self.peers` ni bloquear nuevos entrantes
        for i in 0..(MAX_PEER_BOOK_ENTRIES + 256) {
            let b2 = ((i >> 8) & 0xFF) as u8;
            let b3 = (i & 0xFF) as u8;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, b2, b3)), 9001);
            book.ban(addr, "spam".into());
        }
        assert!(book.peers.len() <= MAX_PEER_BOOK_ENTRIES);

        // Banear más de MAX_PEER_BOOK_ENTRIES puertos en 127.0.0.1 tampoco debe exceder la cota
        for port in 10_000u16..(10_000 + MAX_PEER_BOOK_ENTRIES as u16 + 100) {
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            book.ban(addr, "local_spam".into());
        }
        assert!(book.peers.len() <= MAX_PEER_BOOK_ENTRIES);

        // add_peer tampoco debe exceder MAX_PEER_BOOK_ENTRIES
        for i in 0..100u16 {
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, (i % 250) as u8)), 9001 + i);
            book.add_peer(addr);
        }
        assert!(book.peers.len() <= MAX_PEER_BOOK_ENTRIES);
    }

    #[test]
    fn test_aud7_m02_mark_active_with_meta_returns_false_for_banned_peer() {
        let mut book = PeerBook::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), 9001);
        book.ban(addr, "toctou_ban_test".into());
        let activated = book.mark_active_with_meta(
            addr,
            9001,
            BlockHeight::new(10),
            1_000,
            true,
            None,
        );
        assert!(
            !activated,
            "AUD7-M02: mark_active_with_meta debe retornar false para una IP baneada"
        );
        assert!(book.is_banned(&addr));
    }

    #[test]
    fn test_aud7_m07_subnet_inbound_limit_and_fifo_ban_eviction() {
        let mut book = PeerBook::new();
        // 4 IPs distintas dentro de la misma subred /24 IPv4 permitidas; la 5.ª rechazada
        for host in 1u8..=4 {
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, host)), 9001);
            assert!(book.try_reserve_inbound(addr, 2, 32, true));
        }
        let fifth_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 9001);
        assert!(
            !book.try_reserve_inbound(fifth_v4, 2, 32, true),
            "AUD7-M07: 5.ª IP del mismo /24 debe rechazarse"
        );

        // 4 prefijos /64 distintos dentro del mismo /48 IPv6 permitidos; el 5.º rechazado
        for sub in 1u16..=4 {
            let ip = std::net::Ipv6Addr::new(0x2001, 0x0db8, 0x1234, sub, 0, 0, 0, 1);
            let addr = SocketAddr::new(IpAddr::V6(ip), 9001);
            assert!(book.try_reserve_inbound(addr, 2, 32, true));
        }
        let fifth_v6 = SocketAddr::new(
            IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0x0db8, 0x1234, 5, 0, 0, 0, 1)),
            9001,
        );
        assert!(
            !book.try_reserve_inbound(fifth_v6, 2, 32, true),
            "AUD7-M07: 5.ª IP del mismo /48 IPv6 debe rechazarse"
        );
    }

    #[test]
    fn test_aud9_a10_duplicate_connection_does_not_destroy_active_peer_book() {
        let mut book = PeerBook::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)), 9001);
        let t1 = rots_crypto_hash::hash512(b"session_transcript_1");
        let t2 = rots_crypto_hash::hash512(b"session_transcript_2");

        assert!(book.mark_active_with_meta(addr, 9001, BlockHeight::new(10), 100, false, Some(t1)));
        book.mark_authenticated(&addr);
        book.set_peer_subscribed_topics(&addr, &[0, 3]);

        // Intento duplicado sobre sesión ya Active debe retornar false sin sobrescribir transcript ni auth
        assert!(
            !book.mark_active_with_meta(addr, 9999, BlockHeight::new(1), 200, true, Some(t2)),
            "AUD9-A10: mark_active_with_meta no debe sobrescribir una sesión ya Active"
        );
        let info = book.get_peer(&addr).unwrap();
        assert_eq!(info.status, PeerStatus::Active);
        assert!(info.authenticated);
        assert_eq!(info.session_transcript, Some(t1));
        assert!(info.subscribed_topics.contains(&3));
    }

    #[test]
    fn test_aud9_m15_known_endpoints_brackets_ipv6() {
        let mut book = PeerBook::new();
        let ip6 = std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
        let addr = SocketAddr::new(IpAddr::V6(ip6), 44123);
        assert!(book.mark_active_with_meta(addr, 9001, BlockHeight::new(5), 100, false, None));

        let eps = book.known_endpoints(10);
        assert!(
            eps.iter().any(|e| e == "[2001:db8::1]:9001"),
            "AUD9-M15: known_endpoints debe formatear IPv6 con corchetes, recibido: {:?}",
            eps
        );
        // Debe ser parseable directamente como SocketAddr
        assert!(eps[0].parse::<SocketAddr>().is_ok());
    }

    #[test]
    fn test_aud13_a03_ipv4_mapped_ipv6_ban_and_quota_normalized() {
        let mut book = PeerBook::new();
        let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let v4_mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 77).to_ipv6_mapped());
        assert_eq!(PeerBook::canonical_ip(v4_mapped), v4);

        let v4_addr = SocketAddr::new(v4, 9001);
        let mapped_addr = SocketAddr::new(v4_mapped, 9002);

        // Cuota por IP compartida entre forma IPv4 y ::ffff:IPv4
        assert!(book.try_reserve_inbound(v4_addr, 1, 32, true));
        assert_eq!(book.count_active_or_connecting_for_ip(v4_mapped), 1);
        assert!(
            !book.try_reserve_inbound(mapped_addr, 1, 32, true),
            "AUD13-A03: ::ffff:IPv4 no debe eludir la cuota por IP"
        );
        assert!(book.mark_active_with_meta(v4_addr, 9001, BlockHeight::new(1), 100, true, None));
        assert_eq!(book.count_active_for_ip(v4_mapped), 1);

        // Baneo cruzado: banear ::ffff:IPv4 bloquea también IPv4 pura
        book.ban(mapped_addr, "mapped_ban".into());
        assert!(book.is_banned(&v4_addr));
        assert!(book.is_banned(&mapped_addr));

        // ::ffff:127.0.0.1 debe tratarse como loopback (solo baneo por SocketAddr y sin SubnetKey)
        let loopback_mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 9003);
        let loopback_other = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9004);
        assert_eq!(PeerBook::subnet_key(loopback_mapped.ip()), None);
        book.ban(loopback_mapped, "local_mapped_ban".into());
        assert!(book.is_banned(&loopback_mapped));
        assert!(!book.is_banned(&loopback_other));
    }

    #[test]
    fn test_aud14_a01_ban_removes_all_entries_for_canonical_ip() {
        let mut book = PeerBook::new();
        let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        let v4_mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 99).to_ipv6_mapped());
        let addr_a = SocketAddr::new(v4, 9001);
        let addr_b = SocketAddr::new(v4, 9002);
        let addr_c = SocketAddr::new(v4_mapped, 9003);
        let other = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 100)), 9001);

        assert!(book.mark_active_with_meta(addr_a, 9001, BlockHeight::new(1), 100, true, None));
        assert!(book.mark_active_with_meta(addr_b, 9002, BlockHeight::new(1), 100, true, None));
        assert!(book.mark_active_with_meta(addr_c, 9003, BlockHeight::new(1), 100, true, None));
        assert!(book.mark_active_with_meta(other, 9001, BlockHeight::new(1), 100, true, None));

        book.ban(addr_a, "ip_ban".into());
        assert!(book.get_peer(&addr_a).is_none());
        assert!(book.get_peer(&addr_b).is_none());
        assert!(book.get_peer(&addr_c).is_none());
        assert!(book.get_peer(&other).is_some());
        assert!(book.is_banned(&addr_a));
        assert!(book.is_banned(&addr_b));
        assert!(book.is_banned(&addr_c));
        assert!(!book.is_banned(&other));
    }

    #[test]
    fn test_aud14_m05_known_endpoints_filters_non_global_and_canonicalizes() {
        let mut book = PeerBook::new();
        // Loopback mapeada y dirección RFC1918 no deben filtrarse hacia PEX
        let mapped_loopback = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 9001);
        let private_rfc1918 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 9001);
        let virtual_onion = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 128, 0, 1)), 9001);
        let public_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 44100);
        let public_v4_mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::new(1, 1, 1, 1).to_ipv6_mapped()), 44200);

        assert!(book.mark_active_with_meta(mapped_loopback, 9001, BlockHeight::new(1), 100, false, None));
        assert!(book.mark_active_with_meta(private_rfc1918, 9001, BlockHeight::new(1), 100, false, None));
        assert!(book.mark_active_with_meta(virtual_onion, 9001, BlockHeight::new(1), 100, false, None));
        assert!(book.mark_active_with_meta(public_v4, 9001, BlockHeight::new(1), 100, false, None));
        assert!(book.mark_active_with_meta(public_v4_mapped, 9002, BlockHeight::new(1), 100, false, None));

        let eps = book.known_endpoints(10);
        assert!(eps.contains(&"8.8.8.8:9001".to_string()), "eps={eps:?}");
        assert!(eps.contains(&"1.1.1.1:9002".to_string()), "eps={eps:?}");
        assert_eq!(eps.len(), 2, "Solo endpoints globales válidos: {eps:?}");
    }

    #[test]
    fn test_aud14_m06_add_known_endpoint_rejects_invalid_pex() {
        let mut book = PeerBook::new();
        book.add_known_endpoint("127.0.0.1:9001".to_string());
        book.add_known_endpoint("192.168.1.5:9001".to_string());
        book.add_known_endpoint("evil.example.com:9001".to_string());
        book.add_known_endpoint("1.1.1.1:0".to_string());
        book.add_known_endpoint("not-an-endpoint".to_string());
        assert!(book.known_endpoints(10).is_empty());

        let onion = format!("{}.onion:9001", "a".repeat(56));
        book.add_known_endpoint(onion.clone());
        book.add_known_endpoint("8.8.4.4:9001".to_string());
        let eps = book.known_endpoints(10);
        assert_eq!(eps, vec![onion, "8.8.4.4:9001".to_string()]);
    }

    #[test]
    fn test_aud14_b01_loopback_ban_normalizes_key() {
        let mut book = PeerBook::new();
        let loopback_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9123);
        let loopback_mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 9123);
        let loopback_other_port = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9124);

        book.ban(loopback_mapped, "local_ban".into());
        assert!(book.get_peer(&loopback_v4).is_some(), "La clave debe almacenarse normalizada");
        assert!(book.get_peer(&loopback_mapped).is_none());
        assert!(book.is_banned(&loopback_v4));
        assert!(book.is_banned(&loopback_mapped));
        assert!(!book.is_banned(&loopback_other_port));
    }

    #[test]
    fn test_aud15_b01_ban_purges_known_endpoints_and_blocks_readd() {
        let mut book = PeerBook::new();
        let clearnet_ep = "8.8.4.4:9001".to_string();
        let clearnet_mapped_ep = "[::ffff:8.8.4.4]:9002".to_string();
        let keep_ep = "1.1.1.1:9001".to_string();
        let onion_host = format!("{}.onion", "a".repeat(56));
        let onion_ep = format!("{onion_host}:9001");
        let i2p_host = format!("{}.b32.i2p", "b".repeat(52));
        let i2p_ep = format!("{i2p_host}:9001");

        book.add_known_endpoint(clearnet_ep.clone());
        book.add_known_endpoint(clearnet_mapped_ep.clone());
        book.add_known_endpoint(keep_ep.clone());
        book.add_known_endpoint(onion_ep.clone());
        book.add_known_endpoint(i2p_ep.clone());
        assert_eq!(book.known_endpoints(10).len(), 5);

        // Banear clearnet por IPv4 purga también el equivalente mapeado en IPv6.
        book.ban("8.8.4.4:12345".parse().unwrap(), "abuse".into());
        // Banear .onion y .b32.i2p por sus direcciones virtuales.
        let onion_vaddr = crate::transport::PeerConnector::derive_virtual_addr(&onion_host, 9001);
        let i2p_vaddr = crate::transport::PeerConnector::derive_i2p_virtual_addr(&i2p_host, 9001);
        book.ban(onion_vaddr, "onion_abuse".into());
        book.ban(i2p_vaddr, "i2p_abuse".into());

        assert_eq!(book.known_endpoints(10), vec![keep_ep.clone()]);

        // Intentar re-añadir endpoints baneados debe ser rechazado silenciosamente.
        book.add_known_endpoint(clearnet_ep);
        book.add_known_endpoint(clearnet_mapped_ep);
        book.add_known_endpoint(onion_ep);
        book.add_known_endpoint(i2p_ep);
        assert_eq!(book.known_endpoints(10), vec![keep_ep]);
    }
}
