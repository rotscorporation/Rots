//! Servidor HTTP asíncrono sobre Tokio para atender llamadas JSON-RPC 2.0.
//!
//! Diseñado para soportar transacciones de gran tamaño con firmas post-cuánticas ML-DSA-87 / Falcon-1024,
//! fragmentación TCP en redes reales, ejecución no bloqueante (`spawn_blocking`) y protección contra DoS.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use super::http::{HttpProcessor, RpcHttpConfig};
use super::methods::RpcContext;

/// Tamaño máximo permitido para el cuerpo de una petición HTTP (4 MB, acorde a límite de hex_decode; ALTA-09).
pub const MAX_REQUEST_SIZE: usize = 4 * 1024 * 1024;

/// Tamaño máximo permitido para las cabeceras HTTP (64 KB).
pub const MAX_HEADERS_SIZE: usize = 64 * 1024;

/// Timeout máximo de lectura por conexión (30 segundos) para mitigar ataques Slowloris.
pub const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Timeout máximo de escritura por conexión (10 segundos).
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Límite máximo de conexiones simultáneas concurrentes para prevenir saturación de descriptores (VULN-10).
pub const MAX_CONCURRENT_CONNECTIONS: usize = 256;

/// Límite máximo de peticiones por minuto por cada dirección IP individual (VULN-10).
pub const MAX_REQUESTS_PER_MINUTE_PER_IP: u32 = 120;

/// Límite máximo global de peticiones por minuto entre todas las IPs (AUD17-M06).
pub const MAX_GLOBAL_REQUESTS_PER_MINUTE: u32 = 12_000;

/// Número máximo de buckets de IP rastreados simultáneamente en la ventana de un minuto.
const MAX_TRACKED_IPS: usize = 10_000;

/// Normaliza direcciones IP para rate-limiting: agrupa IPv6 por prefijo `/64` (A-04)
/// y desenvuelve direcciones IPv4-mapped (`::ffff:a.b.c.d`).
#[inline]
fn normalize_rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                let masked = u128::from(v6) & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000u128;
                IpAddr::V6(std::net::Ipv6Addr::from(masked))
            }
        }
    }
}

/// Estado interno del limitador de tasa con GC acotado por minuto y cota dura sin desalojo activo (AUD7-M10 / AUD17-M06).
#[derive(Default)]
struct RateLimiterState {
    buckets: HashMap<IpAddr, (u64, u32)>,
    order: std::collections::VecDeque<IpAddr>,
    last_gc_minute: u64,
    global_window: u64,
    global_count: u32,
}

/// Limitador de tasa en memoria por ventana de minuto para cada IP (o subred `/64` en IPv6).
#[derive(Clone, Default)]
struct IpRateLimiter {
    state: Arc<Mutex<RateLimiterState>>,
}

impl IpRateLimiter {
    fn check_and_increment(&self, ip: IpAddr) -> bool {
        let bucket_ip = normalize_rate_limit_ip(ip);
        let now_epoch_minute = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            / 60;

        let mut lock = self.state.lock().unwrap_or_else(|e| e.into_inner());

        // AUD17-M06: Contador global por minuto para acotar carga agregada aunque roten miles de IPs.
        if lock.global_window != now_epoch_minute {
            lock.global_window = now_epoch_minute;
            lock.global_count = 0;
        }
        if lock.global_count >= MAX_GLOBAL_REQUESTS_PER_MINUTE {
            return false;
        }

        // A-17 / A-04 / AUD7-M10 / AUD17-M06: Cota dura de 10.000 buckets con GC a lo sumo una vez por minuto.
        // No se desalojan buckets activos del minuto en curso: las IPs nuevas se rechazan hasta el siguiente minuto.
        if lock.buckets.len() >= MAX_TRACKED_IPS && !lock.buckets.contains_key(&bucket_ip) {
            if now_epoch_minute > lock.last_gc_minute {
                lock.last_gc_minute = now_epoch_minute;
                lock.buckets.retain(|_, (win, _)| *win >= now_epoch_minute);
                let live_keys = &lock.buckets;
                let mut new_order = std::collections::VecDeque::with_capacity(live_keys.len());
                for k in lock.order.iter().copied() {
                    if live_keys.contains_key(&k) {
                        new_order.push_back(k);
                    }
                }
                lock.order = new_order;
            }
            if lock.buckets.len() >= MAX_TRACKED_IPS {
                return false;
            }
        }

        let is_new = !lock.buckets.contains_key(&bucket_ip);
        if is_new {
            lock.order.push_back(bucket_ip);
        }
        let entry = lock.buckets.entry(bucket_ip).or_insert((now_epoch_minute, 0));
        if entry.0 == now_epoch_minute {
            if entry.1 >= MAX_REQUESTS_PER_MINUTE_PER_IP {
                return false;
            }
            entry.1 += 1;
        } else {
            *entry = (now_epoch_minute, 1);
        }
        lock.global_count += 1;
        true
    }
}

const READ_CHUNK_SIZE: usize = 8192;

#[derive(Debug)]
enum HttpReadError {
    HeaderTooLarge,
    PayloadTooLarge,
    InvalidContentLength,
    MissingHostHeader,
    Unauthorized,
    ConnectionClosed,
    PrematureEof,
    Io(#[allow(dead_code)] std::io::Error),
}

/// Servidor HTTP JSON-RPC para la red Rots.
pub struct RpcServer {
    pub listen_addr: SocketAddr,
    pub context: RpcContext,
    pub http_config: RpcHttpConfig,
}

impl RpcServer {
    pub fn new(listen_addr: SocketAddr, context: RpcContext) -> Self {
        let auth_token = std::env::var("ROTS_RPC_AUTH_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let cors_allowed_origin = std::env::var("ROTS_RPC_CORS_ORIGIN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let allowed_hosts = std::env::var("ROTS_RPC_ALLOWED_HOSTS")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let is_loopback = listen_addr.ip().is_loopback();
        Self {
            listen_addr,
            context,
            http_config: RpcHttpConfig {
                auth_token,
                cors_allowed_origin,
                allowed_hosts,
                is_loopback,
            },
        }
    }

    pub fn with_http_config(mut self, http_config: RpcHttpConfig) -> Self {
        self.http_config = http_config;
        self
    }

    /// Inicia el bucle asíncrono del servidor escuchando conexiones HTTP con control de concurrencia y rate limit.
    pub async fn run(self, is_running: Arc<AtomicBool>) -> Result<(), String> {
        let allow_public_unauth = std::env::var("ROTS_RPC_ALLOW_UNAUTHENTICATED_PUBLIC")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if !self.listen_addr.ip().is_loopback()
            && self.http_config.auth_token.is_none()
            && !allow_public_unauth
        {
            return Err(format!(
                "Seguridad RPC: prohibido exponer JSON-RPC en interfaz no-loopback ({}) sin ROTS_RPC_AUTH_TOKEN configurado. Configure ROTS_RPC_AUTH_TOKEN o vincule a 127.0.0.1.",
                self.listen_addr
            ));
        }

        let listener = TcpListener::bind(self.listen_addr)
            .await
            .map_err(|e| format!("Fallo al vincular servidor RPC en {}: {}", self.listen_addr, e))?;

        println!("[Rots RPC] Servidor JSON-RPC 2.0 escuchando en http://{}", self.listen_addr);

        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
        let rate_limiter = IpRateLimiter::default();
        let http_cfg = Arc::new(self.http_config);

        while is_running.load(Ordering::Relaxed) {
            tokio::select! {
                res = listener.accept() => {
                    let (mut stream, remote_addr) = match res {
                        Ok(pair) => pair,
                        Err(e) => {
                            eprintln!("[Rots RPC] Error transitorio en listener.accept(): {}", e);
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    // AUD-B08 / AUD8-M01: Evaluar rate limit ANTES de adquirir permiso del semáforo principal
                    // y responder 429 de forma estrictamente no bloqueante (`try_write`) para evitar DoS HOL en `accept()`.
                    if !rate_limiter.check_and_increment(remote_addr.ip()) {
                        let body = "Too Many Requests: Rate limit exceeded (120 req/min)";
                        let resp = format!(
                            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nRetry-After: 60\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.try_write(resp.as_bytes());
                        drop(stream);
                        continue;
                    }

                    let permit = match semaphore.clone().try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => {
                            // Sin tokio::spawn ilimitado ante saturación: descartar conexión inmediatamente (anti-OOM)
                            drop(stream);
                            continue;
                        }
                    };

                    let ctx = self.context.clone();
                    let cfg = Arc::clone(&http_cfg);
                    tokio::spawn(async move {
                        let _permit = permit;
                        Self::handle_connection(&mut stream, ctx, cfg).await;
                    });
                }
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
        }

        println!("[Rots RPC] Servidor JSON-RPC detenido ordenadamente.");
        Ok(())
    }

    /// Gestiona una conexión individual ejecutando la lógica síncrona/criptográfica en `spawn_blocking`.
    async fn handle_connection(
        stream: &mut TcpStream,
        ctx: RpcContext,
        cfg: Arc<RpcHttpConfig>,
    ) {
        let resp = match timeout(READ_TIMEOUT, Self::read_http_request(stream, &cfg)).await {
            Ok(Ok(payload)) => {
                match tokio::task::spawn_blocking(move || {
                    HttpProcessor::process_http_request_with_config(&payload, &ctx, &cfg)
                })
                .await
                {
                    Ok(response) => response,
                    Err(_) => "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: 21\r\nConnection: close\r\n\r\nInternal Server Error".to_string(),
                }
            }
            Ok(Err(HttpReadError::Unauthorized)) => {
                // M-14: Content-Length exacto (73 bytes)
                let body = "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,\"message\":\"Unauthorized\"},\"id\":0}";
                format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            }
            Ok(Err(HttpReadError::PayloadTooLarge)) => {
                "HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain\r\nContent-Length: 17\r\nConnection: close\r\n\r\nPayload Too Large".to_string()
            }
            Ok(Err(HttpReadError::HeaderTooLarge)) => {
                "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: text/plain\r\nContent-Length: 31\r\nConnection: close\r\n\r\nRequest Header Fields Too Large".to_string()
            }
            Ok(Err(HttpReadError::InvalidContentLength)) => {
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 22\r\nConnection: close\r\n\r\nInvalid Content-Length".to_string()
            }
            Ok(Err(HttpReadError::MissingHostHeader)) => {
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 19\r\nConnection: close\r\n\r\nMissing Host header".to_string()
            }
            Ok(Err(HttpReadError::ConnectionClosed)) => return,
            Ok(Err(HttpReadError::PrematureEof)) | Ok(Err(HttpReadError::Io(_))) => {
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Request".to_string()
            }
            Err(_) => {
                "HTTP/1.1 408 Request Timeout\r\nContent-Type: text/plain\r\nContent-Length: 15\r\nConnection: close\r\n\r\nRequest Timeout".to_string()
            }
        };

        let _ = timeout(WRITE_TIMEOUT, async {
            stream.write_all(resp.as_bytes()).await?;
            stream.flush().await
        })
        .await;
    }

    async fn read_http_request(
        stream: &mut TcpStream,
        cfg: &RpcHttpConfig,
    ) -> Result<String, HttpReadError> {
        let mut accumulated: Vec<u8> = Vec::with_capacity(READ_CHUNK_SIZE * 2);
        let mut chunk = [0u8; READ_CHUNK_SIZE];
        let mut header_end_info: Option<(usize, usize)> = None;

        while header_end_info.is_none() {
            if accumulated.len() > MAX_HEADERS_SIZE {
                return Err(HttpReadError::HeaderTooLarge);
            }

            let n = stream.read(&mut chunk).await.map_err(HttpReadError::Io)?;
            if n == 0 {
                if accumulated.is_empty() {
                    return Err(HttpReadError::ConnectionClosed);
                } else {
                    return Err(HttpReadError::PrematureEof);
                }
            }

            // A-17: Escaneo lineal O(N) solo sobre el tramo recién llegado (anti-O(N^2))
            let prev_len = accumulated.len();
            accumulated.extend_from_slice(&chunk[..n]);
            let search_start = prev_len.saturating_sub(3);

            // AUD9-B09: Seleccionar el delimitador HTTP más temprano (`\r\n\r\n` vs `\n\n`) por índice mínimo.
            let crlf_pos = Self::find_subsequence(&accumulated[search_start..], b"\r\n\r\n")
                .map(|rel| (search_start + rel, search_start + rel + 4));
            let lf_pos = Self::find_subsequence(&accumulated[search_start..], b"\n\n")
                .map(|rel| (search_start + rel, search_start + rel + 2));
            header_end_info = match (crlf_pos, lf_pos) {
                (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
        }

        let (headers_end_pos, body_start_pos) = header_end_info.unwrap();
        let headers_bytes = &accumulated[..headers_end_pos];
        let headers_str = String::from_utf8_lossy(headers_bytes);

        let first_line = headers_str.lines().next().unwrap_or("");
        // AUD16-A04: En HTTP/1.1 exigir presencia de cabecera `Host` para impedir evasión de validación anti-DNS-Rebinding.
        if first_line.contains("HTTP/1.1") && HttpProcessor::extract_header(&headers_str, "host").is_none() {
            return Err(HttpReadError::MissingHostHeader);
        }
        if first_line.starts_with("OPTIONS ") || first_line.starts_with("GET ") {
            return Ok(String::from_utf8_lossy(&accumulated[..body_start_pos]).into_owned());
        }

        // Autenticación Bearer en tiempo constante ANTES de leer hasta 16 MiB de cuerpo (AUD4-M04)
        if let Some(ref expected_token) = cfg.auth_token {
            if !HttpProcessor::verify_bearer_token(&headers_str, expected_token) {
                return Err(HttpReadError::Unauthorized);
            }
        }

        let content_length = Self::parse_content_length(&headers_str)?;

        if content_length > MAX_REQUEST_SIZE {
            return Err(HttpReadError::PayloadTooLarge);
        }

        let target_total_len = body_start_pos
            .checked_add(content_length)
            .ok_or(HttpReadError::PayloadTooLarge)?;

        if target_total_len > MAX_REQUEST_SIZE + MAX_HEADERS_SIZE {
            return Err(HttpReadError::PayloadTooLarge);
        }

        while accumulated.len() < target_total_len {
            let needed = target_total_len - accumulated.len();
            let to_read = needed.min(chunk.len());
            let n = stream
                .read(&mut chunk[..to_read])
                .await
                .map_err(HttpReadError::Io)?;
            if n == 0 {
                return Err(HttpReadError::PrematureEof);
            }
            accumulated.extend_from_slice(&chunk[..n]);
        }

        accumulated.truncate(target_total_len);
        Ok(String::from_utf8(accumulated)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }

    fn parse_content_length(headers: &str) -> Result<usize, HttpReadError> {
        let mut parsed: Option<usize> = None;
        for line in headers.lines() {
            let trimmed = line.trim();
            if let Some(colon_idx) = trimmed.find(':') {
                let key = trimmed[..colon_idx].trim();
                if key.eq_ignore_ascii_case("content-length") {
                    let val_str = trimmed[colon_idx + 1..].trim();
                    let length = val_str
                        .parse::<usize>()
                        .map_err(|_| HttpReadError::InvalidContentLength)?;
                    if let Some(prev) = parsed {
                        if prev != length {
                            return Err(HttpReadError::InvalidContentLength);
                        }
                    } else {
                        parsed = Some(length);
                    }
                }
            }
        }
        Ok(parsed.unwrap_or(0))
    }

    fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|window| window == needle)
    }
}

#[cfg(test)]
mod rate_limit_tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn test_a04_ipv6_slash64_normalization_prevents_bypass() {
        let limiter = IpRateLimiter::default();
        // Dos IPs distintas dentro del mismo prefijo /64 comparten el mismo cupo
        for i in 0..MAX_REQUESTS_PER_MINUTE_PER_IP {
            let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x2222, 0, 0, 0, i as u16 + 1));
            assert!(limiter.check_and_increment(ip));
        }
        let next_in_same_64 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x2222, 0xffff, 0, 0, 1));
        assert!(!limiter.check_and_increment(next_in_same_64));

        // Otro prefijo /64 legítimo no queda bloqueado
        let legit_other = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x9999, 0x8888, 0, 0, 0, 1));
        assert!(limiter.check_and_increment(legit_other));
    }

    #[test]
    fn test_aud17_m06_saturation_does_not_evict_active_rate_limited_ip() {
        let limiter = IpRateLimiter::default();
        let limited_ip = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1));
        for _ in 0..MAX_REQUESTS_PER_MINUTE_PER_IP {
            assert!(limiter.check_and_increment(limited_ip));
        }
        assert!(!limiter.check_and_increment(limited_ip));

        // Llenar el resto de MAX_TRACKED_IPS (ya hay 1 bucket para limited_ip)
        for i in 1..MAX_TRACKED_IPS {
            let b = ((i >> 16) & 0xff) as u8;
            let c = ((i >> 8) & 0xff) as u8;
            let d = (i & 0xff) as u8;
            let flood_ip = IpAddr::V4(std::net::Ipv4Addr::new(10, b, c, d));
            assert!(limiter.check_and_increment(flood_ip));
        }

        // Una nueva IP adicional en el mismo minuto debe rechazarse sin desalojar buckets activos
        let extra_ip = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 99));
        assert!(!limiter.check_and_increment(extra_ip));

        // La IP previamente limitada debe seguir bloqueada en el mismo minuto
        assert!(!limiter.check_and_increment(limited_ip));
    }
}
