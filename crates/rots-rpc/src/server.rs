//! Servidor HTTP asíncrono sobre Tokio para atender llamadas JSON-RPC 2.0.
//!
//! Diseñado para soportar transacciones de gran tamaño con firmas post-cuánticas ML-DSA-87 / Falcon-1024,
//! fragmentación TCP en redes reales y protección contra ataques DoS (memoria y Slowloris).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use super::http::HttpProcessor;
use super::methods::RpcContext;

/// Tamaño máximo permitido para el cuerpo de una petición HTTP (16 MB).
/// Suficiente para soportar transacciones con múltiples entradas de firmas post-cuánticas PQC
/// o bloques completos, previniendo ataques DoS por agotamiento de memoria.
pub const MAX_REQUEST_SIZE: usize = 16 * 1024 * 1024;

/// Tamaño máximo permitido para las cabeceras HTTP (64 KB).
pub const MAX_HEADERS_SIZE: usize = 64 * 1024;

/// Timeout máximo de lectura por conexión (30 segundos) para mitigar ataques Slowloris.
pub const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Límite máximo de conexiones simultáneas concurrentes para prevenir saturación de descriptores (VULN-10).
pub const MAX_CONCURRENT_CONNECTIONS: usize = 256;

/// Límite máximo de peticiones por minuto por cada dirección IP individual (VULN-10).
pub const MAX_REQUESTS_PER_MINUTE_PER_IP: u32 = 120;

/// Limitador de tasa en memoria por ventana de minuto para cada IP.
#[derive(Clone, Default)]
struct IpRateLimiter {
    state: Arc<Mutex<HashMap<IpAddr, (u64, u32)>>>,
}

impl IpRateLimiter {
    fn check_and_increment(&self, ip: IpAddr) -> bool {
        let now_epoch_minute = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() / 60;

        let mut lock = self.state.lock().unwrap();
        if lock.len() > 10_000 {
            lock.retain(|_, (win, _)| *win >= now_epoch_minute);
        }

        let entry = lock.entry(ip).or_insert((now_epoch_minute, 0));
        if entry.0 == now_epoch_minute {
            if entry.1 >= MAX_REQUESTS_PER_MINUTE_PER_IP {
                return false;
            }
            entry.1 += 1;
            true
        } else {
            *entry = (now_epoch_minute, 1);
            true
        }
    }
}

/// Tamaño del búfer temporal para lecturas de fragmentos TCP (8 KB).
const READ_CHUNK_SIZE: usize = 8192;

/// Errores durante la lectura asíncrona de la petición HTTP.
#[derive(Debug)]
enum HttpReadError {
    HeaderTooLarge,
    PayloadTooLarge,
    InvalidContentLength,
    ConnectionClosed,
    PrematureEof,
    Io(#[allow(dead_code)] std::io::Error),
}

/// Servidor HTTP JSON-RPC para la red Rots.
pub struct RpcServer {
    pub listen_addr: SocketAddr,
    pub context: RpcContext,
}

impl RpcServer {
    pub fn new(listen_addr: SocketAddr, context: RpcContext) -> Self {
        Self {
            listen_addr,
            context,
        }
    }

    /// Inicia el bucle asíncrono del servidor escuchando conexiones HTTP con control de concurrencia y rate limit.
    pub async fn run(self, is_running: Arc<AtomicBool>) -> Result<(), String> {
        let listener = TcpListener::bind(self.listen_addr)
            .await
            .map_err(|e| format!("Fallo al vincular servidor RPC en {}: {}", self.listen_addr, e))?;

        println!("[Rots RPC] Servidor JSON-RPC 2.0 escuchando en http://{}", self.listen_addr);

        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
        let rate_limiter = IpRateLimiter::default();

        while is_running.load(Ordering::Relaxed) {
            tokio::select! {
                res = listener.accept() => {
                    if let Ok((mut stream, remote_addr)) = res {
                        let permit = match semaphore.clone().try_acquire_owned() {
                            Ok(p) => p,
                            Err(_) => {
                                // Saturación de conexiones concurrentes globales (503 Service Unavailable)
                                tokio::spawn(async move {
                                    let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nRetry-After: 5\r\nConnection: close\r\n\r\nService Unavailable: Max concurrent connections reached";
                                    let _ = stream.write_all(resp.as_bytes()).await;
                                    let _ = stream.flush().await;
                                });
                                continue;
                            }
                        };

                        if !rate_limiter.check_and_increment(remote_addr.ip()) {
                            // Límite de tasa por IP excedido (429 Too Many Requests)
                            tokio::spawn(async move {
                                let _permit = permit;
                                let resp = "HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/plain\r\nRetry-After: 60\r\nConnection: close\r\n\r\nToo Many Requests: Rate limit exceeded (120 req/min)";
                                let _ = stream.write_all(resp.as_bytes()).await;
                                let _ = stream.flush().await;
                            });
                            continue;
                        }

                        let ctx = self.context.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            Self::handle_connection(&mut stream, &ctx).await;
                        });
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(100)) => {
                    // Verificación de parada
                }
            }
        }

        println!("[Rots RPC] Servidor JSON-RPC detenido ordenadamente.");
        Ok(())
    }

    /// Gestiona una conexión individual con lectura completa del stream HTTP y timeout.
    async fn handle_connection(stream: &mut TcpStream, ctx: &RpcContext) {
        match timeout(READ_TIMEOUT, Self::read_http_request(stream)).await {
            Ok(Ok(payload)) => {
                let response = HttpProcessor::process_http_request(&payload, ctx);
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.flush().await;
            }
            Ok(Err(HttpReadError::PayloadTooLarge)) => {
                let resp = "HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain\r\nContent-Length: 17\r\nConnection: close\r\n\r\nPayload Too Large";
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            }
            Ok(Err(HttpReadError::HeaderTooLarge)) => {
                let resp = "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: text/plain\r\nContent-Length: 30\r\nConnection: close\r\n\r\nRequest Header Fields Too Large";
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            }
            Ok(Err(HttpReadError::InvalidContentLength)) => {
                let resp = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 22\r\nConnection: close\r\n\r\nInvalid Content-Length";
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            }
            Ok(Err(HttpReadError::ConnectionClosed)) => {
                // Cliente cerró la conexión sin enviar datos, ignorar
            }
            Ok(Err(HttpReadError::PrematureEof)) | Ok(Err(HttpReadError::Io(_))) => {
                let resp = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Request";
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            }
            Err(_) => {
                // Timeout de lectura (Slowloris attack mitigation)
                let resp = "HTTP/1.1 408 Request Timeout\r\nContent-Type: text/plain\r\nContent-Length: 15\r\nConnection: close\r\n\r\nRequest Timeout";
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            }
        }
    }

    /// Lee una petición HTTP completa de forma asíncrona, reensamblando fragmentos TCP.
    async fn read_http_request(stream: &mut TcpStream) -> Result<String, HttpReadError> {
        let mut accumulated: Vec<u8> = Vec::with_capacity(READ_CHUNK_SIZE * 2);
        let mut chunk = [0u8; READ_CHUNK_SIZE];
        let mut header_end_info: Option<(usize, usize)> = None;

        // Fase 1: Lectura incremental de cabeceras HTTP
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

            accumulated.extend_from_slice(&chunk[..n]);

            if let Some(pos) = Self::find_subsequence(&accumulated, b"\r\n\r\n") {
                header_end_info = Some((pos, pos + 4));
            } else if let Some(pos) = Self::find_subsequence(&accumulated, b"\n\n") {
                header_end_info = Some((pos, pos + 2));
            }
        }

        let (headers_end_pos, body_start_pos) = header_end_info.unwrap();
        let headers_bytes = &accumulated[..headers_end_pos];
        let headers_str = String::from_utf8_lossy(headers_bytes);

        // Si es OPTIONS o GET, no hay cuerpo que esperar
        let first_line = headers_str.lines().next().unwrap_or("");
        if first_line.starts_with("OPTIONS") || first_line.starts_with("GET") {
            return Ok(String::from_utf8_lossy(&accumulated).into_owned());
        }

        // Fase 2: Parseo del encabezado Content-Length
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

        // Fase 3: Lectura asíncrona en bucle del cuerpo hasta completar exactamente Content-Length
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

        Ok(String::from_utf8_lossy(&accumulated).into_owned())
    }

    /// Extrae el valor numérico de Content-Length sin distinguir mayúsculas de minúsculas.
    fn parse_content_length(headers: &str) -> Result<usize, HttpReadError> {
        for line in headers.lines() {
            let trimmed = line.trim();
            if let Some(colon_idx) = trimmed.find(':') {
                let key = trimmed[..colon_idx].trim();
                if key.eq_ignore_ascii_case("content-length") {
                    let val_str = trimmed[colon_idx + 1..].trim();
                    let length = val_str
                        .parse::<usize>()
                        .map_err(|_| HttpReadError::InvalidContentLength)?;
                    return Ok(length);
                }
            }
        }
        // Si no se especifica Content-Length en peticiones con cuerpo, se asume 0
        Ok(0)
    }

    /// Búsqueda de subsecuencia de bytes para delimitadores de protocolo HTTP.
    fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|window| window == needle)
    }
}
