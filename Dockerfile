# Rots Multi-Stage Dockerfile (Producción & Redundancia Distribuida)

# --- Etapa 1: Compilador en entorno Rust optimizado ---
FROM rust:bookworm AS builder

WORKDIR /build

# Copiar manifiestos y código fuente
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

# Compilación optimizada y reproducible en release del binario rots-node
RUN cargo build --release --locked -p rots-node

# --- Etapa 2: Imagen mínima y segura para ejecución ---
FROM debian:bookworm-slim AS runner

# Dependencias mínimas del sistema
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Crear usuario sin privilegios para ejecución segura
RUN useradd -m -u 1000 -U rots

WORKDIR /rots
RUN chown -R rots:rots /rots

# Copiar el binario compilado desde el builder
COPY --from=builder /build/target/release/rots-node /usr/local/bin/rots-node

# Permisos ejecutables
RUN chmod +x /usr/local/bin/rots-node

USER rots

# Puertos P2P (9001-9004) y JSON-RPC (8545-8548) expuestos por defecto
EXPOSE 9001 9002 9003 9004 8545 8546 8547 8548

ENTRYPOINT ["rots-node"]
CMD ["start"]
