//! Tipos y máquina de estados para Sharding Dinámico a Demanda (*On-Demand Elastic Sharding*)
//! con *Lazy / Idle Shards* (Split + Idle sin Merge destructivo).

use std::collections::BTreeMap;
use std::fmt;

use rots_crypto_hash::{hash512_with_domain, Hash512, MerkleProof, MerkleTree512};
use rots_types::{Amount, BlockHeight};

use crate::block::MAX_BLOCK_WEIGHT_BYTES;
use crate::error::ConsensusTypeError;
use crate::qc::QuorumCertificate;
use crate::view::ViewNumber;

/// Dominio criptográfico para el identificador único de un `CrossShardReceipt`.
pub const DOMAIN_CROSS_SHARD_RECEIPT_ID: &[u8] = b"ROTS-CROSS-SHARD-RECEIPT-ID-V1";
/// Dominio criptográfico para el hash de un `ShardHeaderAnchor`.
pub const DOMAIN_SHARD_HEADER_ANCHOR: &[u8] = b"ROTS-SHARD-HEADER-ANCHOR-V1";
/// Dominio criptográfico para el estado de control de sharding (`ShardControlState`).
pub const DOMAIN_SHARD_CONTROL_STATE: &[u8] = b"ROTS-SHARD-CONTROL-STATE-V1";

/// Capacidad máxima de transacciones STARK por bloque de 10 s en hardware doméstico estándar.
pub const MAX_STARK_TXS_PER_BLOCK: u64 = 6_000;
/// Escala en puntos básicos (100% = 10_000 bps).
pub const OCCUPANCY_BPS_SCALE: u64 = 10_000;
/// Umbral de congestión sostenida en bps (85%).
pub const SPLIT_CONGESTION_THRESHOLD_BPS: u64 = 8_500;
/// Bloques consecutivos de congestión requeridos para disparar `Splitting`.
pub const K_SPLIT_BLOCKS: u32 = 16;
/// Bloques mínimos de warmup antes de activar el nuevo conjunto de shards en frontera de época.
pub const SPLIT_WARMUP_BLOCKS: u64 = 16;
/// Umbral de baja ocupación en bps (15%) para pasar un shard `s >= 1` a estado `Idle`.
pub const IDLE_OCCUPANCY_THRESHOLD_BPS: u64 = 1_500;
/// Bloques consecutivos de baja ocupación sin recibos pendientes para pasar a `Idle`.
pub const K_IDLE_BLOCKS: u32 = 32;
/// Mínimo de validadores BFT por shard en mainnet (guardrail anti-Single-Shard Takeover).
pub const MIN_VALIDATORS_PER_SHARD_MAINNET: usize = 64;
/// Máximo número de shards soportados (potencia de 2, compatible con `u8` en `CompactInputRef` y `topic: u8`).
pub const MAX_ACTIVE_SHARDS: u16 = 64;

/// Identificador canónico de un shard (`ShardId(0)` es siempre el Beacon + Privacy Shard).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShardId(pub u16);

impl ShardId {
    /// Shard 0: Beacon Chain + Privacy Shard (CommitmentTree, NullifierSet, Staking y Control).
    pub const BEACON: Self = Self(0);

    #[inline]
    pub const fn new(id: u16) -> Self {
        Self(id)
    }

    #[inline]
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    #[inline]
    pub const fn is_beacon(self) -> bool {
        self.0 == 0
    }

    /// Convierte el identificador a `topic: u8` para aislamiento GossipSub P2P.
    #[inline]
    pub fn to_topic_u8(self) -> Result<u8, ConsensusTypeError> {
        u8::try_from(self.0).map_err(|_| {
            ConsensusTypeError::InvalidBlockStructure(format!(
                "ShardId({}) excede el rango de topic u8",
                self.0
            ))
        })
    }
}

impl fmt::Display for ShardId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Shard({})", self.0)
    }
}

/// Fase global del sistema de sharding elástico.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ShardPhase {
    /// Modo monolítico inicial ($S = 1$, complejidad y overhead 0 de sharding).
    #[default]
    Monolithic = 0,
    /// Fase de calentamiento previo a duplicar $S \to 2S$ en la siguiente frontera de época.
    Splitting = 1,
    /// Operación multi-shard activa ($S = 2^k \ge 2$) con shards en estado `Active` o `Idle`.
    Sharded = 2,
}

impl ShardPhase {
    pub fn from_u8(v: u8) -> Result<Self, ConsensusTypeError> {
        match v {
            0 => Ok(Self::Monolithic),
            1 => Ok(Self::Splitting),
            2 => Ok(Self::Sharded),
            other => Err(ConsensusTypeError::InvalidBlockStructure(format!(
                "ShardPhase desconocido: {other}"
            ))),
        }
    }
}

/// Estado operativo individual de un shard ($s \ge 1$; Shard 0 permanece siempre `Active`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ShardActivity {
    /// El shard produce bloques normales y ejecuta pruebas STARK.
    #[default]
    Active = 0,
    /// Shard dormido (*Lazy Shard*): no produce bloques llenos ni ejecuta Plonky3;
    /// conserva su estado en disco y despierta inmediatamente al llegar TXs o recibos.
    Idle = 1,
}

impl ShardActivity {
    pub fn from_u8(v: u8) -> Result<Self, ConsensusTypeError> {
        match v {
            0 => Ok(Self::Active),
            1 => Ok(Self::Idle),
            other => Err(ConsensusTypeError::InvalidBlockStructure(format!(
                "ShardActivity desconocido: {other}"
            ))),
        }
    }
}

/// Métricas por shard para transiciones deterministas `Active <-> Idle`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ShardRuntimeMetrics {
    pub activity: ShardActivity,
    pub ema_occupancy_bps: u64,
    pub consecutive_low_blocks: u32,
    pub pending_receipts: u32,
    pub last_active_height: u64,
}

/// Estado de control determinista del Sharding Dinámico a Demanda, actualizado en cada bloque
/// de Shard 0 (Beacon) exclusivamente con aritmética entera (cero punto flotante).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardControlState {
    /// Fase actual (`Monolithic`, `Splitting`, `Sharded`).
    pub phase: ShardPhase,
    /// Número actual de shards activos ($S = 2^k$, inicia en 1).
    pub active_shards: u16,
    /// Objetivo de shards durante `Splitting` (siempre `2 * active_shards`).
    pub target_shards: u16,
    /// EMA entera de ocupación global/máxima en puntos básicos (`0..=10_000`).
    pub ema_occupancy_bps: u64,
    /// Bloques consecutivos con `ema_occupancy_bps >= SPLIT_CONGESTION_THRESHOLD_BPS`.
    pub consecutive_congested_blocks: u32,
    /// Altura de Shard 0 en la que se inició `Splitting` (para cumplir warmup >= 16 bloques).
    pub split_started_height: Option<u64>,
    /// Guardrail configurable de validadores mínimos por shard (`64` en mainnet, menor en testnet).
    pub min_validators_per_shard: usize,
    /// Semilla determinista de la última frontera de época/split para restaurar subcomités tras reinicio (C-03).
    pub last_epoch_seed: Hash512,
    /// Estado `Active`/`Idle` y métricas deterministas por cada shard `0..active_shards`.
    pub shard_metrics: BTreeMap<ShardId, ShardRuntimeMetrics>,
}

impl Default for ShardControlState {
    fn default() -> Self {
        Self::new(MIN_VALIDATORS_PER_SHARD_MAINNET)
    }
}

impl ShardControlState {
    /// Crea el estado inicial en modo `Monolithic` ($S = 1$) con `min_validators_per_shard`.
    pub fn new(min_validators_per_shard: usize) -> Self {
        let mut shard_metrics = BTreeMap::new();
        shard_metrics.insert(
            ShardId::BEACON,
            ShardRuntimeMetrics {
                activity: ShardActivity::Active,
                ema_occupancy_bps: 0,
                consecutive_low_blocks: 0,
                pending_receipts: 0,
                last_active_height: 0,
            },
        );
        Self {
            phase: ShardPhase::Monolithic,
            active_shards: 1,
            target_shards: 1,
            ema_occupancy_bps: 0,
            consecutive_congested_blocks: 0,
            split_started_height: None,
            min_validators_per_shard: min_validators_per_shard.max(1),
            last_epoch_seed: Hash512::ZERO,
            shard_metrics,
        }
    }

    /// Calcula la ocupación dual entera en puntos básicos (`0..=10_000`) de un bloque:
    /// - $u^{\text{bytes}}_h = \lfloor (W^{\text{tx}}_h + |\text{batch\_sig\_proof}|) \cdot 10\,000 / 4\,\text{MiB} \rfloor$
    /// - $u^{\text{tx}}_h = \lfloor \text{stark\_tx\_count}_h \cdot 10\,000 / \text{MAX\_STARK\_TXS\_PER\_BLOCK} \rfloor$
    /// - $u_h = \max(u^{\text{bytes}}_h, u^{\text{tx}}_h)$ (acotado a `10_000`).
    pub fn compute_block_occupancy_bps(
        tx_weight_bytes: usize,
        batch_sig_proof_bytes: usize,
        stark_tx_count: u64,
    ) -> u64 {
        let total_bytes = (tx_weight_bytes as u128).saturating_add(batch_sig_proof_bytes as u128);
        let u_bytes = total_bytes
            .saturating_mul(OCCUPANCY_BPS_SCALE as u128)
            .checked_div(MAX_BLOCK_WEIGHT_BYTES as u128)
            .unwrap_or(0)
            .min(OCCUPANCY_BPS_SCALE as u128) as u64;

        let u_tx = (stark_tx_count as u128)
            .saturating_mul(OCCUPANCY_BPS_SCALE as u128)
            .checked_div(MAX_STARK_TXS_PER_BLOCK as u128)
            .unwrap_or(0)
            .min(OCCUPANCY_BPS_SCALE as u128) as u64;

        u_bytes.max(u_tx)
    }

    /// Aplica el suavizado EMA entero: $\text{ema}_h = \lfloor (7 \cdot \text{ema}_{h-1} + u_h) / 8 \rfloor$.
    #[inline]
    pub const fn update_ema_bps(prev_ema_bps: u64, sample_bps: u64) -> u64 {
        (7u64.saturating_mul(prev_ema_bps).saturating_add(sample_bps)) / 8
    }

    /// Verifica el guardrail duro anti-Single-Shard Takeover:
    /// `eligible_validators >= (2 * S) * min_validators_per_shard` y `2 * S <= MAX_ACTIVE_SHARDS`.
    #[inline]
    pub fn can_split(&self, eligible_validators: usize) -> bool {
        let next_shards = match self.active_shards.checked_mul(2) {
            Some(s) if s <= MAX_ACTIVE_SHARDS => s,
            _ => return false,
        };
        let required = (next_shards as usize).saturating_mul(self.min_validators_per_shard);
        eligible_validators >= required
    }

    /// Actualiza determinísticamente el estado de control en cada bloque finalizado de Shard 0.
    /// Retorna `true` si se produjo una transición de fase (p. ej. `Monolithic -> Splitting` o `Splitting -> Sharded`).
    pub fn on_beacon_block(
        &mut self,
        height: BlockHeight,
        tx_weight_bytes: usize,
        batch_sig_proof_bytes: usize,
        stark_tx_count: u64,
        eligible_validators: usize,
        is_epoch_boundary: bool,
    ) -> bool {
        self.on_beacon_block_with_shard_occupancy(
            height,
            tx_weight_bytes,
            batch_sig_proof_bytes,
            stark_tx_count,
            0,
            eligible_validators,
            is_epoch_boundary,
        )
    }

    /// Actualiza determinísticamente el estado de control en cada bloque finalizado de Shard 0,
    /// incorporando la ocupación máxima reportada por los anclajes de shards `1..S-1`
    /// (`u_global = u_beacon.max(max_shard_occupancy_bps)`) para que splits `S=2 -> 4 -> 8`
    /// respondan a congestión en cualquier shard.
    #[allow(clippy::too_many_arguments)]
    pub fn on_beacon_block_with_shard_occupancy(
        &mut self,
        height: BlockHeight,
        tx_weight_bytes: usize,
        batch_sig_proof_bytes: usize,
        stark_tx_count: u64,
        max_shard_occupancy_bps: u64,
        eligible_validators: usize,
        is_epoch_boundary: bool,
    ) -> bool {
        let u_beacon = Self::compute_block_occupancy_bps(
            tx_weight_bytes,
            batch_sig_proof_bytes,
            stark_tx_count,
        );
        let u_global = u_beacon.max(max_shard_occupancy_bps.min(OCCUPANCY_BPS_SCALE));
        self.ema_occupancy_bps = Self::update_ema_bps(self.ema_occupancy_bps, u_global);

        // Actualizar métricas del propio Shard 0 (siempre Active)
        let s0 = self.shard_metrics.entry(ShardId::BEACON).or_default();
        s0.activity = ShardActivity::Active;
        s0.ema_occupancy_bps = Self::update_ema_bps(s0.ema_occupancy_bps, u_beacon);
        s0.last_active_height = height.as_u64();

        if self.ema_occupancy_bps >= SPLIT_CONGESTION_THRESHOLD_BPS {
            self.consecutive_congested_blocks =
                self.consecutive_congested_blocks.saturating_add(1);
        } else {
            self.consecutive_congested_blocks = 0;
        }

        match self.phase {
            ShardPhase::Monolithic | ShardPhase::Sharded => {
                if self.consecutive_congested_blocks >= K_SPLIT_BLOCKS
                    && self.can_split(eligible_validators)
                {
                    self.phase = ShardPhase::Splitting;
                    self.target_shards = self.active_shards.saturating_mul(2);
                    self.split_started_height = Some(height.as_u64());
                    self.consecutive_congested_blocks = 0;
                    return true;
                }
                false
            }
            ShardPhase::Splitting => {
                let warmup_done = self
                    .split_started_height
                    .map(|start| height.as_u64().saturating_sub(start) >= SPLIT_WARMUP_BLOCKS)
                    .unwrap_or(false);
                if is_epoch_boundary && warmup_done {
                    if self.can_split(eligible_validators) {
                        self.active_shards = self.target_shards;
                        self.phase = ShardPhase::Sharded;
                        self.split_started_height = None;
                        self.consecutive_congested_blocks = 0;
                        // Reiniciar EMA tras duplicar capacidad para evitar split encadenado inmediato
                        self.ema_occupancy_bps /= 2;
                        for sid in 0..self.active_shards {
                            self.shard_metrics.entry(ShardId(sid)).or_insert(
                                ShardRuntimeMetrics {
                                    activity: ShardActivity::Active,
                                    ema_occupancy_bps: self.ema_occupancy_bps,
                                    consecutive_low_blocks: 0,
                                    pending_receipts: 0,
                                    last_active_height: height.as_u64(),
                                },
                            );
                        }
                        return true;
                    } else {
                        // Si cayeron los validadores elegibles durante el warmup, abortar split con seguridad
                        self.phase = if self.active_shards > 1 {
                            ShardPhase::Sharded
                        } else {
                            ShardPhase::Monolithic
                        };
                        self.target_shards = self.active_shards;
                        self.split_started_height = None;
                        return true;
                    }
                }
                false
            }
        }
    }

    /// Actualiza la actividad (`Active <-> Idle`) de un shard `s >= 1` tras un bloque o tick de época.
    /// Nunca duerme al Shard 0 (Beacon).
    /// Retorna la nueva actividad del shard.
    pub fn on_shard_block_metrics(
        &mut self,
        shard_id: ShardId,
        height: BlockHeight,
        tx_weight_bytes: usize,
        batch_sig_proof_bytes: usize,
        stark_tx_count: u64,
        pending_receipts: u32,
        has_mempool_txs: bool,
    ) -> ShardActivity {
        if shard_id.is_beacon() {
            let m = self.shard_metrics.entry(ShardId::BEACON).or_default();
            m.activity = ShardActivity::Active;
            m.last_active_height = height.as_u64();
            return ShardActivity::Active;
        }
        if shard_id.0 >= self.active_shards {
            return ShardActivity::Idle;
        }

        let u_h = Self::compute_block_occupancy_bps(
            tx_weight_bytes,
            batch_sig_proof_bytes,
            stark_tx_count,
        );
        let m = self.shard_metrics.entry(shard_id).or_default();
        m.pending_receipts = pending_receipts;

        // Despertar inmediato únicamente si el shard estaba `Idle` y llegan TXs o recibos cross-shard.
        // Si ya estaba `Active` con ocupación `u_h <= IDLE_OCCUPANCY_THRESHOLD_BPS` y sin recibos
        // pendientes, permite acumular `consecutive_low_blocks` hasta `K_IDLE_BLOCKS = 32` (M-01).
        if m.activity == ShardActivity::Idle
            && (has_mempool_txs || pending_receipts > 0 || stark_tx_count > 0)
        {
            m.activity = ShardActivity::Active;
            m.consecutive_low_blocks = 0;
            m.ema_occupancy_bps = Self::update_ema_bps(m.ema_occupancy_bps, u_h);
            m.last_active_height = height.as_u64();
            return ShardActivity::Active;
        }

        m.ema_occupancy_bps = Self::update_ema_bps(m.ema_occupancy_bps, u_h);
        if u_h <= IDLE_OCCUPANCY_THRESHOLD_BPS && pending_receipts == 0 {
            m.consecutive_low_blocks = m.consecutive_low_blocks.saturating_add(1);
            if m.consecutive_low_blocks >= K_IDLE_BLOCKS {
                m.activity = ShardActivity::Idle;
            }
        } else {
            m.consecutive_low_blocks = 0;
            m.activity = ShardActivity::Active;
            m.last_active_height = height.as_u64();
        }
        m.activity
    }

    /// Despierta inmediatamente un shard dormido (`Idle -> Active`) al detectar TXs o recibos entrantes.
    pub fn wake_shard(&mut self, shard_id: ShardId, height: BlockHeight) -> bool {
        if shard_id.0 >= self.active_shards {
            return false;
        }
        let m = self.shard_metrics.entry(shard_id).or_default();
        let was_idle = m.activity == ShardActivity::Idle;
        m.activity = ShardActivity::Active;
        m.consecutive_low_blocks = 0;
        m.last_active_height = height.as_u64();
        was_idle
    }

    /// Consulta si un shard está actualmente en modo `Idle`.
    #[inline]
    pub fn is_shard_idle(&self, shard_id: ShardId) -> bool {
        if shard_id.0 >= self.active_shards {
            return true;
        }
        if shard_id.is_beacon() {
            return false;
        }
        self.shard_metrics
            .get(&shard_id)
            .map(|m| m.activity == ShardActivity::Idle)
            .unwrap_or(false)
    }

    /// Serializa `ShardControlState` en formato binario canónico `SHCS2` (incluye `last_epoch_seed`) para persistencia atómica (CRIT-02 / C-03).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128 + self.shard_metrics.len() * 27);
        buf.extend_from_slice(b"SHCS2");
        let phase_tag: u8 = match self.phase {
            ShardPhase::Monolithic => 0,
            ShardPhase::Splitting => 1,
            ShardPhase::Sharded => 2,
        };
        buf.push(phase_tag);
        buf.extend_from_slice(&self.active_shards.to_le_bytes());
        buf.extend_from_slice(&self.target_shards.to_le_bytes());
        buf.extend_from_slice(&self.ema_occupancy_bps.to_le_bytes());
        buf.extend_from_slice(&self.consecutive_congested_blocks.to_le_bytes());
        match self.split_started_height {
            Some(h) => {
                buf.push(1u8);
                buf.extend_from_slice(&h.to_le_bytes());
            }
            None => buf.push(0u8),
        }
        buf.extend_from_slice(&(self.min_validators_per_shard as u64).to_le_bytes());
        buf.extend_from_slice(self.last_epoch_seed.as_bytes());
        let metrics_count = self.shard_metrics.len().min(MAX_ACTIVE_SHARDS as usize) as u32;
        buf.extend_from_slice(&metrics_count.to_le_bytes());
        for (sid, m) in self.shard_metrics.iter().take(metrics_count as usize) {
            buf.extend_from_slice(&sid.0.to_le_bytes());
            buf.push(match m.activity {
                ShardActivity::Active => 0u8,
                ShardActivity::Idle => 1u8,
            });
            buf.extend_from_slice(&m.ema_occupancy_bps.to_le_bytes());
            buf.extend_from_slice(&m.consecutive_low_blocks.to_le_bytes());
            buf.extend_from_slice(&m.pending_receipts.to_le_bytes());
            buf.extend_from_slice(&m.last_active_height.to_le_bytes());
        }
        buf
    }

    /// Deserializa `ShardControlState` desde bytes `SHCS1` o `SHCS2` rechazando corrupción o bytes residuales (CRIT-02 / C-03).
    pub fn from_bytes(raw: &[u8]) -> Result<Self, ConsensusTypeError> {
        if raw.len() < 5 + 1 + 2 + 2 + 8 + 4 + 1 + 8 + 4 {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "Cabecera SHCS1/SHCS2 truncada en ShardControlState".into(),
            ));
        }
        let is_v2 = if &raw[0..5] == b"SHCS2" {
            true
        } else if &raw[0..5] == b"SHCS1" {
            false
        } else {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "Cabecera SHCS1/SHCS2 inválida en ShardControlState".into(),
            ));
        };
        let mut off = 5usize;
        let phase = match raw[off] {
            0 => ShardPhase::Monolithic,
            1 => ShardPhase::Splitting,
            2 => ShardPhase::Sharded,
            other => {
                return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                    "Fase de shard desconocida: {other}"
                )));
            }
        };
        off += 1;
        let active_shards = u16::from_le_bytes(raw[off..off + 2].try_into().unwrap());
        off += 2;
        let target_shards = u16::from_le_bytes(raw[off..off + 2].try_into().unwrap());
        off += 2;
        if active_shards == 0
            || active_shards > MAX_ACTIVE_SHARDS
            || !active_shards.is_power_of_two()
            || target_shards == 0
            || target_shards > MAX_ACTIVE_SHARDS
            || !target_shards.is_power_of_two()
        {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "active_shards o target_shards inválidos en ShardControlState".into(),
            ));
        }
        let ema_occupancy_bps = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
        off += 8;
        let consecutive_congested_blocks =
            u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
        off += 4;
        let has_split_h = raw[off];
        off += 1;
        let split_started_height = match has_split_h {
            0 => None,
            1 => {
                if raw.len() < off + 8 + 8 + 4 {
                    return Err(ConsensusTypeError::InvalidBlockStructure(
                        "split_started_height truncado en ShardControlState".into(),
                    ));
                }
                let h = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
                off += 8;
                Some(h)
            }
            _ => {
                return Err(ConsensusTypeError::InvalidBlockStructure(
                    "Tag booleano inválido en ShardControlState".into(),
                ));
            }
        };
        // AUD9-B06: Validar invariantes de fase en `ShardControlState::from_bytes` para impedir
        // estados imposibles (p. ej. `Splitting` sin `split_started_height` o `Monolithic` con >1 shard).
        match phase {
            ShardPhase::Monolithic => {
                if active_shards != 1 || target_shards != 1 || split_started_height.is_some() {
                    return Err(ConsensusTypeError::InvalidBlockStructure(
                        "Invariante rota en ShardControlState Monolithic".into(),
                    ));
                }
            }
            ShardPhase::Splitting => {
                if split_started_height.is_none()
                    || active_shards.checked_mul(2) != Some(target_shards)
                {
                    return Err(ConsensusTypeError::InvalidBlockStructure(
                        "Invariante rota en ShardControlState Splitting".into(),
                    ));
                }
            }
            ShardPhase::Sharded => {
                if active_shards < 2
                    || target_shards != active_shards
                    || split_started_height.is_some()
                {
                    return Err(ConsensusTypeError::InvalidBlockStructure(
                        "Invariante rota en ShardControlState Sharded".into(),
                    ));
                }
            }
        }

        let min_tail = if is_v2 { 8 + 64 + 4 } else { 8 + 4 };
        if raw.len() < off + min_tail {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "ShardControlState truncado antes de min_validators_per_shard".into(),
            ));
        }
        let min_val_u64 = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
        off += 8;
        let min_validators_per_shard = usize::try_from(min_val_u64)
            .map_err(|_| {
                ConsensusTypeError::InvalidBlockStructure(
                    "min_validators_per_shard excede usize".into(),
                )
            })?
            .max(1);
        let last_epoch_seed = if is_v2 {
            let s = Hash512::try_from_slice(&raw[off..off + 64]).map_err(|e| {
                ConsensusTypeError::InvalidBlockStructure(format!(
                    "last_epoch_seed inválido en SHCS2: {e}"
                ))
            })?;
            off += 64;
            s
        } else {
            Hash512::ZERO
        };
        let metrics_count = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if metrics_count > MAX_ACTIVE_SHARDS as usize {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "Demasiadas entradas en shard_metrics".into(),
            ));
        }
        let expected_len = off
            .checked_add(metrics_count.saturating_mul(27))
            .ok_or_else(|| {
                ConsensusTypeError::InvalidBlockStructure("Overflow en ShardControlState".into())
            })?;
        if raw.len() != expected_len {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "Longitud inválida o bytes residuales en ShardControlState".into(),
            ));
        }
        let mut shard_metrics = BTreeMap::new();
        for _ in 0..metrics_count {
            let sid = ShardId(u16::from_le_bytes(raw[off..off + 2].try_into().unwrap()));
            off += 2;
            let activity = match raw[off] {
                0 => ShardActivity::Active,
                1 => ShardActivity::Idle,
                _ => {
                    return Err(ConsensusTypeError::InvalidBlockStructure(
                        "Tag de ShardActivity inválido".into(),
                    ));
                }
            };
            off += 1;
            let ema = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
            off += 8;
            let low = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
            off += 4;
            let pend = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
            off += 4;
            let last_h = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
            off += 8;
            if sid.0 >= active_shards {
                return Err(ConsensusTypeError::InvalidBlockStructure(
                    "ShardId fuera de rango en shard_metrics".into(),
                ));
            }
            if sid.is_beacon() && activity == ShardActivity::Idle {
                return Err(ConsensusTypeError::InvalidBlockStructure(
                    "El Beacon Shard no puede marcarse Idle en shard_metrics".into(),
                ));
            }
            if shard_metrics
                .insert(
                    sid,
                    ShardRuntimeMetrics {
                        activity,
                        ema_occupancy_bps: ema,
                        consecutive_low_blocks: low,
                        pending_receipts: pend,
                        last_active_height: last_h,
                    },
                )
                .is_some()
            {
                return Err(ConsensusTypeError::InvalidBlockStructure(
                    "ShardId duplicado en shard_metrics".into(),
                ));
            }
        }
        Ok(Self {
            phase,
            active_shards,
            target_shards,
            ema_occupancy_bps,
            consecutive_congested_blocks,
            split_started_height,
            min_validators_per_shard,
            last_epoch_seed,
            shard_metrics,
        })
    }

    /// Compromiso criptográfico determinista de todo el estado de control de sharding.
    pub fn state_root(&self) -> Hash512 {
        let mut buf = Vec::with_capacity(64 + self.shard_metrics.len() * 32);
        buf.push(self.phase as u8);
        buf.extend_from_slice(&self.active_shards.to_le_bytes());
        buf.extend_from_slice(&self.target_shards.to_le_bytes());
        buf.extend_from_slice(&self.ema_occupancy_bps.to_le_bytes());
        buf.extend_from_slice(&self.consecutive_congested_blocks.to_le_bytes());
        match self.split_started_height {
            Some(h) => {
                buf.push(1);
                buf.extend_from_slice(&h.to_le_bytes());
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&(self.min_validators_per_shard as u64).to_le_bytes());
        // AUD-M05: Comprometer `last_epoch_seed` (SHCS2) en `state_root()`
        if !self.last_epoch_seed.is_zero() {
            buf.push(1u8);
            buf.extend_from_slice(self.last_epoch_seed.as_bytes());
        } else {
            buf.push(0u8);
        }
        buf.extend_from_slice(&(self.shard_metrics.len() as u32).to_le_bytes());
        for (sid, m) in &self.shard_metrics {
            buf.extend_from_slice(&sid.0.to_le_bytes());
            buf.push(m.activity as u8);
            buf.extend_from_slice(&m.ema_occupancy_bps.to_le_bytes());
            buf.extend_from_slice(&m.consecutive_low_blocks.to_le_bytes());
            buf.extend_from_slice(&m.pending_receipts.to_le_bytes());
            buf.extend_from_slice(&m.last_active_height.to_le_bytes());
        }
        hash512_with_domain(DOMAIN_SHARD_CONTROL_STATE, &buf)
    }
}

/// Recibo asíncrono cross-shard (*Burn-and-Mint*, sin 2PC):
/// emitido por `source_shard` al quemar una salida dirigida a `dest_shard` y acreditado en `dest_shard`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CrossShardReceipt {
    pub source_shard: ShardId,
    pub dest_shard: ShardId,
    pub source_height: BlockHeight,
    pub source_tx_id: Hash512,
    pub output_index: u32,
    pub recipient: Hash512,
    pub amount: Amount,
    pub is_coinbase: bool,
    pub is_unbond_request: bool,
}

impl CrossShardReceipt {
    /// Longitud fija serializada en bytes: 2 + 2 + 8 + 64 + 4 + 64 + 16 + 1 = 161 bytes.
    pub const SERIALIZED_LEN: usize = 161;

    /// Construye un recibo de solicitud de unbonding cross-shard dirigido a `ShardId::BEACON` (Shard 0).
    pub fn new_unbond_request(
        source_shard: ShardId,
        source_height: BlockHeight,
        source_tx_id: Hash512,
        recipient: Hash512,
    ) -> Self {
        Self {
            source_shard,
            dest_shard: ShardId::BEACON,
            source_height,
            source_tx_id,
            output_index: 0,
            recipient,
            amount: Amount::ZERO,
            is_coinbase: false,
            is_unbond_request: true,
        }
    }

    /// Identificador criptográfico determinista y único de este recibo (usado para prevención de replay).
    pub fn receipt_id(&self) -> Hash512 {
        hash512_with_domain(DOMAIN_CROSS_SHARD_RECEIPT_ID, &self.to_bytes())
    }

    /// Serialización canónica de longitud fija (161 bytes).
    /// Byte 160 codifica el tipo de recibo: `0 = Regular`, `1 = Coinbase`, `2 = UnbondingRequest`.
    pub fn to_bytes(&self) -> [u8; Self::SERIALIZED_LEN] {
        let mut buf = [0u8; Self::SERIALIZED_LEN];
        buf[0..2].copy_from_slice(&self.source_shard.0.to_le_bytes());
        buf[2..4].copy_from_slice(&self.dest_shard.0.to_le_bytes());
        buf[4..12].copy_from_slice(&self.source_height.as_u64().to_le_bytes());
        buf[12..76].copy_from_slice(self.source_tx_id.as_bytes());
        buf[76..80].copy_from_slice(&self.output_index.to_le_bytes());
        buf[80..144].copy_from_slice(self.recipient.as_bytes());
        buf[144..160].copy_from_slice(&self.amount.as_atomic().to_le_bytes());
        buf[160] = if self.is_unbond_request {
            2u8
        } else if self.is_coinbase {
            1u8
        } else {
            0u8
        };
        buf
    }

    /// Deserialización canónica desde 161 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ConsensusTypeError> {
        if bytes.len() < Self::SERIALIZED_LEN {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "CrossShardReceipt truncado (se esperan 161 bytes)".into(),
            ));
        }
        let source_shard = ShardId(u16::from_le_bytes(bytes[0..2].try_into().unwrap()));
        let dest_shard = ShardId(u16::from_le_bytes(bytes[2..4].try_into().unwrap()));
        let source_height = BlockHeight::new(u64::from_le_bytes(bytes[4..12].try_into().unwrap()));
        let source_tx_id = Hash512::from_bytes(bytes[12..76].try_into().unwrap());
        let output_index = u32::from_le_bytes(bytes[76..80].try_into().unwrap());
        let recipient = Hash512::from_bytes(bytes[80..144].try_into().unwrap());
        let amount = Amount::from_atomic(u128::from_le_bytes(bytes[144..160].try_into().unwrap()));
        let (is_coinbase, is_unbond_request) = match bytes[160] {
            0 => (false, false),
            1 => (true, false),
            2 => (false, true),
            other => {
                return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                    "Flag de tipo inválido en CrossShardReceipt: {other}"
                )));
            }
        };
        Ok(Self {
            source_shard,
            dest_shard,
            source_height,
            source_tx_id,
            output_index,
            recipient,
            amount,
            is_coinbase,
            is_unbond_request,
        })
    }

    /// Calcula la raíz Merkle determinista de un lote de recibos (`outgoing_receipts_root`).
    pub fn compute_receipts_root(receipts: &[CrossShardReceipt]) -> Hash512 {
        if receipts.is_empty() {
            return Hash512::ZERO;
        }
        let leaves: Vec<Hash512> = receipts.iter().map(|r| r.receipt_id()).collect();
        MerkleTree512::from_leaves(&leaves)
            .map(|t| t.root())
            .unwrap_or(Hash512::ZERO)
    }

    /// Construye el árbol de Merkle de un lote de recibos emitidos y devuelve
    /// `(outgoing_receipts_root, Vec<ProvenCrossShardReceipt>)`.
    pub fn prove_receipts_batch(
        receipts: &[CrossShardReceipt],
    ) -> Result<(Hash512, Vec<ProvenCrossShardReceipt>), ConsensusTypeError> {
        if receipts.is_empty() {
            return Ok((Hash512::ZERO, Vec::new()));
        }
        let leaves: Vec<Hash512> = receipts.iter().map(|r| r.receipt_id()).collect();
        let tree = MerkleTree512::from_leaves(&leaves)
            .map_err(|e| ConsensusTypeError::InvalidBlockStructure(e.to_string()))?;
        let root = tree.root();
        let mut proven = Vec::with_capacity(receipts.len());
        for (idx, receipt) in receipts.iter().enumerate() {
            let merkle_proof = tree
                .generate_proof(idx)
                .map_err(|e| ConsensusTypeError::InvalidBlockStructure(e.to_string()))?;
            proven.push(ProvenCrossShardReceipt {
                receipt: receipt.clone(),
                merkle_proof,
            });
        }
        Ok((root, proven))
    }
}

/// Recibo cross-shard acompañado de su prueba criptográfica de inclusión Merkle contra el
/// `outgoing_receipts_root` anclado en el `ShardHeaderAnchor` del shard emisor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenCrossShardReceipt {
    pub receipt: CrossShardReceipt,
    pub merkle_proof: MerkleProof,
}

impl ProvenCrossShardReceipt {
    /// Longitud exacta en bytes de este recibo probado al serializarse en bloque/red.
    #[inline]
    pub fn serialized_len(&self) -> usize {
        CrossShardReceipt::SERIALIZED_LEN
            .saturating_add(4)
            .saturating_add(self.merkle_proof.serialized_len())
    }

    /// Verifica que la prueba de inclusión Merkle demuestre que `self.receipt.receipt_id()`
    /// pertenece al `expected_root` anclado del shard emisor.
    #[inline]
    pub fn verify_against_root(&self, expected_root: &Hash512) -> bool {
        if expected_root.is_zero() {
            return false;
        }
        self.merkle_proof
            .verify(expected_root, &self.receipt.receipt_id())
    }

    /// Serializa a bytes canónicos: `receipt(161B) + proof_len(u32) + proof_bytes`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let proof_bytes = self.merkle_proof.to_bytes();
        let mut buf = Vec::with_capacity(CrossShardReceipt::SERIALIZED_LEN + 4 + proof_bytes.len());
        buf.extend_from_slice(&self.receipt.to_bytes());
        buf.extend_from_slice(&(proof_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&proof_bytes);
        buf
    }

    /// Deserializa desde bytes canónicos devolviendo `(ProvenCrossShardReceipt, bytes_consumidos)`.
    pub fn from_bytes(bytes: &[u8]) -> Result<(Self, usize), ConsensusTypeError> {
        if bytes.len() < CrossShardReceipt::SERIALIZED_LEN + 4 {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "ProvenCrossShardReceipt truncado".into(),
            ));
        }
        let receipt = CrossShardReceipt::from_bytes(&bytes[..CrossShardReceipt::SERIALIZED_LEN])?;
        let offset = CrossShardReceipt::SERIALIZED_LEN;
        let proof_len =
            u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        let proof_start = offset + 4;
        let proof_end = proof_start.checked_add(proof_len).ok_or_else(|| {
            ConsensusTypeError::InvalidBlockStructure("Overflow en MerkleProof de recibo".into())
        })?;
        if bytes.len() < proof_end {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "MerkleProof truncada en ProvenCrossShardReceipt".into(),
            ));
        }
        let (merkle_proof, consumed) = MerkleProof::from_bytes(&bytes[proof_start..proof_end])
            .map_err(|e| ConsensusTypeError::InvalidBlockStructure(e.to_string()))?;
        if consumed != proof_len {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "Longitud de MerkleProof inconsistente en ProvenCrossShardReceipt".into(),
            ));
        }
        Ok((Self { receipt, merkle_proof }, proof_end))
    }
}

/// Preimagen ligera (264 bytes) de los campos restantes de `BlockHeader` para vincular
/// criptográficamente el `QuorumCertificate` BFT real de un bloque de shard `1..S-1` a su
/// `state_root` y `outgoing_receipts_root` sin requerir una segunda ronda P2P (C-01).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardBlockHeaderBinding {
    pub parent_hash: Hash512,
    pub tx_merkle_root: Hash512,
    pub timestamp: u64,
    pub proposer: Hash512,
    pub justify_qc_digest: Hash512,
}

impl ShardBlockHeaderBinding {
    pub const SERIALIZED_LEN: usize = 64 + 64 + 8 + 64 + 64;

    pub fn from_header(header: &crate::header::BlockHeader) -> Self {
        Self {
            parent_hash: header.parent_hash,
            tx_merkle_root: header.tx_merkle_root,
            timestamp: header.timestamp,
            proposer: header.proposer,
            justify_qc_digest: header.justify_qc.digest(),
        }
    }

    pub fn compute_block_hash_for_shard(
        &self,
        shard_id: ShardId,
        height: BlockHeight,
        view: ViewNumber,
        state_root: &Hash512,
        outgoing_receipts_root: &Hash512,
    ) -> Hash512 {
        let cap = if outgoing_receipts_root.is_zero() { 346 } else { 410 };
        let mut data = Vec::with_capacity(cap);
        data.extend_from_slice(self.parent_hash.as_bytes());
        data.extend_from_slice(&height.as_u64().to_le_bytes());
        data.extend_from_slice(&view.as_u64().to_le_bytes());
        data.extend_from_slice(self.tx_merkle_root.as_bytes());
        data.extend_from_slice(state_root.as_bytes());
        data.extend_from_slice(&self.timestamp.to_le_bytes());
        data.extend_from_slice(self.proposer.as_bytes());
        data.extend_from_slice(self.justify_qc_digest.as_bytes());
        if !outgoing_receipts_root.is_zero() {
            data.extend_from_slice(outgoing_receipts_root.as_bytes());
        }
        // AUD5-B04: Paridad estricta con `BlockHeader::block_hash_for_shard` para `ShardId::BEACON`.
        if shard_id.is_beacon() {
            return hash512_with_domain(rots_crypto_hash::DOMAIN_BLOCK_HEADER, &data);
        }
        data.extend_from_slice(&shard_id.as_u16().to_le_bytes());
        hash512_with_domain(crate::header::DOMAIN_BLOCK_HEADER_SHARD, &data)
    }

    pub fn to_bytes(&self) -> [u8; Self::SERIALIZED_LEN] {
        let mut out = [0u8; Self::SERIALIZED_LEN];
        out[0..64].copy_from_slice(self.parent_hash.as_bytes());
        out[64..128].copy_from_slice(self.tx_merkle_root.as_bytes());
        out[128..136].copy_from_slice(&self.timestamp.to_le_bytes());
        out[136..200].copy_from_slice(self.proposer.as_bytes());
        out[200..264].copy_from_slice(self.justify_qc_digest.as_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ConsensusTypeError> {
        if bytes.len() != Self::SERIALIZED_LEN {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "Longitud inválida para ShardBlockHeaderBinding".into(),
            ));
        }
        Ok(Self {
            parent_hash: Hash512::try_from_slice(&bytes[0..64])
                .map_err(|e| ConsensusTypeError::InvalidBlockStructure(e.to_string()))?,
            tx_merkle_root: Hash512::try_from_slice(&bytes[64..128])
                .map_err(|e| ConsensusTypeError::InvalidBlockStructure(e.to_string()))?,
            timestamp: u64::from_le_bytes(bytes[128..136].try_into().unwrap()),
            proposer: Hash512::try_from_slice(&bytes[136..200])
                .map_err(|e| ConsensusTypeError::InvalidBlockStructure(e.to_string()))?,
            justify_qc_digest: Hash512::try_from_slice(&bytes[200..264])
                .map_err(|e| ConsensusTypeError::InvalidBlockStructure(e.to_string()))?,
        })
    }
}

/// Anclaje ligero del encabezado finalizado de un shard `s >= 1` que se publica en Shard 0 (Beacon),
/// acompañado de su Certificado de Quórum con firmas PQC reales del subcomité.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardHeaderAnchor {
    pub shard_id: ShardId,
    pub height: BlockHeight,
    pub view: ViewNumber,
    pub block_hash: Hash512,
    pub state_root: Hash512,
    pub outgoing_receipts_root: Hash512,
    pub qc: QuorumCertificate,
    /// Vinculación opcional a la preimagen canónica de `BlockHeader` para validar directamente
    /// el QC BFT real del bloque del shard en comités multi-validador (`N >= 1`) (C-01).
    pub header_binding: Option<ShardBlockHeaderBinding>,
}

impl ShardHeaderAnchor {
    /// Calcula el compromiso criptográfico canónico del anclaje que vincula `shard_id`, `height`,
    /// `view`, `block_hash`, `state_root` y `outgoing_receipts_root` (C-04).
    /// El `QuorumCertificate` de un `ShardHeaderAnchor` sin `header_binding` DEBE firmar este compromiso exacto.
    pub fn compute_anchor_commit_hash(
        shard_id: ShardId,
        height: BlockHeight,
        view: ViewNumber,
        block_hash: &Hash512,
        state_root: &Hash512,
        outgoing_receipts_root: &Hash512,
    ) -> Hash512 {
        let mut buf = Vec::with_capacity(2 + 8 + 8 + 64 * 3);
        buf.extend_from_slice(&shard_id.0.to_le_bytes());
        buf.extend_from_slice(&height.as_u64().to_le_bytes());
        buf.extend_from_slice(&view.as_u64().to_le_bytes());
        buf.extend_from_slice(block_hash.as_bytes());
        buf.extend_from_slice(state_root.as_bytes());
        buf.extend_from_slice(outgoing_receipts_root.as_bytes());
        hash512_with_domain(DOMAIN_SHARD_HEADER_ANCHOR, &buf)
    }

    /// Construye y valida un `ShardHeaderAnchor` directamente desde la cabecera de bloque del shard
    /// y su `QuorumCertificate` BFT real (funciona para cualquier comité multi-validador `N >= 1`, C-01).
    pub fn from_block_header_qc(
        shard_id: ShardId,
        header: &crate::header::BlockHeader,
        raw_qc: &QuorumCertificate,
        shard_committee: &crate::validator::ValidatorSet,
    ) -> Result<Self, ConsensusTypeError> {
        let binding = ShardBlockHeaderBinding::from_header(header);
        let block_hash = header.block_hash_for_shard(shard_id);
        let anchor = Self {
            shard_id,
            height: header.height,
            view: header.view,
            block_hash,
            state_root: header.state_root,
            outgoing_receipts_root: header.outgoing_receipts_root,
            qc: raw_qc.clone(),
            header_binding: Some(binding),
        };
        anchor.verify(shard_committee)?;
        Ok(anchor)
    }

    /// Construye y valida un `ShardHeaderAnchor` respaldado por un `QuorumCertificate` con firmas PQC reales
    /// sobre `compute_anchor_commit_hash(...)` (C-02 / C-04).
    #[allow(clippy::too_many_arguments)]
    pub fn new_stark_anchored(
        shard_id: ShardId,
        height: BlockHeight,
        view: ViewNumber,
        block_hash: Hash512,
        state_root: Hash512,
        outgoing_receipts_root: Hash512,
        raw_qc: &QuorumCertificate,
        shard_committee: &crate::validator::ValidatorSet,
    ) -> Result<Self, ConsensusTypeError> {
        let anchor = Self {
            shard_id,
            height,
            view,
            block_hash,
            state_root,
            outgoing_receipts_root,
            qc: raw_qc.clone(),
            header_binding: None,
        };
        anchor.verify(shard_committee)?;
        Ok(anchor)
    }

    /// Peso serializado aproximado/exacto en bytes de este `ShardHeaderAnchor` (para control de `MAX_BLOCK_WEIGHT_BYTES`).
    pub fn serialized_weight_bytes(&self) -> usize {
        // shard_id(2) + height(8) + view(8) + 3 * Hash512(192) + qc_len(4)
        // + qc(block_hash:64 + view:8 + height:8 + sig_count:4 + sum(voter:64 + len:4 + sig))
        // + opcional header_binding (1 + 264)
        let fixed: usize = 2 + 8 + 8 + 64 * 3 + 4 + 64 + 8 + 8 + 4;
        let binding_bytes: usize = if self.header_binding.is_some() {
            1 + ShardBlockHeaderBinding::SERIALIZED_LEN
        } else {
            0
        };
        let sigs_bytes = self.qc.signatures.iter().fold(0usize, |acc, (_, sig)| {
            acc.saturating_add(64 + 4).saturating_add(sig.len())
        });
        fixed.saturating_add(binding_bytes).saturating_add(sigs_bytes)
    }

    /// Calcula el hash canónico del anclaje para comprometerlo en `tx_merkle_root` de Shard 0.
    pub fn anchor_hash(&self) -> Hash512 {
        let mut buf = Vec::with_capacity(2 + 8 + 8 + 64 * 5 + ShardBlockHeaderBinding::SERIALIZED_LEN);
        buf.extend_from_slice(&self.shard_id.0.to_le_bytes());
        buf.extend_from_slice(&self.height.as_u64().to_le_bytes());
        buf.extend_from_slice(&self.view.as_u64().to_le_bytes());
        buf.extend_from_slice(self.block_hash.as_bytes());
        buf.extend_from_slice(self.state_root.as_bytes());
        buf.extend_from_slice(self.outgoing_receipts_root.as_bytes());
        buf.extend_from_slice(self.qc.digest().as_bytes());
        buf.extend_from_slice(self.qc.signatures_commitment().as_bytes());
        if let Some(ref binding) = self.header_binding {
            buf.push(1u8);
            buf.extend_from_slice(&binding.to_bytes());
        }
        hash512_with_domain(DOMAIN_SHARD_HEADER_ANCHOR, &buf)
    }

    /// Verifica criptográficamente que el QC con firmas PQC reales certifique exactamente
    /// `(shard_id, height, view, block_hash, state_root, outgoing_receipts_root)` contra el subcomité (C-01 / C-04).
    pub fn verify(&self, shard_committee: &crate::validator::ValidatorSet) -> Result<(), ConsensusTypeError> {
        if self.shard_id.is_beacon() {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "ShardHeaderAnchor no puede anclar ShardId::BEACON".into(),
            ));
        }
        if self.qc.is_genesis()
            || self.height.as_u64() == 0
            || self.view.as_u64() == 0
            || self.block_hash.is_zero()
        {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "ShardHeaderAnchor génesis o sin bloque real rechazado".into(),
            ));
        }
        if self.qc.height != self.height || self.qc.view != self.view {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "ShardHeaderAnchor presenta discrepancia de height/view con su QuorumCertificate".into(),
            ));
        }
        if let Some(ref binding) = self.header_binding {
            let expected_block_hash = binding.compute_block_hash_for_shard(
                self.shard_id,
                self.height,
                self.view,
                &self.state_root,
                &self.outgoing_receipts_root,
            );
            if self.block_hash != expected_block_hash || self.qc.block_hash != expected_block_hash {
                return Err(ConsensusTypeError::InvalidBlockStructure(
                    "ShardHeaderAnchor no coincide con el hash canónico de BlockHeader certificado por el QC".into(),
                ));
            }
        } else {
            let expected_commit = Self::compute_anchor_commit_hash(
                self.shard_id,
                self.height,
                self.view,
                &self.block_hash,
                &self.state_root,
                &self.outgoing_receipts_root,
            );
            if self.qc.block_hash != expected_commit {
                return Err(ConsensusTypeError::InvalidBlockStructure(
                    "ShardHeaderAnchor no autentica state_root/outgoing_receipts_root en su QuorumCertificate".into(),
                ));
            }
        }
        self.qc.verify_for_shard(shard_committee, self.shard_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dual_occupancy_trigger_bytes_and_stark_txs() {
        // Caso 1: 6.000 TXs compactas (~132 KB = ~3% de 4 MiB) pero 100% CPU STARK
        let occ_cpu = ShardControlState::compute_block_occupancy_bps(132_000, 18_000, 6_000);
        assert_eq!(occ_cpu, 10_000);

        // Caso 2: 100 TXs grandes ocupando 3.6 MiB (~90% bytes) pero 1.6% STARK TXs
        let occ_bytes =
            ShardControlState::compute_block_occupancy_bps(3_600_000, 174_873, 100);
        assert!(occ_bytes >= 8_900 && occ_bytes <= 9_100);

        // Caso 3: Bloque vacío = 0 bps
        assert_eq!(ShardControlState::compute_block_occupancy_bps(0, 0, 0), 0);
    }

    #[test]
    fn test_shard_control_state_monolithic_to_splitting_to_sharded_and_idle() {
        let mut ctrl = ShardControlState::new(4); // testnet: min 4 validadores/shard
        assert_eq!(ctrl.phase, ShardPhase::Monolithic);
        assert_eq!(ctrl.active_shards, 1);

        // Guardrail: con 7 validadores (< 2 * 4 = 8), aunque haya congestión 100% no dispara Splitting
        for h in 1..=40u64 {
            let changed = ctrl.on_beacon_block(BlockHeight::new(h), 0, 0, 6_000, 7, false);
            assert!(!changed);
        }
        assert_eq!(ctrl.phase, ShardPhase::Monolithic);

        // Con 8 validadores (>= 2 * 4), tras congestión sostenida dispara Splitting
        let mut triggered = false;
        let mut split_h = 0u64;
        for h in 41..=70u64 {
            if ctrl.on_beacon_block(BlockHeight::new(h), 0, 0, 6_000, 8, false) {
                triggered = true;
                split_h = h;
                break;
            }
        }
        assert!(triggered);
        assert_eq!(ctrl.phase, ShardPhase::Splitting);
        assert_eq!(ctrl.target_shards, 2);

        // Antes de cumplir 16 bloques de warmup, incluso en frontera de época no activa Sharded
        assert!(!ctrl.on_beacon_block(
            BlockHeight::new(split_h + 10),
            0,
            0,
            6_000,
            8,
            true
        ));
        assert_eq!(ctrl.phase, ShardPhase::Splitting);

        // Tras >= 16 bloques de warmup y en frontera de época, pasa a Sharded (S = 2)
        assert!(ctrl.on_beacon_block(
            BlockHeight::new(split_h + SPLIT_WARMUP_BLOCKS),
            0,
            0,
            6_000,
            8,
            true
        ));
        assert_eq!(ctrl.phase, ShardPhase::Sharded);
        assert_eq!(ctrl.active_shards, 2);
        assert!(!ctrl.is_shard_idle(ShardId(1)));

        // 32 bloques de calma (<= 15% ocupación, sin recibos ni TXs) -> Shard 1 pasa a Idle
        for h in 1..=K_IDLE_BLOCKS as u64 {
            let act = ctrl.on_shard_block_metrics(
                ShardId(1),
                BlockHeight::new(100 + h),
                0,
                0,
                0,
                0,
                false,
            );
            if h < K_IDLE_BLOCKS as u64 {
                assert_eq!(act, ShardActivity::Active);
            } else {
                assert_eq!(act, ShardActivity::Idle);
            }
        }
        assert!(ctrl.is_shard_idle(ShardId(1)));

        // Llega una TX / recibo para Shard 1 -> despierta inmediatamente
        let act = ctrl.on_shard_block_metrics(
            ShardId(1),
            BlockHeight::new(140),
            0,
            0,
            0,
            1,
            false,
        );
        assert_eq!(act, ShardActivity::Active);
        assert!(!ctrl.is_shard_idle(ShardId(1)));
    }

    #[test]
    fn test_cross_shard_receipt_roundtrip_and_root() {
        let r = CrossShardReceipt {
            source_shard: ShardId(0),
            dest_shard: ShardId(1),
            source_height: BlockHeight::new(42),
            source_tx_id: Hash512::from_bytes([0x11; 64]),
            output_index: 2,
            recipient: Hash512::from_bytes([0x22; 64]),
            amount: Amount::from_atomic(123_456_789),
            is_coinbase: false,
            is_unbond_request: false,
        };
        let bytes = r.to_bytes();
        assert_eq!(bytes[160], 0u8);
        let decoded = CrossShardReceipt::from_bytes(&bytes).expect("roundtrip");
        assert_eq!(r, decoded);
        assert_eq!(r.receipt_id(), decoded.receipt_id());
        assert!(!CrossShardReceipt::compute_receipts_root(&[r]).is_zero());

        let unbond = CrossShardReceipt::new_unbond_request(
            ShardId(1),
            BlockHeight::new(50),
            Hash512::from_bytes([0x33; 64]),
            Hash512::from_bytes([0x44; 64]),
        );
        let unbond_bytes = unbond.to_bytes();
        assert_eq!(unbond_bytes[160], 2u8);
        let unbond_decoded = CrossShardReceipt::from_bytes(&unbond_bytes).expect("unbond roundtrip");
        assert_eq!(unbond, unbond_decoded);
        assert!(unbond_decoded.is_unbond_request);
        assert!(!unbond_decoded.is_coinbase);

        let mut bad_bytes = unbond_bytes;
        bad_bytes[160] = 3u8;
        assert!(CrossShardReceipt::from_bytes(&bad_bytes).is_err());
    }

    #[test]
    fn test_shard_header_anchor_uses_stark_aggregated_qc_by_default() {
        use crate::validator::{ValidatorInfo, ValidatorSet};
        use crate::vote::Vote;
        use rots_crypto_hash::hash512;
        use rots_crypto_pqc::{Falcon1024KeyPair, PqcSignature};

        let mut kps = Vec::new();
        let mut infos = Vec::new();
        for _ in 0..4 {
            let kp = Falcon1024KeyPair::generate().unwrap();
            let pk = kp.public_key().as_bytes().to_vec();
            let vid = hash512(&pk);
            infos.push(ValidatorInfo {
                validator_id: vid,
                public_key: pk,
                weight: 100,
            });
            kps.push((vid, kp));
        }
        let committee = ValidatorSet::new(infos).unwrap();
        let shard_id = ShardId(1);
        let block_hash = Hash512::from_bytes([0x33; 64]);
        let height = BlockHeight::new(10);
        let view = ViewNumber::new(10);
        let _digest = Vote::compute_digest_for_shard(&block_hash, view, height, shard_id);

        let state_root = Hash512::from_bytes([0x44; 64]);
        let outgoing_receipts_root = Hash512::from_bytes([0x55; 64]);
        let anchor_commit = ShardHeaderAnchor::compute_anchor_commit_hash(
            shard_id,
            height,
            view,
            &block_hash,
            &state_root,
            &outgoing_receipts_root,
        );
        let anchor_digest = Vote::compute_digest_for_shard(&anchor_commit, view, height, shard_id);

        let mut sigs = Vec::new();
        for (vid, kp) in kps.iter().take(3) {
            let sig = kp.sign(anchor_digest.as_bytes()).unwrap();
            sigs.push((*vid, sig.to_bytes()));
        }
        let raw_qc = QuorumCertificate {
            block_hash: anchor_commit,
            view,
            height,
            signatures: sigs,
        };

        let anchor = ShardHeaderAnchor::new_stark_anchored(
            shard_id,
            height,
            view,
            block_hash,
            state_root,
            outgoing_receipts_root,
            &raw_qc,
            &committee,
        )
        .expect("crear ShardHeaderAnchor autenticado con firmas PQC");

        anchor.verify(&committee).expect("verificar anchor autenticado en Shard 1");

        // C-04: Adulterar state_root o outgoing_receipts_root debe ser rechazado
        let mut tampered_receipts = anchor.clone();
        tampered_receipts.outgoing_receipts_root = Hash512::from_bytes([0x99; 64]);
        assert!(tampered_receipts.verify(&committee).is_err());

        // Prevención cross-shard replay: el mismo QC no verifica bajo Shard 2
        let mut wrong_shard = anchor.clone();
        wrong_shard.shard_id = ShardId(2);
        assert!(wrong_shard.verify(&committee).is_err());
    }

    #[test]
    fn test_m01_low_occupancy_active_shard_transitions_to_idle_and_m02_secondary_congestion_splits() {
        let mut ctrl = ShardControlState::new(4);
        ctrl.phase = ShardPhase::Sharded;
        ctrl.active_shards = 2;
        ctrl.target_shards = 2;
        ctrl.shard_metrics.insert(
            ShardId(1),
            ShardRuntimeMetrics {
                activity: ShardActivity::Active,
                ema_occupancy_bps: 500,
                consecutive_low_blocks: 0,
                pending_receipts: 0,
                last_active_height: 10,
            },
        );

        // M-01: Shard 1 activo con 5 % de ocupación (300 de 6000 STARK TXs = 500 bps <= 1500 bps)
        // y sin recibos pendientes debe acumular consecutive_low_blocks y pasar a Idle tras 32 bloques.
        for i in 1..=K_IDLE_BLOCKS as u64 {
            let act = ctrl.on_shard_block_metrics(
                ShardId(1),
                BlockHeight::new(10 + i),
                0,
                0,
                300, // 5% ocupación (> 0 pero <= 15%)
                0,
                true, // incluso si mempool tuvo TXs de ese 5%
            );
            if i < K_IDLE_BLOCKS as u64 {
                assert_eq!(act, ShardActivity::Active);
            } else {
                assert_eq!(act, ShardActivity::Idle);
            }
        }
        assert!(ctrl.is_shard_idle(ShardId(1)));

        // M-02: Congestión exclusiva en Shard 1 (10_000 bps) con Shard 0 totalmente vacío (0 bps)
        // debe disparar Splitting S=2 -> 4 cuando hay >= 4 * 4 = 16 validadores elegibles.
        let mut triggered = false;
        for h in 100..=140u64 {
            if ctrl.on_beacon_block_with_shard_occupancy(
                BlockHeight::new(h),
                0,
                0,
                0,      // Shard 0 vacío
                10_000, // Shard 1 al 100%
                16,
                false,
            ) {
                triggered = true;
                break;
            }
        }
        assert!(triggered);
        assert_eq!(ctrl.phase, ShardPhase::Splitting);
        assert_eq!(ctrl.target_shards, 4);
    }

    #[test]
    fn test_c01_multi_validator_shard_header_anchor_and_c03_shcs2_epoch_seed() {
        use crate::header::BlockHeader;
        use crate::validator::{ValidatorInfo, ValidatorSet};
        use crate::vote::Vote;
        use rots_crypto_pqc::MlDsa87KeyPair;

        // C-03: Verificar persistencia roundtrip SHCS2 de `last_epoch_seed`
        let mut ctrl = ShardControlState::new(4);
        ctrl.last_epoch_seed = Hash512::from_bytes([0xAB; 64]);
        let encoded = ctrl.to_bytes();
        assert_eq!(&encoded[0..5], b"SHCS2");
        let decoded = ShardControlState::from_bytes(&encoded).unwrap();
        assert_eq!(decoded.last_epoch_seed, ctrl.last_epoch_seed);

        // C-01: Comité multi-validador N = 4 firmando QC real de bloque en Shard 1
        let mut kps = Vec::new();
        let mut infos = Vec::new();
        for _ in 0..4 {
            let kp = MlDsa87KeyPair::generate().unwrap();
            let pk = kp.public_key().as_bytes().to_vec();
            let id = rots_crypto_hash::hash512(&pk);
            infos.push(ValidatorInfo {
                validator_id: id,
                public_key: pk,
                weight: 10,
            });
            kps.push((id, kp));
        }
        let committee = ValidatorSet::new(infos).unwrap();
        let shard_id = ShardId(1);
        let out_root = Hash512::from_bytes([0xCD; 64]);
        let header = BlockHeader {
            parent_hash: Hash512::ZERO,
            height: BlockHeight::new(5),
            view: ViewNumber::new(5),
            tx_merkle_root: Hash512::from_bytes([0x11; 64]),
            state_root: Hash512::from_bytes([0x22; 64]),
            timestamp: 1_792_533_700,
            proposer: kps[0].0,
            justify_qc: QuorumCertificate::genesis(),
            proposer_signature: Vec::new(),
            outgoing_receipts_root: out_root,
        };
        let bh = header.block_hash_for_shard(shard_id);
        let vote_digest = Vote::compute_digest_for_shard(&bh, header.view, header.height, shard_id);
        // 3 de 4 validadores (> 2/3) firman el bloque real del shard
        let mut sigs = Vec::new();
        for (id, kp) in kps.iter().take(3) {
            let sig = kp.sign(vote_digest.as_bytes()).unwrap();
            sigs.push((*id, sig.as_bytes().to_vec()));
        }
        let qc = QuorumCertificate {
            block_hash: bh,
            view: header.view,
            height: header.height,
            signatures: sigs,
        };

        let anchor = ShardHeaderAnchor::from_block_header_qc(shard_id, &header, &qc, &committee)
            .expect("Anclaje multi-validador N=4 debe verificarse con el QC BFT real del bloque");
        assert_eq!(anchor.outgoing_receipts_root, out_root);
        assert!(anchor.header_binding.is_some());

        // Alterar outgoing_receipts_root debe invalidar el anclaje criptográficamente
        let mut tampered = anchor.clone();
        tampered.outgoing_receipts_root = Hash512::from_bytes([0xEE; 64]);
        assert!(tampered.verify(&committee).is_err());
    }

    #[test]
    fn test_aud9_b06_shard_control_from_bytes_rejects_inconsistent_phase() {
        let valid = ShardControlState::new(4);
        let bytes = valid.to_bytes();
        assert_eq!(&bytes[0..5], b"SHCS2");
        assert!(ShardControlState::from_bytes(&bytes).is_ok());

        // Offsets SHCS2: magic[0..5], phase[5], active_shards[6..8], target_shards[8..10]
        // 1. Splitting (tag=1) sin split_started_height (has_split_h=0) debe rechazarse
        let mut bad_splitting = bytes.clone();
        bad_splitting[5] = 1; // phase = Splitting
        bad_splitting[6..8].copy_from_slice(&1u16.to_le_bytes()); // active_shards = 1
        bad_splitting[8..10].copy_from_slice(&2u16.to_le_bytes()); // target_shards = 2
        // has_split_h sigue siendo 0 -> inconsistente
        let err_splitting = ShardControlState::from_bytes(&bad_splitting)
            .expect_err("AUD9-B06: Splitting sin split_started_height debe rechazarse");
        assert!(
            err_splitting
                .to_string()
                .contains("Invariante rota en ShardControlState"),
            "Error inesperado: {err_splitting}"
        );

        // 2. Monolithic (tag=0) con active_shards=2 debe rechazarse
        let mut bad_mono = bytes.clone();
        bad_mono[6..8].copy_from_slice(&2u16.to_le_bytes());
        let err_mono = ShardControlState::from_bytes(&bad_mono)
            .expect_err("AUD9-B06: Monolithic con active_shards > 1 debe rechazarse");
        assert!(
            err_mono
                .to_string()
                .contains("Invariante rota en ShardControlState"),
            "Error inesperado: {err_mono}"
        );

        // 3. Sharded (tag=2) con split_started_height = Some(_) debe rechazarse (AUD10-B02)
        let mut sharded_with_split = ShardControlState::new(4);
        sharded_with_split.phase = ShardPhase::Sharded;
        sharded_with_split.active_shards = 2;
        sharded_with_split.target_shards = 2;
        sharded_with_split.split_started_height = Some(10);
        let bad_sharded = sharded_with_split.to_bytes();
        let err_sharded = ShardControlState::from_bytes(&bad_sharded)
            .expect_err("AUD10-B02: Sharded con split_started_height=Some(_) debe rechazarse");
        assert!(
            err_sharded
                .to_string()
                .contains("Invariante rota en ShardControlState"),
            "Error inesperado: {err_sharded}"
        );
    }

    #[test]
    fn test_aud10_b02_ignores_out_of_range_shard_id_in_metrics_and_wake() {
        let mut ctrl = ShardControlState::new(4);
        ctrl.phase = ShardPhase::Sharded;
        ctrl.active_shards = 2;
        ctrl.target_shards = 2;
        ctrl.split_started_height = None;

        let oob = ShardId(ctrl.active_shards);
        let before_len = ctrl.shard_metrics.len();

        let act = ctrl.on_shard_block_metrics(oob, BlockHeight::new(5), 100, 0, 10, 1, true);
        assert_eq!(act, ShardActivity::Idle);
        assert_eq!(ctrl.shard_metrics.len(), before_len);
        assert!(!ctrl.shard_metrics.contains_key(&oob));

        let woke = ctrl.wake_shard(oob, BlockHeight::new(6));
        assert!(!woke);
        assert!(ctrl.is_shard_idle(oob));
        assert_eq!(ctrl.shard_metrics.len(), before_len);
        assert!(!ctrl.shard_metrics.contains_key(&oob));

        let encoded = ctrl.to_bytes();
        let decoded = ShardControlState::from_bytes(&encoded)
            .expect("AUD10-B02: roundtrip SHCS2 debe seguir siendo válido");
        assert_eq!(decoded, ctrl);
    }
}
