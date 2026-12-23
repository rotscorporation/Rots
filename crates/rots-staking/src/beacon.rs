//! Faro de aleatoriedad criptográfica determinista resistente a grinding del último líder.

use rots_crypto_hash::{hash512_with_domain, Blake3XofHasher, Hash512};
use super::epoch::EpochNumber;
use super::error::StakingError;

/// Ventana de lookback (en bloques) excluida al final de la época para impedir que el último líder
/// manipule la semilla de elección mediante grinding sobre el bloque frontera.
pub const EPOCH_SEED_LOOKBACK_BLOCKS: usize = 16;

/// Rondas secuenciales de retardo (iterated BLAKE3-512) aplicadas a la semilla del faro
/// para encarecer ataques de grinding sobre la entropía de época (AUD4-M05).
pub const BEACON_SEQUENTIAL_DELAY_ROUNDS: u32 = 65_536;

const BEACON_DELAY_DOMAIN: &[u8] = b"ROTS_RANDOM_BEACON_DELAY_V3";

/// Generador de entropía determinista para la elección de comités BFT en fronteras de época.
pub struct RandomBeacon;

impl RandomBeacon {
    /// Dominio de separación estricto para el faro de aleatoriedad de Rots.
    pub const BEACON_DOMAIN: &'static [u8] = b"ROTS_RANDOM_BEACON_V3";

    /// Calcula la semilla de entropía verificada mezclando bloques finalizados (excluyendo la cola de
    /// lookback cuando hay suficientes bloques para evitar grinding del último líder), entropía
    /// multi-validador (QCs de la época) y una cadena secuencial de retardo determinista.
    pub fn compute_epoch_seed_checked(
        epoch: EpochNumber,
        block_hashes: &[Hash512],
        qc_entropy: &[Hash512],
    ) -> Result<Hash512, StakingError> {
        if block_hashes.is_empty() {
            return Err(StakingError::InvalidBeaconEntropy(
                "Se requiere al menos un hash de bloque finalizado para derivar la semilla de época"
                    .into(),
            ));
        }

        // Excluir la ventana de lookback (o al menos el último bloque frontera cuando hay >= 2 bloques)
        // para impedir que el líder del bloque frontera manipule la semilla mediante grinding (AUD4-M05).
        let effective_hashes = if block_hashes.len() > EPOCH_SEED_LOOKBACK_BLOCKS {
            &block_hashes[..block_hashes.len() - EPOCH_SEED_LOOKBACK_BLOCKS]
        } else if block_hashes.len() > 1 {
            &block_hashes[..block_hashes.len() - 1]
        } else {
            block_hashes
        };

        // M-08: Aplicar el mismo recorte de lookback a `qc_entropy` para impedir grinding en el bloque frontera.
        let effective_qc = if qc_entropy.len() > EPOCH_SEED_LOOKBACK_BLOCKS {
            &qc_entropy[..qc_entropy.len() - EPOCH_SEED_LOOKBACK_BLOCKS]
        } else if qc_entropy.len() > 1 {
            &qc_entropy[..qc_entropy.len() - 1]
        } else {
            qc_entropy
        };

        let mut hasher = Blake3XofHasher::new_with_domain(Self::BEACON_DOMAIN);
        hasher.update(&epoch.as_u64().to_le_bytes());
        hasher.update(&(effective_hashes.len() as u64).to_le_bytes());
        for hash in effective_hashes {
            hasher.update(hash.as_bytes());
        }
        hasher.update(&(effective_qc.len() as u64).to_le_bytes());
        for ent in effective_qc {
            hasher.update(ent.as_bytes());
        }

        let mut acc = hasher.finalize_512();
        for _ in 0..BEACON_SEQUENTIAL_DELAY_ROUNDS {
            acc = hash512_with_domain(BEACON_DELAY_DOMAIN, acc.as_bytes());
        }
        Ok(acc)
    }

    /// Calcula la semilla de entropía para la época dada mezclando los hashes de bloques comprometidos.
    /// Garantiza CERO LOOK-AHEAD BIAS: únicamente utiliza bloques finalizados en la época que culmina.
    pub fn compute_epoch_seed(
        epoch: EpochNumber,
        block_hashes: &[Hash512],
    ) -> Result<Hash512, StakingError> {
        Self::compute_epoch_seed_checked(epoch, block_hashes, &[])
    }
}
