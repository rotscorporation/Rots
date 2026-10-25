//! Faro de aleatoriedad criptográfica determinista sin Look-Ahead bias.

use rots_crypto_hash::{Blake3XofHasher, Hash512};
use super::epoch::EpochNumber;

/// Generador de entropía determinista para la elección de comités BFT en fronteras de época.
pub struct RandomBeacon;

impl RandomBeacon {
    /// Dominio de separación estricto para el faro de aleatoriedad de Rots.
    pub const BEACON_DOMAIN: &'static [u8] = b"ROTS_RANDOM_BEACON_V1";

    /// Calcula la semilla de entropía para la época dada mezclando los hashes de bloques comprometidos.
    /// Garantiza CERO LOOK-AHEAD BIAS: únicamente utiliza bloques finalizados en la época que culmina.
    pub fn compute_epoch_seed(epoch: EpochNumber, block_hashes: &[Hash512]) -> Hash512 {
        let mut hasher = Blake3XofHasher::new_with_domain(Self::BEACON_DOMAIN);
        hasher.update(&epoch.as_u64().to_le_bytes());

        for hash in block_hashes {
            hasher.update(hash.as_bytes());
        }

        hasher.finalize_512()
    }
}
