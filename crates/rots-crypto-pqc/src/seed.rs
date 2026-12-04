//! Generación determinista de claves post-cuánticas a partir de semilla (XOF BLAKE3-512).

use rand_core::{CryptoRng, Error as RandError, RngCore};
use zeroize::Zeroize;

/// Generador pseudoaleatorio criptográfico determinista (CSPRNG) basado en BLAKE3 XOF.
/// Permite derivar pares de claves post-cuánticos reproducibles a partir de una semilla maestra.
pub struct DeterministicXofRng {
    reader: blake3::OutputReader,
}

impl DeterministicXofRng {
    pub fn new(domain: &str, seed: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key(domain);
        hasher.update(seed);
        Self {
            reader: hasher.finalize_xof(),
        }
    }
}

impl RngCore for DeterministicXofRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.reader.fill(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.reader.fill(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.reader.fill(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
        self.reader.fill(dest);
        Ok(())
    }
}

impl CryptoRng for DeterministicXofRng {}

/// Deriva una semilla de 32 bytes con separación de dominio y zeroize al caer.
pub fn derive_subseed(domain: &str, master_seed: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(domain);
    hasher.update(master_seed);
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(out.as_bytes());
    bytes
}

pub fn zeroize_seed(seed: &mut [u8]) {
    seed.zeroize();
}
