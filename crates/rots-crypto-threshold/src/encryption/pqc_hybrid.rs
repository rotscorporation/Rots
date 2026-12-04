//! Alias y fachada post-cuántica pura para compatibilidad con el workspace.

pub use crate::encryption::ciphertext::ThresholdCiphertext as PqcHybridThresholdCiphertext;
pub use crate::encryption::encryptor::{ThresholdEncryptor as PqcHybridThresholdEncryptor, KDF_CONTEXT_THRESHOLD as KDF_CONTEXT_PQC_HYBRID};
