//! Crate rots-wallet: Gestión soberana de billetera cifrada para ROTS.
//!
//! Características:
//! - Derivación de claves resistente a ataques por fuerza bruta mediante Argon2id con sal de 32 bytes.
//! - Cifrado simétrico autenticado de claves privadas post-cuánticas en tiempo constante (BLAKE3-XOF).
//! - Identidades PQC polimórficas: ML-DSA-87, Falcon-1024 e Híbrido dual.
//! - Almacenamiento atómico crash-safe en disco (`.rots`).
//! - Borrado seguro de secretos de la memoria RAM con `Zeroize` tras salir de ámbito.

pub mod account;
pub mod error;
pub mod kdf;
pub mod keystore;
pub mod mnemonic;
pub mod scheme;
pub mod storage;

pub use account::{AnonymousConsolidatedLedger, PqcStealthWallet, ScannedPqcOutput, UnlockedWallet};
pub use error::WalletError;
pub use kdf::{ArgonKdf, KDF_OUTPUT_SIZE, KDF_SALT_SIZE};
pub use keystore::{
    KeystoreData, KeystoreFile, KEYSTORE_AUTH_TAG_SIZE, KEYSTORE_MAGIC, KEYSTORE_NONCE_SIZE,
    KEYSTORE_VERSION_CURRENT,
};
pub use mnemonic::MnemonicPhrase;
pub use scheme::PqcScheme;
pub use storage::WalletStore;
