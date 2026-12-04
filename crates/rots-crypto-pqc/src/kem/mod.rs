//! Mecanismos de Encapsulación de Claves Post-Cuánticas (ML-KEM-1024, NIST FIPS 203)
//! y Direcciones Ocultas Post-Cuánticas (PQC Stealth Addresses) para ROTS.

pub mod stealth;

pub use stealth::{
    compute_pqc_commitment, decaps_stealth, decrypt_stealth_payload,
    derive_stealth_amount_cipher_key, derive_stealth_key_tag, derive_stealth_one_time_key,
    derive_stealth_one_time_key_from_tag, derive_stealth_rho, encaps_stealth,
    encrypt_stealth_payload, PqcEncapsulationResult, PqcKemKeyPair, PqcStealthAddress,
    DOMAIN_PQC_AMOUNT_CIPHER, DOMAIN_PQC_COMMITMENT, DOMAIN_PQC_RHO, DOMAIN_PQC_STEALTH_KEY,
    DOMAIN_PQC_STEALTH_KEY_TAG, ENCRYPTED_PAYLOAD_SIZE, ML_KEM_1024_CIPHERTEXT_SIZE,
    ML_KEM_1024_PUBLIC_KEY_SIZE, ML_KEM_1024_SECRET_KEY_SIZE, PAYLOAD_AUTH_TAG_SIZE,
    SHARED_SECRET_SIZE,
};
