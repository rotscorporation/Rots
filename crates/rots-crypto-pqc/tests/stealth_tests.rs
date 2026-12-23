//! Pruebas de integración para Direcciones Stealth Post-Cuánticas (ML-KEM-1024, NIST FIPS 203).

use rots_crypto_pqc::kem::{
    compute_pqc_commitment, decaps_stealth, decrypt_stealth_payload,
    derive_stealth_amount_cipher_key, derive_stealth_one_time_key, derive_stealth_rho,
    encaps_stealth, encrypt_stealth_payload, PqcKemKeyPair, PqcStealthAddress,
    ENCRYPTED_PAYLOAD_SIZE, ML_KEM_1024_CIPHERTEXT_SIZE, ML_KEM_1024_PUBLIC_KEY_SIZE,
    ML_KEM_1024_SECRET_KEY_SIZE, SHARED_SECRET_SIZE,
};

#[test]
fn test_mlkem1024_keypair_generation_and_serialization() {
    let keypair = PqcKemKeyPair::generate().expect("Fallo al generar par de claves ML-KEM");
    let pk_bytes = keypair.public_key_bytes();
    let sk_bytes = keypair.secret_key_bytes();

    assert_eq!(pk_bytes.len(), ML_KEM_1024_PUBLIC_KEY_SIZE);
    assert_eq!(sk_bytes.len(), ML_KEM_1024_SECRET_KEY_SIZE);

    // Reconstrucción desde bytes de clave secreta
    let restored = PqcKemKeyPair::from_secret_key_bytes(&*sk_bytes)
        .expect("Fallo al restaurar par de claves desde clave secreta");
    assert_eq!(restored.public_key_bytes(), pk_bytes);
    assert_eq!(restored.secret_key_bytes(), sk_bytes);
}

#[test]
fn test_stealth_encapsulation_decapsulation_agreement() {
    let recipient_keypair = PqcKemKeyPair::generate().unwrap();
    let pk_bytes = recipient_keypair.public_key_bytes();
    let sk_bytes = recipient_keypair.secret_key_bytes();

    // 1. Remitente encapsula
    let enc_result = encaps_stealth(&pk_bytes).expect("Fallo en encaps_stealth");
    assert_eq!(enc_result.ciphertext.len(), ML_KEM_1024_CIPHERTEXT_SIZE);
    assert_eq!(enc_result.shared_secret.len(), SHARED_SECRET_SIZE);

    // 2. Destinatario decapsula
    let recovered_secret = decaps_stealth(&*sk_bytes, &enc_result.ciphertext)
        .expect("Fallo en decaps_stealth");

    // Ambos secretos compartidos deben coincidir exactamente
    assert_eq!(enc_result.shared_secret, *recovered_secret);
}

#[test]
fn test_stealth_decapsulation_with_wrong_key_fails_to_match() {
    let recipient = PqcKemKeyPair::generate().unwrap();
    let attacker = PqcKemKeyPair::generate().unwrap();

    let enc_result = encaps_stealth(&recipient.public_key_bytes()).unwrap();

    // El atacante intenta decapsular el texto cifrado con su propia clave privada
    let attacker_secret = decaps_stealth(&*attacker.secret_key_bytes(), &enc_result.ciphertext).unwrap();

    // Por seguridad IND-CCA2 (rechazo implícito de Fujisaki-Okamoto), los secretos son diferentes
    assert_ne!(enc_result.shared_secret, *attacker_secret);
}

#[test]
fn test_stealth_payload_encryption_and_decryption_lifecycle() {
    let recipient = PqcKemKeyPair::generate().unwrap();
    let enc_result = encaps_stealth(&recipient.public_key_bytes()).unwrap();

    let output_index = 0u32;
    let cipher_key = derive_stealth_amount_cipher_key(&enc_result.shared_secret, output_index);
    let amount: u128 = 105_000_000_000_000; // 105,000 ROTS (18 decimales fraccionales)
    let rho = derive_stealth_rho(&enc_result.shared_secret, output_index);

    // Cifrado de carga útil
    let payload = encrypt_stealth_payload(&cipher_key, amount, &rho, output_index);
    assert_eq!(payload.len(), ENCRYPTED_PAYLOAD_SIZE);

    // Receptor legítimo decapsula y descifra
    let recovered_secret = decaps_stealth(&*recipient.secret_key_bytes(), &enc_result.ciphertext).unwrap();
    let recipient_cipher_key = derive_stealth_amount_cipher_key(&recovered_secret, output_index);

    let (decrypted_amount, decrypted_rho) = decrypt_stealth_payload(&recipient_cipher_key, &payload, output_index)
        .expect("Fallo al descifrar carga útil");

    assert_eq!(decrypted_amount, amount);
    assert_eq!(*decrypted_rho, *rho);

    // Un atacante con clave incorrecta no puede autenticar ni descifrar la carga útil
    let attacker = PqcKemKeyPair::generate().unwrap();
    let attacker_secret = decaps_stealth(&*attacker.secret_key_bytes(), &enc_result.ciphertext).unwrap();
    let attacker_cipher_key = derive_stealth_amount_cipher_key(&attacker_secret, output_index);

    let err = decrypt_stealth_payload(&attacker_cipher_key, &payload, output_index);
    assert!(err.is_err());

    // Descifrar con un output_index diferente debe fallar la verificación MAC (erradicando reutilización de Two-Time Pad)
    let wrong_index_key = derive_stealth_amount_cipher_key(&recovered_secret, output_index + 1);
    let err_wrong_index = decrypt_stealth_payload(&wrong_index_key, &payload, output_index + 1);
    assert!(err_wrong_index.is_err());
}

#[test]
fn test_stealth_payload_tamper_fails_mac() {
    let keypair = PqcKemKeyPair::generate().unwrap();
    let enc = encaps_stealth(&keypair.public_key_bytes()).unwrap();
    let cipher_key = derive_stealth_amount_cipher_key(&enc.shared_secret, 0);
    let rho = [42u8; 32];

    let mut payload = encrypt_stealth_payload(&cipher_key, 1000, &rho, 0);

    // Modificamos un byte del texto cifrado
    payload[5] ^= 0xFF;

    let res = decrypt_stealth_payload(&cipher_key, &payload, 0);
    assert!(res.is_err(), "La carga útil modificada debe fallar la verificación MAC");
}

#[test]
fn test_stealth_address_serialization_roundtrip() {
    let kem_keypair = PqcKemKeyPair::generate().unwrap();
    let spend_pk = vec![7u8; 1952]; // Simula clave pública ML-DSA-87

    let stealth_addr = PqcStealthAddress::new(kem_keypair.public_key_bytes().to_vec(), spend_pk.clone())
        .expect("Error creando PqcStealthAddress");

    let bytes = stealth_addr.to_bytes();
    let deserialized = PqcStealthAddress::from_bytes(&bytes).expect("Error deserializando PqcStealthAddress");

    assert_eq!(stealth_addr, deserialized);
}

#[test]
fn test_stealth_one_time_key_and_commitment_consistency() {
    let secret = [15u8; SHARED_SECRET_SIZE];
    let spend_pk = vec![33u8; 64];

    let one_time_key_0 = derive_stealth_one_time_key(&secret, &spend_pk, 0);
    let one_time_key_1 = derive_stealth_one_time_key(&secret, &spend_pk, 1);

    // Claves diferentes para diferentes índices de salida
    assert_ne!(one_time_key_0, one_time_key_1);

    let rho = derive_stealth_rho(&secret, 0);
    let commitment = compute_pqc_commitment(500, &one_time_key_0, &rho);

    // Compromiso determinista
    let commitment_again = compute_pqc_commitment(500, &one_time_key_0, &rho);
    assert_eq!(commitment, commitment_again);

    // Cambio en el monto cambia el compromiso completamente
    let commitment_diff_amount = compute_pqc_commitment(501, &one_time_key_0, &rho);
    assert_ne!(commitment, commitment_diff_amount);
}

#[test]
fn test_aud10_b05_stealth_address_from_bytes_rejects_invalid_lengths() {
    use rots_crypto_pqc::PqcError;

    // 1. kem_len != ML_KEM_1024_PUBLIC_KEY_SIZE (menor)
    let mut bad_kem_short = Vec::new();
    bad_kem_short.extend_from_slice(&((ML_KEM_1024_PUBLIC_KEY_SIZE - 1) as u32).to_le_bytes());
    bad_kem_short.extend_from_slice(&vec![1u8; ML_KEM_1024_PUBLIC_KEY_SIZE - 1]);
    bad_kem_short.extend_from_slice(&32u32.to_le_bytes());
    bad_kem_short.extend_from_slice(&[2u8; 32]);
    assert!(matches!(
        PqcStealthAddress::from_bytes(&bad_kem_short),
        Err(PqcError::InvalidPublicKeyLength {
            expected: ML_KEM_1024_PUBLIC_KEY_SIZE,
            found: 1567
        })
    ));

    // 2. kem_len != ML_KEM_1024_PUBLIC_KEY_SIZE (mayor / excesivo antes de alloc)
    let mut bad_kem_huge = Vec::new();
    bad_kem_huge.extend_from_slice(&u32::MAX.to_le_bytes());
    bad_kem_huge.extend_from_slice(&[0u8; 8]);
    assert!(matches!(
        PqcStealthAddress::from_bytes(&bad_kem_huge),
        Err(PqcError::InvalidPublicKeyLength {
            expected: ML_KEM_1024_PUBLIC_KEY_SIZE,
            found: 4_294_967_295
        })
    ));

    // 3. spend_len == 0
    let mut bad_spend_zero = Vec::new();
    bad_spend_zero.extend_from_slice(&(ML_KEM_1024_PUBLIC_KEY_SIZE as u32).to_le_bytes());
    bad_spend_zero.extend_from_slice(&vec![1u8; ML_KEM_1024_PUBLIC_KEY_SIZE]);
    bad_spend_zero.extend_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        PqcStealthAddress::from_bytes(&bad_spend_zero),
        Err(PqcError::DeserializationError(_))
    ));

    // 4. spend_len > 8192
    let mut bad_spend_large = Vec::new();
    bad_spend_large.extend_from_slice(&(ML_KEM_1024_PUBLIC_KEY_SIZE as u32).to_le_bytes());
    bad_spend_large.extend_from_slice(&vec![1u8; ML_KEM_1024_PUBLIC_KEY_SIZE]);
    bad_spend_large.extend_from_slice(&8_193u32.to_le_bytes());
    bad_spend_large.extend_from_slice(&vec![2u8; 8_193]);
    assert!(matches!(
        PqcStealthAddress::from_bytes(&bad_spend_large),
        Err(PqcError::DeserializationError(_))
    ));
}
