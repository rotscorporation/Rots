use rots_crypto_pqc::{MlDsa87KeyPair, MlDsa87PublicKey, MlDsa87Signature, PqcError};

#[test]
fn test_mldsa87_keygen_sign_verify() {
    let kp = MlDsa87KeyPair::generate().expect("Generación de claves ML-DSA-87");
    let msg = b"Transaccion en bloque #1234 - Allianz";

    let sig = kp.sign(msg).expect("Firma del mensaje");
    assert_eq!(sig.as_bytes().len(), MlDsa87Signature::BYTE_SIZE);

    // Verificación exitosa
    let res = kp.public_key().verify_signature(msg, &sig);
    assert_eq!(res, Ok(()), "La firma válida debe ser aceptada");

    // Verificación con mensaje alterado
    let tampered_msg = b"Transaccion en bloque #1234 - Hacker";
    let res_tampered = kp.public_key().verify_signature(tampered_msg, &sig);
    assert_eq!(
        res_tampered,
        Err(PqcError::VerificationFailed),
        "Un mensaje alterado debe fallar la verificación"
    );
}

#[test]
fn test_mldsa87_serialization_roundtrip() {
    let kp = MlDsa87KeyPair::generate().unwrap();
    let pk_bytes = *kp.public_key().as_bytes();

    let restored_pk = MlDsa87PublicKey::from_bytes(pk_bytes).expect("Restauración de clave pública");
    assert_eq!(kp.public_key(), &restored_pk);

    let msg = b"Mensaje de prueba de serializacion";
    let sig = kp.sign(msg).unwrap();

    let sig_bytes = sig.as_bytes().to_vec();
    let restored_sig = MlDsa87Signature::from_bytes(sig_bytes).expect("Restauración de firma");

    assert_eq!(restored_pk.verify_signature(msg, &restored_sig), Ok(()));
}
