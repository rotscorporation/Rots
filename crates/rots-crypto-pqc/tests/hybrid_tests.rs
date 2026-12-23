use rots_crypto_pqc::{HybridKeyPair, HybridPqcSignature, HybridPublicKey, PqcError};

#[test]
fn test_hybrid_keygen_sign_verify() {
    let kp = HybridKeyPair::generate().expect("Generación de claves híbridas");
    let msg = b"Bloque BFT propuesto por lider - ROTS v1";

    let sig = kp.sign(msg).expect("Firma híbrida");

    let pk = kp.public_key();
    let res = pk.verify_signature(msg, &sig);
    assert_eq!(res, Ok(()), "Firma híbrida válida debe ser aceptada");

    // Mensaje alterado
    let res_tampered = pk.verify_signature(b"Bloque corrupto", &sig);
    assert!(res_tampered.is_err(), "Mensaje alterado debe ser rechazado");
}

#[test]
fn test_hybrid_serialization_roundtrip() {
    let kp = HybridKeyPair::generate().unwrap();
    let pk = kp.public_key();

    let pk_bytes = pk.to_bytes();
    let restored_pk = HybridPublicKey::from_bytes(&pk_bytes).unwrap();
    assert_eq!(*pk, restored_pk);

    let msg = b"Prueba de serializacion de firma hibrida";
    let sig = kp.sign(msg).unwrap();

    let sig_bytes = sig.to_bytes();
    let restored_sig = HybridPqcSignature::from_bytes(&sig_bytes).unwrap();

    assert_eq!(restored_pk.verify_signature(msg, &restored_sig), Ok(()));
}

#[test]
fn test_hybrid_partial_tamper_fails() {
    let kp1 = HybridKeyPair::generate().unwrap();
    let kp2 = HybridKeyPair::generate().unwrap();

    let msg = b"Mensaje de prueba con tamper parcial";
    let sig1 = kp1.sign(msg).unwrap();
    let sig2 = kp2.sign(msg).unwrap();

    // Mezclamos la firma ML-DSA de kp1 con la firma Falcon de kp2
    let cross_sig = HybridPqcSignature::new(
        sig1.mldsa_signature().clone(),
        sig2.falcon_signature().clone(),
    );

    let res = kp1.public_key().verify_signature(msg, &cross_sig);
    assert_eq!(
        res,
        Err(PqcError::VerificationFailed),
        "Si uno de los dos algoritmos no coincide, la verificación global debe fallar"
    );
}
