use rots_crypto_pqc::{Falcon1024KeyPair, Falcon1024PublicKey, Falcon1024Signature, PqcError};

#[test]
fn test_falcon1024_keygen_sign_verify() {
    let kp = Falcon1024KeyPair::generate().expect("Generación de claves Falcon-1024");
    let msg = b"Transferencia confidencial ROTS - 50.000 tokens";

    let sig = kp.sign(msg).expect("Firma Falcon-1024");
    assert!(sig.as_bytes().len() <= Falcon1024Signature::MAX_BYTE_SIZE);

    // Verificación exitosa
    let res = kp.public_key().verify_signature(msg, &sig);
    assert_eq!(res, Ok(()), "La firma Falcon válida debe ser aceptada");

    // Verificación con mensaje alterado
    let tampered_msg = b"Transferencia confidencial ROTS - 999.000 tokens";
    let res_tampered = kp.public_key().verify_signature(tampered_msg, &sig);
    assert_eq!(
        res_tampered,
        Err(PqcError::VerificationFailed),
        "Un mensaje alterado debe fallar la verificación Falcon"
    );
}

#[test]
fn test_falcon1024_serialization_roundtrip() {
    let kp = Falcon1024KeyPair::generate().unwrap();
    let pk_bytes = kp.public_key().as_bytes().to_vec();

    let restored_pk = Falcon1024PublicKey::from_bytes(pk_bytes).unwrap();
    assert_eq!(kp.public_key(), &restored_pk);

    let msg = b"Serializacion Falcon";
    let sig = kp.sign(msg).unwrap();

    let sig_bytes = sig.as_bytes().to_vec();
    let restored_sig = Falcon1024Signature::from_bytes(sig_bytes).unwrap();

    assert_eq!(restored_pk.verify_signature(msg, &restored_sig), Ok(()));
}

#[test]
fn test_falcon1024_domain_separation_prevents_replay_attack() {
    let kp = Falcon1024KeyPair::generate().unwrap();
    let msg = b"Mensaje identico emitido en consenso BFT";

    // Firma generada específicamente para contexto de voto BFT
    let sig_bft = kp
        .sign_with_context(msg, b"rots-bft-vote")
        .expect("Firma con contexto BFT");

    // 1. Verificación exitosa en el contexto legítimo de consenso
    let res_bft = kp
        .public_key()
        .verify_signature_with_context(msg, &sig_bft, b"rots-bft-vote");
    assert_eq!(res_bft, Ok(()), "La firma debe ser válida en su propio contexto");

    // 2. Intento de reutilización en contexto UTXO (Cross-Protocol Replay Attack)
    let res_utxo = kp
        .public_key()
        .verify_signature_with_context(msg, &sig_bft, b"rots-utxo-tx");
    assert_eq!(
        res_utxo,
        Err(PqcError::VerificationFailed),
        "Una firma de voto BFT no debe ser válida para autorizar una transacción UTXO"
    );

    // 3. Intento de verificación sin separación de dominio (DomainSeparation::None)
    let res_none = falcon::prelude::FnDsaSignature::verify(
        sig_bft.as_bytes(),
        kp.public_key().as_bytes(),
        msg,
        &falcon::prelude::DomainSeparation::None,
    );
    assert!(
        res_none.is_err(),
        "Una firma protegida con contexto debe ser rechazada bajo DomainSeparation::None"
    );
}
