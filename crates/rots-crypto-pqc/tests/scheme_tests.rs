use rots_crypto_pqc::{
    verify_pqc_signature, Falcon1024KeyPair, HybridKeyPair, MlDsa87KeyPair, PqcError,
};

#[test]
fn test_pqc_type_tag_dispatch_and_verification() {
    let msg = b"Transaccion de prueba con clave etiquetada PQC";

    // 1. ML-DSA-87 con Type Tag (0x01)
    let mldsa_kp = MlDsa87KeyPair::generate().unwrap();
    let mldsa_sig = mldsa_kp.sign(msg).unwrap();
    let mldsa_tagged_pk = mldsa_kp.public_key().to_tagged_bytes();
    assert_eq!(mldsa_tagged_pk[0], 1);
    assert_eq!(mldsa_tagged_pk.len(), 1 + 2592);
    assert!(verify_pqc_signature(&mldsa_tagged_pk, mldsa_sig.as_bytes(), msg).is_ok());

    // 2. Falcon-1024 con Type Tag (0x02)
    let falcon_kp = Falcon1024KeyPair::generate().unwrap();
    let falcon_sig = falcon_kp.sign(msg).unwrap();
    let falcon_tagged_pk = falcon_kp.public_key().to_tagged_bytes();
    assert_eq!(falcon_tagged_pk[0], 2);
    assert_eq!(falcon_tagged_pk.len(), 1 + 1793);
    assert!(verify_pqc_signature(&falcon_tagged_pk, falcon_sig.as_bytes(), msg).is_ok());

    // 3. Híbrido dual con Type Tag (0x03)
    let hybrid_kp = HybridKeyPair::generate().unwrap();
    let hybrid_sig = hybrid_kp.sign(msg).unwrap();
    let hybrid_tagged_pk = hybrid_kp.public_key().to_tagged_bytes();
    assert_eq!(hybrid_tagged_pk[0], 3);
    assert_eq!(hybrid_tagged_pk.len(), 1 + 4385);
    assert!(verify_pqc_signature(&hybrid_tagged_pk, &hybrid_sig.to_bytes(), msg).is_ok());
}

#[test]
fn test_pqc_type_tag_mismatch_and_rejection() {
    let msg = b"Mensaje para validar rechazo de tag de tipo inconsistente";

    let falcon_kp = Falcon1024KeyPair::generate().unwrap();
    let falcon_sig = falcon_kp.sign(msg).unwrap();
    let mut bad_tagged_pk = falcon_kp.public_key().to_tagged_bytes();

    // Modificar tag de tipo a 0x01 (ML-DSA-87) sobre una clave Falcon
    bad_tagged_pk[0] = 1;
    let res = verify_pqc_signature(&bad_tagged_pk, falcon_sig.as_bytes(), msg);
    assert!(
        matches!(res, Err(PqcError::DeserializationError(_))),
        "Debe rechazar la verificación si el tag no coincide con la estructura de la clave"
    );

    // Modificar tag a un valor inexistente (0xFF)
    bad_tagged_pk[0] = 0xFF;
    let res_unknown = verify_pqc_signature(&bad_tagged_pk, falcon_sig.as_bytes(), msg);
    assert!(
        matches!(res_unknown, Err(PqcError::DeserializationError(_))),
        "Debe rechazar esquemas con tag desconocido"
    );
}

#[test]
fn test_pqc_backward_compatibility_with_raw_untagged_keys() {
    let msg = b"Mensaje para compatibilidad retrocompatible";

    // ML-DSA-87 crudo (2592 bytes)
    let mldsa_kp = MlDsa87KeyPair::generate().unwrap();
    let mldsa_sig = mldsa_kp.sign(msg).unwrap();
    assert!(verify_pqc_signature(mldsa_kp.public_key().as_bytes(), mldsa_sig.as_bytes(), msg).is_ok());

    // Falcon-1024 crudo (1793 bytes)
    let falcon_kp = Falcon1024KeyPair::generate().unwrap();
    let falcon_sig = falcon_kp.sign(msg).unwrap();
    assert!(verify_pqc_signature(falcon_kp.public_key().as_bytes(), falcon_sig.as_bytes(), msg).is_ok());
}

fn assert_generic_pqc_signing<K: rots_crypto_pqc::PqcKeyPair>(kp: &K, msg: &[u8]) {
    use rots_crypto_pqc::{PqcPublicKey, PqcSignature};

    let sig: K::Signature = kp.sign(msg).expect("Firma tipada mediante trait polimórfico");
    let pk = kp.public_key();

    // Verificación con as_bytes (Cow) y to_bytes (Vec)
    assert_eq!(pk.verify(msg, sig.as_bytes().as_ref()), Ok(()));
    assert_eq!(pk.verify(msg, &sig.to_bytes()), Ok(()));
}

#[test]
fn test_polymorphic_pqc_keypair_and_signature_trait() {
    let msg = b"TEST_POLYMORPHIC_PQC_KEYPAIR_WITH_ASSOCIATED_SIGNATURE_TYPE";

    let mldsa_kp = MlDsa87KeyPair::generate().unwrap();
    assert_generic_pqc_signing(&mldsa_kp, msg);

    let falcon_kp = Falcon1024KeyPair::generate().unwrap();
    assert_generic_pqc_signing(&falcon_kp, msg);

    let hybrid_kp = HybridKeyPair::generate().unwrap();
    assert_generic_pqc_signing(&hybrid_kp, msg);
}
