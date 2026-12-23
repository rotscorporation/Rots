use rots_crypto_pqc::falcon::Falcon1024KeyPair;
use rots_crypto_pqc::hybrid::HybridKeyPair;
use rots_crypto_pqc::mldsa::MlDsa87KeyPair;

#[test]
fn test_aud7_a01_mldsa_domain_separation_and_hybrid_seed_isolation() {
    let seed = b"rots-mainnet-test-seed-aud7-a01-isolation";
    let standalone_mldsa = MlDsa87KeyPair::generate_from_seed(seed).unwrap();
    let standalone_falcon = Falcon1024KeyPair::generate_from_seed(seed).unwrap();
    let hybrid = HybridKeyPair::generate_from_seed(seed).unwrap();

    // 1. La derivación determinista híbrida no debe colisionar con claves standalone
    assert_ne!(
        hybrid.mldsa_keypair().public_key().as_bytes(),
        standalone_mldsa.public_key().as_bytes(),
        "AUD7-A01: HybridKeyPair debe derivar subclave ML-DSA-87 con dominio separado"
    );
    assert_ne!(
        hybrid.falcon_keypair().public_key().as_bytes(),
        standalone_falcon.public_key().as_bytes(),
        "AUD7-A01: HybridKeyPair debe derivar subclave Falcon-1024 con dominio separado"
    );

    // 2. El componente ML-DSA-87 de una firma híbrida NO debe verificar como firma standalone ML-DSA-87
    let msg = b"rots-cross-scheme-replay-attempt";
    let hybrid_sig = hybrid.sign(msg).unwrap();
    assert!(
        hybrid.public_key().verify_signature(msg, &hybrid_sig).is_ok(),
        "Firma híbrida válida debe verificar con HybridPublicKey"
    );
    assert!(
        hybrid
            .mldsa_keypair()
            .public_key()
            .verify_signature(msg, hybrid_sig.mldsa_signature())
            .is_err(),
        "AUD7-A01: El componente ML-DSA-87 híbrido NO debe verificar bajo el contexto standalone"
    );
}
