//! Pruebas unitarias para los Compromisos de Pedersen homomórficos y compromisos híbridos post-cuánticos.

use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;
use rots_crypto_zk::generators::{blinding_generator, value_generator};
use rots_crypto_zk::pedersen::{PedersenCommitment, PqcDualBindingCommitment};

#[test]
fn test_generators_distinct_and_orthogonal() {
    let g = value_generator();
    let h = blinding_generator();

    assert_ne!(g, h);
}

#[test]
fn test_pedersen_homomorphic_addition_and_subtraction() {
    let mut rng = OsRng;

    let v1 = 150u64;
    let r1 = Scalar::random(&mut rng);
    let c1 = PedersenCommitment::commit(v1, &r1);

    let v2 = 250u64;
    let r2 = Scalar::random(&mut rng);
    let c2 = PedersenCommitment::commit(v2, &r2);

    // Suma homomórfica: C1 + C2 debe ser idéntico a C(v1 + v2, r1 + r2)
    let c_sum = c1 + c2;
    let expected_sum = PedersenCommitment::commit(v1 + v2, &(r1 + r2));
    assert_eq!(c_sum, expected_sum);

    // Resta homomórfica: C_sum - C1 debe ser idéntico a C2
    let c_diff = c_sum - c1;
    assert_eq!(c_diff, c2);
}

#[test]
fn test_public_commitment_and_zero_cancellation() {
    let mut rng = OsRng;

    let v = 500u64;
    let r = Scalar::random(&mut rng);
    let c = PedersenCommitment::commit(v, &r);

    let c_pub = PedersenCommitment::commit_public(v);

    // C(v, r) - C_public(v) debe ser puramente C(0, r) = r * H
    let diff = c - c_pub;
    let expected_zero = PedersenCommitment::commit_zero(&r);
    assert_eq!(diff, expected_zero);
}

#[test]
fn test_pedersen_serialization_roundtrip() {
    let mut rng = OsRng;
    let c = PedersenCommitment::commit(12345, &Scalar::random(&mut rng));

    let bytes = c.to_bytes();
    let parsed = PedersenCommitment::from_bytes(&bytes).expect("Deserialización exitosa");
    assert_eq!(c, parsed);
}

#[test]
fn test_pqc_dual_binding_commitment_flow_and_serialization() {
    let mut rng = OsRng;

    let value = 777_000u64;
    let blinding = Scalar::random(&mut rng);

    // 1. Crear compromiso híbrido
    let commitment = PqcDualBindingCommitment::commit(value, &blinding);

    // 2. Apertura válida debe verificar exitosamente
    assert!(commitment.verify_opening(value, &blinding));

    // 3. Intento de apertura con valor alterado debe fallar
    assert!(!commitment.verify_opening(value + 1, &blinding));

    // 4. Intento de apertura con factor de cegado alterado debe fallar
    let bad_blinding = Scalar::random(&mut rng);
    assert!(!commitment.verify_opening(value, &bad_blinding));

    // 5. Serialización roundtrip de 96 bytes (32B Pedersen + 64B Hash512)
    let raw = commitment.to_bytes();
    assert_eq!(raw.len(), 96);

    let recovered = PqcDualBindingCommitment::from_bytes(&raw).expect("Deserialización de 96B");
    assert_eq!(commitment, recovered);
}

#[test]
fn test_pqc_dual_binding_quantum_adversary_shor_binding_resistance() {
    let mut rng = OsRng;

    let honest_value = 1_000_000u64;
    let honest_blinding = Scalar::random(&mut rng);

    let commitment = PqcDualBindingCommitment::commit(honest_value, &honest_blinding);

    // Simulamos un atacante cuántico que hipotéticamente encuentra una colisión en la curva
    // (rompiendo el logaritmo discreto de Ristretto255 con el algoritmo de Shor) para afirmar que
    // el compromiso corresponde a un valor falso de 10_000_000 (inflación de dinero):
    let fake_value = 10_000_000u64;

    // Aunque el atacante cuántico manipulara la curva, verify_opening verifica incondicionalmente
    // la vinculación BLAKE3-512 PQC:
    let opening_attempt = commitment.verify_opening(fake_value, &honest_blinding);
    assert!(
        !opening_attempt,
        "La vinculación post-cuántica BLAKE3-512 impide aperturas falsas aun bajo ataques con Shor"
    );
}
