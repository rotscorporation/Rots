//! Pruebas unitarias para DKG, polinomios de Shamir y Verifiable Secret Sharing (VSS).

use rand_core::OsRng;
use rots_crypto_threshold::dkg::{FeldmanVss, Polynomial, PrivateShare, ThresholdKeySet};
use rots_crypto_threshold::error::ThresholdError;

#[test]
fn test_polynomial_evaluation_and_commitments() {
    let mut rng = OsRng;
    let poly = Polynomial::random(3, &mut rng);

    assert_eq!(poly.degree(), 3);
    assert_eq!(poly.coefficients.len(), 4);

    let commitments = poly.commitments();
    assert_eq!(commitments.len(), 4);

    // Evaluar en varios puntos
    let s1 = poly.evaluate(1);
    let s2 = poly.evaluate(2);
    assert_ne!(s1, s2);
}

#[test]
fn test_feldman_vss_valid_and_tampered_share() {
    let mut rng = OsRng;
    let poly = Polynomial::random(2, &mut rng);
    let commitments = poly.commitments();

    let honest_scalar = poly.evaluate(1);
    let honest_share = PrivateShare::new(1, honest_scalar);

    // La cuota honesta debe pasar la verificación VSS
    assert!(FeldmanVss::verify_share(&honest_share, &commitments).is_ok());

    // Una cuota manipulada/falsificada debe ser rechazada inmediatamente
    let tampered_scalar = honest_scalar + curve25519_dalek::scalar::Scalar::ONE;
    let tampered_share = PrivateShare::new(1, tampered_scalar);

    let err = FeldmanVss::verify_share(&tampered_share, &commitments);
    assert!(matches!(err, Err(ThresholdError::InvalidVssShare { participant_id: 1 })));
}

#[test]
fn test_threshold_keyset_generation_and_threshold_bounds() {
    let mut rng = OsRng;

    // Caso válido: umbral 3 sobre 4 participantes (supermayoría BFT)
    let (keyset, shares) = ThresholdKeySet::generate(3, 4, &mut rng).expect("Generación exitosa");
    assert_eq!(keyset.threshold, 3);
    assert_eq!(keyset.total_participants, 4);
    assert_eq!(shares.len(), 4);
    assert_eq!(keyset.public_shares.len(), 4);

    // Caso inválido: umbral mayor que el total de participantes
    let invalid = ThresholdKeySet::generate(5, 4, &mut rng);
    assert!(matches!(invalid, Err(ThresholdError::InvalidThreshold { .. })));

    // Caso inválido: umbral cero
    let zero = ThresholdKeySet::generate(0, 4, &mut rng);
    assert!(matches!(zero, Err(ThresholdError::InvalidThreshold { .. })));
}
