use rand_core::OsRng;
use rots_crypto_threshold::{
    lagrange_coefficient, DecryptionCombiner, DecryptionShare, FieldElement, ThresholdEncryptor,
    ThresholdError, ThresholdKeySet,
};

#[test]
fn test_lagrange_coefficient_rejects_duplicate_or_zero() {
    assert!(matches!(
        lagrange_coefficient(0, &[1, 2]),
        Err(ThresholdError::InvalidParticipantId(0))
    ));
    assert!(matches!(
        lagrange_coefficient(1, &[1, 1]),
        Err(ThresholdError::LagrangeInterpolationZeroDenominator)
    ));
}

#[test]
fn test_pqc_mlkem_shamir_threshold_encrypt_and_decrypt() {
    let (ks, priv_shares) = ThresholdKeySet::generate(3, 5, &mut OsRng).unwrap();
    let msg = b"Transaccion confidencial anti-MEV sin curvas elipticas";

    let ct = ThresholdEncryptor::encrypt(&ks, msg, &mut OsRng).unwrap();

    // Con solo 2 cuotas (< 3) debe fallar
    let s1 = DecryptionShare::generate(&priv_shares[0], &ct).unwrap();
    let s2 = DecryptionShare::generate(&priv_shares[2], &ct).unwrap();
    assert!(matches!(
        DecryptionCombiner::combine_and_decrypt(&ks, &ct, &[s1.clone(), s2.clone()]),
        Err(ThresholdError::InsufficientShares { available: 2, required: 3 })
    ));

    // Con 3 cuotas válidas debe descifrar exactamente
    let s3 = DecryptionShare::generate(&priv_shares[4], &ct).unwrap();
    let decrypted = DecryptionCombiner::combine_and_decrypt(&ks, &ct, &[s1.clone(), s2.clone(), s3]).unwrap();
    assert_eq!(decrypted, msg);

    // Una cuota adulterada debe ser rechazada
    let mut bad_s3 = DecryptionShare::generate(&priv_shares[3], &ct).unwrap();
    bad_s3.share_value = bad_s3.share_value + FieldElement::ONE;
    assert!(!bad_s3.verify(&ct));
    assert!(matches!(
        DecryptionCombiner::combine_and_decrypt(&ks, &ct, &[s1.clone(), s2.clone(), bad_s3]),
        Err(ThresholdError::InsufficientShares { available: 2, required: 3 })
    ));

    // Roundtrip de serialización ThresholdCiphertext y DecryptionShare
    let ct_rt = rots_crypto_threshold::ThresholdCiphertext::from_bytes(&ct.to_bytes()).unwrap();
    assert_eq!(ct_rt, ct);
    let s1_rt = DecryptionShare::from_bytes(&s1.to_bytes()).unwrap();
    assert_eq!(s1_rt, s1);

    // AAD: adulterar un compromiso o cuota encapsulada debe invalidar el MAC AEAD
    let mut ct_tampered_meta = ct.clone();
    ct_tampered_meta.encapsulated_shares[1].kem_ciphertext[0] ^= 0x01;
    let s3_ok = DecryptionShare::generate(&priv_shares[4], &ct).unwrap();
    assert!(matches!(
        DecryptionCombiner::combine_and_decrypt(&ks, &ct_tampered_meta, &[s1.clone(), s2.clone(), s3_ok.clone()]),
        Err(ThresholdError::AuthenticationTagMismatch)
    ));

    // Committee hash distinto debe ser rechazado
    let (other_ks, _) = ThresholdKeySet::generate(3, 5, &mut OsRng).unwrap();
    assert!(matches!(
        DecryptionCombiner::combine_and_decrypt(&other_ks, &ct, &[s1, s2, s3_ok]),
        Err(ThresholdError::AuthenticationTagMismatch)
    ));
}
