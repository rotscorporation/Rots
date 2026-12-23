use rand_core::OsRng;
use rots_crypto_threshold::{FeldmanVss, FieldElement, Polynomial, ThresholdError, ThresholdKeySet};

#[test]
fn test_polynomial_evaluation_and_commitments() {
    let secret = FieldElement::random(&mut OsRng);
    let poly = Polynomial::random_with_secret(secret, 3, &mut OsRng).unwrap();
    assert_eq!(poly.degree(), 2);
    assert_eq!(poly.evaluate(FieldElement::ZERO), secret);

    let s1 = poly.evaluate(FieldElement::from_u64(1));
    let salt = [0x42u8; 32];
    let comm = FeldmanVss::commit_share(1, &s1, &salt);
    let vss = FeldmanVss {
        share_commitments: vec![(1, comm)],
    };
    assert!(vss.verify_share(1, &s1, &salt));
    assert!(!vss.verify_share(1, &(s1 + FieldElement::ONE), &salt));
}

#[test]
fn test_threshold_keyset_generation_and_bounds() {
    assert!(matches!(
        ThresholdKeySet::generate(0, 3, &mut OsRng),
        Err(ThresholdError::InvalidThreshold { .. })
    ));
    assert!(matches!(
        ThresholdKeySet::generate(4, 3, &mut OsRng),
        Err(ThresholdError::InvalidThreshold { .. })
    ));

    let (ks, shares) = ThresholdKeySet::generate(2, 3, &mut OsRng).unwrap();
    assert_eq!(ks.threshold, 2);
    assert_eq!(ks.total_participants, 3);
    assert_eq!(shares.len(), 3);
    assert_eq!(ks.pqc_encaps_keys.len(), 3);

    // Roundtrip de serialización del keyset y cuota privada
    let ks_rt = ThresholdKeySet::from_bytes(&ks.to_bytes()).unwrap();
    assert_eq!(ks_rt, ks);
    let share_rt = rots_crypto_threshold::PrivateShare::from_bytes(&shares[0].to_zeroizing_bytes()).unwrap();
    assert_eq!(share_rt, shares[0]);
}

#[test]
fn test_distributed_dkg_multi_round_without_trusted_dealer() {
    use std::collections::BTreeMap;
    use rots_crypto_hash::hash512;
    use rots_crypto_pqc::MlDsa87KeyPair;
    use rots_crypto_threshold::{
        DecryptionCombiner, DecryptionShare, DkgParticipant, ThresholdEncryptor,
    };

    let t = 3usize;
    let n = 5usize;
    let session_id = hash512(b"rots-dkg-test-session-epoch-1");
    let mut participants = Vec::with_capacity(n);
    let mut signers = Vec::with_capacity(n);
    let mut pks: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    for id in 1..=(n as u32) {
        participants.push(DkgParticipant::new_with_session(id, t, n, session_id, &mut OsRng).unwrap());
        let kp = MlDsa87KeyPair::generate().unwrap();
        pks.insert(id, kp.public_key().as_bytes().to_vec());
        signers.push(kp);
    }

    // Ronda 1 autenticada: todos firman y publican sus contribuciones
    let r1: Vec<_> = participants
        .iter()
        .enumerate()
        .map(|(idx, p)| {
            p.signed_round1_contribution(|msg| {
                Ok::<_, String>(signers[idx].sign(msg).unwrap().as_bytes().to_vec())
            })
            .unwrap()
        })
        .collect();

    // Ronda 2 autenticada: cada participante verifica Ronda 1 y firma sus paquetes de Ronda 2
    let mut all_r2 = Vec::new();
    for (idx, p) in participants.iter().enumerate() {
        all_r2.extend(
            p.create_round2_packages_signed(&r1, &pks, &mut OsRng, |msg| {
                Ok::<_, String>(signers[idx].sign(msg).unwrap().as_bytes().to_vec())
            })
            .unwrap(),
        );
    }

    // Finalización autenticada: cada participante verifica firmas R1/R2, prueba Sigma y agrega su cuota
    let mut results = Vec::with_capacity(n);
    for p in &participants {
        results.push(p.finalize_authenticated(&r1, &all_r2, &pks).unwrap());
    }

    // Todos convergen al mismo ThresholdKeySet y mismo transcript hash
    let canonical_ks = &results[0].0;
    let canonical_tx_hash = results[0].1.dkg_transcript_hash;
    for (ks, priv_s) in &results {
        assert_eq!(ks, canonical_ks);
        assert_eq!(priv_s.dkg_transcript_hash, canonical_tx_hash);
    }

    // Las cuotas distribuidas agregadas satisfacen grado <= t - 1 (consistencia polinomial)
    let agg_points: Vec<(u32, FieldElement)> = results
        .iter()
        .map(|(_, s)| (s.kem_share.participant_id, s.aggregated_secret_share))
        .collect();
    assert!(FeldmanVss::verify_degree_consistency(t, &agg_points).unwrap());

    // Un punto corrupto rompe la consistencia polinomial
    let mut bad_points = agg_points.clone();
    bad_points[4].1 = bad_points[4].1 + FieldElement::ONE;
    assert!(!FeldmanVss::verify_degree_consistency(t, &bad_points).unwrap());

    // El ThresholdKeySet derivado por DKG cifra y descifra con quórum t-de-n
    let payload = b"tx cifrada bajo DKG distribuido real sin dealer";
    let ct = ThresholdEncryptor::encrypt(canonical_ks, payload, &mut OsRng).unwrap();
    let s1 = DecryptionShare::generate(&results[0].1.kem_share, &ct).unwrap();
    let s2 = DecryptionShare::generate(&results[2].1.kem_share, &ct).unwrap();
    let s3 = DecryptionShare::generate(&results[4].1.kem_share, &ct).unwrap();
    let plain = DecryptionCombiner::combine_and_decrypt(canonical_ks, &ct, &[s1, s2, s3]).unwrap();
    assert_eq!(plain, payload);

    // Manipular un paquete de Ronda 2 (re-firmado por el dealer malicioso #2) es detectado con InvalidVssShare
    let mut tampered_r2 = all_r2.clone();
    if let Some(pkg) = tampered_r2
        .iter_mut()
        .find(|p| p.from_participant == 2 && p.to_participant == 1)
    {
        pkg.encrypted_share[0] ^= 0xff;
        let digest = pkg.signing_digest();
        pkg.sender_signature = signers[1].sign(digest.as_bytes()).unwrap().as_bytes().to_vec();
    }
    assert!(matches!(
        participants[0].finalize_authenticated(&r1, &tampered_r2, &pks),
        Err(ThresholdError::InvalidVssShare { participant_id: 2 })
    ));

    // Auditar paquetes de Ronda 2 autenticados con dealer 2 malicioso reporta exactamente la queja contra dealer 2
    let complaints = participants[0]
        .audit_incoming_packages_authenticated(&r1, &tampered_r2, &pks)
        .expect("audit_incoming_packages_authenticated debe ejecutarse");
    assert_eq!(complaints.len(), 1);
    assert_eq!(complaints[0].accused_dealer_id, 2);

    // AUD-M01: Inyectar un paquete falsificado sin firma válida del dealer 2 junto al paquete legítimo
    // NO debe inculpar al dealer honesto ni emitir queja de duplicado/corrupción
    let mut forged_r2 = all_r2.clone();
    let mut forged_pkg = all_r2
        .iter()
        .find(|p| p.from_participant == 2 && p.to_participant == 1)
        .unwrap()
        .clone();
    forged_pkg.encrypted_share[0] ^= 0xaa;
    forged_r2.push(forged_pkg);
    let forged_complaints = participants[0]
        .audit_incoming_packages_authenticated(&r1, &forged_r2, &pks)
        .expect("audit autenticado debe ignorar paquetes falsificados sin firma");
    assert!(forged_complaints.is_empty());

    // Verificar endurecimiento de FeldmanVss::verify_degree_consistency ante id == 0 y duplicados con len == threshold
    let dup_at_threshold = vec![
        (1u32, FieldElement::from_u64(10)),
        (1u32, FieldElement::from_u64(20)),
        (2u32, FieldElement::from_u64(30)),
    ];
    assert!(FeldmanVss::verify_degree_consistency(3, &dup_at_threshold).is_err());

    let zero_id = vec![
        (0u32, FieldElement::from_u64(10)),
        (1u32, FieldElement::from_u64(20)),
        (2u32, FieldElement::from_u64(30)),
    ];
    assert!(FeldmanVss::verify_degree_consistency(3, &zero_id).is_err());
}
