//! Pruebas unitarias para las pruebas de rango Zero-Knowledge (Range Proofs).

use bulletproofs::{BulletproofGens, PedersenGens};
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::VartimeMultiscalarMul;
use rand_core::OsRng;
use rots_crypto_zk::error::ZkError;
use rots_crypto_zk::pedersen::PedersenCommitment;
use rots_crypto_zk::range::{BitProof, RangeProof};

#[test]
fn test_bp_gens() {
    let pc_gens = PedersenGens {
        B: rots_crypto_zk::generators::value_generator(),
        B_blinding: rots_crypto_zk::generators::blinding_generator(),
    };
    let bp_gens = BulletproofGens::new(64, 8);
    let mut rng = rand_core::OsRng;
    let r = Scalar::random(&mut rng);
    let mut t1 = merlin::Transcript::new(b"ROTS-RANGE-PROOF-V2");
    let (proof, comm) = bulletproofs::RangeProof::prove_single(
        &bp_gens,
        &pc_gens,
        &mut t1,
        12345,
        &r,
        64,
    ).unwrap();
    assert_eq!(proof.to_bytes().len(), 672);

    let my_comm = PedersenCommitment::commit(12345, &r);
    assert_eq!(comm, my_comm.as_point().compress());

    let mut t2 = merlin::Transcript::new(b"ROTS-RANGE-PROOF-V2");
    assert!(proof.verify_single(&bp_gens, &pc_gens, &mut t2, &comm, 64).is_ok());
}

#[test]
fn test_multiscalar_api_check() {
    let p = RistrettoPoint::default();
    let s = Scalar::ONE;
    let _res = RistrettoPoint::vartime_multiscalar_mul([s], [p]);
}

#[test]
fn test_bit_proof_zero_and_one() {
    let mut rng = OsRng;

    // Probar bit = 0
    let r0 = Scalar::random(&mut rng);
    let c0 = PedersenCommitment::commit(0, &r0);
    let proof0 = BitProof::prove(false, &r0, &c0, &mut rng);
    assert!(proof0.verify(&c0).is_ok());

    // Probar bit = 1
    let r1 = Scalar::random(&mut rng);
    let c1 = PedersenCommitment::commit(1, &r1);
    let proof1 = BitProof::prove(true, &r1, &c1, &mut rng);
    assert!(proof1.verify(&c1).is_ok());

    // Probar valor inválido bit = 2 (debe fallar la verificación disyuntiva)
    let r2 = Scalar::random(&mut rng);
    let c2 = PedersenCommitment::commit(2, &r2);
    let proof_fake = BitProof::prove(false, &r2, &c2, &mut rng);
    assert!(proof_fake.verify(&c2).is_err());
}

#[test]
fn test_range_proof_generation_and_verification_positive_values() {
    let mut rng = OsRng;
    let num_bits = 16; // Rango [0, 65535]

    // Probar valor dentro del rango
    let value = 42u64;
    let blinding = Scalar::random(&mut rng);
    let commitment = PedersenCommitment::commit(value, &blinding);

    let proof = RangeProof::prove(value, &blinding, num_bits, &mut rng).expect("Prueba generada");
    assert!(proof.verify(&commitment).is_ok());

    // Probar límite superior del rango: 2^16 - 1 = 65535
    let max_val = 65535u64;
    let max_blinding = Scalar::random(&mut rng);
    let max_comm = PedersenCommitment::commit(max_val, &max_blinding);

    let max_proof = RangeProof::prove(max_val, &max_blinding, num_bits, &mut rng).expect("Prueba generada");
    assert!(max_proof.verify(&max_comm).is_ok());
}

#[test]
fn test_range_proof_out_of_range_value_rejected() {
    let mut rng = OsRng;
    let num_bits = 8; // Rango [0, 255]

    let out_of_range_val = 256u64;
    let blinding = Scalar::random(&mut rng);

    // Intentar generar prueba para 256 en 8 bits debe fallar en el prover
    let res = RangeProof::prove(out_of_range_val, &blinding, num_bits, &mut rng);
    assert!(matches!(res, Err(ZkError::InvalidRangeProof(_))));
}

#[test]
fn test_range_proof_tampered_commitment_rejected() {
    let mut rng = OsRng;
    let num_bits = 8;

    let value = 10u64;
    let blinding = Scalar::random(&mut rng);
    let real_commitment = PedersenCommitment::commit(value, &blinding);

    let proof = RangeProof::prove(value, &blinding, num_bits, &mut rng).unwrap();
    assert!(proof.verify(&real_commitment).is_ok());

    // Intentar verificar la prueba contra otro compromiso diferente
    let fake_commitment = PedersenCommitment::commit(11, &blinding);
    let verify_res = proof.verify(&fake_commitment);

    assert!(verify_res.is_err());
}

#[test]
fn test_range_proof_batch_verification_success_and_tampered() {
    let mut rng = OsRng;
    let num_bits = 8;

    let val1 = 15u64;
    let r1 = Scalar::random(&mut rng);
    let comm1 = PedersenCommitment::commit(val1, &r1);
    let proof1 = RangeProof::prove(val1, &r1, num_bits, &mut rng).unwrap();

    let val2 = 200u64;
    let r2 = Scalar::random(&mut rng);
    let comm2 = PedersenCommitment::commit(val2, &r2);
    let proof2 = RangeProof::prove(val2, &r2, num_bits, &mut rng).unwrap();

    let val3 = 0u64;
    let r3 = Scalar::random(&mut rng);
    let comm3 = PedersenCommitment::commit(val3, &r3);
    let proof3 = RangeProof::prove(val3, &r3, num_bits, &mut rng).unwrap();

    // 1. Verificación por lotes honesta
    let batch = vec![(&proof1, &comm1), (&proof2, &comm2), (&proof3, &comm3)];
    assert!(RangeProof::batch_verify(&batch).is_ok());

    // 2. Lote vacío
    assert!(RangeProof::batch_verify(&[]).is_ok());

    // 3. Verificación por lotes con un elemento falsificado / alterado
    let fake_comm2 = PedersenCommitment::commit(201, &r2);
    let bad_batch = vec![(&proof1, &comm1), (&proof2, &fake_comm2), (&proof3, &comm3)];
    assert!(RangeProof::batch_verify(&bad_batch).is_err());
}

#[test]
fn test_range_proof_size_and_roundtrip_64_bits() {
    let mut rng = OsRng;
    let value = 12_500_000u64; // 0.125 ROTS
    let blinding = Scalar::random(&mut rng);
    let commitment = PedersenCommitment::commit(value, &blinding);

    let proof = RangeProof::prove(value, &blinding, 64, &mut rng).expect("Prueba Bulletproofs generada");
    assert!(proof.verify(&commitment).is_ok());

    let bytes = proof.to_bytes();
    // 4 bytes para num_bits + 672 bytes de Bulletproof
    assert_eq!(bytes.len(), 676, "El tamaño total de RangeProof debe ser de 676 bytes");

    let deserialized = RangeProof::from_bytes(&bytes).expect("Deserialización exitosa");
    assert_eq!(deserialized, proof);
    assert!(deserialized.verify(&commitment).is_ok());
}
