use std::time::Instant;

use rand_core::OsRng;
use rots_crypto_zk::{
    BatchSigProverBackend, BatchSigPublicItem, NativeGoldilocksBackend, XmssKeyPair, XmssSignature,
};

fn build_xmss_batch(
    count: usize,
    tree_height: u8,
) -> (Vec<BatchSigPublicItem>, Vec<XmssSignature>) {
    let mut rng = OsRng;
    let mut kp = XmssKeyPair::generate(tree_height, &mut rng).unwrap();
    let pk = kp.public_key().clone();

    let mut items = Vec::with_capacity(count);
    let mut sigs = Vec::with_capacity(count);
    for i in 0..count {
        let mut msg = [0u8; 32];
        msg[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        msg[31] = 0x5A;
        let sig = kp.sign(&msg).unwrap();
        items.push(BatchSigPublicItem {
            public_key: pk.clone(),
            leaf_index: sig.leaf_index,
            msg_nonce: sig.msg_nonce,
            message_hash: msg,
        });
        sigs.push(sig);
    }
    (items, sigs)
}

#[test]
fn test_native_goldilocks_backend_trait_and_benchmark() {
    let backend = NativeGoldilocksBackend;
    println!("[Benchmark] Backend: {}", backend.backend_name());

    // Benchmark sobre lotes crecientes (64 y 128 firmas XMSS leanSig H=8)
    for &n in &[64usize, 128] {
        let (items, sigs) = build_xmss_batch(n, 8);
        let t_p = Instant::now();
        let proof = backend
            .prove_batch(items.clone(), &sigs)
            .expect("NativeGoldilocksBackend prove");
        let prove_s = t_p.elapsed().as_secs_f64();

        let t_v = Instant::now();
        backend
            .verify_batch(items.clone(), &proof)
            .expect("NativeGoldilocksBackend verify");
        let verify_ms = t_v.elapsed().as_secs_f64() * 1000.0;
        let proof_kb = proof.to_bytes().len() as f64 / 1024.0;
        println!(
            "  [NativeGoldilocks leanSig] {n:>4} firmas XMSS: prove={prove_s:.2} s ({:.1} sigs/s) | verify={verify_ms:.2} ms | proof={proof_kb:.1} KiB",
            n as f64 / prove_s
        );

        // Adversarial: alterar 1 bit en el mensaje debe fallar
        let mut bad = items;
        bad[0].message_hash[0] ^= 1;
        assert!(backend.verify_batch(bad, &proof).is_err());
    }
}

#[cfg(feature = "plonky3-prover")]
#[test]
fn test_plonky3_koalabear_backend_rejected_for_security() {
    use rots_crypto_zk::stark::prover_backend::Plonky3KoalaBearBackend;
    use rots_crypto_zk::stark::{BatchSignatureProof, BATCH_SIG_PROOF_PLONKY3_MAGIC};

    let backend = Plonky3KoalaBearBackend;
    let (items, sigs) = build_xmss_batch(2, 4);
    // AUD5-B01 / R2-A03: prove_batch debe rechazar incondicionalmente Plonky3KoalaBearBackend
    assert!(backend.prove_batch(items, &sigs).is_err());

    // R2-A03: BatchSignatureProof::from_bytes debe rechazar payloads P3KB en deserialización
    let mut p3kb_bytes = Vec::new();
    p3kb_bytes.extend_from_slice(&BATCH_SIG_PROOF_PLONKY3_MAGIC);
    p3kb_bytes.extend_from_slice(&1u32.to_le_bytes());
    p3kb_bytes.extend_from_slice(&16u64.to_le_bytes());
    p3kb_bytes.extend_from_slice(&4u32.to_le_bytes());
    p3kb_bytes.extend_from_slice(&[0u8; 4]);
    assert!(BatchSignatureProof::from_bytes(&p3kb_bytes).is_err());
}
