use std::time::Instant;

use rand_core::OsRng;
use rots_crypto_zk::{
    batch_sig_perms_per_signature, BatchSigAir, BatchSigPublicItem, BatchSignatureProof,
    XmssKeyPair,
};

#[test]
fn test_batch_sig_air_prove_verify_and_adversarial() {
    let mut rng = OsRng;
    let mut kp1 = XmssKeyPair::generate(4, &mut rng).unwrap();
    let mut kp2 = XmssKeyPair::generate(4, &mut rng).unwrap();

    let mut items = Vec::new();
    let mut sigs = Vec::new();

    for i in 0..4u8 {
        let mut msg = [0u8; 32];
        msg[0] = i + 1;
        msg[31] = 0xAA ^ i;
        let (pk, sig) = if i % 2 == 0 {
            let s = kp1.sign(&msg).unwrap();
            (kp1.public_key().clone(), s)
        } else {
            let s = kp2.sign(&msg).unwrap();
            (kp2.public_key().clone(), s)
        };
        assert!(pk.verify(&msg, &sig).is_ok());
        items.push(BatchSigPublicItem {
            public_key: pk,
            leaf_index: sig.leaf_index,
            msg_nonce: sig.msg_nonce,
            message_hash: msg,
        });
        sigs.push(sig);
    }

    assert_eq!(batch_sig_perms_per_signature(12), 229);

    let t_p = Instant::now();
    let proof = BatchSigAir::prove(items.clone(), &sigs).expect("BatchSigAir::prove debe pasar");
    let prove_ms = t_p.elapsed().as_secs_f64() * 1000.0;

    let bytes = proof.to_bytes();
    let decoded = BatchSignatureProof::from_bytes(&bytes).expect("roundtrip serialization");

    let t_v = Instant::now();
    BatchSigAir::verify(items.clone(), &decoded).expect("BatchSigAir::verify debe pasar");
    let verify_ms = t_v.elapsed().as_secs_f64() * 1000.0;

    println!(
        "[BatchSigAir] 4 firmas XMSS (H=4): prove={prove_ms:.1} ms | verify={verify_ms:.2} ms | size={:.1} KB",
        bytes.len() as f64 / 1024.0
    );

    // 1. Alterar 1 bit en el mensaje de una TX del lote debe fallar
    let mut bad_msg_items = items.clone();
    bad_msg_items[2].message_hash[0] ^= 1;
    assert!(BatchSigAir::verify(bad_msg_items, &decoded).is_err());

    // 2. Alterar la clave pública de una TX del lote debe fallar
    let mut bad_pk_items = items.clone();
    bad_pk_items[1].public_key = kp1.public_key().clone();
    assert!(BatchSigAir::verify(bad_pk_items, &decoded).is_err());

    // 3. Alterar leaf_index debe fallar
    let mut bad_leaf_items = items.clone();
    bad_leaf_items[0].leaf_index += 1;
    assert!(BatchSigAir::verify(bad_leaf_items, &decoded).is_err());

    // 4. Alterar msg_nonce debe fallar
    let mut bad_nonce_items = items.clone();
    bad_nonce_items[0].msg_nonce = bad_nonce_items[0].msg_nonce.wrapping_add(1);
    assert!(BatchSigAir::verify(bad_nonce_items, &decoded).is_err());

    // 5. Truncar o agregar un item extra debe fallar
    let mut short_items = items.clone();
    short_items.pop();
    assert!(BatchSigAir::verify(short_items, &decoded).is_err());
}
