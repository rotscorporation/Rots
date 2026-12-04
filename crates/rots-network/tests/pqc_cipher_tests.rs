use rots_network::transport::cipher::{kem_decaps, kem_encaps, kem_keygen, SessionCipher};

#[test]
fn test_pqc_mlkem_session_cipher_roundtrip() {
    let (ek, dk) = kem_keygen().expect("keygen");
    let (ct, ss_resp) = kem_encaps(&ek).expect("encaps");
    let ss_init = kem_decaps(&dk, &ct).expect("decaps");
    assert_eq!(ss_resp, ss_init);

    let (mut init_tx, mut init_rx) = SessionCipher::from_shared_secret(&ss_init, true).split();
    let (mut resp_tx, mut resp_rx) = SessionCipher::from_shared_secret(&ss_resp, false).split();

    let msg = b"Bloque BFT confidencial ROTS";
    let sealed = init_tx.seal(0x11, msg).expect("seal");
    let opened = resp_rx.open(0x11, &sealed).expect("open");
    assert_eq!(opened, msg);

    let reply = b"Voto BFT autenticado";
    let sealed_r = resp_tx.seal(0x12, reply).expect("seal reply");
    let opened_r = init_rx.open(0x12, &sealed_r).expect("open reply");
    assert_eq!(opened_r, reply);

    // Corrupción de un bit en ciphertext debe fallar MAC
    let mut tampered = init_tx.seal(0x10, b"test").expect("seal tampered");
    tampered[0] ^= 0x01;
    assert!(resp_rx.open(0x10, &tampered).is_err());
}
