use rand_core::OsRng;
use rots_wallet::{KeystoreFile, MnemonicPhrase, PqcScheme};

#[test]
fn test_mnemonic_roundtrip_and_checksum() {
    let m = MnemonicPhrase::generate(&mut OsRng);
    let phrase_str = m.as_phrase();
    let parsed = MnemonicPhrase::from_phrase(&phrase_str).expect("Frase válida");
    assert_eq!(m, parsed);

    // Alterar última palabra (checksum) debe fallar
    let mut words: Vec<&str> = phrase_str.split_whitespace().collect();
    words[32] = if words[32] == "abaco" { "abril" } else { "abaco" };
    let bad = words.join(" ");
    assert!(MnemonicPhrase::from_phrase(&bad).is_err());
}

#[test]
fn test_deterministic_restore_all_pqc_schemes() {
    let m = MnemonicPhrase::generate(&mut OsRng);
    for scheme in [PqcScheme::MlDsa87, PqcScheme::Falcon1024, PqcScheme::Hybrid] {
        let (_ks1, w1) =
            KeystoreFile::create_from_mnemonic(scheme, &m, "passphrase", "pw1", &mut OsRng)
                .expect("Creación 1");
        let (_ks2, w2) =
            KeystoreFile::create_from_mnemonic(scheme, &m, "passphrase", "pw2", &mut OsRng)
                .expect("Creación 2");

        assert_eq!(w1.address(), w2.address());
        assert_eq!(w1.public_key(), w2.public_key());
        assert_eq!(w1.secret_key_bytes(), w2.secret_key_bytes());
    }
}
