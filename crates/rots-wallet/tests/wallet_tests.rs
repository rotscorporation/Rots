//! Pruebas unitarias e integración para el subsistema de billetera soberana y keystore cifrado.

use rand_core::OsRng;
use tempfile::tempdir;

use rots_wallet::error::WalletError;
use rots_wallet::kdf::ArgonKdf;
use rots_wallet::keystore::KeystoreFile;
use rots_wallet::scheme::PqcScheme;
use rots_wallet::storage::WalletStore;

#[test]
fn test_argon2id_kdf_determinism_and_sensitivity() {
    let password = "MiClaveSegura2026!";
    let salt = [42u8; 32];

    let (cipher1, mac1) = ArgonKdf::derive_keys(password, &salt).unwrap();
    let (cipher2, mac2) = ArgonKdf::derive_keys(password, &salt).unwrap();

    // Mismo password + misma sal => Mismas claves
    assert_eq!(cipher1, cipher2);
    assert_eq!(mac1, mac2);

    // Distinto password => Claves completamente distintas
    let (cipher3, _) = ArgonKdf::derive_keys("OtroPasswordDistinto", &salt).unwrap();
    assert_ne!(cipher1, cipher3);
}

#[test]
fn test_wallet_create_unlock_and_signing_mldsa() {
    let mut rng = OsRng;
    let password = "SuperPasswordAllianz2026!";

    let (keystore, unlocked) =
        KeystoreFile::create(PqcScheme::MlDsa87, password, &mut rng).expect("Creación exitosa");

    assert_eq!(keystore.scheme(), PqcScheme::MlDsa87);
    assert_eq!(keystore.address(), unlocked.address());

    // Desbloquear con la contraseña correcta
    let unlocked2 = keystore.unlock(password).expect("Desbloqueo correcto");
    assert_eq!(unlocked.address(), unlocked2.address());

    // Desbloquear con contraseña incorrecta debe fallar estrictamente
    let fail_unlock = keystore.unlock("ContraseñaEquivocada");
    assert!(matches!(fail_unlock, Err(WalletError::InvalidPassword)));

    // Firmar mensaje y verificar validez
    let message = b"PAGO DE 100 MONEDAS ROTS A ALLIANZ";
    let signature = unlocked2.sign_message(message).expect("Firma exitosa");
    assert!(unlocked2.verify_signature(message, &signature));
}

#[test]
fn test_wallet_hybrid_scheme_signing_and_verification() {
    let mut rng = OsRng;
    let password = "PasswordHibridoSeguro";

    let (keystore, _unlocked) =
        KeystoreFile::create(PqcScheme::Hybrid, password, &mut rng).expect("Creación híbrida");

    assert_eq!(keystore.scheme(), PqcScheme::Hybrid);

    let unlocked_copy = keystore.unlock(password).expect("Desbloqueo exitoso");
    let tx_sighash = b"ROTS_TX_CONFIDENTIAL_SIGHASH_0123456789";

    let signature = unlocked_copy.sign_message(tx_sighash).expect("Firma híbrida exitosa");
    assert!(unlocked_copy.verify_signature(tx_sighash, &signature));

    // Verificar que un mensaje manipulado falle la verificación
    assert!(!unlocked_copy.verify_signature(b"SIGHASH_ADULTERADO", &signature));
}

#[test]
fn test_wallet_falcon1024_create_unlock_sign_and_verify() {
    let mut rng = OsRng;
    let password = "FalconPasswordSeguro2026!";

    let (keystore, unlocked) =
        KeystoreFile::create(PqcScheme::Falcon1024, password, &mut rng).expect("Creación Falcon-1024");

    assert_eq!(keystore.scheme(), PqcScheme::Falcon1024);
    assert_eq!(keystore.address(), unlocked.address());

    // La clave privada Falcon-1024 tiene un tamaño sustancial (~1281 bytes), significativamente mayor a 32 bytes
    assert!(unlocked.secret_key_bytes().len() > 1000);

    // Desbloquear con la contraseña correcta
    let unlocked2 = keystore.unlock(password).expect("Desbloqueo correcto");
    assert_eq!(unlocked.address(), unlocked2.address());
    assert_eq!(unlocked.secret_key_bytes(), unlocked2.secret_key_bytes());

    // Firmar mensaje y verificar autenticidad con Falcon-1024
    let message = b"TRANSACCION DE PRUEBA FALCON-1024 CON KEYSTREAM VARIABLE BLAKE3-XOF";
    let signature = unlocked2.sign_message(message).expect("Firma Falcon-1024 exitosa");
    assert!(unlocked2.verify_signature(message, &signature));
    assert!(!unlocked2.verify_signature(b"MENSAJE_ALTERADO", &signature));
}

#[test]
fn test_wallet_disk_persistence_atomic_and_tamper_detection() {
    let mut rng = OsRng;
    let dir = tempdir().unwrap();
    let wallet_path = dir.path().join("wallet_allianz.rots");

    let password = "ClaveDePruebaPersistencia";
    let (keystore, original_unlocked) =
        KeystoreFile::create(PqcScheme::Falcon1024, password, &mut rng).unwrap();

    // Guardar en disco de forma atómica
    WalletStore::save(&wallet_path, &keystore).expect("Guardado exitoso");
    assert!(WalletStore::exists(&wallet_path));

    // Cargar desde disco
    let loaded_keystore = WalletStore::load(&wallet_path).expect("Carga exitosa");
    assert_eq!(keystore.address(), loaded_keystore.address());

    let unlocked_loaded = loaded_keystore.unlock(password).expect("Desbloqueo de disco");
    assert_eq!(original_unlocked.address(), unlocked_loaded.address());

    // Intento con contraseña incorrecta en keystore íntegro
    let bad_pwd_res = loaded_keystore.unlock("ClaveIncorrecta");
    assert!(matches!(bad_pwd_res, Err(WalletError::InvalidPassword)));

    // Corromper el archivo en disco (simular adulteración de bits o fallo de escritura)
    let mut file_bytes = std::fs::read(&wallet_path).unwrap();
    let last_idx = file_bytes.len() - 1;
    file_bytes[last_idx] ^= 0xFF; // Invertir bits del archivo
    std::fs::write(&wallet_path, &file_bytes).unwrap();

    // Debe ser detectado inmediatamente por la verificación de checksum BLAKE3-512 al cargar
    let tampered_load = WalletStore::load(&wallet_path);
    assert!(
        matches!(tampered_load, Err(WalletError::CorruptedKeystore(_))),
        "La corrupción del archivo debe ser detectada inmediatamente por el checksum en disco"
    );
}

#[test]
fn test_keystore_v2_authenticates_header_metadata() {
    let mut rng = OsRng;
    let password = "HeaderAuthPassword2026!";
    let (keystore, _) = KeystoreFile::create(PqcScheme::MlDsa87, password, &mut rng).unwrap();
    let mut raw = keystore.to_bytes();

    // Alterar el campo `created_at` (bytes 9..17) sin tocar el ciphertext ni el tag
    raw[9] ^= 0x01;
    let tampered = KeystoreFile::from_bytes(&raw).expect("Deserialización binaria válida");
    assert!(
        matches!(tampered.unlock(password), Err(WalletError::InvalidPassword)),
        "Alterar metadatos de cabecera (created_at) debe invalidar el MAC V2"
    );
}


#[test]
fn test_aud4_c01_xmss_forbids_stateless_sign_and_persists_write_ahead() {
    use rand_core::OsRng;
    use rots_wallet::{KeystoreFile, PqcScheme, WalletStore};

    let dir = std::env::temp_dir().join(format!(
        "rots_aud4_c01_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("xmss_wallet.json");

    let mut rng = OsRng;
    let (mut ks, mut unlocked) = KeystoreFile::create(PqcScheme::Xmss, "pass123", &mut rng).unwrap();
    WalletStore::save(&path, &ks).unwrap();

    // 1. sign_message(&self) DEBE ser rechazado para XMSS (prohibido reutilizar hoja WOTS+)
    assert!(unlocked.sign_message(b"msg_forbid").is_err());

    // 2. sign_xmss_persisted persiste next_index + 1 ANTES de emitir la firma
    let mut sk_at_idx_1: Vec<u8> = Vec::new();
    let sig1 = unlocked
        .sign_xmss_persisted(b"msg_1", |new_sk| {
            sk_at_idx_1 = new_sk.to_vec();
            ks.update_secret_key_and_save(&path, new_sk, "pass123")
        })
        .unwrap();
    let mut sk_at_idx_2: Vec<u8> = Vec::new();
    let sig2 = unlocked
        .sign_xmss_persisted(b"msg_2", |new_sk| {
            sk_at_idx_2 = new_sk.to_vec();
            ks.update_secret_key_and_save(&path, new_sk, "pass123")
        })
        .unwrap();
    assert!(unlocked.verify_signature(b"msg_1", &sig1));
    assert!(unlocked.verify_signature(b"msg_2", &sig2));
    assert_ne!(sig1, sig2);

    // 3. Recargar desde disco debe arrancar en next_index = 2 (jamás reutiliza hojas 0 o 1)
    let mut reloaded_ks = WalletStore::load(&path).unwrap();
    let mut reloaded = reloaded_ks.unlock("pass123").unwrap();
    let sig3 = reloaded
        .sign_xmss_persisted(b"msg_3", |new_sk| {
            reloaded_ks.update_secret_key_and_save(&path, new_sk, "pass123")
        })
        .unwrap();
    assert!(reloaded.verify_signature(b"msg_3", &sig3));

    // AUD5-M05: update_secret_key con contraseña errónea debe rechazarse sin corromper el keystore
    let mut ks_copy = reloaded_ks.clone();
    assert!(ks_copy.update_secret_key(&[0u8; 32], "wrong-pass", &mut rng).is_err());
    assert!(ks_copy.unlock("pass123").is_ok());

    // AUD7-B03: update_secret_key debe rechazar rollback de next_index (1 < 2) y alteración de semilla
    assert!(
        ks_copy.update_secret_key(&sk_at_idx_1, "pass123", &mut rng).is_err(),
        "AUD7-B03: rollback de next_index XMSS debe rechazarse"
    );
    let mut tampered_seed_sk = sk_at_idx_2.clone();
    tampered_seed_sk[0] ^= 0x01;
    assert!(
        ks_copy.update_secret_key(&tampered_seed_sk, "pass123", &mut rng).is_err(),
        "AUD7-B03: alteración de master_seed XMSS debe rechazarse"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_aud9_a09_xmss_wallet_sighash_64b_matches_32b_verifier_convention() {
    let mut rng = rand_core::OsRng;
    let dir = std::env::temp_dir().join(format!(
        "rots_aud9_a09_xmss_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("xmss_a09.json");

    let (mut ks, mut unlocked) =
        KeystoreFile::create(PqcScheme::Xmss, "pass123", &mut rng).unwrap();
    WalletStore::save(&path, &ks).unwrap();

    // Simular sighash de 64 bytes (Hash512)
    let sighash_64 = rots_crypto_hash::hash512(b"tx_sighash_aud9_a09");
    let sig_bytes = unlocked
        .sign_xmss_persisted(sighash_64.as_bytes(), |new_sk| {
            ks.update_secret_key_and_save(&path, new_sk, "pass123")
        })
        .unwrap();

    // 1. UnlockedWallet::verify_signature acepta tanto 64B como el prefijo de 32B
    assert!(unlocked.verify_signature(sighash_64.as_bytes(), &sig_bytes));
    assert!(unlocked.verify_signature(&sighash_64.as_bytes()[..32], &sig_bytes));

    // 2. XmssPublicKey::verify sobre &sighash[..32] (exactamente lo que ejecuta TxVerifier::verify_pqc_signature) debe aprobar
    let pk = rots_crypto_zk::xmss::XmssPublicKey::from_bytes(unlocked.public_key()).unwrap();
    let sig = rots_crypto_zk::xmss::XmssSignature::from_bytes(&sig_bytes).unwrap();
    assert!(
        pk.verify(&sighash_64.as_bytes()[..32], &sig).is_ok(),
        "AUD9-A09: La firma XMSS producida por UnlockedWallet sobre sighash de 64B debe verificar en TxVerifier (32B)"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
