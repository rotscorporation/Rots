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
