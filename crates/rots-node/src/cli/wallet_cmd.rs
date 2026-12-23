//! Manejador del comando CLI para billetera soberana cifrada con contraseña.

use std::io::{self, Write};
use std::path::Path;
use rand_core::OsRng;

use rots_wallet::keystore::KeystoreFile;
use rots_wallet::mnemonic::MnemonicPhrase;
use rots_wallet::scheme::PqcScheme;
use rots_wallet::storage::WalletStore;

pub struct WalletCmd;

impl WalletCmd {
    pub fn execute(action: &str, path_str: &str, scheme_str: &str, password_opt: Option<String>) {
        let path = Path::new(path_str);

        match action.to_lowercase().as_str() {
            "create" => {
                Self::create_wallet(path, scheme_str, password_opt);
            }
            "restore" => {
                Self::restore_wallet(path, scheme_str, password_opt);
            }
            "show" => {
                Self::show_wallet(path, password_opt);
            }
            "export" => {
                Self::export_wallet(path, password_opt);
            }
            _ => {
                println!("Acción de billetera no reconocida: {}", action);
                println!("Uso: rots-node wallet <create|restore|show|export> [RUTA] [ESQUEMA] [PASSWORD]");
                println!("Esquemas soportados:");
                println!("  • hybrid : Bóveda / Máxima redundancia (ML-DSA-87 + Falcon-1024)");
                println!("  • falcon : Pagos rápidos sin estado (~3 KB/TX, 100 % NIST Nivel 5)");
                println!("  • xmss   : Pagos agregables por STARK (~247 B/TX en bloque)");
                println!("  • mldsa  : ML-DSA-87 puro (FIPS 204)");
            }
        }
    }

    fn create_wallet(path: &Path, scheme_str: &str, password_opt: Option<String>) {
        println!("[Rots] Creación de Billetera Cifrada con Argon2id");
        println!("--------------------------------------------------------------------------------");

        if WalletStore::exists(path) {
            println!("Error: Ya existe un archivo de billetera en: {}", path.display());
            println!("Por seguridad, no se sobreescribirá. Elige otra ruta o elimina el archivo existente.");
            return;
        }

        let password = zeroize::Zeroizing::new(match password_opt {
            Some(p) => p,
            None => Self::prompt_password("Ingresa la contraseña para proteger tu billetera: "),
        });

        if password.trim().len() < 4 {
            println!("Error: La contraseña debe tener al menos 4 caracteres.");
            return;
        }

        let scheme = Self::parse_scheme(scheme_str);

        println!("\n>> Generando identidad matemática post-cuántica determinista...");
        let mut rng = OsRng;
        let mnemonic = MnemonicPhrase::generate(&mut rng);
        let (keystore, _unlocked) = match scheme {
            PqcScheme::Xmss => KeystoreFile::restore_xmss_from_mnemonic(&mnemonic, "", &password, 0, &mut rng),
            _ => KeystoreFile::create_from_mnemonic(scheme, &mnemonic, "", &password, &mut rng),
        }
        .unwrap_or_else(|e| {
            println!("Error al crear billetera: {}", e);
            std::process::exit(1);
        });

        if let Err(e) = WalletStore::save(path, &keystore) {
            println!("Error al guardar la billetera en disco: {}", e);
            return;
        }

        println!("¡Billetera creada y cifrada con éxito!");
        println!("--------------------------------------------------------------------------------");
        println!("  • Dirección Pública Rots: {}", keystore.address());
        println!("  • Algoritmo de Firma:     {}", scheme.name());
        println!("  • Archivo Keystore:       {}", path.display());
        println!("  • Cifrado Local:          Argon2id (64 MiB RAM, 3 iter) + BLAKE3-XOF Keyed MAC");
        println!("--------------------------------------------------------------------------------");
        println!("FRASE SEMILLA DE RECUPERACIÓN (33 PALABRAS — ANÓTALA EN PAPEL):");
        let phrase = zeroize::Zeroizing::new(mnemonic.as_phrase());
        println!("  {}", &*phrase);
        println!("--------------------------------------------------------------------------------");
        println!("IMPORTANTE:");
        println!("Con estas 33 palabras puedes restaurar tu dirección y claves en cualquier equipo");
        println!("usando: rots-node wallet restore {} {} <PASSWORD>", path.display(), scheme_str);
        println!("--------------------------------------------------------------------------------");
    }

    fn restore_wallet(path: &Path, scheme_str: &str, password_opt: Option<String>) {
        println!("[Rots] Restauración de Billetera desde Frase Semilla (33 palabras)");
        println!("--------------------------------------------------------------------------------");

        if WalletStore::exists(path) {
            println!("Error: Ya existe un archivo de billetera en: {}", path.display());
            return;
        }

        let phrase_input = zeroize::Zeroizing::new(Self::prompt_password("Ingresa las 33 palabras de recuperación separadas por espacios: "));
        let mnemonic = match MnemonicPhrase::from_phrase(&phrase_input) {
            Ok(m) => m,
            Err(e) => {
                println!("Error en frase semilla: {}", e);
                return;
            }
        };

        let password = zeroize::Zeroizing::new(match password_opt {
            Some(p) => p,
            None => Self::prompt_password("Ingresa la nueva contraseña local para cifrar la billetera: "),
        });

        if password.trim().len() < 4 {
            println!("Error: La contraseña debe tener al menos 4 caracteres.");
            return;
        }

        let scheme = Self::parse_scheme(scheme_str);

        let mut rng = OsRng;
        // AUD7-B09: Soportar restauración explícita de XMSS solicitando el índice inicial seguro (anti-reutilización WOTS+).
        let (keystore, _unlocked) = match scheme {
            PqcScheme::Xmss => {
                print!("Ingresa el índice XMSS inicial seguro (mayor al último usado, ej. 0 si es nueva): ");
                let _ = io::stdout().flush();
                let mut idx_str = String::new();
                let _ = io::stdin().read_line(&mut idx_str);
                let start_index: u32 = match idx_str.trim().parse() {
                    Ok(v) => v,
                    Err(_) => {
                        println!("Error: Índice XMSS inicial inválido (debe ser un entero u32).");
                        return;
                    }
                };
                match KeystoreFile::restore_xmss_from_mnemonic(
                    &mnemonic,
                    "",
                    &password,
                    start_index,
                    &mut rng,
                ) {
                    Ok(res) => res,
                    Err(e) => {
                        println!("Error al restaurar billetera XMSS: {}", e);
                        return;
                    }
                }
            }
            _ => match KeystoreFile::create_from_mnemonic(scheme, &mnemonic, "", &password, &mut rng)
            {
                Ok(res) => res,
                Err(e) => {
                    println!("Error al restaurar billetera: {}", e);
                    return;
                }
            },
        };

        if let Err(e) = WalletStore::save(path, &keystore) {
            println!("Error al guardar billetera restaurada: {}", e);
            return;
        }

        println!("¡Billetera restaurada con éxito!");
        println!("  • Dirección Pública Rots: {}", keystore.address());
        println!("  • Algoritmo de Firma:     {}", scheme.name());
        println!("  • Archivo Keystore:       {}", path.display());
        println!("--------------------------------------------------------------------------------");
    }

    fn show_wallet(path: &Path, password_opt: Option<String>) {
        println!("[Rots] Billetera");
        println!("--------------------------------------------------------------------------------");

        let keystore = match WalletStore::load(path) {
            Ok(k) => k,
            Err(e) => {
                println!("Error al leer el archivo de billetera: {}", e);
                return;
            }
        };

        println!("  • Archivo Keystore:       {}", path.display());
        println!("  • Dirección Pública Rots: {}", keystore.address());
        println!("  • Algoritmo de Firma:     {}", keystore.scheme().name());
        println!("  • Tamaño Clave Pública:   {} bytes", keystore.public_key().len());
        println!("  • Timestamp de Creación:  {}", keystore.created_at());
        println!("--------------------------------------------------------------------------------");

        // Si se provee contraseña o se solicita, verificar integridad del descifrado
        let password = zeroize::Zeroizing::new(match password_opt {
            Some(p) => p,
            None => Self::prompt_password("Ingresa tu contraseña para verificar la clave privada: "),
        });

        match keystore.unlock(&password) {
            Ok(_) => {
                println!("  • Estado de Contraseña:   [OK] Contraseña correcta. Integridad verificada.");
                println!("  • Acceso a Clave Privada: AUTORIZADO (Lista para firmar transacciones)");
            }
            Err(_) => {
                println!("  • Estado de Contraseña:   [ERROR] Contraseña incorrecta. Acceso denegado.");
            }
        }
        println!("--------------------------------------------------------------------------------");
    }

    fn export_wallet(path: &Path, password_opt: Option<String>) {
        println!("[Rots] Exportación de Clave Privada Post-Cuántica");
        println!("--------------------------------------------------------------------------------");

        let keystore = match WalletStore::load(path) {
            Ok(k) => k,
            Err(e) => {
                println!("Error al leer el archivo de billetera: {}", e);
                return;
            }
        };

        let password = zeroize::Zeroizing::new(match password_opt {
            Some(p) => p,
            None => Self::prompt_password("Ingresa tu contraseña para autorizar la exportación: "),
        });

        match keystore.unlock(&password) {
            Ok(unlocked) => {
                let sk_hex = zeroize::Zeroizing::new(hex_encode(unlocked.secret_key_bytes()));
                println!("ADVERTENCIA EXTREMA: NUNCA compartas esta clave privada con nadie.");
                println!("Cualquiera con esta clave puede transferir y gastar todos tus fondos.");
                println!("--------------------------------------------------------------------------------");
                println!("  • Dirección Pública: {}", unlocked.address());
                println!("  • Clave Privada Hex ({} bytes):", unlocked.secret_key_bytes().len());
                println!("{}", *sk_hex);
            }
            Err(_) => {
                println!("Error: Contraseña incorrecta. Operación de exportación cancelada.");
            }
        }
        println!("--------------------------------------------------------------------------------");
    }

    fn parse_scheme(scheme_str: &str) -> PqcScheme {
        match scheme_str.trim().to_lowercase().as_str() {
            "falcon" | "falcon1024" | "falcon-1024" => PqcScheme::Falcon1024,
            "xmss" | "leansig" | "poseidon2-xmss" => PqcScheme::Xmss,
            "mldsa" | "mldsa87" | "ml-dsa-87" => PqcScheme::MlDsa87,
            _ => PqcScheme::Hybrid,
        }
    }

    fn prompt_password(prompt: &str) -> String {
        print!("{}", prompt);
        let _ = io::stdout().flush();
        let mut input = zeroize::Zeroizing::new(String::new());
        let _ = io::stdin().read_line(&mut input);
        let trimmed_len = input.trim_end_matches(&['\r', '\n'][..]).len();
        input.truncate(trimmed_len);
        input.trim().to_string()
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}
