//! Frase semilla de recuperación (Mnemonic) y derivación determinista para billeteras PQC de ROTS.
//!
//! Codifica 256 bits de entropía + 8 bits de checksum BLAKE3-512 en 33 palabras legibles
//! (8 bits por palabra sobre un vocabulario canónico de 256 palabras únicas).

use rand_core::{CryptoRng, RngCore};
use rots_crypto_hash::hash512_with_domain;
use zeroize::Zeroize;

use crate::error::WalletError;

pub const DOMAIN_MNEMONIC_SEED: &[u8] = b"ROTS-MNEMONIC-MASTER-SEED-V1";
pub const DOMAIN_MNEMONIC_ARGON_SALT: &[u8] = b"ROTS-MNEMONIC-ARGON2-SALT-V1";
pub const DOMAIN_MNEMONIC_CHECKSUM: &[u8] = b"ROTS-MNEMONIC-CHECKSUM-V1";

/// Vocabulario canónico de 256 palabras únicas (sin tildes ni ambigüedades) para codificación 8-bit/palabra.
pub const WORDLIST_256: [&str; 256] = [
    "abaco", "abril", "acero", "actor", "agua", "aire", "aldea", "alerta",
    "alma", "alpaca", "altura", "amable", "ambar", "amigo", "ancla", "andar",
    "angel", "anillo", "antena", "apoyo", "arado", "arbol", "arco", "arena",
    "aroma", "arpa", "arte", "asfalto", "astro", "atlas", "atomo", "aulas",
    "aurora", "avena", "avion", "aviso", "ayuda", "azucar", "azul", "bache",
    "bahia", "baile", "balsa", "bambu", "banco", "banda", "barco", "barro",
    "base", "baston", "batalla", "bateria", "bazar", "bebida", "beca", "belen",
    "beso", "bicho", "bien", "bodega", "boina", "bolsa", "bomba", "borde",
    "bosque", "bota", "boton", "bravo", "brazo", "brecha", "brillo", "brisa",
    "broche", "broma", "bronce", "brote", "bruja", "bruma", "bueno", "buey",
    "bufanda", "buho", "bulto", "buque", "burro", "buscar", "buzon", "cabal",
    "cabina", "cabra", "cacao", "cadena", "cafe", "caja", "calma", "calor",
    "calle", "cama", "camino", "campo", "canal", "canela", "canto", "caoba",
    "capa", "capaz", "caracol", "carbon", "carga", "carne", "caro", "carta",
    "casa", "casco", "castor", "cauce", "causa", "caza", "cebada", "cedro",
    "ceja", "celda", "cena", "ceniza", "centro", "cerca", "cerdo", "cereza",
    "cero", "cerro", "cesta", "cetro", "chacal", "chaleco", "chapa", "charco",
    "cheque", "chico", "chile", "chino", "chispa", "chivo", "choza", "ciclo",
    "ciego", "cielo", "cien", "cierto", "cifra", "cima", "cinco", "cinta",
    "circo", "ciruela", "cisne", "cita", "ciudad", "claro", "clase", "clave",
    "clavo", "clima", "club", "cobre", "coche", "codigo", "codo", "cofre",
    "cohete", "colina", "collar", "colmo", "color", "cometa", "comida", "compas",
    "comun", "conde", "conejo", "conga", "coral", "corazon", "corcho", "cordero",
    "corona", "corral", "correo", "corte", "corteza", "cosa", "costa", "costo",
    "craneo", "crater", "crema", "cresta", "cria", "crimen", "crisol", "cristal",
    "cromo", "crono", "cruce", "crudo", "cruel", "cruz", "cuadro", "cuarto",
    "cuatro", "cubo", "cuchara", "cuello", "cuenca", "cuenta", "cuerda", "cuero",
    "cuerpo", "cuervo", "cuesta", "cueva", "cuidar", "culpa", "culto", "cumbre",
    "cuna", "cuota", "cupula", "curva", "dado", "daga", "dama", "danza",
    "dardo", "dato", "deber", "debil", "dedo", "defensa", "dejar", "delta",
    "denso", "diente", "dieta", "diez", "digno", "dilema", "dinero", "diosa",
    "disco", "diseno", "doble", "doce", "doctor", "dogma", "dolar", "dolor",
];

/// Frase semilla de recuperación post-cuántica (33 palabras = 256 bits + 8 bits checksum).
#[derive(Clone, PartialEq, Eq)]
pub struct MnemonicPhrase {
    words: Vec<String>,
}

impl core::fmt::Debug for MnemonicPhrase {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MnemonicPhrase")
            .field("word_count", &self.words.len())
            .field("words", &"[REDACTED]")
            .finish()
    }
}

impl Drop for MnemonicPhrase {
    fn drop(&mut self) {
        for w in &mut self.words {
            w.zeroize();
        }
    }
}

impl MnemonicPhrase {
    /// Genera una nueva frase semilla criptográficamente aleatoria (256 bits de entropía).
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut entropy = [0u8; 32];
        rng.fill_bytes(&mut entropy);
        let phrase = Self::from_entropy(&entropy);
        entropy.zeroize();
        phrase
    }

    /// Construye la frase semilla desde 32 bytes de entropía añadiendo un byte de checksum BLAKE3-512.
    pub fn from_entropy(entropy: &[u8; 32]) -> Self {
        let chk = hash512_with_domain(DOMAIN_MNEMONIC_CHECKSUM, entropy);
        let checksum_byte = chk.as_bytes()[0];
        let mut words = Vec::with_capacity(33);
        for &b in entropy {
            words.push(WORDLIST_256[b as usize].to_string());
        }
        words.push(WORDLIST_256[checksum_byte as usize].to_string());
        Self { words }
    }

    /// Parsea y valida una frase semilla verificando vocabulario y checksum criptográfico.
    pub fn from_phrase(phrase: &str) -> Result<Self, WalletError> {
        let parts: Vec<String> = phrase
            .split_whitespace()
            .map(|w| w.trim().to_ascii_lowercase())
            .filter(|w| !w.is_empty())
            .collect();

        if parts.len() != 33 {
            return Err(WalletError::InvalidMnemonic(format!(
                "Se requieren 33 palabras para entropía de 256 bits + checksum (encontradas {})",
                parts.len()
            )));
        }

        let mut bytes = [0u8; 33];
        for (i, w) in parts.iter().enumerate() {
            let idx = WORDLIST_256.iter().position(|&dict_w| dict_w == w).ok_or_else(|| {
                WalletError::InvalidMnemonic(format!("Palabra desconocida en posición {}: '{}'", i + 1, w))
            })?;
            bytes[i] = idx as u8;
        }

        let mut entropy = [0u8; 32];
        entropy.copy_from_slice(&bytes[0..32]);
        let expected_chk = hash512_with_domain(DOMAIN_MNEMONIC_CHECKSUM, &entropy).as_bytes()[0];
        let actual_chk = bytes[32];
        entropy.zeroize();
        bytes.zeroize();

        if expected_chk != actual_chk {
            return Err(WalletError::InvalidMnemonic(
                "Checksum de frase semilla inválido; verifique el orden o escritura de las palabras".into(),
            ));
        }

        Ok(Self { words: parts })
    }

    /// Devuelve la frase como texto separado por espacios.
    pub fn as_phrase(&self) -> String {
        self.words.join(" ")
    }

    /// Deriva una semilla maestra determinista de 64 bytes para generación de claves PQC (legado sin Argon2id).
    #[deprecated(note = "Usar `to_seed_hardened` (Argon2id 64 MiB) para proteger passphrases humanos contra fuerza bruta offline (AUD5-M06)")]
    pub fn to_seed(&self, passphrase: &str) -> [u8; 64] {
        let mut canonical = self.as_phrase();
        let mut input = Vec::with_capacity(canonical.len() + 1 + passphrase.len());
        input.extend_from_slice(canonical.as_bytes());
        input.push(0x00);
        input.extend_from_slice(passphrase.as_bytes());
        let seed_hash = hash512_with_domain(DOMAIN_MNEMONIC_SEED, &input);
        canonical.zeroize();
        input.zeroize();
        *seed_hash.as_bytes()
    }

    /// Deriva una semilla maestra endurecida con Argon2id (64 MiB, 3 iteraciones)
    /// para proteger passphrases elegidos por humanos frente a ataques offline por fuerza bruta.
    pub fn to_seed_hardened(&self, passphrase: &str) -> Result<[u8; 64], WalletError> {
        let canonical = zeroize::Zeroizing::new(self.as_phrase());
        let mut salt_input = zeroize::Zeroizing::new(Vec::with_capacity(passphrase.len() + 1));
        salt_input.extend_from_slice(passphrase.as_bytes());
        let salt_hash = hash512_with_domain(DOMAIN_MNEMONIC_ARGON_SALT, &salt_input);
        drop(salt_input);

        let mut salt = zeroize::Zeroizing::new([0u8; 32]);
        salt.copy_from_slice(&salt_hash.as_bytes()[..32]);

        let (k1, k2) = crate::kdf::ArgonKdf::derive_keys(&canonical, &salt)?;
        let k1 = zeroize::Zeroizing::new(k1);
        let k2 = zeroize::Zeroizing::new(k2);
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&*k1);
        seed[32..].copy_from_slice(&*k2);
        Ok(seed)
    }
}
