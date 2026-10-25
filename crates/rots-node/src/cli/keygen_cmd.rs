//! Manejador del comando CLI para generación de pares de claves post-cuánticas.

use rots_crypto_hash::hash512;
use rots_crypto_pqc::{
    Falcon1024KeyPair, HybridKeyPair, MlDsa87KeyPair,
};

pub struct KeygenCmd;

impl KeygenCmd {
    pub fn execute(scheme: &str) {
        println!("[Rots] Generador de Identidad Criptográfica Post-Cuántica");
        println!("--------------------------------------------------------------------------------");

        match scheme.to_lowercase().as_str() {
            "falcon" => {
                let kp = Falcon1024KeyPair::generate().expect("Error al generar Falcon-1024");
                let pk_bytes = kp.public_key().as_bytes();
                let address = hash512(pk_bytes);

                println!("  • Algoritmo:          Falcon-1024 / FN-DSA-1024 (NIST Nivel 5)");
                println!("  • Tamaño Clave Pub:   {} bytes", pk_bytes.len());
                println!("  • Dirección Rots:     {}", address);
            }
            "hybrid" => {
                let kp = HybridKeyPair::generate().expect("Error al generar par Híbrido");
                let pk = kp.public_key();
                let pk_bytes = pk.to_bytes();
                let address = hash512(&pk_bytes);

                println!("  • Algoritmo:          Híbrido Dual (ML-DSA-87 + Falcon-1024)");
                println!("  • Tamaño Clave Pub:   {} bytes (2 retículos matemáticos independientes)", pk_bytes.len());
                println!("  • Dirección Rots:     {}", address);
            }
            _ => {
                // Por defecto ML-DSA-87
                let kp = MlDsa87KeyPair::generate().expect("Error al generar ML-DSA-87");
                let pk_bytes = kp.public_key().as_bytes();
                let address = hash512(pk_bytes);

                println!("  • Algoritmo:          ML-DSA-87 / Dilithium-5 (NIST FIPS 204 Nivel 5)");
                println!("  • Tamaño Clave Pub:   {} bytes", pk_bytes.len());
                println!("  • Dirección Rots:     {}", address);
            }
        }

        println!("  • Resistencia:        Inmune a ataques cuánticos (Algoritmo de Shor/Grover)");
        println!("--------------------------------------------------------------------------------");
    }
}
