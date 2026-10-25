//! Generadores ortogonales $G$ y $H$ para Compromisos de Pedersen sobre Ristretto255.

use std::sync::OnceLock;
use bulletproofs::{BulletproofGens, PedersenGens};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use rots_crypto_hash::hash512;

/// Etiqueta de dominio para el generador NUMS (Nothing Up My Sleeve) $H$.
pub const DOMAIN_PEDERSEN_GENERATOR_H: &[u8] = b"ROTS-PEDERSEN-NUMS-GENERATOR-H-V1";

/// Retorna el generador primario $G$ (punto base estándar de Ristretto255) utilizado para los valores numéricos.
#[inline]
pub fn value_generator() -> RistrettoPoint {
    RISTRETTO_BASEPOINT_POINT
}

static H_GENERATOR: OnceLock<RistrettoPoint> = OnceLock::new();

/// Retorna el generador secundario independiente $H$ (NUMS) utilizado para los factores de cegado.
///
/// Se deriva mediante hashing a la curva (hash-to-group), lo que garantiza matemáticamente
/// que nadie conoce el logaritmo discreto $\log_G(H)$, condición indispensable para la
/// propiedad vinculante (*binding*) del compromiso de Pedersen.
/// Se inicializa una sola vez de forma atómica y segura mediante `OnceLock`.
pub fn blinding_generator() -> RistrettoPoint {
    *H_GENERATOR.get_or_init(|| {
        let digest = hash512(DOMAIN_PEDERSEN_GENERATOR_H);
        RistrettoPoint::from_uniform_bytes(digest.as_bytes())
    })
}

/// Retorna los generadores de Pedersen configurados para Bulletproofs utilizando $G$ y $H$ de ROTS.
pub fn bulletproof_pedersen_gens() -> PedersenGens {
    PedersenGens {
        B: value_generator(),
        B_blinding: blinding_generator(),
    }
}

static BP_GENS: OnceLock<BulletproofGens> = OnceLock::new();

/// Retorna una referencia global compartida e inmutable a los generadores precalculados de Bulletproofs
/// para pruebas de hasta 64 bits con capacidad de agregación de hasta 64 salidas simultáneas.
pub fn get_bulletproof_gens() -> &'static BulletproofGens {
    BP_GENS.get_or_init(|| BulletproofGens::new(64, 64))
}
