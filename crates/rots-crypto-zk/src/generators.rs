//! Generadores ortogonales $G$, $H$ y adaptadores de escalares para Compromisos de Pedersen sobre Ristretto255.

use std::sync::OnceLock;
use bulletproofs::{BulletproofGens, PedersenGens};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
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

static G_HIGH_GENERATOR: OnceLock<RistrettoPoint> = OnceLock::new();

/// Generador de orden superior $G_{hi} = 2^{64} \cdot G$ adaptado para descomposiciones de rangos de 128 bits.
pub fn value_generator_high() -> RistrettoPoint {
    *G_HIGH_GENERATOR.get_or_init(|| {
        let two_64 = Scalar::from(u64::MAX) + Scalar::ONE;
        two_64 * value_generator()
    })
}

/// Convierte de forma determinista y canónica un entero `u128` a un escalar de Ristretto255 sin pérdida de precisión.
/// Dado que $2^{128} < \text{orden}(Ristretto255) \approx 2^{252}$, no se produce reducción modular ni colisiones.
#[inline]
pub fn scalar_from_u128(value: u128) -> Scalar {
    let mut bytes = [0u8; 32];
    bytes[0..16].copy_from_slice(&value.to_le_bytes());
    Scalar::from_bytes_mod_order(bytes)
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
