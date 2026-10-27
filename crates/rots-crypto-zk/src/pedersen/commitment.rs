//! Implementación de Compromisos de Pedersen homomórficos sobre Ristretto255.

use std::iter::Sum;
use std::ops::{Add, AddAssign, Sub, SubAssign};

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;

use crate::error::ZkError;
use crate::generators::{blinding_generator, value_generator};

/// Compromiso de Pedersen $C = v \cdot G + r \cdot H$.
///
/// Propiedades matemáticas:
/// - **Ocultamiento Perfecto (Perfect Hiding):** La distribución de $C$ es uniforme e independiente de $v$.
/// - **Vinculación Computacional (Computational Binding):** Suponiendo la dureza del logaritmo discreto,
///   es imposible abrir el compromiso a un valor $v' \neq v$.
/// - **Homomorfismo Aditivo:** $C(v_1, r_1) + C(v_2, r_2) = C(v_1 + v_2, r_1 + r_2)$.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PedersenCommitment {
    point: RistrettoPoint,
}

/// Rasgo que permite aceptar tanto u128 nativo como u64 y enteros literales en compromisos de Pedersen.
pub trait IntoAmount128: Copy {
    fn to_u128(self) -> u128;
}

impl IntoAmount128 for u128 {
    #[inline]
    fn to_u128(self) -> u128 {
        self
    }
}

impl IntoAmount128 for u64 {
    #[inline]
    fn to_u128(self) -> u128 {
        self as u128
    }
}

impl IntoAmount128 for u32 {
    #[inline]
    fn to_u128(self) -> u128 {
        self as u128
    }
}

impl IntoAmount128 for usize {
    #[inline]
    fn to_u128(self) -> u128 {
        self as u128
    }
}

impl IntoAmount128 for i32 {
    #[inline]
    fn to_u128(self) -> u128 {
        self as u128
    }
}

impl PedersenCommitment {
    /// Crea un nuevo compromiso de Pedersen a partir de un valor numérico (u128, u64 o literal) y un factor de cegado $r$:
    ///
    /// \[
    /// C = v \cdot G + r \cdot H
    /// \]
    pub fn commit<V: IntoAmount128>(value: V, blinding: &Scalar) -> Self {
        let val_128 = value.to_u128();
        let g = value_generator();
        let h = blinding_generator();
        let v_scalar = crate::generators::scalar_from_u128(val_128);

        let point = v_scalar * g + blinding * h;
        Self { point }
    }

    /// Crea un compromiso sin cegado para valores públicos (como comisiones de red o montos explícitos):
    ///
    /// \[
    /// C = v \cdot G
    /// \]
    pub fn commit_public<V: IntoAmount128>(value: V) -> Self {
        let val_128 = value.to_u128();
        let g = value_generator();
        let v_scalar = crate::generators::scalar_from_u128(val_128);
        Self {
            point: v_scalar * g,
        }
    }

    /// Crea un compromiso de valor cero con factor de cegado puro:
    ///
    /// \[
    /// C = r \cdot H
    /// \]
    pub fn commit_zero(blinding: &Scalar) -> Self {
        let h = blinding_generator();
        Self { point: blinding * h }
    }

    /// Envuelve un punto de curva arbitrario como compromiso de Pedersen.
    pub fn from_point(point: RistrettoPoint) -> Self {
        Self { point }
    }

    /// Retorna una referencia al punto de la curva subyacente.
    pub fn as_point(&self) -> &RistrettoPoint {
        &self.point
    }

    /// Serializa el compromiso a 32 bytes comprimidos.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.point.compress().to_bytes()
    }

    /// Deserializa un compromiso de Pedersen a partir de 32 bytes comprimidos.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        if bytes.len() != 32 {
            return Err(ZkError::Serialization(
                "Longitud de compromiso de Pedersen debe ser 32 bytes".into(),
            ));
        }

        let mut arr = [0u8; 32];
        arr.copy_from_slice(bytes);
        let compressed = CompressedRistretto(arr);

        let point = compressed
            .decompress()
            .ok_or(ZkError::InvalidCurvePoint)?;

        Ok(Self { point })
    }
}

impl Add for PedersenCommitment {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        Self {
            point: self.point + rhs.point,
        }
    }
}

impl Sub for PedersenCommitment {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        Self {
            point: self.point - rhs.point,
        }
    }
}

impl AddAssign for PedersenCommitment {
    fn add_assign(&mut self, rhs: Self) {
        self.point += rhs.point;
    }
}

impl SubAssign for PedersenCommitment {
    fn sub_assign(&mut self, rhs: Self) {
        self.point -= rhs.point;
    }
}

impl Sum for PedersenCommitment {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(
            Self {
                point: RistrettoPoint::default(),
            },
            |a, b| a + b,
        )
    }
}
