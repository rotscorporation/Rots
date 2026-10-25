//! Identificación y dispatch formal de esquemas criptográficos post-cuánticos por byte de tipo.

use crate::error::PqcError;
use crate::falcon::Falcon1024PublicKey;
use crate::hybrid::HybridPublicKey;
use crate::mldsa::MlDsa87PublicKey;
use crate::traits::PqcPublicKey;

/// Identificador de tipo de 1 byte para dispatch seguro de esquemas criptográficos post-cuánticos.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum PqcScheme {
    /// NIST FIPS 204: ML-DSA-87 (Dilithium-5).
    MlDsa87 = 1,
    /// NIST FIPS 206: Falcon-1024 (FN-DSA).
    Falcon1024 = 2,
    /// Esquema dual que combina ML-DSA-87 y Falcon-1024 para máxima seguridad militar.
    Hybrid = 3,
}

impl PqcScheme {
    /// Nombre legible del esquema.
    pub fn name(&self) -> &'static str {
        match self {
            Self::MlDsa87 => "ML-DSA-87 (FIPS 204)",
            Self::Falcon1024 => "Falcon-1024 (FIPS 206)",
            Self::Hybrid => "Híbrido Dual (ML-DSA-87 + Falcon-1024)",
        }
    }

    /// Identificador numérico de 1 byte (type tag).
    #[inline]
    pub fn as_u8(&self) -> u8 {
        *self as u8
    }

    /// Obtiene el esquema correspondiente a partir de un byte de tipo tag.
    pub fn from_tag(tag: u8) -> Result<Self, PqcError> {
        match tag {
            1 => Ok(Self::MlDsa87),
            2 => Ok(Self::Falcon1024),
            3 => Ok(Self::Hybrid),
            other => Err(PqcError::DeserializationError(format!(
                "Esquema criptográfico PQC no reconocido (tag: 0x{other:02X})"
            ))),
        }
    }

    /// Detecta el esquema PQC inspeccionando prioritariamente el prefijo de tipo de la clave pública,
    /// o como respaldo retrocompatible a partir de la longitud exacta.
    pub fn detect_from_public_key(public_key: &[u8]) -> Result<Self, PqcError> {
        if public_key.is_empty() {
            return Err(PqcError::InvalidPublicKeyLength {
                expected: 1,
                found: 0,
            });
        }

        // 1. Verificación primaria por Type Tag explícito
        if public_key.len() == MlDsa87PublicKey::TAGGED_BYTE_SIZE && public_key[0] == MlDsa87PublicKey::TYPE_TAG {
            return Ok(Self::MlDsa87);
        }
        if public_key.len() == Falcon1024PublicKey::TAGGED_BYTE_SIZE && public_key[0] == Falcon1024PublicKey::TYPE_TAG {
            return Ok(Self::Falcon1024);
        }
        if public_key.len() == HybridPublicKey::TAGGED_BYTE_SIZE && public_key[0] == HybridPublicKey::TYPE_TAG {
            return Ok(Self::Hybrid);
        }

        // Si el primer byte es un tag reconocido pero la longitud no coincide con ninguna clave etiquetada
        if let Ok(scheme) = Self::from_tag(public_key[0]) {
            let expected_tagged = match scheme {
                Self::MlDsa87 => MlDsa87PublicKey::TAGGED_BYTE_SIZE,
                Self::Falcon1024 => Falcon1024PublicKey::TAGGED_BYTE_SIZE,
                Self::Hybrid => HybridPublicKey::TAGGED_BYTE_SIZE,
            };
            if public_key.len() == expected_tagged {
                return Ok(scheme);
            }
        }

        // 2. Soporte retrocompatible: Detección por longitud exacta si la clave es cruda sin tag
        if public_key.len() == MlDsa87PublicKey::BYTE_SIZE {
            return Ok(Self::MlDsa87);
        }
        if public_key.len() == Falcon1024PublicKey::BYTE_SIZE {
            return Ok(Self::Falcon1024);
        }
        if public_key.len() == HybridPublicKey::BYTE_SIZE {
            return Ok(Self::Hybrid);
        }

        Err(PqcError::DeserializationError(format!(
            "Longitud o tag de clave pública no reconocida ({pk_len} bytes, primer byte: 0x{first:02X})",
            pk_len = public_key.len(),
            first = public_key[0],
        )))
    }
}

impl TryFrom<u8> for PqcScheme {
    type Error = PqcError;

    fn try_from(val: u8) -> Result<Self, Self::Error> {
        Self::from_tag(val)
    }
}

/// Despacha y verifica formalmente una firma PQC inspeccionando el byte de tipo (type tag) de la clave pública.
pub fn verify_pqc_signature(
    public_key: &[u8],
    signature: &[u8],
    message: &[u8],
) -> Result<(), PqcError> {
    let scheme = PqcScheme::detect_from_public_key(public_key)?;

    match scheme {
        PqcScheme::MlDsa87 => {
            let pk = MlDsa87PublicKey::try_from_slice(public_key)?;
            pk.verify(message, signature)
        }
        PqcScheme::Falcon1024 => {
            let pk = Falcon1024PublicKey::try_from_slice(public_key)?;
            pk.verify(message, signature)
        }
        PqcScheme::Hybrid => {
            let pk = HybridPublicKey::from_bytes(public_key)?;
            if signature.len() < 8 {
                return Err(PqcError::DeserializationError(format!(
                    "Firma para esquema híbrido inválida: longitud insuficiente ({len} bytes, mínimo esperado 8)",
                    len = signature.len()
                )));
            }
            pk.verify(message, signature)
        }
    }
}
