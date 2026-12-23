//! Estructura de billetera desbloqueada en memoria con borrado seguro (Zeroize).

use rots_crypto_hash::Hash512;
use rots_crypto_pqc::{
    Falcon1024PublicKey, Falcon1024SecretKey, Falcon1024Signature, HybridPqcSignature,
    HybridPublicKey, MlDsa87PublicKey, MlDsa87SecretKey, MlDsa87Signature,
};
use rots_crypto_zk::{XmssKeyPair, XmssPublicKey, XmssSecretState, XmssSignature};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::error::WalletError;
use crate::scheme::PqcScheme;

/// Billetera desbloqueada que contiene las claves privadas en memoria RAM.
///
/// La clave privada implementa `Drop` con `Zeroize`, lo que garantiza que los bytes
/// secretos sean sobreescritos con ceros tan pronto como la billetera salga de ámbito.
/// C-10: No implementa `Clone` para evitar duplicación de estado XMSS (`next_index`);
/// usar `try_clone()` para esquemas sin estado (ML-DSA-87 / Falcon-1024 / Híbrido).
pub struct UnlockedWallet {
    scheme: PqcScheme,
    address: Hash512,
    public_key: Vec<u8>,
    secret_key: Vec<u8>,
}

impl UnlockedWallet {
    /// Clona una billetera sin estado en RAM; rechaza `PqcScheme::Xmss` para impedir duplicar `next_index` (C-10).
    pub fn try_clone(&self) -> Result<Self, WalletError> {
        if self.scheme == PqcScheme::Xmss {
            return Err(WalletError::PqcError(
                "No se permite clonar UnlockedWallet con Poseidon2-XMSS (riesgo de reutilización WOTS+)".into(),
            ));
        }
        Ok(Self {
            scheme: self.scheme,
            address: self.address,
            public_key: self.public_key.clone(),
            secret_key: self.secret_key.clone(),
        })
    }
}

impl PartialEq for UnlockedWallet {
    fn eq(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.address == other.address
            && self.public_key == other.public_key
            && self.secret_key.as_slice().ct_eq(other.secret_key.as_slice()).unwrap_u8() == 1
    }
}

impl Eq for UnlockedWallet {}

impl core::fmt::Debug for UnlockedWallet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnlockedWallet")
            .field("scheme", &self.scheme)
            .field("address", &self.address)
            .field("public_key_len", &self.public_key.len())
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

impl UnlockedWallet {
    /// Inicializa una billetera desbloqueada.
    pub fn new(
        scheme: PqcScheme,
        address: Hash512,
        public_key: Vec<u8>,
        secret_key: Vec<u8>,
    ) -> Self {
        Self {
            scheme,
            address,
            public_key,
            secret_key,
        }
    }

    /// Retorna la dirección pública ROTS.
    #[inline]
    pub fn address(&self) -> Hash512 {
        self.address
    }

    /// Retorna el esquema post-cuántico.
    #[inline]
    pub fn scheme(&self) -> PqcScheme {
        self.scheme
    }

    /// Retorna los bytes de la clave pública.
    #[inline]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Retorna una referencia a los bytes secretos (para operaciones de firma o exportación autorizada).
    #[inline]
    pub fn secret_key_bytes(&self) -> &[u8] {
        &self.secret_key
    }

    /// Firma un mensaje arbitrario (o hash de transacción sighash) utilizando la clave post-cuántica.
    pub fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, WalletError> {
        match self.scheme {
            PqcScheme::MlDsa87 => {
                let sk = MlDsa87SecretKey::try_from_slice(&self.secret_key)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                let sig = sk
                    .sign_message(message)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                Ok(sig.as_bytes().to_vec())
            }
            PqcScheme::Falcon1024 => {
                let sk = Falcon1024SecretKey::try_from_slice(&self.secret_key)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                let sig = sk
                    .sign_message(message)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                Ok(sig.as_bytes().to_vec())
            }
            PqcScheme::Hybrid => {
                if self.secret_key.len() < MlDsa87SecretKey::BYTE_SIZE {
                    return Err(WalletError::CorruptedKeystore(
                        "Clave privada híbrida truncada".into(),
                    ));
                }
                let mldsa_slice = &self.secret_key[..MlDsa87SecretKey::BYTE_SIZE];
                let falcon_slice = &self.secret_key[MlDsa87SecretKey::BYTE_SIZE..];

                let mldsa_sk = MlDsa87SecretKey::try_from_slice(mldsa_slice)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                let falcon_sk = Falcon1024SecretKey::try_from_slice(falcon_slice)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;

                let mldsa_sig = mldsa_sk
                    .sign_message_with_context(message, rots_crypto_pqc::mldsa::MLDSA_DOMAIN_HYBRID)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;
                let falcon_sig = falcon_sk
                    .sign_message_with_context(message, rots_crypto_pqc::falcon::FALCON_DOMAIN_HYBRID)
                    .map_err(|e| WalletError::PqcError(e.to_string()))?;

                let hybrid_sig = HybridPqcSignature::new(mldsa_sig, falcon_sig);
                Ok(hybrid_sig.to_bytes())
            }
            PqcScheme::Xmss => Err(WalletError::PqcError(
                "Poseidon2-XMSS es stateful y prohíbe sign_message(&self) para evitar reutilización de hojas WOTS+; utilice sign_xmss_persisted(&mut self, ...)".into(),
            )),
        }
    }

    /// Firma con `Poseidon2-XMSS` bajo el patrón estricto **guardar-antes-de-firmar (write-ahead)**:
    /// 1. Reserva el siguiente índice `next_index + 1` validando que el árbol no esté agotado.
    /// 2. Invoca `persist_state_before_sign` para guardar atómicamente en disco el estado avanzado
    ///    **antes** de calcular la firma WOTS+.
    /// 3. Si la persistencia falla, aborta sin emitir firma alguna. Si hay un crash tras persistir,
    ///    a lo sumo se pierde una hoja, pero jamás se reutiliza una hoja WOTS+.
    pub fn sign_xmss_persisted<F>(
        &mut self,
        message: &[u8],
        mut persist_state_before_sign: F,
    ) -> Result<Vec<u8>, WalletError>
    where
        F: FnMut(&[u8]) -> Result<(), WalletError>,
    {
        if self.scheme != PqcScheme::Xmss {
            return self.sign_message(message);
        }
        let state = XmssSecretState::from_bytes(&self.secret_key)
            .map_err(|e| WalletError::PqcError(e.to_string()))?;
        let max_leaves = 1u64
            .checked_shl(state.height as u32)
            .ok_or_else(|| WalletError::PqcError("Altura de árbol XMSS inválida".into()))?;
        if (state.next_index as u64) >= max_leaves {
            return Err(WalletError::PqcError(
                "Árbol Poseidon2-XMSS agotado: no quedan hojas WOTS+ disponibles".into(),
            ));
        }

        // Reservar y persistir `next_index + 1` ANTES de firmar
        let mut advanced_state = state.clone();
        advanced_state.next_index = state
            .next_index
            .checked_add(1)
            .ok_or_else(|| WalletError::PqcError("Overflow en índice XMSS".into()))?;
        let advanced_bytes = zeroize::Zeroizing::new(advanced_state.to_bytes());
        persist_state_before_sign(advanced_bytes.as_slice())?;

        // Actualizar estado en memoria solo tras persistencia exitosa
        self.secret_key.zeroize();
        self.secret_key = advanced_bytes.to_vec();

        // AUD9-A09: Normalizar mensajes >= 32 bytes a `&message[..32]` para alinear 100% con
        // `rots_utxo::TxVerifier::verify_pqc_signature`, `BlockApplicator`, `UtxoOverlay` y `BatchSigAir`.
        let msg_slice = if message.len() >= 32 {
            &message[..32]
        } else {
            message
        };
        let mut kp = XmssKeyPair::from_secret_state(&state)
            .map_err(|e| WalletError::PqcError(e.to_string()))?;
        let sig = kp
            .sign(msg_slice)
            .map_err(|e| WalletError::PqcError(e.to_string()))?;
        Ok(sig.to_bytes())
    }

    /// Firma con `Poseidon2-XMSS` avanzando `next_index` en memoria sin persistencia.
    /// C-10: Deprecado para producción; usar exclusivamente `sign_xmss_persisted`.
    #[deprecated(note = "Riesgo de reutilización WOTS+ ante crash; usar `sign_xmss_persisted` con persistencia atómica write-ahead.")]
    pub fn sign_xmss_and_advance(&mut self, message: &[u8]) -> Result<Vec<u8>, WalletError> {
        self.sign_xmss_persisted(message, |_| Ok(()))
    }

    /// Verifica que una firma sea válida contra la clave pública de esta cuenta.
    pub fn verify_signature(&self, message: &[u8], signature: &[u8]) -> bool {
        match self.scheme {
            PqcScheme::MlDsa87 => {
                if let Ok(pk) = MlDsa87PublicKey::try_from_slice(&self.public_key) {
                    if let Ok(sig) = MlDsa87Signature::try_from_slice(signature) {
                        pk.verify_signature(message, &sig).is_ok()
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            PqcScheme::Falcon1024 => {
                if let Ok(pk) = Falcon1024PublicKey::try_from_slice(&self.public_key) {
                    if let Ok(sig) = Falcon1024Signature::try_from_slice(signature) {
                        pk.verify_signature(message, &sig).is_ok()
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            PqcScheme::Hybrid => {
                if let Ok(pk) = HybridPublicKey::from_bytes(&self.public_key) {
                    if let Ok(sig) = HybridPqcSignature::from_bytes(signature) {
                        pk.verify_signature(message, &sig).is_ok()
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            PqcScheme::Xmss => {
                if let Ok(pk) = XmssPublicKey::from_bytes(&self.public_key) {
                    if let Ok(sig) = XmssSignature::from_bytes(signature) {
                        let msg_slice = if message.len() >= 32 {
                            &message[..32]
                        } else {
                            message
                        };
                        pk.verify(msg_slice, &sig).is_ok()
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
        }
    }
}

impl Drop for UnlockedWallet {
    fn drop(&mut self) {
        self.secret_key.zeroize();
    }
}
