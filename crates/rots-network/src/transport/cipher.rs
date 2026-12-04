//! Cifrado autenticado de sesión P2P post-cuántico (ML-KEM-1024 + BLAKE3-XOF AEAD con subclaves separadas).
//!
//! Protege el tráfico TCP P2P directo con:
//! - Derivación de subclaves independientes de cifrado (`enc_key`) y autenticación (`mac_key`) por dirección.
//! - Vinculación criptográfica de transcript (`session_transcript_hash`) anti-MitM.
//! - Protección estricta contra desbordamiento de nonce (`u64::MAX`) y prohibición de `Clone` en estado de sesión.

use blake3::Hasher;
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand_core::OsRng;
use rots_crypto_hash::{hash512_with_domain, Hash512};
use zeroize::Zeroize;

use crate::error::NetworkError;

/// Etiqueta de longitud del tag MAC de autenticación por frame (16 bytes).
pub const SESSION_TAG_SIZE: usize = 16;

/// Dominio de vinculación de transcript de sesión ML-KEM-1024.
pub const DOMAIN_P2P_TRANSCRIPT: &[u8] = b"ROTS-P2P-MLKEM1024-TRANSCRIPT-V2";

/// Calcula el hash de transcript del intercambio ML-KEM-1024 (channel binding anti-MitM).
pub fn compute_session_transcript(ek_bytes: &[u8], ct_bytes: &[u8]) -> Hash512 {
    let mut buf = Vec::with_capacity(ek_bytes.len() + ct_bytes.len());
    buf.extend_from_slice(ek_bytes);
    buf.extend_from_slice(ct_bytes);
    hash512_with_domain(DOMAIN_P2P_TRANSCRIPT, &buf)
}

/// Estado simétrico autenticado para cifrar y descifrar frames de red en una sesión P2P.
/// Intencionalmente NO implementa `Clone` para impedir la reutilización accidental de nonces.
pub struct SessionCipher {
    tx_enc_key: [u8; 32],
    tx_mac_key: [u8; 32],
    rx_enc_key: [u8; 32],
    rx_mac_key: [u8; 32],
    tx_nonce: u64,
    rx_nonce: u64,
}

impl Drop for SessionCipher {
    fn drop(&mut self) {
        self.tx_enc_key.zeroize();
        self.tx_mac_key.zeroize();
        self.rx_enc_key.zeroize();
        self.rx_mac_key.zeroize();
    }
}

impl SessionCipher {
    /// Deriva subclaves direccionales independientes de cifrado y MAC a partir del secreto ML-KEM-1024
    /// y del hash de transcript de sesión.
    pub fn from_shared_secret_with_transcript(
        shared_secret: &[u8; 32],
        transcript: &Hash512,
        is_initiator: bool,
    ) -> Self {
        let derive = |ctx: &str| -> [u8; 32] {
            let mut out = [0u8; 32];
            let mut h = Hasher::new_derive_key(ctx);
            h.update(shared_secret);
            h.update(transcript.as_bytes());
            out.copy_from_slice(h.finalize().as_bytes());
            out
        };

        let i2r_enc = derive("ROTS-P2P-MLKEM1024-INIT-TO-RESP-ENC-V2");
        let i2r_mac = derive("ROTS-P2P-MLKEM1024-INIT-TO-RESP-MAC-V2");
        let r2i_enc = derive("ROTS-P2P-MLKEM1024-RESP-TO-INIT-ENC-V2");
        let r2i_mac = derive("ROTS-P2P-MLKEM1024-RESP-TO-INIT-MAC-V2");

        if is_initiator {
            Self {
                tx_enc_key: i2r_enc,
                tx_mac_key: i2r_mac,
                rx_enc_key: r2i_enc,
                rx_mac_key: r2i_mac,
                tx_nonce: 0,
                rx_nonce: 0,
            }
        } else {
            Self {
                tx_enc_key: r2i_enc,
                tx_mac_key: r2i_mac,
                rx_enc_key: i2r_enc,
                rx_mac_key: i2r_mac,
                tx_nonce: 0,
                rx_nonce: 0,
            }
        }
    }

    /// Deriva claves direccionales desde un secreto compartido (transcript neutro).
    pub fn from_shared_secret(shared_secret: &[u8; 32], is_initiator: bool) -> Self {
        Self::from_shared_secret_with_transcript(shared_secret, &Hash512::ZERO, is_initiator)
    }

    pub fn split(mut self) -> (TxCipher, RxCipher) {
        let tx = TxCipher {
            enc_key: self.tx_enc_key,
            mac_key: self.tx_mac_key,
            nonce: self.tx_nonce,
        };
        let rx = RxCipher {
            enc_key: self.rx_enc_key,
            mac_key: self.rx_mac_key,
            nonce: self.rx_nonce,
        };
        self.tx_enc_key.zeroize();
        self.tx_mac_key.zeroize();
        self.rx_enc_key.zeroize();
        self.rx_mac_key.zeroize();
        (tx, rx)
    }
}

pub struct TxCipher {
    enc_key: [u8; 32],
    mac_key: [u8; 32],
    nonce: u64,
}

impl Drop for TxCipher {
    fn drop(&mut self) {
        self.enc_key.zeroize();
        self.mac_key.zeroize();
    }
}

impl TxCipher {
    pub fn seal(&mut self, msg_type: u8, plaintext: &[u8]) -> Result<Vec<u8>, NetworkError> {
        if self.nonce == u64::MAX {
            return Err(NetworkError::ConnectionClosed);
        }
        let nonce = self.nonce;
        self.nonce += 1;

        let mut keystream = vec![0u8; plaintext.len()];
        let mut xof = Hasher::new_keyed(&self.enc_key);
        xof.update(b"ROTS-P2P-KS");
        xof.update(&nonce.to_le_bytes());
        xof.update(&[msg_type]);
        xof.finalize_xof().fill(&mut keystream);

        let mut out = Vec::with_capacity(plaintext.len() + SESSION_TAG_SIZE);
        for (p, k) in plaintext.iter().zip(keystream.iter()) {
            out.push(p ^ k);
        }
        keystream.zeroize();

        let mut mac_h = Hasher::new_keyed(&self.mac_key);
        mac_h.update(b"ROTS-AEAD-TAG-V2");
        mac_h.update(&nonce.to_le_bytes());
        mac_h.update(&[msg_type]);
        mac_h.update(&(out.len() as u64).to_le_bytes());
        mac_h.update(&out);
        let tag = mac_h.finalize();
        out.extend_from_slice(&tag.as_bytes()[..SESSION_TAG_SIZE]);
        Ok(out)
    }
}

pub struct RxCipher {
    enc_key: [u8; 32],
    mac_key: [u8; 32],
    nonce: u64,
}

impl Drop for RxCipher {
    fn drop(&mut self) {
        self.enc_key.zeroize();
        self.mac_key.zeroize();
    }
}

impl RxCipher {
    pub fn open(&mut self, msg_type: u8, ciphertext_and_tag: &[u8]) -> Result<Vec<u8>, NetworkError> {
        if self.nonce == u64::MAX {
            return Err(NetworkError::ConnectionClosed);
        }
        if ciphertext_and_tag.len() < SESSION_TAG_SIZE {
            return Err(NetworkError::CorruptedChecksum);
        }
        let split_at = ciphertext_and_tag.len() - SESSION_TAG_SIZE;
        let (ct, tag) = ciphertext_and_tag.split_at(split_at);

        let nonce = self.nonce;
        let mut mac_h = Hasher::new_keyed(&self.mac_key);
        mac_h.update(b"ROTS-AEAD-TAG-V2");
        mac_h.update(&nonce.to_le_bytes());
        mac_h.update(&[msg_type]);
        mac_h.update(&(ct.len() as u64).to_le_bytes());
        mac_h.update(ct);
        let expected_tag = mac_h.finalize();

        // Comparación en tiempo constante
        let mut diff = 0u8;
        for (a, b) in tag.iter().zip(expected_tag.as_bytes()[..SESSION_TAG_SIZE].iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(NetworkError::CorruptedChecksum);
        }

        self.nonce += 1;

        let mut keystream = vec![0u8; ct.len()];
        let mut xof = Hasher::new_keyed(&self.enc_key);
        xof.update(b"ROTS-P2P-KS");
        xof.update(&nonce.to_le_bytes());
        xof.update(&[msg_type]);
        xof.finalize_xof().fill(&mut keystream);

        let mut plain = Vec::with_capacity(ct.len());
        for (c, k) in ct.iter().zip(keystream.iter()) {
            plain.push(c ^ k);
        }
        keystream.zeroize();
        Ok(plain)
    }
}

/// Genera un par efímero ML-KEM-1024 para el iniciador de la conexión P2P.
pub fn kem_keygen() -> Result<(Vec<u8>, ml_kem_1024::DecapsKey), NetworkError> {
    let (ek, dk) = ml_kem_1024::KG::try_keygen_with_rng(&mut OsRng)
        .map_err(|e| NetworkError::Serialization(format!("Error ML-KEM keygen: {e:?}")))?;
    Ok((ek.into_bytes().to_vec(), dk))
}

/// Encapsula un secreto compartido contra la clave pública efímera ML-KEM-1024 del iniciador.
pub fn kem_encaps(ek_bytes: &[u8]) -> Result<(Vec<u8>, [u8; 32]), NetworkError> {
    let ek_arr: [u8; 1568] = ek_bytes
        .try_into()
        .map_err(|_| NetworkError::Serialization("Longitud inválida de clave ML-KEM-1024".into()))?;
    let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| NetworkError::Serialization(format!("Clave ML-KEM-1024 corrupta: {e:?}")))?;
    let (ss, ct) = ek
        .try_encaps_with_rng(&mut OsRng)
        .map_err(|e| NetworkError::Serialization(format!("Error encapsulando ML-KEM-1024: {e:?}")))?;
    Ok((ct.into_bytes().to_vec(), ss.into_bytes()))
}

/// Desencapsula el ciphertext ML-KEM-1024 recibido del respondedor.
pub fn kem_decaps(dk: &ml_kem_1024::DecapsKey, ct_bytes: &[u8]) -> Result<[u8; 32], NetworkError> {
    let ct_arr: [u8; 1568] = ct_bytes
        .try_into()
        .map_err(|_| NetworkError::Serialization("Longitud inválida de ciphertext ML-KEM-1024".into()))?;
    let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
        .map_err(|e| NetworkError::Serialization(format!("Ciphertext ML-KEM-1024 corrupto: {e:?}")))?;
    let ss = dk
        .try_decaps(&ct)
        .map_err(|e| NetworkError::Serialization(format!("Error desencapsulando ML-KEM-1024: {e:?}")))?;
    Ok(ss.into_bytes())
}
