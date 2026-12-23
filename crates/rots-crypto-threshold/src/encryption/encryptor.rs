//! Cifrador por umbral 100% post-cuántico (ML-KEM-1024 + Shamir F_p + BLAKE3-XOF AEAD).

use blake3::Hasher;
use fips203::ml_kem_1024;
use fips203::traits::{Encaps, SerDes};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

use crate::dkg::{FeldmanVss, Polynomial, ThresholdKeySet};
use crate::encryption::ciphertext::{
    EncapsulatedThresholdShare, ThresholdCiphertext, AUTH_TAG_SIZE,
};
use crate::error::ThresholdError;
use crate::field::FieldElement;

pub const KDF_CONTEXT_THRESHOLD: &str = "ROTS-THRESHOLD-AEAD-PQC-V3";
pub const KDF_CONTEXT_SHARE_WRAP_ENC: &str = "ROTS-THRESHOLD-SHARE-WRAP-ENC-V3";
pub const KDF_CONTEXT_SHARE_WRAP_MAC: &str = "ROTS-THRESHOLD-SHARE-WRAP-MAC-V3";

pub struct ThresholdEncryptor;

impl ThresholdEncryptor {
    /// Cifra `plaintext` con una clave simétrica efímera $K \in \mathbb{F}_p$, la divide con Shamir,
    /// encapsula cada cuota bajo la clave pública ML-KEM-1024 de cada validador y autentica en el AAD
    /// `committee_hash`, `share_commitments` y `encapsulated_shares`.
    pub fn encrypt<R: RngCore + CryptoRng>(
        key_set: &ThresholdKeySet,
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<ThresholdCiphertext, ThresholdError> {
        if key_set.threshold == 0 || key_set.pqc_encaps_keys.len() < key_set.threshold {
            return Err(ThresholdError::InvalidThreshold {
                threshold: key_set.threshold,
                total: key_set.pqc_encaps_keys.len(),
            });
        }

        // 1. Clave efímera K en F_p y polinomio Shamir de grado (t - 1) con f(0) = K (AUD-M02: RAII Zeroizing)
        let master_key = zeroize::Zeroizing::new(FieldElement::random(rng));
        let master_key_bytes = zeroize::Zeroizing::new(master_key.to_bytes());
        let poly = Polynomial::random_with_secret(*master_key, key_set.threshold, rng)?;
        drop(master_key);

        let mut share_commitments = Vec::with_capacity(key_set.pqc_encaps_keys.len());
        let mut encapsulated_shares = Vec::with_capacity(key_set.pqc_encaps_keys.len());

        // 2. Generar cuotas Shamir encapsuladas por ML-KEM-1024
        for (participant_id, ek_bytes) in &key_set.pqc_encaps_keys {
            let x = FieldElement::from_u64(*participant_id as u64);
            let share_val = zeroize::Zeroizing::new(poly.evaluate(x));
            let mut salt = zeroize::Zeroizing::new([0u8; 32]);
            rng.fill_bytes(&mut *salt);

            let commitment = FeldmanVss::commit_share(*participant_id, &share_val, &salt);
            share_commitments.push((*participant_id, commitment));

            let ek_arr: [u8; 1568] = ek_bytes
                .as_slice()
                .try_into()
                .map_err(|_| ThresholdError::Serialization("Longitud inválida de clave ML-KEM-1024".into()))?;
            let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
                .map_err(|e| ThresholdError::Serialization(format!("Clave ML-KEM-1024 inválida: {e:?}")))?;
            let (ss, ct) = ek
                .try_encaps_with_rng(rng)
                .map_err(|e| ThresholdError::Serialization(format!("Fallo encapsulando ML-KEM-1024: {e:?}")))?;

            let mut share_payload = zeroize::Zeroizing::new([0u8; 64]);
            share_payload[0..32].copy_from_slice(&share_val.to_bytes());
            share_payload[32..64].copy_from_slice(&*salt);

            let ss_bytes = zeroize::Zeroizing::new(ss.into_bytes());
            let encrypted_share = wrap_share_bytes(&ss_bytes, *participant_id, &share_payload);

            encapsulated_shares.push(EncapsulatedThresholdShare {
                participant_id: *participant_id,
                kem_ciphertext: ct.into_bytes().to_vec(),
                encrypted_share,
            });
        }

        // 3. Cifrar plaintext con AAD completo vinculando comité + compromisos + cuotas encapsuladas
        let aad = ThresholdCiphertext::compute_aad_digest(
            &key_set.committee_hash,
            &share_commitments,
            &encapsulated_shares,
        );
        let (ciphertext, auth_tag) = aead_seal(&master_key_bytes, &aad, plaintext);
        drop(master_key_bytes);

        Ok(ThresholdCiphertext {
            ciphertext,
            auth_tag,
            share_commitments,
            encapsulated_shares,
            committee_hash: key_set.committee_hash,
        })
    }
}

pub(crate) fn aead_seal(
    key: &[u8; 32],
    aad: &rots_crypto_hash::Hash512,
    plaintext: &[u8],
) -> (Vec<u8>, [u8; AUTH_TAG_SIZE]) {
    let mut enc_key = [0u8; 32];
    let mut kdf_enc = Hasher::new_derive_key(KDF_CONTEXT_THRESHOLD);
    kdf_enc.update(b"ENC");
    kdf_enc.update(key);
    kdf_enc.update(aad.as_bytes());
    enc_key.copy_from_slice(kdf_enc.finalize().as_bytes());

    let mut mac_key = [0u8; 32];
    let mut kdf_mac = Hasher::new_derive_key(KDF_CONTEXT_THRESHOLD);
    kdf_mac.update(b"MAC");
    kdf_mac.update(key);
    kdf_mac.update(aad.as_bytes());
    mac_key.copy_from_slice(kdf_mac.finalize().as_bytes());

    let mut keystream = vec![0u8; plaintext.len()];
    let mut xof = Hasher::new_keyed(&enc_key);
    xof.update(b"KEYSTREAM");
    xof.finalize_xof().fill(&mut keystream);
    enc_key.zeroize();

    let mut ct = Vec::with_capacity(plaintext.len());
    for (p, k) in plaintext.iter().zip(keystream.iter()) {
        ct.push(p ^ k);
    }
    keystream.zeroize();

    let mut mac_h = Hasher::new_keyed(&mac_key);
    mac_h.update(b"AUTH");
    mac_h.update(aad.as_bytes());
    mac_h.update(&(ct.len() as u64).to_le_bytes());
    mac_h.update(&ct);
    let full_mac = mac_h.finalize();
    mac_key.zeroize();

    let mut tag = [0u8; AUTH_TAG_SIZE];
    tag.copy_from_slice(&full_mac.as_bytes()[..AUTH_TAG_SIZE]);
    (ct, tag)
}

pub(crate) fn aead_open(
    key: &[u8; 32],
    aad: &rots_crypto_hash::Hash512,
    ciphertext: &[u8],
    tag: &[u8; AUTH_TAG_SIZE],
) -> Result<Vec<u8>, ThresholdError> {
    let mut mac_key = [0u8; 32];
    let mut kdf_mac = Hasher::new_derive_key(KDF_CONTEXT_THRESHOLD);
    kdf_mac.update(b"MAC");
    kdf_mac.update(key);
    kdf_mac.update(aad.as_bytes());
    mac_key.copy_from_slice(kdf_mac.finalize().as_bytes());

    let mut mac_h = Hasher::new_keyed(&mac_key);
    mac_h.update(b"AUTH");
    mac_h.update(aad.as_bytes());
    mac_h.update(&(ciphertext.len() as u64).to_le_bytes());
    mac_h.update(ciphertext);
    let expected = mac_h.finalize();
    mac_key.zeroize();

    use subtle::ConstantTimeEq;
    if tag.ct_eq(&expected.as_bytes()[..AUTH_TAG_SIZE]).unwrap_u8() != 1 {
        return Err(ThresholdError::AuthenticationTagMismatch);
    }

    let mut enc_key = [0u8; 32];
    let mut kdf_enc = Hasher::new_derive_key(KDF_CONTEXT_THRESHOLD);
    kdf_enc.update(b"ENC");
    kdf_enc.update(key);
    kdf_enc.update(aad.as_bytes());
    enc_key.copy_from_slice(kdf_enc.finalize().as_bytes());

    let mut keystream = vec![0u8; ciphertext.len()];
    let mut xof = Hasher::new_keyed(&enc_key);
    xof.update(b"KEYSTREAM");
    xof.finalize_xof().fill(&mut keystream);
    enc_key.zeroize();

    let mut plain = Vec::with_capacity(ciphertext.len());
    for (c, k) in ciphertext.iter().zip(keystream.iter()) {
        plain.push(c ^ k);
    }
    keystream.zeroize();
    Ok(plain)
}

pub(crate) fn wrap_share_bytes(ss: &[u8; 32], participant_id: u32, payload64: &[u8; 64]) -> Vec<u8> {
    let mut enc_key = [0u8; 32];
    let mut h_enc = Hasher::new_derive_key(KDF_CONTEXT_SHARE_WRAP_ENC);
    h_enc.update(ss);
    h_enc.update(&participant_id.to_le_bytes());
    enc_key.copy_from_slice(h_enc.finalize().as_bytes());

    let mut mac_key = [0u8; 32];
    let mut h_mac = Hasher::new_derive_key(KDF_CONTEXT_SHARE_WRAP_MAC);
    h_mac.update(ss);
    h_mac.update(&participant_id.to_le_bytes());
    mac_key.copy_from_slice(h_mac.finalize().as_bytes());

    let mut ks = [0u8; 64];
    let mut xof = Hasher::new_keyed(&enc_key);
    xof.update(b"SHARE_KS");
    xof.finalize_xof().fill(&mut ks);
    enc_key.zeroize();

    let mut out = Vec::with_capacity(64 + AUTH_TAG_SIZE);
    for i in 0..64 {
        out.push(payload64[i] ^ ks[i]);
    }
    ks.zeroize();

    let mut mac = Hasher::new_keyed(&mac_key);
    mac.update(b"SHARE_MAC");
    mac.update(&participant_id.to_le_bytes());
    mac.update(&out);
    out.extend_from_slice(&mac.finalize().as_bytes()[..AUTH_TAG_SIZE]);
    mac_key.zeroize();
    out
}

pub(crate) fn unwrap_share_bytes(
    ss: &[u8; 32],
    participant_id: u32,
    wrapped: &[u8],
) -> Result<[u8; 64], ThresholdError> {
    if wrapped.len() != 64 + AUTH_TAG_SIZE {
        return Err(ThresholdError::Serialization(
            "Longitud de cuota cifrada inválida".into(),
        ));
    }
    let (ct, tag) = wrapped.split_at(64);

    let mut mac_key = [0u8; 32];
    let mut h_mac = Hasher::new_derive_key(KDF_CONTEXT_SHARE_WRAP_MAC);
    h_mac.update(ss);
    h_mac.update(&participant_id.to_le_bytes());
    mac_key.copy_from_slice(h_mac.finalize().as_bytes());

    let mut mac = Hasher::new_keyed(&mac_key);
    mac.update(b"SHARE_MAC");
    mac.update(&participant_id.to_le_bytes());
    mac.update(ct);
    let expected = mac.finalize();
    mac_key.zeroize();

    use subtle::ConstantTimeEq;
    if tag.ct_eq(&expected.as_bytes()[..AUTH_TAG_SIZE]).unwrap_u8() != 1 {
        return Err(ThresholdError::AuthenticationTagMismatch);
    }

    let mut enc_key = [0u8; 32];
    let mut h_enc = Hasher::new_derive_key(KDF_CONTEXT_SHARE_WRAP_ENC);
    h_enc.update(ss);
    h_enc.update(&participant_id.to_le_bytes());
    enc_key.copy_from_slice(h_enc.finalize().as_bytes());

    let mut ks = [0u8; 64];
    let mut xof = Hasher::new_keyed(&enc_key);
    xof.update(b"SHARE_KS");
    xof.finalize_xof().fill(&mut ks);
    enc_key.zeroize();

    let mut plain = [0u8; 64];
    for i in 0..64 {
        plain[i] = ct[i] ^ ks[i];
    }
    ks.zeroize();
    Ok(plain)
}

/// Envuelve un payload DKG de 128 bytes `(share || salt || blinding_share || blinding_salt)`
/// usando un contexto inyectivo `context = session_id || from_id || to_id` y MAC BLAKE3 en tiempo constante.
pub(crate) fn wrap_dkg_payload128(
    ss: &[u8; 32],
    context: &[u8],
    payload128: &[u8; 128],
) -> Vec<u8> {
    let mut enc_key = [0u8; 32];
    let mut h_enc = Hasher::new_derive_key("ROTS-DKG-WRAP128-ENC-V2");
    h_enc.update(ss);
    h_enc.update(context);
    enc_key.copy_from_slice(h_enc.finalize().as_bytes());

    let mut mac_key = [0u8; 32];
    let mut h_mac = Hasher::new_derive_key("ROTS-DKG-WRAP128-MAC-V2");
    h_mac.update(ss);
    h_mac.update(context);
    mac_key.copy_from_slice(h_mac.finalize().as_bytes());

    let mut ks = [0u8; 128];
    let mut xof = Hasher::new_keyed(&enc_key);
    xof.update(b"DKG_SHARE_KS_V2");
    xof.finalize_xof().fill(&mut ks);
    enc_key.zeroize();

    let mut out = Vec::with_capacity(128 + AUTH_TAG_SIZE);
    for i in 0..128 {
        out.push(payload128[i] ^ ks[i]);
    }
    ks.zeroize();

    let mut mac = Hasher::new_keyed(&mac_key);
    mac.update(b"DKG_SHARE_MAC_V2");
    mac.update(context);
    mac.update(&out);
    out.extend_from_slice(&mac.finalize().as_bytes()[..AUTH_TAG_SIZE]);
    mac_key.zeroize();
    out
}

/// Desenvuelve y autentica en tiempo constante un payload DKG de 128 bytes.
pub(crate) fn unwrap_dkg_payload128(
    ss: &[u8; 32],
    context: &[u8],
    wrapped: &[u8],
) -> Result<[u8; 128], ThresholdError> {
    if wrapped.len() != 128 + AUTH_TAG_SIZE {
        return Err(ThresholdError::Serialization(
            "Longitud de cuota DKG cifrada inválida".into(),
        ));
    }
    let (ct, tag) = wrapped.split_at(128);

    let mut mac_key = [0u8; 32];
    let mut h_mac = Hasher::new_derive_key("ROTS-DKG-WRAP128-MAC-V2");
    h_mac.update(ss);
    h_mac.update(context);
    mac_key.copy_from_slice(h_mac.finalize().as_bytes());

    let mut mac = Hasher::new_keyed(&mac_key);
    mac.update(b"DKG_SHARE_MAC_V2");
    mac.update(context);
    mac.update(ct);
    let expected = mac.finalize();
    mac_key.zeroize();

    use subtle::ConstantTimeEq;
    if tag.ct_eq(&expected.as_bytes()[..AUTH_TAG_SIZE]).unwrap_u8() != 1 {
        return Err(ThresholdError::AuthenticationTagMismatch);
    }

    let mut enc_key = [0u8; 32];
    let mut h_enc = Hasher::new_derive_key("ROTS-DKG-WRAP128-ENC-V2");
    h_enc.update(ss);
    h_enc.update(context);
    enc_key.copy_from_slice(h_enc.finalize().as_bytes());

    let mut ks = [0u8; 128];
    let mut xof = Hasher::new_keyed(&enc_key);
    xof.update(b"DKG_SHARE_KS_V2");
    xof.finalize_xof().fill(&mut ks);
    enc_key.zeroize();

    let mut plain = [0u8; 128];
    for i in 0..128 {
        plain[i] = ct[i] ^ ks[i];
    }
    ks.zeroize();
    Ok(plain)
}
