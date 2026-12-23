//! Protocolo real de Generación de Claves Distribuida (DKG) multi-ronda sin dealer confiable.
//!
//! Esquema 100% post-cuántico sobre ML-KEM-1024 + Shamir Secret Sharing en $\mathbb{F}_p$:
//! - **Ronda 1 (`DkgParticipant::new`)**: Cada participante $i$ genera su par ML-KEM-1024 `(ek_i, dk_i)`,
//!   un polinomio secreto aleatorio $f_i(x)$ de grado $t - 1$ sobre $\mathbb{F}_p$, y publica su
//!   `DkgRound1Contribution` con `ek_i` y los compromisos hash de todas sus cuotas $f_i(j)$.
//! - **Ronda 2 (`DkgParticipant::create_round2_packages`)**: Con las `ek_j` recibidas en Ronda 1,
//!   cada participante $i$ encapsula con ML-KEM-1024 bajo `ek_j` su cuota secreta `(f_i(j), salt_{i,j})`
//!   destinada al par $j$.
//! - **Finalización (`DkgParticipant::finalize`)**: Cada participante $j$ desencapsula con su `dk_j`
//!   los paquetes recibidos de todos los pares, verifica cada cuota contra el compromiso de Ronda 1,
//!   y agrega $s_j = \sum_i f_i(j) \pmod p$ sin que ningún nodo conozca jamás $S = \sum_i f_i(0)$.

use std::collections::{BTreeMap, HashSet};

use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand_core::{CryptoRng, RngCore};
use rots_crypto_hash::{hash512_with_domain, Hash512};
use zeroize::{Zeroize, Zeroizing};

use crate::dkg::keyset::ThresholdKeySet;
use crate::dkg::polynomial::Polynomial;
use crate::dkg::share::PrivateShare;
use crate::dkg::vss::FeldmanVss;
use crate::encryption::encryptor::{unwrap_dkg_payload128, wrap_dkg_payload128};
use crate::error::ThresholdError;
use crate::field::FieldElement;

pub const DOMAIN_DKG_SHARE_COMMIT: &[u8] = b"ROTS-DKG-ROUND1-SHARE-COMMIT-V1";
pub const DOMAIN_DKG_BLINDING_COMMIT: &[u8] = b"ROTS-DKG-ROUND1-BLIND-COMMIT-V2";
pub const DOMAIN_DKG_LOW_DEGREE_CHALLENGE: &[u8] = b"ROTS-DKG-LOW-DEGREE-CHALLENGE-V2";
pub const DOMAIN_DKG_ROUND1_SIG: &[u8] = b"ROTS-DKG-ROUND1-SIG-V2";
pub const DOMAIN_DKG_ROUND2_SIG: &[u8] = b"ROTS-DKG-ROUND2-SIG-V2";
pub const DOMAIN_DKG_TRANSCRIPT: &[u8] = b"ROTS-DKG-TRANSCRIPT-V2";

/// Contribución pública de Ronda 1 emitida por cada participante del DKG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkgRound1Contribution {
    pub participant_id: u32,
    /// Identificador de sesión/época DKG para impedir replay cross-epoch.
    pub session_id: Hash512,
    /// Clave pública de encapsulación ML-KEM-1024 (1568 bytes).
    pub pqc_encaps_key: Vec<u8>,
    /// Compromiso hash del polinomio secreto de grado `t - 1`.
    pub polynomial_commitment: Hash512,
    /// Compromisos individuales `(target_participant_id, H(dealer || target || f_dealer(target) || salt))`.
    pub share_commitments: Vec<(u32, Hash512)>,
    /// Compromisos del polinomio de cegado `r(x)` de grado `< t` para la prueba Sigma PQ de bajo grado (R2-C02).
    pub blinding_share_commitments: Vec<(u32, Hash512)>,
    /// Coeficientes del polinomio combinado `z(x) = r(x) + alpha * f(x)` de grado estrictamente `< t`.
    pub low_degree_response_coeffs: Vec<FieldElement>,
    /// Firma PQC de identidad del participante sobre `signing_digest()` (R2-A02).
    pub sender_signature: Vec<u8>,
}

impl DkgRound1Contribution {
    /// Digest canónico sobre todos los campos de Ronda 1 para firma/verificación PQC.
    pub fn signing_digest(&self) -> Hash512 {
        let mut buf = Vec::with_capacity(256 + self.pqc_encaps_key.len());
        buf.extend_from_slice(&self.participant_id.to_le_bytes());
        buf.extend_from_slice(self.session_id.as_bytes());
        buf.extend_from_slice(&(self.pqc_encaps_key.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.pqc_encaps_key);
        buf.extend_from_slice(self.polynomial_commitment.as_bytes());
        buf.extend_from_slice(&(self.share_commitments.len() as u32).to_le_bytes());
        for (tid, h) in &self.share_commitments {
            buf.extend_from_slice(&tid.to_le_bytes());
            buf.extend_from_slice(h.as_bytes());
        }
        buf.extend_from_slice(&(self.blinding_share_commitments.len() as u32).to_le_bytes());
        for (tid, h) in &self.blinding_share_commitments {
            buf.extend_from_slice(&tid.to_le_bytes());
            buf.extend_from_slice(h.as_bytes());
        }
        buf.extend_from_slice(&(self.low_degree_response_coeffs.len() as u32).to_le_bytes());
        for c in &self.low_degree_response_coeffs {
            buf.extend_from_slice(&c.to_bytes());
        }
        hash512_with_domain(DOMAIN_DKG_ROUND1_SIG, &buf)
    }

    /// Firma la contribución de Ronda 1 usando la función de firma PQC del validador.
    pub fn sign_with<F, E>(&mut self, sign_fn: F) -> Result<(), ThresholdError>
    where
        F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
        E: core::fmt::Display,
    {
        let digest = self.signing_digest();
        self.sender_signature = sign_fn(digest.as_bytes())
            .map_err(|e| ThresholdError::Serialization(format!("Error firmando DKG Ronda 1: {e}")))?;
        Ok(())
    }

    /// Verifica la firma PQC de identidad del emisor en Ronda 1.
    pub fn verify_signature(&self, sender_public_key: &[u8]) -> Result<(), ThresholdError> {
        if self.sender_signature.is_empty() {
            return Err(ThresholdError::InvalidVssShare {
                participant_id: self.participant_id,
            });
        }
        let digest = self.signing_digest();
        rots_crypto_pqc::verify_pqc_signature(sender_public_key, &self.sender_signature, digest.as_bytes())
            .map_err(|_| ThresholdError::InvalidVssShare {
                participant_id: self.participant_id,
            })
    }
}

/// Paquete cifrado de Ronda 2 enviado desde `from_participant` hacia `to_participant`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkgRound2Package {
    pub from_participant: u32,
    pub to_participant: u32,
    /// Identificador de sesión/época DKG.
    pub session_id: Hash512,
    /// Ciphertext ML-KEM-1024 (1568 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// Cuota `(f_from(to): 32B || salt: 32B || r_from(to): 32B || rsalt: 32B)` envuelta con AEAD (144 bytes).
    pub encrypted_share: Vec<u8>,
    /// Firma PQC de identidad del emisor sobre `signing_digest()` (R2-A02).
    pub sender_signature: Vec<u8>,
}

impl DkgRound2Package {
    /// Digest canónico sobre todos los campos de Ronda 2 para firma/verificación PQC.
    pub fn signing_digest(&self) -> Hash512 {
        let mut buf = Vec::with_capacity(128 + self.kem_ciphertext.len() + self.encrypted_share.len());
        buf.extend_from_slice(&self.from_participant.to_le_bytes());
        buf.extend_from_slice(&self.to_participant.to_le_bytes());
        buf.extend_from_slice(self.session_id.as_bytes());
        buf.extend_from_slice(&(self.kem_ciphertext.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.kem_ciphertext);
        buf.extend_from_slice(&(self.encrypted_share.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.encrypted_share);
        hash512_with_domain(DOMAIN_DKG_ROUND2_SIG, &buf)
    }

    /// Verifica la firma PQC de identidad del emisor en Ronda 2.
    pub fn verify_signature(&self, sender_public_key: &[u8]) -> Result<(), ThresholdError> {
        if self.sender_signature.is_empty() {
            return Err(ThresholdError::InvalidVssShare {
                participant_id: self.from_participant,
            });
        }
        let digest = self.signing_digest();
        rots_crypto_pqc::verify_pqc_signature(sender_public_key, &self.sender_signature, digest.as_bytes())
            .map_err(|_| ThresholdError::InvalidVssShare {
                participant_id: self.from_participant,
            })
    }
}

/// Queja verificable emitida contra un dealer que envió una cuota inválida o inconsistente en Ronda 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkgComplaint {
    pub complainant_id: u32,
    pub accused_dealer_id: u32,
    pub reason: String,
}

/// Cuota revelada en fase de resolución de disputas/auditoría para demostrar consistencia de grado `< t`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkgRevealedShare {
    pub dealer_id: u32,
    pub target_id: u32,
    pub value: FieldElement,
    pub salt: [u8; 32],
}

/// Estado privado final de un participante tras completar el DKG distribuido.
#[derive(Clone, PartialEq, Eq)]
pub struct DistributedPrivateShare {
    /// Cuota de descifrado ML-KEM-1024 de este participante para la mempool por umbral.
    pub kem_share: PrivateShare,
    /// Cuota secreta agregada $s_j = \sum_{i=1}^n f_i(j) \pmod p$ del secreto distribuido colectivo.
    pub aggregated_secret_share: FieldElement,
    /// Hash del transcript completo de Ronda 1 consensuado entre todos los participantes.
    pub dkg_transcript_hash: Hash512,
}

impl core::fmt::Debug for DistributedPrivateShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DistributedPrivateShare")
            .field("participant_id", &self.kem_share.participant_id)
            .field("aggregated_secret_share", &"[REDACTED]")
            .field("dkg_transcript_hash", &self.dkg_transcript_hash)
            .finish()
    }
}

impl Drop for DistributedPrivateShare {
    fn drop(&mut self) {
        self.kem_share.zeroize();
        self.aggregated_secret_share.zeroize();
    }
}

/// Máquina de estados de un participante honesto durante la ejecución del DKG.
pub struct DkgParticipant {
    participant_id: u32,
    threshold: usize,
    total_participants: usize,
    session_id: Hash512,
    ek_bytes: Vec<u8>,
    dk_bytes: Vec<u8>,
    secret_poly: Polynomial,
    blinding_poly: Polynomial,
    share_salts: BTreeMap<u32, [u8; 32]>,
    blinding_salts: BTreeMap<u32, [u8; 32]>,
    poly_salt: [u8; 32],
    round1_contribution: DkgRound1Contribution,
}

impl Drop for DkgParticipant {
    fn drop(&mut self) {
        self.dk_bytes.zeroize();
        for salt in self.share_salts.values_mut() {
            salt.zeroize();
        }
        for salt in self.blinding_salts.values_mut() {
            salt.zeroize();
        }
        self.poly_salt.zeroize();
    }
}

impl DkgParticipant {
    /// Contexto inyectivo para AEAD de Ronda 2: `session_id (64B) || from_id (4B) || to_id (4B)`.
    fn wrap_context(session_id: &Hash512, from_id: u32, to_id: u32) -> [u8; 72] {
        let mut ctx = [0u8; 72];
        ctx[0..64].copy_from_slice(session_id.as_bytes());
        ctx[64..68].copy_from_slice(&from_id.to_le_bytes());
        ctx[68..72].copy_from_slice(&to_id.to_le_bytes());
        ctx
    }

    /// Compromiso criptográfico de cuota DKG con separación de dominio dealer -> target.
    /// AUD7-M04: Buffer `Zeroizing` en stack sin residuos de secretos en heap.
    pub fn commit_dkg_share(
        dealer_id: u32,
        target_id: u32,
        value: &FieldElement,
        salt: &[u8; 32],
    ) -> Hash512 {
        let mut buf = Zeroizing::new([0u8; 4 + 4 + 32 + 32]);
        buf[0..4].copy_from_slice(&dealer_id.to_le_bytes());
        buf[4..8].copy_from_slice(&target_id.to_le_bytes());
        buf[8..40].copy_from_slice(&value.to_bytes());
        buf[40..72].copy_from_slice(salt);
        hash512_with_domain(DOMAIN_DKG_SHARE_COMMIT, &buf[..])
    }

    /// Compromiso criptográfico del polinomio de cegado `r(x)` para prueba de grado `< t`.
    /// AUD7-M04: Buffer `Zeroizing` en stack sin residuos de secretos en heap.
    pub fn commit_dkg_blinding(
        dealer_id: u32,
        target_id: u32,
        value: &FieldElement,
        salt: &[u8; 32],
    ) -> Hash512 {
        let mut buf = Zeroizing::new([0u8; 4 + 4 + 32 + 32]);
        buf[0..4].copy_from_slice(&dealer_id.to_le_bytes());
        buf[4..8].copy_from_slice(&target_id.to_le_bytes());
        buf[8..40].copy_from_slice(&value.to_bytes());
        buf[40..72].copy_from_slice(salt);
        hash512_with_domain(DOMAIN_DKG_BLINDING_COMMIT, &buf[..])
    }

    /// Deriva el desafío Fiat-Shamir `alpha in F_p` para la prueba Sigma PQ de bajo grado `< t`.
    fn derive_low_degree_challenge(
        participant_id: u32,
        session_id: &Hash512,
        threshold: usize,
        total_participants: usize,
        pqc_encaps_key: &[u8],
        polynomial_commitment: &Hash512,
        share_commitments: &[(u32, Hash512)],
        blinding_share_commitments: &[(u32, Hash512)],
    ) -> FieldElement {
        let mut buf = Vec::with_capacity(256 + pqc_encaps_key.len());
        buf.extend_from_slice(&participant_id.to_le_bytes());
        buf.extend_from_slice(session_id.as_bytes());
        buf.extend_from_slice(&(threshold as u32).to_le_bytes());
        buf.extend_from_slice(&(total_participants as u32).to_le_bytes());
        buf.extend_from_slice(pqc_encaps_key);
        buf.extend_from_slice(polynomial_commitment.as_bytes());
        for (tid, h) in share_commitments {
            buf.extend_from_slice(&tid.to_le_bytes());
            buf.extend_from_slice(h.as_bytes());
        }
        for (tid, h) in blinding_share_commitments {
            buf.extend_from_slice(&tid.to_le_bytes());
            buf.extend_from_slice(h.as_bytes());
        }
        let h = hash512_with_domain(DOMAIN_DKG_LOW_DEGREE_CHALLENGE, &buf);
        let mut wide = [0u8; 64];
        wide.copy_from_slice(h.as_bytes());
        FieldElement::from_bytes_wide(&wide)
    }

    /// Evalúa el polinomio de respuesta `z(x) = sum_{k=0}^{t-1} coeffs[k] * x^k` en `x`.
    fn eval_poly_coeffs(coeffs: &[FieldElement], x: FieldElement) -> FieldElement {
        let mut acc = FieldElement::ZERO;
        for &c in coeffs.iter().rev() {
            acc = acc * x + c;
        }
        acc
    }

    /// Inicia el DKG para `participant_id` en `1..=total_participants`.
    /// Deprecado (AUD-M01): usar `new_with_session` con un `session_id` no nulo por época/ronda.
    #[deprecated(note = "Usar `new_with_session` con `session_id` no nulo para evitar replay cross-epoch")]
    pub fn new<R: RngCore + CryptoRng>(
        participant_id: u32,
        threshold: usize,
        total_participants: usize,
        rng: &mut R,
    ) -> Result<Self, ThresholdError> {
        let mut sid = [0u8; 64];
        rng.fill_bytes(&mut sid);
        Self::new_with_session(
            participant_id,
            threshold,
            total_participants,
            Hash512::from_bytes(sid),
            rng,
        )
    }

    /// Inicia el DKG vinculado a un `session_id` explícito (época/ronda) con prueba PQ de grado `< t`.
    pub fn new_with_session<R: RngCore + CryptoRng>(
        participant_id: u32,
        threshold: usize,
        total_participants: usize,
        session_id: Hash512,
        rng: &mut R,
    ) -> Result<Self, ThresholdError> {
        if session_id.is_zero() {
            return Err(ThresholdError::Serialization(
                "session_id nulo rechazado en DKG (AUD-M01)".into(),
            ));
        }
        if threshold == 0 || total_participants == 0 || threshold > total_participants {
            return Err(ThresholdError::InvalidThreshold {
                threshold,
                total: total_participants,
            });
        }
        if participant_id == 0 || (participant_id as usize) > total_participants {
            return Err(ThresholdError::InvalidParticipantId(participant_id));
        }

        let (ek, dk) = ml_kem_1024::KG::try_keygen_with_rng(rng).map_err(|e| {
            ThresholdError::Serialization(format!("Error ML-KEM-1024 keygen en DKG: {e:?}"))
        })?;
        let ek_bytes = ek.into_bytes().to_vec();
        let dk_arr = Zeroizing::new(dk.into_bytes());
        let dk_bytes = dk_arr.to_vec();

        let mut secret = FieldElement::random(rng);
        let secret_poly = Polynomial::random_with_secret(secret, threshold, rng)?;
        secret.zeroize();

        let mut blind_secret = FieldElement::random(rng);
        let blinding_poly = Polynomial::random_with_secret(blind_secret, threshold, rng)?;
        blind_secret.zeroize();

        let mut poly_salt = [0u8; 32];
        rng.fill_bytes(&mut poly_salt);
        let polynomial_commitment =
            FeldmanVss::commit_polynomial(secret_poly.coefficients(), &poly_salt);

        let mut share_salts = BTreeMap::new();
        let mut blinding_salts = BTreeMap::new();
        let mut share_commitments = Vec::with_capacity(total_participants);
        let mut blinding_share_commitments = Vec::with_capacity(total_participants);
        for target_id in 1..=(total_participants as u32) {
            let mut salt = [0u8; 32];
            rng.fill_bytes(&mut salt);
            let mut val = secret_poly.evaluate(FieldElement::from_u64(target_id as u64));
            let comm = Self::commit_dkg_share(participant_id, target_id, &val, &salt);
            val.zeroize();
            share_salts.insert(target_id, salt);
            share_commitments.push((target_id, comm));

            let mut rsalt = [0u8; 32];
            rng.fill_bytes(&mut rsalt);
            let mut rval = blinding_poly.evaluate(FieldElement::from_u64(target_id as u64));
            let rcomm = Self::commit_dkg_blinding(participant_id, target_id, &rval, &rsalt);
            rval.zeroize();
            blinding_salts.insert(target_id, rsalt);
            blinding_share_commitments.push((target_id, rcomm));
        }

        // Prueba Sigma PQ de grado < t: z(x) = r(x) + alpha * f(x)
        let alpha = Self::derive_low_degree_challenge(
            participant_id,
            &session_id,
            threshold,
            total_participants,
            &ek_bytes,
            &polynomial_commitment,
            &share_commitments,
            &blinding_share_commitments,
        );
        let low_degree_response_coeffs: Vec<FieldElement> = secret_poly
            .coefficients()
            .iter()
            .zip(blinding_poly.coefficients().iter())
            .map(|(&fc, &rc)| rc + alpha * fc)
            .collect();

        let round1_contribution = DkgRound1Contribution {
            participant_id,
            session_id,
            pqc_encaps_key: ek_bytes.clone(),
            polynomial_commitment,
            share_commitments,
            blinding_share_commitments,
            low_degree_response_coeffs,
            sender_signature: Vec::new(),
        };

        Ok(Self {
            participant_id,
            threshold,
            total_participants,
            session_id,
            ek_bytes,
            dk_bytes,
            secret_poly,
            blinding_poly,
            share_salts,
            blinding_salts,
            poly_salt,
            round1_contribution,
        })
    }

    #[inline]
    pub fn participant_id(&self) -> u32 {
        self.participant_id
    }

    #[inline]
    pub fn round1_contribution(&self) -> &DkgRound1Contribution {
        &self.round1_contribution
    }

    /// Retorna una copia mutable de la contribución de Ronda 1 firmada con `sign_fn` (R2-A02).
    pub fn signed_round1_contribution<F, E>(&self, sign_fn: F) -> Result<DkgRound1Contribution, ThresholdError>
    where
        F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
        E: core::fmt::Display,
    {
        let mut c = self.round1_contribution.clone();
        c.sign_with(sign_fn)?;
        Ok(c)
    }

    /// Ronda 2: verifica todas las contribuciones de Ronda 1 y encapsula las cuotas para cada participante.
    /// Ronda 2 interna (solo invocable tras verificar firmas de Ronda 1 en `create_round2_packages_signed`).
    fn create_round2_packages<R: RngCore + CryptoRng>(
        &self,
        round1_contributions: &[DkgRound1Contribution],
        rng: &mut R,
    ) -> Result<Vec<DkgRound2Package>, ThresholdError> {
        Self::validate_round1_set(round1_contributions, self.threshold, self.total_participants, &self.session_id)?;

        let mut packages = Vec::with_capacity(self.total_participants);
        for contrib in round1_contributions {
            let target_id = contrib.participant_id;
            let ek_arr: [u8; 1568] = contrib
                .pqc_encaps_key
                .as_slice()
                .try_into()
                .map_err(|_| {
                    ThresholdError::Serialization(
                        "Longitud inválida de clave ML-KEM-1024 en Ronda 1 DKG".into(),
                    )
                })?;
            let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr).map_err(|e| {
                ThresholdError::Serialization(format!("Clave ML-KEM-1024 inválida en DKG: {e:?}"))
            })?;
            let (ss, ct) = ek.try_encaps_with_rng(rng).map_err(|e| {
                ThresholdError::Serialization(format!("Error encapsulando cuota DKG: {e:?}"))
            })?;

            let share_val = Zeroizing::new(
                self.secret_poly
                    .evaluate(FieldElement::from_u64(target_id as u64)),
            );
            let salt = self.share_salts.get(&target_id).ok_or(
                ThresholdError::InvalidParticipantId(target_id),
            )?;
            let blind_val = Zeroizing::new(
                self.blinding_poly
                    .evaluate(FieldElement::from_u64(target_id as u64)),
            );
            let rsalt = self.blinding_salts.get(&target_id).ok_or(
                ThresholdError::InvalidParticipantId(target_id),
            )?;

            let mut payload128 = Zeroizing::new([0u8; 128]);
            payload128[0..32].copy_from_slice(&share_val.to_bytes());
            payload128[32..64].copy_from_slice(salt);
            payload128[64..96].copy_from_slice(&blind_val.to_bytes());
            payload128[96..128].copy_from_slice(rsalt);

            let ss_bytes = Zeroizing::new(ss.into_bytes());
            let ctx = Self::wrap_context(&self.session_id, self.participant_id, target_id);
            let encrypted_share = wrap_dkg_payload128(&ss_bytes, &ctx, &payload128);

            packages.push(DkgRound2Package {
                from_participant: self.participant_id,
                to_participant: target_id,
                session_id: self.session_id,
                kem_ciphertext: ct.into_bytes().to_vec(),
                encrypted_share,
                sender_signature: Vec::new(),
            });
        }

        Ok(packages)
    }

    /// Ronda 2 autenticada: verifica TODAS las firmas PQC de Ronda 1 ANTES de encapsular cuotas
    /// secretas (cierra ALTA-01) y firma criptográficamente todos los paquetes de Ronda 2 (R2-A02).
    pub fn create_round2_packages_signed<R, F, E>(
        &self,
        round1_contributions: &[DkgRound1Contribution],
        participant_public_keys: &BTreeMap<u32, Vec<u8>>,
        rng: &mut R,
        mut sign_fn: F,
    ) -> Result<Vec<DkgRound2Package>, ThresholdError>
    where
        R: RngCore + CryptoRng,
        F: FnMut(&[u8]) -> Result<Vec<u8>, E>,
        E: core::fmt::Display,
    {
        for c in round1_contributions {
            let pk = participant_public_keys
                .get(&c.participant_id)
                .ok_or(ThresholdError::InvalidParticipantId(c.participant_id))?;
            c.verify_signature(pk)?;
        }
        let mut pkgs = self.create_round2_packages(round1_contributions, rng)?;
        for pkg in &mut pkgs {
            let digest = pkg.signing_digest();
            pkg.sender_signature = sign_fn(digest.as_bytes()).map_err(|e| {
                ThresholdError::Serialization(format!("Error firmando DKG Ronda 2: {e}"))
            })?;
        }
        Ok(pkgs)
    }

    /// Finaliza el DKG con verificación obligatoria de firmas PQC en Ronda 1 y Ronda 2 (R2-A02 + R2-C02).
    pub fn finalize_authenticated(
        &self,
        round1_contributions: &[DkgRound1Contribution],
        incoming_packages: &[DkgRound2Package],
        participant_public_keys: &BTreeMap<u32, Vec<u8>>,
    ) -> Result<(ThresholdKeySet, DistributedPrivateShare), ThresholdError> {
        for c in round1_contributions {
            let pk = participant_public_keys
                .get(&c.participant_id)
                .ok_or(ThresholdError::InvalidParticipantId(c.participant_id))?;
            c.verify_signature(pk)?;
        }
        // AUD6-M02: Filtrar paquetes de otras sesiones, emisores desconocidos, firmas forjadas
        // y retransmisiones idénticas (deduplicadas por `signing_digest()`) igual que en
        // `audit_incoming_packages_authenticated`, preservando el rechazo de equivocaciones reales.
        let mut verified_pkgs = Vec::with_capacity(incoming_packages.len());
        let mut seen_digests: HashSet<Hash512> = HashSet::with_capacity(incoming_packages.len());
        for pkg in incoming_packages {
            if pkg.to_participant != self.participant_id {
                continue;
            }
            if pkg.session_id != self.session_id {
                continue;
            }
            // AUD7-B02: Ignorar emisores fuera del comité DKG activo (1..=total_participants)
            if pkg.from_participant == 0 || (pkg.from_participant as usize) > self.total_participants {
                continue;
            }
            let Some(pk) = participant_public_keys.get(&pkg.from_participant) else {
                continue;
            };
            if pkg.verify_signature(pk).is_err() {
                continue;
            }
            if !seen_digests.insert(pkg.signing_digest()) {
                continue;
            }
            verified_pkgs.push(pkg.clone());
        }
        self.finalize(round1_contributions, &verified_pkgs)
    }

    /// Finaliza el DKG internamente (solo invocable tras autenticación en `finalize_authenticated`).
    fn finalize(
        &self,
        round1_contributions: &[DkgRound1Contribution],
        incoming_packages: &[DkgRound2Package],
    ) -> Result<(ThresholdKeySet, DistributedPrivateShare), ThresholdError> {
        Self::validate_round1_set(round1_contributions, self.threshold, self.total_participants, &self.session_id)?;

        let dk_arr: Zeroizing<[u8; 3168]> = Zeroizing::new(
            self.dk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| ThresholdError::Serialization("DecapsKey local inválida en DKG".into()))?,
        );
        let dk = ml_kem_1024::DecapsKey::try_from_bytes(*dk_arr).map_err(|e| {
            ThresholdError::Serialization(format!("DecapsKey local corrupta en DKG: {e:?}"))
        })?;

        let mut r1_by_dealer: BTreeMap<u32, &DkgRound1Contribution> = BTreeMap::new();
        for c in round1_contributions {
            r1_by_dealer.insert(c.participant_id, c);
        }

        let mut seen_dealers = HashSet::with_capacity(self.total_participants);
        let mut aggregated = Zeroizing::new(FieldElement::ZERO);
        let my_x = FieldElement::from_u64(self.participant_id as u64);

        for pkg in incoming_packages {
            if pkg.to_participant != self.participant_id {
                continue;
            }
            if pkg.session_id != self.session_id {
                return Err(ThresholdError::InvalidVssShare {
                    participant_id: pkg.from_participant,
                });
            }
            if !seen_dealers.insert(pkg.from_participant) {
                return Err(ThresholdError::InvalidVssShare {
                    participant_id: pkg.from_participant,
                });
            }
            let dealer_r1 = r1_by_dealer
                .get(&pkg.from_participant)
                .ok_or(ThresholdError::InvalidParticipantId(pkg.from_participant))?;

            let expected_comm = dealer_r1
                .share_commitments
                .iter()
                .find(|(tid, _)| *tid == self.participant_id)
                .map(|(_, h)| *h)
                .ok_or(ThresholdError::InvalidVssShare {
                    participant_id: pkg.from_participant,
                })?;
            let expected_blind_comm = dealer_r1
                .blinding_share_commitments
                .iter()
                .find(|(tid, _)| *tid == self.participant_id)
                .map(|(_, h)| *h)
                .ok_or(ThresholdError::InvalidVssShare {
                    participant_id: pkg.from_participant,
                })?;

            let kem_ct_arr: [u8; 1568] =
                pkg.kem_ciphertext.as_slice().try_into().map_err(|_| {
                    ThresholdError::InvalidVssShare {
                        participant_id: pkg.from_participant,
                    }
                })?;
            let kem_ct = ml_kem_1024::CipherText::try_from_bytes(kem_ct_arr).map_err(|_| {
                ThresholdError::InvalidVssShare {
                    participant_id: pkg.from_participant,
                }
            })?;

            let ss = Zeroizing::new(
                dk.try_decaps(&kem_ct)
                    .map_err(|_| ThresholdError::InvalidVssShare {
                        participant_id: pkg.from_participant,
                    })?
                    .into_bytes(),
            );

            let ctx = Self::wrap_context(&self.session_id, pkg.from_participant, self.participant_id);
            let plain128 = Zeroizing::new(
                unwrap_dkg_payload128(&ss, &ctx, &pkg.encrypted_share).map_err(|_| {
                    ThresholdError::InvalidVssShare {
                        participant_id: pkg.from_participant,
                    }
                })?,
            );

            let mut val_bytes = Zeroizing::new([0u8; 32]);
            val_bytes.copy_from_slice(&plain128[0..32]);
            let mut salt = Zeroizing::new([0u8; 32]);
            salt.copy_from_slice(&plain128[32..64]);
            let mut rval_bytes = Zeroizing::new([0u8; 32]);
            rval_bytes.copy_from_slice(&plain128[64..96]);
            let mut rsalt = Zeroizing::new([0u8; 32]);
            rsalt.copy_from_slice(&plain128[96..128]);

            let Some(mut share_val) = FieldElement::from_canonical_bytes(&val_bytes) else {
                return Err(ThresholdError::InvalidVssShare {
                    participant_id: pkg.from_participant,
                });
            };
            let Some(mut blind_val) = FieldElement::from_canonical_bytes(&rval_bytes) else {
                share_val.zeroize();
                return Err(ThresholdError::InvalidVssShare {
                    participant_id: pkg.from_participant,
                });
            };

            let computed_comm =
                Self::commit_dkg_share(pkg.from_participant, self.participant_id, &share_val, &salt);
            let computed_blind_comm =
                Self::commit_dkg_blinding(pkg.from_participant, self.participant_id, &blind_val, &rsalt);

            if computed_comm != expected_comm || computed_blind_comm != expected_blind_comm {
                share_val.zeroize();
                blind_val.zeroize();
                return Err(ThresholdError::InvalidVssShare {
                    participant_id: pkg.from_participant,
                });
            }

            // R2-C02: Verificación criptográfica de grado < t: r_i(j) + alpha_i * f_i(j) == z_i(j)
            let alpha = Self::derive_low_degree_challenge(
                dealer_r1.participant_id,
                &dealer_r1.session_id,
                self.threshold,
                self.total_participants,
                &dealer_r1.pqc_encaps_key,
                &dealer_r1.polynomial_commitment,
                &dealer_r1.share_commitments,
                &dealer_r1.blinding_share_commitments,
            );
            let expected_z = Self::eval_poly_coeffs(&dealer_r1.low_degree_response_coeffs, my_x);
            let lhs = blind_val + alpha * share_val;
            blind_val.zeroize();
            if lhs != expected_z {
                share_val.zeroize();
                return Err(ThresholdError::InvalidVssShare {
                    participant_id: pkg.from_participant,
                });
            }

            *aggregated = *aggregated + share_val;
            share_val.zeroize();
        }

        if seen_dealers.len() != self.total_participants {
            return Err(ThresholdError::InsufficientShares {
                available: seen_dealers.len(),
                required: self.total_participants,
            });
        }

        let mut transcript_buf = Vec::new();
        transcript_buf.extend_from_slice(self.session_id.as_bytes());
        transcript_buf.extend_from_slice(&(self.threshold as u32).to_le_bytes());
        transcript_buf.extend_from_slice(&(self.total_participants as u32).to_le_bytes());

        let mut pqc_encaps_keys = Vec::with_capacity(self.total_participants);
        for (&pid, c) in &r1_by_dealer {
            if c.polynomial_commitment.is_zero() {
                return Err(ThresholdError::InvalidVssShare { participant_id: pid });
            }
            pqc_encaps_keys.push((pid, c.pqc_encaps_key.clone()));
            transcript_buf.extend_from_slice(&pid.to_le_bytes());
            transcript_buf.extend_from_slice(&c.pqc_encaps_key);
            transcript_buf.extend_from_slice(c.polynomial_commitment.as_bytes());
            for (tid, h) in &c.share_commitments {
                transcript_buf.extend_from_slice(&tid.to_le_bytes());
                transcript_buf.extend_from_slice(h.as_bytes());
            }
            for (tid, h) in &c.blinding_share_commitments {
                transcript_buf.extend_from_slice(&tid.to_le_bytes());
                transcript_buf.extend_from_slice(h.as_bytes());
            }
            for coeff in &c.low_degree_response_coeffs {
                transcript_buf.extend_from_slice(&coeff.to_bytes());
            }
        }
        let dkg_transcript_hash = hash512_with_domain(DOMAIN_DKG_TRANSCRIPT, &transcript_buf);
        let key_set = ThresholdKeySet::from_public_keys(self.threshold, pqc_encaps_keys)?;

        let priv_share = DistributedPrivateShare {
            kem_share: PrivateShare::new(self.participant_id, self.dk_bytes.clone()),
            aggregated_secret_share: *aggregated,
            dkg_transcript_hash,
        };

        if key_set.get_encaps_key(self.participant_id) != Some(self.ek_bytes.as_slice()) {
            return Err(ThresholdError::InvalidParticipantId(self.participant_id));
        }

        Ok((key_set, priv_share))
    }

    /// AUD-M01: Audita paquetes de Ronda 2 con verificación obligatoria de firmas PQC de Ronda 1 y Ronda 2
    /// y coincidencia de `session_id` antes de emitir cualquier `DkgComplaint` (evita inculpación falsificada).
    pub fn audit_incoming_packages_authenticated(
        &self,
        round1_contributions: &[DkgRound1Contribution],
        incoming_packages: &[DkgRound2Package],
        participant_public_keys: &BTreeMap<u32, Vec<u8>>,
    ) -> Result<Vec<DkgComplaint>, ThresholdError> {
        for c in round1_contributions {
            let pk = participant_public_keys
                .get(&c.participant_id)
                .ok_or(ThresholdError::InvalidParticipantId(c.participant_id))?;
            c.verify_signature(pk)?;
        }
        let mut verified_pkgs = Vec::with_capacity(incoming_packages.len());
        let mut seen_digests: HashSet<Hash512> = HashSet::with_capacity(incoming_packages.len());
        for pkg in incoming_packages {
            if pkg.to_participant != self.participant_id {
                continue;
            }
            // AUD5-A03: Ignorar paquetes de otras sesiones/épocas antes de auditar para impedir framing por replay.
            if pkg.session_id != self.session_id {
                continue;
            }
            // AUD7-B02: Ignorar emisores fuera del comité DKG activo (1..=total_participants)
            if pkg.from_participant == 0 || (pkg.from_participant as usize) > self.total_participants {
                continue;
            }
            // AUD5-M02: Descartar silenciosamente emisores desconocidos sin abortar la auditoría.
            let Some(pk) = participant_public_keys.get(&pkg.from_participant) else {
                continue;
            };
            // Ignorar paquetes falsificados sin firma auténtica del dealer (no emitir queja falsa contra dealer honesto)
            if pkg.verify_signature(pk).is_err() {
                continue;
            }
            // AUD5-A03: Deduplicar retransmisiones idénticas de red; solo dos payloads distintos firmados
            // por el mismo dealer en esta sesión constituyen equivocación real.
            if !seen_digests.insert(pkg.signing_digest()) {
                continue;
            }
            verified_pkgs.push(pkg.clone());
        }
        self.audit_incoming_packages(round1_contributions, &verified_pkgs)
    }

    /// Audita todos los paquetes de Ronda 2 entrantes (interno; usar `audit_incoming_packages_authenticated`).
    fn audit_incoming_packages(
        &self,
        round1_contributions: &[DkgRound1Contribution],
        incoming_packages: &[DkgRound2Package],
    ) -> Result<Vec<DkgComplaint>, ThresholdError> {
        Self::validate_round1_set(round1_contributions, self.threshold, self.total_participants, &self.session_id)?;

        let dk_arr: Zeroizing<[u8; 3168]> = Zeroizing::new(
            self.dk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| ThresholdError::Serialization("DecapsKey local inválida en DKG".into()))?,
        );
        let dk = ml_kem_1024::DecapsKey::try_from_bytes(*dk_arr).map_err(|e| {
            ThresholdError::Serialization(format!("DecapsKey local corrupta en DKG: {e:?}"))
        })?;

        let mut r1_by_dealer: BTreeMap<u32, &DkgRound1Contribution> = BTreeMap::new();
        for c in round1_contributions {
            r1_by_dealer.insert(c.participant_id, c);
        }

        let mut complaints = Vec::new();
        let mut seen_dealers = HashSet::with_capacity(self.total_participants);
        let my_x = FieldElement::from_u64(self.participant_id as u64);

        for pkg in incoming_packages {
            if pkg.to_participant != self.participant_id {
                continue;
            }
            if pkg.session_id != self.session_id {
                complaints.push(DkgComplaint {
                    complainant_id: self.participant_id,
                    accused_dealer_id: pkg.from_participant,
                    reason: "session_id de paquete Ronda 2 no coincide con la sesión activa".into(),
                });
                continue;
            }
            if !seen_dealers.insert(pkg.from_participant) {
                complaints.push(DkgComplaint {
                    complainant_id: self.participant_id,
                    accused_dealer_id: pkg.from_participant,
                    reason: "Paquete de Ronda 2 duplicado del mismo dealer".into(),
                });
                continue;
            }
            let Some(dealer_r1) = r1_by_dealer.get(&pkg.from_participant) else {
                complaints.push(DkgComplaint {
                    complainant_id: self.participant_id,
                    accused_dealer_id: pkg.from_participant,
                    reason: "Dealer inexistente en Ronda 1".into(),
                });
                continue;
            };
            let Some(expected_comm) = dealer_r1
                .share_commitments
                .iter()
                .find(|(tid, _)| *tid == self.participant_id)
                .map(|(_, h)| *h)
            else {
                complaints.push(DkgComplaint {
                    complainant_id: self.participant_id,
                    accused_dealer_id: pkg.from_participant,
                    reason: "Compromiso faltante para este participante en Ronda 1".into(),
                });
                continue;
            };
            let Some(expected_blind_comm) = dealer_r1
                .blinding_share_commitments
                .iter()
                .find(|(tid, _)| *tid == self.participant_id)
                .map(|(_, h)| *h)
            else {
                complaints.push(DkgComplaint {
                    complainant_id: self.participant_id,
                    accused_dealer_id: pkg.from_participant,
                    reason: "Compromiso de cegado faltante para este participante en Ronda 1".into(),
                });
                continue;
            };
            let Ok(kem_ct_arr): Result<[u8; 1568], _> = pkg.kem_ciphertext.as_slice().try_into()
            else {
                complaints.push(DkgComplaint {
                    complainant_id: self.participant_id,
                    accused_dealer_id: pkg.from_participant,
                    reason: "Longitud de ciphertext ML-KEM-1024 inválida".into(),
                });
                continue;
            };
            let Ok(kem_ct) = ml_kem_1024::CipherText::try_from_bytes(kem_ct_arr) else {
                complaints.push(DkgComplaint {
                    complainant_id: self.participant_id,
                    accused_dealer_id: pkg.from_participant,
                    reason: "Ciphertext ML-KEM-1024 malformado".into(),
                });
                continue;
            };
            let Ok(ss_obj) = dk.try_decaps(&kem_ct) else {
                complaints.push(DkgComplaint {
                    complainant_id: self.participant_id,
                    accused_dealer_id: pkg.from_participant,
                    reason: "Fallo al desencapsular ML-KEM-1024".into(),
                });
                continue;
            };
            let ss = Zeroizing::new(ss_obj.into_bytes());
            let ctx = Self::wrap_context(&self.session_id, pkg.from_participant, self.participant_id);
            let Ok(plain128) = unwrap_dkg_payload128(&ss, &ctx, &pkg.encrypted_share).map(Zeroizing::new) else {
                complaints.push(DkgComplaint {
                    complainant_id: self.participant_id,
                    accused_dealer_id: pkg.from_participant,
                    reason: "Autenticación AEAD fallida al desenvolver cuota DKG".into(),
                });
                continue;
            };
            let mut val_bytes = Zeroizing::new([0u8; 32]);
            val_bytes.copy_from_slice(&plain128[0..32]);
            let mut salt = Zeroizing::new([0u8; 32]);
            salt.copy_from_slice(&plain128[32..64]);
            let mut rval_bytes = Zeroizing::new([0u8; 32]);
            rval_bytes.copy_from_slice(&plain128[64..96]);
            let mut rsalt = Zeroizing::new([0u8; 32]);
            rsalt.copy_from_slice(&plain128[96..128]);

            let share_opt = FieldElement::from_canonical_bytes(&val_bytes).map(Zeroizing::new);
            let blind_opt = FieldElement::from_canonical_bytes(&rval_bytes).map(Zeroizing::new);
            let (Some(mut share_val), Some(mut blind_val)) = (share_opt, blind_opt) else {
                complaints.push(DkgComplaint {
                    complainant_id: self.participant_id,
                    accused_dealer_id: pkg.from_participant,
                    reason: "Cuota o cegado fuera de forma canónica en F_p".into(),
                });
                continue;
            };

            let computed_comm =
                Self::commit_dkg_share(pkg.from_participant, self.participant_id, &share_val, &salt);
            let computed_blind_comm =
                Self::commit_dkg_blinding(pkg.from_participant, self.participant_id, &blind_val, &rsalt);
            let alpha = Self::derive_low_degree_challenge(
                dealer_r1.participant_id,
                &dealer_r1.session_id,
                self.threshold,
                self.total_participants,
                &dealer_r1.pqc_encaps_key,
                &dealer_r1.polynomial_commitment,
                &dealer_r1.share_commitments,
                &dealer_r1.blinding_share_commitments,
            );
            let expected_z = Self::eval_poly_coeffs(&dealer_r1.low_degree_response_coeffs, my_x);
            let low_deg_ok = (*blind_val + alpha * *share_val) == expected_z;
            share_val.zeroize();
            blind_val.zeroize();

            if computed_comm != expected_comm || computed_blind_comm != expected_blind_comm {
                complaints.push(DkgComplaint {
                    complainant_id: self.participant_id,
                    accused_dealer_id: pkg.from_participant,
                    reason: "La cuota descifrada no coincide con el compromiso de Ronda 1".into(),
                });
            } else if !low_deg_ok {
                complaints.push(DkgComplaint {
                    complainant_id: self.participant_id,
                    accused_dealer_id: pkg.from_participant,
                    reason: "Prueba Sigma PQ de grado < t fallida para el polinomio del dealer".into(),
                });
            }
        }

        for dealer_id in r1_by_dealer.keys() {
            if !seen_dealers.contains(dealer_id) {
                complaints.push(DkgComplaint {
                    complainant_id: self.participant_id,
                    accused_dealer_id: *dealer_id,
                    reason: "Dealer omitió el envío de paquete en Ronda 2".into(),
                });
            }
        }

        Ok(complaints)
    }

    /// Verifica algebraicamente que un conjunto de cuotas reveladas de un dealer satisfacen
    /// simultáneamente sus compromisos de Ronda 1 y pertenecen a un único polinomio de grado `< threshold`.
    pub fn verify_dealer_shares_consistency(
        dealer_r1: &DkgRound1Contribution,
        revealed_shares: &[DkgRevealedShare],
        threshold: usize,
    ) -> Result<bool, ThresholdError> {
        if threshold == 0 {
            return Err(ThresholdError::InvalidThreshold {
                threshold,
                total: revealed_shares.len(),
            });
        }
        let mut points = Vec::with_capacity(revealed_shares.len());
        let mut seen_targets = HashSet::with_capacity(revealed_shares.len());

        for rs in revealed_shares {
            if rs.dealer_id != dealer_r1.participant_id || rs.target_id == 0 {
                return Err(ThresholdError::InvalidVssShare {
                    participant_id: dealer_r1.participant_id,
                });
            }
            if !seen_targets.insert(rs.target_id) {
                return Err(ThresholdError::InvalidVssShare {
                    participant_id: dealer_r1.participant_id,
                });
            }
            let expected_comm = dealer_r1
                .share_commitments
                .iter()
                .find(|(tid, _)| *tid == rs.target_id)
                .map(|(_, h)| *h)
                .ok_or(ThresholdError::InvalidVssShare {
                    participant_id: dealer_r1.participant_id,
                })?;
            let computed =
                Self::commit_dkg_share(rs.dealer_id, rs.target_id, &rs.value, &rs.salt);
            if computed != expected_comm {
                return Ok(false);
            }
            points.push((rs.target_id, rs.value));
        }

        FeldmanVss::verify_degree_consistency(threshold, &points)
    }

    fn validate_round1_set(
        contributions: &[DkgRound1Contribution],
        expected_threshold: usize,
        expected_total: usize,
        expected_session_id: &Hash512,
    ) -> Result<(), ThresholdError> {
        if contributions.len() != expected_total {
            return Err(ThresholdError::InsufficientShares {
                available: contributions.len(),
                required: expected_total,
            });
        }
        let mut seen = HashSet::with_capacity(expected_total);
        for c in contributions {
            if c.participant_id == 0 || (c.participant_id as usize) > expected_total {
                return Err(ThresholdError::InvalidParticipantId(c.participant_id));
            }
            if &c.session_id != expected_session_id {
                return Err(ThresholdError::InvalidVssShare {
                    participant_id: c.participant_id,
                });
            }
            if !seen.insert(c.participant_id) {
                return Err(ThresholdError::InvalidParticipantId(c.participant_id));
            }
            if c.polynomial_commitment.is_zero() {
                return Err(ThresholdError::InvalidVssShare {
                    participant_id: c.participant_id,
                });
            }
            let ek_arr: [u8; 1568] = c.pqc_encaps_key.as_slice().try_into().map_err(|_| {
                ThresholdError::Serialization(
                    "Clave pública ML-KEM-1024 con longitud inválida en Ronda 1 DKG".into(),
                )
            })?;
            ml_kem_1024::EncapsKey::try_from_bytes(ek_arr).map_err(|e| {
                ThresholdError::Serialization(format!(
                    "Clave pública ML-KEM-1024 malformada en Ronda 1 DKG: {e:?}"
                ))
            })?;
            if c.share_commitments.len() != expected_total
                || c.blinding_share_commitments.len() != expected_total
                || c.low_degree_response_coeffs.len() != expected_threshold
            {
                return Err(ThresholdError::InvalidVssShare {
                    participant_id: c.participant_id,
                });
            }
            let mut seen_targets = HashSet::with_capacity(expected_total);
            for (tid, _) in &c.share_commitments {
                if *tid == 0 || (*tid as usize) > expected_total || !seen_targets.insert(*tid) {
                    return Err(ThresholdError::InvalidVssShare {
                        participant_id: c.participant_id,
                    });
                }
            }
            let mut seen_blind_targets = HashSet::with_capacity(expected_total);
            for (tid, _) in &c.blinding_share_commitments {
                if *tid == 0 || (*tid as usize) > expected_total || !seen_blind_targets.insert(*tid) {
                    return Err(ThresholdError::InvalidVssShare {
                        participant_id: c.participant_id,
                    });
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod dkg_auth_tests {
    use super::*;
    use rand_core::OsRng;
    use rots_crypto_pqc::MlDsa87KeyPair;

    #[test]
    fn test_authenticated_dkg_roundtrip_and_mitm_rejected() {
        let mut rng = OsRng;
        let session = rots_crypto_hash::hash512(b"dkg-auth-session-v1");
        let n = 3usize;
        let t = 2usize;

        let mut kps = BTreeMap::new();
        let mut pks = BTreeMap::new();
        let mut participants = Vec::new();
        for id in 1..=(n as u32) {
            let kp = MlDsa87KeyPair::generate().unwrap();
            pks.insert(id, kp.public_key().as_bytes().to_vec());
            kps.insert(id, kp);
            participants.push(DkgParticipant::new_with_session(id, t, n, session, &mut rng).unwrap());
        }

        let r1: Vec<DkgRound1Contribution> = participants
            .iter()
            .map(|p| {
                let kp = &kps[&p.participant_id()];
                p.signed_round1_contribution(|msg| kp.sign(msg).map(|s| s.as_bytes().to_vec()))
                    .unwrap()
            })
            .collect();

        // MitM que sustituye pqc_encaps_key en Ronda 1 debe fallar ANTES de encapsular Ronda 2
        let mut tampered_r1 = r1.clone();
        tampered_r1[0].pqc_encaps_key[0] ^= 0xFF;
        let kp1 = &kps[&1];
        assert!(participants[0]
            .create_round2_packages_signed(&tampered_r1, &pks, &mut rng, |msg| {
                kp1.sign(msg).map(|s| s.as_bytes().to_vec())
            })
            .is_err());

        // Flujo autenticado legítimo debe completar sin errores (CRIT-04 + ALTA-01)
        let mut all_r2 = Vec::new();
        for p in &participants {
            let kp = &kps[&p.participant_id()];
            let pkgs = p
                .create_round2_packages_signed(&r1, &pks, &mut rng, |msg| {
                    kp.sign(msg).map(|s| s.as_bytes().to_vec())
                })
                .unwrap();
            all_r2.extend(pkgs);
        }

        for p in &participants {
            let (_ks, _share) = p.finalize_authenticated(&r1, &all_r2, &pks).unwrap();
        }
    }

    #[test]
    fn test_aud5_a03_m02_audit_ignores_cross_epoch_replay_duplicates_and_unknown_sender() {
        let mut rng = rand_core::OsRng;
        let t = 2;
        let n = 3;
        let session_curr = Hash512::from_bytes([0x22u8; 64]);
        let session_old = Hash512::from_bytes([0x11u8; 64]);

        let mut pks: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let mut kps: BTreeMap<u32, MlDsa87KeyPair> = BTreeMap::new();
        let mut curr_participants = Vec::new();
        let mut old_participants = Vec::new();
        for id in 1..=(n as u32) {
            let kp = MlDsa87KeyPair::generate().unwrap();
            pks.insert(id, kp.public_key().as_bytes().to_vec());
            kps.insert(id, kp);
            curr_participants.push(DkgParticipant::new_with_session(id, t, n, session_curr, &mut rng).unwrap());
            old_participants.push(DkgParticipant::new_with_session(id, t, n, session_old, &mut rng).unwrap());
        }

        let r1_curr: Vec<DkgRound1Contribution> = curr_participants
            .iter()
            .map(|p| {
                let kp = &kps[&p.participant_id()];
                p.signed_round1_contribution(|msg| kp.sign(msg).map(|s| s.as_bytes().to_vec()))
                    .unwrap()
            })
            .collect();
        let r1_old: Vec<DkgRound1Contribution> = old_participants
            .iter()
            .map(|p| {
                let kp = &kps[&p.participant_id()];
                p.signed_round1_contribution(|msg| kp.sign(msg).map(|s| s.as_bytes().to_vec()))
                    .unwrap()
            })
            .collect();

        let kp1 = &kps[&1];
        let curr_pkgs = curr_participants[0]
            .create_round2_packages_signed(&r1_curr, &pks, &mut rng, |msg| {
                kp1.sign(msg).map(|s| s.as_bytes().to_vec())
            })
            .unwrap();
        let old_pkgs = old_participants[0]
            .create_round2_packages_signed(&r1_old, &pks, &mut rng, |msg| {
                kp1.sign(msg).map(|s| s.as_bytes().to_vec())
            })
            .unwrap();

        let valid_for_p2 = curr_pkgs.iter().find(|p| p.to_participant == 2).unwrap().clone();
        let replayed_old_for_p2 = old_pkgs.iter().find(|p| p.to_participant == 2).unwrap().clone();
        let mut unknown_sender = valid_for_p2.clone();
        unknown_sender.from_participant = 99_999;

        // Replay de sesión antigua + duplicado idéntico + emisor desconocido NO deben inculpar al dealer 1 ni abortar
        let incoming = vec![
            valid_for_p2.clone(),
            valid_for_p2,
            replayed_old_for_p2,
            unknown_sender,
        ];
        let complaints = curr_participants[1]
            .audit_incoming_packages_authenticated(&r1_curr, &incoming, &pks)
            .expect("auditoría no debe abortar por emisor desconocido");
        assert!(
            !complaints.iter().any(|c| c.accused_dealer_id == 1),
            "Dealer honesto 1 no debe ser inculpado por replay o duplicado idéntico: {complaints:?}"
        );
    }

    #[test]
    fn test_aud6_m02_finalize_authenticated_ignores_replay_forged_and_duplicate() {
        use rots_crypto_pqc::MlDsa87KeyPair;

        let mut rng = OsRng;
        let t = 2usize;
        let n = 3usize;
        let session_curr = Hash512::from_bytes([0xC1u8; 64]);
        let session_old = Hash512::from_bytes([0xC2u8; 64]);

        let mut kps: BTreeMap<u32, MlDsa87KeyPair> = BTreeMap::new();
        let mut pks: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let mut curr_participants = Vec::new();
        let mut old_participants = Vec::new();
        for id in 1..=(n as u32) {
            let kp = MlDsa87KeyPair::generate().unwrap();
            pks.insert(id, kp.public_key().as_bytes().to_vec());
            kps.insert(id, kp);
            curr_participants.push(DkgParticipant::new_with_session(id, t, n, session_curr, &mut rng).unwrap());
            old_participants.push(DkgParticipant::new_with_session(id, t, n, session_old, &mut rng).unwrap());
        }

        let r1_curr: Vec<DkgRound1Contribution> = curr_participants
            .iter()
            .map(|p| {
                let kp = &kps[&p.participant_id()];
                p.signed_round1_contribution(|msg| kp.sign(msg).map(|s| s.as_bytes().to_vec())).unwrap()
            })
            .collect();
        let r1_old: Vec<DkgRound1Contribution> = old_participants
            .iter()
            .map(|p| {
                let kp = &kps[&p.participant_id()];
                p.signed_round1_contribution(|msg| kp.sign(msg).map(|s| s.as_bytes().to_vec())).unwrap()
            })
            .collect();

        let mut incoming_for_p2 = Vec::new();
        for p in &curr_participants {
            let kp = &kps[&p.participant_id()];
            let pkgs = p
                .create_round2_packages_signed(&r1_curr, &pks, &mut rng, |msg| {
                    kp.sign(msg).map(|s| s.as_bytes().to_vec())
                })
                .unwrap();
            for pkg in pkgs {
                if pkg.to_participant == 2 {
                    incoming_for_p2.push(pkg);
                }
            }
        }
        // Inyectar retransmisión idéntica + replay cross-epoch + emisor desconocido + firma forjada
        let dup = incoming_for_p2[0].clone();
        let mut unknown = incoming_for_p2[0].clone();
        unknown.from_participant = 88_888;
        let mut forged = incoming_for_p2[0].clone();
        forged.sender_signature[0] ^= 0xFF;
        let old_pkg = old_participants[0]
            .create_round2_packages_signed(&r1_old, &pks, &mut rng, |msg| {
                kps[&1].sign(msg).map(|s| s.as_bytes().to_vec())
            })
            .unwrap()
            .into_iter()
            .find(|p| p.to_participant == 2)
            .unwrap();

        // AUD7-B02: Inyectar paquete firmado válido de un validador externo (id > total_participants)
        // presente en un mapa superconjunto de claves públicas; debe ignorarse sin abortar.
        let external_id = (n as u32) + 1;
        let external_kp = MlDsa87KeyPair::generate().unwrap();
        let mut superset_pks = pks.clone();
        superset_pks.insert(external_id, external_kp.public_key().as_bytes().to_vec());
        let mut ext_pkg = incoming_for_p2[0].clone();
        ext_pkg.from_participant = external_id;
        ext_pkg.sender_signature = external_kp
            .sign(ext_pkg.signing_digest().as_bytes())
            .unwrap()
            .as_bytes()
            .to_vec();

        incoming_for_p2.push(dup);
        incoming_for_p2.push(unknown);
        incoming_for_p2.push(forged);
        incoming_for_p2.push(old_pkg);
        incoming_for_p2.push(ext_pkg);

        let audit_res = curr_participants[1]
            .audit_incoming_packages_authenticated(&r1_curr, &incoming_for_p2, &superset_pks);
        assert!(
            matches!(audit_res, Ok(ref complaints) if complaints.is_empty()),
            "audit_incoming_packages_authenticated debe ignorar validador externo fuera de 1..=n: {audit_res:?}"
        );

        let res = curr_participants[1].finalize_authenticated(&r1_curr, &incoming_for_p2, &superset_pks);
        assert!(res.is_ok(), "finalize_authenticated debe ignorar ruido no autenticado, duplicados y validadores externos: {res:?}");
    }

    #[test]
    fn test_aud10_m08_dkg_validate_round1_rejects_zero_commitment() {
        let mut rng = OsRng;
        let session = rots_crypto_hash::hash512(b"dkg-aud10-m08-zero-comm");
        let n = 3usize;
        let t = 2usize;

        let participants: Vec<DkgParticipant> = (1..=n as u32)
            .map(|id| DkgParticipant::new_with_session(id, t, n, session, &mut rng).unwrap())
            .collect();
        let mut r1: Vec<DkgRound1Contribution> = participants
            .iter()
            .map(|p| p.round1_contribution().clone())
            .collect();

        // Forjar un compromiso polinomial nulo (0) en la contribución del participante 1
        r1[0].polynomial_commitment = Hash512::ZERO;
        assert!(r1[0].polynomial_commitment.is_zero());

        let err = DkgParticipant::validate_round1_set(&r1, t, n, &session);
        assert!(
            matches!(err, Err(ThresholdError::InvalidVssShare { participant_id: 1 })),
            "AUD10-M08: validate_round1_set debe rechazar compromiso polinomial cero: {err:?}"
        );
    }
}
