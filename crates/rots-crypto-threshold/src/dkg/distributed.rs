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
use zeroize::Zeroize;

use crate::dkg::keyset::ThresholdKeySet;
use crate::dkg::polynomial::Polynomial;
use crate::dkg::share::PrivateShare;
use crate::dkg::vss::FeldmanVss;
use crate::encryption::encryptor::{unwrap_share_bytes, wrap_share_bytes};
use crate::error::ThresholdError;
use crate::field::FieldElement;

pub const DOMAIN_DKG_SHARE_COMMIT: &[u8] = b"ROTS-DKG-ROUND1-SHARE-COMMIT-V1";
pub const DOMAIN_DKG_TRANSCRIPT: &[u8] = b"ROTS-DKG-TRANSCRIPT-V1";

/// Contribución pública de Ronda 1 emitida por cada participante del DKG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkgRound1Contribution {
    pub participant_id: u32,
    /// Clave pública de encapsulación ML-KEM-1024 (1568 bytes).
    pub pqc_encaps_key: Vec<u8>,
    /// Compromiso hash del polinomio secreto de grado `t - 1`.
    pub polynomial_commitment: Hash512,
    /// Compromisos individuales `(target_participant_id, H(dealer || target || f_dealer(target) || salt))`.
    pub share_commitments: Vec<(u32, Hash512)>,
}

/// Paquete cifrado de Ronda 2 enviado desde `from_participant` hacia `to_participant`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkgRound2Package {
    pub from_participant: u32,
    pub to_participant: u32,
    /// Ciphertext ML-KEM-1024 (1568 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// Cuota `(f_from(to): 32B || salt: 32B)` envuelta con AEAD (80 bytes).
    pub encrypted_share: Vec<u8>,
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
    ek_bytes: Vec<u8>,
    dk_bytes: Vec<u8>,
    secret_poly: Polynomial,
    share_salts: BTreeMap<u32, [u8; 32]>,
    poly_salt: [u8; 32],
    round1_contribution: DkgRound1Contribution,
}

impl Drop for DkgParticipant {
    fn drop(&mut self) {
        self.dk_bytes.zeroize();
        for salt in self.share_salts.values_mut() {
            salt.zeroize();
        }
        self.poly_salt.zeroize();
    }
}

impl DkgParticipant {
    /// Compromiso criptográfico de cuota DKG con separación de dominio dealer -> target.
    pub fn commit_dkg_share(
        dealer_id: u32,
        target_id: u32,
        value: &FieldElement,
        salt: &[u8; 32],
    ) -> Hash512 {
        let mut buf = Vec::with_capacity(4 + 4 + 32 + 32);
        buf.extend_from_slice(&dealer_id.to_le_bytes());
        buf.extend_from_slice(&target_id.to_le_bytes());
        buf.extend_from_slice(&value.to_bytes());
        buf.extend_from_slice(salt);
        hash512_with_domain(DOMAIN_DKG_SHARE_COMMIT, &buf)
    }

    /// Inicia el DKG para `participant_id` en `1..=total_participants` y genera su contribución de Ronda 1.
    pub fn new<R: RngCore + CryptoRng>(
        participant_id: u32,
        threshold: usize,
        total_participants: usize,
        rng: &mut R,
    ) -> Result<Self, ThresholdError> {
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
        let dk_bytes = dk.into_bytes().to_vec();

        let secret = FieldElement::random(rng);
        let secret_poly = Polynomial::random_with_secret(secret, threshold, rng)?;
        let mut poly_salt = [0u8; 32];
        rng.fill_bytes(&mut poly_salt);
        let polynomial_commitment =
            FeldmanVss::commit_polynomial(secret_poly.coefficients(), &poly_salt);

        let mut share_salts = BTreeMap::new();
        let mut share_commitments = Vec::with_capacity(total_participants);
        for target_id in 1..=(total_participants as u32) {
            let mut salt = [0u8; 32];
            rng.fill_bytes(&mut salt);
            let val = secret_poly.evaluate(FieldElement::from_u64(target_id as u64));
            let comm = Self::commit_dkg_share(participant_id, target_id, &val, &salt);
            share_salts.insert(target_id, salt);
            share_commitments.push((target_id, comm));
        }

        let round1_contribution = DkgRound1Contribution {
            participant_id,
            pqc_encaps_key: ek_bytes.clone(),
            polynomial_commitment,
            share_commitments,
        };

        Ok(Self {
            participant_id,
            threshold,
            total_participants,
            ek_bytes,
            dk_bytes,
            secret_poly,
            share_salts,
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

    /// Ronda 2: verifica todas las contribuciones de Ronda 1 y encapsula las cuotas para cada participante.
    pub fn create_round2_packages<R: RngCore + CryptoRng>(
        &self,
        round1_contributions: &[DkgRound1Contribution],
        rng: &mut R,
    ) -> Result<Vec<DkgRound2Package>, ThresholdError> {
        Self::validate_round1_set(round1_contributions, self.total_participants)?;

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

            let mut share_val = self
                .secret_poly
                .evaluate(FieldElement::from_u64(target_id as u64));
            let salt = self.share_salts.get(&target_id).ok_or(
                ThresholdError::InvalidParticipantId(target_id),
            )?;

            let mut payload64 = [0u8; 64];
            payload64[0..32].copy_from_slice(&share_val.to_bytes());
            payload64[32..64].copy_from_slice(salt);
            share_val.zeroize();

            let mut ss_bytes = ss.into_bytes();
            let wrap_id = self.participant_id.wrapping_mul(65537) ^ target_id;
            let encrypted_share = wrap_share_bytes(&ss_bytes, wrap_id, &payload64);
            ss_bytes.zeroize();
            payload64.zeroize();

            packages.push(DkgRound2Package {
                from_participant: self.participant_id,
                to_participant: target_id,
                kem_ciphertext: ct.into_bytes().to_vec(),
                encrypted_share,
            });
        }

        Ok(packages)
    }

    /// Finaliza el DKG: verifica y agrega todas las cuotas entrantes dirigidas a este participante
    /// y deriva el `ThresholdKeySet` canónico + `DistributedPrivateShare`.
    pub fn finalize(
        &self,
        round1_contributions: &[DkgRound1Contribution],
        incoming_packages: &[DkgRound2Package],
    ) -> Result<(ThresholdKeySet, DistributedPrivateShare), ThresholdError> {
        Self::validate_round1_set(round1_contributions, self.total_participants)?;

        let mut dk_arr: [u8; 3168] = self
            .dk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| ThresholdError::Serialization("DecapsKey local inválida en DKG".into()))?;
        let dk = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr).map_err(|e| {
            dk_arr.zeroize();
            ThresholdError::Serialization(format!("DecapsKey local corrupta en DKG: {e:?}"))
        })?;
        dk_arr.zeroize();

        // Mapear contribuciones de Ronda 1 por dealer_id
        let mut r1_by_dealer: BTreeMap<u32, &DkgRound1Contribution> = BTreeMap::new();
        for c in round1_contributions {
            r1_by_dealer.insert(c.participant_id, c);
        }

        // Recolectar paquetes dirigidos a este participante, sin duplicados
        let mut seen_dealers = HashSet::with_capacity(self.total_participants);
        let mut aggregated = FieldElement::ZERO;

        for pkg in incoming_packages {
            if pkg.to_participant != self.participant_id {
                continue;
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

            let mut ss = dk
                .try_decaps(&kem_ct)
                .map_err(|_| ThresholdError::InvalidVssShare {
                    participant_id: pkg.from_participant,
                })?
                .into_bytes();

            let wrap_id = pkg.from_participant.wrapping_mul(65537) ^ self.participant_id;
            let mut plain64 = unwrap_share_bytes(&ss, wrap_id, &pkg.encrypted_share).map_err(|_| {
                ss.zeroize();
                ThresholdError::InvalidVssShare {
                    participant_id: pkg.from_participant,
                }
            })?;
            ss.zeroize();

            let mut val_bytes = [0u8; 32];
            val_bytes.copy_from_slice(&plain64[0..32]);
            let mut salt = [0u8; 32];
            salt.copy_from_slice(&plain64[32..64]);
            plain64.zeroize();

            let val_opt = FieldElement::from_canonical_bytes(&val_bytes);
            val_bytes.zeroize();
            let Some(mut share_val) = val_opt else {
                salt.zeroize();
                return Err(ThresholdError::InvalidVssShare {
                    participant_id: pkg.from_participant,
                });
            };

            let computed_comm =
                Self::commit_dkg_share(pkg.from_participant, self.participant_id, &share_val, &salt);
            salt.zeroize();

            if computed_comm != expected_comm {
                share_val.zeroize();
                return Err(ThresholdError::InvalidVssShare {
                    participant_id: pkg.from_participant,
                });
            }

            aggregated = aggregated + share_val;
            share_val.zeroize();
        }

        if seen_dealers.len() != self.total_participants {
            return Err(ThresholdError::InsufficientShares {
                available: seen_dealers.len(),
                required: self.total_participants,
            });
        }

        // Construir transcript hash determinista de Ronda 1 y el ThresholdKeySet canónico
        let mut transcript_buf = Vec::new();
        transcript_buf.extend_from_slice(&(self.threshold as u32).to_le_bytes());
        transcript_buf.extend_from_slice(&(self.total_participants as u32).to_le_bytes());

        let mut pqc_encaps_keys = Vec::with_capacity(self.total_participants);
        for (&pid, c) in &r1_by_dealer {
            pqc_encaps_keys.push((pid, c.pqc_encaps_key.clone()));
            transcript_buf.extend_from_slice(&pid.to_le_bytes());
            transcript_buf.extend_from_slice(&c.pqc_encaps_key);
            transcript_buf.extend_from_slice(c.polynomial_commitment.as_bytes());
            for (tid, h) in &c.share_commitments {
                transcript_buf.extend_from_slice(&tid.to_le_bytes());
                transcript_buf.extend_from_slice(h.as_bytes());
            }
        }
        let dkg_transcript_hash = hash512_with_domain(DOMAIN_DKG_TRANSCRIPT, &transcript_buf);
        let key_set = ThresholdKeySet::from_public_keys(self.threshold, pqc_encaps_keys)?;

        let priv_share = DistributedPrivateShare {
            kem_share: PrivateShare::new(self.participant_id, self.dk_bytes.clone()),
            aggregated_secret_share: aggregated,
            dkg_transcript_hash,
        };

        // Sanity check: nuestra clave pública está en el key_set
        if key_set.get_encaps_key(self.participant_id) != Some(self.ek_bytes.as_slice()) {
            return Err(ThresholdError::InvalidParticipantId(self.participant_id));
        }

        Ok((key_set, priv_share))
    }

    /// Audita todos los paquetes de Ronda 2 entrantes sin detenerse en el primer error y devuelve
    /// las quejas verificables (`DkgComplaint`) contra cualquier dealer que incumpla el protocolo.
    pub fn audit_incoming_packages(
        &self,
        round1_contributions: &[DkgRound1Contribution],
        incoming_packages: &[DkgRound2Package],
    ) -> Result<Vec<DkgComplaint>, ThresholdError> {
        Self::validate_round1_set(round1_contributions, self.total_participants)?;

        let mut dk_arr: [u8; 3168] = self
            .dk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| ThresholdError::Serialization("DecapsKey local inválida en DKG".into()))?;
        let dk = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr).map_err(|e| {
            dk_arr.zeroize();
            ThresholdError::Serialization(format!("DecapsKey local corrupta en DKG: {e:?}"))
        })?;
        dk_arr.zeroize();

        let mut r1_by_dealer: BTreeMap<u32, &DkgRound1Contribution> = BTreeMap::new();
        for c in round1_contributions {
            r1_by_dealer.insert(c.participant_id, c);
        }

        let mut complaints = Vec::new();
        let mut seen_dealers = HashSet::with_capacity(self.total_participants);

        for pkg in incoming_packages {
            if pkg.to_participant != self.participant_id {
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
            let mut ss = ss_obj.into_bytes();
            let wrap_id = pkg.from_participant.wrapping_mul(65537) ^ self.participant_id;
            let plain_res = unwrap_share_bytes(&ss, wrap_id, &pkg.encrypted_share);
            ss.zeroize();
            let Ok(mut plain64) = plain_res else {
                complaints.push(DkgComplaint {
                    complainant_id: self.participant_id,
                    accused_dealer_id: pkg.from_participant,
                    reason: "Autenticación AEAD fallida al desenvolver cuota DKG".into(),
                });
                continue;
            };
            let mut val_bytes = [0u8; 32];
            val_bytes.copy_from_slice(&plain64[0..32]);
            let mut salt = [0u8; 32];
            salt.copy_from_slice(&plain64[32..64]);
            plain64.zeroize();

            let val_opt = FieldElement::from_canonical_bytes(&val_bytes);
            val_bytes.zeroize();
            let Some(mut share_val) = val_opt else {
                salt.zeroize();
                complaints.push(DkgComplaint {
                    complainant_id: self.participant_id,
                    accused_dealer_id: pkg.from_participant,
                    reason: "Cuota fuera de forma canónica en F_p".into(),
                });
                continue;
            };

            let computed_comm =
                Self::commit_dkg_share(pkg.from_participant, self.participant_id, &share_val, &salt);
            salt.zeroize();
            share_val.zeroize();

            if computed_comm != expected_comm {
                complaints.push(DkgComplaint {
                    complainant_id: self.participant_id,
                    accused_dealer_id: pkg.from_participant,
                    reason: "La cuota descifrada no coincide con el compromiso de Ronda 1".into(),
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
        expected_total: usize,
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
            if !seen.insert(c.participant_id) {
                return Err(ThresholdError::InvalidParticipantId(c.participant_id));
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
            if c.share_commitments.len() != expected_total {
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
        }
        Ok(())
    }
}
