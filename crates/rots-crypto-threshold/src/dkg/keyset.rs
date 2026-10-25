//! Conjunto de claves públicas por umbral y generador de claves distribuidas.

use std::collections::HashMap;
use curve25519_dalek::ristretto::RistrettoPoint;
use rand_core::{CryptoRng, RngCore};

use super::polynomial::Polynomial;
use super::share::PrivateShare;
use super::vss::FeldmanVss;
use crate::error::ThresholdError;

/// Conjunto de parámetros públicos para el esquema de umbral.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdKeySet {
    /// Número mínimo de cuotas requeridas para reconstruir el secreto ($t + 1$).
    pub threshold: usize,
    /// Número total de participantes registrados ($n$).
    pub total_participants: usize,
    /// Clave pública maestra conjunta $Y = a_0 \cdot G$ bajo la cual se cifran las transacciones de la mempool.
    pub master_public_key: RistrettoPoint,
    /// Claves públicas individuales de cada participante $Y_i = s_i \cdot G$.
    pub public_shares: HashMap<u32, RistrettoPoint>,
    /// Compromisos polinomiales de Feldman $[C_0, C_1, \dots, C_t]$.
    pub commitments: Vec<RistrettoPoint>,
}

impl ThresholdKeySet {
    /// Genera un nuevo conjunto de claves por umbral y las correspondientes cuotas privadas para cada participante.
    pub fn generate<R: RngCore + CryptoRng>(
        threshold: usize,
        total_participants: usize,
        rng: &mut R,
    ) -> Result<(Self, Vec<PrivateShare>), ThresholdError> {
        if threshold == 0 || threshold > total_participants {
            return Err(ThresholdError::InvalidThreshold {
                threshold,
                total: total_participants,
            });
        }

        // El grado del polinomio es t = threshold - 1
        let degree = threshold - 1;
        let poly = Polynomial::random(degree, rng);
        let commitments = poly.commitments();
        let master_public_key = commitments[0];

        let mut private_shares = Vec::with_capacity(total_participants);
        let mut public_shares = HashMap::with_capacity(total_participants);

        for id in 1..=(total_participants as u32) {
            let secret_scalar = poly.evaluate(id);
            let share = PrivateShare::new(id, secret_scalar);

            // Verificar la cuota contra los compromisos VSS
            FeldmanVss::verify_share(&share, &commitments)?;

            let public_share = share.public_key_share();
            public_shares.insert(id, public_share);
            private_shares.push(share);
        }

        let key_set = Self {
            threshold,
            total_participants,
            master_public_key,
            public_shares,
            commitments,
        };

        Ok((key_set, private_shares))
    }

    /// Obtiene la clave pública individual de un participante si existe.
    pub fn get_public_share(&self, participant_id: u32) -> Option<RistrettoPoint> {
        self.public_shares.get(&participant_id).copied()
    }
}
