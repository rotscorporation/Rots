//! Comité de validadores, ponderación de votos y cálculo de quórum supermayoritario (> 2/3).

use std::collections::HashMap;
use rots_crypto_hash::{hash512, Hash512};

use crate::error::ConsensusTypeError;
use crate::view::ViewNumber;

/// Información de registro de un validador activo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorInfo {
    /// Identificador del validador (Hash512 canónico de su clave pública post-cuántica).
    pub validator_id: Hash512,
    /// Clave pública post-cuántica en formato serializado.
    pub public_key: Vec<u8>,
    /// Poder de voto (peso o stake).
    pub weight: u64,
}

impl ValidatorInfo {
    /// Construye una nueva información de validador derivando canónicamente su `validator_id` desde la clave pública completa.
    pub fn from_public_key(public_key: Vec<u8>, weight: u64) -> Self {
        let validator_id = hash512(&public_key);
        Self {
            validator_id,
            public_key,
            weight,
        }
    }

    /// Comprueba si la clave pública coincide exactamente con la clave indicada.
    #[inline]
    pub fn matches_public_key(&self, pubkey: &[u8]) -> bool {
        self.public_key.as_slice() == pubkey
    }

    /// Valida que el identificador esté unívoca y criptográficamente enlazado a la clave pública completa.
    #[inline]
    pub fn is_valid(&self) -> bool {
        !self.public_key.is_empty() && self.validator_id == hash512(&self.public_key)
    }
}

impl ValidatorSet {
    /// Calcula la raíz Merkle BLAKE3-512 determinista del comité de validadores para pruebas STARK.
    pub fn merkle_root(&self) -> Hash512 {
        let leaves: Vec<Hash512> = self
            .validators
            .iter()
            .map(|v| {
                let mut buf = Vec::with_capacity(64 + 8);
                buf.extend_from_slice(v.validator_id.as_bytes());
                buf.extend_from_slice(&v.weight.to_le_bytes());
                hash512(&buf)
            })
            .collect();
        rots_crypto_hash::MerkleTree512::from_leaves(&leaves)
            .map(|t| t.root())
            .unwrap_or(Hash512::ZERO)
    }

    /// Devuelve el índice compacto `u16` del validador dentro del comité ordenado de la época (ahorra 62B por voto).
    pub fn index_of(&self, validator_id: &Hash512) -> Option<u16> {
        self.validators
            .iter()
            .position(|v| &v.validator_id == validator_id)
            .and_then(|idx| u16::try_from(idx).ok())
    }

    /// Resuelve un validador del comité a partir de su índice compacto `u16`.
    pub fn by_index(&self, index: u16) -> Option<&ValidatorInfo> {
        self.validators.get(index as usize)
    }
}

/// Conjunto inmutable de validadores para una época de consenso.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorSet {
    validators: Vec<ValidatorInfo>,
    by_id: HashMap<Hash512, ValidatorInfo>,
    by_pubkey: HashMap<Vec<u8>, ValidatorInfo>,
    total_weight: u64,
    quorum_threshold: u64,
}

impl ValidatorSet {
    /// Construye y valida un conjunto de validadores calculando el umbral de quórum supermayoritario.
    /// Valida formalmente la vinculación de cada clave pública completa contra su ID para evitar ataques de segunda preimagen.
    pub fn new(validators: Vec<ValidatorInfo>) -> Result<Self, ConsensusTypeError> {
        if validators.is_empty() {
            return Err(ConsensusTypeError::EmptyValidatorSet);
        }

        let mut total_weight: u64 = 0;
        let mut by_id = HashMap::new();
        let mut by_pubkey = HashMap::new();

        for val in &validators {
            if val.weight == 0 {
                return Err(ConsensusTypeError::InvalidBlockStructure(
                    "Validador con peso 0 no permitido".into(),
                ));
            }

            if val.public_key.is_empty() {
                return Err(ConsensusTypeError::InvalidValidatorPublicKey(
                    "Clave pública de validador no puede estar vacía".into(),
                ));
            }

            let computed_id = hash512(&val.public_key);
            if val.validator_id != computed_id {
                return Err(ConsensusTypeError::InvalidValidatorKeyBinding {
                    validator_id: val.validator_id,
                    expected_hash: computed_id,
                });
            }

            if by_id.contains_key(&val.validator_id) {
                return Err(ConsensusTypeError::DuplicateValidatorId(val.validator_id));
            }

            if by_pubkey.contains_key(&val.public_key) {
                return Err(ConsensusTypeError::DuplicateValidatorPublicKey(val.public_key.clone()));
            }

            total_weight = total_weight
                .checked_add(val.weight)
                .ok_or(ConsensusTypeError::InsufficientQuorum { weight: 0, required: 0 })?;
            by_id.insert(val.validator_id, val.clone());
            by_pubkey.insert(val.public_key.clone(), val.clone());
        }

        // Umbral supermayoritario BFT: estricto > 2/3 del peso total
        // quorum_threshold = floor(2 * total_weight / 3) + 1
        let quorum_threshold = ((total_weight as u128 * 2) / 3) as u64 + 1;

        Ok(Self {
            validators,
            by_id,
            by_pubkey,
            total_weight,
            quorum_threshold,
        })
    }

    /// Retorna el peso total del comité.
    #[inline]
    pub fn total_weight(&self) -> u64 {
        self.total_weight
    }

    /// Retorna el umbral de quórum supermayoritario requerido (> 2/3).
    #[inline]
    pub fn quorum_threshold(&self) -> u64 {
        self.quorum_threshold
    }

    /// Comprueba si un peso acumulado dado alcanza el quórum.
    #[inline]
    pub fn has_quorum(&self, accumulated_weight: u64) -> bool {
        accumulated_weight >= self.quorum_threshold
    }

    /// Comprueba si un validador pertenece al conjunto.
    #[inline]
    pub fn contains(&self, id: &Hash512) -> bool {
        self.by_id.contains_key(id)
    }

    /// Obtiene la información de un validador.
    #[inline]
    pub fn get(&self, id: &Hash512) -> Option<&ValidatorInfo> {
        self.by_id.get(id)
    }

    /// Comprueba si una clave pública completa pertenece al conjunto de validadores.
    #[inline]
    pub fn contains_pubkey(&self, pubkey: &[u8]) -> bool {
        self.by_pubkey.contains_key(pubkey)
    }

    /// Obtiene la información de un validador a partir de su clave pública completa.
    #[inline]
    pub fn get_by_pubkey(&self, pubkey: &[u8]) -> Option<&ValidatorInfo> {
        self.by_pubkey.get(pubkey)
    }

    /// Valida formalmente la correspondencia unívoca entre un validator_id y su clave pública completa en el comité.
    #[inline]
    pub fn verify_validator_identity(&self, id: &Hash512, public_key: &[u8]) -> bool {
        match self.by_id.get(id) {
            Some(info) => info.public_key.as_slice() == public_key,
            None => false,
        }
    }

    /// Cantidad de validadores en el comité.
    #[inline]
    pub fn len(&self) -> usize {
        self.validators.len()
    }

    /// Comprueba si el conjunto está vacío.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.validators.is_empty()
    }

    /// Elección determinista del proponente de bloque para una vista dada.
    pub fn select_leader(&self, view: ViewNumber) -> &ValidatorInfo {
        let index = (view.as_u64() % (self.validators.len() as u64)) as usize;
        &self.validators[index]
    }

    /// Lista de validadores.
    #[inline]
    pub fn list(&self) -> &[ValidatorInfo] {
        &self.validators
    }

    /// Retorna una referencia al slice de validadores del conjunto.
    #[inline]
    pub fn validators(&self) -> &[ValidatorInfo] {
        &self.validators
    }
}
