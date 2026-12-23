//! Almacén de persistencia atómica para el estado de las reglas de seguridad SafeNode (SafetyRules).

use std::path::{Path, PathBuf};
use rots_consensus_types::{QuorumCertificate, ViewNumber};

use crate::atomic_file::AtomicFile;
use crate::codec::StorageCodec;
use crate::error::StorageError;

/// Estado persistente de las reglas de seguridad SafeNode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyState {
    pub last_voted_view: Option<ViewNumber>,
    pub locked_qc: QuorumCertificate,
}

/// Gestor de almacenamiento en disco para el estado de SafeNode.
pub struct SafetyStore {
    base_dir: PathBuf,
}

impl SafetyStore {
    /// Inicializa el almacén para un directorio base dado.
    pub fn new<P: AsRef<Path>>(base_dir: P) -> Self {
        Self {
            base_dir: base_dir.as_ref().to_path_buf(),
        }
    }

    /// Retorna la ruta física al archivo `safety_rules.bin`.
    pub fn safety_path(&self) -> PathBuf {
        self.base_dir.join("safety").join("safety_rules.bin")
    }

    /// Guarda el estado de seguridad atómicamente con verificación BLAKE3-512.
    pub fn save_safety_state(&self, state: &SafetyState) -> Result<(), StorageError> {
        let mut buf = Vec::new();
        match state.last_voted_view {
            Some(view) => {
                buf.push(1);
                buf.extend_from_slice(&view.as_u64().to_le_bytes());
            }
            None => {
                buf.push(0);
                buf.extend_from_slice(&0u64.to_le_bytes());
            }
        }

        let qc_bytes = StorageCodec::encode_qc(&state.locked_qc);
        buf.extend_from_slice(&(qc_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&qc_bytes);

        AtomicFile::write_with_checksum(self.safety_path(), &buf)
    }

    /// Carga el estado de seguridad desde disco, retornando `None` si el archivo no existe aún.
    pub fn load_safety_state(&self) -> Result<Option<SafetyState>, StorageError> {
        let path = self.safety_path();
        if !path.exists() {
            return Ok(None);
        }

        let raw = AtomicFile::read_with_checksum(path)?;
        if raw.len() < 1 + 8 + 4 {
            return Err(StorageError::SerializationError(
                "Datos de SafetyState incompletos o truncados".into(),
            ));
        }

        let has_view = raw[0];
        let view_val = u64::from_le_bytes(
            raw[1..9]
                .try_into()
                .map_err(|e: std::array::TryFromSliceError| StorageError::SerializationError(e.to_string()))?,
        );
        let last_voted_view = match has_view {
            0 => None,
            1 => Some(ViewNumber::new(view_val)),
            other => {
                return Err(StorageError::SerializationError(format!(
                    "Tag de vista inválido ({other}) en SafetyState"
                )));
            }
        };

        let qc_len = u32::from_le_bytes(
            raw[9..13]
                .try_into()
                .map_err(|e: std::array::TryFromSliceError| StorageError::SerializationError(e.to_string()))?,
        ) as usize;
        let qc_end = 13usize
            .checked_add(qc_len)
            .ok_or_else(|| StorageError::SerializationError("Desbordamiento en longitud de QC en SafetyState".into()))?;
        if raw.len() != qc_end {
            return Err(StorageError::SerializationError(
                "QC truncado o con bytes residuales en el archivo de SafetyState".into(),
            ));
        }

        let locked_qc = StorageCodec::decode_qc(&raw[13..qc_end])?;

        Ok(Some(SafetyState {
            last_voted_view,
            locked_qc,
        }))
    }
}
