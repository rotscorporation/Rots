//! Reglas de seguridad SafeNode y condición de compromiso (Commit) sin bifurcaciones.

use std::path::{Path, PathBuf};
use rots_consensus_types::{BlockHeader, QuorumCertificate, ViewNumber};
use rots_storage::{SafetyState, SafetyStore};

use crate::error::BftError;

/// Módulo de seguridad que aplica las invariantes criptográficas SafeNode para evitar forks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyRules {
    /// Última vista para la que este validador emitió un voto (None si aún no ha votado).
    pub last_voted_view: Option<ViewNumber>,
    /// Certificado de quórum bloqueado (locked QC).
    pub locked_qc: QuorumCertificate,
    /// Directorio de almacenamiento en disco para persistencia atómica inmediata vía rots-storage.
    pub storage_dir: Option<PathBuf>,
}

impl SafetyRules {
    /// Inicializa las reglas de seguridad con el QC de Génesis y sin votos previos en memoria.
    pub fn new() -> Self {
        Self {
            last_voted_view: None,
            locked_qc: QuorumCertificate::genesis(),
            storage_dir: None,
        }
    }

    /// Inicializa o restaura las reglas de seguridad desde disco usando rots-storage.
    pub fn load_or_create<P: AsRef<Path>>(storage_dir: P) -> Result<Self, BftError> {
        let dir = storage_dir.as_ref().to_path_buf();
        let store = SafetyStore::new(&dir);
        if let Some(state) = store.load_safety_state()? {
            Ok(Self {
                last_voted_view: state.last_voted_view,
                locked_qc: state.locked_qc,
                storage_dir: Some(dir),
            })
        } else {
            let rules = Self {
                last_voted_view: None,
                locked_qc: QuorumCertificate::genesis(),
                storage_dir: Some(dir),
            };
            rules.persist()?;
            Ok(rules)
        }
    }

    /// Vincula un directorio de almacenamiento a estas reglas de seguridad y sincroniza su estado.
    pub fn bind_storage<P: AsRef<Path>>(&mut self, storage_dir: P) -> Result<(), BftError> {
        let dir = storage_dir.as_ref().to_path_buf();
        let store = SafetyStore::new(&dir);
        if let Some(state) = store.load_safety_state()? {
            self.last_voted_view = state.last_voted_view;
            self.locked_qc = state.locked_qc;
        } else {
            self.storage_dir = Some(dir.clone());
            self.persist()?;
        }
        self.storage_dir = Some(dir);
        Ok(())
    }

    /// Persiste atómicamente el estado en disco con checksum BLAKE3-512 si hay almacenamiento vinculado.
    pub fn persist(&self) -> Result<(), BftError> {
        if let Some(dir) = &self.storage_dir {
            let store = SafetyStore::new(dir);
            let state = SafetyState {
                last_voted_view: self.last_voted_view,
                locked_qc: self.locked_qc.clone(),
            };
            store.save_safety_state(&state)?;
        }
        Ok(())
    }

    /// Evalúa el predicado SafeNode para determinar si es seguro emitir un voto para la cabecera propuesta.
    pub fn check_safe_node(&self, header: &BlockHeader) -> Result<(), BftError> {
        // 1. Regla de monotonía de vistas: No se puede votar en una vista ya votada o atrasada
        if let Some(last_voted) = self.last_voted_view {
            if header.view <= last_voted {
                return Err(BftError::SafetyRuleViolation(format!(
                    "Intento de votar en vista {} <= última vista votada {}",
                    header.view, last_voted
                )));
            }
        }

        // 2. Predicado SafeNode:
        // El bloque es seguro si su justify_qc supera la vista del locked_qc (viveza)
        // O si extiende directamente el bloque bloqueado en locked_qc (seguridad)
        let qc = &header.justify_qc;
        let liveness_condition = qc.view > self.locked_qc.view;
        let safety_condition = qc.block_hash == self.locked_qc.block_hash || self.locked_qc.is_genesis();

        if liveness_condition || safety_condition {
            Ok(())
        } else {
            Err(BftError::SafetyRuleViolation(format!(
                "SafeNode rechazado: justify_qc en vista {} no supera locked_qc en vista {}",
                qc.view, self.locked_qc.view
            )))
        }
    }

    /// Registra la emisión de un voto actualizando `last_voted_view` y persistiendo atómicamente en disco.
    pub fn record_vote(&mut self, view: ViewNumber) -> Result<(), BftError> {
        match self.last_voted_view {
            Some(last) if view <= last => {}
            _ => {
                self.last_voted_view = Some(view);
                self.persist()?;
            }
        }
        Ok(())
    }

    /// Actualiza el `locked_qc` si un nuevo certificado de quórum supera el actual y persiste atómicamente en disco.
    pub fn update_locked_qc(&mut self, new_qc: &QuorumCertificate) -> Result<(), BftError> {
        if new_qc.view > self.locked_qc.view {
            self.locked_qc = new_qc.clone();
            self.persist()?;
        }
        Ok(())
    }
}

impl Default for SafetyRules {
    fn default() -> Self {
        Self::new()
    }
}
