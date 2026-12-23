//! Reglas de seguridad SafeNode y condición de compromiso (Commit) sin bifurcaciones.
//!
//! Garantiza persistencia atómica ANTES de mutar el estado en RAM (previniendo divergencias
//! RAM/disco ante errores de E/S) y registra vistas expiradas para impedir voto posterior en la misma vista.

use std::path::{Path, PathBuf};
use rots_consensus_types::{BlockHeader, QuorumCertificate, ViewNumber};
use rots_storage::{SafetyState, SafetyStore};

use crate::error::BftError;

/// Módulo de seguridad que aplica las invariantes criptográficas SafeNode para evitar forks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyRules {
    /// Última vista para la que este validador emitió un voto o un timeout (None si aún no ha votado).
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

    /// Vincula un directorio de almacenamiento a estas reglas de seguridad y sincroniza su estado
    /// de forma estrictamente monótona para preservar SafeNode (AUD9-M02).
    pub fn bind_storage<P: AsRef<Path>>(&mut self, storage_dir: P) -> Result<(), BftError> {
        let dir = storage_dir.as_ref().to_path_buf();
        let store = SafetyStore::new(&dir);
        if let Some(state) = store.load_safety_state()? {
            let mut ram_ahead = false;
            if state.last_voted_view > self.last_voted_view {
                self.last_voted_view = state.last_voted_view;
            } else if self.last_voted_view > state.last_voted_view {
                ram_ahead = true;
            }
            if state.locked_qc.view > self.locked_qc.view {
                self.locked_qc = state.locked_qc;
            } else if self.locked_qc.view > state.locked_qc.view {
                ram_ahead = true;
            }
            if ram_ahead {
                self.persist_state(&dir, self.last_voted_view, &self.locked_qc)?;
            }
        } else {
            self.persist_state(&dir, self.last_voted_view, &self.locked_qc)?;
        }
        self.storage_dir = Some(dir);
        Ok(())
    }

    fn persist_state(
        &self,
        dir: &Path,
        last_voted_view: Option<ViewNumber>,
        locked_qc: &QuorumCertificate,
    ) -> Result<(), BftError> {
        let store = SafetyStore::new(dir);
        let state = SafetyState {
            last_voted_view,
            locked_qc: locked_qc.clone(),
        };
        store.save_safety_state(&state)?;
        Ok(())
    }

    /// Persiste atómicamente el estado en disco con checksum BLAKE3-512 si hay almacenamiento vinculado.
    pub fn persist(&self) -> Result<(), BftError> {
        if let Some(dir) = &self.storage_dir {
            self.persist_state(dir, self.last_voted_view, &self.locked_qc)?;
        }
        Ok(())
    }

    /// Evalúa el predicado SafeNode para determinar si es seguro emitir un voto para la cabecera propuesta.
    pub fn check_safe_node(&self, header: &BlockHeader) -> Result<(), BftError> {
        // 1. Regla de monotonía de vistas: No se puede votar en una vista ya votada/expirada o atrasada
        if let Some(last_voted) = self.last_voted_view {
            if header.view <= last_voted {
                return Err(BftError::SafetyRuleViolation(format!(
                    "Intento de votar en vista {} <= última vista votada {}",
                    header.view, last_voted
                )));
            }
        }

        // 2. Predicado SafeNode (HotStuff):
        let qc = &header.justify_qc;
        let liveness_condition = qc.view > self.locked_qc.view;
        let safety_condition =
            qc.block_hash == self.locked_qc.block_hash || self.locked_qc.is_genesis();

        if liveness_condition || safety_condition {
            Ok(())
        } else {
            Err(BftError::SafetyRuleViolation(format!(
                "SafeNode rechazado: justify_qc en vista {} no supera locked_qc en vista {}",
                qc.view, self.locked_qc.view
            )))
        }
    }

    /// Persiste atómicamente (en una sola escritura) la actualización de `last_voted_view` y `locked_qc`
    /// ANTES de mutar el estado en RAM.
    pub fn record_vote_and_lock(
        &mut self,
        view: ViewNumber,
        new_qc: &QuorumCertificate,
    ) -> Result<(), BftError> {
        let next_voted = match self.last_voted_view {
            Some(last) if view <= last => Some(last),
            _ => Some(view),
        };
        let next_locked = if new_qc.view > self.locked_qc.view {
            new_qc.clone()
        } else {
            self.locked_qc.clone()
        };

        if let Some(dir) = &self.storage_dir {
            self.persist_state(dir, next_voted, &next_locked)?;
        }
        self.last_voted_view = next_voted;
        self.locked_qc = next_locked;
        Ok(())
    }

    /// Registra la emisión de un voto (persistiendo a disco ANTES de mutar RAM).
    pub fn record_vote(&mut self, view: ViewNumber) -> Result<(), BftError> {
        match self.last_voted_view {
            Some(last) if view <= last => Ok(()),
            _ => {
                if let Some(dir) = &self.storage_dir {
                    self.persist_state(dir, Some(view), &self.locked_qc)?;
                }
                self.last_voted_view = Some(view);
                Ok(())
            }
        }
    }

    /// Registra un timeout emitido en `view`, prohibiendo votar posteriormente en esa misma vista.
    pub fn record_timeout(&mut self, view: ViewNumber) -> Result<(), BftError> {
        self.record_vote(view)
    }

    /// Actualiza el `locked_qc` si un nuevo certificado de quórum supera el actual (persistiendo ANTES de mutar RAM).
    pub fn update_locked_qc(&mut self, new_qc: &QuorumCertificate) -> Result<(), BftError> {
        if new_qc.view > self.locked_qc.view {
            if let Some(dir) = &self.storage_dir {
                self.persist_state(dir, self.last_voted_view, new_qc)?;
            }
            self.locked_qc = new_qc.clone();
        }
        Ok(())
    }
}

impl Default for SafetyRules {
    fn default() -> Self {
        Self::new()
    }
}
