//! Pacemaker para sincronización y avance de vistas/rondas de consenso.

use rots_consensus_types::ViewNumber;

/// Controlador de vistas y sincronización temporal del protocolo BFT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pacemaker {
    current_view: ViewNumber,
}

impl Pacemaker {
    /// Inicializa el pacemaker en la vista operacional 1 (vista 0 reservada para Génesis).
    pub fn new() -> Self {
        Self {
            current_view: ViewNumber::new(1),
        }
    }

    /// Retorna la vista actual en progreso.
    #[inline]
    pub fn current_view(&self) -> ViewNumber {
        self.current_view
    }

    /// Avanza la vista a la siguiente ronda consecutiva.
    pub fn advance(&mut self) -> ViewNumber {
        self.current_view = self.current_view.next();
        self.current_view
    }

    /// Avanza forzosamente la vista si la nueva vista es estrictamente superior.
    pub fn advance_to(&mut self, new_view: ViewNumber) {
        if new_view > self.current_view {
            self.current_view = new_view;
        }
    }
}

impl Default for Pacemaker {
    fn default() -> Self {
        Self::new()
    }
}
