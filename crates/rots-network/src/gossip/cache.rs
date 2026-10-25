//! Caché acotada para deduplicación de mensajes transmitidos por gossip.

use std::collections::{HashSet, VecDeque};
use rots_crypto_hash::Hash512;

/// Capacidad predeterminada para la caché de deduplicación de gossip (50.000 identificadores).
pub const DEFAULT_GOSSIP_CACHE_CAPACITY: usize = 50_000;

/// Estructura de caché acotada en memoria FIFO con búsqueda O(1) para evitar bucles de gossip.
#[derive(Clone, Debug)]
pub struct GossipCache {
    capacity: usize,
    set: HashSet<Hash512>,
    queue: VecDeque<Hash512>,
}

impl GossipCache {
    /// Crea una nueva caché de deduplicación con la capacidad máxima dada.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            set: HashSet::with_capacity(capacity),
            queue: VecDeque::with_capacity(capacity),
        }
    }

    /// Comprueba si un hash de mensaje ya ha sido visto.
    pub fn contains(&self, id: &Hash512) -> bool {
        self.set.contains(id)
    }

    /// Inserta un hash de mensaje. Retorna `true` si es un mensaje nuevo, o `false` si ya existía.
    pub fn insert(&mut self, id: Hash512) -> bool {
        if self.set.contains(&id) {
            return false;
        }

        if self.queue.len() >= self.capacity {
            if let Some(oldest) = self.queue.pop_front() {
                self.set.remove(&oldest);
            }
        }

        self.set.insert(id);
        self.queue.push_back(id);
        true
    }

    /// Cantidad actual de elementos en la caché.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Comprueba si la caché está vacía.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Limpia todos los elementos de la caché.
    pub fn clear(&mut self) {
        self.set.clear();
        self.queue.clear();
    }
}

impl Default for GossipCache {
    fn default() -> Self {
        Self::new(DEFAULT_GOSSIP_CACHE_CAPACITY)
    }
}
