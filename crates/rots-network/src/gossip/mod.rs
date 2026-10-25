//! Módulo de protocolo de Gossip y deduplicación distribuida.

pub mod cache;
pub mod engine;

pub use cache::{GossipCache, DEFAULT_GOSSIP_CACHE_CAPACITY};
pub use engine::{GossipEngine, DOMAIN_CRLIST_GOSSIP_ID, DOMAIN_QC_GOSSIP_ID};
