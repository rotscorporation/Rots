//! Módulo de orquestación de clúster multi-servidor y consenso distribuido para Rots.

pub mod bootstrap;
pub mod committee;
pub mod config_loader;
pub mod consensus_worker;
pub mod discovery;
pub mod genesis;
pub mod hex;
pub mod keys;
pub mod network_handler;
pub mod pacemaker_loop;
pub mod server_daemon;
pub mod shard_manager;
pub mod types;

pub use bootstrap::ClusterBootstrap;
pub use committee::CommitteeManager;
pub use config_loader::ConfigLoader;
pub use consensus_worker::{ConsensusWorker, SharedConsensusWorker};
pub use discovery::PeerDiscovery;
pub use genesis::ClusterGenesis;
pub use keys::ClusterKeyManager;
pub use network_handler::NetworkEventHandler;
pub use pacemaker_loop::PacemakerLoop;
pub use server_daemon::ServerDaemon;
pub use shard_manager::{ShardManager, ShardRuntime};
pub use types::ClusterNodeConfig;
