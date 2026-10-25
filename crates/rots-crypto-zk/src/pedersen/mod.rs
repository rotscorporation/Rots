//! Módulo de compromisos de Pedersen y conservación homomórfica de balance con doble vinculación post-cuántica.

pub mod balance;
pub mod commitment;
pub mod pqc_hybrid;

pub use balance::{verify_transaction_balance, ExcessSignature, DOMAIN_EXCESS_SIGNATURE};
pub use commitment::PedersenCommitment;
pub use pqc_hybrid::{PqcDualBindingCommitment, DOMAIN_PQC_ZK_COMMITMENT};
