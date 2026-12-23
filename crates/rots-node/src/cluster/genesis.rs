//! Constructor del Bloque Génesis compartido para el clúster.

use rots_consensus_types::{Block, BlockHeader, QuorumCertificate, ViewNumber};
use rots_crypto_hash::{hash512, Hash512, MerkleTree512};
use rots_storage::{ChainMetadata, Database};
use rots_tx::CoinbaseBuilder;
use rots_types::{Amount, BlockHeight};
use rots_utxo::UtxoSet;

/// Inicializador determinista del Bloque Génesis para todos los nodos del clúster.
pub struct ClusterGenesis;

impl ClusterGenesis {
    /// Inicializa la base de datos de un nodo con el bloque Génesis idéntico de la red.
    pub fn init_database(db: &Database) -> Result<Hash512, String> {
        // Si ya existen metadatos en la base de datos, retornamos el hash génesis existente
        if let Ok(Some(meta)) = db.load_metadata() {
            return Ok(meta.genesis_hash);
        }

        let genesis_proposer = hash512(b"rots_genesis_allianz_cluster");
        let coinbase = CoinbaseBuilder::build(
            BlockHeight::GENESIS,
            Amount::ZERO,
            genesis_proposer,
            b"Rots Cluster Genesis: Maxima Criptografia, Redundancia BFT, Cero Look-Ahead Bias",
        )
        .map_err(|e| format!("Error al construir Coinbase de Génesis: {}", e))?;

        let mut genesis_utxo = UtxoSet::new();
        genesis_utxo.apply_coinbase(&coinbase, BlockHeight::GENESIS);
        let state_root = genesis_utxo.state_root();

        let tx_ids = vec![coinbase.tx_id()];
        let tree = MerkleTree512::from_leaves(&tx_ids)
            .map_err(|e| format!("Error en Árbol Merkle Génesis: {}", e))?;

        let header = BlockHeader {
            parent_hash: Hash512::ZERO,
            height: BlockHeight::GENESIS,
            view: ViewNumber::GENESIS,
            tx_merkle_root: tree.root(),
            state_root,
            timestamp: 1792533600, // Octubre 2026
            proposer: genesis_proposer,
            justify_qc: QuorumCertificate::genesis(),
            proposer_signature: Vec::new(),
            outgoing_receipts_root: Hash512::ZERO,
        };

        let genesis_block = Block::new(header, vec![coinbase])
            .map_err(|e| format!("Bloque Génesis inválido: {}", e))?;
        let genesis_hash = genesis_block.block_hash();

        db.put_block(&genesis_block)
            .map_err(|e| format!("Fallo al persistir Bloque Génesis: {}", e))?;

        db.save_utxo_snapshot_at_height(&genesis_utxo, 0)
            .map_err(|e| format!("Fallo al persistir estado UTXO Génesis: {}", e))?;

        let mut genesis_account_state = rots_utxo::AccountLedgerState::new();
        genesis_account_state.consolidate_from_utxo_set(&genesis_utxo, BlockHeight::GENESIS);
        db.save_account_snapshot(genesis_account_state.accounts())
            .map_err(|e| format!("Fallo al persistir estado consolidado de cuentas Génesis: {}", e))?;

        let meta = ChainMetadata {
            genesis_hash,
            highest_height: BlockHeight::GENESIS,
            highest_view: ViewNumber::GENESIS,
            highest_qc: QuorumCertificate::genesis(),
        };
        db.save_metadata(&meta)
            .map_err(|e| format!("Fallo al persistir metadatos Génesis: {}", e))?;

        Ok(genesis_hash)
    }
}
