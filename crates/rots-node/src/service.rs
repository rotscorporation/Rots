//! Servicio orquestador del nodo completo.

use rots_consensus_bft::BftEngine;
use rots_consensus_types::{Block, ValidatorSet};
use rots_crypto_hash::Hash512;
use rots_crypto_pqc::MlDsa87KeyPair;
use rots_mempool::{InclusionList, Mempool, MempoolConfig};
use rots_storage::{ChainMetadata, Database};
use rots_types::BlockHeight;
use rots_utxo::{BlockApplicator, UtxoSet};

/// Orquestador integral de los subsistemas del nodo ROTS.
pub struct NodeService {
    pub db: Database,
    pub utxo_set: UtxoSet,
    pub mempool: Mempool,
    pub bft_engine: BftEngine,
    pub total_blocks: BlockHeight,
}

impl NodeService {
    pub fn new(
        db: Database,
        validator_set: ValidatorSet,
        keypair: MlDsa87KeyPair,
        total_blocks: BlockHeight,
    ) -> Result<Self, String> {
        let utxo_set = db
            .load_utxo_snapshot()
            .map_err(|e| format!("Error crítico al cargar instantánea UTXO desde disco: {}", e))?;
        let mempool = Mempool::new(MempoolConfig::default());
        let bft_engine = BftEngine::new_with_storage(validator_set, keypair, db.base_dir())
            .map_err(|e| format!("Fallo al inicializar reglas de seguridad de consenso BFT: {}", e))?;

        Ok(Self {
            db,
            utxo_set,
            mempool,
            bft_engine,
            total_blocks,
        })
    }

    /// Inicializa NodeService a partir de una configuración operativa NodeConfig.
    pub fn from_config(
        config: &crate::config::NodeConfig,
        validator_set: ValidatorSet,
        keypair: MlDsa87KeyPair,
    ) -> Result<Self, String> {
        let path_str = config
            .data_dir
            .to_str()
            .ok_or_else(|| "Ruta de directorio de datos inválida".to_string())?;
        let db = Database::open(path_str)
            .map_err(|e| format!("Fallo al abrir base de datos en {}: {}", config.data_dir.display(), e))?;

        Self::new(db, validator_set, keypair, config.total_emission_blocks)
    }

    /// Propone y aplica un bloque en el estado local si este nodo es líder, ejecutando la transición de estado.
    pub fn step_propose_and_commit(
        &mut self,
        height: BlockHeight,
        timestamp: u64,
        crlist: &InclusionList,
    ) -> Result<Block, String> {
        let block = self
            .bft_engine
            .propose_block_with_utxo(
                height,
                self.total_blocks,
                timestamp,
                &self.mempool,
                crlist,
                2_000_000,
                Some(&self.utxo_set),
            )
            .map_err(|e| e.to_string())?;

        // 1. Aplicar la transición de estado al conjunto UTXO
        BlockApplicator::apply_block(
            &mut self.utxo_set,
            block.coinbase(),
            block.regular_transactions(),
            height,
            self.total_blocks,
        )
        .map_err(|e| format!("Error al aplicar bloque sobre estado UTXO: {}", e))?;

        // 2. Remover transacciones confirmadas de la mempool
        for tx in block.regular_transactions() {
            let tx_id = tx.tx_id();
            self.mempool.remove(&tx_id);
        }

        // 3. Persistir bloque, guardar instantánea UTXO y actualizar metadatos
        self.db.put_block(&block).map_err(|e| e.to_string())?;
        self.db.save_utxo_snapshot(&self.utxo_set).map_err(|e| e.to_string())?;

        let genesis_hash = self
            .db
            .load_metadata()
            .ok()
            .flatten()
            .map(|m| m.genesis_hash)
            .unwrap_or(Hash512::ZERO);

        let meta = ChainMetadata {
            genesis_hash,
            highest_height: height,
            highest_view: block.header.view,
            highest_qc: block.header.justify_qc.clone(),
        };
        self.db.save_metadata(&meta).map_err(|e| e.to_string())?;

        Ok(block)
    }
}
