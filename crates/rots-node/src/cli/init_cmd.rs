//! Manejador del comando CLI para inicialización de la base de datos y bloque Génesis.

use rots_consensus_types::{Block, BlockHeader, QuorumCertificate, ViewNumber};
use rots_crypto_hash::{hash512, Hash512, MerkleTree512};
use rots_storage::{ChainMetadata, Database};
use rots_tx::CoinbaseBuilder;
use rots_types::{Amount, BlockHeight};
use rots_utxo::UtxoSet;

pub struct InitCmd;

impl InitCmd {
    pub fn execute(data_dir: &str) {
        println!("[Rots] Inicialización de Base de Datos y Bloque Génesis");
        println!("--------------------------------------------------------------------------------");
        println!("  • Directorio de datos: {data_dir}");
        let db = Database::open(data_dir).expect("Fallo al abrir base de datos");

        // Creamos la transacción Coinbase de Génesis con subsidio 0 (Lanzamiento Justo)
        let genesis_proposer = hash512(b"rots_genesis_allianz");
        let coinbase = CoinbaseBuilder::build(
            BlockHeight::GENESIS,
            Amount::ZERO,
            genesis_proposer,
            b"Rots Genesis: Maxima Criptografia, Coste Minimo, Cero Look-Ahead Bias",
        )
        .expect("Error al construir Coinbase Génesis");

        let mut genesis_utxo = UtxoSet::new();
        genesis_utxo.apply_coinbase(&coinbase, BlockHeight::GENESIS);
        let state_root = genesis_utxo.state_root();

        let tx_ids = vec![coinbase.tx_id()];
        let tree = MerkleTree512::from_leaves(&tx_ids).expect("Árbol Merkle Génesis");

        let header = BlockHeader {
            parent_hash: Hash512::ZERO,
            height: BlockHeight::GENESIS,
            view: ViewNumber::GENESIS,
            tx_merkle_root: tree.root(),
            state_root,
            timestamp: 1792533600, // Octubre 2026
            proposer: genesis_proposer,
            justify_qc: QuorumCertificate::genesis(),
        };

        let genesis_block = Block::new(header, vec![coinbase]).expect("Bloque Génesis inválido");
        let genesis_hash = genesis_block.block_hash();

        db.put_block(&genesis_block).expect("Fallo al persistir Bloque Génesis");
        db.save_utxo_snapshot(&genesis_utxo).expect("Fallo al persistir estado UTXO Génesis");

        let meta = ChainMetadata {
            genesis_hash,
            highest_height: BlockHeight::GENESIS,
            highest_view: ViewNumber::GENESIS,
            highest_qc: QuorumCertificate::genesis(),
        };
        db.save_metadata(&meta).expect("Fallo al persistir metadatos Génesis");

        println!("  • Estado:              Inicializado con éxito");
        println!("  • Hash Génesis:        {genesis_hash}");
        println!("--------------------------------------------------------------------------------");
    }
}
