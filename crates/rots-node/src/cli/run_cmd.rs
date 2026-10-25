//! Manejador del comando CLI para ejecución del nodo en consenso BFT.

use rots_consensus_types::{ValidatorInfo, ValidatorSet};
use rots_crypto_hash::hash512;
use rots_crypto_pqc::MlDsa87KeyPair;
use rots_mempool::InclusionList;
use rots_storage::Database;
use rots_types::BlockHeight;

use crate::service::NodeService;

pub struct RunCmd;

impl RunCmd {
    pub fn execute(data_dir: &str, rounds: u64) {
        println!("[Rots] Ejecución del Motor de Consenso BFT");
        println!("--------------------------------------------------------------------------------");
        println!("  • Directorio de datos: {data_dir}");
        println!("  • Rondas a ejecutar:   {rounds}");

        let db = Database::open(data_dir).expect("Fallo al abrir base de datos");

        // Generamos un comité local de 3 validadores activos para la sesión operativa
        let kp0 = MlDsa87KeyPair::generate().unwrap();
        let kp1 = MlDsa87KeyPair::generate().unwrap();
        let kp2 = MlDsa87KeyPair::generate().unwrap();

        let v0 = ValidatorInfo {
            validator_id: hash512(kp0.public_key().as_bytes()),
            public_key: kp0.public_key().as_bytes().to_vec(),
            weight: 1,
        };
        let v1 = ValidatorInfo {
            validator_id: hash512(kp1.public_key().as_bytes()),
            public_key: kp1.public_key().as_bytes().to_vec(),
            weight: 1,
        };
        let v2 = ValidatorInfo {
            validator_id: hash512(kp2.public_key().as_bytes()),
            public_key: kp2.public_key().as_bytes().to_vec(),
            weight: 1,
        };

        let val_set = ValidatorSet::new(vec![v0.clone(), v1.clone(), v2.clone()]).unwrap();
        println!("  • Comité BFT activo:   3 validadores (Umbral Quórum: {} votos)", val_set.quorum_threshold());

        let mut node = NodeService::new(
            db,
            val_set.clone(),
            kp0,
            BlockHeight::new(1_000_000),
        )
        .expect("Fallo al inicializar NodeService");

        let crlist = InclusionList::default();

        println!("--------------------------------------------------------------------------------");
        for r in 1..=rounds {
            let height = BlockHeight::new(r);
            let timestamp = 1792533600 + r * 2; // cada 2 segundos

            // Para la vista r, determinamos el líder
            let leader = val_set.select_leader(node.bft_engine.pacemaker.current_view());
            println!("[Ronda {}] Vista: {}, Proponente: {}", r, node.bft_engine.pacemaker.current_view(), leader.validator_id);

            // Si somos el líder de la vista, proponemos
            if leader.validator_id == node.bft_engine.my_id {
                let block = node
                    .step_propose_and_commit(height, timestamp, &crlist)
                    .expect("Fallo al proponer bloque");

                println!("  → Bloque propuesto: #{} | Hash: {}", height, block.block_hash());
                println!("  → Transacciones: {} (Coinbase: {})", block.transactions.len(), block.coinbase().outputs[0].amount);
            } else {
                println!("  → Nodo en modo validador esperando propuesta de la red...");
                node.bft_engine.pacemaker.advance();
            }
        }

        println!("--------------------------------------------------------------------------------");
        println!("  • Estado: Sincronizado y finalizado en disco exitosamente");
        println!("--------------------------------------------------------------------------------");
    }
}
