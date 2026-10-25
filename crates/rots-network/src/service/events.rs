//! Definición de eventos y comandos de la red P2P.

use std::net::SocketAddr;
use rots_consensus_types::{Block, QuorumCertificate, Vote};
use rots_mempool::InclusionList;
use rots_tx::Transaction;
use rots_types::BlockHeight;

use crate::message::types::NetworkMessage;

/// Eventos emitidos por el subsistema de red hacia el nodo central (mempool, BFT, consenso).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkEvent {
    /// Un nuevo peer ha completado el handshake exitosamente.
    PeerConnected {
        addr: SocketAddr,
        best_height: BlockHeight,
    },
    /// Un peer se ha desconectado o se ha cerrado el enlace.
    PeerDisconnected {
        addr: SocketAddr,
    },
    /// Transacción recibida vía gossip desde un peer.
    TxReceived {
        tx: Transaction,
        from: SocketAddr,
    },
    /// Propuesta de bloque recibida vía gossip desde un peer.
    BlockReceived {
        block: Box<Block>,
        from: SocketAddr,
    },
    /// Voto de consenso BFT recibido vía gossip.
    VoteReceived {
        vote: Vote,
        from: SocketAddr,
    },
    /// Certificado de quórum (QC) recibido vía gossip.
    QcReceived {
        qc: QuorumCertificate,
        from: SocketAddr,
    },
    /// Lista de inclusión obligatoria (crList) recibida vía gossip.
    CrListReceived {
        cr_list: InclusionList,
        from: SocketAddr,
    },
    /// Petición de bloques solicitada por un peer en proceso de sincronización.
    GetBlocksRequested {
        start_height: BlockHeight,
        count: u32,
        from: SocketAddr,
    },
    /// Bloques descargados recibidos en respuesta a una petición previa.
    BlocksReceived {
        blocks: Vec<Block>,
        from: SocketAddr,
    },
}

/// Comandos enviados desde los módulos locales del nodo hacia el subsistema de red.
#[derive(Clone, Debug)]
pub enum NetworkCommand {
    /// Transmite una transacción local a todos los peers activos mediante gossip.
    BroadcastTx(Transaction),
    /// Transmite una propuesta de bloque local a todos los peers activos.
    BroadcastBlock(Box<Block>),
    /// Transmite un voto BFT local a todos los peers activos.
    BroadcastVote(Vote),
    /// Transmite un Quorum Certificate local a todos los peers activos.
    BroadcastQc(QuorumCertificate),
    /// Transmite una lista de inclusión (crList) local a todos los peers activos.
    BroadcastCrList(InclusionList),
    /// Envía un mensaje directo a un peer específico.
    SendDirect {
        to: SocketAddr,
        message: NetworkMessage,
    },
    /// Inicia una conexión de salida hacia un peer conocido.
    ConnectPeer {
        addr: SocketAddr,
    },
    /// Inicia una conexión de salida hacia un endpoint remoto (IP, DNS o servicio oculto .onion).
    ConnectEndpoint {
        endpoint: String,
    },
    /// Desconecta a un peer específico.
    DisconnectPeer {
        addr: SocketAddr,
    },
    /// Banea y desconecta inmediatamente a un peer malicioso.
    BanPeer {
        addr: SocketAddr,
        reason: String,
    },
}
