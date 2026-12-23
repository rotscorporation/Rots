//! Definición de eventos y comandos de la red P2P.

use std::net::SocketAddr;
use rots_consensus_types::{
    Block, BlockHeader, QuorumCertificate, ShardId, TimeoutCertificate, TimeoutVote, Vote,
};
use rots_crypto_hash::Hash512;
use rots_crypto_threshold::decryption::DecryptionShare;
use rots_mempool::{EncryptedMempoolEntry, InclusionList, SignedInclusionList};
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
    /// Lista de inclusión firmada criptográficamente por un validador del comité.
    SignedCrListReceived {
        signed_cr_list: SignedInclusionList,
        from: SocketAddr,
    },
    /// Transacción cifrada por umbral recibida vía gossip para la mempool a ciegas.
    EncryptedTxReceived {
        entry: Box<EncryptedMempoolEntry>,
        from: SocketAddr,
    },
    /// Cuota parcial de descifrado por umbral recibida vía gossip.
    DecryptionShareReceived {
        blind_id: Hash512,
        share: DecryptionShare,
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
    /// Desafío criptográfico recibido desde un peer para autenticación mutua vinculada al transcript ML-KEM.
    ChallengeReceived {
        nonce: Vec<u8>,
        session_transcript: [u8; 64],
        from: SocketAddr,
    },
    /// Propuesta de bloque compacto recibida vía gossip.
    CompactBlockReceived {
        header: Box<BlockHeader>,
        coinbase: Box<Transaction>,
        short_tx_ids: Vec<[u8; 16]>,
        from: SocketAddr,
    },
    /// Solicitud de transacciones faltantes de un bloque compacto.
    GetBlockTxsRequested {
        block_hash: Hash512,
        missing_indices: Vec<u32>,
        from: SocketAddr,
    },
    /// Transacciones faltantes recibidas para completar un bloque compacto.
    BlockTxsReceived {
        block_hash: Hash512,
        transactions: Vec<(u32, Transaction)>,
        from: SocketAddr,
    },
    /// Lista de endpoints descubiertos vía PEX nativo.
    PeersDiscovered {
        peers: Vec<String>,
        from: SocketAddr,
    },
    /// Voto de expiración de vista recibido vía gossip.
    TimeoutVoteReceived {
        timeout_vote: TimeoutVote,
        from: SocketAddr,
    },
    /// Certificado de expiración de vista recibido vía gossip.
    TimeoutCertReceived {
        timeout_cert: TimeoutCertificate,
        from: SocketAddr,
    },
    /// Un peer solicita el snapshot del estado UTXO para State Sync.
    StateSnapshotRequested {
        from: SocketAddr,
    },
    /// Snapshot de estado UTXO recibido de un peer, acompañado de su prueba 2-Chain HotStuff (H + QC + H+1 + child_QC).
    StateSnapshotReceived {
        height: BlockHeight,
        state_root: Hash512,
        snapshot_bytes: Vec<u8>,
        header: Option<Box<BlockHeader>>,
        quorum_cert: Option<QuorumCertificate>,
        child_header: Option<Box<BlockHeader>>,
        child_qc: Option<QuorumCertificate>,
        from: SocketAddr,
    },
    /// Evento P2P perteneciente explícitamente a un shard secundario (`shard_id >= 1`, CRIT-01 / ALTA-01).
    ShardEvent {
        shard_id: ShardId,
        event: Box<NetworkEvent>,
    },
}

/// Comandos enviados desde los módulos locales del nodo hacia el subsistema de red.
#[derive(Clone, Debug)]
pub enum NetworkCommand {
    /// Transmite una transacción local a todos los peers activos mediante gossip.
    BroadcastTx(Transaction),
    /// Transmite una propuesta de bloque local a todos los peers activos.
    BroadcastBlock(Box<Block>),
    /// Transmite un bloque compacto (header + coinbase + IDs cortos) a todos los peers activos.
    BroadcastCompactBlock {
        header: Box<BlockHeader>,
        coinbase: Box<Transaction>,
        short_tx_ids: Vec<[u8; 16]>,
    },
    /// Registra un endpoint propio o conocido para compartir vía PEX.
    RegisterKnownEndpoint(String),
    /// Transmite un voto BFT local a todos los peers activos.
    BroadcastVote(Vote),
    /// Transmite un Quorum Certificate local a todos los peers activos.
    BroadcastQc(QuorumCertificate),
    /// Transmite una lista de inclusión (crList) local a todos los peers activos.
    BroadcastCrList(InclusionList),
    /// Transmite una lista de inclusión firmada por el validador local.
    BroadcastSignedCrList(SignedInclusionList),
    /// Transmite una transacción cifrada por umbral a la mempool a ciegas de los peers.
    BroadcastEncryptedTx(Box<EncryptedMempoolEntry>),
    /// Transmite una cuota parcial de descifrado por umbral para una transacción cifrada.
    BroadcastDecryptionShare {
        blind_id: Hash512,
        share: DecryptionShare,
    },
    /// Transmite un voto de expiración de vista (TimeoutVote) a todos los peers.
    BroadcastTimeoutVote(TimeoutVote),
    /// Transmite un certificado de expiración de vista (TimeoutCertificate) a todos los peers.
    BroadcastTimeoutCert(TimeoutCertificate),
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
    /// Inicia una conexión de salida hacia un endpoint público no confiable (PEX/discovery),
    /// rechazando direcciones literales no globales mediante `PeerConnector::connect_public`.
    ConnectPublicEndpoint {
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
    /// Actualiza la altura local máxima conocida para anunciar en handshakes P2P.
    UpdateLocalHeight(BlockHeight),
    /// Actualiza la suscripción local de tópicos de shard (`0..=63`) y la anuncia a los peers conectados.
    SubscribeTopics(Vec<u8>),
    /// Difunde un mensaje aislado exclusivamente a los peers suscritos al tópico de shard `topic` (`0..=63`).
    BroadcastForTopic {
        topic: u8,
        message: Box<NetworkMessage>,
    },
}
