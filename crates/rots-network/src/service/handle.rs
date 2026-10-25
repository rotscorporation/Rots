//! Manejador ligero y clonable para interactuar con el servicio de red P2P.

use std::net::SocketAddr;
use tokio::sync::mpsc;
use rots_consensus_types::{Block, QuorumCertificate, Vote};
use rots_mempool::InclusionList;
use rots_tx::Transaction;

use super::events::NetworkCommand;
use crate::error::NetworkError;
use crate::message::types::NetworkMessage;

/// Manejador (`NetworkHandle`) que expone métodos de alto nivel para enviar comandos a la red.
#[derive(Clone, Debug)]
pub struct NetworkHandle {
    command_tx: mpsc::Sender<NetworkCommand>,
}

impl NetworkHandle {
    /// Crea un nuevo manejador conectado al canal del servidor de red.
    pub fn new(command_tx: mpsc::Sender<NetworkCommand>) -> Self {
        Self { command_tx }
    }

    /// Difunde una transacción hacia todos los peers conectados.
    pub async fn broadcast_tx(&self, tx: Transaction) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::BroadcastTx(tx))
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    /// Difunde un bloque propuesto hacia todos los peers conectados.
    pub async fn broadcast_block(&self, block: Block) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::BroadcastBlock(Box::new(block)))
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    /// Difunde un voto BFT hacia todos los peers conectados.
    pub async fn broadcast_vote(&self, vote: Vote) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::BroadcastVote(vote))
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    /// Difunde un certificado QC hacia todos los peers conectados.
    pub async fn broadcast_qc(&self, qc: QuorumCertificate) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::BroadcastQc(qc))
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    /// Difunde una lista de inclusión (crList) hacia todos los peers conectados.
    pub async fn broadcast_cr_list(&self, cr_list: InclusionList) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::BroadcastCrList(cr_list))
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    /// Envía un mensaje directo a un peer específico.
    pub async fn send_direct(&self, to: SocketAddr, message: NetworkMessage) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::SendDirect { to, message })
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    /// Solicita conectar a un peer remoto en la dirección dada.
    pub async fn connect_peer(&self, addr: SocketAddr) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::ConnectPeer { addr })
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    /// Solicita conectar a un endpoint remoto (IP, nombre de dominio o servicio oculto .onion por Tor).
    pub async fn connect_endpoint(&self, endpoint: String) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::ConnectEndpoint { endpoint })
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    /// Solicita desconectar a un peer remoto.
    pub async fn disconnect_peer(&self, addr: SocketAddr) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::DisconnectPeer { addr })
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    /// Banea a un peer remoto con una razón específica.
    pub async fn ban_peer(&self, addr: SocketAddr, reason: String) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::BanPeer { addr, reason })
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }
}
