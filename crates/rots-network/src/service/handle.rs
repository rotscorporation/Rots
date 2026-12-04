//! Manejador ligero y clonable para interactuar con el servicio de red P2P.

use std::net::SocketAddr;
use tokio::sync::mpsc;
use rots_consensus_types::{Block, QuorumCertificate, TimeoutCertificate, TimeoutVote, Vote};
use rots_crypto_hash::Hash512;
use rots_crypto_threshold::decryption::DecryptionShare;
use rots_mempool::{EncryptedMempoolEntry, InclusionList, SignedInclusionList};
use rots_tx::Transaction;
use rots_types::BlockHeight;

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

    /// Difunde un bloque en formato compacto (cabecera + coinbase + short_tx_ids de 16 bytes).
    pub async fn broadcast_compact_block(&self, block: &Block) -> Result<(), NetworkError> {
        let short_tx_ids = block
            .regular_transactions()
            .iter()
            .map(|tx| {
                let id = tx.tx_id();
                let mut short = [0u8; 16];
                short.copy_from_slice(&id.as_bytes()[..16]);
                short
            })
            .collect();
        self.command_tx
            .send(NetworkCommand::BroadcastCompactBlock {
                header: Box::new(block.header.clone()),
                coinbase: Box::new(block.coinbase().clone()),
                short_tx_ids,
            })
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    /// Registra un endpoint propio o verificado para anunciarlo en respuestas PEX (`GetPeers`).
    pub async fn register_known_endpoint(&self, endpoint: String) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::RegisterKnownEndpoint(endpoint))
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

    /// Difunde un TimeoutVote hacia todos los peers conectados.
    pub async fn broadcast_timeout_vote(&self, tv: TimeoutVote) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::BroadcastTimeoutVote(tv))
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    /// Difunde un TimeoutCertificate hacia todos los peers conectados.
    pub async fn broadcast_timeout_cert(&self, tc: TimeoutCertificate) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::BroadcastTimeoutCert(tc))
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

    /// Difunde una lista de inclusión firmada criptográficamente hacia todos los peers conectados.
    pub async fn broadcast_signed_cr_list(
        &self,
        signed_cr_list: SignedInclusionList,
    ) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::BroadcastSignedCrList(signed_cr_list))
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    /// Difunde una transacción cifrada por umbral hacia la mempool a ciegas de los peers.
    pub async fn broadcast_encrypted_tx(
        &self,
        entry: EncryptedMempoolEntry,
    ) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::BroadcastEncryptedTx(Box::new(entry)))
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    /// Difunde una cuota parcial de descifrado por umbral hacia los peers.
    pub async fn broadcast_decryption_share(
        &self,
        blind_id: Hash512,
        share: DecryptionShare,
    ) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::BroadcastDecryptionShare { blind_id, share })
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

    /// Actualiza la altura local máxima conocida del servidor de red P2P.
    pub async fn update_local_height(&self, height: BlockHeight) -> Result<(), NetworkError> {
        self.command_tx
            .send(NetworkCommand::UpdateLocalHeight(height))
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }
}
