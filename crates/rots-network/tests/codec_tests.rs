//! Pruebas unitarias para el enmarcado de red y serialización de mensajes.

use rots_consensus_types::{ViewNumber, Vote};
use rots_crypto_hash::hash512;
use rots_mempool::InclusionList;
use rots_network::codec::{NetworkFrame, FRAME_HEADER_SIZE, MAX_FRAME_PAYLOAD_SIZE, NETWORK_MAGIC};
use rots_network::error::NetworkError;
use rots_network::message::{MessageCodec, MessageType, NetworkMessage};
use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};

#[test]
fn test_frame_serialization_and_checksum_verification() {
    let payload = b"ROTS_PAYLOAD_TEST_DATA_123456789".to_vec();
    let msg_type = 0x10; // GossipTx

    let frame = NetworkFrame::new(msg_type, payload.clone()).expect("Creación de marco válida");
    let serialized = frame.serialize();

    assert_eq!(serialized.len(), FRAME_HEADER_SIZE + payload.len());
    assert_eq!(&serialized[0..4], &NETWORK_MAGIC);
    assert_eq!(serialized[4], msg_type);

    let (dec_type, dec_len, dec_checksum) =
        NetworkFrame::decode_header(&serialized[..FRAME_HEADER_SIZE]).expect("Cabecera decodificada");

    assert_eq!(dec_type, msg_type);
    assert_eq!(dec_len as usize, payload.len());

    let decoded_frame = NetworkFrame {
        message_type: dec_type,
        payload: serialized[FRAME_HEADER_SIZE..].to_vec(),
    };

    assert!(decoded_frame.verify_payload(&dec_checksum).is_ok());
}

#[test]
fn test_frame_tampered_payload_rejected() {
    let payload = b"INTEGRITY_PROTECTED_DATA".to_vec();
    let frame = NetworkFrame::new(0x11, payload).unwrap();
    let mut serialized = frame.serialize();

    // Corromper el último byte del payload
    let last = serialized.len() - 1;
    serialized[last] ^= 0xFF;

    let (dec_type, _, dec_checksum) =
        NetworkFrame::decode_header(&serialized[..FRAME_HEADER_SIZE]).unwrap();

    let tampered_frame = NetworkFrame {
        message_type: dec_type,
        payload: serialized[FRAME_HEADER_SIZE..].to_vec(),
    };

    let result = tampered_frame.verify_payload(&dec_checksum);
    assert!(matches!(result, Err(NetworkError::CorruptedChecksum)));
}

#[test]
fn test_frame_invalid_magic_rejected() {
    let mut bad_header = [0u8; FRAME_HEADER_SIZE];
    bad_header[0..4].copy_from_slice(b"BADC");

    let result = NetworkFrame::decode_header(&bad_header);
    assert!(matches!(result, Err(NetworkError::InvalidMagic(_))));
}

#[test]
fn test_frame_payload_too_large_rejected() {
    let huge_payload = vec![0u8; MAX_FRAME_PAYLOAD_SIZE + 1];
    let result = NetworkFrame::new(0x01, huge_payload);
    assert!(matches!(result, Err(NetworkError::FrameTooLarge { .. })));
}

#[test]
fn test_handshake_roundtrip() {
    let msg = NetworkMessage::Handshake {
        version: 1,
        listen_port: 9000,
        genesis_hash: hash512(b"GENESIS_BLOCK_DATA"),
        best_height: BlockHeight::new(12345),
    };

    let payload = MessageCodec::encode(&msg);
    let decoded = MessageCodec::decode(MessageType::Handshake, &payload).expect("Decodificación exitosa");
    assert_eq!(msg, decoded);
}

#[test]
fn test_gossip_tx_roundtrip() {
    let tx = Transaction::new(
        1,
        vec![TxInput {
            previous_outpoint: OutPoint::new(hash512(b"PREV_TX"), 0),
            signature: vec![1, 2, 3, 4],
            public_key: vec![5, 6, 7, 8],
            sequence: 0,
        }],
        vec![TxOutput::new(
            Amount::from_tokens(100).unwrap(),
            hash512(b"RECIPIENT"),
        )],
        BlockHeight::new(0),
    ).unwrap();

    let msg = NetworkMessage::GossipTx { tx };
    let payload = MessageCodec::encode(&msg);
    let decoded = MessageCodec::decode(MessageType::GossipTx, &payload).expect("Decodificación exitosa");
    assert_eq!(msg, decoded);
}

#[test]
fn test_gossip_vote_roundtrip() {
    let vote = Vote {
        block_hash: hash512(b"VOTED_BLOCK"),
        view: ViewNumber::new(42),
        height: BlockHeight::new(100),
        voter: hash512(b"VALIDATOR_1"),
        signature: vec![9, 8, 7, 6, 5],
    };

    let msg = NetworkMessage::GossipVote { vote };
    let payload = MessageCodec::encode(&msg);
    let decoded = MessageCodec::decode(MessageType::GossipVote, &payload).expect("Decodificación exitosa");
    assert_eq!(msg, decoded);
}

#[test]
fn test_gossip_crlist_roundtrip() {
    let tx = Transaction::new(
        1,
        vec![TxInput {
            previous_outpoint: OutPoint::new(hash512(b"CRLIST_PREV_TX"), 0),
            signature: vec![1, 2, 3],
            public_key: vec![4, 5, 6],
            sequence: 0,
        }],
        vec![TxOutput::new(Amount::from_tokens(5).unwrap(), hash512(b"DEST"))],
        BlockHeight::new(0),
    ).unwrap();

    let cr_list = InclusionList::new(vec![tx]);
    let msg = NetworkMessage::GossipCrList { cr_list };
    let payload = MessageCodec::encode(&msg);
    let decoded = MessageCodec::decode(MessageType::GossipCrList, &payload).expect("Decodificación exitosa");
    assert_eq!(msg, decoded);
}
