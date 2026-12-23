//! Pruebas unitarias para el libro de peers y el motor de deduplicación de gossip.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use rots_crypto_hash::hash512;
use rots_network::gossip::{GossipCache, GossipEngine};
use rots_network::message::types::NetworkMessage;
use rots_network::peer::{PeerBook, PeerStatus};
use rots_tx::Transaction;
use rots_types::BlockHeight;

#[test]
fn test_peer_book_lifecycle_and_banning() {
    let mut book = PeerBook::new();
    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 9001);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 9002);

    book.add_peer(addr1);
    book.add_peer(addr2);

    assert_eq!(book.count_active(), 0);
    assert_eq!(book.eligible_dial_peers().len(), 2);

    // Activar peer 1
    book.mark_active(addr1, 9001, BlockHeight::new(50), 1000);
    assert_eq!(book.count_active(), 1);
    assert_eq!(book.active_peers(), vec![addr1]);

    // Actualizar altura
    book.update_height(&addr1, BlockHeight::new(55));
    assert_eq!(book.get_peer(&addr1).unwrap().best_height, BlockHeight::new(55));

    // Banear peer 2
    book.ban(addr2, "Checksum inválido malicioso".into());
    assert!(book.is_banned(&addr2));
    assert_eq!(book.get_peer(&addr2).unwrap().status, PeerStatus::Banned);

    // Intentar activar peer baneado debe ser ignorado
    book.mark_active(addr2, 9002, BlockHeight::new(100), 1005);
    assert!(book.is_banned(&addr2));
    assert_eq!(book.count_active(), 1);

    // Desconectar peer 1
    book.mark_disconnected(&addr1);
    assert_eq!(book.count_active(), 0);
}

#[test]
fn test_gossip_cache_fifo_eviction() {
    let mut cache = GossipCache::new(3);

    let h1 = hash512(b"MSG_1");
    let h2 = hash512(b"MSG_2");
    let h3 = hash512(b"MSG_3");
    let h4 = hash512(b"MSG_4");

    assert!(cache.insert(h1));
    assert!(cache.insert(h2));
    assert!(cache.insert(h3));
    assert_eq!(cache.len(), 3);

    // Reinsertar existente debe devolver false
    assert!(!cache.insert(h1));

    // Insertar cuarto elemento debe expulsar el más antiguo (h1)
    assert!(cache.insert(h4));
    assert_eq!(cache.len(), 3);
    assert!(!cache.contains(&h1));
    assert!(cache.contains(&h2));
    assert!(cache.contains(&h3));
    assert!(cache.contains(&h4));
}

#[test]
fn test_gossip_engine_deduplication() {
    let mut engine = GossipEngine::new();

    let tx = Transaction {
        version: 1,
        inputs: vec![],
        outputs: vec![],
        lock_time: BlockHeight::new(0),
        excess_signature: None,
    };

    let msg = NetworkMessage::GossipTx { tx };

    // Primera vez: es nuevo
    assert!(engine.process_inbound(&msg));

    // Segunda vez: ya visto, debe retornar false (no retransmitir)
    assert!(!engine.process_inbound(&msg));
}


#[test]
fn test_aud4_a03_gossip_shard_payload_never_leaks_to_topic_zero() {
    let mut engine = GossipEngine::new();
    engine.subscribe_topic(2);

    let tx = Transaction {
        version: 1,
        inputs: vec![],
        outputs: vec![],
        lock_time: BlockHeight::new(7),
        excess_signature: None,
    };
    let msg = NetworkMessage::GossipTx { tx };
    let sid = GossipEngine::short_id(&GossipEngine::compute_message_id(&msg).unwrap());

    engine.cache_payload_for_topic(2, &msg);
    assert!(engine.get_cached_payload_for_topic(2, &sid).is_some());
    assert!(
        engine.get_cached_payload_for_topic(0, &sid).is_none(),
        "Payload de Shard 2 jamás debe filtrarse a través de IWant en Topic 0"
    );
}
