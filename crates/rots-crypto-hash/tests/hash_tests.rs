use rots_crypto_hash::{
    hash256, hash256_with_domain, hash512, hash512_with_domain, Blake3XofHasher,
    DOMAIN_BLOCK_HEADER, DOMAIN_TRANSACTION, Hash512,
};

#[test]
fn test_hash512_length_and_determinism() {
    let data = b"ROTS: maxima criptografia y coste minimo";
    let h1 = hash512(data);
    let h2 = hash512(data);

    assert_eq!(h1, h2, "El hash debe ser estrictamente determinista");
    assert_eq!(h1.as_bytes().len(), 64, "Hash512 debe tener 64 bytes (512 bits)");
    assert!(!h1.is_zero(), "El hash no debe ser cero");
}

#[test]
fn test_hex_conversion_roundtrip() {
    let data = b"Allianz - Protocolo ROTS";
    let h = hash512(data);
    let hex_str = h.to_hex();

    assert_eq!(hex_str.len(), 128, "128 caracteres hexadecimales para 64 bytes");

    let parsed: Hash512 = hex_str.parse().expect("Debe deserializar hexadecimal");
    assert_eq!(h, parsed);
}

#[test]
fn test_domain_separation_isolation() {
    let payload = b"transaccion_de_ejemplo";

    let raw_h = hash512(payload);
    let tx_h = hash512_with_domain(DOMAIN_TRANSACTION, payload);
    let header_h = hash512_with_domain(DOMAIN_BLOCK_HEADER, payload);

    assert_ne!(raw_h, tx_h, "El hash con dominio debe diferir del hash sin dominio");
    assert_ne!(tx_h, header_h, "Dominios distintos deben generar hashes completamente independientes");
}

#[test]
fn test_streaming_hasher_matches_direct() {
    let part1 = b"Primera parte del bloque - ";
    let part2 = b"Segunda parte del bloque";

    let mut direct_data = Vec::new();
    direct_data.extend_from_slice(part1);
    direct_data.extend_from_slice(part2);
    let expected = hash512(&direct_data);

    let mut streamer = Blake3XofHasher::new();
    streamer.update(part1);
    streamer.update(part2);
    let streamed = streamer.finalize_512();

    assert_eq!(expected, streamed);
}

#[test]
fn test_hash256_basic() {
    let data = b"Test 256 bits";
    let h256 = hash256(data);
    assert_eq!(h256.as_bytes().len(), 32);

    let h256_domain = hash256_with_domain(b"CUSTOM-TAG", data);
    assert_ne!(h256, h256_domain);
}
