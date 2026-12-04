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

#[test]
fn test_hash_from_str_rejects_multibyte_utf8_and_plus_sign_without_panic() {
    use rots_crypto_hash::Hash256;

    // 64 bytes UTF-8 multibyte (32 veces 'é' = 64 bytes) no debe causar panic por slice en borde no-char
    let utf8_64 = "é".repeat(32);
    assert_eq!(utf8_64.len(), 64);
    assert!(utf8_64.parse::<Hash256>().is_err());

    let utf8_128 = "é".repeat(64);
    assert_eq!(utf8_128.len(), 128);
    assert!(utf8_128.parse::<Hash512>().is_err());

    // u8::from_str_radix("+a", 16) aceptaría "+a" si no se validan dígitos hex ASCII puros
    let plus_64 = "+a".repeat(32);
    assert!(plus_64.parse::<Hash256>().is_err());

    let plus_128 = "+a".repeat(64);
    assert!(plus_128.parse::<Hash512>().is_err());
}

#[test]
fn test_bech32m_address_roundtrip_and_error_detection() {
    let addr = hash512(b"rots_bech32m_wallet_key");
    let encoded = addr.to_bech32m();
    assert!(encoded.starts_with("rots1"));

    let decoded = Hash512::from_bech32m(&encoded).expect("Debe decodificar Bech32m");
    assert_eq!(decoded, addr);
    assert_eq!(Hash512::parse_address(&encoded).unwrap(), addr);
    assert_eq!(Hash512::parse_address(&addr.to_hex()).unwrap(), addr);

    // Alterar un carácter debe ser detectado por el checksum BCH de Bech32m
    let mut tampered = encoded.into_bytes();
    let idx = tampered.len() - 3;
    tampered[idx] = if tampered[idx] == b'q' { b'p' } else { b'q' };
    let tampered_str = String::from_utf8(tampered).unwrap();
    assert!(Hash512::from_bech32m(&tampered_str).is_err());
}
