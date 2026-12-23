//! Codificación y decodificación Bech32m (BIP-350) en Rust puro para direcciones `rots1...`.

use crate::error::CryptoHashError;

/// Prefijo legible por humanos (HRP) canónico para direcciones ROTS.
pub const ROTS_ADDRESS_HRP: &str = "rots";

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;
const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];

fn polymod(values: &[u8]) -> u32 {
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let bytes = hrp.as_bytes();
    let mut ret = Vec::with_capacity(bytes.len() * 2 + 1);
    for &b in bytes {
        ret.push(b >> 5);
    }
    ret.push(0);
    for &b in bytes {
        ret.push(b & 31);
    }
    ret
}

fn create_checksum(hrp: &str, data: &[u8]) -> [u8; 6] {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0u8; 6]);
    let polymod_val = polymod(&values) ^ BECH32M_CONST;
    let mut checksum = [0u8; 6];
    for (i, byte) in checksum.iter_mut().enumerate() {
        *byte = ((polymod_val >> (5 * (5 - i))) & 31) as u8;
    }
    checksum
}

fn verify_checksum(hrp: &str, data: &[u8]) -> bool {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data);
    polymod(&values) == BECH32M_CONST
}

fn convert_bits(data: &[u8], from_bits: u32, to_bits: u32, pad: bool) -> Result<Vec<u8>, CryptoHashError> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut ret = Vec::with_capacity((data.len() * from_bits as usize).div_ceil(to_bits as usize));
    let maxv: u32 = (1 << to_bits) - 1;
    let max_acc: u32 = (1 << (from_bits + to_bits - 1)) - 1;

    for &value in data {
        let v = value as u32;
        if (v >> from_bits) != 0 {
            return Err(CryptoHashError::InvalidHexFormat);
        }
        acc = ((acc << from_bits) | v) & max_acc;
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }

    if pad {
        if bits > 0 {
            ret.push(((acc << (to_bits - bits)) & maxv) as u8);
        }
    } else if bits >= from_bits || ((acc << (to_bits - bits)) & maxv) != 0 {
        return Err(CryptoHashError::InvalidHexFormat);
    }

    Ok(ret)
}

/// Codifica bytes arbitrarios con prefijo `hrp` en formato Bech32m (BIP-350).
pub fn encode_bech32m(hrp: &str, bytes: &[u8]) -> Result<String, CryptoHashError> {
    if hrp.is_empty() || hrp.len() > 83 || !hrp.bytes().all(|b| (33..=126).contains(&b)) {
        return Err(CryptoHashError::InvalidHexFormat);
    }
    // AUD6-B02: Validar longitud máxima antes de asignar en convert_bits
    let words_len = bytes
        .len()
        .checked_mul(8)
        .map(|bits| bits.div_ceil(5))
        .ok_or(CryptoHashError::InvalidHexFormat)?;
    if hrp
        .len()
        .saturating_add(1)
        .saturating_add(words_len)
        .saturating_add(6)
        > 160
    {
        return Err(CryptoHashError::InvalidHexFormat);
    }
    let hrp_lower = hrp.to_ascii_lowercase();
    let words = convert_bits(bytes, 8, 5, true)?;
    let checksum = create_checksum(&hrp_lower, &words);

    let mut out = String::with_capacity(hrp_lower.len() + 1 + words.len() + 6);
    out.push_str(&hrp_lower);
    out.push('1');
    for w in words.into_iter().chain(checksum.into_iter()) {
        out.push(CHARSET[w as usize] as char);
    }
    if out.len() > 160 {
        return Err(CryptoHashError::InvalidHexFormat);
    }
    Ok(out)
}

/// Decodifica una cadena Bech32m validando formato, casing uniforme y checksum BIP-350.
pub fn decode_bech32m(encoded: &str) -> Result<(String, Vec<u8>), CryptoHashError> {
    if encoded.len() < 8 || encoded.len() > 160 || !encoded.is_ascii() {
        return Err(CryptoHashError::InvalidHexFormat);
    }
    if encoded.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(CryptoHashError::InvalidHexFormat);
    }

    let has_lower = encoded.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = encoded.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(CryptoHashError::InvalidHexFormat);
    }

    let lower = encoded.to_ascii_lowercase();
    let pos = lower.rfind('1').ok_or(CryptoHashError::InvalidHexFormat)?;
    if pos == 0 || pos + 7 > lower.len() {
        return Err(CryptoHashError::InvalidHexFormat);
    }

    let hrp = &lower[..pos];
    if hrp.len() > 83 || !hrp.bytes().all(|b| (33..=126).contains(&b)) {
        return Err(CryptoHashError::InvalidHexFormat);
    }
    let data_part = &lower[pos + 1..];

    let mut data_words = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        let idx = CHARSET
            .iter()
            .position(|&c| c == b)
            .ok_or(CryptoHashError::InvalidHexFormat)?;
        data_words.push(idx as u8);
    }

    if !verify_checksum(hrp, &data_words) {
        return Err(CryptoHashError::InvalidHexFormat);
    }

    let payload_words = &data_words[..data_words.len() - 6];
    let bytes = convert_bits(payload_words, 5, 8, false)?;
    Ok((hrp.to_string(), bytes))
}
