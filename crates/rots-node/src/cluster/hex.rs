//! Utilidades de codificación y decodificación hexadecimal determinista.

/// Codifica un slice de bytes a una cadena hexadecimal en minúsculas.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Decodifica una cadena hexadecimal a un vector de bytes.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let clean = s.trim().trim_start_matches('\u{feff}');
    if !clean.is_ascii() || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Carácter hexadecimal inválido".into());
    }
    if !clean.len().is_multiple_of(2) {
        return Err("Longitud hexadecimal impar".into());
    }

    let mut bytes = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let chunk = &clean[i..i + 2];
        let byte = u8::from_str_radix(chunk, 16)
            .map_err(|e| format!("Carácter hexadecimal inválido '{}': {}", chunk, e))?;
        bytes.push(byte);
    }

    Ok(bytes)
}
