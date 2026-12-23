//! Descriptor y gestor del comité de validadores del clúster.

use std::fs;
use std::path::Path;

use rots_consensus_types::{ValidatorInfo, ValidatorSet};
use rots_crypto_hash::{hash512, Hash512};

use super::hex::{hex_decode, hex_encode};

/// Gestor de persistencia y deserialización del comité de validadores.
pub struct CommitteeManager;

impl CommitteeManager {
    /// Guarda la lista de validadores en disco en formato de texto canónico.
    /// Formato de línea: `<hex_validator_id> <peso> <hex_clave_publica>`
    pub fn save_committee(path: &Path, validators: &[ValidatorInfo]) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Error al crear directorio para comité {}: {}", parent.display(), e))?;
        }

        let mut lines = Vec::new();
        lines.push("# Comité BFT de Validadores Rots".to_string());
        lines.push("# Formato: <hex_id> <peso> <hex_public_key>".to_string());

        for val in validators {
            let id_hex = hex_encode(val.validator_id.as_bytes());
            let pk_hex = hex_encode(&val.public_key);
            lines.push(format!("{} {} {}", id_hex, val.weight, pk_hex));
        }

        let content = lines.join("\n") + "\n";
        fs::write(path, content)
            .map_err(|e| format!("Error al escribir archivo de comité {}: {}", path.display(), e))?;

        Ok(())
    }

    /// Carga y construye el `ValidatorSet` desde un archivo de comité en disco.
    pub fn load_committee(path: &Path) -> Result<ValidatorSet, String> {
        let (set, _) = Self::load_committee_with_raw_bytes(path)?;
        Ok(set)
    }

    /// Carga el archivo de comité en una sola lectura atómica devolviendo `(ValidatorSet, bytes_crudos)`
    /// para verificar `ROTS_EXPECTED_COMMITTEE_HASH` sin ventana TOCTOU (ALTA-03).
    pub fn load_committee_with_raw_bytes(path: &Path) -> Result<(ValidatorSet, Vec<u8>), String> {
        if !path.exists() {
            return Err(format!("El archivo de comité no existe: {}", path.display()));
        }

        let raw = fs::read(path)
            .map_err(|e| format!("Error al leer comité {}: {}", path.display(), e))?;
        let content = String::from_utf8(raw.clone())
            .map_err(|e| format!("El archivo de comité {} no es UTF-8 válido: {}", path.display(), e))?;
        let set = Self::parse_committee_str(&content)?;
        Ok((set, raw))
    }

    /// Parsea un `ValidatorSet` directamente desde texto en memoria (sin lecturas adicionales a disco).
    pub fn parse_committee_str(content: &str) -> Result<ValidatorSet, String> {
        let content = content.trim_start_matches('\u{feff}');

        let mut validators = Vec::new();

        for line in content.lines() {
            let trimmed = line.trim().trim_start_matches('\u{feff}');
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }

            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.is_empty() {
                continue;
            }

            let (validator_id, weight, public_key) = if parts.len() == 1 {
                // Formato ultra-simplificado (1 columna): solo la clave pública hex
                let pk = hex_decode(parts[0])
                    .map_err(|e| format!("Clave pública inválida en comité: {}", e))?;
                let id = hash512(&pk);
                (id, 1u64, pk)
            } else if parts.len() == 2 {
                // Formato simplificado (2 columnas): <peso> <clave_publica_hex>
                let w: u64 = parts[0]
                    .parse()
                    .map_err(|e| format!("Peso de validador inválido '{}': {}", parts[0], e))?;
                let pk = hex_decode(parts[1])
                    .map_err(|e| format!("Clave pública inválida en comité: {}", e))?;
                let id = hash512(&pk);
                (id, w, pk)
            } else {
                // Formato canónico clásico (3 columnas): <hex_id> <peso> <hex_public_key>
                let id_bytes = hex_decode(parts[0])
                    .map_err(|e| format!("ID de validador inválido en comité: {}", e))?;
                if id_bytes.len() != 64 {
                    return Err("Longitud de ID de validador debe ser de 64 bytes (Hash512)".into());
                }
                let mut id_arr = [0u8; 64];
                id_arr.copy_from_slice(&id_bytes);
                let validator_id = Hash512::from_bytes(id_arr);

                let weight: u64 = parts[1]
                    .parse()
                    .map_err(|e| format!("Peso de validador inválido '{}': {}", parts[1], e))?;

                let public_key = hex_decode(parts[2])
                    .map_err(|e| format!("Clave pública de validador inválida en comité: {}", e))?;

                // Verificamos que el ID coincida con el hash de la clave pública
                let computed_id = hash512(&public_key);
                if computed_id != validator_id {
                    return Err(format!(
                        "Discrepancia en comité: ID {} no coincide con Hash(PK) {}",
                        validator_id, computed_id
                    ));
                }

                (validator_id, weight, public_key)
            };

            validators.push(ValidatorInfo {
                validator_id,
                public_key,
                weight,
            });
        }

        if validators.is_empty() {
            return Err("El archivo de comité no contiene ningún validador válido".into());
        }

        ValidatorSet::new(validators).map_err(|e| format!("Error al crear ValidatorSet: {}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_committee_formats_flexibility() {
        let dummy_pk = vec![42u8; 32];
        let dummy_pk_hex = hex_encode(&dummy_pk);
        let computed_id = hash512(&dummy_pk);
        let id_hex = hex_encode(computed_id.as_bytes());

        let temp_dir = std::env::temp_dir();

        // 1. Probar formato 1 columna: solo la clave pública
        let path1 = temp_dir.join("test_comm_1.txt");
        let content_1 = format!("# Comentario\n{}\n", dummy_pk_hex);
        fs::write(&path1, content_1).unwrap();
        let val_set1 = CommitteeManager::load_committee(&path1).unwrap();
        assert_eq!(val_set1.total_weight(), 1);
        assert_eq!(val_set1.validators()[0].validator_id, computed_id);
        let _ = fs::remove_file(&path1);

        // 2. Probar formato 2 columnas: <peso> <pk>
        let path2 = temp_dir.join("test_comm_2.txt");
        let content_2 = format!("5 {}\n", dummy_pk_hex);
        fs::write(&path2, content_2).unwrap();
        let val_set2 = CommitteeManager::load_committee(&path2).unwrap();
        assert_eq!(val_set2.total_weight(), 5);
        let _ = fs::remove_file(&path2);

        // 3. Probar formato clásico 3 columnas: <id> <peso> <pk>
        let path3 = temp_dir.join("test_comm_3.txt");
        let content_3 = format!("{} 1 {}\n", id_hex, dummy_pk_hex);
        fs::write(&path3, content_3).unwrap();
        let val_set3 = CommitteeManager::load_committee(&path3).unwrap();
        assert_eq!(val_set3.total_weight(), 1);
        let _ = fs::remove_file(&path3);
    }
}
