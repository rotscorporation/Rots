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
        if !path.exists() {
            return Err(format!("El archivo de comité no existe: {}", path.display()));
        }

        let content = fs::read_to_string(path)
            .map_err(|e| format!("Error al leer comité {}: {}", path.display(), e))?;
        let content = content.trim_start_matches('\u{feff}');

        let mut validators = Vec::new();

        for line in content.lines() {
            let trimmed = line.trim().trim_start_matches('\u{feff}');
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }

            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() < 3 {
                continue;
            }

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
