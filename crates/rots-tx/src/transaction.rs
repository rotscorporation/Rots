//! Estructura de Transacción en ROTS con arquitectura Segregated Witness (SegWit) y Transacciones Confidenciales (ZK).

use rots_crypto_hash::{hash512_with_domain, Hash512, DOMAIN_TRANSACTION};
use rots_crypto_zk::{ExcessSignature, PedersenCommitment, RangeProof};
use rots_types::{Amount, BlockHeight};

use crate::error::TxError;
use crate::input::TxInput;
use crate::outpoint::OutPoint;
use crate::output::TxOutput;
use crate::sighash::compute_sighash;

/// Transacción canónica del protocolo ROTS.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Transaction {
    /// Versión del protocolo de transacción.
    pub version: u32,
    /// Vector de entradas gastadas.
    pub inputs: Vec<TxInput>,
    /// Vector de nuevas salidas generadas.
    pub outputs: Vec<TxOutput>,
    /// Altura de bloque a partir de la cual es válida (0 para inmediata).
    pub lock_time: BlockHeight,
    /// Firma Schnorr de exceso ZK opcional que certifica la conservación de balance
    /// en transacciones confidenciales sin revelar montos.
    pub excess_signature: Option<ExcessSignature>,
}

impl Transaction {
    pub const CURRENT_VERSION: u32 = 1;

    /// Crea una nueva transacción regular verificando que contenga al menos una entrada y una salida.
    pub fn new(
        version: u32,
        inputs: Vec<TxInput>,
        outputs: Vec<TxOutput>,
        lock_time: BlockHeight,
    ) -> Result<Self, TxError> {
        Self::new_with_excess(version, inputs, outputs, lock_time, None)
    }

    /// Crea una transacción confidencial protegida por Zero-Knowledge.
    pub fn new_confidential(
        version: u32,
        inputs: Vec<TxInput>,
        outputs: Vec<TxOutput>,
        lock_time: BlockHeight,
        excess_signature: ExcessSignature,
    ) -> Result<Self, TxError> {
        Self::new_with_excess(version, inputs, outputs, lock_time, Some(excess_signature))
    }

    /// Crea una transacción especificando opcionalmente la firma de exceso ZK.
    pub fn new_with_excess(
        version: u32,
        inputs: Vec<TxInput>,
        outputs: Vec<TxOutput>,
        lock_time: BlockHeight,
        excess_signature: Option<ExcessSignature>,
    ) -> Result<Self, TxError> {
        if inputs.is_empty() {
            return Err(TxError::NoInputs);
        }
        if outputs.is_empty() {
            return Err(TxError::NoOutputs);
        }

        for out in &outputs {
            if !out.is_valid_amount() {
                return Err(TxError::InvalidOutputAmount);
            }
        }

        Ok(Self {
            version,
            inputs,
            outputs,
            lock_time,
            excess_signature,
        })
    }

    /// Crea una transacción coinbase (solo permitida como la primera transacción de cada bloque).
    pub fn new_coinbase(
        version: u32,
        coinbase_input: TxInput,
        outputs: Vec<TxOutput>,
        lock_time: BlockHeight,
    ) -> Result<Self, TxError> {
        if !coinbase_input.is_coinbase() {
            return Err(TxError::SerializationError(
                "La entrada suministrada no es de tipo Coinbase".into(),
            ));
        }
        if outputs.is_empty() {
            return Err(TxError::NoOutputs);
        }

        Ok(Self {
            version,
            inputs: vec![coinbase_input],
            outputs,
            lock_time,
            excess_signature: None,
        })
    }

    /// Determina si la transacción es de tipo Coinbase.
    pub fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1 && self.inputs[0].is_coinbase()
    }

    /// Determina si la transacción utiliza confidencialidad Zero-Knowledge en sus salidas o exceso.
    pub fn is_confidential(&self) -> bool {
        self.outputs.iter().any(|o| o.is_confidential()) || self.excess_signature.is_some()
    }

    /// Calcula el identificador canónico unívoco de la transacción (TxId) como Hash512.
    ///
    /// Implementa Segregated Witness (SegWit): se calcula exclusivamente sobre los datos de
    /// efecto de la transacción, segregando las firmas y claves públicas de los testigos.
    /// Esto garantiza matemáticamente la no-maleabilidad del TxId.
    pub fn tx_id(&self) -> Hash512 {
        let serialized = self.to_bytes_for_id();
        hash512_with_domain(DOMAIN_TRANSACTION, &serialized)
    }

    /// Calcula el identificador de testigo de la transacción (wtxid).
    ///
    /// Para transacciones Coinbase retorna Hash512::ZERO según la especificación BIP 141.
    /// Para transacciones regulares, compromete los datos completos incluyendo los testigos.
    pub fn wtxid(&self) -> Hash512 {
        if self.is_coinbase() {
            Hash512::ZERO
        } else {
            let serialized = self.to_bytes_with_witness();
            hash512_with_domain(DOMAIN_TRANSACTION, &serialized)
        }
    }

    /// Calcula el sighash determinista para una entrada dada.
    pub fn sighash(&self, input_index: usize) -> Result<Hash512, TxError> {
        compute_sighash(
            self.version,
            &self.inputs,
            &self.outputs,
            self.lock_time.as_u64(),
            input_index,
        )
    }

    /// Suma el monto total de todas las salidas explícitas.
    pub fn total_output_amount(&self) -> Result<Amount, TxError> {
        let mut total = Amount::ZERO;
        for out in &self.outputs {
            total = total
                .checked_add(out.amount)
                .map_err(|_| TxError::InvalidOutputAmount)?;
        }
        Ok(total)
    }

    /// Serialización canónica de los datos de efecto de la transacción utilizada para calcular el TxId.
    ///
    /// Excluye los datos de testigo (`signature` y `public_key` de cada entrada, y `excess_signature`),
    /// previniendo cualquier forma de maleabilidad.
    pub fn to_bytes_for_id(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.version.to_le_bytes());

        buf.extend_from_slice(&(self.inputs.len() as u32).to_le_bytes());
        for input in &self.inputs {
            buf.extend_from_slice(input.previous_outpoint.tx_id.as_bytes());
            buf.extend_from_slice(&input.previous_outpoint.index.to_le_bytes());
            buf.extend_from_slice(&input.sequence.to_le_bytes());
        }

        buf.extend_from_slice(&(self.outputs.len() as u32).to_le_bytes());
        for output in &self.outputs {
            buf.extend_from_slice(&output.amount.as_atomic().to_le_bytes());
            buf.extend_from_slice(output.recipient_pubkey_hash.as_bytes());
            if let Some(ref comm) = output.commitment {
                buf.push(1u8);
                buf.extend_from_slice(&comm.to_bytes());
            } else {
                buf.push(0u8);
            }
        }

        buf.extend_from_slice(&self.lock_time.as_u64().to_le_bytes());
        buf
    }

    /// Serialización binaria completa de la transacción incluyendo todos sus testigos (firmas, claves públicas y firma ZK).
    ///
    /// Utilizada para la transmisión en la red P2P, inclusión en bloques y almacenamiento persistente en disco.
    pub fn to_bytes_with_witness(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.version.to_le_bytes());

        buf.extend_from_slice(&(self.inputs.len() as u32).to_le_bytes());
        for input in &self.inputs {
            buf.extend_from_slice(input.previous_outpoint.tx_id.as_bytes());
            buf.extend_from_slice(&input.previous_outpoint.index.to_le_bytes());
            buf.extend_from_slice(&(input.signature.len() as u32).to_le_bytes());
            buf.extend_from_slice(&input.signature);
            buf.extend_from_slice(&(input.public_key.len() as u32).to_le_bytes());
            buf.extend_from_slice(&input.public_key);
            buf.extend_from_slice(&input.sequence.to_le_bytes());
        }

        buf.extend_from_slice(&(self.outputs.len() as u32).to_le_bytes());
        for output in &self.outputs {
            buf.extend_from_slice(&output.amount.as_atomic().to_le_bytes());
            buf.extend_from_slice(output.recipient_pubkey_hash.as_bytes());
            if let Some(ref comm) = output.commitment {
                buf.push(1u8);
                buf.extend_from_slice(&comm.to_bytes());
            } else {
                buf.push(0u8);
            }
            if let Some(ref rp) = output.range_proof {
                buf.push(1u8);
                let rp_bytes = rp.to_bytes();
                buf.extend_from_slice(&(rp_bytes.len() as u32).to_le_bytes());
                buf.extend_from_slice(&rp_bytes);
            } else {
                buf.push(0u8);
            }
        }

        buf.extend_from_slice(&self.lock_time.as_u64().to_le_bytes());

        // Testigo de exceso ZK
        if let Some(ref sig) = self.excess_signature {
            buf.push(1u8);
            buf.extend_from_slice(&sig.r_point);
            buf.extend_from_slice(&sig.s_scalar);
        } else {
            buf.push(0u8);
        }

        buf
    }

    /// Deserializa una transacción a partir de su formato binario con testigos.
    pub fn from_bytes_with_witness(bytes: &[u8]) -> Result<(Self, usize), TxError> {
        let min_len = 4 + 4 + 4 + 8 + 1;
        if bytes.len() < min_len {
            return Err(TxError::SerializationError(
                "Longitud insuficiente para transacción".into(),
            ));
        }

        let mut offset = 0;
        let version = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        offset += 4;

        let input_count = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;

        // Protección contra OOM DoS: validar que el conteo no exceda el límite físico
        let min_input_size = 64 + 4 + 4 + 4; // 76 bytes mínimo por entrada
        let max_possible_inputs = (bytes.len().saturating_sub(offset)) / min_input_size;
        if input_count > max_possible_inputs || input_count > 20_000 {
            return Err(TxError::SerializationError(format!(
                "Conteo de entradas ({}) excede el límite físico restante ({})",
                input_count, max_possible_inputs
            )));
        }

        let mut inputs = Vec::with_capacity(input_count.min(512));
        for _ in 0..input_count {
            if bytes.len() < offset + 64 + 4 + 4 {
                return Err(TxError::SerializationError("Entrada de transacción truncada".into()));
            }
            let prev_tx_id = Hash512::try_from_slice(&bytes[offset..offset + 64])
                .map_err(|e| TxError::SerializationError(e.to_string()))?;
            offset += 64;

            let prev_index = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
            offset += 4;

            let sig_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;

            if bytes.len() < offset + sig_len + 4 {
                return Err(TxError::SerializationError("Firma de entrada truncada".into()));
            }
            let signature = bytes[offset..offset + sig_len].to_vec();
            offset += sig_len;

            let pk_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;

            if bytes.len() < offset + pk_len + 4 {
                return Err(TxError::SerializationError(
                    "Clave pública de entrada truncada".into(),
                ));
            }
            let public_key = bytes[offset..offset + pk_len].to_vec();
            offset += pk_len;

            let sequence = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
            offset += 4;

            inputs.push(TxInput {
                previous_outpoint: OutPoint::new(prev_tx_id, prev_index),
                signature,
                public_key,
                sequence,
            });
        }

        if bytes.len() < offset + 4 {
            return Err(TxError::SerializationError("Falta conteo de salidas".into()));
        }
        let output_count = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;

        // Protección contra OOM DoS: validar que el conteo no exceda el límite físico
        let min_output_size = 16 + 64 + 1; // 81 bytes mínimo por salida
        let max_possible_outputs = (bytes.len().saturating_sub(offset)) / min_output_size;
        if output_count > max_possible_outputs || output_count > 20_000 {
            return Err(TxError::SerializationError(format!(
                "Conteo de salidas ({}) excede el límite físico restante ({})",
                output_count, max_possible_outputs
            )));
        }

        let mut outputs = Vec::with_capacity(output_count.min(512));
        for _ in 0..output_count {
            if bytes.len() < offset + 16 + 64 + 1 {
                return Err(TxError::SerializationError("Salida de transacción truncada".into()));
            }
            let amount = Amount::from_allianz(u128::from_le_bytes(bytes[offset..offset + 16].try_into().unwrap()));
            offset += 16;

            let recipient = Hash512::try_from_slice(&bytes[offset..offset + 64])
                .map_err(|e| TxError::SerializationError(e.to_string()))?;
            offset += 64;

            let has_comm = bytes[offset];
            offset += 1;

            let commitment = if has_comm == 1 {
                if bytes.len() < offset + 32 {
                    return Err(TxError::SerializationError(
                        "Compromiso Pedersen truncado".into(),
                    ));
                }
                let mut comm_bytes = [0u8; 32];
                comm_bytes.copy_from_slice(&bytes[offset..offset + 32]);
                offset += 32;
                Some(
                    PedersenCommitment::from_bytes(&comm_bytes)
                        .map_err(|e| TxError::SerializationError(e.to_string()))?,
                )
            } else {
                None
            };

            let range_proof = if bytes.len() > offset && bytes[offset] == 1 {
                offset += 1;
                if bytes.len() < offset + 4 {
                    return Err(TxError::SerializationError(
                        "Longitud de RangeProof truncada".into(),
                    ));
                }
                let rp_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
                offset += 4;
                if bytes.len() < offset + rp_len {
                    return Err(TxError::SerializationError(
                        "Bytes de RangeProof truncados".into(),
                    ));
                }
                let rp = RangeProof::from_bytes(&bytes[offset..offset + rp_len])
                    .map_err(|e| TxError::SerializationError(e.to_string()))?;
                offset += rp_len;
                Some(rp)
            } else if bytes.len() > offset && bytes[offset] == 0 {
                offset += 1;
                None
            } else {
                None
            };

            outputs.push(TxOutput {
                amount,
                recipient_pubkey_hash: recipient,
                commitment,
                range_proof,
            });
        }

        if bytes.len() < offset + 8 {
            return Err(TxError::SerializationError("Lock time truncado".into()));
        }
        let lock_time = BlockHeight::new(u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap()));
        offset += 8;

        let excess_signature = if bytes.len() > offset && bytes[offset] == 1 {
            offset += 1;
            if bytes.len() < offset + 64 {
                return Err(TxError::SerializationError("ExcessSignature truncada".into()));
            }
            let mut r_point = [0u8; 32];
            r_point.copy_from_slice(&bytes[offset..offset + 32]);
            offset += 32;

            let mut s_scalar = [0u8; 32];
            s_scalar.copy_from_slice(&bytes[offset..offset + 32]);
            offset += 32;

            Some(ExcessSignature { r_point, s_scalar })
        } else if bytes.len() > offset && bytes[offset] == 0 {
            offset += 1;
            None
        } else {
            None
        };

        let tx = if inputs.len() == 1 && inputs[0].is_coinbase() {
            Transaction::new_coinbase(version, inputs[0].clone(), outputs, lock_time)?
        } else {
            Transaction::new_with_excess(version, inputs, outputs, lock_time, excess_signature)?
        };

        Ok((tx, offset))
    }

    /// Tamaño serializado total en bytes (incluyendo datos de testigo).
    pub fn size_bytes(&self) -> usize {
        self.to_bytes_with_witness().len()
    }

    /// Tamaño serializado base en bytes (excluyendo datos de testigo).
    pub fn base_size(&self) -> usize {
        self.to_bytes_for_id().len()
    }
}
