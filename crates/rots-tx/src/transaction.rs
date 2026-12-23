//! Estructura de Transacción en ROTS con arquitectura Segregated Witness (SegWit) y Transacciones Confidenciales (ZK).

use rots_crypto_hash::{hash512_with_domain, Hash512};
use rots_crypto_zk::{ExcessSignature, MerkleBranch, PedersenCommitment, PqcNullifier, RangeProof};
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

        for input in &inputs {
            if !input.is_confidential()
                && (input.merkle_branch.is_some()
                    || input.anchor_root.is_some()
                    || input.stealth_opening.is_some())
            {
                return Err(TxError::SerializationError(
                    "Una entrada transparente (sin nullifier) no puede portar merkle_branch, anchor_root ni stealth_opening"
                        .into(),
                ));
            }
        }

        for out in &outputs {
            if !out.is_valid_amount_with_batched_proof(excess_signature.is_some()) {
                return Err(TxError::InvalidOutputAmount);
            }
        }

        // Resolución de deduplicación de claves públicas para entradas secundarias en memoria
        let mut resolved_inputs = inputs;
        if resolved_inputs.len() > 1 && !resolved_inputs[0].public_key.is_empty() {
            for i in 1..resolved_inputs.len() {
                if resolved_inputs[i].public_key.is_empty() {
                    resolved_inputs[i].public_key = resolved_inputs[0].public_key.clone();
                }
            }
        }

        Ok(Self {
            version,
            inputs: resolved_inputs,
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
        if !coinbase_input.is_confidential()
            && (coinbase_input.merkle_branch.is_some()
                || coinbase_input.anchor_root.is_some()
                || coinbase_input.stealth_opening.is_some())
        {
            return Err(TxError::SerializationError(
                "Una entrada coinbase no puede portar merkle_branch, anchor_root ni stealth_opening"
                    .into(),
            ));
        }

        for out in &outputs {
            if out.commitment.is_some()
                || out.range_proof.is_some()
                || out.pqc_commitment.is_some()
                || out.kem_ciphertext.is_some()
                || out.encrypted_payload.is_some()
            {
                return Err(TxError::InvalidOutputAmount);
            }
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

    /// Determina si la transacción utiliza confidencialidad Zero-Knowledge en sus entradas, salidas o exceso.
    pub fn is_confidential(&self) -> bool {
        self.inputs.iter().any(|i| i.is_confidential())
            || self.outputs.iter().any(|o| o.is_confidential())
            || self.excess_signature.is_some()
            || self.is_pqc_confidential()
    }

    /// Determina si la transacción es 100% confidencial anónima post-cuántica.
    pub fn is_pqc_confidential(&self) -> bool {
        !self.is_coinbase()
            && !self.inputs.is_empty()
            && self.inputs.iter().all(|i| i.is_confidential())
            && !self.outputs.is_empty()
            && self.outputs.iter().any(|o| o.is_pqc_confidential())
            && self
                .outputs
                .iter()
                .all(|o| o.is_pqc_confidential() || (o.recipient_pubkey_hash.is_zero() && !o.is_confidential()))
    }

    /// Calcula el identificador canónico unívoco de la transacción (TxId) como Hash512.
    ///
    /// Implementa Segregated Witness (SegWit): se calcula exclusivamente sobre los datos de
    /// efecto de la transacción, segregando las firmas y claves públicas de los testigos.
    /// Esto garantiza matemáticamente la no-maleabilidad del TxId.
    pub fn tx_id(&self) -> Hash512 {
        let serialized = self.to_bytes_for_id();
        hash512_with_domain(b"ROTS-TX-ID-V2", &serialized)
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
            hash512_with_domain(b"ROTS-TX-WTXID-V2", &serialized)
        }
    }

    /// Calcula el sighash determinista para una entrada dada (Shard 0 / Monolithic).
    pub fn sighash(&self, input_index: usize) -> Result<Hash512, TxError> {
        compute_sighash(
            self.version,
            &self.inputs,
            &self.outputs,
            self.lock_time.as_u64(),
            input_index,
        )
    }

    /// Calcula el sighash determinista vinculado estrictamente a `shard_id` (anti-replay cross-shard).
    pub fn sighash_for_shard(&self, input_index: usize, shard_id: u16) -> Result<Hash512, TxError> {
        crate::sighash::compute_sighash_for_shard(
            self.version,
            &self.inputs,
            &self.outputs,
            self.lock_time.as_u64(),
            input_index,
            shard_id,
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

            // VULN-UTXO-02: Campos opcionales post-cuánticos en TxInput
            if let Some(ref nullifier) = input.nullifier {
                buf.push(1u8);
                buf.extend_from_slice(nullifier.as_bytes());
            } else {
                buf.push(0u8);
            }

            if let Some(ref anchor) = input.anchor_root {
                buf.push(1u8);
                buf.extend_from_slice(anchor.as_bytes());
            } else {
                buf.push(0u8);
            }

            if let Some(ref branch) = input.merkle_branch {
                buf.push(1u8);
                let branch_bytes = branch.to_bytes();
                buf.extend_from_slice(&(branch_bytes.len() as u32).to_le_bytes());
                buf.extend_from_slice(&branch_bytes);
            } else {
                buf.push(0u8);
            }

            if let Some((ref tag, out_idx)) = input.stealth_opening {
                buf.push(1u8);
                buf.extend_from_slice(tag);
                buf.extend_from_slice(&out_idx.to_le_bytes());
            } else {
                buf.push(0u8);
            }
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

            // VULN-UTXO-02: Campos opcionales post-cuánticos en TxOutput
            if let Some(ref kem_ct) = output.kem_ciphertext {
                buf.push(1u8);
                buf.extend_from_slice(&(kem_ct.len() as u32).to_le_bytes());
                buf.extend_from_slice(kem_ct);
            } else {
                buf.push(0u8);
            }

            if let Some(ref pqc_comm) = output.pqc_commitment {
                buf.push(1u8);
                buf.extend_from_slice(pqc_comm.as_bytes());
            } else {
                buf.push(0u8);
            }

            if let Some(ref payload) = output.encrypted_payload {
                buf.push(1u8);
                buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                buf.extend_from_slice(payload);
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
        for (i, input) in self.inputs.iter().enumerate() {
            buf.extend_from_slice(input.previous_outpoint.tx_id.as_bytes());
            buf.extend_from_slice(&input.previous_outpoint.index.to_le_bytes());
            buf.extend_from_slice(&(input.signature.len() as u32).to_le_bytes());
            buf.extend_from_slice(&input.signature);

            // Deduplicación de claves públicas PQC en la serialización física:
            // Si la clave coincide con una entrada previa, se escribe un puntero de referencia de 4 bytes
            // con el bit 31 activado (0x8000_0000 | ref_idx) y se omiten los ~2.592 bytes de la clave pública.
            let mut deduplicated_ref = None;
            if i > 0 && !input.public_key.is_empty() {
                for (prev_idx, prev_input) in self.inputs[..i].iter().enumerate() {
                    if prev_input.public_key == input.public_key {
                        deduplicated_ref = Some(prev_idx);
                        break;
                    }
                }
            }

            if let Some(ref_idx) = deduplicated_ref {
                let ref_tag = 0x8000_0000u32 | (ref_idx as u32);
                buf.extend_from_slice(&ref_tag.to_le_bytes());
            } else {
                buf.extend_from_slice(&(input.public_key.len() as u32).to_le_bytes());
                buf.extend_from_slice(&input.public_key);
            }

            buf.extend_from_slice(&input.sequence.to_le_bytes());

            // VULN-UTXO-02: Campos opcionales post-cuánticos en TxInput
            if let Some(ref nullifier) = input.nullifier {
                buf.push(1u8);
                buf.extend_from_slice(nullifier.as_bytes());
            } else {
                buf.push(0u8);
            }

            if let Some(ref anchor) = input.anchor_root {
                buf.push(1u8);
                buf.extend_from_slice(anchor.as_bytes());
            } else {
                buf.push(0u8);
            }

            if let Some(ref branch) = input.merkle_branch {
                buf.push(1u8);
                let branch_bytes = branch.to_bytes();
                buf.extend_from_slice(&(branch_bytes.len() as u32).to_le_bytes());
                buf.extend_from_slice(&branch_bytes);
            } else {
                buf.push(0u8);
            }

            if let Some((ref tag, out_idx)) = input.stealth_opening {
                buf.push(1u8);
                buf.extend_from_slice(tag);
                buf.extend_from_slice(&out_idx.to_le_bytes());
            } else {
                buf.push(0u8);
            }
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

            // VULN-UTXO-02: Campos opcionales post-cuánticos en TxOutput
            if let Some(ref kem_ct) = output.kem_ciphertext {
                buf.push(1u8);
                buf.extend_from_slice(&(kem_ct.len() as u32).to_le_bytes());
                buf.extend_from_slice(kem_ct);
            } else {
                buf.push(0u8);
            }

            if let Some(ref pqc_comm) = output.pqc_commitment {
                buf.push(1u8);
                buf.extend_from_slice(pqc_comm.as_bytes());
            } else {
                buf.push(0u8);
            }

            if let Some(ref payload) = output.encrypted_payload {
                buf.push(1u8);
                buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                buf.extend_from_slice(payload);
            } else {
                buf.push(0u8);
            }
        }

        buf.extend_from_slice(&self.lock_time.as_u64().to_le_bytes());

        // Testigo de exceso ZK STARK
        if let Some(ref sig) = self.excess_signature {
            buf.push(1u8);
            let sig_bytes = sig.to_bytes();
            buf.extend_from_slice(&(sig_bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(&sig_bytes);
        } else {
            buf.push(0u8);
        }

        buf
    }

    /// Lee un byte de etiqueta booleano estricto (`0` o `1`).
    fn read_bool_tag(bytes: &[u8], offset: &mut usize, field: &str) -> Result<bool, TxError> {
        if bytes.len() <= *offset {
            return Err(TxError::SerializationError(format!("Falta tag de {field}")));
        }
        let tag = bytes[*offset];
        *offset += 1;
        match tag {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(TxError::SerializationError(format!(
                "Tag booleano inválido ({other}) para {field}"
            ))),
        }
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
        let min_input_size = 64 + 4 + 4 + 4 + 4 + 1 + 1 + 1; // 82 bytes mínimo por entrada
        let max_possible_inputs = (bytes.len().saturating_sub(offset)) / min_input_size;
        if input_count > max_possible_inputs || input_count > 20_000 {
            return Err(TxError::SerializationError(format!(
                "Conteo de entradas ({}) excede el límite físico restante ({})",
                input_count, max_possible_inputs
            )));
        }

        const MAX_SIG_BYTES: usize = 16_384;
        const MAX_PK_BYTES: usize = 8_192;
        const MAX_TOTAL_WITNESS_MEM: usize = 8 * 1024 * 1024; // Anti-amplificación OOM

        let mut total_witness_mem = 0usize;
        let mut inputs: Vec<TxInput> = Vec::with_capacity(input_count.min(512));
        for _ in 0..input_count {
            let input_head_end = offset
                .checked_add(64 + 4 + 4)
                .ok_or_else(|| TxError::SerializationError("Desbordamiento en cabecera de entrada".into()))?;
            if bytes.len() < input_head_end {
                return Err(TxError::SerializationError("Entrada de transacción truncada".into()));
            }
            let prev_tx_id = Hash512::try_from_slice(&bytes[offset..offset + 64])
                .map_err(|e| TxError::SerializationError(e.to_string()))?;
            offset += 64;

            let prev_index = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
            offset += 4;

            let sig_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;
            if sig_len > MAX_SIG_BYTES {
                return Err(TxError::SerializationError(format!(
                    "Longitud de firma ({sig_len}) excede máximo permitido ({MAX_SIG_BYTES})"
                )));
            }

            let sig_end = offset
                .checked_add(sig_len)
                .ok_or_else(|| TxError::SerializationError("Desbordamiento en longitud de firma".into()))?;
            let pk_hdr_end = sig_end
                .checked_add(4)
                .ok_or_else(|| TxError::SerializationError("Desbordamiento tras firma de entrada".into()))?;
            if bytes.len() < pk_hdr_end {
                return Err(TxError::SerializationError("Firma de entrada truncada".into()));
            }
            let signature = bytes[offset..sig_end].to_vec();
            offset = sig_end;

            let pk_raw = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
            offset += 4;

            let public_key = if (pk_raw & 0x8000_0000) != 0 {
                // Referencia deduplicada a clave pública de entrada previa
                let ref_idx = (pk_raw & 0x7FFF_FFFF) as usize;
                if ref_idx >= inputs.len() {
                    return Err(TxError::SerializationError(format!(
                        "Índice de referencia deduplicada de clave pública fuera de rango: {} >= {}",
                        ref_idx, inputs.len()
                    )));
                }
                if inputs[ref_idx].public_key.is_empty() {
                    return Err(TxError::SerializationError(format!(
                        "La entrada referenciada {} no posee una clave pública válida",
                        ref_idx
                    )));
                }
                inputs[ref_idx].public_key.clone()
            } else if pk_raw == 0 && !inputs.is_empty() && !inputs[0].public_key.is_empty() {
                // AUD9-A01: Alinear con `Transaction::new_with_excess` sin exceptuar `prev_tx_id.is_zero()`,
                // contabilizando siempre la clonación heredada en `total_witness_mem` (anti-OOM).
                inputs[0].public_key.clone()
            } else {
                let pk_len = pk_raw as usize;
                if pk_len > MAX_PK_BYTES {
                    return Err(TxError::SerializationError(format!(
                        "Longitud de clave pública ({pk_len}) excede máximo permitido ({MAX_PK_BYTES})"
                    )));
                }
                let pk_end = offset
                    .checked_add(pk_len)
                    .ok_or_else(|| TxError::SerializationError("Desbordamiento en longitud de clave pública".into()))?;
                if bytes.len() < pk_end {
                    return Err(TxError::SerializationError(
                        "Clave pública de entrada truncada".into(),
                    ));
                }
                let pk = bytes[offset..pk_end].to_vec();
                offset = pk_end;
                pk
            };

            total_witness_mem = total_witness_mem
                .checked_add(signature.len())
                .and_then(|v| v.checked_add(public_key.len()))
                .ok_or_else(|| TxError::SerializationError("Desbordamiento de memoria de testigos".into()))?;
            if total_witness_mem > MAX_TOTAL_WITNESS_MEM {
                return Err(TxError::SerializationError(
                    "Memoria acumulada de testigos excede el límite anti-OOM".into(),
                ));
            }

            let seq_end = offset
                .checked_add(4)
                .ok_or_else(|| TxError::SerializationError("Desbordamiento en secuencia de entrada".into()))?;
            if bytes.len() < seq_end {
                return Err(TxError::SerializationError("Secuencia de entrada truncada".into()));
            }
            let sequence = u32::from_le_bytes(bytes[offset..seq_end].try_into().unwrap());
            offset = seq_end;

            // VULN-UTXO-02: Deserializar campos opcionales post-cuánticos de TxInput
            let nullifier = if Self::read_bool_tag(bytes, &mut offset, "Nullifier")? {
                let end = offset
                    .checked_add(64)
                    .ok_or_else(|| TxError::SerializationError("Desbordamiento en Nullifier".into()))?;
                if bytes.len() < end {
                    return Err(TxError::SerializationError("Nullifier de entrada truncado".into()));
                }
                let mut nullifier_bytes = [0u8; 64];
                nullifier_bytes.copy_from_slice(&bytes[offset..end]);
                offset = end;
                Some(PqcNullifier::from_bytes(nullifier_bytes))
            } else {
                None
            };

            let anchor_root = if Self::read_bool_tag(bytes, &mut offset, "raíz de ancla")? {
                let end = offset
                    .checked_add(64)
                    .ok_or_else(|| TxError::SerializationError("Desbordamiento en raíz de ancla".into()))?;
                if bytes.len() < end {
                    return Err(TxError::SerializationError("Raíz de ancla de entrada truncada".into()));
                }
                let anchor = Hash512::try_from_slice(&bytes[offset..end])
                    .map_err(|e| TxError::SerializationError(e.to_string()))?;
                offset = end;
                Some(anchor)
            } else {
                None
            };

            let merkle_branch = if Self::read_bool_tag(bytes, &mut offset, "MerkleBranch")? {
                let len_end = offset
                    .checked_add(4)
                    .ok_or_else(|| TxError::SerializationError("Desbordamiento en longitud de MerkleBranch".into()))?;
                if bytes.len() < len_end {
                    return Err(TxError::SerializationError("Longitud de MerkleBranch truncada".into()));
                }
                let mb_len = u32::from_le_bytes(bytes[offset..len_end].try_into().unwrap()) as usize;
                offset = len_end;
                let mb_end = offset
                    .checked_add(mb_len)
                    .ok_or_else(|| TxError::SerializationError("Desbordamiento en cuerpo de MerkleBranch".into()))?;
                if bytes.len() < mb_end {
                    return Err(TxError::SerializationError("Bytes de MerkleBranch truncados".into()));
                }
                let mb = MerkleBranch::from_bytes(&bytes[offset..mb_end])
                    .map_err(|e| TxError::SerializationError(e.to_string()))?;
                offset = mb_end;
                Some(mb)
            } else {
                None
            };

            let stealth_opening = if Self::read_bool_tag(bytes, &mut offset, "stealth_opening")? {
                let end = offset
                    .checked_add(36)
                    .ok_or_else(|| TxError::SerializationError("Desbordamiento en stealth_opening".into()))?;
                if bytes.len() < end {
                    return Err(TxError::SerializationError("stealth_opening truncado".into()));
                }
                let mut tag = [0u8; 32];
                tag.copy_from_slice(&bytes[offset..offset + 32]);
                let out_idx = u32::from_le_bytes(bytes[offset + 32..end].try_into().unwrap());
                offset = end;
                Some((tag, out_idx))
            } else {
                None
            };

            if nullifier.is_none()
                && (merkle_branch.is_some()
                    || anchor_root.is_some()
                    || stealth_opening.is_some())
            {
                return Err(TxError::SerializationError(
                    "Entrada transparente deserializada con campos confidenciales espurios rechazada"
                        .into(),
                ));
            }

            inputs.push(TxInput {
                previous_outpoint: OutPoint::new(prev_tx_id, prev_index),
                signature,
                public_key,
                sequence,
                nullifier,
                anchor_root,
                merkle_branch,
                stealth_opening,
            });
        }

        let out_count_end = offset
            .checked_add(4)
            .ok_or_else(|| TxError::SerializationError("Desbordamiento en conteo de salidas".into()))?;
        if bytes.len() < out_count_end {
            return Err(TxError::SerializationError("Falta conteo de salidas".into()));
        }
        let output_count = u32::from_le_bytes(bytes[offset..out_count_end].try_into().unwrap()) as usize;
        offset = out_count_end;

        // Protección contra OOM DoS: validar que el conteo no exceda el límite físico
        let min_output_size = 16 + 64 + 1 + 1 + 1 + 1 + 1; // 85 bytes mínimo por salida
        let max_possible_outputs = (bytes.len().saturating_sub(offset)) / min_output_size;
        if output_count > max_possible_outputs || output_count > 20_000 {
            return Err(TxError::SerializationError(format!(
                "Conteo de salidas ({}) excede el límite físico restante ({})",
                output_count, max_possible_outputs
            )));
        }

        let mut outputs = Vec::with_capacity(output_count.min(512));
        for _ in 0..output_count {
            let out_head_end = offset
                .checked_add(16 + 64 + 1)
                .ok_or_else(|| TxError::SerializationError("Desbordamiento en cabecera de salida".into()))?;
            if bytes.len() < out_head_end {
                return Err(TxError::SerializationError("Salida de transacción truncada".into()));
            }
            let amount = Amount::from_allianz(u128::from_le_bytes(bytes[offset..offset + 16].try_into().unwrap()));
            offset += 16;

            let recipient = Hash512::try_from_slice(&bytes[offset..offset + 64])
                .map_err(|e| TxError::SerializationError(e.to_string()))?;
            offset += 64;

            let commitment = if Self::read_bool_tag(bytes, &mut offset, "commitment")? {
                let end = offset
                    .checked_add(64)
                    .ok_or_else(|| TxError::SerializationError("Desbordamiento en compromiso ZK".into()))?;
                if bytes.len() < end {
                    return Err(TxError::SerializationError(
                        "Compromiso ZK truncado".into(),
                    ));
                }
                let comm = PedersenCommitment::from_bytes(&bytes[offset..end])
                    .map_err(|e| TxError::SerializationError(e.to_string()))?;
                offset = end;
                Some(comm)
            } else {
                None
            };

            let range_proof = if Self::read_bool_tag(bytes, &mut offset, "RangeProof")? {
                let len_end = offset
                    .checked_add(4)
                    .ok_or_else(|| TxError::SerializationError("Desbordamiento en longitud de RangeProof".into()))?;
                if bytes.len() < len_end {
                    return Err(TxError::SerializationError(
                        "Longitud de RangeProof truncada".into(),
                    ));
                }
                let rp_len = u32::from_le_bytes(bytes[offset..len_end].try_into().unwrap()) as usize;
                offset = len_end;
                let rp_end = offset
                    .checked_add(rp_len)
                    .ok_or_else(|| TxError::SerializationError("Desbordamiento en cuerpo de RangeProof".into()))?;
                if bytes.len() < rp_end {
                    return Err(TxError::SerializationError(
                        "Bytes de RangeProof truncados".into(),
                    ));
                }
                let rp = RangeProof::from_bytes(&bytes[offset..rp_end])
                    .map_err(|e| TxError::SerializationError(e.to_string()))?;
                offset = rp_end;
                Some(rp)
            } else {
                None
            };

            // VULN-UTXO-02: Deserializar campos opcionales post-cuánticos de TxOutput
            let kem_ciphertext = if Self::read_bool_tag(bytes, &mut offset, "kem_ciphertext")? {
                let len_end = offset
                    .checked_add(4)
                    .ok_or_else(|| TxError::SerializationError("Desbordamiento en longitud de kem_ciphertext".into()))?;
                if bytes.len() < len_end {
                    return Err(TxError::SerializationError("Longitud de kem_ciphertext truncada".into()));
                }
                let kem_len = u32::from_le_bytes(bytes[offset..len_end].try_into().unwrap()) as usize;
                offset = len_end;
                if kem_len != 1568 {
                    return Err(TxError::SerializationError(format!(
                        "Longitud de kem_ciphertext inválida: esperados 1568, recibidos {kem_len}"
                    )));
                }
                let kem_end = offset
                    .checked_add(kem_len)
                    .ok_or_else(|| TxError::SerializationError("Desbordamiento en cuerpo de kem_ciphertext".into()))?;
                if bytes.len() < kem_end {
                    return Err(TxError::SerializationError("Bytes de kem_ciphertext truncados".into()));
                }
                let ct = bytes[offset..kem_end].to_vec();
                offset = kem_end;
                Some(ct)
            } else {
                None
            };

            let pqc_commitment = if Self::read_bool_tag(bytes, &mut offset, "pqc_commitment")? {
                let end = offset
                    .checked_add(64)
                    .ok_or_else(|| TxError::SerializationError("Desbordamiento en pqc_commitment".into()))?;
                if bytes.len() < end {
                    return Err(TxError::SerializationError("pqc_commitment truncado".into()));
                }
                let comm = Hash512::try_from_slice(&bytes[offset..end])
                    .map_err(|e| TxError::SerializationError(e.to_string()))?;
                offset = end;
                Some(comm)
            } else {
                None
            };

            let encrypted_payload = if Self::read_bool_tag(bytes, &mut offset, "encrypted_payload")? {
                let len_end = offset
                    .checked_add(4)
                    .ok_or_else(|| TxError::SerializationError("Desbordamiento en longitud de encrypted_payload".into()))?;
                if bytes.len() < len_end {
                    return Err(TxError::SerializationError("Longitud de encrypted_payload truncada".into()));
                }
                let payload_len = u32::from_le_bytes(bytes[offset..len_end].try_into().unwrap()) as usize;
                offset = len_end;
                if payload_len != 80 {
                    return Err(TxError::SerializationError(format!(
                        "Longitud de encrypted_payload inválida: esperados 80, recibidos {payload_len}"
                    )));
                }
                let payload_end = offset
                    .checked_add(payload_len)
                    .ok_or_else(|| TxError::SerializationError("Desbordamiento en cuerpo de encrypted_payload".into()))?;
                if bytes.len() < payload_end {
                    return Err(TxError::SerializationError("Bytes de encrypted_payload truncados".into()));
                }
                let p = bytes[offset..payload_end].to_vec();
                offset = payload_end;
                Some(p)
            } else {
                None
            };

            outputs.push(TxOutput {
                amount,
                recipient_pubkey_hash: recipient,
                commitment,
                range_proof,
                kem_ciphertext,
                pqc_commitment,
                encrypted_payload,
            });
        }

        let lock_end = offset
            .checked_add(8)
            .ok_or_else(|| TxError::SerializationError("Desbordamiento en lock_time".into()))?;
        if bytes.len() < lock_end {
            return Err(TxError::SerializationError("Lock time truncado".into()));
        }
        let lock_time = BlockHeight::new(u64::from_le_bytes(bytes[offset..lock_end].try_into().unwrap()));
        offset = lock_end;

        let excess_signature = if Self::read_bool_tag(bytes, &mut offset, "ExcessSignature")? {
            let len_end = offset
                .checked_add(4)
                .ok_or_else(|| TxError::SerializationError("Desbordamiento en longitud de ExcessSignature".into()))?;
            if bytes.len() < len_end {
                return Err(TxError::SerializationError("Longitud de ExcessSignature truncada".into()));
            }
            let sig_len = u32::from_le_bytes(bytes[offset..len_end].try_into().unwrap()) as usize;
            offset = len_end;
            let sig_end = offset
                .checked_add(sig_len)
                .ok_or_else(|| TxError::SerializationError("Desbordamiento en ExcessSignature".into()))?;
            if bytes.len() < sig_end {
                return Err(TxError::SerializationError("ExcessSignature truncada".into()));
            }
            let sig = ExcessSignature::from_bytes(&bytes[offset..sig_end])
                .map_err(|e| TxError::SerializationError(e.to_string()))?;
            offset = sig_end;
            Some(sig)
        } else {
            None
        };

        let tx = if inputs.len() == 1 && inputs[0].is_coinbase() {
            if excess_signature.is_some() {
                return Err(TxError::SerializationError(
                    "Una transacción Coinbase no puede contener ExcessSignature".into(),
                ));
            }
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
