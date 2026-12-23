//! Estructura de Lista de Inclusión Forzada (crList) y versión autenticada (`SignedInclusionList`)
//! para resistencia a la censura con verificación de identidad del validador emisor.

use rots_crypto_hash::{hash512_with_domain, Hash512};
use rots_crypto_pqc::{verify_pqc_signature, PqcKeyPair, PqcSignature};
use rots_tx::Transaction;

use crate::error::MempoolError;

pub const DOMAIN_SIGNED_CRLIST: &[u8] = b"ROTS-SIGNED-CRLIST-V2";
const MAX_CRLIST_TXS: usize = 4_096;
const MAX_CRLIST_SIG_LEN: usize = 16_384;

/// Lista de inclusión obligatoria publicada por los validadores para erradicar la censura del líder.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct InclusionList {
    /// Transacciones obligatorias que deben ser procesadas si el bloque tiene capacidad disponible.
    pub required_transactions: Vec<Transaction>,
}

impl InclusionList {
    /// Crea una nueva lista de inclusión a partir de un conjunto de transacciones.
    pub fn new(required_transactions: Vec<Transaction>) -> Self {
        Self {
            required_transactions,
        }
    }

    /// Número de transacciones requeridas en la lista.
    #[inline]
    pub fn len(&self) -> usize {
        self.required_transactions.len()
    }

    /// Comprueba si la lista está vacía.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.required_transactions.is_empty()
    }

    /// Obtiene un vector con los identificadores TxId de todas las transacciones requeridas.
    pub fn tx_ids(&self) -> Vec<Hash512> {
        self.required_transactions.iter().map(|tx| tx.tx_id()).collect()
    }
}

/// Lista de inclusión firmada criptográficamente por un validador del comité activo para una vista dada.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedInclusionList {
    /// Identificador canónico (`hash512(pk)`) del validador emisor.
    pub validator_id: Hash512,
    /// Vista BFT para la cual aplica esta crList (previene replay de listas antiguas).
    pub view: u64,
    /// Lista de transacciones obligatorias.
    pub list: InclusionList,
    /// Firma post-cuántica (ML-DSA-87 / Falcon-1024 / Híbrida) sobre `signing_digest()`.
    pub signature: Vec<u8>,
}

impl SignedInclusionList {
    /// Calcula el digest criptográfico de firma vinculando `validator_id`, `view`, `tx_id` y `wtxid` completo
    /// (incluyendo testigos SegWit para impedir maleabilidad de firmas/pruebas en tránsito).
    pub fn compute_digest(validator_id: &Hash512, view: u64, list: &InclusionList) -> Hash512 {
        let mut buf = Vec::with_capacity(64 + 8 + 4 + list.len() * 128);
        buf.extend_from_slice(validator_id.as_bytes());
        buf.extend_from_slice(&view.to_le_bytes());
        buf.extend_from_slice(&(list.required_transactions.len() as u32).to_le_bytes());
        for tx in &list.required_transactions {
            buf.extend_from_slice(tx.tx_id().as_bytes());
            buf.extend_from_slice(tx.wtxid().as_bytes());
        }
        hash512_with_domain(DOMAIN_SIGNED_CRLIST, &buf)
    }

    pub fn signing_digest(&self) -> Hash512 {
        Self::compute_digest(&self.validator_id, self.view, &self.list)
    }

    /// Construye y firma una `SignedInclusionList` con el par de claves PQC del validador.
    pub fn sign<K: PqcKeyPair>(
        validator_id: Hash512,
        view: u64,
        list: InclusionList,
        keypair: &K,
    ) -> Result<Self, MempoolError> {
        let digest = Self::compute_digest(&validator_id, view, &list);
        let sig = keypair
            .sign(digest.as_bytes())
            .map_err(|e| MempoolError::ThresholdError(format!("Error firmando crList: {e}")))?;
        Ok(Self {
            validator_id,
            view,
            list,
            signature: sig.to_bytes(),
        })
    }

    /// Verifica que `validator_pk` corresponde a `self.validator_id` y que la firma PQC es válida.
    pub fn verify(&self, validator_pk: &[u8]) -> Result<(), MempoolError> {
        if validator_pk.is_empty() || rots_crypto_hash::hash512(validator_pk) != self.validator_id {
            return Err(MempoolError::ThresholdError(
                "Clave pública del emisor no coincide con validator_id de SignedInclusionList"
                    .into(),
            ));
        }
        let digest = self.signing_digest();
        verify_pqc_signature(validator_pk, &self.signature, digest.as_bytes()).map_err(|e| {
            MempoolError::ThresholdError(format!("Firma inválida en SignedInclusionList: {e}"))
        })
    }

    /// Serializa una `SignedInclusionList` en formato compacto por `tx_id` (64B por tx en vez de
    /// testigos completos PQC/STARK) para reducir drásticamente el consumo de ancho de banda sobre Tor/I2P.
    pub fn to_compact_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            4 + 64 + 8 + 4 + self.list.required_transactions.len() * 64 + 4 + self.signature.len(),
        );
        buf.extend_from_slice(b"CRL2");
        buf.extend_from_slice(self.validator_id.as_bytes());
        buf.extend_from_slice(&self.view.to_le_bytes());
        buf.extend_from_slice(&(self.list.required_transactions.len() as u32).to_le_bytes());
        for tx in &self.list.required_transactions {
            buf.extend_from_slice(tx.tx_id().as_bytes());
        }
        buf.extend_from_slice(&(self.signature.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.signature);
        buf
    }

    /// Decodifica una `SignedInclusionList` compacta (`CRL2`) resolviendo cada `tx_id` contra un
    /// resolvedor local (ej. `Mempool::get`). Retorna `(lista_reconstruida, missing_tx_ids)`.
    pub fn from_compact_bytes_with_resolver<F>(
        bytes: &[u8],
        mut resolver: F,
    ) -> Result<(Self, Vec<Hash512>), MempoolError>
    where
        F: FnMut(&Hash512) -> Option<Transaction>,
    {
        if bytes.len() < 4 + 64 + 8 + 4 || &bytes[0..4] != b"CRL2" {
            return Err(MempoolError::ThresholdError(
                "Cabecera CRL2 compacta inválida o truncada".into(),
            ));
        }
        let mut offset = 4usize;
        let validator_id = Hash512::try_from_slice(&bytes[offset..offset + 64])
            .map_err(|e| MempoolError::ThresholdError(e.to_string()))?;
        offset += 64;
        let view = u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        offset += 8;
        let tx_count = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if tx_count > MAX_CRLIST_TXS {
            return Err(MempoolError::ThresholdError(
                "SignedInclusionList compacta excede máximo de transacciones".into(),
            ));
        }
        let ids_end = offset
            .checked_add(tx_count * 64)
            .ok_or_else(|| MempoolError::ThresholdError("Overflow en tx_ids de CRL2".into()))?;
        if bytes.len() < ids_end + 4 {
            return Err(MempoolError::ThresholdError(
                "SignedInclusionList compacta truncada en tx_ids".into(),
            ));
        }
        let mut txs = Vec::with_capacity(tx_count);
        let mut missing = Vec::new();
        for _ in 0..tx_count {
            let tx_id = Hash512::try_from_slice(&bytes[offset..offset + 64])
                .map_err(|e| MempoolError::ThresholdError(e.to_string()))?;
            offset += 64;
            if let Some(tx) = resolver(&tx_id) {
                txs.push(tx);
            } else {
                missing.push(tx_id);
            }
        }
        let sig_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if sig_len > 16_384 || bytes.len() != offset + sig_len {
            return Err(MempoolError::ThresholdError(
                "Firma inválida o truncada en SignedInclusionList compacta".into(),
            ));
        }
        let signature = bytes[offset..offset + sig_len].to_vec();
        Ok((
            Self {
                validator_id,
                view,
                list: InclusionList::new(txs),
                signature,
            },
            missing,
        ))
    }

    /// Serializa una `SignedInclusionList` para propagación P2P.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(self.validator_id.as_bytes());
        buf.extend_from_slice(&self.view.to_le_bytes());
        buf.extend_from_slice(&(self.list.required_transactions.len() as u32).to_le_bytes());
        for tx in &self.list.required_transactions {
            let raw = tx.to_bytes_with_witness();
            buf.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            buf.extend_from_slice(&raw);
        }
        buf.extend_from_slice(&(self.signature.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.signature);
        buf
    }

    /// Deserializa de forma segura una `SignedInclusionList` con techo de bytes y presupuesto
    /// acumulado de memoria de testigos anti-amplificación (AUD7-M04).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MempoolError> {
        const MAX_SIGNED_CRLIST_BYTES: usize = 4 * 1024 * 1024;
        const MAX_CRLIST_TOTAL_WITNESS_MEM: usize = 16 * 1024 * 1024;

        if bytes.len() < 64 + 8 + 4 {
            return Err(MempoolError::ThresholdError(
                "SignedInclusionList truncada".into(),
            ));
        }
        if bytes.len() > MAX_SIGNED_CRLIST_BYTES {
            return Err(MempoolError::ThresholdError(
                "SignedInclusionList excede el límite máximo de 4 MiB".into(),
            ));
        }
        let mut offset = 0usize;
        let validator_id = Hash512::try_from_slice(&bytes[offset..offset + 64])
            .map_err(|e| MempoolError::ThresholdError(e.to_string()))?;
        offset += 64;
        let view = u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        offset += 8;
        let tx_count = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if tx_count > MAX_CRLIST_TXS {
            return Err(MempoolError::ThresholdError(
                "SignedInclusionList excede máximo de transacciones".into(),
            ));
        }
        let mut txs = Vec::with_capacity(tx_count.min(256));
        let mut total_witness_mem: usize = 0;
        for _ in 0..tx_count {
            let hdr_end = offset.checked_add(4).ok_or_else(|| {
                MempoolError::ThresholdError("Overflow en longitud tx crList".into())
            })?;
            if bytes.len() < hdr_end {
                return Err(MempoolError::ThresholdError(
                    "Cabecera tx truncada en SignedInclusionList".into(),
                ));
            }
            let tx_len = u32::from_le_bytes(bytes[offset..hdr_end].try_into().unwrap()) as usize;
            offset = hdr_end;
            let tx_end = offset.checked_add(tx_len).ok_or_else(|| {
                MempoolError::ThresholdError("Overflow en tx crList".into())
            })?;
            if bytes.len() < tx_end {
                return Err(MempoolError::ThresholdError(
                    "Tx truncada en SignedInclusionList".into(),
                ));
            }
            let (tx, consumed) = Transaction::from_bytes_with_witness(&bytes[offset..tx_end])
                .map_err(|e| {
                    MempoolError::ThresholdError(format!(
                        "Tx inválida en SignedInclusionList: {e}"
                    ))
                })?;
            if consumed != tx_len {
                return Err(MempoolError::ThresholdError(
                    "Bytes residuales en tx de SignedInclusionList".into(),
                ));
            }
            let tx_witness_mem: usize = tx
                .inputs
                .iter()
                .fold(0usize, |acc, inp| {
                    acc.saturating_add(inp.signature.len())
                        .saturating_add(inp.public_key.len())
                });
            total_witness_mem = total_witness_mem.saturating_add(tx_witness_mem);
            if total_witness_mem > MAX_CRLIST_TOTAL_WITNESS_MEM {
                return Err(MempoolError::ThresholdError(
                    "SignedInclusionList excede presupuesto acumulado de memoria de testigos (16 MiB)"
                        .into(),
                ));
            }
            offset = tx_end;
            txs.push(tx);
        }

        let sig_hdr = offset.checked_add(4).ok_or_else(|| {
            MempoolError::ThresholdError("Overflow en firma crList".into())
        })?;
        if bytes.len() < sig_hdr {
            return Err(MempoolError::ThresholdError(
                "Longitud de firma truncada en SignedInclusionList".into(),
            ));
        }
        let sig_len = u32::from_le_bytes(bytes[offset..sig_hdr].try_into().unwrap()) as usize;
        offset = sig_hdr;
        let sig_end = offset.checked_add(sig_len).ok_or_else(|| {
            MempoolError::ThresholdError("Overflow en cuerpo firma crList".into())
        })?;
        if sig_len > MAX_CRLIST_SIG_LEN || bytes.len() != sig_end {
            return Err(MempoolError::ThresholdError(
                "Firma inválida, truncada o bytes residuales en SignedInclusionList".into(),
            ));
        }
        let signature = bytes[offset..sig_end].to_vec();

        Ok(Self {
            validator_id,
            view,
            list: InclusionList::new(txs),
            signature,
        })
    }
}
