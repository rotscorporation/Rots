//! Checkpoints "Neo-Genesis" verificados por QC/STARK (inspirado en Mochimo)
//! para sincronización instantánea sobre Tor/I2P sin descargar bloques históricos.

use std::path::Path;

use rots_consensus_types::{BlockHeader, QuorumCertificate, ValidatorSet};
use rots_crypto_hash::{hash512_with_domain, Hash512};
use rots_types::BlockHeight;
use rots_utxo::UtxoSet;

use crate::atomic_file::AtomicFile;
use crate::codec::StorageCodec;
use crate::error::StorageError;
use crate::utxo_store::UtxoStore;

/// Número mágico identificador de un checkpoint Neo-Genesis v1 ("NGN1").
pub const NEO_GENESIS_MAGIC_V1: [u8; 4] = *b"NGN1";

/// Número mágico identificador de un checkpoint Neo-Genesis v2 ("NGN2") con prueba 2-Chain HotStuff.
pub const NEO_GENESIS_MAGIC_V2: &[u8; 4] = b"NGN2";

/// Dominio de separación para el sello de integridad de un checkpoint Neo-Genesis.
pub const DOMAIN_NEO_GENESIS_SEAL: &[u8] = b"ROTS-NEO-GENESIS-CHECKPOINT-V1";

/// Checkpoint consolidado de estado activo ("Neo-Genesis") podado, comprimido con `zstd`
/// y autenticado criptográficamente mediante prueba 2-Chain HotStuff (`header`/`quorum_cert` +
/// `child_header`/`child_qc`).
#[derive(Clone, Debug)]
pub struct NeoGenesisCheckpoint {
    /// Altura de bloque del checkpoint.
    pub height: BlockHeight,
    /// Raíz de estado UTXO comprometida en este checkpoint.
    pub utxo_state_root: Hash512,
    /// Snapshot UTXO podado (sin RangeProofs históricos) y comprimido con `zstd` (`UTX4`).
    pub utxo_snapshot_zstd: Vec<u8>,
    /// Cabecera de bloque sellada a esta altura.
    pub header: BlockHeader,
    /// Certificado de Quórum (crudo o `StarkQcProof` agregado) que certifica `header.block_hash()`.
    pub quorum_cert: QuorumCertificate,
    /// Cabecera hija directa (`parent_hash == header.block_hash()`, `view == header.view.next()`).
    pub child_header: BlockHeader,
    /// Certificado de Quórum sobre `child_header` que completa la regla de finalidad 2-Chain HotStuff.
    pub child_qc: QuorumCertificate,
}

impl NeoGenesisCheckpoint {
    /// Genera un nuevo checkpoint Neo-Genesis podando `RangeProof`s históricos y comprimiendo con `zstd`.
    pub fn create(
        utxo_set: &UtxoSet,
        header: BlockHeader,
        quorum_cert: QuorumCertificate,
        child_header: BlockHeader,
        child_qc: QuorumCertificate,
    ) -> Result<Self, StorageError> {
        let mut pruned = utxo_set.clone();
        pruned.prune_range_proofs();
        let utxo_state_root = pruned.state_root();
        let height = header.height;
        let utxo_snapshot_zstd =
            UtxoStore::encode_snapshot_bytes_compressed(&pruned, height.as_u64())?;

        Ok(Self {
            height,
            utxo_state_root,
            utxo_snapshot_zstd,
            header,
            quorum_cert,
            child_header,
            child_qc,
        })
    }

    /// Serializa el checkpoint Neo-Genesis v2 (`NGN2`) completo con sello de integridad BLAKE3-512.
    pub fn to_bytes(&self) -> Result<Vec<u8>, StorageError> {
        let header_bytes = StorageCodec::encode_header(&self.header);
        let qc_bytes = StorageCodec::encode_qc(&self.quorum_cert);
        let child_header_bytes = StorageCodec::encode_header(&self.child_header);
        let child_qc_bytes = StorageCodec::encode_qc(&self.child_qc);
        let snap_len = u32::try_from(self.utxo_snapshot_zstd.len()).map_err(|_| {
            StorageError::SerializationError("Snapshot Neo-Genesis excede u32".into())
        })?;
        let hdr_len = u32::try_from(header_bytes.len()).map_err(|_| {
            StorageError::SerializationError("Header Neo-Genesis excede u32".into())
        })?;
        let qc_len = u32::try_from(qc_bytes.len()).map_err(|_| {
            StorageError::SerializationError("QC Neo-Genesis excede u32".into())
        })?;
        let child_hdr_len = u32::try_from(child_header_bytes.len()).map_err(|_| {
            StorageError::SerializationError("Child header Neo-Genesis excede u32".into())
        })?;
        let child_qc_len = u32::try_from(child_qc_bytes.len()).map_err(|_| {
            StorageError::SerializationError("Child QC Neo-Genesis excede u32".into())
        })?;

        let mut buf = Vec::with_capacity(
            4 + 8
                + 64
                + 4
                + self.utxo_snapshot_zstd.len()
                + 4
                + header_bytes.len()
                + 4
                + qc_bytes.len()
                + 4
                + child_header_bytes.len()
                + 4
                + child_qc_bytes.len()
                + 64,
        );
        buf.extend_from_slice(NEO_GENESIS_MAGIC_V2);
        buf.extend_from_slice(&self.height.as_u64().to_le_bytes());
        buf.extend_from_slice(self.utxo_state_root.as_bytes());
        buf.extend_from_slice(&snap_len.to_le_bytes());
        buf.extend_from_slice(&self.utxo_snapshot_zstd);
        buf.extend_from_slice(&hdr_len.to_le_bytes());
        buf.extend_from_slice(&header_bytes);
        buf.extend_from_slice(&qc_len.to_le_bytes());
        buf.extend_from_slice(&qc_bytes);
        buf.extend_from_slice(&child_hdr_len.to_le_bytes());
        buf.extend_from_slice(&child_header_bytes);
        buf.extend_from_slice(&child_qc_len.to_le_bytes());
        buf.extend_from_slice(&child_qc_bytes);

        let seal = hash512_with_domain(DOMAIN_NEO_GENESIS_SEAL, &buf);
        buf.extend_from_slice(seal.as_bytes());
        Ok(buf)
    }

    /// Decodifica un checkpoint Neo-Genesis v2 (`NGN2`) validando magic, longitudes y sello BLAKE3-512.
    /// Rechaza checkpoints `NGN1` por carecer de prueba 2-Chain HotStuff.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, StorageError> {
        if raw.len() < 4 + 8 + 64 + 20 + 64 {
            return Err(StorageError::SerializationError(
                "Checkpoint Neo-Genesis truncado".into(),
            ));
        }
        if &raw[0..4] == NEO_GENESIS_MAGIC_V1.as_slice() {
            return Err(StorageError::SerializationError(
                "Checkpoint Neo-Genesis NGN1 rechazado: carece de prueba 2-Chain HotStuff (se requiere NGN2)".into(),
            ));
        }
        if &raw[0..4] != NEO_GENESIS_MAGIC_V2.as_slice() {
            return Err(StorageError::SerializationError(
                "Magic inválido en checkpoint Neo-Genesis".into(),
            ));
        }
        let body_end = raw.len() - 64;
        let expected_seal = hash512_with_domain(DOMAIN_NEO_GENESIS_SEAL, &raw[..body_end]);
        if expected_seal.as_bytes() != &raw[body_end..] {
            return Err(StorageError::SerializationError(
                "Sello de integridad BLAKE3-512 inválido en checkpoint Neo-Genesis".into(),
            ));
        }

        let mut offset = 4usize;
        let height = BlockHeight::new(crate::codec::read_u64_le(&raw[..body_end], &mut offset)?);
        let utxo_state_root = crate::codec::read_hash512(&raw[..body_end], &mut offset)?;

        let snap_len = crate::codec::read_u32_le(&raw[..body_end], &mut offset)? as usize;
        let snap_end = offset.checked_add(snap_len).ok_or_else(|| {
            StorageError::SerializationError("Overflow en longitud de snapshot Neo-Genesis".into())
        })?;
        if snap_end > body_end {
            return Err(StorageError::SerializationError(
                "Snapshot truncado en checkpoint Neo-Genesis".into(),
            ));
        }
        let utxo_snapshot_zstd = raw[offset..snap_end].to_vec();
        offset = snap_end;

        let hdr_len = crate::codec::read_u32_le(&raw[..body_end], &mut offset)? as usize;
        let hdr_end = offset.checked_add(hdr_len).ok_or_else(|| {
            StorageError::SerializationError("Overflow en header Neo-Genesis".into())
        })?;
        if hdr_end > body_end {
            return Err(StorageError::SerializationError(
                "Header truncado en checkpoint Neo-Genesis".into(),
            ));
        }
        let (header, consumed) = StorageCodec::decode_header(&raw[offset..hdr_end])?;
        if consumed != hdr_len {
            return Err(StorageError::SerializationError(
                "Longitud de header inconsistente en Neo-Genesis".into(),
            ));
        }
        offset = hdr_end;

        let qc_len = crate::codec::read_u32_le(&raw[..body_end], &mut offset)? as usize;
        let qc_end = offset.checked_add(qc_len).ok_or_else(|| {
            StorageError::SerializationError("Overflow en QC Neo-Genesis".into())
        })?;
        if qc_end > body_end {
            return Err(StorageError::SerializationError(
                "QC truncado en checkpoint Neo-Genesis".into(),
            ));
        }
        let quorum_cert = StorageCodec::decode_qc(&raw[offset..qc_end])?;
        offset = qc_end;

        let child_hdr_len = crate::codec::read_u32_le(&raw[..body_end], &mut offset)? as usize;
        let child_hdr_end = offset.checked_add(child_hdr_len).ok_or_else(|| {
            StorageError::SerializationError("Overflow en child_header Neo-Genesis".into())
        })?;
        if child_hdr_end > body_end {
            return Err(StorageError::SerializationError(
                "Child header truncado en checkpoint Neo-Genesis".into(),
            ));
        }
        let (child_header, child_consumed) = StorageCodec::decode_header(&raw[offset..child_hdr_end])?;
        if child_consumed != child_hdr_len {
            return Err(StorageError::SerializationError(
                "Longitud de child_header inconsistente en Neo-Genesis".into(),
            ));
        }
        offset = child_hdr_end;

        let child_qc_len = crate::codec::read_u32_le(&raw[..body_end], &mut offset)? as usize;
        let child_qc_end = offset.checked_add(child_qc_len).ok_or_else(|| {
            StorageError::SerializationError("Overflow en child_qc Neo-Genesis".into())
        })?;
        if child_qc_end != body_end {
            return Err(StorageError::SerializationError(
                "Child QC truncado o bytes residuales en Neo-Genesis".into(),
            ));
        }
        let child_qc = StorageCodec::decode_qc(&raw[offset..child_qc_end])?;

        Ok(Self {
            height,
            utxo_state_root,
            utxo_snapshot_zstd,
            header,
            quorum_cert,
            child_header,
            child_qc,
        })
    }

    /// Verifica criptográficamente el `QuorumCertificate` (o `StarkQcProof`), descomprime el estado
    /// y valida que la raíz UTXO restaurada coincide exactamente con `utxo_state_root`.
    pub fn verify_and_restore(
        &self,
        validator_set: &ValidatorSet,
    ) -> Result<(UtxoSet, BlockHeight), StorageError> {
        self.verify_and_restore_with_global_roots(validator_set, None, None)
    }

    /// Verifica criptográficamente el checkpoint Neo-Genesis soportando la raíz de estado global
    /// compuesta `ROTS-GLOBAL-STATE-ROOT-V2` cuando Staking y/o Cuentas están activos (R2-A10).
    pub fn verify_and_restore_with_global_roots(
        &self,
        validator_set: &ValidatorSet,
        staking_root: Option<Hash512>,
        account_root: Option<Hash512>,
    ) -> Result<(UtxoSet, BlockHeight), StorageError> {
        if self.quorum_cert.block_hash != self.header.block_hash() {
            return Err(StorageError::SerializationError(
                "QuorumCertificate de Neo-Genesis no corresponde al header".into(),
            ));
        }
        if self.quorum_cert.height != self.height || self.header.height != self.height {
            return Err(StorageError::SerializationError(
                "Altura inconsistente en checkpoint Neo-Genesis".into(),
            ));
        }
        // AUD8-B01: Blindaje explícito de vista, rechazo de QC génesis y límite u64::MAX - 1
        if self.quorum_cert.view != self.header.view {
            return Err(StorageError::SerializationError(
                "Vista del QuorumCertificate no coincide con la vista del header en Neo-Genesis".into(),
            ));
        }
        if self.quorum_cert.is_genesis() {
            return Err(StorageError::SerializationError(
                "QuorumCertificate génesis no está permitido como prueba de checkpoint Neo-Genesis".into(),
            ));
        }
        if self.header.view.as_u64() >= u64::MAX - 1 {
            return Err(StorageError::SerializationError(
                "Vista fuera de rango seguro en checkpoint Neo-Genesis".into(),
            ));
        }
        // AUD10-A03: Regla estricta 2-Chain HotStuff
        if self.child_header.parent_hash != self.header.block_hash() {
            return Err(StorageError::SerializationError(
                "child_header.parent_hash no coincide con header.block_hash() en Neo-Genesis".into(),
            ));
        }
        if self.child_header.justify_qc != self.quorum_cert {
            return Err(StorageError::SerializationError(
                "child_header.justify_qc no coincide con quorum_cert en Neo-Genesis".into(),
            ));
        }
        if self.child_header.view != self.header.view.next() {
            return Err(StorageError::SerializationError(
                "child_header.view no es la vista siguiente a header.view en Neo-Genesis".into(),
            ));
        }
        if self.header.height.as_u64().checked_add(1) != Some(self.child_header.height.as_u64()) {
            return Err(StorageError::SerializationError(
                "child_header.height no es consecutiva a header.height en Neo-Genesis".into(),
            ));
        }
        if self.child_qc.block_hash != self.child_header.block_hash()
            || self.child_qc.view != self.child_header.view
            || self.child_qc.height != self.child_header.height
            || self.child_qc.is_genesis()
        {
            return Err(StorageError::SerializationError(
                "child_qc inválido o inconsistente con child_header en Neo-Genesis".into(),
            ));
        }
        self.quorum_cert.verify(validator_set).map_err(|e| {
            StorageError::SerializationError(format!("QC inválido en checkpoint Neo-Genesis: {e}"))
        })?;
        self.child_qc.verify(validator_set).map_err(|e| {
            StorageError::SerializationError(format!(
                "child_qc inválido en checkpoint Neo-Genesis: {e}"
            ))
        })?;

        let expected_header_state_root = if staking_root.is_some() || account_root.is_some() {
            let mut buf = Vec::with_capacity(192);
            buf.extend_from_slice(self.utxo_state_root.as_bytes());
            buf.extend_from_slice(staking_root.unwrap_or(Hash512::ZERO).as_bytes());
            buf.extend_from_slice(account_root.unwrap_or(Hash512::ZERO).as_bytes());
            hash512_with_domain(b"ROTS-GLOBAL-STATE-ROOT-V2", &buf)
        } else {
            self.utxo_state_root
        };
        if self.header.state_root != expected_header_state_root {
            return Err(StorageError::SerializationError(
                "Raíz de estado del checkpoint Neo-Genesis no coincide con header.state_root certificado por el QC".into(),
            ));
        }
        let (utxo_set, snap_height) = UtxoStore::decode_snapshot_bytes(&self.utxo_snapshot_zstd)?;
        if snap_height != self.height.as_u64() {
            return Err(StorageError::SerializationError(
                "Altura de snapshot UTXO no coincide con checkpoint Neo-Genesis".into(),
            ));
        }
        if utxo_set.state_root() != self.utxo_state_root {
            return Err(StorageError::SerializationError(
                "Raíz UTXO restaurada no coincide con el compromiso Neo-Genesis".into(),
            ));
        }
        Ok((utxo_set, self.height))
    }

    /// Persiste atómicamente este checkpoint Neo-Genesis en disco.
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), StorageError> {
        let bytes = self.to_bytes()?;
        AtomicFile::write_with_checksum(path, &bytes)
    }

    /// Carga un checkpoint Neo-Genesis desde disco validando checksum y sello.
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, StorageError> {
        let raw = AtomicFile::read_with_checksum(path)?;
        Self::from_bytes(&raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rots_consensus_types::{ValidatorInfo, ViewNumber, Vote};
    use rots_crypto_pqc::{MlDsa87KeyPair, PqcSignature};

    fn sample_validator_set() -> (ValidatorSet, MlDsa87KeyPair, Hash512) {
        let kp = MlDsa87KeyPair::generate().expect("keypair ML-DSA-87 válido");
        let pk = kp.public_key().to_tagged_bytes();
        let val = ValidatorInfo::from_public_key(pk, 1_000_000);
        let id = val.validator_id;
        let vs = ValidatorSet::new(vec![val]).expect("validator set válido");
        (vs, kp, id)
    }

    fn sign_qc(header: &BlockHeader, kp: &MlDsa87KeyPair, voter: Hash512) -> QuorumCertificate {
        let bh = header.block_hash();
        let digest = Vote::compute_digest(&bh, header.view, header.height);
        let sig = kp.sign(digest.as_bytes()).expect("firma ML-DSA-87 válida");
        QuorumCertificate {
            block_hash: bh,
            view: header.view,
            height: header.height,
            signatures: vec![(voter, sig.to_bytes())],
        }
    }

    fn dummy_header(height: u64, view: u64) -> BlockHeader {
        BlockHeader {
            parent_hash: Hash512::ZERO,
            height: BlockHeight::new(height),
            view: ViewNumber::new(view),
            tx_merkle_root: Hash512::ZERO,
            state_root: Hash512::ZERO,
            timestamp: 1_700_000_000,
            proposer: Hash512::ZERO,
            justify_qc: QuorumCertificate::genesis(),
            proposer_signature: Vec::new(),
            outgoing_receipts_root: Hash512::ZERO,
        }
    }

    fn make_valid_2chain(
        utxo_set: &UtxoSet,
        height: u64,
        view: u64,
        kp: &MlDsa87KeyPair,
        voter: Hash512,
    ) -> NeoGenesisCheckpoint {
        let mut header = dummy_header(height, view);
        header.state_root = utxo_set.state_root();
        header.proposer = voter;
        let qc = sign_qc(&header, kp, voter);

        let mut child_header = dummy_header(height + 1, view + 1);
        child_header.parent_hash = header.block_hash();
        child_header.justify_qc = qc.clone();
        child_header.proposer = voter;
        let child_qc = sign_qc(&child_header, kp, voter);

        NeoGenesisCheckpoint::create(utxo_set, header, qc, child_header, child_qc)
            .expect("crear checkpoint Neo-Genesis válido")
    }

    #[test]
    fn test_aud8_b01_rejects_mismatched_qc_view() {
        let (vs, _, _) = sample_validator_set();
        let header = dummy_header(10, 5);
        let qc = QuorumCertificate {
            block_hash: header.block_hash(),
            view: ViewNumber::new(6), // desalineada con header.view (5)
            height: BlockHeight::new(10),
            signatures: Vec::new(),
        };
        let mut child_header = dummy_header(11, 6);
        child_header.parent_hash = header.block_hash();
        child_header.justify_qc = qc.clone();
        let child_qc = QuorumCertificate {
            block_hash: child_header.block_hash(),
            view: child_header.view,
            height: child_header.height,
            signatures: Vec::new(),
        };
        let cp = NeoGenesisCheckpoint {
            height: BlockHeight::new(10),
            utxo_state_root: Hash512::ZERO,
            utxo_snapshot_zstd: Vec::new(),
            header,
            quorum_cert: qc,
            child_header,
            child_qc,
        };
        let err = cp.verify_and_restore(&vs).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("Vista del QuorumCertificate"),
            "Se esperaba rechazo por vista desalineada, se obtuvo: {msg}"
        );
    }

    #[test]
    fn test_aud8_b01_rejects_view_near_u64_max() {
        let (vs, _, _) = sample_validator_set();
        let header = dummy_header(10, u64::MAX - 1);
        let qc = QuorumCertificate {
            block_hash: header.block_hash(),
            view: ViewNumber::new(u64::MAX - 1),
            height: BlockHeight::new(10),
            signatures: Vec::new(),
        };
        let mut child_header = dummy_header(11, u64::MAX);
        child_header.parent_hash = header.block_hash();
        child_header.justify_qc = qc.clone();
        let child_qc = QuorumCertificate {
            block_hash: child_header.block_hash(),
            view: child_header.view,
            height: child_header.height,
            signatures: Vec::new(),
        };
        let cp = NeoGenesisCheckpoint {
            height: BlockHeight::new(10),
            utxo_state_root: Hash512::ZERO,
            utxo_snapshot_zstd: Vec::new(),
            header,
            quorum_cert: qc,
            child_header,
            child_qc,
        };
        let err = cp.verify_and_restore(&vs).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("Vista fuera de rango seguro"),
            "Se esperaba rechazo por vista >= u64::MAX - 1, se obtuvo: {msg}"
        );
    }

    #[test]
    fn test_aud8_b01_rejects_genesis_qc() {
        let (vs, _, _) = sample_validator_set();
        let header = dummy_header(0, 0);
        let child_header = dummy_header(1, 1);
        let cp = NeoGenesisCheckpoint {
            height: BlockHeight::GENESIS,
            utxo_state_root: Hash512::ZERO,
            utxo_snapshot_zstd: Vec::new(),
            header,
            quorum_cert: QuorumCertificate::genesis(),
            child_header,
            child_qc: QuorumCertificate::genesis(),
        };
        assert!(
            cp.verify_and_restore(&vs).is_err(),
            "Un QC génesis jamás debe ser aceptado en NeoGenesisCheckpoint"
        );
    }

    #[test]
    fn test_aud10_a03_accepts_valid_2chain_and_roundtrips_ngn2() {
        let (vs, kp, voter) = sample_validator_set();
        let utxo_set = UtxoSet::new();
        let cp = make_valid_2chain(&utxo_set, 10, 5, &kp, voter);

        let bytes = cp.to_bytes().expect("serialización NGN2");
        assert_eq!(&bytes[0..4], NEO_GENESIS_MAGIC_V2);

        let decoded = NeoGenesisCheckpoint::from_bytes(&bytes).expect("deserialización NGN2");
        let (restored, height) = decoded
            .verify_and_restore(&vs)
            .expect("2-Chain HotStuff válido debe aceptarse");
        assert_eq!(height, BlockHeight::new(10));
        assert_eq!(restored.state_root(), utxo_set.state_root());

        // Rechazar formato heredado NGN1 por carecer de prueba 2-Chain HotStuff
        let mut fake_ngn1 = bytes;
        fake_ngn1[0..4].copy_from_slice(&NEO_GENESIS_MAGIC_V1);
        let err = NeoGenesisCheckpoint::from_bytes(&fake_ngn1).unwrap_err();
        assert!(
            err.to_string().contains("NGN1"),
            "Se esperaba rechazo de NGN1, se obtuvo: {err}"
        );
    }

    #[test]
    fn test_aud10_a03_rejects_invalid_child_view_parent_or_qc() {
        let (vs, kp, voter) = sample_validator_set();
        let utxo_set = UtxoSet::new();
        let base = make_valid_2chain(&utxo_set, 10, 5, &kp, voter);

        // 1. child_header.view != header.view.next()
        let mut bad_view = base.clone();
        bad_view.child_header.view = ViewNumber::new(7);
        bad_view.child_qc = sign_qc(&bad_view.child_header, &kp, voter);
        assert!(
            bad_view.verify_and_restore(&vs).is_err(),
            "Debe rechazar child_header.view != header.view.next()"
        );

        // 2. child_header.parent_hash != header.block_hash()
        let mut bad_parent = base.clone();
        bad_parent.child_header.parent_hash = Hash512::from_bytes([0xAB; 64]);
        bad_parent.child_qc = sign_qc(&bad_parent.child_header, &kp, voter);
        assert!(
            bad_parent.verify_and_restore(&vs).is_err(),
            "Debe rechazar child_header.parent_hash != header.block_hash()"
        );

        // 3. child_qc inválido (firma corrupta)
        let mut bad_qc = base;
        if let Some((_, sig)) = bad_qc.child_qc.signatures.first_mut() {
            if let Some(byte) = sig.first_mut() {
                *byte ^= 0xFF;
            }
        }
        assert!(
            bad_qc.verify_and_restore(&vs).is_err(),
            "Debe rechazar child_qc con firma inválida"
        );
    }
}
