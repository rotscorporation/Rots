//! Registro determinista de índices numéricos de cuentas/claves (`AccountId`) y posiciones UTXO
//! (`UtxoId` / `CompactInputRef`) para compresión de transacciones en bloque (~75 B/TX).
//!
//! Comprometido criptográficamente en el `state_root` mediante `DOMAIN_ACCOUNT_INDEX_ROOT`.

use std::collections::{BTreeMap, HashMap};

use rots_crypto_hash::{hash512, hash512_with_domain, Hash512};
use rots_crypto_zk::XmssPublicKey;
use rots_tx::{CompactInputRef, OutPoint};

use crate::error::UtxoError;

/// Dominio criptográfico para comprometer el registro de índices en `state_root`.
pub const DOMAIN_ACCOUNT_INDEX_ROOT: &[u8] = b"ROTS-ACCOUNT-INDEX-ROOT-V1";

/// Identificador numérico secuencial y determinista de una cuenta/dirección en el estado.
///
/// Codifica el namespace del shard origen en los 8 bits altos:
/// `((origin_shard_id as u64) << 56) | local_seq_u56`.
/// En modo `Monolithic` (`origin_shard_id = 0`), es 100 % idéntico a `0, 1, 2, ...`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountId(pub u64);

impl AccountId {
    /// Máscara de los 56 bits bajos para el secuencial local por shard.
    pub const LOCAL_SEQ_MASK: u64 = (1u64 << 56) - 1;

    /// Construye un `AccountId` libre de colisiones cross-shard combinando `origin_shard` (8 bits altos)
    /// y `local_seq` (56 bits bajos).
    #[inline]
    pub const fn from_shard_and_seq(origin_shard: u8, local_seq: u64) -> Self {
        Self(((origin_shard as u64) << 56) | (local_seq & Self::LOCAL_SEQ_MASK))
    }

    /// Retorna el `origin_shard_id` codificado en los 8 bits altos.
    #[inline]
    pub const fn origin_shard(self) -> u8 {
        (self.0 >> 56) as u8
    }

    /// Retorna el secuencial local de 56 bits dentro de su shard origen.
    #[inline]
    pub const fn local_seq(self) -> u64 {
        self.0 & Self::LOCAL_SEQ_MASK
    }
}

/// Identificador numérico secuencial y determinista de una salida UTXO creada.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtxoId(pub u64);

/// Entrada registrada en el índice determinista de cuentas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountIndexEntry {
    pub account_id: AccountId,
    pub address: Hash512,
    /// Clave pública `Poseidon2-XMSS` (49 bytes) si ya fue registrada/revelada para esta cuenta.
    pub xmss_pubkey: Option<Vec<u8>>,
}

/// Registro determinista de cuentas (`AccountId -> address / XmssPublicKey`) y posiciones UTXO
/// (`CompactInputRef (7 B / 8 B v2) <-> OutPoint (68 B)`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountIndexRegistry {
    origin_shard: u8,
    next_account_id: u64,
    next_utxo_id: u64,
    accounts_by_id: Vec<AccountIndexEntry>,
    id_to_vec_idx: HashMap<AccountId, usize>,
    address_to_id: HashMap<Hash512, AccountId>,
    pos_to_outpoint: BTreeMap<CompactInputRef, OutPoint>,
    outpoint_to_pos: HashMap<OutPoint, CompactInputRef>,
    utxo_id_to_outpoint: BTreeMap<UtxoId, OutPoint>,
    outpoint_to_utxo_id: HashMap<OutPoint, UtxoId>,
}

impl AccountIndexRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inicializa un registro con el namespace de shard origen en los 8 bits altos de `AccountId`.
    pub fn new_for_shard(origin_shard: u8) -> Self {
        Self {
            origin_shard,
            ..Self::default()
        }
    }

    #[inline]
    pub fn origin_shard(&self) -> u8 {
        self.origin_shard
    }

    #[inline]
    pub fn set_origin_shard(&mut self, origin_shard: u8) {
        self.origin_shard = origin_shard;
    }

    #[inline]
    pub fn next_account_id(&self) -> u64 {
        self.next_account_id
    }

    /// Avanza `next_account_id` hasta al menos `min_next` para impedir colisiones tras splits/resplits (AUD10-A04).
    #[inline]
    pub fn advance_next_account_id(&mut self, min_next: u64) {
        if min_next > self.next_account_id {
            self.next_account_id = min_next;
        }
    }

    #[inline]
    pub fn next_utxo_id(&self) -> u64 {
        self.next_utxo_id
    }

    /// Reconstruye un `AccountIndexRegistry` completo a partir de los campos serializados en snapshot (`UTX5`).
    pub fn restore_from_snapshot(
        origin_shard: u8,
        next_account_id: u64,
        next_utxo_id: u64,
        accounts: Vec<AccountIndexEntry>,
        positions: Vec<(CompactInputRef, OutPoint)>,
    ) -> Self {
        let mut reg = Self {
            origin_shard,
            next_account_id,
            next_utxo_id,
            accounts_by_id: Vec::with_capacity(accounts.len()),
            id_to_vec_idx: HashMap::with_capacity(accounts.len()),
            address_to_id: HashMap::with_capacity(accounts.len()),
            pos_to_outpoint: BTreeMap::new(),
            outpoint_to_pos: HashMap::with_capacity(positions.len()),
            utxo_id_to_outpoint: BTreeMap::new(),
            outpoint_to_utxo_id: HashMap::with_capacity(positions.len()),
        };
        for entry in accounts {
            let idx = reg.accounts_by_id.len();
            reg.id_to_vec_idx.insert(entry.account_id, idx);
            reg.address_to_id.insert(entry.address, entry.account_id);
            reg.accounts_by_id.push(entry);
        }
        for (i, (pos, op)) in positions.into_iter().enumerate() {
            let uid = UtxoId(i as u64);
            reg.pos_to_outpoint.insert(pos, op);
            reg.outpoint_to_pos.insert(op, pos);
            reg.utxo_id_to_outpoint.insert(uid, op);
            reg.outpoint_to_utxo_id.insert(op, uid);
        }
        reg
    }

    /// Retorna una referencia a todas las entradas de cuentas registradas.
    #[inline]
    pub fn account_entries(&self) -> &[AccountIndexEntry] {
        &self.accounts_by_id
    }

    /// Retorna una referencia al mapa de posiciones UTXO activas.
    #[inline]
    pub fn utxo_positions(&self) -> &BTreeMap<CompactInputRef, OutPoint> {
        &self.pos_to_outpoint
    }

    /// Inserta una entrada de cuenta preservando su `AccountId` original (usado en `split_utxo_set`).
    pub fn insert_existing_account(&mut self, entry: AccountIndexEntry) {
        if let Some(&vec_idx) = self.id_to_vec_idx.get(&entry.account_id) {
            if self.accounts_by_id[vec_idx].address == entry.address
                && self.accounts_by_id[vec_idx].xmss_pubkey.is_none()
                && entry.xmss_pubkey.is_some()
            {
                self.accounts_by_id[vec_idx].xmss_pubkey = entry.xmss_pubkey;
            }
            return;
        }
        if let Some(&existing_id) = self.address_to_id.get(&entry.address) {
            if existing_id != entry.account_id {
                return;
            }
        }
        let vec_idx = self.accounts_by_id.len();
        let id = entry.account_id;
        let addr = entry.address;
        if id.origin_shard() == self.origin_shard {
            let next = id.local_seq().saturating_add(1);
            if next > self.next_account_id {
                self.next_account_id = next;
            }
        }
        self.accounts_by_id.push(entry);
        self.id_to_vec_idx.insert(id, vec_idx);
        self.address_to_id.insert(addr, id);
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.accounts_by_id.is_empty() && self.pos_to_outpoint.is_empty()
    }

    #[inline]
    pub fn account_count(&self) -> usize {
        self.accounts_by_id.len()
    }

    #[inline]
    pub fn utxo_position_count(&self) -> usize {
        self.pos_to_outpoint.len()
    }

    /// Asigna un `AccountId(u64)` secuencial y determinista con namespace de shard a `address` si aún no existe.
    pub fn register_address(&mut self, address: Hash512) -> AccountId {
        if let Some(&id) = self.address_to_id.get(&address) {
            return id;
        }
        let id = AccountId::from_shard_and_seq(self.origin_shard, self.next_account_id);
        self.next_account_id = self.next_account_id.saturating_add(1);
        let vec_idx = self.accounts_by_id.len();
        self.accounts_by_id.push(AccountIndexEntry {
            account_id: id,
            address,
            xmss_pubkey: None,
        });
        self.id_to_vec_idx.insert(id, vec_idx);
        self.address_to_id.insert(address, id);
        id
    }

    /// Registra (o vincula) una clave pública `Poseidon2-XMSS` (49 B) con su `AccountId`.
    pub fn register_xmss_pubkey(&mut self, xmss_pubkey: &[u8]) -> Result<AccountId, UtxoError> {
        // Validar que sea una clave pública XMSS canónica de 49 bytes
        let _ = XmssPublicKey::from_bytes(xmss_pubkey)
            .map_err(|e| UtxoError::SignatureVerificationFailed(e.to_string()))?;
        let address = hash512(xmss_pubkey);
        let id = self.register_address(address);
        if let Some(&vec_idx) = self.id_to_vec_idx.get(&id) {
            let entry = &mut self.accounts_by_id[vec_idx];
            if entry.xmss_pubkey.is_none() {
                entry.xmss_pubkey = Some(xmss_pubkey.to_vec());
            }
        }
        Ok(id)
    }

    /// Registra la posición compacta de 7 bytes `(height, tx_idx, out_idx)` y un `UtxoId` secuencial
    /// para un `OutPoint` recién creado.
    pub fn register_utxo(&mut self, pos: CompactInputRef, outpoint: OutPoint) -> UtxoId {
        if let Some(prev_outpoint) = self.pos_to_outpoint.insert(pos, outpoint) {
            if prev_outpoint != outpoint {
                self.outpoint_to_pos.remove(&prev_outpoint);
                if let Some(prev_uid) = self.outpoint_to_utxo_id.remove(&prev_outpoint) {
                    self.utxo_id_to_outpoint.remove(&prev_uid);
                }
            }
        }
        if let Some(prev_pos) = self.outpoint_to_pos.insert(outpoint, pos) {
            if prev_pos != pos {
                self.pos_to_outpoint.remove(&prev_pos);
            }
        }
        let uid = UtxoId(self.next_utxo_id);
        self.next_utxo_id = self.next_utxo_id.saturating_add(1);
        if let Some(prev_uid) = self.outpoint_to_utxo_id.insert(outpoint, uid) {
            self.utxo_id_to_outpoint.remove(&prev_uid);
        }
        self.utxo_id_to_outpoint.insert(uid, outpoint);
        uid
    }

    /// Elimina un `OutPoint` gastado del índice de posiciones activas (AUD6-M01: purga también `utxo_id_to_outpoint`).
    pub fn remove_utxo(&mut self, outpoint: &OutPoint) -> Option<CompactInputRef> {
        if let Some(uid) = self.outpoint_to_utxo_id.remove(outpoint) {
            self.utxo_id_to_outpoint.remove(&uid);
        }
        if let Some(pos) = self.outpoint_to_pos.remove(outpoint) {
            self.pos_to_outpoint.remove(&pos);
            Some(pos)
        } else {
            None
        }
    }

    #[inline]
    pub fn lookup_account_id(&self, address: &Hash512) -> Option<AccountId> {
        self.address_to_id.get(address).copied()
    }

    #[inline]
    pub fn resolve_account_address(&self, id: AccountId) -> Option<Hash512> {
        let &vec_idx = self.id_to_vec_idx.get(&id)?;
        self.accounts_by_id.get(vec_idx).map(|e| e.address)
    }

    #[inline]
    pub fn resolve_xmss_pubkey(&self, id: AccountId) -> Option<&[u8]> {
        let &vec_idx = self.id_to_vec_idx.get(&id)?;
        self.accounts_by_id
            .get(vec_idx)
            .and_then(|e| e.xmss_pubkey.as_deref())
    }

    #[inline]
    pub fn resolve_outpoint(&self, pos: CompactInputRef) -> Option<OutPoint> {
        self.pos_to_outpoint.get(&pos).copied()
    }

    #[inline]
    pub fn lookup_utxo_position(&self, outpoint: &OutPoint) -> Option<CompactInputRef> {
        self.outpoint_to_pos.get(outpoint).copied()
    }

    #[inline]
    pub fn resolve_utxo_id(&self, uid: UtxoId) -> Option<OutPoint> {
        self.utxo_id_to_outpoint.get(&uid).copied()
    }

    /// Compromiso criptográfico determinista de todo el registro de cuentas y posiciones UTXO.
    pub fn compute_root(&self) -> Hash512 {
        if self.is_empty() {
            return Hash512::ZERO;
        }
        let mut buf = Vec::with_capacity(
            16 + self.accounts_by_id.len() * 120 + self.pos_to_outpoint.len() * 76,
        );
        buf.extend_from_slice(&(self.accounts_by_id.len() as u64).to_le_bytes());
        for entry in &self.accounts_by_id {
            buf.extend_from_slice(&entry.account_id.0.to_le_bytes());
            buf.extend_from_slice(entry.address.as_bytes());
            if let Some(ref pk) = entry.xmss_pubkey {
                buf.push(1u8);
                buf.extend_from_slice(&(pk.len() as u16).to_le_bytes());
                buf.extend_from_slice(pk);
            } else {
                buf.push(0u8);
            }
        }
        buf.extend_from_slice(&(self.pos_to_outpoint.len() as u64).to_le_bytes());
        for (pos, op) in &self.pos_to_outpoint {
            if pos.shard_id != 0 {
                buf.push(1u8);
                buf.extend_from_slice(&pos.to_bytes_v2());
            } else {
                buf.push(0u8);
                buf.extend_from_slice(&pos.to_bytes());
            }
            buf.extend_from_slice(op.tx_id.as_bytes());
            buf.extend_from_slice(&op.index.to_le_bytes());
        }
        hash512_with_domain(DOMAIN_ACCOUNT_INDEX_ROOT, &buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aud6_m01_remove_utxo_purges_utxo_id_map_and_matches_snapshot() {
        let mut live = AccountIndexRegistry::new();
        let mut ops = Vec::new();
        for i in 0u32..2_000 {
            let mut tx_bytes = [0u8; 64];
            tx_bytes[0..4].copy_from_slice(&i.to_le_bytes());
            let op = OutPoint::new(Hash512::from_bytes(tx_bytes), 0);
            let pos = CompactInputRef::new(i + 1, 0, 0);
            live.register_utxo(pos, op);
            ops.push((pos, op));
        }
        // Gastar los primeros 1_990 UTXOs
        for (_, op) in ops.iter().take(1_990) {
            assert!(live.remove_utxo(op).is_some());
        }
        assert_eq!(live.utxo_id_to_outpoint.len(), 10);
        assert_eq!(live.outpoint_to_utxo_id.len(), 10);
        assert_eq!(live.pos_to_outpoint.len(), 10);
        // Gastar los últimos 10 UTXOs -> cero fugas en RAM
        for (_, op) in ops.iter().skip(1_990) {
            assert!(live.remove_utxo(op).is_some());
        }
        assert!(live.utxo_id_to_outpoint.is_empty());
        assert!(live.outpoint_to_utxo_id.is_empty());
        let restored = AccountIndexRegistry::restore_from_snapshot(
            live.origin_shard(),
            live.next_account_id(),
            live.next_utxo_id(),
            live.account_entries().to_vec(),
            live.utxo_positions().iter().map(|(&p, &o)| (p, o)).collect(),
        );
        assert_eq!(live, restored);
    }

    #[test]
    fn test_aud12_b04_insert_existing_account_preserves_address_bijection() {
        let mut reg = AccountIndexRegistry::new();
        let addr = hash512(b"aud12_b04_addr");
        let id1 = AccountId::from_shard_and_seq(0, 1);
        let id2 = AccountId::from_shard_and_seq(0, 2);

        reg.insert_existing_account(AccountIndexEntry {
            account_id: id1,
            address: addr,
            xmss_pubkey: None,
        });
        reg.insert_existing_account(AccountIndexEntry {
            account_id: id2,
            address: addr,
            xmss_pubkey: None,
        });

        assert_eq!(reg.account_count(), 1);
        assert_eq!(reg.address_to_id.get(&addr).copied(), Some(id1));
        assert!(!reg.id_to_vec_idx.contains_key(&id2));
    }
}
