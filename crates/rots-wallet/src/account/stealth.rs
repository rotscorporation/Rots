//! Billetera Stealth Post-Cuántica (PqcStealthWallet) con soporte para ML-KEM-1024 y ML-DSA-87.
//!
//! Permite generar direcciones stealth post-cuánticas, escanear bloques para detectar
//! transacciones dirigidas a la billetera sin revelar la clave privada de gasto,
//! derivar Nullifiers para gastos confidenciales y gestionar un libro mayor de balance
//! consolidado anónimo (`AnonymousConsolidatedLedger`) con transacciones de autoconsolidación.

use std::collections::HashSet;
use std::path::Path;

use rand_core::{CryptoRng, RngCore};
use rots_crypto_hash::Hash512;
use rots_crypto_pqc::kem::{
    compute_pqc_commitment, decaps_stealth, decrypt_stealth_payload,
    derive_stealth_amount_cipher_key, derive_stealth_key_tag, derive_stealth_one_time_key_from_tag,
    derive_stealth_rho, encaps_stealth, encrypt_stealth_payload, PqcKemKeyPair, PqcStealthAddress,
    ML_KEM_1024_SECRET_KEY_SIZE,
};
use rots_crypto_pqc::mldsa::{MlDsa87KeyPair, MlDsa87PublicKey, MlDsa87SecretKey};
use rots_crypto_zk::{
    CommitmentTree, ExcessSignature, PedersenCommitment, PqcNullifier, RangeProof, Scalar,
};
use rots_storage::AtomicFile;
use rots_tx::{Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::error::WalletError;
use crate::kdf::{
    ArgonKdf, DEFAULT_ARGON_M_COST, DEFAULT_ARGON_P_COST, DEFAULT_ARGON_T_COST, KDF_SALT_SIZE,
};

const STEALTH_KEYSTORE_MAGIC: [u8; 4] = *b"SWAL";
const STEALTH_KEYSTORE_VERSION: u32 = 1;
const DOMAIN_STEALTH_WALLET_CIPHER: &[u8] = b"ROTS-STEALTH-WALLET-CIPHER-V1";
const DOMAIN_STEALTH_WALLET_MAC: &[u8] = b"ROTS-STEALTH-WALLET-MAC-V1";
const STEALTH_KEY_CONSISTENCY_MSG: &[u8] = b"ROTS-STEALTH-WALLET-KEY-CONSISTENCY-V1";

/// Salida confidencial post-cuántica detectada durante el escaneo de bloques.
#[derive(Clone, PartialEq, Eq)]
pub struct ScannedPqcOutput {
    /// Monto recuperado de la transacción.
    pub amount: Amount,
    /// Factor de cegado y trampa rho recuperado.
    pub rho: [u8; 32],
    /// Etiqueta de vinculación unidireccional derivada de `shared_secret` para probar propiedad al gastar.
    pub key_tag: [u8; 32],
    /// Clave de destino pública de un solo uso en la cadena.
    pub one_time_key: Hash512,
    /// Índice de la salida dentro de la transacción.
    pub output_index: u32,
    /// Compromiso criptográfico BLAKE3-512 verificado.
    pub commitment: Hash512,
}

impl Drop for ScannedPqcOutput {
    fn drop(&mut self) {
        self.rho.zeroize();
        self.key_tag.zeroize();
    }
}

impl core::fmt::Debug for ScannedPqcOutput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScannedPqcOutput")
            .field("amount", &self.amount)
            .field("one_time_key", &self.one_time_key)
            .field("output_index", &self.output_index)
            .field("commitment", &self.commitment)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

/// Libro mayor de balance consolidado anónimo para la billetera stealth.
///
/// Mantiene en memoria el conjunto de salidas confidenciales vivas y calcula el saldo
/// consolidado en $\mathcal{O}(1)$ de forma 100% privada, sin realizar consultas que
/// vinculen direcciones ni revelar la identidad a terceros o a los nodos validadores.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnonymousConsolidatedLedger {
    /// Salidas confidenciales vivas (no gastadas).
    pub(crate) unspent_outputs: Vec<ScannedPqcOutput>,
    /// Registro de Nullifiers gastados para detección local inmediata.
    pub(crate) spent_nullifiers: HashSet<PqcNullifier>,
    /// Saldo consolidado total acumulado en unidades atómicas.
    pub(crate) consolidated_balance: Amount,
}

impl AnonymousConsolidatedLedger {
    /// Inicializa un libro mayor anónimo vacío.
    pub fn new() -> Self {
        Self {
            unspent_outputs: Vec::new(),
            spent_nullifiers: HashSet::new(),
            consolidated_balance: Amount::ZERO,
        }
    }

    /// Retorna el saldo total consolidado de la billetera en $\mathcal{O}(1)$.
    #[inline]
    pub fn consolidated_balance(&self) -> Amount {
        self.consolidated_balance
    }

    /// Cantidad de salidas confidenciales no gastadas actualmente en el saldo.
    #[inline]
    pub fn unspent_count(&self) -> usize {
        self.unspent_outputs.len()
    }

    /// Referencia a la lista de salidas confidenciales no gastadas.
    #[inline]
    pub fn unspent_outputs(&self) -> &[ScannedPqcOutput] {
        &self.unspent_outputs
    }

    /// Agrega una nueva salida confidencial detectada durante el escaneo al saldo consolidado,
    /// verificando que su nullifier no esté en `spent_nullifiers` (M-16).
    pub fn add_scanned_output_verified(
        &mut self,
        output: ScannedPqcOutput,
        wallet: &PqcStealthWallet,
    ) {
        let nf = wallet.create_nullifier(&output.commitment, &output.rho);
        if self.spent_nullifiers.contains(&nf) {
            return;
        }
        if self.unspent_outputs.iter().any(|o| o.commitment == output.commitment) {
            return;
        }
        self.consolidated_balance = self.consolidated_balance.saturating_add(output.amount);
        self.unspent_outputs.push(output);
    }

    /// Agrega una nueva salida confidencial detectada durante el escaneo al saldo consolidado.
    #[deprecated(note = "Usar `add_scanned_output_verified` para descartar salidas ya gastadas (AUD7-M03)")]
    pub fn add_scanned_output(&mut self, output: ScannedPqcOutput) {
        // Evitar duplicados por compromiso idéntico
        if self.unspent_outputs.iter().any(|o| o.commitment == output.commitment) {
            return;
        }

        self.consolidated_balance = self.consolidated_balance.saturating_add(output.amount);
        self.unspent_outputs.push(output);
    }

    /// Deriva los Nullifiers de todas las salidas actualmente no gastadas.
    ///
    /// Permite a la billetera verificar con el nodo (o mempool) si alguna salida ya fue gastada
    /// de forma 100% anónima, ya que un Nullifier no revela monto, dirección ni origen.
    pub fn derive_unspent_nullifiers(&self, wallet: &PqcStealthWallet) -> Vec<PqcNullifier> {
        self.unspent_outputs
            .iter()
            .map(|out| wallet.create_nullifier(&out.commitment, &out.rho))
            .collect()
    }

    /// Marca Nullifiers como gastados (detectados en la red) y descuenta atómicamente el saldo.
    pub fn mark_nullifiers_spent(
        &mut self,
        wallet: &PqcStealthWallet,
        spent_list: &[PqcNullifier],
    ) -> usize {
        let spent_set: HashSet<&PqcNullifier> = spent_list.iter().collect();
        let mut newly_spent_count = 0;

        self.unspent_outputs.retain(|out| {
            let nullifier = wallet.create_nullifier(&out.commitment, &out.rho);
            if spent_set.contains(&nullifier) {
                self.consolidated_balance = self.consolidated_balance.saturating_sub(out.amount);
                self.spent_nullifiers.insert(nullifier);
                newly_spent_count += 1;
                false // Remover de no gastados
            } else {
                true // Conservar
            }
        });

        newly_spent_count
    }

    /// Aplica una consolidación confirmada on-chain: marca únicamente los nullifiers consumidos,
    /// preserva cualquier salida recién escaneada no incluida en la consolidación, agrega la nueva
    /// salida consolidada y recalcula el saldo exacto (AUD7-M03).
    pub fn apply_confirmed_consolidation(
        &mut self,
        wallet: &PqcStealthWallet,
        spent_nullifiers: &[PqcNullifier],
        new_output: ScannedPqcOutput,
    ) {
        let spent_set: HashSet<&PqcNullifier> = spent_nullifiers.iter().collect();
        for nf in spent_nullifiers {
            self.spent_nullifiers.insert(*nf);
        }
        self.unspent_outputs.retain(|out| {
            let nf = wallet.create_nullifier(&out.commitment, &out.rho);
            !spent_set.contains(&nf)
        });
        let new_nf = wallet.create_nullifier(&new_output.commitment, &new_output.rho);
        if !self.spent_nullifiers.contains(&new_nf)
            && !self
                .unspent_outputs
                .iter()
                .any(|o| o.commitment == new_output.commitment)
        {
            self.unspent_outputs.push(new_output);
        }
        self.consolidated_balance = self
            .unspent_outputs
            .iter()
            .fold(Amount::ZERO, |acc, o| acc.saturating_add(o.amount));
    }
}

/// Billetera stealth post-cuántica que combina encapsulamiento KEM y firma digital.
#[derive(Clone)]
pub struct PqcStealthWallet {
    kem_keypair: PqcKemKeyPair,
    spend_keypair: MlDsa87KeyPair,
}

impl core::fmt::Debug for PqcStealthWallet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqcStealthWallet")
            .field("kem_public_key_len", &self.kem_keypair.public_key_bytes().len())
            .field("spend_public_key_len", &self.spend_keypair.public_key().as_bytes().len())
            .field("secret_keys", &"[REDACTED]")
            .finish()
    }
}

impl PqcStealthWallet {
    /// Genera una nueva billetera stealth post-cuántica con claves ML-KEM-1024 y ML-DSA-87.
    pub fn generate() -> Result<Self, WalletError> {
        let kem_keypair = PqcKemKeyPair::generate()
            .map_err(|e| WalletError::PqcError(e.to_string()))?;
        let spend_keypair = MlDsa87KeyPair::generate()
            .map_err(|e| WalletError::PqcError(e.to_string()))?;

        Ok(Self {
            kem_keypair,
            spend_keypair,
        })
    }

    /// Construye la billetera a partir de pares de claves existentes.
    pub fn from_keys(kem_keypair: PqcKemKeyPair, spend_keypair: MlDsa87KeyPair) -> Self {
        Self {
            kem_keypair,
            spend_keypair,
        }
    }

    /// Retorna la dirección stealth pública de recepción para compartir con terceros.
    pub fn stealth_address(&self) -> Result<PqcStealthAddress, WalletError> {
        PqcStealthAddress::new(
            self.kem_keypair.public_key_bytes().to_vec(),
            self.spend_keypair.public_key().as_bytes().to_vec(),
        )
        .map_err(|e| WalletError::PqcError(e.to_string()))
    }

    /// Retorna una referencia al par de claves KEM (clave de vista / decapsuladora).
    pub fn kem_keypair(&self) -> &PqcKemKeyPair {
        &self.kem_keypair
    }

    /// Retorna una referencia al par de claves de gasto ML-DSA-87.
    pub fn spend_keypair(&self) -> &MlDsa87KeyPair {
        &self.spend_keypair
    }

    /// Escanea una salida de transacción para comprobar si pertenece a esta billetera.
    ///
    /// Utiliza únicamente la clave de recepción KEM para decapsular el secreto y comprobar
    /// la autenticación del payload. Si la salida le pertenece, reconstruye y verifica el compromiso.
    pub fn scan_output(&self, output: &TxOutput, output_index: u32) -> Option<ScannedPqcOutput> {
        let kem_ct = output.kem_ciphertext.as_ref()?;
        let expected_commitment = output.pqc_commitment.as_ref()?;
        let payload = output.encrypted_payload.as_ref()?;

        // 1. Decapsulación post-cuántica ML-KEM-1024
        let mut kem_sk = self.kem_keypair.secret_key_bytes();
        let decaps_res = decaps_stealth(&*kem_sk, kem_ct);
        kem_sk.zeroize();
        let mut shared_secret = decaps_res.ok()?;

        // 2. Derivación de clave simétrica para descifrar payload con índice de salida
        let mut cipher_key = derive_stealth_amount_cipher_key(&shared_secret, output_index);

        // 3. Intento de descifrado y validación MAC (falla inmediatamente si no era para nosotros)
        let dec_res = decrypt_stealth_payload(&cipher_key, payload, output_index);
        cipher_key.zeroize();
        let (raw_amount, mut rho) = match dec_res {
            Ok(v) => v,
            Err(_) => {
                shared_secret.zeroize();
                return None;
            }
        };

        // 4. Derivación de key_tag y clave de destino de un solo uso
        let mut key_tag = derive_stealth_key_tag(&shared_secret, output_index);
        shared_secret.zeroize();
        let one_time_key = derive_stealth_one_time_key_from_tag(
            &key_tag,
            self.spend_keypair.public_key().as_bytes(),
            output_index,
        );

        // 5. Verificación de clave de destino, compromiso PQC y compromiso Pedersen dual si existe
        if output.recipient_pubkey_hash != one_time_key {
            rho.zeroize();
            key_tag.zeroize();
            return None;
        }

        let reconstructed_commitment = compute_pqc_commitment(raw_amount, &one_time_key, &rho);
        if &reconstructed_commitment != expected_commitment {
            rho.zeroize();
            key_tag.zeroize();
            return None;
        }

        if let Some(ref pedersen_comm) = output.commitment {
            let expected_pedersen =
                PedersenCommitment::commit(raw_amount, &Scalar::from_bytes_mod_order(*rho));
            if pedersen_comm != &expected_pedersen {
                rho.zeroize();
                key_tag.zeroize();
                return None;
            }
        }

        Some(ScannedPqcOutput {
            amount: Amount::from_allianz(raw_amount),
            rho: *rho,
            key_tag,
            one_time_key,
            output_index,
            commitment: *expected_commitment,
        })
    }

    /// Deriva el Nullifier post-cuántico para autorizar el gasto de una salida confidencial.
    pub fn create_nullifier(&self, commitment: &Hash512, rho: &[u8; 32]) -> PqcNullifier {
        PqcNullifier::compute(self.spend_keypair.secret_key().as_bytes(), commitment, rho)
    }

    /// Construye y firma una transacción de autoconsolidación anónima post-cuántica
    /// **sin mutar prematuramente** el libro mayor local.
    ///
    /// Devuelve `(tx, spent_nullifiers, pending_new_output)` para que el llamador pueda
    /// difundir la transacción y aplicar el cambio con
    /// `ledger.apply_confirmed_consolidation(&spent_nullifiers, pending_new_output)`
    /// una vez confirmada en cadena, evitando inconsistencias si la transacción es rechazada.
    pub fn build_anonymous_consolidation_tx(
        &self,
        ledger: &AnonymousConsolidatedLedger,
        commitment_tree: &CommitmentTree,
        tree_indices: &[u64],
        fee: Amount,
    ) -> Result<(Transaction, Vec<PqcNullifier>, ScannedPqcOutput), WalletError> {
        let unspent = ledger.unspent_outputs();
        if unspent.is_empty() {
            return Err(WalletError::TransactionError(
                "No hay salidas confidenciales para consolidar".into(),
            ));
        }
        if unspent.len() != tree_indices.len() {
            return Err(WalletError::TransactionError(
                "La cantidad de índices de árbol no coincide con las salidas no gastadas".into(),
            ));
        }

        let total_amount = ledger.consolidated_balance();
        if total_amount <= fee {
            return Err(WalletError::TransactionError(
                "El saldo consolidado es insuficiente para cubrir la comisión".into(),
            ));
        }
        let net_amount = total_amount
            .checked_sub(fee)
            .map_err(|e| WalletError::TransactionError(e.to_string()))?;

        // 1. Construir entradas confidenciales utilizando los Nullifiers y apertura stealth (key_tag, output_index)
        let anchor_root = commitment_tree.root();
        let mut inputs = Vec::with_capacity(unspent.len());
        let mut spent_nullifiers = Vec::with_capacity(unspent.len());
        let mut in_commitments = Vec::with_capacity(unspent.len());
        let mut in_values = Vec::with_capacity(unspent.len());
        let mut in_blindings = Vec::with_capacity(unspent.len());
        let pk_bytes = self.spend_keypair.public_key().as_bytes().to_vec();

        for (i, out) in unspent.iter().enumerate() {
            let r_in = Scalar::from_bytes_mod_order(out.rho);
            in_commitments.push(PedersenCommitment::commit(out.amount.as_atomic(), &r_in));
            in_values.push(out.amount.as_atomic());
            in_blindings.push(r_in);

            let nullifier = self.create_nullifier(&out.commitment, &out.rho);
            spent_nullifiers.push(nullifier);
            let merkle_branch = commitment_tree
                .prove_membership(tree_indices[i])
                .map_err(|e| WalletError::PqcError(e.to_string()))?;

            let input = TxInput::new_pqc_confidential_stealth(
                anchor_root,
                nullifier,
                merkle_branch,
                vec![], // Firma provisional antes de sighash
                pk_bytes.clone(),
                out.key_tag,
                out.output_index,
            );
            inputs.push(input);
        }

        // 2. Construir la salida única consolidada hacia una nueva Stealth Address propia
        let my_stealth_addr = self.stealth_address()?;
        let mut enc_result = encaps_stealth(&my_stealth_addr.kem_public_key)
            .map_err(|e| WalletError::PqcError(e.to_string()))?;
        let new_key_tag = zeroize::Zeroizing::new(derive_stealth_key_tag(&enc_result.shared_secret, 0));
        let one_time_key = derive_stealth_one_time_key_from_tag(
            &*new_key_tag,
            &my_stealth_addr.spend_public_key,
            0,
        );
        let new_rho = derive_stealth_rho(&enc_result.shared_secret, 0);

        let new_commitment = compute_pqc_commitment(net_amount.as_atomic(), &one_time_key, &*new_rho);
        let cipher_key = derive_stealth_amount_cipher_key(&enc_result.shared_secret, 0);
        enc_result.shared_secret.zeroize();
        let encrypted_payload =
            encrypt_stealth_payload(&*cipher_key, net_amount.as_atomic(), &*new_rho, 0);
        drop(cipher_key);

        let r_out = Scalar::from_bytes_mod_order(*new_rho);
        let out_comm = PedersenCommitment::commit(net_amount.as_atomic(), &r_out);
        let mut rng = rand_core::OsRng;
        let out_proof = RangeProof::prove_u128(net_amount.as_atomic(), &r_out, &mut rng)
            .map_err(|e| WalletError::PqcError(e.to_string()))?;

        let consolidated_output = TxOutput::new_pqc_dual_binding(
            enc_result.ciphertext.to_vec(),
            new_commitment,
            encrypted_payload,
            one_time_key,
            out_comm,
            out_proof,
        );

        let mut outputs = vec![consolidated_output];
        if !fee.is_zero() {
            let fee_out = TxOutput::new(fee, Hash512::ZERO);
            outputs.push(fee_out);
        }

        // 3. Crear la transacción
        let mut tx = Transaction::new(
            Transaction::CURRENT_VERSION,
            inputs,
            outputs,
            BlockHeight::new(0),
        )
        .map_err(|e| WalletError::TransactionError(e.to_string()))?;

        // 4. Generar prueba STARK/FRI de conservación exacta de balance
        let sighash_0 = tx
            .sighash(0)
            .map_err(|e| WalletError::TransactionError(e.to_string()))?;
        let excess_sig = ExcessSignature::sign_balance(
            &in_commitments,
            &[out_comm],
            fee.as_atomic(),
            &in_values,
            &in_blindings,
            &[net_amount.as_atomic()],
            &[r_out],
            sighash_0.as_bytes(),
        )
        .map_err(|e| WalletError::TransactionError(e.to_string()))?;
        tx.excess_signature = Some(excess_sig);

        // 5. Firmar cada entrada con ML-DSA-87 sobre el sighash
        for i in 0..tx.inputs.len() {
            let sighash = tx
                .sighash(i)
                .map_err(|e| WalletError::TransactionError(e.to_string()))?;
            let signature = self
                .spend_keypair
                .sign(sighash.as_bytes())
                .map_err(|e| WalletError::PqcError(e.to_string()))?;
            tx.inputs[i].signature = signature.as_bytes().to_vec();
        }

        let new_scanned = ScannedPqcOutput {
            amount: net_amount,
            rho: *new_rho,
            key_tag: *new_key_tag,
            one_time_key,
            output_index: 0,
            commitment: new_commitment,
        };
        drop(new_rho);
        drop(new_key_tag);

        Ok((tx, spent_nullifiers, new_scanned))
    }

    /// Crea una transacción de autoconsolidación anónima post-cuántica y aplica
    /// inmediatamente la transición al libro mayor local.
    ///
    /// Para flujos de producción con confirmación asíncrona en cadena, prefiera
    /// [`Self::build_anonymous_consolidation_tx`] junto con
    /// [`AnonymousConsolidatedLedger::apply_confirmed_consolidation`].
    pub fn create_anonymous_consolidation_tx(
        &self,
        ledger: &mut AnonymousConsolidatedLedger,
        commitment_tree: &CommitmentTree,
        tree_indices: &[u64],
        fee: Amount,
    ) -> Result<Transaction, WalletError> {
        let (tx, spent_nullifiers, new_scanned) =
            self.build_anonymous_consolidation_tx(ledger, commitment_tree, tree_indices, fee)?;
        ledger.apply_confirmed_consolidation(self, &spent_nullifiers, new_scanned);
        Ok(tx)
    }

    /// Persiste de forma cifrada, atómica y con permisos restringidos (`0600` en Unix)
    /// las claves privadas ML-KEM-1024 y ML-DSA-87 de la billetera stealth.
    ///
    /// Formato binario (`SWAL` v1):
    /// `[Magic 4B][Version 4B][M_Cost 4B][T_Cost 4B][P_Cost 4B][Salt 32B][Nonce 32B]`
    /// `[SpendPK Len 4B][SpendPK][AuthTag 64B][Ciphertext Len 4B][Ciphertext(KemSK || SpendSK)]`
    pub fn save_encrypted<R: RngCore + CryptoRng>(
        &self,
        path: &Path,
        password: &str,
        rng: &mut R,
    ) -> Result<(), WalletError> {
        let mut salt = [0u8; KDF_SALT_SIZE];
        rng.fill_bytes(&mut salt);
        let mut nonce = [0u8; 32];
        rng.fill_bytes(&mut nonce);

        let m_cost = DEFAULT_ARGON_M_COST;
        let t_cost = DEFAULT_ARGON_T_COST;
        let p_cost = DEFAULT_ARGON_P_COST;

        let (mut cipher_key, mut mac_key) =
            ArgonKdf::derive_keys_with_params(password, &salt, m_cost, t_cost, p_cost)?;

        let mut kem_sk = self.kem_keypair.secret_key_bytes();
        let spend_pk = self.spend_keypair.public_key().as_bytes();
        let spend_sk = self.spend_keypair.secret_key().as_bytes();

        let mut plaintext = Vec::with_capacity(kem_sk.len() + spend_sk.len());
        plaintext.extend_from_slice(&*kem_sk);
        plaintext.extend_from_slice(spend_sk);
        kem_sk.zeroize();

        let mut xof = blake3::Hasher::new_keyed(&cipher_key);
        xof.update(DOMAIN_STEALTH_WALLET_CIPHER);
        xof.update(&nonce);
        let mut reader = xof.finalize_xof();

        let mut keystream = vec![0u8; plaintext.len()];
        reader.fill(&mut keystream);
        let mut ciphertext = vec![0u8; plaintext.len()];
        for i in 0..plaintext.len() {
            ciphertext[i] = plaintext[i] ^ keystream[i];
        }
        plaintext.zeroize();
        keystream.zeroize();
        cipher_key.zeroize();

        let auth_tag = Self::compute_stealth_mac(
            &mac_key,
            STEALTH_KEYSTORE_VERSION,
            m_cost,
            t_cost,
            p_cost,
            &salt,
            &nonce,
            spend_pk,
            &ciphertext,
        );
        mac_key.zeroize();

        let mut buf = Vec::with_capacity(
            4 + 4 + 12 + 32 + 32 + 4 + spend_pk.len() + 64 + 4 + ciphertext.len(),
        );
        buf.extend_from_slice(&STEALTH_KEYSTORE_MAGIC);
        buf.extend_from_slice(&STEALTH_KEYSTORE_VERSION.to_le_bytes());
        buf.extend_from_slice(&m_cost.to_le_bytes());
        buf.extend_from_slice(&t_cost.to_le_bytes());
        buf.extend_from_slice(&p_cost.to_le_bytes());
        buf.extend_from_slice(&salt);
        buf.extend_from_slice(&nonce);
        buf.extend_from_slice(&(spend_pk.len() as u32).to_le_bytes());
        buf.extend_from_slice(spend_pk);
        buf.extend_from_slice(&auth_tag);
        buf.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
        buf.extend_from_slice(&ciphertext);

        AtomicFile::write_with_checksum_restricted(path, &buf).map_err(WalletError::from)
    }

    /// Carga y descifra una billetera stealth desde disco validando checksum BLAKE3-512,
    /// MAC de cabecera en tiempo constante y consistencia de claves ML-KEM-1024 + ML-DSA-87.
    pub fn load_encrypted(path: &Path, password: &str) -> Result<Self, WalletError> {
        if !path.exists() {
            return Err(WalletError::WalletNotFound(path.display().to_string()));
        }

        let bytes = AtomicFile::read_with_checksum(path).map_err(WalletError::from)?;
        let min_len = 4 + 4 + 12 + 32 + 32 + 4 + 64 + 4;
        if bytes.len() < min_len {
            return Err(WalletError::CorruptedKeystore(
                "Archivo de billetera stealth truncado".into(),
            ));
        }

        let magic: [u8; 4] = bytes[0..4].try_into().unwrap();
        if magic != STEALTH_KEYSTORE_MAGIC {
            return Err(WalletError::InvalidMagic(magic));
        }

        let mut offset = 4;
        let version = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        offset += 4;
        if version != STEALTH_KEYSTORE_VERSION {
            return Err(WalletError::UnsupportedVersion(version));
        }

        let m_cost = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        let t_cost = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap());
        let p_cost = u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap());
        offset += 12;

        let mut salt = [0u8; KDF_SALT_SIZE];
        salt.copy_from_slice(&bytes[offset..offset + KDF_SALT_SIZE]);
        offset += KDF_SALT_SIZE;

        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&bytes[offset..offset + 32]);
        offset += 32;

        let spend_pk_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if spend_pk_len != MlDsa87PublicKey::BYTE_SIZE {
            return Err(WalletError::CorruptedKeystore(
                "Longitud de clave pública ML-DSA-87 inválida en keystore stealth".into(),
            ));
        }
        let pk_end = offset
            .checked_add(spend_pk_len)
            .ok_or_else(|| WalletError::CorruptedKeystore("Desbordamiento de clave pública".into()))?;
        if bytes.len() < pk_end + 64 + 4 {
            return Err(WalletError::CorruptedKeystore(
                "Keystore stealth truncado en cabecera".into(),
            ));
        }
        let spend_pk_bytes = &bytes[offset..pk_end];
        offset = pk_end;

        let mut expected_tag = [0u8; 64];
        expected_tag.copy_from_slice(&bytes[offset..offset + 64]);
        offset += 64;

        let ct_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        let expected_ct_len = ML_KEM_1024_SECRET_KEY_SIZE + MlDsa87SecretKey::BYTE_SIZE;
        if ct_len != expected_ct_len || bytes.len() != offset + ct_len {
            return Err(WalletError::CorruptedKeystore(
                "Longitud de cuerpo cifrado inválida en keystore stealth".into(),
            ));
        }
        let ciphertext = &bytes[offset..offset + ct_len];

        let (mut cipher_key, mut mac_key) =
            ArgonKdf::derive_keys_with_params(password, &salt, m_cost, t_cost, p_cost)?;

        let computed_tag = Self::compute_stealth_mac(
            &mac_key,
            version,
            m_cost,
            t_cost,
            p_cost,
            &salt,
            &nonce,
            spend_pk_bytes,
            ciphertext,
        );
        mac_key.zeroize();

        if expected_tag.ct_eq(&computed_tag).unwrap_u8() != 1 {
            cipher_key.zeroize();
            return Err(WalletError::InvalidPassword);
        }

        let mut xof = blake3::Hasher::new_keyed(&cipher_key);
        xof.update(DOMAIN_STEALTH_WALLET_CIPHER);
        xof.update(&nonce);
        let mut reader = xof.finalize_xof();
        cipher_key.zeroize();

        let mut keystream = vec![0u8; ciphertext.len()];
        reader.fill(&mut keystream);
        let mut plaintext = vec![0u8; ciphertext.len()];
        for i in 0..ciphertext.len() {
            plaintext[i] = ciphertext[i] ^ keystream[i];
        }
        keystream.zeroize();

        let kem_res = PqcKemKeyPair::from_secret_key_bytes(&plaintext[..ML_KEM_1024_SECRET_KEY_SIZE]);
        let spend_sk_res =
            MlDsa87SecretKey::try_from_slice(&plaintext[ML_KEM_1024_SECRET_KEY_SIZE..]);
        plaintext.zeroize();

        let kem_keypair = kem_res.map_err(|e| WalletError::PqcError(e.to_string()))?;
        let spend_sk = spend_sk_res.map_err(|e| WalletError::PqcError(e.to_string()))?;
        let spend_pk = MlDsa87PublicKey::try_from_slice(spend_pk_bytes)
            .map_err(|e| WalletError::PqcError(e.to_string()))?;

        // Comprobar consistencia del par (spend_pk, spend_sk)
        let probe_sig = spend_sk
            .sign_message(STEALTH_KEY_CONSISTENCY_MSG)
            .map_err(|e| WalletError::PqcError(e.to_string()))?;
        spend_pk
            .verify_signature(STEALTH_KEY_CONSISTENCY_MSG, &probe_sig)
            .map_err(|_| {
                WalletError::CorruptedKeystore(
                    "Par ML-DSA-87 inconsistente en keystore stealth".into(),
                )
            })?;

        let spend_keypair = MlDsa87KeyPair::from_parts(spend_pk, spend_sk);
        Ok(Self {
            kem_keypair,
            spend_keypair,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_stealth_mac(
        mac_key: &[u8; 32],
        version: u32,
        m_cost: u32,
        t_cost: u32,
        p_cost: u32,
        salt: &[u8; KDF_SALT_SIZE],
        nonce: &[u8; 32],
        spend_pk: &[u8],
        ciphertext: &[u8],
    ) -> [u8; 64] {
        let mut mac = blake3::Hasher::new_keyed(mac_key);
        mac.update(DOMAIN_STEALTH_WALLET_MAC);
        mac.update(&version.to_le_bytes());
        mac.update(&m_cost.to_le_bytes());
        mac.update(&t_cost.to_le_bytes());
        mac.update(&p_cost.to_le_bytes());
        mac.update(salt);
        mac.update(nonce);
        mac.update(&(spend_pk.len() as u64).to_le_bytes());
        mac.update(spend_pk);
        mac.update(&(ciphertext.len() as u64).to_le_bytes());
        mac.update(ciphertext);
        let mut reader = mac.finalize_xof();
        let mut tag = [0u8; 64];
        reader.fill(&mut tag);
        tag
    }
}
