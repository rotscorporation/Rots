//! Módulo WebAssembly para criptografía post-cuántica y construcción de transacciones ROTS en el navegador.

use rots_crypto_hash::{hash512, Hash512};
use rots_crypto_pqc::{Falcon1024KeyPair, HybridKeyPair, MlDsa87KeyPair};
#[cfg(any(feature = "bindgen", test))]
use rots_crypto_zk::{PedersenCommitment, PqcNullifier, RangeProof, Scalar};
use rots_storage::StorageCodec;
use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_wallet::{PqcScheme, UnlockedWallet};
use serde::{Deserialize, Serialize};
#[cfg(feature = "bindgen")]
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "env")]
extern "C" {
    /// Proveedor de entropía CSPRNG suministrado por el host WebAssembly (`crypto.getRandomValues`).
    /// Devuelve `0` en caso de éxito y distinto de `0` ante error.
    fn rots_env_getrandom(ptr: *mut u8, len: usize) -> u32;
}

#[cfg(target_arch = "wasm32")]
fn rots_wasm_custom_getrandom(dest: &mut [u8]) -> Result<(), getrandom::Error> {
    if dest.is_empty() {
        return Ok(());
    }
    // B-07: Trocear en bloques <= 65_536 B (límite de crypto.getRandomValues) y rechazar entropía nula
    for chunk in dest.chunks_mut(65_536) {
        let rc = unsafe { rots_env_getrandom(chunk.as_mut_ptr(), chunk.len()) };
        if rc != 0 {
            let code = getrandom::Error::CUSTOM_START.saturating_add(rc);
            return Err(getrandom::Error::from(
                core::num::NonZeroU32::new(code).unwrap_or(core::num::NonZeroU32::MIN),
            ));
        }
    }
    if dest.len() >= 32 && dest.iter().all(|&b| b == 0) {
        return Err(getrandom::Error::from(
            core::num::NonZeroU32::new(getrandom::Error::CUSTOM_START + 99)
                .unwrap_or(core::num::NonZeroU32::MIN),
        ));
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
getrandom::register_custom_getrandom!(rots_wasm_custom_getrandom);

/// Canario aleatorio por instancia (8 bytes, nunca cero) para las asignaciones C-ABI en memoria lineal WASM
/// impidiendo falsificación de punteros o double-free antes de llamar a `dealloc` (MED-11 / AUD17-M05).
/// Retorna `None` si el CSPRNG falla o no logra producir un valor distinto de cero, sin fijar una constante pública.
fn wasm_alloc_canary() -> Option<u64> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CANARY: AtomicU64 = AtomicU64::new(0);

    let cached = CANARY.load(Ordering::Acquire);
    if cached != 0 {
        return Some(cached);
    }

    #[cfg(target_arch = "wasm32")]
    let val = {
        let mut buf = [0u8; 8];
        let mut candidate = 0u64;
        for _ in 0..8 {
            if getrandom::getrandom(&mut buf).is_err() {
                return None;
            }
            candidate = u64::from_le_bytes(buf);
            if candidate != 0 {
                break;
            }
        }
        if candidate == 0 {
            return None;
        }
        candidate
    };
    #[cfg(not(target_arch = "wasm32"))]
    let val = {
        use std::hash::{BuildHasher, Hasher};
        let mut candidate = 0u64;
        for salt in 0u64..8 {
            let state = std::collections::hash_map::RandomState::new();
            let mut h = state.build_hasher();
            h.write_u64(0x524F_5453_5741_534Du64.wrapping_add(salt));
            candidate = h.finish();
            if candidate != 0 {
                break;
            }
        }
        if candidate == 0 {
            return None;
        }
        candidate
    };

    match CANARY.compare_exchange(0, val, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Some(val),
        Err(existing) if existing != 0 => Some(existing),
        Err(_) => None,
    }
}
const WASM_ALLOC_HEADER_SIZE: usize = 16; // [canary: u64][size: u64]
const MAX_WASM_ALLOC_SIZE: usize = 32 * 1024 * 1024; // 32 MiB

#[derive(Serialize, Deserialize)]
pub struct WasmWalletInfo {
    pub scheme: String,
    pub address: String,
    pub public_key: String,
    pub secret_key: String,
}

impl Drop for WasmWalletInfo {
    fn drop(&mut self) {
        self.secret_key.zeroize();
    }
}

#[derive(Deserialize)]
pub struct WasmUtxoInput {
    pub tx_id: String,
    pub index: u32,
    pub amount_allianz: String,
}

#[derive(Deserialize)]
pub struct WasmSignTxParams {
    pub secret_key: String,
    pub public_key: String,
    pub scheme: Option<String>,
    pub recipient: String,
    pub amount_allianz: String,
    pub fee_allianz: Option<String>,
    pub utxos: Vec<WasmUtxoInput>,
    #[serde(default)]
    pub shard_id: u16,
}

impl Drop for WasmSignTxParams {
    fn drop(&mut self) {
        self.secret_key.zeroize();
    }
}

#[derive(Serialize)]
pub struct WasmSignTxResult {
    pub tx_id: String,
    pub raw_hex: String,
    pub inputs_count: usize,
    pub outputs_count: usize,
    pub total_amount: String,
    pub fee: String,
}

#[derive(Serialize)]
struct WasmErrorPayload<'a> {
    error: &'a str,
}

fn error_json_string(msg: &str) -> String {
    serde_json::to_string(&WasmErrorPayload { error: msg })
        .unwrap_or_else(|_| "{\"error\":\"Error de serialización interna\"}".into())
}

fn c_error_json(msg: &str) -> *mut u8 {
    let json = error_json_string(msg);
    wrap_result_bytes(&json)
}

fn parse_pqc_scheme(scheme_str: &str) -> Result<PqcScheme, String> {
    match scheme_str.trim().to_ascii_lowercase().as_str() {
        "mldsa" | "mldsa87" | "ml-dsa-87" => Ok(PqcScheme::MlDsa87),
        "falcon" | "falcon1024" | "falcon-1024" => Ok(PqcScheme::Falcon1024),
        "hybrid" => Ok(PqcScheme::Hybrid),
        other => Err(format!(
            "Esquema PQC desconocido '{}'; use 'mldsa87', 'falcon1024' o 'hybrid'",
            other
        )),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if !s.is_ascii() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Carácter hexadecimal inválido".into());
    }
    if !s.len().is_multiple_of(2) {
        return Err("Longitud hexadecimal impar".into());
    }
    let mut bytes = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let b = u8::from_str_radix(&s[i..i + 2], 16)
            .map_err(|e| format!("Byte hex inválido en índice {}: {}", i, e))?;
        bytes.push(b);
    }
    Ok(bytes)
}

fn parse_hash512(s: &str) -> Result<Hash512, String> {
    Hash512::parse_address(s)
        .map_err(|e| format!("Dirección Hash512/Bech32m inválida: {e}"))
}

fn sign_tx_internal(params: WasmSignTxParams) -> Result<WasmSignTxResult, String> {
    let sk_bytes = zeroize::Zeroizing::new(
        hex_decode(&params.secret_key)
            .map_err(|e| format!("Clave privada hex inválida: {e}"))?,
    );
    let pk_bytes = hex_decode(&params.public_key)
        .map_err(|e| format!("Clave pública hex inválida: {e}"))?;

    let scheme = match params.scheme.as_deref() {
        Some(s) => parse_pqc_scheme(s)?,
        None => PqcScheme::MlDsa87,
    };

    let address = hash512(&pk_bytes);
    // UnlockedWallet ejecuta zeroize automático de `sk_bytes` en Drop.
    let wallet = UnlockedWallet::new(scheme, address, pk_bytes, sk_bytes.to_vec());

    // MED-08: Verificar criptográficamente que `public_key` corresponde exactamente a `secret_key`
    // antes de dirigir el cambio (`change_amount`) hacia `wallet.address()`.
    const SELF_CHECK_PROBE: &[u8] = b"ROTS-WASM-KEYPAIR-CONSISTENCY-CHECK-V1";
    let probe_sig = wallet
        .sign_message(SELF_CHECK_PROBE)
        .map_err(|e| format!("Clave privada inconsistente con el esquema {}: {e}", scheme.name()))?;
    if !wallet.verify_signature(SELF_CHECK_PROBE, &probe_sig) {
        return Err(
            "Inconsistencia criptográfica: public_key no corresponde a secret_key (operación abortada para proteger el cambio)"
                .into(),
        );
    }

    let recipient_address = parse_hash512(&params.recipient)
        .map_err(|e| format!("Dirección de destino inválida: {e}"))?;
    if recipient_address.is_zero() {
        return Err("La dirección de destino no puede ser nula (0x00..00)".into());
    }

    let send_atomic: u128 = params
        .amount_allianz
        .trim()
        .parse()
        .map_err(|e| format!("Monto Allianz inválido: {e}"))?;
    let send_amount = Amount::from_allianz(send_atomic);
    if send_amount.is_zero() {
        return Err("El monto a enviar debe ser mayor que cero".into());
    }

    let fee_atomic: u128 = match params.fee_allianz {
        Some(ref f) => f
            .trim()
            .parse()
            .map_err(|e| format!("Comisión Allianz inválida: {e}"))?,
        None => 1_000_000_000_000_000, // 0.001 ROTS por defecto
    };
    let fee = Amount::from_allianz(fee_atomic);

    let mut available_utxos = Vec::with_capacity(params.utxos.len());
    let mut seen_outpoints = std::collections::HashSet::with_capacity(params.utxos.len());
    for u in &params.utxos {
        let tx_hash = parse_hash512(&u.tx_id)
            .map_err(|e| format!("TxID de UTXO inválido '{}': {e}", u.tx_id))?;
        let outpoint = OutPoint::new(tx_hash, u.index);
        let amt_val: u128 = u
            .amount_allianz
            .trim()
            .parse()
            .map_err(|e| format!("Monto de UTXO inválido: {e}"))?;
        // AUD9-B12: Omitir UTXOs de monto cero y deduplicar OutPoints repetidos para evitar TXs inválidas.
        if amt_val == 0 || !seen_outpoints.insert(outpoint) {
            continue;
        }
        available_utxos.push((outpoint, Amount::from_allianz(amt_val)));
    }

    let total_required = send_amount
        .checked_add(fee)
        .map_err(|e| format!("Desbordamiento aritmético al sumar monto y comisión: {e}"))?;

    let mut selected_inputs = Vec::new();
    let mut accumulated = Amount::ZERO;

    for (outpoint, amount) in &available_utxos {
        selected_inputs.push(*outpoint);
        accumulated = accumulated
            .checked_add(*amount)
            .map_err(|e| format!("Desbordamiento aritmético al acumular entradas: {e}"))?;

        if accumulated >= total_required {
            break;
        }
    }

    if accumulated < total_required {
        return Err(format!(
            "Saldo insuficiente en la billetera: requerido {} Allianz, disponible {} Allianz",
            total_required.as_allianz(),
            accumulated.as_allianz()
        ));
    }

    let change_amount = accumulated
        .checked_sub(total_required)
        .unwrap_or(Amount::ZERO);

    let mut outputs = Vec::new();
    outputs.push(TxOutput::new(send_amount, recipient_address));
    if !change_amount.is_zero() {
        outputs.push(TxOutput::new(change_amount, wallet.address()));
    }

    let pk_vec = wallet.public_key().to_vec();
    let mut inputs = Vec::with_capacity(selected_inputs.len());
    for outpoint in &selected_inputs {
        // Poblar public_key antes de calcular compute_sighash para coincidir con TxVerifier
        inputs.push(TxInput::new(*outpoint, Vec::new(), pk_vec.clone()));
    }

    let lock_time = BlockHeight::GENESIS;
    let version = 1u32;
    let shard_id = params.shard_id;

    for i in 0..inputs.len() {
        let sighash = rots_tx::compute_sighash_for_shard(
            version,
            &inputs,
            &outputs,
            lock_time.as_u64(),
            i,
            shard_id,
        )
        .map_err(|e| format!("Error calculando sighash para input {i}: {e}"))?;

        let signature = wallet
            .sign_message(sighash.as_bytes())
            .map_err(|e| format!("Error al firmar input {i}: {e}"))?;

        inputs[i].signature = signature;
    }

    let tx = Transaction::new(version, inputs, outputs, lock_time)
        .map_err(|e| format!("Transacción inválida estructuralmente: {e}"))?;

    let tx_id = tx.tx_id();
    let tx_bytes = StorageCodec::encode_transaction(&tx);
    let raw_hex = hex_encode(&tx_bytes);

    Ok(WasmSignTxResult {
        tx_id: tx_id.to_string(),
        raw_hex,
        inputs_count: tx.inputs.len(),
        outputs_count: tx.outputs.len(),
        total_amount: send_amount.as_allianz().to_string(),
        fee: fee.as_allianz().to_string(),
    })
}

fn generate_wallet_internal(scheme: PqcScheme) -> Result<WasmWalletInfo, String> {
    let (scheme_name, pk_bytes, mut sk_bytes) = match scheme {
        PqcScheme::Falcon1024 => {
            let kp = Falcon1024KeyPair::generate()
                .map_err(|e| format!("Error generando Falcon-1024: {e}"))?;
            (
                "Falcon-1024",
                kp.public_key().as_bytes().to_vec(),
                kp.secret_key().as_bytes().to_vec(),
            )
        }
        PqcScheme::Hybrid => {
            let kp = HybridKeyPair::generate()
                .map_err(|e| format!("Error generando par Híbrido: {e}"))?;
            (
                "Hybrid",
                kp.public_key().to_bytes(),
                kp.secret_key().to_zeroizing_bytes().to_vec(),
            )
        }
        PqcScheme::MlDsa87 => {
            let kp = MlDsa87KeyPair::generate()
                .map_err(|e| format!("Error generando ML-DSA-87: {e}"))?;
            (
                "ML-DSA-87",
                kp.public_key().as_bytes().to_vec(),
                kp.secret_key().as_bytes().to_vec(),
            )
        }
        PqcScheme::Xmss => {
            return Err("Poseidon2-XMSS stateful debe generarse desde rots-node / rots-wallet".into());
        }
    };

    let address = hash512(&pk_bytes);
    let info = WasmWalletInfo {
        scheme: scheme_name.into(),
        address: address.to_string(),
        public_key: hex_encode(&pk_bytes),
        secret_key: hex_encode(&sk_bytes),
    };
    sk_bytes.zeroize();
    Ok(info)
}

/// Genera un nuevo par de claves post-cuánticas directamente en el navegador.
/// Esquemas soportados: "mldsa87" (por defecto), "falcon1024", "hybrid".
#[cfg(feature = "bindgen")]
#[wasm_bindgen]
pub fn rots_wasm_generate_wallet(scheme_opt: Option<String>) -> Result<JsValue, JsValue> {
    let scheme = match scheme_opt.as_deref() {
        Some(s) => parse_pqc_scheme(s).map_err(|e| JsValue::from_str(&e))?,
        None => PqcScheme::MlDsa87,
    };

    let mut info = generate_wallet_internal(scheme).map_err(|e| JsValue::from_str(&e))?;
    let val = serde_wasm_bindgen::to_value(&info)
        .map_err(|e| JsValue::from_str(&format!("Error serializando billetera a JS: {}", e)));
    info.secret_key.zeroize();
    val
}

/// Deriva la dirección Hash512 a partir de la clave pública en hexadecimal.
#[cfg(feature = "bindgen")]
#[wasm_bindgen]
pub fn rots_wasm_get_address(public_key_hex: &str) -> Result<String, JsValue> {
    let pk_bytes = hex_decode(public_key_hex)
        .map_err(|e| JsValue::from_str(&format!("Clave pública hex inválida: {}", e)))?;
    let address = hash512(&pk_bytes);
    Ok(address.to_string())
}

/// Construye y firma una transacción UTXO binaria canónica con firmas post-cuánticas en WebAssembly.
/// Retorna un objeto JS con `tx_id` y `raw_hex` listo para ser emitido a la red (RPC o Gateway).
#[cfg(feature = "bindgen")]
#[wasm_bindgen]
pub fn rots_wasm_sign_transaction(params_json: &str) -> Result<JsValue, JsValue> {
    let params: WasmSignTxParams = serde_json::from_str(params_json)
        .map_err(|e| JsValue::from_str(&format!("Error al parsear parámetros JSON: {}", e)))?;

    let result = sign_tx_internal(params).map_err(|e| JsValue::from_str(&e))?;

    serde_wasm_bindgen::to_value(&result)
        .map_err(|e| JsValue::from_str(&format!("Error serializando resultado: {}", e)))
}

// ==============================================================================
// C-ABI EXPORTS (Para carga universal directa en navegadores sin dependencias)
// ==============================================================================

use std::alloc::{alloc, dealloc, Layout};

/// Asigna memoria en el heap de WebAssembly con cabecera `[canary: 8B][size: 8B]` alineada a 8 bytes.
#[no_mangle]
pub extern "C" fn rots_wasm_alloc(size: usize) -> *mut u8 {
    std::panic::catch_unwind(|| {
        if size == 0 || size > MAX_WASM_ALLOC_SIZE {
            return std::ptr::null_mut();
        }
        let Some(total_size) = size.checked_add(WASM_ALLOC_HEADER_SIZE) else {
            return std::ptr::null_mut();
        };
        let Some(canary) = wasm_alloc_canary() else {
            return std::ptr::null_mut();
        };
        let layout = match Layout::from_size_align(total_size, 8) {
            Ok(l) => l,
            Err(_) => return std::ptr::null_mut(),
        };
        unsafe {
            let ptr = alloc(layout);
            if ptr.is_null() {
                return std::ptr::null_mut();
            }
            std::ptr::write(ptr as *mut u64, canary);
            std::ptr::write(ptr.add(8) as *mut u64, size as u64);
            ptr.add(WASM_ALLOC_HEADER_SIZE)
        }
    })
    .unwrap_or(std::ptr::null_mut())
}

/// Libera memoria de forma segura verificando el canario mágico contra punteros inválidos
/// o double-free y poniendo a cero (zeroize) el payload antes de devolverlo al asignador.
///
/// # Safety
///
/// `ptr` debe ser nulo o haber sido retornado previamente por `rots_wasm_alloc`.
#[no_mangle]
pub unsafe extern "C" fn rots_wasm_free(ptr: *mut u8, _size: usize) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        let addr = ptr as usize;
        if addr < WASM_ALLOC_HEADER_SIZE || !addr.is_multiple_of(8) {
            return;
        }
        let orig_ptr = ptr.sub(WASM_ALLOC_HEADER_SIZE);
        let Some(expected_canary) = wasm_alloc_canary() else {
            return;
        };
        let canary = std::ptr::read_volatile(orig_ptr as *const u64);
        if canary != expected_canary {
            // Evitar corrupción de heap ante puntero inválido o double-free
            return;
        }
        let size = std::ptr::read_volatile(orig_ptr.add(8) as *const u64) as usize;
        if size == 0 || size > MAX_WASM_ALLOC_SIZE {
            return;
        }

        // Invalidar canario y borrar payload sensible en memoria lineal antes de liberar
        std::ptr::write_volatile(orig_ptr as *mut u64, 0u64);
        std::ptr::write_volatile(orig_ptr.add(8) as *mut u64, 0u64);
        let payload_slice = std::slice::from_raw_parts_mut(ptr, size);
        payload_slice.zeroize();

        if let Some(total_size) = size.checked_add(WASM_ALLOC_HEADER_SIZE) {
            if let Ok(layout) = Layout::from_size_align(total_size, 8) {
                dealloc(orig_ptr, layout);
            }
        }
    }));
}

fn wrap_result_bytes(json_str: &str) -> *mut u8 {
    let bytes = json_str.as_bytes();
    let Some(total_len) = bytes.len().checked_add(4) else {
        return std::ptr::null_mut();
    };
    let ptr = rots_wasm_alloc(total_len);
    if ptr.is_null() {
        return std::ptr::null_mut();
    }
    unsafe {
        let len_bytes = (bytes.len() as u32).to_le_bytes();
        std::ptr::copy_nonoverlapping(len_bytes.as_ptr(), ptr, 4);
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.add(4), bytes.len());
    }
    ptr
}

#[no_mangle]
pub extern "C" fn rots_c_generate_wallet(scheme_id: u32) -> *mut u8 {
    std::panic::catch_unwind(|| {
        let scheme = match scheme_id {
            0 => PqcScheme::MlDsa87,
            1 => PqcScheme::Falcon1024,
            2 => PqcScheme::Hybrid,
            other => return c_error_json(&format!("Identificador de esquema PQC desconocido: {other}")),
        };

        let mut info = match generate_wallet_internal(scheme) {
            Ok(i) => i,
            Err(e) => return c_error_json(&e),
        };

        let res = match serde_json::to_string(&info) {
            Ok(mut json) => {
                let ptr = wrap_result_bytes(&json);
                json.zeroize();
                ptr
            }
            Err(e) => c_error_json(&e.to_string()),
        };
        info.secret_key.zeroize();
        res
    })
    .unwrap_or_else(|_| c_error_json("Error interno inesperado en rots_c_generate_wallet"))
}

/// Deriva la dirección Hash512 canónica a partir de los bytes crudos de la clave pública en el ABI de C.
///
/// # Safety
///
/// `pk_ptr` debe apuntar a una secuencia válida de `pk_len` bytes legibles durante esta llamada.
#[no_mangle]
pub unsafe extern "C" fn rots_c_get_address(pk_ptr: *const u8, pk_len: usize) -> *mut u8 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if pk_ptr.is_null() || pk_len == 0 || pk_len > MAX_WASM_ALLOC_SIZE {
            return c_error_json("Buffer de clave pública nulo, vacío o excede tamaño máximo permitido");
        }
        let pk_bytes = std::slice::from_raw_parts(pk_ptr, pk_len);
        let address = hash512(pk_bytes).to_string();
        let payload = serde_json::json!({ "address": address });
        match serde_json::to_string(&payload) {
            Ok(json_res) => wrap_result_bytes(&json_res),
            Err(e) => c_error_json(&e.to_string()),
        }
    }))
    .unwrap_or_else(|_| c_error_json("Error interno inesperado en rots_c_get_address"))
}

/// Construye y firma una transacción UTXO desde un buffer JSON en el ABI de C.
///
/// # Safety
///
/// `ptr` debe apuntar a una secuencia válida de `len` bytes legibles durante esta llamada.
#[no_mangle]
pub unsafe extern "C" fn rots_c_sign_tx(ptr: *const u8, len: usize) -> *mut u8 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if ptr.is_null() || len == 0 || len > MAX_WASM_ALLOC_SIZE {
            return c_error_json("Buffer nulo, vacío o excede tamaño máximo permitido");
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let s = match std::str::from_utf8(slice) {
            Ok(v) => v,
            Err(e) => return c_error_json(&format!("UTF-8 inválido: {e}")),
        };

        let params: WasmSignTxParams = match serde_json::from_str(s) {
            Ok(p) => p,
            Err(e) => return c_error_json(&format!("JSON inválido: {e}")),
        };

        let result = match sign_tx_internal(params) {
            Ok(r) => r,
            Err(e) => return c_error_json(&e),
        };

        match serde_json::to_string(&result) {
            Ok(json_res) => wrap_result_bytes(&json_res),
            Err(e) => c_error_json(&e.to_string()),
        }
    }))
    .unwrap_or_else(|_| c_error_json("Error interno inesperado en rots_c_sign_tx"))
}

#[derive(Serialize, Deserialize)]
pub struct WasmStealthWalletInfo {
    pub kem_public_key: String,
    pub kem_secret_key: String,
    pub spend_public_key: String,
    pub spend_secret_key: String,
}

impl Drop for WasmStealthWalletInfo {
    fn drop(&mut self) {
        self.kem_secret_key.zeroize();
        self.spend_secret_key.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
pub struct WasmCreateStealthOutputParams {
    pub recipient_kem_pk: String,
    pub recipient_spend_pk: String,
    pub amount_allianz: String,
    pub output_index: u32,
}

#[derive(Serialize, Deserialize)]
pub struct WasmStealthOutputResult {
    pub kem_ciphertext_hex: String,
    pub pqc_commitment_hex: String,
    pub encrypted_payload_hex: String,
    pub one_time_key_hex: String,
    pub pedersen_commitment_hex: String,
    pub range_proof_hex: String,
}

#[derive(Serialize, Deserialize)]
pub struct WasmScanStealthOutputParams {
    pub kem_secret_key: String,
    pub spend_public_key: String,
    pub spend_secret_key: Option<String>,
    pub kem_ciphertext_hex: String,
    pub pqc_commitment_hex: String,
    pub encrypted_payload_hex: String,
    pub one_time_key_hex: String,
    pub pedersen_commitment_hex: Option<String>,
    pub output_index: u32,
}

impl Drop for WasmScanStealthOutputParams {
    fn drop(&mut self) {
        self.kem_secret_key.zeroize();
        if let Some(ref mut sk) = self.spend_secret_key {
            sk.zeroize();
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct WasmScanStealthOutputResult {
    pub matched: bool,
    pub amount_allianz: Option<String>,
    pub rho_hex: Option<String>,
    pub key_tag_hex: Option<String>,
    pub one_time_key_hex: Option<String>,
    pub nullifier_hex: Option<String>,
}

impl Drop for WasmScanStealthOutputResult {
    fn drop(&mut self) {
        if let Some(ref mut r) = self.rho_hex {
            r.zeroize();
        }
        if let Some(ref mut k) = self.key_tag_hex {
            k.zeroize();
        }
    }
}

#[cfg(any(feature = "bindgen", test))]
fn create_stealth_output_internal(
    p: WasmCreateStealthOutputParams,
) -> Result<WasmStealthOutputResult, String> {
    let kem_pk = hex_decode(&p.recipient_kem_pk)
        .map_err(|e| format!("Clave KEM pública hex inválida: {e}"))?;
    let spend_pk = hex_decode(&p.recipient_spend_pk)
        .map_err(|e| format!("Clave Spend pública hex inválida: {e}"))?;

    let amount_atomic = p
        .amount_allianz
        .trim()
        .parse::<u128>()
        .map_err(|e| format!("Monto inválido: {e}"))?;

    let mut enc_result = rots_crypto_pqc::kem::encaps_stealth(&kem_pk)
        .map_err(|e| format!("Fallo en encaps_stealth: {e}"))?;

    let one_time_key = rots_crypto_pqc::kem::derive_stealth_one_time_key(
        &enc_result.shared_secret,
        &spend_pk,
        p.output_index,
    );
    let mut rho =
        rots_crypto_pqc::kem::derive_stealth_rho(&enc_result.shared_secret, p.output_index);

    let commitment =
        rots_crypto_pqc::kem::compute_pqc_commitment(amount_atomic, &one_time_key, &rho);
    let mut cipher_key = rots_crypto_pqc::kem::derive_stealth_amount_cipher_key(
        &enc_result.shared_secret,
        p.output_index,
    );
    enc_result.shared_secret.zeroize();

    let payload = rots_crypto_pqc::kem::encrypt_stealth_payload(
        &cipher_key,
        amount_atomic,
        &rho,
        p.output_index,
    );
    cipher_key.zeroize();

    // Vinculación dual completa para consenso: compromiso Poseidon2-Goldilocks + RangeProof STARK 128-bit
    let r_scalar = Scalar::from_bytes_mod_order(*rho);
    let pedersen_comm = PedersenCommitment::commit(amount_atomic, &r_scalar);
    let mut rng = rand_core::OsRng;
    let range_proof_res = RangeProof::prove_u128(amount_atomic, &r_scalar, &mut rng);
    rho.zeroize();
    let range_proof = range_proof_res.map_err(|e| format!("Fallo en RangeProof STARK: {e}"))?;

    Ok(WasmStealthOutputResult {
        kem_ciphertext_hex: hex_encode(&enc_result.ciphertext),
        pqc_commitment_hex: hex_encode(commitment.as_bytes()),
        encrypted_payload_hex: hex_encode(&payload),
        one_time_key_hex: hex_encode(one_time_key.as_bytes()),
        pedersen_commitment_hex: hex_encode(&pedersen_comm.to_bytes()),
        range_proof_hex: hex_encode(&range_proof.to_bytes()),
    })
}

#[cfg(any(feature = "bindgen", test))]
fn scan_stealth_output_internal(
    p: WasmScanStealthOutputParams,
) -> Result<WasmScanStealthOutputResult, String> {
    let kem_sk = zeroize::Zeroizing::new(
        hex_decode(&p.kem_secret_key)
            .map_err(|e| format!("Clave KEM privada hex inválida: {e}"))?,
    );
    let spend_pk = hex_decode(&p.spend_public_key)
        .map_err(|e| format!("Clave Spend pública hex inválida: {e}"))?;
    let kem_ct = hex_decode(&p.kem_ciphertext_hex)
        .map_err(|e| format!("Ciphertext KEM hex inválido: {e}"))?;
    let expected_comm_bytes = hex_decode(&p.pqc_commitment_hex)
        .map_err(|e| format!("Compromiso PQC hex inválido: {e}"))?;
    let expected_comm = Hash512::try_from_slice(&expected_comm_bytes)
        .map_err(|e| format!("Compromiso PQC inválido: {e}"))?;
    let payload_vec = hex_decode(&p.encrypted_payload_hex)
        .map_err(|e| format!("Payload cifrado hex inválido: {e}"))?;
    let payload: [u8; rots_crypto_pqc::kem::ENCRYPTED_PAYLOAD_SIZE] = payload_vec
        .try_into()
        .map_err(|_| "Longitud de payload cifrado inválida".to_string())?;
    let expected_otk_bytes = hex_decode(&p.one_time_key_hex)
        .map_err(|e| format!("one_time_key hex inválido: {e}"))?;
    let expected_otk = Hash512::try_from_slice(&expected_otk_bytes)
        .map_err(|e| format!("one_time_key inválido: {e}"))?;

    let no_match = || WasmScanStealthOutputResult {
        matched: false,
        amount_allianz: None,
        rho_hex: None,
        key_tag_hex: None,
        one_time_key_hex: None,
        nullifier_hex: None,
    };

    let decaps_res = rots_crypto_pqc::kem::decaps_stealth(&kem_sk, &kem_ct);
    drop(kem_sk);
    let mut shared_secret = match decaps_res {
        Ok(s) => s,
        Err(_) => return Ok(no_match()),
    };

    let mut cipher_key =
        rots_crypto_pqc::kem::derive_stealth_amount_cipher_key(&shared_secret, p.output_index);
    let dec_res =
        rots_crypto_pqc::kem::decrypt_stealth_payload(&cipher_key, &payload, p.output_index);
    cipher_key.zeroize();

    let (amount_atomic, rho) = match dec_res {
        Ok(v) => v,
        Err(_) => {
            shared_secret.zeroize();
            return Ok(no_match());
        }
    };

    let key_tag = zeroize::Zeroizing::new(
        rots_crypto_pqc::kem::derive_stealth_key_tag(&shared_secret, p.output_index),
    );
    shared_secret.zeroize();

    let one_time_key = rots_crypto_pqc::kem::derive_stealth_one_time_key_from_tag(
        &key_tag,
        &spend_pk,
        p.output_index,
    );

    if one_time_key != expected_otk {
        return Ok(no_match());
    }

    let reconstructed_comm =
        rots_crypto_pqc::kem::compute_pqc_commitment(amount_atomic, &one_time_key, &rho);
    if reconstructed_comm != expected_comm {
        return Ok(no_match());
    }

    if let Some(ref ped_hex) = p.pedersen_commitment_hex {
        let ped_bytes = hex_decode(ped_hex)
            .map_err(|e| format!("Compromiso Pedersen hex inválido: {e}"))?;
        let ped_arr: [u8; 64] = ped_bytes
            .try_into()
            .map_err(|_| "Longitud de compromiso Pedersen inválida (se esperan 64 bytes)".to_string())?;
        let expected_ped = PedersenCommitment::commit(amount_atomic, &Scalar::from_bytes_mod_order(*rho));
        if expected_ped.to_bytes() != ped_arr {
            return Ok(no_match());
        }
    }

    let nullifier_hex = if let Some(ref sk_hex) = p.spend_secret_key {
        let mut spend_sk = hex_decode(sk_hex)
            .map_err(|e| format!("Clave Spend privada hex inválida: {e}"))?;
        let nf = PqcNullifier::compute(&spend_sk, &expected_comm, &rho);
        spend_sk.zeroize();
        Some(hex_encode(nf.0.as_bytes()))
    } else {
        None
    };

    let res = WasmScanStealthOutputResult {
        matched: true,
        amount_allianz: Some(amount_atomic.to_string()),
        rho_hex: Some(hex_encode(&*rho)),
        key_tag_hex: Some(hex_encode(&*key_tag)),
        one_time_key_hex: Some(hex_encode(one_time_key.as_bytes())),
        nullifier_hex,
    };
    Ok(res)
}

/// Genera una billetera stealth post-cuántica (ML-KEM-1024 + ML-DSA-87) directamente en Wasm.
#[cfg(feature = "bindgen")]
#[wasm_bindgen]
pub fn rots_wasm_generate_stealth_wallet() -> Result<JsValue, JsValue> {
    let wallet = rots_wallet::PqcStealthWallet::generate()
        .map_err(|e| JsValue::from_str(&format!("Error generando PqcStealthWallet: {}", e)))?;

    let mut kem_sk = wallet.kem_keypair().secret_key_bytes();
    let mut info = WasmStealthWalletInfo {
        kem_public_key: hex_encode(&wallet.kem_keypair().public_key_bytes()),
        kem_secret_key: hex_encode(&kem_sk),
        spend_public_key: hex_encode(wallet.spend_keypair().public_key().as_bytes()),
        spend_secret_key: hex_encode(wallet.spend_keypair().secret_key().as_bytes()),
    };
    kem_sk.zeroize();

    let val = serde_wasm_bindgen::to_value(&info)
        .map_err(|e| JsValue::from_str(&format!("Error serializando WasmStealthWalletInfo: {}", e)));
    info.kem_secret_key.zeroize();
    info.spend_secret_key.zeroize();
    val
}

/// Crea una salida confidencial post-cuántica completa (con compromiso Poseidon2 + RangeProof STARK 128-bit)
/// para un receptor stealth a partir de parámetros JS.
#[cfg(feature = "bindgen")]
#[wasm_bindgen]
pub fn rots_wasm_create_stealth_output(params: JsValue) -> Result<JsValue, JsValue> {
    let p: WasmCreateStealthOutputParams = serde_wasm_bindgen::from_value(params)
        .map_err(|e| JsValue::from_str(&format!("Parámetros inválidos para salida stealth: {}", e)))?;

    let result = create_stealth_output_internal(p).map_err(|e| JsValue::from_str(&e))?;

    serde_wasm_bindgen::to_value(&result)
        .map_err(|e| JsValue::from_str(&format!("Error serializando WasmStealthOutputResult: {}", e)))
}

/// Escanea y descifra una salida confidencial post-cuántica utilizando la clave privada KEM del receptor.
#[cfg(feature = "bindgen")]
#[wasm_bindgen]
pub fn rots_wasm_scan_stealth_output(params: JsValue) -> Result<JsValue, JsValue> {
    let p: WasmScanStealthOutputParams = serde_wasm_bindgen::from_value(params)
        .map_err(|e| JsValue::from_str(&format!("Parámetros inválidos para escaneo stealth: {}", e)))?;

    let mut result = scan_stealth_output_internal(p).map_err(|e| JsValue::from_str(&e))?;

    let val = serde_wasm_bindgen::to_value(&result)
        .map_err(|e| JsValue::from_str(&format!("Error serializando WasmScanStealthOutputResult: {}", e)));
    if let Some(ref mut s) = result.rho_hex {
        s.zeroize();
    }
    if let Some(ref mut s) = result.key_tag_hex {
        s.zeroize();
    }
    val
}

#[cfg_attr(feature = "bindgen", wasm_bindgen)]
pub fn rots_wasm_generate_mnemonic() -> String {
    let mut rng = rand_core::OsRng;
    rots_wallet::MnemonicPhrase::generate(&mut rng).as_phrase()
}

fn restore_wallet_from_mnemonic_internal(
    scheme_str: &str,
    phrase: &str,
) -> Result<WasmWalletInfo, String> {
    let mnemonic = rots_wallet::MnemonicPhrase::from_phrase(phrase)
        .map_err(|e| e.to_string())?;
    let scheme = parse_pqc_scheme(scheme_str)?;

    // AUD5-M06: Derivación endurecida obligatoria con Argon2id (64 MiB, 3 iteraciones) en paridad 100 % con `rots-wallet`.
    let seed = zeroize::Zeroizing::new(
        mnemonic
            .to_seed_hardened("")
            .map_err(|e| format!("Error derivando semilla endurecida Argon2id: {e}"))?,
    );
    let derived = match scheme {
        PqcScheme::MlDsa87 => {
            let kp = MlDsa87KeyPair::generate_from_seed(&*seed)
                .map_err(|e| format!("Error restaurando ML-DSA-87: {e}"))?;
            (
                kp.public_key().as_bytes().to_vec(),
                kp.secret_key().as_bytes().to_vec(),
            )
        }
        PqcScheme::Falcon1024 => {
            let kp = Falcon1024KeyPair::generate_from_seed(&*seed)
                .map_err(|e| format!("Error restaurando Falcon-1024: {e}"))?;
            (
                kp.public_key().as_bytes().to_vec(),
                kp.secret_key().as_bytes().to_vec(),
            )
        }
        PqcScheme::Hybrid => {
            let kp = HybridKeyPair::generate_from_seed(&*seed)
                .map_err(|e| format!("Error restaurando par Híbrido: {e}"))?;
            (kp.public_key().to_bytes(), kp.secret_key().to_zeroizing_bytes().to_vec())
        }
        PqcScheme::Xmss => {
            return Err("Poseidon2-XMSS stateful debe restaurarse desde rots-node / rots-wallet".into());
        }
    };
    drop(seed);

    let (pk_bytes, mut sk_bytes) = derived;
    let address = hash512(&pk_bytes);
    let info = WasmWalletInfo {
        scheme: scheme.name().to_string(),
        address: address.to_string(),
        public_key: hex_encode(&pk_bytes),
        secret_key: hex_encode(&sk_bytes),
    };
    sk_bytes.zeroize();
    Ok(info)
}

#[cfg_attr(feature = "bindgen", wasm_bindgen)]
pub fn rots_wasm_restore_wallet_from_mnemonic(scheme_str: &str, phrase: &str) -> String {
    match restore_wallet_from_mnemonic_internal(scheme_str, phrase) {
        Ok(mut info) => {
            let out = serde_json::to_string(&info)
                .unwrap_or_else(|_| error_json_string("Error JSON"));
            info.secret_key.zeroize();
            out
        }
        Err(e) => error_json_string(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wasm_alloc_and_free_c_abi_safety() {
        let size = 1024;
        let ptr = rots_wasm_alloc(size);
        assert!(!ptr.is_null());

        unsafe {
            for i in 0..size {
                *ptr.add(i) = (i % 256) as u8;
            }
            for i in 0..size {
                assert_eq!(*ptr.add(i), (i % 256) as u8);
            }
            rots_wasm_free(ptr, size);
        }
    }

    #[test]
    fn test_wasm_alloc_canary_rejects_unaligned_and_invalid_pointers() {
        // Puntero nulo o mal alineado no debe provocar UB ni panic
        unsafe {
            rots_wasm_free(std::ptr::null_mut(), 0);
            rots_wasm_free(1usize as *mut u8, 8);
        }
        // Buffer en stack sin canario válido debe ser ignorado por rots_wasm_free
        let mut fake = [0u64; 8];
        unsafe {
            let fake_payload = (fake.as_mut_ptr() as *mut u8).add(WASM_ALLOC_HEADER_SIZE);
            rots_wasm_free(fake_payload, 32);
        }
        // Solicitud por encima del máximo debe retornar null
        assert!(rots_wasm_alloc(MAX_WASM_ALLOC_SIZE + 1).is_null());
    }

    #[test]
    fn test_aud17_m05_wasm_alloc_canary_is_nonzero_and_stable() {
        let c1 = wasm_alloc_canary().expect("el canario debe inicializarse con entropía válida");
        let c2 = wasm_alloc_canary().expect("el canario memorizado debe seguir disponible");
        assert_ne!(c1, 0);
        assert_eq!(c1, c2);
        assert_ne!(c1, 0x524F_5453_5741_534D);
    }

    #[test]
    fn test_wrap_result_bytes_and_free() {
        let msg = "{\"status\":\"ok\",\"balance\":1000}";
        let ptr = wrap_result_bytes(msg);
        assert!(!ptr.is_null());

        unsafe {
            let mut len_bytes = [0u8; 4];
            std::ptr::copy_nonoverlapping(ptr, len_bytes.as_mut_ptr(), 4);
            let len = u32::from_le_bytes(len_bytes) as usize;
            assert_eq!(len, msg.len());

            let mut text_bytes = vec![0u8; len];
            std::ptr::copy_nonoverlapping(ptr.add(4), text_bytes.as_mut_ptr(), len);
            assert_eq!(String::from_utf8(text_bytes).unwrap(), msg);

            rots_wasm_free(ptr, 0);
        }
    }

    #[test]
    fn test_unknown_scheme_rejected_explicitly() {
        assert!(parse_pqc_scheme("rsa2048").is_err());
        assert!(parse_pqc_scheme("ed25519").is_err());
        assert_eq!(parse_pqc_scheme("mldsa87").unwrap(), PqcScheme::MlDsa87);
        assert_eq!(parse_pqc_scheme("falcon1024").unwrap(), PqcScheme::Falcon1024);
        assert_eq!(parse_pqc_scheme("hybrid").unwrap(), PqcScheme::Hybrid);
    }

    #[test]
    fn test_restore_wallet_from_mnemonic_deterministic_and_no_argon2_overhead() {
        let phrase = rots_wasm_generate_mnemonic();
        let w1 = restore_wallet_from_mnemonic_internal("mldsa87", &phrase).unwrap();
        let w2 = restore_wallet_from_mnemonic_internal("mldsa87", &phrase).unwrap();
        assert_eq!(w1.address, w2.address);
        assert_eq!(w1.public_key, w2.public_key);
        assert_eq!(w1.secret_key, w2.secret_key);

        // Esquema desconocido produce JSON de error correctamente escapado
        let err_json = rots_wasm_restore_wallet_from_mnemonic("invalid_scheme", &phrase);
        let parsed: serde_json::Value = serde_json::from_str(&err_json).unwrap();
        assert!(parsed.get("error").is_some());
    }

    #[test]
    fn test_wasm_stealth_create_and_scan_roundtrip_with_stark_range_proof() {
        let bob = rots_wallet::PqcStealthWallet::generate().unwrap();
        let alice = rots_wallet::PqcStealthWallet::generate().unwrap();

        let created = create_stealth_output_internal(WasmCreateStealthOutputParams {
            recipient_kem_pk: hex_encode(&bob.kem_keypair().public_key_bytes()),
            recipient_spend_pk: hex_encode(bob.spend_keypair().public_key().as_bytes()),
            amount_allianz: "750000000000000".into(),
            output_index: 2,
        })
        .expect("Creación stealth con RangeProof STARK");

        // Verificar que la prueba de rango STARK generada pasa verificación criptográfica real
        let ped_bytes = hex_decode(&created.pedersen_commitment_hex).unwrap();
        let ped = PedersenCommitment::from_bytes(&ped_bytes).unwrap();
        let rp_bytes = hex_decode(&created.range_proof_hex).unwrap();
        let rp = RangeProof::from_bytes(&rp_bytes).unwrap();
        rp.verify(&ped)
            .expect("RangeProof STARK generado por WASM debe ser válido");

        // Bob escanea exitosamente y obtiene monto, rho, key_tag y nullifier
        let bob_scan = scan_stealth_output_internal(WasmScanStealthOutputParams {
            kem_secret_key: hex_encode(&*bob.kem_keypair().secret_key_bytes()),
            spend_public_key: hex_encode(bob.spend_keypair().public_key().as_bytes()),
            spend_secret_key: Some(hex_encode(bob.spend_keypair().secret_key().as_bytes())),
            kem_ciphertext_hex: created.kem_ciphertext_hex.clone(),
            pqc_commitment_hex: created.pqc_commitment_hex.clone(),
            encrypted_payload_hex: created.encrypted_payload_hex.clone(),
            one_time_key_hex: created.one_time_key_hex.clone(),
            pedersen_commitment_hex: Some(created.pedersen_commitment_hex.clone()),
            output_index: 2,
        })
        .unwrap();
        assert!(bob_scan.matched);
        assert_eq!(bob_scan.amount_allianz.as_deref(), Some("750000000000000"));
        assert!(bob_scan.nullifier_hex.is_some());

        // Alice no debe poder descifrar ni hacer match
        let alice_scan = scan_stealth_output_internal(WasmScanStealthOutputParams {
            kem_secret_key: hex_encode(&*alice.kem_keypair().secret_key_bytes()),
            spend_public_key: hex_encode(alice.spend_keypair().public_key().as_bytes()),
            spend_secret_key: None,
            kem_ciphertext_hex: created.kem_ciphertext_hex,
            pqc_commitment_hex: created.pqc_commitment_hex,
            encrypted_payload_hex: created.encrypted_payload_hex,
            one_time_key_hex: created.one_time_key_hex,
            pedersen_commitment_hex: Some(created.pedersen_commitment_hex),
            output_index: 2,
        })
        .unwrap();
        assert!(!alice_scan.matched);
    }

    #[test]
    fn test_aud9_b12_sign_tx_deduplicates_outpoints_and_skips_zero_utxos() {
        let kp = Falcon1024KeyPair::generate().unwrap();
        let tx_hex = hash512(b"utxo_tx_b12").to_hex();
        let dest_hex = hash512(b"dest_b12").to_hex();
        // Mismo OutPoint duplicado (cada uno de 5 ROTS) + UTXO de monto 0:
        // Si no se deduplicara, sumaría 10 ROTS y aprobaría un envío de 8 ROTS; deduplicado solo tiene 5 ROTS -> Err.
        let params = WasmSignTxParams {
            secret_key: hex_encode(kp.secret_key().as_bytes()),
            public_key: hex_encode(kp.public_key().as_bytes()),
            scheme: Some("falcon".to_string()),
            recipient: dest_hex,
            amount_allianz: "8000000000000000000".to_string(),
            fee_allianz: Some("1000000000000000".to_string()),
            shard_id: 0,
            utxos: vec![
                WasmUtxoInput {
                    tx_id: tx_hex.clone(),
                    index: 0,
                    amount_allianz: "5000000000000000000".to_string(),
                },
                WasmUtxoInput {
                    tx_id: tx_hex.clone(),
                    index: 0,
                    amount_allianz: "5000000000000000000".to_string(),
                },
                WasmUtxoInput {
                    tx_id: hash512(b"zero_utxo_b12").to_hex(),
                    index: 1,
                    amount_allianz: "0".to_string(),
                },
            ],
        };
        match sign_tx_internal(params) {
            Err(err) => assert!(err.contains("Saldo insuficiente"), "Error inesperado: {err}"),
            Ok(_) => panic!("AUD9-B12: OutPoints duplicados no deben sumarse dos veces"),
        }
    }

    #[test]
    fn test_aud10_a07_c_get_address_matches_generated_wallet() {
        let info = generate_wallet_internal(PqcScheme::MlDsa87).expect("wallet ML-DSA-87");
        let pk_bytes = hex_decode(&info.public_key).expect("pk hex válido");

        let read_and_free = |ptr: *mut u8| -> serde_json::Value {
            assert!(!ptr.is_null());
            unsafe {
                let mut len_bytes = [0u8; 4];
                std::ptr::copy_nonoverlapping(ptr, len_bytes.as_mut_ptr(), 4);
                let len = u32::from_le_bytes(len_bytes) as usize;
                let mut buf = vec![0u8; len];
                std::ptr::copy_nonoverlapping(ptr.add(4), buf.as_mut_ptr(), len);
                rots_wasm_free(ptr, len + 4);
                serde_json::from_slice(&buf).expect("JSON válido")
            }
        };

        let ok_json = unsafe { read_and_free(rots_c_get_address(pk_bytes.as_ptr(), pk_bytes.len())) };
        assert_eq!(ok_json["address"].as_str(), Some(info.address.as_str()));

        let err_null = unsafe { read_and_free(rots_c_get_address(std::ptr::null(), 32)) };
        assert!(err_null.get("error").is_some());

        let err_empty = unsafe { read_and_free(rots_c_get_address(pk_bytes.as_ptr(), 0)) };
        assert!(err_empty.get("error").is_some());
    }
}
