//! Non-custodial WebAssembly wallet core for QuantaCore (`QCR`).
//!
//! All private keys, BIP-39 24-word mnemonics, Argon2id + ChaCha20-Poly1305 encryption,
//! and post-quantum transaction signing (`ML-DSA-65` FIPS 204 / `SLH-DSA-SHAKE-128f` FIPS 205)
//! execute **100% client-side** inside the user's phone/desktop browser.
//! Private keys NEVER leave the device.

use argon2::{Algorithm, Argon2, Params, Version};
use bech32::{Bech32m, Hrp};
use bip39::{Language, Mnemonic};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use fips204::ml_dsa_65;
use fips204::traits::{
    KeyGen as Fips204KeyGen, SerDes as Fips204SerDes, Signer as Fips204Signer,
};
use fips205::slh_dsa_shake_128f;
use fips205::traits::{
    KeyGen as Fips205KeyGen, SerDes as Fips205SerDes, Signer as Fips205Signer,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

const ADDRESS_HRP: &str = "qcr";
const SIG_CONTEXT: &[u8] = b"QuantaCore-QCR-v1";
const TX_VERSION: u16 = 1;
const WALLET_FORMAT_VERSION: u16 = 1;
const QUANTA_PER_QCR: u64 = 100_000_000;
const MAX_TX_BYTES: usize = 2 * 1024 * 1024;
const MIN_RELAY_FEE: u64 = 1_000;

// Mobile-browser-friendly Argon2id parameters (decrypt still supports desktop 64 MiB keystores).
const MOBILE_KDF_MEM_KIB: u32 = 8_192; // 8 MiB
const MOBILE_KDF_TIME_COST: u32 = 2;
const MOBILE_KDF_LANES: u32 = 1;

const ALGO_ML_DSA_65: u8 = 0x01;
const ALGO_SLH_DSA_SHAKE_128F: u8 = 0x02;

fn domain_hash(domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&(domain.len() as u32).to_le_bytes());
    hasher.update(domain.as_bytes());
    for part in parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

fn algo_name(algo_id: u8) -> &'static str {
    match algo_id {
        ALGO_ML_DSA_65 => "ML-DSA-65 (FIPS 204)",
        ALGO_SLH_DSA_SHAKE_128F => "SLH-DSA-SHAKE-128f (FIPS 205)",
        _ => "unknown",
    }
}

fn encode_address(algo_id: u8, pubkey_hash: &[u8; 20]) -> String {
    let mut payload = [0u8; 21];
    payload[0] = algo_id;
    payload[1..21].copy_from_slice(pubkey_hash);
    let hrp = Hrp::parse(ADDRESS_HRP).expect("valid static HRP");
    bech32::encode::<Bech32m>(hrp, &payload).expect("valid bech32m")
}

fn decode_address(s: &str) -> Result<(u8, [u8; 20]), String> {
    let (hrp, data) = bech32::decode(s.trim()).map_err(|e| format!("invalid address: {e}"))?;
    if hrp.as_str() != ADDRESS_HRP {
        return Err(format!("expected prefix '{ADDRESS_HRP}', got '{}'", hrp.as_str()));
    }
    if data.len() != 21 {
        return Err("invalid address payload length".to_string());
    }
    let algo_id = data[0];
    if algo_id != ALGO_ML_DSA_65 && algo_id != ALGO_SLH_DSA_SHAKE_128F {
        return Err(format!("unsupported address algo_id 0x{algo_id:02x}"));
    }
    let mut hash = [0u8; 20];
    hash.copy_from_slice(&data[1..21]);
    Ok((algo_id, hash))
}

fn address_from_pubkey(algo_id: u8, pubkey: &[u8]) -> Result<(String, [u8; 20]), String> {
    let expected = match algo_id {
        ALGO_ML_DSA_65 => ml_dsa_65::PK_LEN,
        ALGO_SLH_DSA_SHAKE_128F => slh_dsa_shake_128f::PK_LEN,
        _ => return Err(format!("unsupported algo_id 0x{algo_id:02x}")),
    };
    if pubkey.len() != expected {
        return Err("invalid public key length".to_string());
    }
    let digest = domain_hash("QCR-ADDR-v1", &[&[algo_id], pubkey]);
    let mut pkh = [0u8; 20];
    pkh.copy_from_slice(&digest[..20]);
    Ok((encode_address(algo_id, &pkh), pkh))
}

fn format_qcr(quanta: u64) -> String {
    let whole = quanta / QUANTA_PER_QCR;
    let frac = quanta % QUANTA_PER_QCR;
    format!("{whole}.{frac:08}")
}

fn parse_qcr(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("amount cannot be empty".to_string());
    }
    let (whole_s, frac_s) = match t.split_once('.') {
        Some((w, f)) => (w, f),
        None => (t, ""),
    };
    if frac_s.len() > 8 {
        return Err("at most 8 decimal places allowed".to_string());
    }
    let whole: u64 = if whole_s.is_empty() {
        0
    } else {
        whole_s.parse().map_err(|_| "invalid amount".to_string())?
    };
    let frac: u64 = if frac_s.is_empty() {
        0
    } else {
        let padded = format!("{frac_s:0<8}");
        padded.parse().map_err(|_| "invalid fractional amount".to_string())?
    };
    whole
        .checked_mul(QUANTA_PER_QCR)
        .and_then(|w| w.checked_add(frac))
        .ok_or_else(|| "amount overflow".to_string())
}

fn keypair_from_seed(algo_id: u8, seed: &[u8; 64]) -> Result<(Vec<u8>, Vec<u8>), String> {
    match algo_id {
        ALGO_ML_DSA_65 => {
            let mut xi = domain_hash("QCR-MLDSA65-SEED-v1", &[seed]);
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
            xi.zeroize();
            Ok((pk.into_bytes().to_vec(), sk.into_bytes().to_vec()))
        }
        ALGO_SLH_DSA_SHAKE_128F => {
            let mut s1 = domain_hash("QCR-SLHDSA-SEED1-v1", &[seed]);
            let mut s2 = domain_hash("QCR-SLHDSA-SEED2-v1", &[seed]);
            let mut sk_seed = [0u8; 16];
            let mut sk_prf = [0u8; 16];
            let mut pk_seed = [0u8; 16];
            sk_seed.copy_from_slice(&s1[0..16]);
            sk_prf.copy_from_slice(&s1[16..32]);
            pk_seed.copy_from_slice(&s2[0..16]);
            s1.zeroize();
            s2.zeroize();
            let (pk, sk) = slh_dsa_shake_128f::KG::keygen_with_seeds(&sk_seed, &sk_prf, &pk_seed);
            sk_seed.zeroize();
            sk_prf.zeroize();
            pk_seed.zeroize();
            Ok((pk.into_bytes().to_vec(), sk.into_bytes().to_vec()))
        }
        _ => Err(format!("unsupported algo_id 0x{algo_id:02x}")),
    }
}

fn sign_digest(algo_id: u8, sk_bytes: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    match algo_id {
        ALGO_ML_DSA_65 => {
            let arr: [u8; ml_dsa_65::SK_LEN] = sk_bytes
                .try_into()
                .map_err(|_| "invalid ML-DSA-65 secret key length".to_string())?;
            let sk = ml_dsa_65::PrivateKey::try_from_bytes(arr)
                .map_err(|_| "invalid ML-DSA-65 secret key".to_string())?;
            let sig = sk
                .try_sign(msg, SIG_CONTEXT)
                .map_err(|_| "ML-DSA-65 signing failed".to_string())?;
            Ok(sig.to_vec())
        }
        ALGO_SLH_DSA_SHAKE_128F => {
            let arr: [u8; slh_dsa_shake_128f::SK_LEN] = sk_bytes
                .try_into()
                .map_err(|_| "invalid SLH-DSA secret key length".to_string())?;
            let sk = slh_dsa_shake_128f::PrivateKey::try_from_bytes(&arr)
                .map_err(|_| "invalid SLH-DSA secret key".to_string())?;
            let sig = sk
                .try_sign(msg, SIG_CONTEXT, true)
                .map_err(|_| "SLH-DSA signing failed".to_string())?;
            Ok(sig.to_vec())
        }
        _ => Err(format!("unsupported algo_id 0x{algo_id:02x}")),
    }
}

fn derive_key(
    password: &str,
    salt: &[u8],
    mem_kib: u32,
    time_cost: u32,
    lanes: u32,
) -> Result<[u8; 32], String> {
    let params = Params::new(mem_kib, time_cost, lanes, Some(32))
        .map_err(|_| "invalid KDF params".to_string())?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|_| "KDF failed".to_string())?;
    Ok(key)
}

#[derive(Serialize, Deserialize)]
struct UnlockedWallet {
    algo_id: u8,
    address: String,
    public_key_hex: String,
    secret_key_hex: String,
}

#[derive(Serialize, Deserialize)]
struct EncryptedKeystore {
    version: u16,
    algo_id: u8,
    address: String,
    kdf: String,
    kdf_mem_kib: u32,
    kdf_time_cost: u32,
    kdf_lanes: u32,
    salt_hex: String,
    nonce_hex: String,
    public_key_hex: String,
    ciphertext_hex: String,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct OutPoint {
    txid: [u8; 32],
    vout: u32,
}

#[derive(Clone, Serialize, Deserialize)]
struct TxInput {
    prevout: OutPoint,
    algo_id: u8,
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
struct TxOutput {
    amount: u64,
    algo_id: u8,
    recipient_hash: [u8; 20],
}

#[derive(Clone, Serialize, Deserialize)]
struct Transaction {
    version: u16,
    inputs: Vec<TxInput>,
    outputs: Vec<TxOutput>,
    lock_time: u64,
}

impl Transaction {
    fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&(self.inputs.len() as u32).to_le_bytes());
        for inp in &self.inputs {
            buf.extend_from_slice(&inp.prevout.txid);
            buf.extend_from_slice(&inp.prevout.vout.to_le_bytes());
            buf.push(inp.algo_id);
        }
        buf.extend_from_slice(&(self.outputs.len() as u32).to_le_bytes());
        for out in &self.outputs {
            buf.extend_from_slice(&out.amount.to_le_bytes());
            buf.push(out.algo_id);
            buf.extend_from_slice(&out.recipient_hash);
        }
        buf.extend_from_slice(&self.lock_time.to_le_bytes());
        domain_hash("QCR-TX-SIG-v1", &[&buf])
    }

    fn txid(&self) -> [u8; 32] {
        let bytes = serde_json::to_vec(self).expect("tx json");
        domain_hash("QCR-TX-ID-v1", &[&bytes])
    }

    fn serialized_size(&self) -> usize {
        let mut size = 2 + 8 + 8;
        for inp in &self.inputs {
            size += 32 + 4 + 1 + inp.public_key.len() + inp.signature.len();
        }
        for _ in &self.outputs {
            size += 8 + 1 + 20;
        }
        size
    }
}

#[derive(Deserialize)]
struct ApiUtxo {
    txid: String,
    vout: u32,
    amount: u64,
    spendable: bool,
}

/// Generates a new deterministic post-quantum wallet backed by a 24-word BIP-39 phrase.
#[wasm_bindgen]
pub fn create_wallet(algo_id: u8) -> Result<String, JsValue> {
    let mnemonic = Mnemonic::generate_in(Language::English, 24)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let phrase = mnemonic.to_string();
    let mut seed = mnemonic.to_seed("");
    let (pk, mut sk) = keypair_from_seed(algo_id, &seed).map_err(|e| JsValue::from_str(&e))?;
    seed.zeroize();
    let (address, _) = address_from_pubkey(algo_id, &pk).map_err(|e| JsValue::from_str(&e))?;

    let wallet_json = serde_json::to_string(&UnlockedWallet {
        algo_id,
        address: address.clone(),
        public_key_hex: hex::encode(&pk),
        secret_key_hex: hex::encode(&sk),
    })
    .map_err(|e| JsValue::from_str(&e.to_string()))?;
    sk.zeroize();

    Ok(serde_json::json!({
        "address": address,
        "mnemonic": phrase,
        "algo_id": algo_id,
        "algo_name": algo_name(algo_id),
        "wallet_json": wallet_json
    })
    .to_string())
}

/// Restores a deterministic post-quantum wallet from a 24-word BIP-39 recovery phrase.
#[wasm_bindgen]
pub fn restore_wallet(algo_id: u8, phrase: &str) -> Result<String, JsValue> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid 24-word phrase: {e}")))?;
    let mut seed = mnemonic.to_seed("");
    let (pk, mut sk) = keypair_from_seed(algo_id, &seed).map_err(|e| JsValue::from_str(&e))?;
    seed.zeroize();
    let (address, _) = address_from_pubkey(algo_id, &pk).map_err(|e| JsValue::from_str(&e))?;

    let wallet_json = serde_json::to_string(&UnlockedWallet {
        algo_id,
        address: address.clone(),
        public_key_hex: hex::encode(&pk),
        secret_key_hex: hex::encode(&sk),
    })
    .map_err(|e| JsValue::from_str(&e.to_string()))?;
    sk.zeroize();

    Ok(serde_json::json!({
        "address": address,
        "algo_id": algo_id,
        "algo_name": algo_name(algo_id),
        "wallet_json": wallet_json
    })
    .to_string())
}

/// Encrypts an unlocked wallet into the standard QuantaCore `wallet.json` format.
#[wasm_bindgen]
pub fn encrypt_wallet_json(wallet_json: &str, password: &str) -> Result<String, JsValue> {
    if password.is_empty() {
        return Err(JsValue::from_str("password cannot be empty"));
    }
    let w: UnlockedWallet =
        serde_json::from_str(wallet_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let mut sk = hex::decode(&w.secret_key_hex).map_err(|_| JsValue::from_str("invalid secret key hex"))?;

    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut key = derive_key(
        password,
        &salt,
        MOBILE_KDF_MEM_KIB,
        MOBILE_KDF_TIME_COST,
        MOBILE_KDF_LANES,
    )
    .map_err(|e| JsValue::from_str(&e))?;
    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| JsValue::from_str("cipher init failed"))?;
    key.zeroize();

    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), sk.as_slice())
        .map_err(|_| JsValue::from_str("encryption failed"))?;
    sk.zeroize();

    let ks = EncryptedKeystore {
        version: WALLET_FORMAT_VERSION,
        algo_id: w.algo_id,
        address: w.address,
        kdf: "argon2id".to_string(),
        kdf_mem_kib: MOBILE_KDF_MEM_KIB,
        kdf_time_cost: MOBILE_KDF_TIME_COST,
        kdf_lanes: MOBILE_KDF_LANES,
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce_bytes),
        public_key_hex: w.public_key_hex,
        ciphertext_hex: hex::encode(ciphertext),
    };
    serde_json::to_string_pretty(&ks).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Decrypts either a mobile or desktop QuantaCore encrypted `wallet.json`.
#[wasm_bindgen]
pub fn decrypt_wallet_json(encrypted_json: &str, password: &str) -> Result<String, JsValue> {
    let ks: EncryptedKeystore = serde_json::from_str(encrypted_json)
        .map_err(|_| JsValue::from_str("invalid encrypted wallet JSON"))?;
    if ks.version != WALLET_FORMAT_VERSION {
        return Err(JsValue::from_str("unsupported wallet file version"));
    }
    let salt = hex::decode(&ks.salt_hex).map_err(|_| JsValue::from_str("invalid salt"))?;
    let nonce_bytes = hex::decode(&ks.nonce_hex).map_err(|_| JsValue::from_str("invalid nonce"))?;
    let pubkey = hex::decode(&ks.public_key_hex).map_err(|_| JsValue::from_str("invalid pubkey"))?;
    let ciphertext =
        hex::decode(&ks.ciphertext_hex).map_err(|_| JsValue::from_str("invalid ciphertext"))?;
    if nonce_bytes.len() != 12 {
        return Err(JsValue::from_str("invalid nonce length"));
    }

    if !(16..=524_288).contains(&ks.kdf_mem_kib)
        || !(1..=32).contains(&ks.kdf_time_cost)
        || !(1..=16).contains(&ks.kdf_lanes)
    {
        return Err(JsValue::from_str("wallet KDF parameters out of safe bounds"));
    }
    let mut key = derive_key(password, &salt, ks.kdf_mem_kib, ks.kdf_time_cost, ks.kdf_lanes)
        .map_err(|e| JsValue::from_str(&e))?;
    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| JsValue::from_str("cipher init failed"))?;
    key.zeroize();

    let mut sk = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
        .map_err(|_| JsValue::from_str("wrong password or corrupted wallet"))?;

    let (derived_addr, _) =
        address_from_pubkey(ks.algo_id, &pubkey).map_err(|e| JsValue::from_str(&e))?;
    if derived_addr != ks.address {
        sk.zeroize();
        return Err(JsValue::from_str("wallet public key does not match address"));
    }

    let wallet_json = serde_json::to_string(&UnlockedWallet {
        algo_id: ks.algo_id,
        address: ks.address.clone(),
        public_key_hex: ks.public_key_hex,
        secret_key_hex: hex::encode(&sk),
    })
    .map_err(|e| JsValue::from_str(&e.to_string()))?;
    sk.zeroize();

    Ok(serde_json::json!({
        "address": ks.address,
        "algo_id": ks.algo_id,
        "algo_name": algo_name(ks.algo_id),
        "wallet_json": wallet_json
    })
    .to_string())
}

/// Builds and signs a UTXO transaction 100% locally in the browser using WASM.
#[wasm_bindgen]
pub fn sign_transaction(
    wallet_json: &str,
    utxos_json: &str,
    to_addr: &str,
    amount_qcr: &str,
    fee_qcr: &str,
) -> Result<String, JsValue> {
    let w: UnlockedWallet =
        serde_json::from_str(wallet_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let utxos: Vec<ApiUtxo> = serde_json::from_str(utxos_json)
        .map_err(|e| JsValue::from_str(&format!("invalid UTXOs: {e}")))?;

    let (to_algo, to_hash) = decode_address(to_addr).map_err(|e| JsValue::from_str(&e))?;
    let amount = parse_qcr(amount_qcr).map_err(|e| JsValue::from_str(&e))?;
    let fee = parse_qcr(fee_qcr).map_err(|e| JsValue::from_str(&e))?;
    if amount == 0 {
        return Err(JsValue::from_str("amount must be greater than zero"));
    }
    if fee < MIN_RELAY_FEE {
        return Err(JsValue::from_str(&format!(
            "fee must be at least {} QCR",
            format_qcr(MIN_RELAY_FEE)
        )));
    }
    let needed = amount
        .checked_add(fee)
        .ok_or_else(|| JsValue::from_str("amount + fee overflow"))?;

    let mut spendable: Vec<ApiUtxo> = utxos.into_iter().filter(|u| u.spendable).collect();
    // Largest-first coin selection keeps post-quantum input count minimal.
    spendable.sort_by(|a, b| b.amount.cmp(&a.amount));

    let mut selected = Vec::new();
    let mut total_in = 0u64;
    for u in spendable {
        selected.push(u);
        total_in = total_in
            .checked_add(selected.last().unwrap().amount)
            .ok_or_else(|| JsValue::from_str("input sum overflow"))?;
        if total_in >= needed {
            break;
        }
    }
    if total_in < needed {
        return Err(JsValue::from_str(&format!(
            "insufficient spendable balance (have {} QCR, need {} QCR)",
            format_qcr(total_in),
            format_qcr(needed)
        )));
    }

    let (my_algo, my_hash) = decode_address(&w.address).map_err(|e| JsValue::from_str(&e))?;
    let pubkey = hex::decode(&w.public_key_hex).map_err(|_| JsValue::from_str("invalid pubkey"))?;
    let mut sk = hex::decode(&w.secret_key_hex).map_err(|_| JsValue::from_str("invalid secret key"))?;

    let mut inputs = Vec::with_capacity(selected.len());
    for u in &selected {
        let txid_bytes = hex::decode(&u.txid).map_err(|_| JsValue::from_str("invalid utxo txid"))?;
        let txid: [u8; 32] = txid_bytes
            .try_into()
            .map_err(|_| JsValue::from_str("invalid utxo txid length"))?;
        inputs.push(TxInput {
            prevout: OutPoint {
                txid,
                vout: u.vout,
            },
            algo_id: w.algo_id,
            public_key: Vec::new(),
            signature: Vec::new(),
        });
    }

    let mut outputs = vec![TxOutput {
        amount,
        algo_id: to_algo,
        recipient_hash: to_hash,
    }];
    let change = total_in - needed;
    if change > 0 {
        outputs.push(TxOutput {
            amount: change,
            algo_id: my_algo,
            recipient_hash: my_hash,
        });
    }

    let mut tx = Transaction {
        version: TX_VERSION,
        inputs,
        outputs,
        lock_time: 0,
    };
    let digest = tx.signing_digest();
    for inp in &mut tx.inputs {
        let sig = sign_digest(w.algo_id, &sk, &digest).map_err(|e| JsValue::from_str(&e))?;
        inp.algo_id = w.algo_id;
        inp.public_key = pubkey.clone();
        inp.signature = sig;
    }
    sk.zeroize();

    let size_bytes = tx.serialized_size();
    if size_bytes > MAX_TX_BYTES {
        return Err(JsValue::from_str(&format!(
            "transaction too large ({size_bytes} bytes); try sending a smaller amount"
        )));
    }
    let txid = hex::encode(tx.txid());
    let bin = bincode::serialize(&tx).map_err(|e| JsValue::from_str(&e.to_string()))?;

    Ok(serde_json::json!({
        "txid": txid,
        "tx_hex": hex::encode(bin),
        "size_bytes": size_bytes,
        "inputs_used": tx.inputs.len(),
        "amount_qcr": format_qcr(amount),
        "fee_qcr": format_qcr(fee),
        "change_qcr": format_qcr(change)
    })
    .to_string())
}

fn bits_to_target(bits: u32) -> [u8; 32] {
    let exponent = (bits >> 24) as usize;
    let mantissa = bits & 0x00ff_ffff;
    let mut target = [0u8; 32];
    if exponent == 0 || mantissa == 0 {
        return target;
    }
    let bytes = [
        ((mantissa >> 16) & 0xff) as u8,
        ((mantissa >> 8) & 0xff) as u8,
        (mantissa & 0xff) as u8,
    ];
    if exponent <= 3 {
        let shift = 3 - exponent;
        for i in 0..exponent {
            target[32 - exponent + i] = bytes[i + shift];
        }
    } else if exponent <= 32 {
        let start = 32 - exponent;
        for i in 0..3 {
            if start + i < 32 {
                target[start + i] = bytes[i];
            }
        }
    } else {
        target = [0xff; 32];
    }
    target
}

/// Runs a small batch of real QuantaCore Argon2id PoW hashes in WASM for pool share mining.
#[wasm_bindgen]
pub fn mine_pool_batch(
    header_hex: &str,
    network_id: u8,
    share_bits: u32,
    mem_kib: u32,
    time_cost: u32,
    start_nonce: u64,
    batch_size: u32,
) -> Result<String, JsValue> {
    let mut header = hex::decode(header_hex.trim())
        .map_err(|_| JsValue::from_str("invalid header_hex"))?;
    if header.len() < 8 {
        return Err(JsValue::from_str("header too short"));
    }
    let target = bits_to_target(share_bits);
    let mut salt = [0u8; 20];
    salt[..19].copy_from_slice(b"QuantaCore-QCR-PoW!");
    salt[19] = network_id;

    let params = Params::new(mem_kib, time_cost, 1, Some(32))
        .map_err(|_| JsValue::from_str("invalid Argon2id params"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let len = header.len();
    let count = batch_size.clamp(1, 32) as u64;
    let mut out = [0u8; 32];

    for i in 0..count {
        let nonce = start_nonce.wrapping_add(i);
        header[len - 8..].copy_from_slice(&nonce.to_le_bytes());
        let prehash = domain_hash("QCR-POW-PRE-v1", &[&[network_id], &header]);
        argon2
            .hash_password_into(&prehash, &salt, &mut out)
            .map_err(|_| JsValue::from_str("Argon2id hash failed"))?;
        if out <= target {
            return Ok(serde_json::json!({
                "found": true,
                "nonce": nonce,
                "hashes": i + 1,
                "hash_hex": hex::encode(out)
            })
            .to_string());
        }
    }

    Ok(serde_json::json!({
        "found": false,
        "hashes": count
    })
    .to_string())
}
