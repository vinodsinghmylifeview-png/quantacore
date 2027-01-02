//! Native Rust Post-Quantum Wallet + Argon2id PoW engine exposed to Kotlin/Android via JNI.
//!
//! Matches `src/crypto.rs`, `src/tx.rs`, `src/wallet.rs`, and `src/pow.rs` byte-for-byte.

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
use jni::objects::{JClass, JString};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

const ADDRESS_HRP: &str = "qcr";
const SIG_CONTEXT: &[u8] = b"QuantaCore-QCR-v1";
const TX_VERSION: u16 = 1;
const WALLET_FORMAT_VERSION: u16 = 1;
const QUANTA_PER_QCR: u64 = 100_000_000;
const MAX_TX_BYTES: usize = 2 * 1024 * 1024;
const MIN_RELAY_FEE: u64 = 1_000;

const MOBILE_KDF_MEM_KIB: u32 = 8_192; // 8 MiB mobile-friendly (decrypt reads desktop 64 MiB too)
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
    format!("{}.{:08}", quanta / QUANTA_PER_QCR, quanta % QUANTA_PER_QCR)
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
        format!("{frac_s:0<8}")
            .parse()
            .map_err(|_| "invalid fractional amount".to_string())?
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

fn err_json(msg: impl Into<String>) -> String {
    serde_json::json!({ "ok": false, "error": msg.into() }).to_string()
}

pub fn create_wallet_json(algo_id: u8) -> String {
    let mnemonic = match Mnemonic::generate_in(Language::English, 24) {
        Ok(m) => m,
        Err(e) => return err_json(e.to_string()),
    };
    let phrase = mnemonic.to_string();
    let mut seed = mnemonic.to_seed("");
    let (pk, mut sk) = match keypair_from_seed(algo_id, &seed) {
        Ok(v) => v,
        Err(e) => {
            seed.zeroize();
            return err_json(e);
        }
    };
    seed.zeroize();
    let (address, _) = match address_from_pubkey(algo_id, &pk) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let wallet_json = serde_json::to_string(&UnlockedWallet {
        algo_id,
        address: address.clone(),
        public_key_hex: hex::encode(&pk),
        secret_key_hex: hex::encode(&sk),
    })
    .unwrap();
    sk.zeroize();

    serde_json::json!({
        "ok": true,
        "address": address,
        "mnemonic": phrase,
        "algo_id": algo_id,
        "algo_name": algo_name(algo_id),
        "wallet_json": wallet_json
    })
    .to_string()
}

pub fn restore_wallet_json(algo_id: u8, phrase: &str) -> String {
    let mnemonic = match Mnemonic::parse_in_normalized(Language::English, phrase.trim()) {
        Ok(m) => m,
        Err(e) => return err_json(format!("invalid 24-word phrase: {e}")),
    };
    let mut seed = mnemonic.to_seed("");
    let (pk, mut sk) = match keypair_from_seed(algo_id, &seed) {
        Ok(v) => v,
        Err(e) => {
            seed.zeroize();
            return err_json(e);
        }
    };
    seed.zeroize();
    let (address, _) = match address_from_pubkey(algo_id, &pk) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let wallet_json = serde_json::to_string(&UnlockedWallet {
        algo_id,
        address: address.clone(),
        public_key_hex: hex::encode(&pk),
        secret_key_hex: hex::encode(&sk),
    })
    .unwrap();
    sk.zeroize();

    serde_json::json!({
        "ok": true,
        "address": address,
        "algo_id": algo_id,
        "algo_name": algo_name(algo_id),
        "wallet_json": wallet_json
    })
    .to_string()
}

pub fn encrypt_wallet_str(wallet_json: &str, password: &str) -> String {
    if password.is_empty() {
        return err_json("password cannot be empty");
    }
    let w: UnlockedWallet = match serde_json::from_str(wallet_json) {
        Ok(v) => v,
        Err(e) => return err_json(e.to_string()),
    };
    let mut sk = match hex::decode(&w.secret_key_hex) {
        Ok(v) => v,
        Err(_) => return err_json("invalid secret key hex"),
    };
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);
    let mut key = match derive_key(
        password,
        &salt,
        MOBILE_KDF_MEM_KIB,
        MOBILE_KDF_TIME_COST,
        MOBILE_KDF_LANES,
    ) {
        Ok(k) => k,
        Err(e) => return err_json(e),
    };
    let cipher = ChaCha20Poly1305::new_from_slice(&key).unwrap();
    key.zeroize();
    let ciphertext = match cipher.encrypt(Nonce::from_slice(&nonce_bytes), sk.as_slice()) {
        Ok(c) => c,
        Err(_) => return err_json("encryption failed"),
    };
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
    serde_json::json!({
        "ok": true,
        "encrypted_json": serde_json::to_string_pretty(&ks).unwrap()
    })
    .to_string()
}

pub fn decrypt_wallet_str(encrypted_json: &str, password: &str) -> String {
    let ks: EncryptedKeystore = match serde_json::from_str(encrypted_json) {
        Ok(v) => v,
        Err(_) => return err_json("invalid encrypted wallet JSON"),
    };
    if ks.version != WALLET_FORMAT_VERSION {
        return err_json("unsupported wallet file version");
    }
    let salt = match hex::decode(&ks.salt_hex) {
        Ok(v) => v,
        Err(_) => return err_json("invalid salt"),
    };
    let nonce_bytes = match hex::decode(&ks.nonce_hex) {
        Ok(v) if v.len() == 12 => v,
        _ => return err_json("invalid nonce"),
    };
    let pubkey = match hex::decode(&ks.public_key_hex) {
        Ok(v) => v,
        Err(_) => return err_json("invalid pubkey"),
    };
    let ciphertext = match hex::decode(&ks.ciphertext_hex) {
        Ok(v) => v,
        Err(_) => return err_json("invalid ciphertext"),
    };
    if !(16..=524_288).contains(&ks.kdf_mem_kib)
        || !(1..=32).contains(&ks.kdf_time_cost)
        || !(1..=16).contains(&ks.kdf_lanes)
    {
        return err_json("wallet KDF parameters out of safe bounds");
    }
    let mut key = match derive_key(password, &salt, ks.kdf_mem_kib, ks.kdf_time_cost, ks.kdf_lanes) {
        Ok(k) => k,
        Err(e) => return err_json(e),
    };
    let cipher = ChaCha20Poly1305::new_from_slice(&key).unwrap();
    key.zeroize();
    let mut sk = match cipher.decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice()) {
        Ok(v) => v,
        Err(_) => return err_json("wrong password or corrupted wallet"),
    };
    let (derived_addr, _) = match address_from_pubkey(ks.algo_id, &pubkey) {
        Ok(v) => v,
        Err(e) => {
            sk.zeroize();
            return err_json(e);
        }
    };
    if derived_addr != ks.address {
        sk.zeroize();
        return err_json("wallet public key does not match address");
    }
    let wallet_json = serde_json::to_string(&UnlockedWallet {
        algo_id: ks.algo_id,
        address: ks.address.clone(),
        public_key_hex: ks.public_key_hex,
        secret_key_hex: hex::encode(&sk),
    })
    .unwrap();
    sk.zeroize();

    serde_json::json!({
        "ok": true,
        "address": ks.address,
        "algo_id": ks.algo_id,
        "algo_name": algo_name(ks.algo_id),
        "wallet_json": wallet_json
    })
    .to_string()
}

pub fn sign_tx_json(
    wallet_json: &str,
    utxos_json: &str,
    to_addr: &str,
    amount_qcr: &str,
    fee_qcr: &str,
) -> String {
    let w: UnlockedWallet = match serde_json::from_str(wallet_json) {
        Ok(v) => v,
        Err(e) => return err_json(e.to_string()),
    };
    let utxos: Vec<ApiUtxo> = match serde_json::from_str(utxos_json) {
        Ok(v) => v,
        Err(e) => return err_json(format!("invalid UTXOs: {e}")),
    };
    let (to_algo, to_hash) = match decode_address(to_addr) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let amount = match parse_qcr(amount_qcr) {
        Ok(v) if v > 0 => v,
        Ok(_) => return err_json("amount must be greater than zero"),
        Err(e) => return err_json(e),
    };
    let fee = match parse_qcr(fee_qcr) {
        Ok(v) if v >= MIN_RELAY_FEE => v,
        Ok(_) => return err_json(format!("fee must be at least {} QCR", format_qcr(MIN_RELAY_FEE))),
        Err(e) => return err_json(e),
    };
    let needed = match amount.checked_add(fee) {
        Some(v) => v,
        None => return err_json("amount + fee overflow"),
    };
    let mut spendable: Vec<ApiUtxo> = utxos.into_iter().filter(|u| u.spendable).collect();
    spendable.sort_by(|a, b| b.amount.cmp(&a.amount));
    let mut selected = Vec::new();
    let mut total_in = 0u64;
    for u in spendable {
        selected.push(u);
        total_in = total_in.saturating_add(selected.last().unwrap().amount);
        if total_in >= needed {
            break;
        }
    }
    if total_in < needed {
        return err_json(format!(
            "insufficient spendable balance (have {} QCR, need {} QCR)",
            format_qcr(total_in),
            format_qcr(needed)
        ));
    }
    let (my_algo, my_hash) = match decode_address(&w.address) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let pubkey = match hex::decode(&w.public_key_hex) {
        Ok(v) => v,
        Err(_) => return err_json("invalid pubkey"),
    };
    let mut sk = match hex::decode(&w.secret_key_hex) {
        Ok(v) => v,
        Err(_) => return err_json("invalid secret key"),
    };
    let mut inputs = Vec::with_capacity(selected.len());
    for u in &selected {
        let tb = match hex::decode(&u.txid) {
            Ok(v) => v,
            Err(_) => return err_json("invalid utxo txid"),
        };
        let txid: [u8; 32] = match tb.try_into() {
            Ok(v) => v,
            Err(_) => return err_json("invalid utxo txid length"),
        };
        inputs.push(TxInput {
            prevout: OutPoint { txid, vout: u.vout },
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
        let sig = match sign_digest(w.algo_id, &sk, &digest) {
            Ok(s) => s,
            Err(e) => {
                sk.zeroize();
                return err_json(e);
            }
        };
        inp.algo_id = w.algo_id;
        inp.public_key = pubkey.clone();
        inp.signature = sig;
    }
    sk.zeroize();

    let size_bytes = tx.serialized_size();
    if size_bytes > MAX_TX_BYTES {
        return err_json(format!("transaction too large ({size_bytes} bytes)"));
    }
    let txid = hex::encode(tx.txid());
    let bin = bincode::serialize(&tx).unwrap();

    serde_json::json!({
        "ok": true,
        "txid": txid,
        "tx_hex": hex::encode(bin),
        "size_bytes": size_bytes,
        "inputs_used": tx.inputs.len(),
        "amount_qcr": format_qcr(amount),
        "fee_qcr": format_qcr(fee),
        "change_qcr": format_qcr(change)
    })
    .to_string()
}

pub fn bits_to_target(bits: u32) -> [u8; 32] {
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

pub fn mine_batch_json(
    header_hex: &str,
    network_id: u8,
    share_bits: u32,
    mem_kib: u32,
    time_cost: u32,
    start_nonce: u64,
    batch_size: u32,
) -> String {
    let mut header = match hex::decode(header_hex.trim()) {
        Ok(b) if b.len() >= 8 => b,
        _ => return serde_json::json!({ "error": "invalid header_hex", "found": false, "hashes": 0 }).to_string(),
    };
    let target = bits_to_target(share_bits);
    let mut salt = [0u8; 20];
    salt[..19].copy_from_slice(b"QuantaCore-QCR-PoW!");
    salt[19] = network_id;
    let params = match Params::new(mem_kib, time_cost, 1, Some(32)) {
        Ok(p) => p,
        Err(_) => return serde_json::json!({ "error": "invalid Argon2id params", "found": false, "hashes": 0 }).to_string(),
    };
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let len = header.len();
    let count = batch_size.clamp(1, 64) as u64;
    let mut out = [0u8; 32];
    for i in 0..count {
        let nonce = start_nonce.wrapping_add(i);
        header[len - 8..].copy_from_slice(&nonce.to_le_bytes());
        let prehash = domain_hash("QCR-POW-PRE-v1", &[&[network_id], &header]);
        if argon2.hash_password_into(&prehash, &salt, &mut out).is_err() {
            return serde_json::json!({ "error": "Argon2id hashing failed", "found": false, "hashes": i }).to_string();
        }
        if out <= target {
            return serde_json::json!({
                "found": true,
                "nonce": nonce,
                "hashes": i + 1,
                "hash_hex": hex::encode(out)
            })
            .to_string();
        }
    }
    serde_json::json!({ "found": false, "hashes": count }).to_string()
}

fn jstr(env: &mut JNIEnv<'_>, s: &JString<'_>) -> String {
    env.get_string(s).map(|v| v.into()).unwrap_or_default()
}

#[no_mangle]
pub extern "system" fn Java_live_quantacore_miner_NativeMiner_mineBatch<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    header_hex: JString<'local>,
    network_id: jint,
    share_bits: jlong,
    mem_kib: jint,
    time_cost: jint,
    start_nonce: jlong,
    batch_size: jint,
) -> jstring {
    let hdr = jstr(&mut env, &header_hex);
    let res = mine_batch_json(
        &hdr,
        (network_id & 0xff) as u8,
        (share_bits as u64 & 0xffff_ffff) as u32,
        mem_kib.max(1024) as u32,
        time_cost.max(1) as u32,
        start_nonce as u64,
        batch_size.max(1) as u32,
    );
    env.new_string(res).unwrap().into_raw()
}

#[no_mangle]
pub extern "system" fn Java_live_quantacore_miner_NativeMiner_createWallet<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    algo_id: jint,
) -> jstring {
    env.new_string(create_wallet_json(algo_id as u8)).unwrap().into_raw()
}

#[no_mangle]
pub extern "system" fn Java_live_quantacore_miner_NativeMiner_restoreWallet<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    algo_id: jint,
    phrase: JString<'local>,
) -> jstring {
    let p = jstr(&mut env, &phrase);
    env.new_string(restore_wallet_json(algo_id as u8, &p)).unwrap().into_raw()
}

#[no_mangle]
pub extern "system" fn Java_live_quantacore_miner_NativeMiner_encryptWalletJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    wallet_json: JString<'local>,
    password: JString<'local>,
) -> jstring {
    let w = jstr(&mut env, &wallet_json);
    let pw = jstr(&mut env, &password);
    env.new_string(encrypt_wallet_str(&w, &pw)).unwrap().into_raw()
}

#[no_mangle]
pub extern "system" fn Java_live_quantacore_miner_NativeMiner_decryptWalletJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    encrypted_json: JString<'local>,
    password: JString<'local>,
) -> jstring {
    let enc = jstr(&mut env, &encrypted_json);
    let pw = jstr(&mut env, &password);
    env.new_string(decrypt_wallet_str(&enc, &pw)).unwrap().into_raw()
}

#[no_mangle]
pub extern "system" fn Java_live_quantacore_miner_NativeMiner_signTransaction<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    wallet_json: JString<'local>,
    utxos_json: JString<'local>,
    to_addr: JString<'local>,
    amount_qcr: JString<'local>,
    fee_qcr: JString<'local>,
) -> jstring {
    let w = jstr(&mut env, &wallet_json);
    let u = jstr(&mut env, &utxos_json);
    let t = jstr(&mut env, &to_addr);
    let a = jstr(&mut env, &amount_qcr);
    let f = jstr(&mut env, &fee_qcr);
    env.new_string(sign_tx_json(&w, &u, &t, &a, &f)).unwrap().into_raw()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_to_target_matches_pow_limit() {
        let t = bits_to_target(0x1fff_ffff);
        assert_eq!(t[0], 0);
        assert_eq!(t[1], 0xff);
        assert_eq!(t[2], 0xff);
        assert_eq!(t[3], 0xff);
        assert_eq!(t[4], 0);
    }

    #[test]
    fn wallet_create_restore_encrypt_decrypt_roundtrip() {
        let created: serde_json::Value = serde_json::from_str(&create_wallet_json(ALGO_ML_DSA_65)).unwrap();
        assert_eq!(created["ok"], true);
        let addr = created["address"].as_str().unwrap();
        let phrase = created["mnemonic"].as_str().unwrap();
        let wjson = created["wallet_json"].as_str().unwrap();

        let restored: serde_json::Value = serde_json::from_str(&restore_wallet_json(ALGO_ML_DSA_65, phrase)).unwrap();
        assert_eq!(restored["address"].as_str().unwrap(), addr);

        let enc: serde_json::Value = serde_json::from_str(&encrypt_wallet_str(wjson, "test-pw")).unwrap();
        assert_eq!(enc["ok"], true);
        let dec: serde_json::Value = serde_json::from_str(&decrypt_wallet_str(enc["encrypted_json"].as_str().unwrap(), "test-pw")).unwrap();
        assert_eq!(dec["address"].as_str().unwrap(), addr);
    }

    #[test]
    fn mine_batch_runs_devnet_hash_cleanly() {
        let header_hex = hex::encode(vec![0u8; 96]);
        let res: serde_json::Value = serde_json::from_str(&mine_batch_json(
            &header_hex,
            0x02,
            0x207f_ffff,
            1024,
            1,
            0,
            2,
        ))
        .unwrap();
        assert!(res["hashes"].as_u64().unwrap() >= 1);
    }
}
