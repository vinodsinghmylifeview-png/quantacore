//! Native Rust Argon2id PoW engine exposed to Kotlin/Android via JNI.
//!
//! Matches `src/pow.rs` & `src/crypto.rs` in the main QuantaCore node byte-for-byte.

use argon2::{Algorithm, Argon2, Params, Version};
use jni::objects::{JClass, JString};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;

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
        _ => {
            return serde_json::json!({
                "error": "invalid header_hex",
                "found": false,
                "hashes": 0
            })
            .to_string()
        }
    };

    let target = bits_to_target(share_bits);
    let mut salt = [0u8; 20];
    salt[..19].copy_from_slice(b"QuantaCore-QCR-PoW!");
    salt[19] = network_id;

    let params = match Params::new(mem_kib, time_cost, 1, Some(32)) {
        Ok(p) => p,
        Err(_) => {
            return serde_json::json!({
                "error": "invalid Argon2id params",
                "found": false,
                "hashes": 0
            })
            .to_string()
        }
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
            return serde_json::json!({
                "error": "Argon2id hashing failed",
                "found": false,
                "hashes": i
            })
            .to_string();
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

    serde_json::json!({
        "found": false,
        "hashes": count
    })
    .to_string()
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
    let hdr: String = env
        .get_string(&header_hex)
        .map(|s| s.into())
        .unwrap_or_default();

    let result = mine_batch_json(
        &hdr,
        (network_id & 0xff) as u8,
        (share_bits as u64 & 0xffff_ffff) as u32,
        mem_kib.max(1024) as u32,
        time_cost.max(1) as u32,
        start_nonce as u64,
        batch_size.max(1) as u32,
    );

    env.new_string(result)
        .expect("couldn't create JNI string")
        .into_raw()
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
