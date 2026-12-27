//! Memory-hard CPU-friendly Proof-of-Work (`Argon2id`) for QuantaCore (`QCR`).
//!
//! Designed so standard Windows laptops and desktops can mine fairly without
//! specialized ASICs.

use argon2::{Algorithm, Argon2, Params, Version};

use crate::crypto::{domain_hash, Hash32};
use crate::params::{Network, RETARGET_INTERVAL, RETARGET_V2_HEIGHT};

/// Computes the deterministic Argon2id PoW hash for a serialized block header.
pub fn pow_hash(header_bytes: &[u8], network: Network) -> Hash32 {
    // Pre-hash header with BLAKE3 so Argon2id always receives a fixed 32-byte input.
    let prehash = domain_hash("QCR-POW-PRE-v1", &[&[network.id_byte()], header_bytes]);
    let mut salt = [0u8; 20];
    salt[..19].copy_from_slice(b"QuantaCore-QCR-PoW!");
    salt[19] = network.id_byte();

    let params = Params::new(
        network.pow_memory_kib(),
        network.pow_time_cost(),
        network.pow_lanes(),
        Some(32),
    )
    .expect("valid static Argon2id PoW params");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut out = [0u8; 32];
    argon2
        .hash_password_into(&prehash, &salt, &mut out)
        .expect("Argon2id PoW hashing cannot fail with valid params");
    out
}

/// Converts compact difficulty `bits` (`(exp << 24) | mantissa`) to a 32-byte
/// big-endian target integer.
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
        // Overflow: clamp to maximum 256-bit value.
        target = [0xff; 32];
    }
    target
}

/// Converts a 32-byte big-endian target integer back into compact `bits`.
pub fn target_to_bits(target: &[u8; 32]) -> u32 {
    let first_nonzero = match target.iter().position(|&b| b != 0) {
        Some(idx) => idx,
        None => return 0,
    };
    let exponent = 32 - first_nonzero;
    let b0 = target[first_nonzero] as u32;
    let b1 = target.get(first_nonzero + 1).copied().unwrap_or(0) as u32;
    let b2 = target.get(first_nonzero + 2).copied().unwrap_or(0) as u32;
    let mantissa = (b0 << 16) | (b1 << 8) | b2;
    ((exponent as u32) << 24) | mantissa
}

/// Returns `true` if `hash <= target(bits)` (big-endian unsigned comparison).
pub fn hash_meets_target(hash: &Hash32, bits: u32) -> bool {
    let target = bits_to_target(bits);
    hash <= &target
}

/// Estimates the expected work (`floor(2^256 / (target + 1))`) for a compact target.
///
/// Strictly monotonic with difficulty (smaller target = higher work) and clamped to
/// `u128::MAX` so chains can be safely compared using `total_work`.
pub fn block_work(bits: u32) -> u128 {
    let target = bits_to_target(bits);
    let first_nonzero = match target.iter().position(|&b| b != 0) {
        Some(idx) => idx,
        None => return u128::MAX,
    };
    // Approximate target using its top 8 bytes shifted appropriately so 2^256 / target
    // fits cleanly into u128 for all realistic PoW targets.
    let remaining_bytes = 32 - first_nonzero;
    let mut top = 0u128;
    let take = remaining_bytes.min(8);
    for i in 0..take {
        top = (top << 8) | (target[first_nonzero + i] as u128);
    }
    if top == 0 {
        return u128::MAX;
    }
    let shift_bytes = remaining_bytes - take;
    // Scale numerator: 2^(8 * (32 - shift_bytes)) / top.
    let numerator_bits = (32 - shift_bytes) * 8;
    if numerator_bits >= 128 {
        // Divide first at u128 boundary to avoid overflow, then shift left safely.
        let extra = numerator_bits - 127;
        let base = (1u128 << 127) / top.saturating_add(1);
        base.saturating_mul(1u128.checked_shl(extra as u32).unwrap_or(u128::MAX))
    } else {
        (1u128 << numerator_bits) / top.saturating_add(1)
    }
}

/// Adjusts difficulty target using `actual_timespan_secs` measured across `intervals` blocks
/// for a specific `next_height`, preserving v1 legacy behavior before `RETARGET_V2_HEIGHT`
/// and using overflow-free 48-byte intermediate arithmetic at and after `RETARGET_V2_HEIGHT`.
pub fn retarget_bits_at_height(
    current_bits: u32,
    actual_timespan_secs: u64,
    intervals: u64,
    next_height: u64,
    network: Network,
) -> u32 {
    if intervals == 0 {
        return current_bits;
    }
    let expected = network.target_block_time_secs() * intervals;
    let min_time = expected / 4;
    let max_time = expected * 4;
    let clamped_time = actual_timespan_secs.clamp(min_time, max_time) as u128;
    let expected = expected as u128;

    let current = bits_to_target(current_bits);
    let scaled = if next_height >= RETARGET_V2_HEIGHT {
        mul_div_u256_v2(&current, clamped_time, expected)
    } else {
        mul_div_u256_legacy(&current, clamped_time, expected)
    };
    let limit = bits_to_target(network.pow_limit_bits());

    if scaled > limit || scaled == [0u8; 32] {
        network.pow_limit_bits()
    } else {
        target_to_bits(&scaled)
    }
}

/// Adjusts difficulty target using `actual_timespan_secs` measured across `intervals` blocks
/// with the overflow-free v2 arithmetic.
pub fn retarget_bits_for_interval(
    current_bits: u32,
    actual_timespan_secs: u64,
    intervals: u64,
    network: Network,
) -> u32 {
    retarget_bits_at_height(
        current_bits,
        actual_timespan_secs,
        intervals,
        RETARGET_V2_HEIGHT,
        network,
    )
}

/// Multiplies a 256-bit big-endian integer by `num / den` with clamping to `limit`
/// over the standard `RETARGET_INTERVAL` window.
pub fn retarget_bits(
    current_bits: u32,
    actual_timespan_secs: u64,
    network: Network,
) -> u32 {
    retarget_bits_for_interval(current_bits, actual_timespan_secs, RETARGET_INTERVAL, network)
}

/// Legacy v1 `floor(a * num / den)` using a 32-byte intermediate buffer.
/// Preserved solely so historical mainnet blocks `< RETARGET_V2_HEIGHT` stay valid.
fn mul_div_u256_legacy(a: &[u8; 32], num: u128, den: u128) -> [u8; 32] {
    let mut prod = [0u128; 32];
    let mut carry = 0u128;
    for i in (0..32).rev() {
        let v = (a[i] as u128) * num + carry;
        prod[i] = v & 0xff;
        carry = v >> 8;
    }
    if carry > 0 {
        return [0xff; 32];
    }
    let mut out = [0u8; 32];
    let mut rem = 0u128;
    for i in 0..32 {
        let cur = (rem << 8) | prod[i];
        out[i] = (cur / den) as u8;
        rem = cur % den;
    }
    out
}

/// Overflow-free v2 `floor(a * num / den)` using a 48-byte intermediate product buffer
/// so `a * num` never overflows before dividing by `den`.
fn mul_div_u256_v2(a: &[u8; 32], num: u128, den: u128) -> [u8; 32] {
    let mut prod = [0u8; 48];
    let mut carry = 0u128;
    for i in (0..32).rev() {
        let v = (a[i] as u128) * num + carry;
        prod[i + 16] = (v & 0xff) as u8;
        carry = v >> 8;
    }
    let mut idx = 16usize;
    while carry > 0 && idx > 0 {
        idx -= 1;
        prod[idx] = (carry & 0xff) as u8;
        carry >>= 8;
    }

    let mut q = [0u8; 48];
    let mut rem = 0u128;
    for i in 0..48 {
        let cur = (rem << 8) | (prod[i] as u128);
        q[i] = (cur / den) as u8;
        rem = cur % den;
    }
    // If quotient exceeds 256 bits, saturate at u256::MAX.
    if q[..16].iter().any(|&b| b != 0) {
        return [0xff; 32];
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&q[16..48]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_target_roundtrip_and_comparison() {
        for bits in [0x1e_ff_ff_ff, 0x20_0f_ff_ff, 0x1c_ff_ff_00] {
            let t = bits_to_target(bits);
            assert_eq!(target_to_bits(&t), bits);
        }
        assert!(hash_meets_target(&[0u8; 32], 0x20_0f_ff_ff));
        assert!(!hash_meets_target(&[0xffu8; 32], 0x20_0f_ff_ff));
    }

    #[test]
    fn retarget_adjusts_direction_and_clamps() {
        let base = 0x1f_80_00_00;
        // Blocks took half as long -> harder (smaller target).
        let harder = retarget_bits(base, 300, Network::Devnet);
        assert!(bits_to_target(harder) < bits_to_target(base));
        // Blocks took twice as long -> easier (larger target, clamped by limit).
        let easier = retarget_bits(base, 1200, Network::Devnet);
        assert!(bits_to_target(easier) > bits_to_target(base));
    }

    #[test]
    fn block_work_is_monotonic_with_difficulty() {
        let easy = 0x20_7f_ff_ff;
        let medium = 0x20_0f_ff_ff;
        let hard = 0x1e_ff_ff_ff;
        assert!(block_work(hard) > block_work(medium));
        assert!(block_work(medium) > block_work(easy));
        assert!(block_work(easy) > 0);
    }

    #[test]
    fn retarget_clamps_extreme_timestamps_and_never_overflows() {
        let base = Network::Mainnet.initial_bits();
        // Zero elapsed time -> clamped to 0.25x (4x harder).
        let fast = retarget_bits(base, 0, Network::Mainnet);
        let fast_1 = retarget_bits(base, 1, Network::Mainnet);
        assert_eq!(fast, fast_1);
        assert!(bits_to_target(fast) < bits_to_target(base));

        // Huge elapsed time (u64::MAX) -> clamped to 4x easier (and never overflows or exceeds limit).
        let slow = retarget_bits(base, u64::MAX, Network::Mainnet);
        assert!(bits_to_target(slow) <= bits_to_target(Network::Mainnet.pow_limit_bits()));
        assert!(bits_to_target(slow) >= bits_to_target(base));
    }

    #[test]
    fn v2_retarget_escapes_pow_limit_floor_without_overflow() {
        let floor = Network::Mainnet.pow_limit_bits(); // 0x1fffffff
        // Under v2 (height >= RETARGET_V2_HEIGHT), fast blocks (411s < 600s) MUST tighten difficulty.
        let tightened = retarget_bits_at_height(floor, 411, 10, RETARGET_V2_HEIGHT, Network::Mainnet);
        assert!(
            bits_to_target(tightened) < bits_to_target(floor),
            "v2 retarget failed to leave pow_limit floor: got 0x{tightened:08x}"
        );
        // Legacy v1 (height < RETARGET_V2_HEIGHT) stays untouched for historical block #290 compatibility.
        let legacy = retarget_bits_at_height(floor, 411, 10, 290, Network::Mainnet);
        assert_eq!(legacy, floor);
    }

    #[test]
    fn ten_thousand_block_difficulty_simulation_converges() {
        let mut bits = Network::Mainnet.initial_bits();
        let target_time = Network::Mainnet.target_block_time_secs() as f64;
        let mut base_hashrate = 30.0_f64; // normal 4-thread Windows CPU
        let mut timestamps: Vec<u64> = Vec::with_capacity(10_001);
        timestamps.push(0); // genesis timestamp
        let mut steady_sum = 0.0_f64;
        let mut steady_count = 0u64;

        for height in 1..=10_000u64 {
            // Simulate sudden 10x miner surge at block 2,000 and 10x drop at block 6,000.
            if height == 2_000 {
                base_hashrate = 300.0;
            } else if height == 6_000 {
                base_hashrate = 30.0;
            }

            let expected_hashes = block_work(bits) as f64;
            let block_secs = (expected_hashes / base_hashrate).max(1.0);
            let next_ts = timestamps.last().copied().unwrap_or(0) + block_secs.round() as u64;
            timestamps.push(next_ts);

            // Measure steady-state block times well after each shock.
            if (4_000..5_000).contains(&height) || (8_000..9_000).contains(&height) {
                steady_sum += block_secs;
                steady_count += 1;
            }

            // Mirror exact `Blockchain::next_bits()` window & interval logic.
            let next_height = height + 1;
            if next_height % RETARGET_INTERVAL == 0 && next_height >= RETARGET_INTERVAL {
                let end_idx = (next_height - 1) as usize;
                let start_idx = next_height.saturating_sub(RETARGET_INTERVAL + 1) as usize;
                let intervals = (end_idx - start_idx) as u64;
                let actual_timespan = timestamps[end_idx].saturating_sub(timestamps[start_idx]);
                bits = retarget_bits_for_interval(bits, actual_timespan, intervals, Network::Mainnet);
            }
        }

        let avg_steady = steady_sum / steady_count as f64;
        // Must converge tightly around the exact 60s target (not biased to 66.7s).
        assert!(
            avg_steady > target_time * 0.85 && avg_steady < target_time * 1.15,
            "expected steady avg block time near 60s, got {avg_steady:.2}s"
        );
    }
}
