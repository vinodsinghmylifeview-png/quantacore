//! Adversarial security integration tests for QuantaCore (`QCR`).
//!
//! Covers:
//! - ML-DSA-65 signature forgery / transaction malleability rejection
//! - Double-spend prevention (mempool & intra-block)
//! - Coinbase maturity enforcement
//! - Excessive coinbase / 10B QCR supply cap enforcement
//! - Tampered Merkle root & invalid Proof-of-Work rejection
//! - Wallet AEAD tamper & wrong-password detection
//! - Most-cumulative-work fork choice (`try_reorg`) safety

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use quantacore::block::Block;
use quantacore::chain::{Blockchain, ChainError};
use quantacore::crypto::Address;
use quantacore::miner::mine_block;
use quantacore::p2p::WireMessage;
use quantacore::params::{
    block_reward, parse_qcr, Network, MAX_REORG_DEPTH, MIN_RELAY_FEE, QUANTA_PER_QCR,
};
use quantacore::tx::{Transaction, TxError, TxInput, TxOutput, TX_VERSION};
use quantacore::wallet::{Wallet, WalletError};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "qcr-sec-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("create temp dir");
    p
}

fn cleanup(dir: &PathBuf) {
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn wallet_rejects_wrong_password_and_tampered_ciphertext() {
    let dir = temp_dir("wallet-aead");
    let path = dir.join("alice.json");
    let wallet = Wallet::generate().expect("keygen");
    wallet.save_encrypted(&path, "correct-horse-battery").expect("save");

    // Wrong password must fail AEAD authentication.
    let err = Wallet::load_encrypted(&path, "wrong-password");
    assert!(matches!(err, Err(WalletError::DecryptFailed)));

    // 1-bit flip in ciphertext must fail AEAD authentication.
    let raw = std::fs::read_to_string(&path).expect("read");
    let mut json: serde_json::Value = serde_json::from_str(&raw).expect("parse");
    let ct_hex = json["ciphertext_hex"].as_str().expect("ct").to_string();
    let mut ct = hex::decode(&ct_hex).expect("hex");
    ct[0] ^= 0x01;
    json["ciphertext_hex"] = serde_json::Value::String(hex::encode(ct));
    std::fs::write(&path, serde_json::to_string_pretty(&json).expect("ser")).expect("write");

    let err = Wallet::load_encrypted(&path, "correct-horse-battery");
    assert!(matches!(err, Err(WalletError::DecryptFailed)));

    cleanup(&dir);
}

#[test]
fn tampered_tx_and_double_spend_are_rejected() {
    let dir = temp_dir("tx-tamper");
    let alice = Wallet::generate().expect("alice");
    let bob = Wallet::generate().expect("bob");
    let carol = Wallet::generate().expect("carol");

    let mut chain = Blockchain::init(&dir, Network::Devnet).expect("init");
    // Mine 3 blocks so block #1 coinbase is mature (devnet maturity = 2).
    for _ in 0..3 {
        let tpl = chain.create_block_template(alice.address());
        let mined = mine_block(tpl, Network::Devnet, 1);
        chain.add_block(mined.block).expect("add mined block");
    }

    // Build a legitimate spend from Alice to Bob.
    let txid = chain
        .create_and_submit_tx(&alice, bob.address(), 10 * QUANTA_PER_QCR, QUANTA_PER_QCR / 100)
        .expect("valid tx");

    // Double-spending the exact same UTXO in the mempool must be rejected.
    let legit_tx = chain
        .mempool
        .iter()
        .find(|t| t.txid() == txid)
        .expect("in mempool")
        .clone();
    let mut double_spend = legit_tx.clone();
    double_spend.outputs[0].recipient_hash = carol.address().pubkey_hash;
    // Re-sign with Alice so signature itself is valid; UTXO conflict must reject it.
    double_spend.sign_all(&alice.keypair).expect("resign");
    assert!(matches!(
        chain.add_to_mempool(double_spend),
        Err(ChainError::DoubleSpend)
    ));

    // Tampering with output amount without re-signing must fail ML-DSA-65 verification.
    let mut tampered = legit_tx.clone();
    tampered.outputs[0].amount += 1;
    assert!(matches!(
        tampered.validate_basic(),
        Err(TxError::InvalidSignature(0))
    ));

    // Wrong signer attempting to spend Alice's UTXO must fail pubkey hash check.
    let mut stolen = Transaction {
        version: TX_VERSION,
        inputs: vec![TxInput {
            prevout: legit_tx.inputs[0].prevout,
            algo_id: carol.keypair.algo_id,
            public_key: Vec::new(),
            signature: Vec::new(),
        }],
        outputs: vec![TxOutput::to_address(1 * QUANTA_PER_QCR, carol.address())],
        lock_time: chain.height(),
    };
    stolen.sign_all(&carol.keypair).expect("carol sign");
    assert!(stolen.validate_basic().is_ok()); // structurally valid sig by Carol
    let mut fresh_chain = Blockchain::load(&dir, None).expect("reload");
    fresh_chain.mempool.clear();
    assert!(matches!(
        fresh_chain.add_to_mempool(stolen),
        Err(ChainError::Tx(TxError::PubKeyMismatch(0)))
    ));

    cleanup(&dir);
}

#[test]
fn immature_coinbase_cannot_be_spent() {
    let dir = temp_dir("immature");
    let alice = Wallet::generate().expect("alice");
    let bob = Wallet::generate().expect("bob");

    let mut chain = Blockchain::init(&dir, Network::Devnet).expect("init");
    let tpl = chain.create_block_template(alice.address());
    let mined = mine_block(tpl, Network::Devnet, 1);
    chain.add_block(mined.block).expect("add #1");

    // Only 1 block mined (devnet maturity = 2), so Alice cannot spend yet.
    let res = chain.create_and_submit_tx(&alice, bob.address(), QUANTA_PER_QCR, QUANTA_PER_QCR / 100);
    assert!(matches!(res, Err(ChainError::InsufficientBalance { .. })));

    cleanup(&dir);
}

#[test]
fn excessive_coinbase_bad_merkle_and_bad_pow_are_rejected() {
    let dir = temp_dir("bad-blocks");
    let alice = Wallet::generate().expect("alice");
    let mut chain = Blockchain::init(&dir, Network::Devnet).expect("init");

    // 1. Excessive coinbase reward (+1 quanta over allowed subsidy).
    let mut overpaid = chain.create_block_template(alice.address());
    let max_subsidy = block_reward(1, chain.total_issued);
    overpaid.transactions[0].outputs[0].amount = max_subsidy + 1;
    overpaid.header.merkle_root = Block::compute_merkle_root(&overpaid.transactions);
    let mined_overpaid = mine_block(overpaid, Network::Devnet, 1);
    assert!(matches!(
        chain.add_block(mined_overpaid.block),
        Err(ChainError::ExcessiveCoinbase { .. })
    ));

    // 2. Tampered Merkle root on an otherwise mined block.
    let mut bad_merkle = chain.create_block_template(alice.address());
    bad_merkle.header.merkle_root[0] ^= 0xff;
    let mined_bad_merkle = mine_block(bad_merkle, Network::Devnet, 1);
    assert!(matches!(
        chain.add_block(mined_bad_merkle.block),
        Err(ChainError::BadMerkleRoot)
    ));

    // 3. Invalid PoW (skip mining).
    let mut unmined = chain.create_block_template(alice.address());
    unmined.header.bits = 0x10_00_ff_ff; // impossibly hard, fails bits check
    assert!(matches!(
        chain.add_block(unmined),
        Err(ChainError::BadBits { .. })
    ));

    cleanup(&dir);
}

#[test]
fn fork_choice_switches_only_to_heavier_valid_chain() {
    let dir_a = temp_dir("fork-a");
    let dir_b = temp_dir("fork-b");
    let alice = Wallet::generate().expect("alice");
    let bob = Wallet::generate().expect("bob");

    let mut chain_a = Blockchain::init(&dir_a, Network::Devnet).expect("init A");
    let mut chain_b = Blockchain::init(&dir_b, Network::Devnet).expect("init B");

    // Chain A mines 2 blocks.
    for _ in 0..2 {
        let tpl = chain_a.create_block_template(alice.address());
        chain_a
            .add_block(mine_block(tpl, Network::Devnet, 1).block)
            .expect("mine A");
    }

    // Chain B mines 3 blocks (heavier fork paying Bob).
    for _ in 0..3 {
        let tpl = chain_b.create_block_template(bob.address());
        chain_b
            .add_block(mine_block(tpl, Network::Devnet, 1).block)
            .expect("mine B");
    }

    // Trying to reorg B onto weaker A must return false (keep B).
    let reorg_b = chain_b
        .try_reorg(chain_a.blocks.clone())
        .expect("weaker reorg check");
    assert!(!reorg_b);
    assert_eq!(chain_b.height(), 3);

    // Trying to reorg A onto heavier B must return true (switch A -> B).
    let reorg_a = chain_a
        .try_reorg(chain_b.blocks.clone())
        .expect("heavier reorg check");
    assert!(reorg_a);
    assert_eq!(chain_a.height(), 3);
    assert_eq!(chain_a.tip().hash(), chain_b.tip().hash());
    assert!(chain_a.verify_full_chain().is_ok());

    cleanup(&dir_a);
    cleanup(&dir_b);
}

#[test]
fn mempool_rejects_fee_below_min_relay_fee() {
    let dir = temp_dir("low-fee");
    let alice = Wallet::generate().expect("alice");
    let bob = Wallet::generate().expect("bob");

    let mut chain = Blockchain::init(&dir, Network::Devnet).expect("init");
    for _ in 0..3 {
        let tpl = chain.create_block_template(alice.address());
        chain
            .add_block(mine_block(tpl, Network::Devnet, 1).block)
            .expect("mine");
    }

    // Fee of 0 and MIN_RELAY_FEE - 1 must both be rejected cleanly.
    let res_zero = chain.create_and_submit_tx(&alice, bob.address(), QUANTA_PER_QCR, 0);
    assert!(matches!(res_zero, Err(ChainError::FeeTooLow { .. })));

    let res_low =
        chain.create_and_submit_tx(&alice, bob.address(), QUANTA_PER_QCR, MIN_RELAY_FEE - 1);
    assert!(matches!(res_low, Err(ChainError::FeeTooLow { .. })));

    // Exact MIN_RELAY_FEE must be accepted.
    assert!(chain
        .create_and_submit_tx(&alice, bob.address(), QUANTA_PER_QCR, MIN_RELAY_FEE)
        .is_ok());

    cleanup(&dir);
}

#[test]
fn adversarial_parsers_never_panic() {
    let bad_addrs = [
        "",
        "qcr1",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "qcr1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
        &"x".repeat(512),
    ];
    for s in bad_addrs {
        assert!(Address::decode(s).is_err());
    }

    let bad_amounts = [
        "",
        "-5",
        "NaN",
        "1.2.3",
        "0.000000001",
        "10000000001",
        "99999999999999999999999999999",
    ];
    for s in bad_amounts {
        assert!(parse_qcr(s).is_err());
    }

    let bad_frames: &[&[u8]] = &[
        b"",
        b"{",
        b"null",
        b"\xff\xfe\xfd\x00\x01",
        br#"{"NewBlock":{"block":null}}"#,
    ];
    for frame in bad_frames {
        assert!(serde_json::from_slice::<WireMessage>(frame).is_err());
    }
}

#[test]
fn deep_reorg_over_max_depth_is_rejected() {
    let dir_a = temp_dir("deep-a");
    let dir_b = temp_dir("deep-b");
    let alice = Wallet::generate().expect("alice");
    let bob = Wallet::generate().expect("bob");

    let mut chain_a = Blockchain::init(&dir_a, Network::Devnet).expect("init A");
    let mut chain_b = Blockchain::init(&dir_b, Network::Devnet).expect("init B");

    // Diverge right after genesis by MAX_REORG_DEPTH + 1 blocks on A and +2 on B.
    let a_len = MAX_REORG_DEPTH + 1;
    let b_len = MAX_REORG_DEPTH + 2;
    for _ in 0..a_len {
        let tpl = chain_a.create_block_template(alice.address());
        chain_a
            .add_block(mine_block(tpl, Network::Devnet, 2).block)
            .expect("mine A");
    }
    for _ in 0..b_len {
        let tpl = chain_b.create_block_template(bob.address());
        chain_b
            .add_block(mine_block(tpl, Network::Devnet, 2).block)
            .expect("mine B");
    }

    // Chain A must reject the deep competing reorg (depth = 101 > 100).
    let res = chain_a.try_reorg(chain_b.blocks.clone());
    assert!(matches!(
        res,
        Err(ChainError::DeepReorgRejected { depth, max })
            if depth == a_len && max == MAX_REORG_DEPTH
    ));
    assert_eq!(chain_a.height(), a_len);

    cleanup(&dir_a);
    cleanup(&dir_b);
}
