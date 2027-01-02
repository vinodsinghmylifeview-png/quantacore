//! Hybrid post-quantum encrypted P2P transport (`X25519 + ML-KEM-768`).
//!
//! Protects node-to-node traffic against both classical and quantum
//! "harvest now, decrypt later" adversaries using:
//! - Classical key exchange: `X25519`
//! - Post-quantum KEM: NIST **FIPS 203 `ML-KEM-768`** (Kyber768)
//! - Key derivation: Domain-separated `BLAKE3` over both shared secrets + handshake transcript
//! - Authenticated encryption: `ChaCha20-Poly1305` with strict directional counter nonces

use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand_core::OsRng;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::TcpStream;
use thiserror::Error;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::Zeroize;

use crate::crypto::domain_hash;
use crate::params::Network;

const HANDSHAKE_VERSION: u8 = 1;
/// Hard frame size limit (12 MiB) — comfortably holds a max 2.5 MiB post-quantum block
/// serialized as JSON while bounding worst-case per-connection memory.
const MAX_FRAME_BYTES: usize = 12 * 1024 * 1024;
/// Tight pre-handshake frame cap (16 KiB) so unauthenticated peers cannot trigger large allocations.
const MAX_HANDSHAKE_FRAME_BYTES: usize = 16 * 1024;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("ML-KEM-768 operation failed")]
    KemFailed,
    #[error("handshake version mismatch: expected {HANDSHAKE_VERSION}, got {0}")]
    VersionMismatch(u8),
    #[error("peer is on a different network (expected id 0x{expected:02x}, got 0x{got:02x})")]
    NetworkMismatch { expected: u8, got: u8 },
    #[error("frame exceeds max allowed size ({0} bytes)")]
    FrameTooLarge(usize),
    #[error("AEAD encryption failed")]
    EncryptFailed,
    #[error("AEAD decryption/authentication failed")]
    DecryptFailed,
}

#[derive(Debug, Serialize, Deserialize)]
struct ClientHello {
    version: u8,
    network_id: u8,
    x25519_pk: [u8; 32],
    ml_kem_ek: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ServerHello {
    x25519_pk: [u8; 32],
    ml_kem_ct: Vec<u8>,
}

/// Encrypted, authenticated, replay-protected TCP channel between two QuantaCore peers.
pub struct SecureChannel {
    stream: TcpStream,
    send_cipher: ChaCha20Poly1305,
    recv_cipher: ChaCha20Poly1305,
    send_nonce: u64,
    recv_nonce: u64,
}

impl SecureChannel {
    /// Initiates a hybrid `X25519 + ML-KEM-768` handshake as the connecting client.
    pub fn client_handshake(mut stream: TcpStream, network: Network) -> Result<Self, TransportError> {
        let x_sk = EphemeralSecret::random_from_rng(OsRng);
        let x_pk = X25519PublicKey::from(&x_sk);

        let (ek, dk) = ml_kem_768::KG::try_keygen_with_rng(&mut OsRng)
            .map_err(|_| TransportError::KemFailed)?;
        let hello = ClientHello {
            version: HANDSHAKE_VERSION,
            network_id: network.id_byte(),
            x25519_pk: *x_pk.as_bytes(),
            ml_kem_ek: ek.into_bytes().to_vec(),
        };
        let hello_bytes = serde_json::to_vec(&hello)?;
        write_raw_frame(&mut stream, &hello_bytes)?;

        let server_bytes = read_raw_frame_capped(&mut stream, MAX_HANDSHAKE_FRAME_BYTES)?;
        let server_hello: ServerHello = serde_json::from_slice(&server_bytes)?;

        let peer_x_pk = X25519PublicKey::from(server_hello.x25519_pk);
        let mut x_ss = x_sk.diffie_hellman(&peer_x_pk).to_bytes();

        let ct_arr: [u8; ml_kem_768::CT_LEN] = server_hello
            .ml_kem_ct
            .as_slice()
            .try_into()
            .map_err(|_| TransportError::KemFailed)?;
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|_| TransportError::KemFailed)?;
        let mut kem_ss = dk.try_decaps(&ct).map_err(|_| TransportError::KemFailed)?.into_bytes();

        let (mut c2s, mut s2c) = derive_session_keys(&x_ss, &kem_ss, &hello_bytes, &server_bytes);
        x_ss.zeroize();
        kem_ss.zeroize();

        let send_cipher =
            ChaCha20Poly1305::new_from_slice(&c2s).map_err(|_| TransportError::EncryptFailed)?;
        let recv_cipher =
            ChaCha20Poly1305::new_from_slice(&s2c).map_err(|_| TransportError::DecryptFailed)?;
        c2s.zeroize();
        s2c.zeroize();

        Ok(Self {
            stream,
            send_cipher,
            recv_cipher,
            send_nonce: 0,
            recv_nonce: 0,
        })
    }

    /// Accepts a hybrid `X25519 + ML-KEM-768` handshake as the listening server.
    pub fn server_handshake(mut stream: TcpStream, network: Network) -> Result<Self, TransportError> {
        let hello_bytes = read_raw_frame_capped(&mut stream, MAX_HANDSHAKE_FRAME_BYTES)?;
        let hello: ClientHello = serde_json::from_slice(&hello_bytes)?;

        if hello.version != HANDSHAKE_VERSION {
            return Err(TransportError::VersionMismatch(hello.version));
        }
        if hello.network_id != network.id_byte() {
            return Err(TransportError::NetworkMismatch {
                expected: network.id_byte(),
                got: hello.network_id,
            });
        }

        let ek_arr: [u8; ml_kem_768::EK_LEN] = hello
            .ml_kem_ek
            .as_slice()
            .try_into()
            .map_err(|_| TransportError::KemFailed)?;
        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|_| TransportError::KemFailed)?;
        let (kem_ss_obj, ct) = ek
            .try_encaps_with_rng(&mut OsRng)
            .map_err(|_| TransportError::KemFailed)?;
        let mut kem_ss = kem_ss_obj.into_bytes();

        let x_sk = EphemeralSecret::random_from_rng(OsRng);
        let x_pk = X25519PublicKey::from(&x_sk);
        let peer_x_pk = X25519PublicKey::from(hello.x25519_pk);
        let mut x_ss = x_sk.diffie_hellman(&peer_x_pk).to_bytes();

        let server_hello = ServerHello {
            x25519_pk: *x_pk.as_bytes(),
            ml_kem_ct: ct.into_bytes().to_vec(),
        };
        let server_bytes = serde_json::to_vec(&server_hello)?;
        write_raw_frame(&mut stream, &server_bytes)?;

        let (mut c2s, mut s2c) = derive_session_keys(&x_ss, &kem_ss, &hello_bytes, &server_bytes);
        x_ss.zeroize();
        kem_ss.zeroize();

        // Server receives on c2s and sends on s2c.
        let recv_cipher =
            ChaCha20Poly1305::new_from_slice(&c2s).map_err(|_| TransportError::DecryptFailed)?;
        let send_cipher =
            ChaCha20Poly1305::new_from_slice(&s2c).map_err(|_| TransportError::EncryptFailed)?;
        c2s.zeroize();
        s2c.zeroize();

        Ok(Self {
            stream,
            send_cipher,
            recv_cipher,
            send_nonce: 0,
            recv_nonce: 0,
        })
    }

    /// Encrypts and sends a JSON-serialized protocol message.
    pub fn send_msg<T: Serialize>(&mut self, msg: &T) -> Result<(), TransportError> {
        let plaintext = serde_json::to_vec(msg)?;
        let nonce_bytes = counter_to_nonce(self.send_nonce);
        self.send_nonce = self.send_nonce.checked_add(1).ok_or(TransportError::EncryptFailed)?;
        let ciphertext = self
            .send_cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_slice())
            .map_err(|_| TransportError::EncryptFailed)?;
        write_raw_frame(&mut self.stream, &ciphertext)
    }

    /// Receives, authenticates, decrypts, and decodes a protocol message.
    pub fn recv_msg<T: DeserializeOwned>(&mut self) -> Result<T, TransportError> {
        let ciphertext = read_raw_frame(&mut self.stream)?;
        let nonce_bytes = counter_to_nonce(self.recv_nonce);
        self.recv_nonce = self.recv_nonce.checked_add(1).ok_or(TransportError::DecryptFailed)?;
        let plaintext = self
            .recv_cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
            .map_err(|_| TransportError::DecryptFailed)?;
        let msg = serde_json::from_slice(&plaintext)?;
        Ok(msg)
    }
}

fn counter_to_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    nonce
}

fn derive_session_keys(
    x25519_ss: &[u8; 32],
    ml_kem_ss: &[u8; 32],
    client_hello: &[u8],
    server_hello: &[u8],
) -> ([u8; 32], [u8; 32]) {
    let transcript = domain_hash("QCR-P2P-TRANSCRIPT-v1", &[client_hello, server_hello]);
    let c2s = domain_hash("QCR-P2P-C2S-v1", &[x25519_ss, ml_kem_ss, &transcript]);
    let s2c = domain_hash("QCR-P2P-S2C-v1", &[x25519_ss, ml_kem_ss, &transcript]);
    (c2s, s2c)
}

fn write_raw_frame(stream: &mut TcpStream, data: &[u8]) -> Result<(), TransportError> {
    if data.len() > MAX_FRAME_BYTES {
        return Err(TransportError::FrameTooLarge(data.len()));
    }
    let len = (data.len() as u32).to_le_bytes();
    stream.write_all(&len)?;
    stream.write_all(data)?;
    stream.flush()?;
    Ok(())
}

fn read_raw_frame(stream: &mut TcpStream) -> Result<Vec<u8>, TransportError> {
    read_raw_frame_capped(stream, MAX_FRAME_BYTES)
}

fn read_raw_frame_capped(stream: &mut TcpStream, max_bytes: usize) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > max_bytes {
        return Err(TransportError::FrameTooLarge(len));
    }
    // Grow buffer incrementally so a peer claiming a huge length without sending data
    // cannot force an immediate multi-megabyte allocation.
    let mut buf = Vec::with_capacity(len.min(64 * 1024));
    let mut remaining = len;
    let mut chunk = [0u8; 16 * 1024];
    while remaining > 0 {
        let to_read = remaining.min(chunk.len());
        stream.read_exact(&mut chunk[..to_read])?;
        buf.extend_from_slice(&chunk[..to_read]);
        remaining -= to_read;
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn hybrid_x25519_ml_kem_handshake_and_messaging() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = std::thread::spawn(move || {
            let (sock, _) = listener.accept().expect("accept");
            let mut ch = SecureChannel::server_handshake(sock, Network::Devnet).expect("server hs");
            let msg: String = ch.recv_msg().expect("recv");
            assert_eq!(msg, "quantum-safe ping");
            ch.send_msg(&"quantum-safe pong".to_string()).expect("send");
        });

        let sock = TcpStream::connect(addr).expect("connect");
        let mut ch = SecureChannel::client_handshake(sock, Network::Devnet).expect("client hs");
        ch.send_msg(&"quantum-safe ping".to_string()).expect("send");
        let reply: String = ch.recv_msg().expect("recv");
        assert_eq!(reply, "quantum-safe pong");

        server.join().expect("server thread");
    }
}
