// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The PON MACs' AES-128: AES-CMAC (RFC 4493), and the counter modes of a GEM
//! payload (G.984.3 12, G.9807.1 C.15.4)

/// A key or a cipher block
pub type Block = [u8; 16];

/// AES-128 under one key
pub trait Aes {
    fn new(key: &Block) -> Self;
    fn encrypt(&self, block: Block) -> Block;
}

fn xor(to: &mut [u8], with: &[u8]) {
    for (t, w) in to.iter_mut().zip(with) {
        *t ^= w;
    }
}

/// Multiply an AES-CMAC subkey by x in GF(2^128) (RFC 4493)
fn double(k: Block) -> Block {
    let k = u128::from_be_bytes(k);
    ((k << 1) ^ if k >> 127 != 0 { 0x87 } else { 0 }).to_be_bytes()
}

/// The AES-CMAC (RFC 4493) of `m` under `key`
pub fn cmac<A: Aes>(key: &Block, m: &[u8]) -> Block {
    let aes = A::new(key);
    let mut subkey = double(aes.encrypt([0; 16]));
    let mut x = [0; 16];
    let (head, last) = m.split_at(m.len().saturating_sub(1) / 16 * 16);
    for block in head.chunks(16) {
        xor(&mut x, block);
        x = aes.encrypt(x);
    }
    // a short or empty last block is padded and takes the second subkey
    if last.len() < 16 {
        x[last.len()] ^= 0x80;
        subkey = double(subkey);
    }
    xor(&mut x, last);
    xor(&mut x, &subkey);
    aes.encrypt(x)
}

const G_CTR_MASK: u64 = (1 << 46) - 1;

/// GPON's counter block: the 46-bit crypto counter three times over, the top 10
/// of the 138 bits dropped (G.984.3 12.2)
fn g_block(ctr: u64) -> Block {
    let ctr = u128::from(ctr & G_CTR_MASK);
    ((ctr << 92) | (ctr << 46) | ctr).to_be_bytes()
}

enum Counter {
    /// The crypto counter, which counts, and not the block
    Gpon(u64),
    /// The block, which counts as one 128-bit number (SP 800-38A B.1, as
    /// G.9807.1 C.15.4.1 says)
    Xgs(u128),
}

/// What a GEM payload is encrypted or decrypted with
pub struct Cipher {
    key: Block,
    first: Counter,
}

impl Cipher {
    /// For a GPON GEM payload, `ctr` the crypto counter of its header
    pub fn gpon(key: Block, ctr: u64) -> Self {
        let first = Counter::Gpon(ctr);
        Self { key, first }
    }

    /// For an XGEM payload, `ctr` SFC bits 49:0 above the header's 14-bit block
    /// number: the first counter block is `ctr` then `ctr` again downstream, its
    /// complement upstream (`up`; G.9807.1 C.15.4.3)
    pub fn xgs(key: Block, ctr: u64, up: bool) -> Self {
        let low = if up { !ctr } else { ctr };
        let first = Counter::Xgs((u128::from(ctr) << 64) | u128::from(low));
        Self { key, first }
    }

    /// Encrypt or decrypt the payload in place
    pub fn apply<A: Aes>(&self, payload: &mut [u8]) {
        let aes = A::new(&self.key);
        for (i, p) in payload.chunks_mut(16).enumerate() {
            let block = match self.first {
                Counter::Gpon(ctr) => g_block(ctr.wrapping_add(i as u64)),
                Counter::Xgs(block) => block.wrapping_add(i as u128).to_be_bytes(),
            };
            xor(p, &aes.encrypt(block));
        }
    }
}
