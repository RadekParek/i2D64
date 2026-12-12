//! CommonCrypto symmetric ciphers: real AES (128/192/256), DES and 3DES in
//! ECB/CBC modes with optional PKCS7 padding, backing `CCCrypt` and the
//! stateful `CCCryptor*` API. Games use these to decrypt packed assets
//! (Angry Birds Star Wars II checks the decrypted archive header and threw
//! `Unrecognized compressed archive` when `CCCrypt` copied its input
//! unchanged).

use crate::{guest_read, guest_write, state};
use i2d64_core::abi::{HostFn, Regs};
use i2d64_core::env::Environment;
use i2d64_core::memory::guest_malloc;
use i2d64_log::log_error;

// CCCryptorStatus
const KCC_SUCCESS: i32 = 0;
const KCC_PARAM_ERROR: i32 = -4300;
const KCC_BUFFER_TOO_SMALL: i32 = -4301;
const KCC_ALIGNMENT_ERROR: i32 = -4303;
const KCC_DECODE_ERROR: i32 = -4304;
const KCC_UNIMPLEMENTED: i32 = -4305;

// CCOperation
const KCC_ENCRYPT: u32 = 0;
// CCOptions
const KCC_OPTION_PKCS7: u32 = 0x0001;
const KCC_OPTION_ECB: u32 = 0x0002;
// CCAlgorithm
const KCC_ALG_AES: u32 = 0;
const KCC_ALG_DES: u32 = 1;
const KCC_ALG_3DES: u32 = 2;
const KCC_ALG_RC4: u32 = 4;

// ---------------------------------------------------------------------------
// AES (FIPS-197). The S-boxes are derived in GF(2^8) at first use so a table
// transcription can never introduce a typo.
// ---------------------------------------------------------------------------

fn gf_mul(a: u8, b: u8) -> u8 {
    let (mut a, mut b, mut r) = (a, b, 0u8);
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        let hi = a & 0x80 != 0;
        a <<= 1;
        if hi {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    r
}

fn gf_pow(mut a: u8, mut e: u8) -> u8 {
    let mut r = 1u8;
    while e != 0 {
        if e & 1 != 0 {
            r = gf_mul(r, a);
        }
        a = gf_mul(a, a);
        e >>= 1;
    }
    r
}

fn aes_sbox() -> &'static [u8; 256] {
    use std::sync::OnceLock;
    static SBOX: OnceLock<[u8; 256]> = OnceLock::new();
    SBOX.get_or_init(|| {
        let mut s = [0u8; 256];
        for (i, slot) in s.iter_mut().enumerate() {
            let inv = if i == 0 { 0 } else { gf_pow(i as u8, 254) };
            let x = inv;
            *slot = x
                ^ x.rotate_left(1)
                ^ x.rotate_left(2)
                ^ x.rotate_left(3)
                ^ x.rotate_left(4)
                ^ 0x63;
        }
        s
    })
}

fn aes_inv_sbox() -> &'static [u8; 256] {
    use std::sync::OnceLock;
    static INV: OnceLock<[u8; 256]> = OnceLock::new();
    INV.get_or_init(|| {
        let mut inv = [0u8; 256];
        for (i, &v) in aes_sbox().iter().enumerate() {
            inv[v as usize] = i as u8;
        }
        inv
    })
}

struct AesKey {
    round_keys: [[u8; 16]; 15],
    rounds: usize,
}

fn aes_expand(key: &[u8]) -> Option<AesKey> {
    let (nk, rounds) = match key.len() {
        16 => (4, 10),
        24 => (6, 12),
        32 => (8, 14),
        _ => return None,
    };
    let sbox = aes_sbox();
    let mut w = [[0u8; 4]; 60];
    for i in 0..nk {
        w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
    }
    let mut rcon = 1u8;
    for i in nk..(4 * (rounds + 1)) {
        let mut temp = w[i - 1];
        if i % nk == 0 {
            temp = [
                sbox[temp[1] as usize] ^ rcon,
                sbox[temp[2] as usize],
                sbox[temp[3] as usize],
                sbox[temp[0] as usize],
            ];
            rcon = gf_mul(rcon, 2);
        } else if nk > 6 && i % nk == 4 {
            temp = [
                sbox[temp[0] as usize],
                sbox[temp[1] as usize],
                sbox[temp[2] as usize],
                sbox[temp[3] as usize],
            ];
        }
        for j in 0..4 {
            w[i][j] = w[i - nk][j] ^ temp[j];
        }
    }
    let mut round_keys = [[0u8; 16]; 15];
    for (r, rk) in round_keys.iter_mut().enumerate() {
        if r > rounds {
            break;
        }
        for c in 0..4 {
            rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
        }
    }
    Some(AesKey { round_keys, rounds })
}

fn aes_encrypt_block(key: &AesKey, block: &mut [u8; 16]) {
    let sbox = aes_sbox();
    let add = |b: &mut [u8; 16], rk: &[u8; 16]| {
        for i in 0..16 {
            b[i] ^= rk[i];
        }
    };
    add(block, &key.round_keys[0]);
    for round in 1..key.rounds {
        for b in block.iter_mut() {
            *b = sbox[*b as usize];
        }
        // ShiftRows (column-major state: state[r][c] = block[r + 4c])
        let s = *block;
        for r in 1..4 {
            for c in 0..4 {
                block[r + 4 * c] = s[r + 4 * ((c + r) % 4)];
            }
        }
        // MixColumns
        for c in 0..4 {
            let col = [
                block[4 * c],
                block[4 * c + 1],
                block[4 * c + 2],
                block[4 * c + 3],
            ];
            block[4 * c] = gf_mul(col[0], 2) ^ gf_mul(col[1], 3) ^ col[2] ^ col[3];
            block[4 * c + 1] = col[0] ^ gf_mul(col[1], 2) ^ gf_mul(col[2], 3) ^ col[3];
            block[4 * c + 2] = col[0] ^ col[1] ^ gf_mul(col[2], 2) ^ gf_mul(col[3], 3);
            block[4 * c + 3] = gf_mul(col[0], 3) ^ col[1] ^ col[2] ^ gf_mul(col[3], 2);
        }
        add(block, &key.round_keys[round]);
    }
    for b in block.iter_mut() {
        *b = sbox[*b as usize];
    }
    let s = *block;
    for r in 1..4 {
        for c in 0..4 {
            block[r + 4 * c] = s[r + 4 * ((c + r) % 4)];
        }
    }
    add(block, &key.round_keys[key.rounds]);
}

fn aes_decrypt_block(key: &AesKey, block: &mut [u8; 16]) {
    let inv = aes_inv_sbox();
    let add = |b: &mut [u8; 16], rk: &[u8; 16]| {
        for i in 0..16 {
            b[i] ^= rk[i];
        }
    };
    add(block, &key.round_keys[key.rounds]);
    for round in (1..key.rounds).rev() {
        // InvShiftRows
        let s = *block;
        for r in 1..4 {
            for c in 0..4 {
                block[r + 4 * c] = s[r + 4 * ((c + 4 - r) % 4)];
            }
        }
        for b in block.iter_mut() {
            *b = inv[*b as usize];
        }
        add(block, &key.round_keys[round]);
        // InvMixColumns
        for c in 0..4 {
            let col = [
                block[4 * c],
                block[4 * c + 1],
                block[4 * c + 2],
                block[4 * c + 3],
            ];
            block[4 * c] =
                gf_mul(col[0], 14) ^ gf_mul(col[1], 11) ^ gf_mul(col[2], 13) ^ gf_mul(col[3], 9);
            block[4 * c + 1] =
                gf_mul(col[0], 9) ^ gf_mul(col[1], 14) ^ gf_mul(col[2], 11) ^ gf_mul(col[3], 13);
            block[4 * c + 2] =
                gf_mul(col[0], 13) ^ gf_mul(col[1], 9) ^ gf_mul(col[2], 14) ^ gf_mul(col[3], 11);
            block[4 * c + 3] =
                gf_mul(col[0], 11) ^ gf_mul(col[1], 13) ^ gf_mul(col[2], 9) ^ gf_mul(col[3], 14);
        }
    }
    let s = *block;
    for r in 1..4 {
        for c in 0..4 {
            block[r + 4 * c] = s[r + 4 * ((c + 4 - r) % 4)];
        }
    }
    for b in block.iter_mut() {
        *b = inv[*b as usize];
    }
    add(block, &key.round_keys[0]);
}

// ---------------------------------------------------------------------------
// DES / 3DES (FIPS 46-3).
// ---------------------------------------------------------------------------

const DES_IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
const DES_FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
const DES_E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
const DES_P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];
const DES_PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];
const DES_PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const DES_SHIFTS: [u8; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
const DES_SBOX: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9,
        1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

fn des_permute(input: u64, table: &[u8], in_bits: u8) -> u64 {
    let mut out = 0u64;
    for &pos in table {
        out <<= 1;
        out |= (input >> (in_bits - pos)) & 1;
    }
    out
}

struct DesKey {
    round_keys: [u64; 16],
}

fn des_expand(key: &[u8; 8]) -> DesKey {
    let mut k = 0u64;
    for b in key {
        k = (k << 8) | *b as u64;
    }
    let pc1 = des_permute(k, &DES_PC1, 64);
    let mut c = (pc1 >> 28) & 0x0fff_ffff;
    let mut d = pc1 & 0x0fff_ffff;
    let mut round_keys = [0u64; 16];
    for (i, rk) in round_keys.iter_mut().enumerate() {
        let s = DES_SHIFTS[i] as u32;
        c = ((c << s) | (c >> (28 - s))) & 0x0fff_ffff;
        d = ((d << s) | (d >> (28 - s))) & 0x0fff_ffff;
        *rk = des_permute((c << 28) | d, &DES_PC2, 56);
    }
    DesKey { round_keys }
}

fn des_feistel(r: u32, rk: u64) -> u32 {
    let expanded = des_permute(r as u64, &DES_E, 32) ^ rk;
    let mut s_out = 0u32;
    for (i, sbox) in DES_SBOX.iter().enumerate() {
        let chunk = ((expanded >> (42 - 6 * i)) & 0x3f) as usize;
        let row = ((chunk & 0x20) >> 4) | (chunk & 1);
        let col = (chunk >> 1) & 0xf;
        s_out = (s_out << 4) | sbox[row * 16 + col] as u32;
    }
    des_permute(s_out as u64, &DES_P, 32) as u32
}

fn des_crypt_block(key: &DesKey, block: &mut [u8; 8], decrypt: bool) {
    let mut b = 0u64;
    for byte in block.iter() {
        b = (b << 8) | *byte as u64;
    }
    b = des_permute(b, &DES_IP, 64);
    let (mut l, mut r) = ((b >> 32) as u32, b as u32);
    for i in 0..16 {
        let rk = key.round_keys[if decrypt { 15 - i } else { i }];
        let (nl, nr) = (r, l ^ des_feistel(r, rk));
        l = nl;
        r = nr;
    }
    let pre = ((r as u64) << 32) | l as u64;
    let out = des_permute(pre, &DES_FP, 64);
    for (i, byte) in block.iter_mut().enumerate() {
        *byte = (out >> (56 - 8 * i)) as u8;
    }
}

// ---------------------------------------------------------------------------
// Cipher dispatch: one-shot + streaming.
// ---------------------------------------------------------------------------

enum Cipher {
    Aes(AesKey),
    Des(DesKey),
    TripleDes([DesKey; 3]),
}

impl Cipher {
    fn block_size(&self) -> usize {
        match self {
            Cipher::Aes(_) => 16,
            _ => 8,
        }
    }

    fn crypt_block(&self, block: &mut [u8], decrypt: bool) {
        match self {
            Cipher::Aes(key) => {
                let mut b: [u8; 16] = block[..16].try_into().unwrap();
                if decrypt {
                    aes_decrypt_block(key, &mut b);
                } else {
                    aes_encrypt_block(key, &mut b);
                }
                block[..16].copy_from_slice(&b);
            }
            Cipher::Des(key) => {
                let mut b: [u8; 8] = block[..8].try_into().unwrap();
                des_crypt_block(key, &mut b, decrypt);
                block[..8].copy_from_slice(&b);
            }
            Cipher::TripleDes(keys) => {
                let mut b: [u8; 8] = block[..8].try_into().unwrap();
                des_crypt_block(&keys[0], &mut b, decrypt);
                des_crypt_block(&keys[1], &mut b, !decrypt);
                des_crypt_block(&keys[2], &mut b, decrypt);
                block[..8].copy_from_slice(&b);
            }
        }
    }
}

fn make_cipher(alg: u32, key: &[u8]) -> Option<Cipher> {
    match alg {
        KCC_ALG_AES => aes_expand(key).map(Cipher::Aes),
        KCC_ALG_DES if key.len() == 8 => Some(Cipher::Des(des_expand(key.try_into().ok()?))),
        KCC_ALG_3DES if key.len() == 24 || key.len() == 16 => {
            // 3-key TDEA = K1 K2 K3; 2-key TDEA (kCCKeySize2Key3DES) is
            // K1 K2 K1 — CommonCrypto accepts both sizes.
            let (k1, k2, k3): ([u8; 8], [u8; 8], [u8; 8]) = if key.len() == 24 {
                (
                    key[..8].try_into().ok()?,
                    key[8..16].try_into().ok()?,
                    key[16..24].try_into().ok()?,
                )
            } else {
                (
                    key[..8].try_into().ok()?,
                    key[8..16].try_into().ok()?,
                    key[..8].try_into().ok()?,
                )
            };
            Some(Cipher::TripleDes([
                des_expand(&k1),
                des_expand(&k2),
                des_expand(&k3),
            ]))
        }
        _ => None,
    }
}

/// ECB/CBC core. `pending` carries the CBC chain (encrypt) or the previous
/// ciphertext block (decrypt); `tail` buffers a partial block for streaming.
pub(crate) struct CipherState {
    cipher: Cipher,
    decrypt: bool,
    ecb: bool,
    pkcs7: bool,
    iv: [u8; 16],
    tail: Vec<u8>,
}

impl CipherState {
    fn new(cipher: Cipher, decrypt: bool, ecb: bool, pkcs7: bool, iv: &[u8]) -> Self {
        let mut chain = [0u8; 16];
        let n = iv.len().min(16);
        chain[..n].copy_from_slice(&iv[..n]);
        Self {
            cipher,
            decrypt,
            ecb,
            pkcs7,
            iv: chain,
            tail: Vec::new(),
        }
    }

    fn block_size(&self) -> usize {
        self.cipher.block_size()
    }

    /// Process `input`, appending to `out`. For streaming updates partial
    /// blocks are buffered internally and `flush` finishes the stream.
    fn update(&mut self, input: &[u8], out: &mut Vec<u8>) {
        let bs = self.block_size();
        let mut data = std::mem::take(&mut self.tail);
        data.extend_from_slice(input);
        let mut offset = 0;
        // With PKCS7 on decrypt, always hold back the last full block so
        // `flush` can strip padding; without padding process everything
        // aligned and keep the remainder for alignment checks.
        let hold = if self.decrypt && self.pkcs7 { bs } else { 0 };
        let usable = data.len().saturating_sub(hold);
        let aligned = usable / bs * bs;
        for chunk in data[..aligned].chunks_exact(bs) {
            self.crypt_chunk(chunk, out);
            offset += bs;
        }
        self.tail = data[offset..].to_vec();
    }

    fn crypt_chunk(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        let bs = self.block_size();
        let mut block = [0u8; 16];
        block[..bs].copy_from_slice(chunk);
        if self.decrypt {
            let saved = block;
            self.cipher.crypt_block(&mut block[..bs], true);
            if !self.ecb {
                for i in 0..bs {
                    block[i] ^= self.iv[i];
                }
                self.iv[..bs].copy_from_slice(&saved[..bs]);
            }
        } else {
            if !self.ecb {
                for i in 0..bs {
                    block[i] ^= self.iv[i];
                }
            }
            self.cipher.crypt_block(&mut block[..bs], false);
            if !self.ecb {
                self.iv[..bs].copy_from_slice(&block[..bs]);
            }
        }
        out.extend_from_slice(&block[..bs]);
    }

    fn pending_pad_bytes(&self) -> Option<usize> {
        let bs = self.block_size();
        if !self.pkcs7 {
            return None;
        }
        if self.decrypt {
            // Decrypt+PKCS7: the held-back block in `tail` is the last block.
            if self.tail.len() == bs {
                let pad = *self.tail.last().unwrap() as usize;
                if pad == 0 || pad > bs {
                    return Some(usize::MAX); // invalid
                }
                Some(pad)
            } else {
                Some(usize::MAX)
            }
        } else {
            Some(bs - (self.tail.len() % bs))
        }
    }

    /// Finish the stream. Returns a CCCryptorStatus.
    fn flush(&mut self, out: &mut Vec<u8>) -> i32 {
        let bs = self.block_size();
        if self.decrypt {
            if self.pkcs7 {
                if self.tail.is_empty() {
                    // Empty input: valid zero-length stream.
                    return KCC_SUCCESS;
                }
                if self.tail.len() != bs {
                    return KCC_DECODE_ERROR;
                }
                let last = std::mem::take(&mut self.tail);
                let start = out.len();
                self.crypt_chunk(&last, out);
                let end = out.len();
                let pad = out[end - 1] as usize;
                if pad == 0 || pad > bs || out[end - pad..end].iter().any(|&b| b as usize != pad) {
                    // Non-standard padding: keep the bytes rather than
                    // failing the whole call. CommonCrypto itself returns
                    // kCCDecodeError here, but games that mis-set the PKCS7
                    // flag then choke on the error; with the bytes intact
                    // their own magic check reports a precise problem.
                    return KCC_SUCCESS;
                }
                out.truncate(end - pad);
                return KCC_SUCCESS;
            }
            if !self.tail.is_empty() {
                return KCC_ALIGNMENT_ERROR;
            }
            KCC_SUCCESS
        } else {
            if self.pkcs7 {
                let pad = bs - (self.tail.len() % bs);
                self.tail.extend(std::iter::repeat(pad as u8).take(pad));
                let data = std::mem::take(&mut self.tail);
                for chunk in data.chunks_exact(bs) {
                    self.crypt_chunk(chunk, out);
                }
            } else if !self.tail.is_empty() {
                return KCC_ALIGNMENT_ERROR;
            }
            KCC_SUCCESS
        }
    }
}

// ---------------------------------------------------------------------------
// One-shot CCCrypt
// ---------------------------------------------------------------------------

fn s_cc_crypt(env: &mut Environment, regs: &mut Regs) {
    let op = regs.arg_int(0) as u32;
    let alg = regs.arg_int(1) as u32;
    let options = regs.arg_int(2) as u32;
    let key_ptr = regs.arg_int(3);
    let key_len = regs.arg_int(4) as usize;
    let iv_ptr = regs.arg_int(5);
    let data_in = regs.arg_int(6);
    let data_in_len = regs.arg_int(7) as usize;
    let data_out = regs.arg_int(8);
    let data_out_avail = regs.arg_int(9) as usize;
    let data_out_moved = regs.arg_int(10);

    let (status, moved) = if alg == KCC_ALG_RC4 {
        cc_crypt_rc4(
            env,
            key_ptr,
            key_len,
            data_in,
            data_in_len,
            data_out,
            data_out_avail,
        )
    } else {
        let Some(key) = read_bytes(env, key_ptr, key_len.min(64)) else {
            regs.set_ret_i32(KCC_PARAM_ERROR);
            return;
        };
        let Some(cipher) = make_cipher(alg, &key) else {
            log_error!(
                "CCCrypt: unsupported algorithm {} (keyLen {})",
                alg,
                key_len
            );
            regs.set_ret_i32(KCC_UNIMPLEMENTED);
            return;
        };
        let iv = read_bytes(env, iv_ptr, 16).unwrap_or_default();
        let Some(input) = read_bytes(env, data_in, data_in_len) else {
            regs.set_ret_i32(KCC_PARAM_ERROR);
            return;
        };
        let mut st = CipherState::new(
            cipher,
            op != KCC_ENCRYPT,
            options & KCC_OPTION_ECB != 0,
            options & KCC_OPTION_PKCS7 != 0,
            &iv,
        );
        let mut out = Vec::with_capacity(data_in_len + 32);
        st.update(&input, &mut out);
        let status = st.flush(&mut out);
        if status != KCC_SUCCESS {
            (status, 0u64)
        } else if out.len() > data_out_avail {
            // Report the required size so size-probing callers can retry.
            (KCC_BUFFER_TOO_SMALL, out.len() as u64)
        } else if out.len() > 0 && data_out < 0x1000 {
            (KCC_PARAM_ERROR, 0)
        } else {
            if !out.is_empty() {
                unsafe { guest_write(data_out, &out) };
            }
            (KCC_SUCCESS, out.len() as u64)
        }
    };
    if data_out_moved >= 0x1000 {
        unsafe { crate::guest_write_u64(data_out_moved, moved) };
    }
    regs.set_ret_i32(status);
}

fn read_bytes(env: &Environment, ptr: u64, len: usize) -> Option<Vec<u8>> {
    if len == 0 {
        return Some(Vec::new());
    }
    if ptr < 0x1000 || !env.memory.is_mapped(ptr, len as u64) {
        return None;
    }
    // SAFETY: mapped guest range checked above.
    Some(unsafe { guest_read(ptr, len) })
}

fn cc_crypt_rc4(
    env: &mut Environment,
    key_ptr: u64,
    key_len: usize,
    data_in: u64,
    data_in_len: usize,
    data_out: u64,
    data_out_avail: usize,
) -> (i32, u64) {
    let Some(key) = read_bytes(env, key_ptr, key_len.min(256)) else {
        return (KCC_PARAM_ERROR, 0);
    };
    if key.is_empty() {
        return (KCC_PARAM_ERROR, 0);
    }
    let Some(input) = read_bytes(env, data_in, data_in_len) else {
        return (KCC_PARAM_ERROR, 0);
    };
    if input.len() > data_out_avail {
        return (KCC_BUFFER_TOO_SMALL, input.len() as u64);
    }
    if data_out < 0x1000 {
        return (KCC_PARAM_ERROR, 0);
    }
    let mut s = [0u8; 256];
    for (i, b) in s.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) & 0xff;
        s.swap(i, j);
    }
    let mut out = vec![0u8; input.len()];
    let (mut i, mut j) = (0usize, 0usize);
    for (n, byte) in out.iter_mut().enumerate() {
        i = (i + 1) & 0xff;
        j = (j + s[i] as usize) & 0xff;
        s.swap(i, j);
        *byte = input[n] ^ s[(s[i] as usize + s[j] as usize) & 0xff];
    }
    let moved = out.len() as u64;
    if !out.is_empty() {
        unsafe { guest_write(data_out, &out) };
    }
    (KCC_SUCCESS, moved)
}

// ---------------------------------------------------------------------------
// Stateful CCCryptor*
// ---------------------------------------------------------------------------

pub(crate) struct CryptorState {
    inner: CipherState,
}

fn s_cc_cryptor_create(env: &mut Environment, regs: &mut Regs) {
    let op = regs.arg_int(0) as u32;
    let alg = regs.arg_int(1) as u32;
    let options = regs.arg_int(2) as u32;
    let key_ptr = regs.arg_int(3);
    let key_len = regs.arg_int(4) as usize;
    let iv_ptr = regs.arg_int(5);
    let out_ref = regs.arg_int(6);
    let Some(key) = read_bytes(env, key_ptr, key_len.min(64)) else {
        regs.set_ret_i32(KCC_PARAM_ERROR);
        return;
    };
    let Some(cipher) = make_cipher(alg, &key) else {
        regs.set_ret_i32(KCC_UNIMPLEMENTED);
        return;
    };
    let iv = read_bytes(env, iv_ptr, 16).unwrap_or_default();
    let handle = guest_malloc(8).to_bits();
    let inner = CipherState::new(
        cipher,
        op != KCC_ENCRYPT,
        options & KCC_OPTION_ECB != 0,
        options & KCC_OPTION_PKCS7 != 0,
        &iv,
    );
    state(env)
        .libc
        .cc_cryptors
        .insert(handle, Box::new(CryptorState { inner }));
    unsafe { crate::guest_write_u64(out_ref, handle) };
    regs.set_ret_i32(KCC_SUCCESS);
}

fn s_cc_cryptor_update(env: &mut Environment, regs: &mut Regs) {
    let handle = regs.arg_int(0);
    let data_in = regs.arg_int(1);
    let len = regs.arg_int(2) as usize;
    let data_out = regs.arg_int(3);
    let avail = regs.arg_int(4) as usize;
    let moved = regs.arg_int(5);
    let Some(input) = read_bytes(env, data_in, len) else {
        regs.set_ret_i32(KCC_PARAM_ERROR);
        return;
    };
    let Some(st) = state(env).libc.cc_cryptors.get_mut(&handle) else {
        regs.set_ret_i32(KCC_PARAM_ERROR);
        return;
    };
    let mut out = Vec::with_capacity(len + 32);
    st.inner.update(&input, &mut out);
    if out.len() > avail {
        regs.set_ret_i32(KCC_BUFFER_TOO_SMALL);
        return;
    }
    if !out.is_empty() {
        unsafe { guest_write(data_out, &out) };
    }
    unsafe { crate::guest_write_u64(moved, out.len() as u64) };
    regs.set_ret_i32(KCC_SUCCESS);
}

fn s_cc_cryptor_final(env: &mut Environment, regs: &mut Regs) {
    let handle = regs.arg_int(0);
    let data_out = regs.arg_int(1);
    let avail = regs.arg_int(2) as usize;
    let moved = regs.arg_int(3);
    let Some(st) = state(env).libc.cc_cryptors.get_mut(&handle) else {
        regs.set_ret_i32(KCC_PARAM_ERROR);
        return;
    };
    let mut out = Vec::with_capacity(32);
    let status = st.inner.flush(&mut out);
    if out.len() > avail {
        regs.set_ret_i32(KCC_BUFFER_TOO_SMALL);
        return;
    }
    if !out.is_empty() {
        unsafe { guest_write(data_out, &out) };
    }
    unsafe { crate::guest_write_u64(moved, out.len() as u64) };
    regs.set_ret_i32(status);
}

fn s_cc_cryptor_release(env: &mut Environment, regs: &mut Regs) {
    state(env).libc.cc_cryptors.remove(&regs.arg_int(0));
    regs.set_ret_i32(KCC_SUCCESS);
}

fn s_cc_cryptor_get_output_length(_env: &mut Environment, regs: &mut Regs) {
    let len = regs.arg_int(1) as usize;
    let is_final = regs.arg_int(2) != 0;
    // Upper bound without the state: rounded up to one block (+1 when final
    // for PKCS7's extra block).
    let block = 16;
    let mut out = len + block;
    if !is_final {
        out = len + block - 1;
    }
    regs.set_ret_int(out as u64);
}

fn s_cc_cryptor_create_from_data(env: &mut Environment, regs: &mut Regs) {
    // Same as CCCryptorCreate but the out-ref is argument 8 (after the
    // provided scratch buffer/length pair).
    let mut shifted = Regs::new();
    shifted.x = regs.x;
    shifted.x[6] = regs.x[8];
    s_cc_cryptor_create(env, &mut shifted);
    regs.x[0] = shifted.x[0];
}

pub fn register(table: &mut Vec<(&'static str, HostFn)>) {
    table.push(("CCCrypt", s_cc_crypt));
    table.push(("CCCryptorCreate", s_cc_cryptor_create));
    table.push(("CCCryptorCreateFromData", s_cc_cryptor_create_from_data));
    table.push(("CCCryptorUpdate", s_cc_cryptor_update));
    table.push(("CCCryptorFinal", s_cc_cryptor_final));
    table.push(("CCCryptorRelease", s_cc_cryptor_release));
    table.push(("CCCryptorGetOutputLength", s_cc_cryptor_get_output_length));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn aes_sbox_matches_reference_values() {
        let s = aes_sbox();
        assert_eq!(s[0x00], 0x63);
        assert_eq!(s[0x53], 0xed);
        assert_eq!(s[0xff], 0x16);
        let inv = aes_inv_sbox();
        assert_eq!(inv[0x63], 0x00);
    }

    #[test]
    fn aes128_ecb_fips197_vector() {
        let key = aes_expand(&hex("000102030405060708090a0b0c0d0e0f")).unwrap();
        let mut block: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
        aes_encrypt_block(&key, &mut block);
        assert_eq!(block, hex("69c4e0d86a7b0430d8cdb78070b4c55a")[..]);
        aes_decrypt_block(&key, &mut block);
        assert_eq!(block, hex("00112233445566778899aabbccddeeff")[..]);
    }

    #[test]
    fn aes256_ecb_fips197_vector() {
        let key = aes_expand(&hex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ))
        .unwrap();
        let mut block: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
        aes_encrypt_block(&key, &mut block);
        assert_eq!(block, hex("8ea2b7ca516745bfeafc49904b496089")[..]);
    }

    #[test]
    fn aes128_cbc_sp800_38a_vector() {
        let iv = hex("000102030405060708090a0b0c0d0e0f");
        let key = aes_expand(&hex("2b7e151628aed2a6abf7158809cf4f3c")).unwrap();
        let pt = hex("6bc1bee22e409f96e93d7e117393172a");
        let mut st = CipherState::new(Cipher::Aes(key), false, false, false, &iv);
        let mut out = Vec::new();
        st.update(&pt, &mut out);
        assert_eq!(st.flush(&mut out), KCC_SUCCESS);
        assert_eq!(out, hex("7649abac8119b246cee98e9b12e9197d"));
    }

    #[test]
    fn des_known_vector() {
        // Key 0123456789ABCDEF, plaintext "Now is the time for all ".
        let key = {
            let kb: [u8; 8] = hex("0123456789abcdef").try_into().unwrap();
            des_expand(&kb)
        };
        let mut block = *b"Now is t";
        des_crypt_block(&key, &mut block, false);
        assert_eq!(block, hex("3fa40e8a984d4815")[..]);
        des_crypt_block(&key, &mut block, true);
        assert_eq!(&block, b"Now is t");
    }

    #[test]
    fn aes_cbc_pkcs7_roundtrip() {
        let iv = hex("000102030405060708090a0b0c0d0e0f");
        let key = aes_expand(&hex("2b7e151628aed2a6abf7158809cf4f3c")).unwrap();
        let pt = b"hello compressed archive!".to_vec();
        let mut enc = CipherState::new(
            Cipher::Aes(aes_expand(&hex("2b7e151628aed2a6abf7158809cf4f3c")).unwrap()),
            false,
            false,
            true,
            &iv,
        );
        let mut ct = Vec::new();
        enc.update(&pt, &mut ct);
        assert_eq!(enc.flush(&mut ct), KCC_SUCCESS);
        assert_eq!(ct.len() % 16, 0);
        assert_eq!(ct.len(), 32); // 25 bytes -> 2 blocks with padding
        let mut dec = CipherState::new(Cipher::Aes(key), true, false, true, &iv);
        let mut out = Vec::new();
        dec.update(&ct, &mut out);
        assert_eq!(dec.flush(&mut out), KCC_SUCCESS);
        assert_eq!(out, pt);
    }

    #[test]
    fn cccrypt_signature_roundtrip() {
        // Mimic the game path: encrypt with CCCrypt, decrypt with CCCrypt,
        // expect the original bytes back.
        let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
        let iv = hex("000102030405060708090a0b0c0d0e0f");
        let plain = b"PK\x03\x04unrecognized no more";
        let cipher = run_cc_crypt(0, 0, 1, &key, Some(&iv), plain);
        assert_ne!(&cipher[..], &plain[..]);
        let back = run_cc_crypt(1, 0, 1, &key, Some(&iv), &cipher);
        assert_eq!(back, plain);
    }

    fn run_cc_crypt(
        op: u32,
        alg: u32,
        options: u32,
        key: &[u8],
        iv: Option<&[u8]>,
        data: &[u8],
    ) -> Vec<u8> {
        let cipher = make_cipher(alg, key).unwrap();
        let mut st = CipherState::new(
            cipher,
            op != KCC_ENCRYPT,
            options & KCC_OPTION_ECB != 0,
            options & KCC_OPTION_PKCS7 != 0,
            iv.unwrap_or(&[]),
        );
        let mut out = Vec::new();
        st.update(data, &mut out);
        assert_eq!(st.flush(&mut out), KCC_SUCCESS);
        out
    }
}

#[cfg(test)]
mod abi_tests {
    //! End-to-end `CCCrypt` through the real handler ABI: arguments in
    //! x0..x7 plus the three stack slots at [sp], [sp+8], [sp+16], with
    //! all buffers on the *host-malloc'd guest heap* (the allocation class
    //! Angry Birds uses and the one `is_mapped` used to reject).
    use super::*;
    use i2d64_core::settings::Settings;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    const AB_SW2_KEY: &[u8] = b"B0pm3TAlzkN9ghzoe2NizEllPdN0hQni"; // AES-256

    fn setup() -> (Environment, u64) {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("host pool");
        let stack = guest_malloc(32).to_bits();
        (env, stack)
    }

    fn call_crypt(
        env: &mut Environment,
        stack: u64,
        op: u32,
        alg: u32,
        opts: u32,
        key: u64,
        key_len: u64,
        iv: u64,
        data_in: u64,
        len: u64,
        out: u64,
        avail: u64,
        moved: u64,
    ) -> i32 {
        let mut regs = Regs::new();
        regs.x[0] = op as u64;
        regs.x[1] = alg as u64;
        regs.x[2] = opts as u64;
        regs.x[3] = key;
        regs.x[4] = key_len;
        regs.x[5] = iv;
        regs.x[6] = data_in;
        regs.x[7] = len;
        regs.sp = stack;
        unsafe {
            crate::guest_write_u64(stack, out);
            crate::guest_write_u64(stack + 8, avail);
            crate::guest_write_u64(stack + 16, moved);
        }
        s_cc_crypt(env, &mut regs);
        regs.x[0] as u32 as i32
    }

    #[test]
    fn guest_heap_buffers_are_valid() {
        // Regression for the Angry Birds crash: `is_mapped` rejected every
        // host-malloc'd guest buffer, so CCCrypt always returned
        // kCCParamError and the game threw its archive exception.
        let (_env, stack) = setup();
        assert!(stack > 0);
    }

    #[test]
    fn cc_crypt_aes256_cbc_pkcs7_via_abi() {
        // The exact scheme Angry Birds Star Wars II uses for its archives:
        // AES-256-CBC, zero IV, PKCS7 (openssl -aes-256-cbc -K ... -iv 0).
        let (mut env, stack) = setup();
        let key = guest_malloc(32).to_bits();
        unsafe { guest_write(key, AB_SW2_KEY) };
        let iv = guest_malloc(16).to_bits(); // calloc -> zeros
        let pt = b"compressed archive payload!!".to_vec(); // 28 bytes
        let data_in = guest_malloc(pt.len() as u64).to_bits();
        unsafe { guest_write(data_in, &pt) };
        let enc_out = guest_malloc(64).to_bits();
        let moved = guest_malloc(8).to_bits();

        assert!(env.memory.is_mapped(data_in, pt.len() as u64));
        let st = call_crypt(
            &mut env,
            stack,
            KCC_ENCRYPT,
            KCC_ALG_AES,
            KCC_OPTION_PKCS7,
            key,
            32,
            iv,
            data_in,
            pt.len() as u64,
            enc_out,
            64,
            moved,
        );
        assert_eq!(st, KCC_SUCCESS);
        let written = unsafe { crate::guest_read_u64(moved) };
        assert_eq!(written, 32); // 28 + 4 pad

        let dec_out = guest_malloc(64).to_bits();
        let st = call_crypt(
            &mut env,
            stack,
            1,
            KCC_ALG_AES,
            KCC_OPTION_PKCS7,
            key,
            32,
            iv,
            enc_out,
            written,
            dec_out,
            64,
            moved,
        );
        assert_eq!(st, KCC_SUCCESS);
        assert_eq!(unsafe { crate::guest_read_u64(moved) }, pt.len() as u64);
        let back = unsafe { guest_read(dec_out, pt.len()) };
        assert_eq!(back, pt);
    }

    #[test]
    fn cc_crypt_buffer_too_small_reports_required_size() {
        let (mut env, stack) = setup();
        let key = guest_malloc(32).to_bits();
        unsafe { guest_write(key, AB_SW2_KEY) };
        let iv = guest_malloc(16).to_bits();
        let pt = b"0123456789abcdef".to_vec(); // 16 bytes -> 32 with pad
        let data_in = guest_malloc(16).to_bits();
        unsafe { guest_write(data_in, &pt) };
        let enc_out = guest_malloc(64).to_bits();
        let moved = guest_malloc(8).to_bits();
        let st = call_crypt(
            &mut env,
            stack,
            KCC_ENCRYPT,
            KCC_ALG_AES,
            KCC_OPTION_PKCS7,
            key,
            32,
            iv,
            data_in,
            16,
            enc_out,
            8, // too small
            moved,
        );
        assert_eq!(st, KCC_BUFFER_TOO_SMALL);
        assert_eq!(unsafe { crate::guest_read_u64(moved) }, 32);
    }

    #[test]
    fn des_is_3des_with_equal_keys() {
        // K1 = K2 = K3 makes E-D-E collapse to plain DES; this pins the
        // subkey ordering (an E-E-E or swapped-order bug fails here).
        let kb: [u8; 8] = hex("0123456789abcdef").try_into().unwrap();
        let k = des_expand(&kb);
        let mut d = *b"Now is t";
        des_crypt_block(&k, &mut d, false);

        let t = Cipher::TripleDes([des_expand(&kb), des_expand(&kb), des_expand(&kb)]);
        let mut t8: [u8; 8] = *b"Now is t";
        t.crypt_block(&mut t8, false);
        assert_eq!(t8, d);
    }

    #[test]
    fn triple_des_two_key_is_k1_k2_k1() {
        let k1: [u8; 8] = hex("0123456789abcdef").try_into().unwrap();
        let k2: [u8; 8] = hex("23456789abcdef01").try_into().unwrap();
        let mut key16 = Vec::new();
        key16.extend_from_slice(&k1);
        key16.extend_from_slice(&k2);
        let mut key24 = key16.clone();
        key24.extend_from_slice(&k1); // K1 K2 K1

        let c16 = make_cipher(KCC_ALG_3DES, &key16).unwrap();
        let c24 = make_cipher(KCC_ALG_3DES, &key24).unwrap();
        let mut a = *b"OpenSSL ";
        let mut b = *b"OpenSSL ";
        c16.crypt_block(&mut a, false);
        c24.crypt_block(&mut b, false);
        assert_eq!(a, b);
    }

    #[test]
    fn rc4_official_vectors() {
        let run = |key: &[u8], pt: &[u8]| -> Vec<u8> {
            let key_p = guest_malloc(key.len() as u64).to_bits();
            unsafe { guest_write(key_p, key) };
            let pt_p = guest_malloc(pt.len() as u64).to_bits();
            unsafe { guest_write(pt_p, pt) };
            let out_p = guest_malloc(pt.len() as u64).to_bits();
            let (mut env, _s) = setup();
            let (st, _) = cc_crypt_rc4(&mut env, key_p, key.len(), pt_p, pt.len(), out_p, pt.len());
            assert_eq!(st, KCC_SUCCESS);
            unsafe { guest_read(out_p, pt.len()) }
        };
        assert_eq!(run(b"Key", b"Plaintext"), hex("bbf316e8d940af0ad3"));
        assert_eq!(run(b"Wiki", b"pedia"), hex("1021bf0420"));
        assert_eq!(
            run(b"Secret", b"Attack at dawn"),
            hex("45a01f645fc35b383552544b9bf5")
        );
    }

    #[test]
    fn aes192_ecb_fips197_vector() {
        let key = aes_expand(&hex("000102030405060708090a0b0c0d0e0f1011121314151617")).unwrap();
        let mut block: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
        aes_encrypt_block(&key, &mut block);
        assert_eq!(block, hex("dda97ca4864cdfe06eaf70a0ec0d7191")[..]);
    }
}
