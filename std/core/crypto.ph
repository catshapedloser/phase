// std/core/crypto.ph: Pure safe Phase cryptographic & checksum primitives.
// Replaces runtime/phase_sec_crypto.c (constant-time ops, RFC 8439 ChaCha20,
// Poly1305, AEAD ChaCha20-Poly1305, capability tokens, checked u64 math)
// plus FIPS 180-4 SHA-256, IEEE CRC32, Castagnoli CRC32C, and RFC 4648 Base64.
//
// Zero unsafe blocks. Zero C stdlib calls.

// ---- Capability token rights ----
pub const CAP_READ: u32 = 1u32;
pub const CAP_WRITE: u32 = 2u32;
pub const CAP_EXEC: u32 = 4u32;
pub const CAP_FS_READ: u32 = 8u32;
pub const CAP_FS_WRITE: u32 = 16u32;
pub const CAP_NET: u32 = 32u32;

pub struct CapToken {
    rights: u32,
    generation: u32,
    scope_hash: u64
}

// ---- Bit / endian helpers ----
fn rotl32(x: u32, n: u32) -> u32 {
    (x << n) | (x >> (32u32 - n))
}

fn rotr32(x: u32, n: u32) -> u32 {
    (x >> n) | (x << (32u32 - n))
}

fn load32_le(b: &[u8], off: usize) -> u32 {
    let b0 = b[off] as u32
    let b1 = (b[off + 1usize] as u32) << 8u32
    let b2 = (b[off + 2usize] as u32) << 16u32
    let b3 = (b[off + 3usize] as u32) << 24u32
    b0 | b1 | b2 | b3
}

fn store32_le(out: &mut [u8], off: usize, v: u32) {
    out[off] = (v & 0xFFu32) as u8
    out[off + 1usize] = ((v >> 8u32) & 0xFFu32) as u8
    out[off + 2usize] = ((v >> 16u32) & 0xFFu32) as u8
    out[off + 3usize] = ((v >> 24u32) & 0xFFu32) as u8
}

fn load32_be(b: &[u8], off: usize) -> u32 {
    let b0 = (b[off] as u32) << 24u32
    let b1 = (b[off + 1usize] as u32) << 16u32
    let b2 = (b[off + 2usize] as u32) << 8u32
    let b3 = b[off + 3usize] as u32
    b0 | b1 | b2 | b3
}

fn store32_be(out: &mut [u8], off: usize, v: u32) {
    out[off] = ((v >> 24u32) & 0xFFu32) as u8
    out[off + 1usize] = ((v >> 16u32) & 0xFFu32) as u8
    out[off + 2usize] = ((v >> 8u32) & 0xFFu32) as u8
    out[off + 3usize] = (v & 0xFFu32) as u8
}

// ---- 1. Constant-time helpers ----
pub fn ct_eq(a: &[u8], b: &[u8], n: usize) -> bool {
    let mut diff: u8 = 0u8
    for i in 0usize..n {
        diff = diff | (a[i] ^ b[i])
    }
    diff == 0u8
}

pub fn ct_select_u64(cond_nonzero: u64, a: u64, b: u64) -> u64 {
    let nz: u64 = if cond_nonzero != 0u64 { 1u64 } else { 0u64 }
    let mask: u64 = wrapping_sub(0u64, nz)
    (a & mask) | (b & (!mask))
}

pub fn ct_zero(buf: &mut [u8], n: usize) {
    for i in 0usize..n {
        buf[i] = 0u8
    }
}

pub fn ct_is_zero_bytes(buf: &[u8], n: usize) -> bool {
    let mut acc: u8 = 0u8
    for i in 0usize..n {
        acc = acc | buf[i]
    }
    acc == 0u8
}

// ---- 2. Checked u64 arithmetic ----
pub fn add_u64_checked(a: u64, b: u64, out: &mut [u64]) -> bool {
    let s: u64 = wrapping_add(a, b)
    if s < a {
        false
    } else {
        out[0usize] = s
        true
    }
}

pub fn sub_u64_checked(a: u64, b: u64, out: &mut [u64]) -> bool {
    if a < b {
        false
    } else {
        out[0usize] = a - b
        true
    }
}

pub fn mul_u64_checked(a: u64, b: u64, out: &mut [u64]) -> bool {
    if a == 0u64 || b == 0u64 {
        out[0usize] = 0u64
        return true
    }
    let p: u64 = wrapping_mul(a, b)
    if (p / a) != b {
        false
    } else {
        out[0usize] = p
        true
    }
}

// ---- 3. Monotonically attenuating capability sandbox ----
pub fn cap_mint(rights: u32, scope_hash: u64) -> CapToken {
    CapToken { rights: rights, generation: 1u32, scope_hash: scope_hash }
}

pub fn cap_attenuate(cap: &mut CapToken, keep_mask: u32, requested_rights: u32) -> bool {
    let allowed: u32 = cap.rights & keep_mask
    if (requested_rights & (!allowed)) != 0u32 {
        return false
    }
    cap.rights = requested_rights
    cap.generation = wrapping_add(cap.generation, 1u32)
    true
}

pub fn cap_check(cap: &CapToken, required_rights: u32, scope_hash: u64) -> bool {
    if cap.generation == 0u32 || cap.scope_hash != scope_hash {
        return false
    }
    (cap.rights & required_rights) == required_rights
}

// ---- 4. RFC 8439 ChaCha20 ----
fn chacha_block(key: &[u8], nonce: &[u8], counter: u32, out: &mut [u8]) {
    let mut s: [u32; 16] = [
        0x61707865u32, 0x3320646eu32, 0x79622d32u32, 0x6b206574u32,
        load32_le(key, 0usize),  load32_le(key, 4usize),
        load32_le(key, 8usize),  load32_le(key, 12usize),
        load32_le(key, 16usize), load32_le(key, 20usize),
        load32_le(key, 24usize), load32_le(key, 28usize),
        counter,
        load32_le(nonce, 0usize), load32_le(nonce, 4usize), load32_le(nonce, 8usize)
    ]
    let mut w: [u32; 16] = [0u32; 16]
    for i in 0usize..16usize {
        w[i] = s[i]
    }
    for _r in 0usize..10usize {
        // Column rounds
        w[0] = wrapping_add(w[0], w[4]); w[12] = rotl32(w[12] ^ w[0], 16u32);
        w[8] = wrapping_add(w[8], w[12]); w[4] = rotl32(w[4] ^ w[8], 12u32);
        w[0] = wrapping_add(w[0], w[4]); w[12] = rotl32(w[12] ^ w[0], 8u32);
        w[8] = wrapping_add(w[8], w[12]); w[4] = rotl32(w[4] ^ w[8], 7u32);

        w[1] = wrapping_add(w[1], w[5]); w[13] = rotl32(w[13] ^ w[1], 16u32);
        w[9] = wrapping_add(w[9], w[13]); w[5] = rotl32(w[5] ^ w[9], 12u32);
        w[1] = wrapping_add(w[1], w[5]); w[13] = rotl32(w[13] ^ w[1], 8u32);
        w[9] = wrapping_add(w[9], w[13]); w[5] = rotl32(w[5] ^ w[9], 7u32);

        w[2] = wrapping_add(w[2], w[6]); w[14] = rotl32(w[14] ^ w[2], 16u32);
        w[10] = wrapping_add(w[10], w[14]); w[6] = rotl32(w[6] ^ w[10], 12u32);
        w[2] = wrapping_add(w[2], w[6]); w[14] = rotl32(w[14] ^ w[2], 8u32);
        w[10] = wrapping_add(w[10], w[14]); w[6] = rotl32(w[6] ^ w[10], 7u32);

        w[3] = wrapping_add(w[3], w[7]); w[15] = rotl32(w[15] ^ w[3], 16u32);
        w[11] = wrapping_add(w[11], w[15]); w[7] = rotl32(w[7] ^ w[11], 12u32);
        w[3] = wrapping_add(w[3], w[7]); w[15] = rotl32(w[15] ^ w[3], 8u32);
        w[11] = wrapping_add(w[11], w[15]); w[7] = rotl32(w[7] ^ w[11], 7u32);

        // Diagonal rounds
        w[0] = wrapping_add(w[0], w[5]); w[15] = rotl32(w[15] ^ w[0], 16u32);
        w[10] = wrapping_add(w[10], w[15]); w[5] = rotl32(w[5] ^ w[10], 12u32);
        w[0] = wrapping_add(w[0], w[5]); w[15] = rotl32(w[15] ^ w[0], 8u32);
        w[10] = wrapping_add(w[10], w[15]); w[5] = rotl32(w[5] ^ w[10], 7u32);

        w[1] = wrapping_add(w[1], w[6]); w[12] = rotl32(w[12] ^ w[1], 16u32);
        w[11] = wrapping_add(w[11], w[12]); w[6] = rotl32(w[6] ^ w[11], 12u32);
        w[1] = wrapping_add(w[1], w[6]); w[12] = rotl32(w[12] ^ w[1], 8u32);
        w[11] = wrapping_add(w[11], w[12]); w[6] = rotl32(w[6] ^ w[11], 7u32);

        w[2] = wrapping_add(w[2], w[7]); w[13] = rotl32(w[13] ^ w[2], 16u32);
        w[8] = wrapping_add(w[8], w[13]); w[7] = rotl32(w[7] ^ w[8], 12u32);
        w[2] = wrapping_add(w[2], w[7]); w[13] = rotl32(w[13] ^ w[2], 8u32);
        w[8] = wrapping_add(w[8], w[13]); w[7] = rotl32(w[7] ^ w[8], 7u32);

        w[3] = wrapping_add(w[3], w[4]); w[14] = rotl32(w[14] ^ w[3], 16u32);
        w[9] = wrapping_add(w[9], w[14]); w[4] = rotl32(w[4] ^ w[9], 12u32);
        w[3] = wrapping_add(w[3], w[4]); w[14] = rotl32(w[14] ^ w[3], 8u32);
        w[9] = wrapping_add(w[9], w[14]); w[4] = rotl32(w[4] ^ w[9], 7u32);
    }
    for i in 0usize..16usize {
        store32_le(out, i * 4usize, wrapping_add(w[i], s[i]))
    }
}

pub fn chacha20_xor(
    key: &[u8],
    nonce: &[u8],
    counter: u32,
    input: &[u8],
    out: &mut [u8],
    len: usize
) {
    let mut ks: [u8; 64] = [0u8; 64]
    let mut off: usize = 0usize
    let mut ctr: u32 = counter
    while off < len {
        chacha_block(key, nonce, ctr, &mut ks)
        let rem: usize = len - off
        let chunk: usize = if rem < 64usize { rem } else { 64usize }
        for i in 0usize..chunk {
            out[off + i] = input[off + i] ^ ks[i]
        }
        off = off + chunk
        ctr = wrapping_add(ctr, 1u32)
    }
}

// ---- 5. RFC 8439 Poly1305 (26-bit limb radix, branchless) ----
fn poly1305_block(
    h: &mut [u32],
    r0: u32, r1: u32, r2: u32, r3: u32, r4: u32,
    s1: u32, s2: u32, s3: u32, s4: u32,
    blk: &[u8],
    off: usize,
    hibit: u32
) {
    let t0 = load32_le(blk, off)
    let t1 = load32_le(blk, off + 4usize)
    let t2 = load32_le(blk, off + 8usize)
    let t3 = load32_le(blk, off + 12usize)

    let mut h0 = wrapping_add(h[0], t0 & 0x03FFFFFFu32)
    let mut h1 = wrapping_add(h[1], ((t0 >> 26u32) | (t1 << 6u32)) & 0x03FFFFFFu32)
    let mut h2 = wrapping_add(h[2], ((t1 >> 20u32) | (t2 << 12u32)) & 0x03FFFFFFu32)
    let mut h3 = wrapping_add(h[3], ((t2 >> 14u32) | (t3 << 18u32)) & 0x03FFFFFFu32)
    let mut h4 = wrapping_add(h[4], (t3 >> 8u32) | hibit)

    let mut d0: u64 = (h0 as u64) * (r0 as u64) + (h1 as u64) * (s4 as u64) + (h2 as u64) * (s3 as u64) + (h3 as u64) * (s2 as u64) + (h4 as u64) * (s1 as u64)
    let mut d1: u64 = (h0 as u64) * (r1 as u64) + (h1 as u64) * (r0 as u64) + (h2 as u64) * (s4 as u64) + (h3 as u64) * (s3 as u64) + (h4 as u64) * (s2 as u64)
    let mut d2: u64 = (h0 as u64) * (r2 as u64) + (h1 as u64) * (r1 as u64) + (h2 as u64) * (r0 as u64) + (h3 as u64) * (s4 as u64) + (h4 as u64) * (s3 as u64)
    let mut d3: u64 = (h0 as u64) * (r3 as u64) + (h1 as u64) * (r2 as u64) + (h2 as u64) * (r1 as u64) + (h3 as u64) * (r0 as u64) + (h4 as u64) * (s4 as u64)
    let mut d4: u64 = (h0 as u64) * (r4 as u64) + (h1 as u64) * (r3 as u64) + (h2 as u64) * (r2 as u64) + (h3 as u64) * (r1 as u64) + (h4 as u64) * (r0 as u64)

    let mut c: u64 = d0 >> 26u64; h0 = (d0 as u32) & 0x03FFFFFFu32; d1 = d1 + c
    c = d1 >> 26u64; h1 = (d1 as u32) & 0x03FFFFFFu32; d2 = d2 + c
    c = d2 >> 26u64; h2 = (d2 as u32) & 0x03FFFFFFu32; d3 = d3 + c
    c = d3 >> 26u64; h3 = (d3 as u32) & 0x03FFFFFFu32; d4 = d4 + c
    c = d4 >> 26u64; h4 = (d4 as u32) & 0x03FFFFFFu32; h0 = wrapping_add(h0, (c as u32) * 5u32)
    let c32: u32 = h0 >> 26u32; h0 = h0 & 0x03FFFFFFu32; h1 = wrapping_add(h1, c32)

    h[0] = h0; h[1] = h1; h[2] = h2; h[3] = h3; h[4] = h4
}

fn poly1305_finish(h: &mut [u32], key: &[u8], tag: &mut [u8]) {
    let mut h0 = h[0]; let mut h1 = h[1]; let mut h2 = h[2]; let mut h3 = h[3]; let mut h4 = h[4]
    let mut c: u32 = h1 >> 26u32; h1 = h1 & 0x03FFFFFFu32; h2 = wrapping_add(h2, c)
    c = h2 >> 26u32; h2 = h2 & 0x03FFFFFFu32; h3 = wrapping_add(h3, c)
    c = h3 >> 26u32; h3 = h3 & 0x03FFFFFFu32; h4 = wrapping_add(h4, c)
    c = h4 >> 26u32; h4 = h4 & 0x03FFFFFFu32; h0 = wrapping_add(h0, c * 5u32)
    c = h0 >> 26u32; h0 = h0 & 0x03FFFFFFu32; h1 = wrapping_add(h1, c)

    let mut g0: u32 = wrapping_add(h0, 5u32); c = g0 >> 26u32; g0 = g0 & 0x03FFFFFFu32
    let mut g1: u32 = wrapping_add(h1, c); c = g1 >> 26u32; g1 = g1 & 0x03FFFFFFu32
    let mut g2: u32 = wrapping_add(h2, c); c = g2 >> 26u32; g2 = g2 & 0x03FFFFFFu32
    let mut g3: u32 = wrapping_add(h3, c); c = g3 >> 26u32; g3 = g3 & 0x03FFFFFFu32
    let mut g4: u32 = wrapping_sub(wrapping_add(h4, c), 1u32 << 26u32)

    let mut mask: u32 = wrapping_sub(g4 >> 31u32, 1u32)
    g0 = g0 & mask; g1 = g1 & mask; g2 = g2 & mask; g3 = g3 & mask; g4 = g4 & mask
    mask = !mask
    h0 = (h0 & mask) | g0
    h1 = (h1 & mask) | g1
    h2 = (h2 & mask) | g2
    h3 = (h3 & mask) | g3
    h4 = (h4 & mask) | g4

    let mut f0: u32 = h0 | (h1 << 26u32)
    let mut f1: u32 = (h1 >> 6u32) | (h2 << 20u32)
    let mut f2: u32 = (h2 >> 12u32) | (h3 << 14u32)
    let mut f3: u32 = (h3 >> 18u32) | (h4 << 8u32)

    let mut f: u64 = (f0 as u64) + (load32_le(key, 16usize) as u64)
    f0 = f as u32; f = (f >> 32u64) + (f1 as u64) + (load32_le(key, 20usize) as u64)
    f1 = f as u32; f = (f >> 32u64) + (f2 as u64) + (load32_le(key, 24usize) as u64)
    f2 = f as u32; f = (f >> 32u64) + (f3 as u64) + (load32_le(key, 28usize) as u64)
    f3 = f as u32

    store32_le(tag, 0usize, f0)
    store32_le(tag, 4usize, f1)
    store32_le(tag, 8usize, f2)
    store32_le(tag, 12usize, f3)
}

pub fn poly1305_mac(key: &[u8], msg: &[u8], len: usize, tag: &mut [u8]) {
    let r0 = load32_le(key, 0usize) & 0x03FFFFFFu32
    let r1 = (load32_le(key, 3usize) >> 2u32) & 0x03FFFF03u32
    let r2 = (load32_le(key, 6usize) >> 4u32) & 0x03FFC0FFu32
    let r3 = (load32_le(key, 9usize) >> 6u32) & 0x03F03FFFu32
    let r4 = (load32_le(key, 12usize) >> 8u32) & 0x000FFFFFu32
    let s1 = r1 * 5u32; let s2 = r2 * 5u32; let s3 = r3 * 5u32; let s4 = r4 * 5u32

    let mut h: [u32; 5] = [0u32; 5]
    let mut off: usize = 0usize
    while (len - off) >= 16usize {
        poly1305_block(&mut h, r0, r1, r2, r3, r4, s1, s2, s3, s4, msg, off, 1u32 << 24u32)
        off = off + 16usize
    }
    let rem: usize = len - off
    if rem > 0usize {
        let mut last: [u8; 16] = [0u8; 16]
        for i in 0usize..rem {
            last[i] = msg[off + i]
        }
        last[rem] = 1u8
        poly1305_block(&mut h, r0, r1, r2, r3, r4, s1, s2, s3, s4, &last, 0usize, 0u32)
    }
    poly1305_finish(&mut h, key, tag)
}

// ---- 6. RFC 8439 AEAD ChaCha20-Poly1305 ----
fn aead_compute_tag(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8], aad_len: usize,
    ct: &[u8], ct_len: usize,
    tag: &mut [u8]
) {
    let mut otk: [u8; 32] = [0u8; 32]
    let zeros: [u8; 32] = [0u8; 32]
    chacha20_xor(key, nonce, 0u32, &zeros, &mut otk, 32usize)

    let r0 = load32_le(&otk, 0usize) & 0x03FFFFFFu32
    let r1 = (load32_le(&otk, 3usize) >> 2u32) & 0x03FFFF03u32
    let r2 = (load32_le(&otk, 6usize) >> 4u32) & 0x03FFC0FFu32
    let r3 = (load32_le(&otk, 9usize) >> 6u32) & 0x03F03FFFu32
    let r4 = (load32_le(&otk, 12usize) >> 8u32) & 0x000FFFFFu32
    let s1 = r1 * 5u32; let s2 = r2 * 5u32; let s3 = r3 * 5u32; let s4 = r4 * 5u32

    let mut h: [u32; 5] = [0u32; 5]
    let mut pad: [u8; 16] = [0u8; 16]

    // AAD
    let mut off: usize = 0usize
    while (aad_len - off) >= 16usize {
        poly1305_block(&mut h, r0, r1, r2, r3, r4, s1, s2, s3, s4, aad, off, 1u32 << 24u32)
        off = off + 16usize
    }
    let arem: usize = aad_len - off
    if arem > 0usize {
        for i in 0usize..16usize { pad[i] = 0u8 }
        for i in 0usize..arem { pad[i] = aad[off + i] }
        poly1305_block(&mut h, r0, r1, r2, r3, r4, s1, s2, s3, s4, &pad, 0usize, 1u32 << 24u32)
    }

    // CT
    off = 0usize
    while (ct_len - off) >= 16usize {
        poly1305_block(&mut h, r0, r1, r2, r3, r4, s1, s2, s3, s4, ct, off, 1u32 << 24u32)
        off = off + 16usize
    }
    let crem: usize = ct_len - off
    if crem > 0usize {
        for i in 0usize..16usize { pad[i] = 0u8 }
        for i in 0usize..crem { pad[i] = ct[off + i] }
        poly1305_block(&mut h, r0, r1, r2, r3, r4, s1, s2, s3, s4, &pad, 0usize, 1u32 << 24u32)
    }

    // Lengths block (little-endian u64 aad_len, u64 ct_len)
    let al: u64 = aad_len as u64
    let cl: u64 = ct_len as u64
    store32_le(&mut pad, 0usize, (al & 0xFFFFFFFFu64) as u32)
    store32_le(&mut pad, 4usize, (al >> 32u64) as u32)
    store32_le(&mut pad, 8usize, (cl & 0xFFFFFFFFu64) as u32)
    store32_le(&mut pad, 12usize, (cl >> 32u64) as u32)
    poly1305_block(&mut h, r0, r1, r2, r3, r4, s1, s2, s3, s4, &pad, 0usize, 1u32 << 24u32)

    poly1305_finish(&mut h, &otk, tag)
    ct_zero(&mut otk, 32usize)
}

pub fn aead_chacha20_poly1305_seal(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8], aad_len: usize,
    pt: &[u8], pt_len: usize,
    ct: &mut [u8],
    tag: &mut [u8]
) {
    if pt_len > 0usize {
        chacha20_xor(key, nonce, 1u32, pt, ct, pt_len)
    }
    aead_compute_tag(key, nonce, aad, aad_len, ct, pt_len, tag)
}

pub fn aead_chacha20_poly1305_open(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8], aad_len: usize,
    ct: &[u8], ct_len: usize,
    tag: &[u8],
    pt_out: &mut [u8]
) -> bool {
    let mut calc: [u8; 16] = [0u8; 16]
    aead_compute_tag(key, nonce, aad, aad_len, ct, ct_len, &mut calc)
    if !ct_eq(&calc, tag, 16usize) {
        if ct_len > 0usize {
            ct_zero(pt_out, ct_len)
        }
        return false
    }
    if ct_len > 0usize {
        chacha20_xor(key, nonce, 1u32, ct, pt_out, ct_len)
    }
    true
}

// ---- 7. FIPS 180-4 SHA-256 ----

fn sha256_compress(st: &mut [u32], blk: &[u8], off: usize) {
    let k: [u32; 64] = [
    0x428a2f98u32, 0x71374491u32, 0xb5c0fbcfu32, 0xe9b5dba5u32, 0x3956c25bu32, 0x59f111f1u32, 0x923f82a4u32, 0xab1c5ed5u32,
    0xd807aa98u32, 0x12835b01u32, 0x243185beu32, 0x550c7dc3u32, 0x72be5d74u32, 0x80deb1feu32, 0x9bdc06a7u32, 0xc19bf174u32,
    0xe49b69c1u32, 0xefbe4786u32, 0x0fc19dc6u32, 0x240ca1ccu32, 0x2de92c6fu32, 0x4a7484aau32, 0x5cb0a9dcu32, 0x76f988dau32,
    0x983e5152u32, 0xa831c66du32, 0xb00327c8u32, 0xbf597fc7u32, 0xc6e00bf3u32, 0xd5a79147u32, 0x06ca6351u32, 0x14292967u32,
    0x27b70a85u32, 0x2e1b2138u32, 0x4d2c6dfcu32, 0x53380d13u32, 0x650a7354u32, 0x766a0abbu32, 0x81c2c92eu32, 0x92722c85u32,
    0xa2bfe8a1u32, 0xa81a664bu32, 0xc24b8b70u32, 0xc76c51a3u32, 0xd192e819u32, 0xd6990624u32, 0xf40e3585u32, 0x106aa070u32,
    0x19a4c116u32, 0x1e376c08u32, 0x2748774cu32, 0x34b0bcb5u32, 0x391c0cb3u32, 0x4ed8aa4au32, 0x5b9cca4fu32, 0x682e6ff3u32,
    0x748f82eeu32, 0x78a5636fu32, 0x84c87814u32, 0x8cc70208u32, 0x90befffau32, 0xa4506cebu32, 0xbef9a3f7u32, 0xc67178f2u32
]
    let mut w: [u32; 64] = [0u32; 64]
    for i in 0usize..16usize {
        w[i] = load32_be(blk, off + i * 4usize)
    }
    for i in 16usize..64usize {
        let s0 = rotr32(w[i - 15usize], 7u32) ^ rotr32(w[i - 15usize], 18u32) ^ (w[i - 15usize] >> 3u32)
        let s1 = rotr32(w[i - 2usize], 17u32) ^ rotr32(w[i - 2usize], 19u32) ^ (w[i - 2usize] >> 10u32)
        w[i] = wrapping_add(wrapping_add(w[i - 16usize], s0), wrapping_add(w[i - 7usize], s1))
    }
    let mut a = st[0]; let mut b = st[1]; let mut c = st[2]; let mut d = st[3]
    let mut e = st[4]; let mut f = st[5]; let mut g = st[6]; let mut h = st[7]
    for i in 0usize..64usize {
        let s1 = rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)
        let ch = (e & f) ^ ((!e) & g)
        let temp1 = wrapping_add(wrapping_add(wrapping_add(h, s1), wrapping_add(ch, k[i])), w[i])
        let s0 = rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32)
        let maj = (a & b) ^ (a & c) ^ (b & c)
        let temp2 = wrapping_add(s0, maj)
        h = g; g = f; f = e; e = wrapping_add(d, temp1)
        d = c; c = b; b = a; a = wrapping_add(temp1, temp2)
    }
    st[0] = wrapping_add(st[0], a); st[1] = wrapping_add(st[1], b)
    st[2] = wrapping_add(st[2], c); st[3] = wrapping_add(st[3], d)
    st[4] = wrapping_add(st[4], e); st[5] = wrapping_add(st[5], f)
    st[6] = wrapping_add(st[6], g); st[7] = wrapping_add(st[7], h)
}

pub fn sha256(data: &[u8], len: usize, out: &mut [u8]) {
    let mut st: [u32; 8] = [
        0x6a09e667u32, 0xbb67ae85u32, 0x3c6ef372u32, 0xa54ff53au32,
        0x510e527fu32, 0x9b05688cu32, 0x1f83d9abu32, 0x5be0cd19u32
    ]
    let mut off: usize = 0usize
    while (len - off) >= 64usize {
        hw_sha256_compress_at(&mut st, data, off)
        off = off + 64usize
    }
    let rem: usize = len - off
    let mut tail: [u8; 64] = [0u8; 64]
    for i in 0usize..rem {
        tail[i] = data[off + i]
    }
    tail[rem] = 0x80u8
    if rem >= 56usize {
        hw_sha256_compress_at(&mut st, &tail, 0usize)
        for i in 0usize..64usize { tail[i] = 0u8 }
    }
    let bits: u64 = (len as u64) * 8u64
    store32_be(&mut tail, 56usize, (bits >> 32u64) as u32)
    store32_be(&mut tail, 60usize, (bits & 0xFFFFFFFFu64) as u32)
    hw_sha256_compress_at(&mut st, &tail, 0usize)
    for i in 0usize..8usize {
        store32_be(out, i * 4usize, st[i])
    }
}

// ---- 8. CRC-32 (IEEE) & CRC-32C (Castagnoli) ----
fn load64_le_crc(data: &[u8], off: usize) -> u64 {
    let b0: u64 = data[off] as u64
    let b1: u64 = (data[off + 1usize] as u64) << 8u64
    let b2: u64 = (data[off + 2usize] as u64) << 16u64
    let b3: u64 = (data[off + 3usize] as u64) << 24u64
    let b4: u64 = (data[off + 4usize] as u64) << 32u64
    let b5: u64 = (data[off + 5usize] as u64) << 40u64
    let b6: u64 = (data[off + 6usize] as u64) << 48u64
    let b7: u64 = (data[off + 7usize] as u64) << 56u64
    b0 | b1 | b2 | b3 | b4 | b5 | b6 | b7
}

pub fn crc32(data: &[u8], len: usize) -> u32 {
    let mut c: u32 = 0xFFFFFFFFu32
    let mut off: usize = 0usize
    while (len - off) >= 8usize {
        c = hw_crc32_u64(c, load64_le_crc(data, off))
        off = off + 8usize
    }
    while off < len {
        c = hw_crc32_u8(c, data[off])
        off = off + 1usize
    }
    c ^ 0xFFFFFFFFu32
}

pub fn crc32c(data: &[u8], len: usize) -> u32 {
    let mut c: u32 = 0xFFFFFFFFu32
    let mut off: usize = 0usize
    while (len - off) >= 8usize {
        c = hw_crc32c_u64(c, load64_le_crc(data, off))
        off = off + 8usize
    }
    while off < len {
        c = hw_crc32c_u8(c, data[off])
        off = off + 1usize
    }
    c ^ 0xFFFFFFFFu32
}

// ---- 9. RFC 4648 Base64 ----
fn b64_char(v: u32) -> u8 {
    if v < 26u32 { return (65u32 + v) as u8 }
    if v < 52u32 { return (97u32 + (v - 26u32)) as u8 }
    if v < 62u32 { return (48u32 + (v - 52u32)) as u8 }
    if v == 62u32 { return 43u8 }
    47u8
}

pub fn base64_encode_into(input: &[u8], len: usize, out: &mut [u8]) -> usize {
    let mut i: usize = 0usize
    let mut j: usize = 0usize
    while (len - i) >= 3usize {
        let v: u32 = ((input[i] as u32) << 16u32) | ((input[i + 1usize] as u32) << 8u32) | (input[i + 2usize] as u32)
        out[j] = b64_char(((v >> 18u32) & 63u32))
        out[j + 1usize] = b64_char(((v >> 12u32) & 63u32))
        out[j + 2usize] = b64_char(((v >> 6u32) & 63u32))
        out[j + 3usize] = b64_char((v & 63u32))
        i = i + 3usize
        j = j + 4usize
    }
    let rem: usize = len - i
    if rem == 1usize {
        let v: u32 = (input[i] as u32) << 16u32
        out[j] = b64_char(((v >> 18u32) & 63u32))
        out[j + 1usize] = b64_char(((v >> 12u32) & 63u32))
        out[j + 2usize] = 61u8
        out[j + 3usize] = 61u8
        j = j + 4usize
    } else if rem == 2usize {
        let v: u32 = ((input[i] as u32) << 16u32) | ((input[i + 1usize] as u32) << 8u32)
        out[j] = b64_char(((v >> 18u32) & 63u32))
        out[j + 1usize] = b64_char(((v >> 12u32) & 63u32))
        out[j + 2usize] = b64_char(((v >> 6u32) & 63u32))
        out[j + 3usize] = 61u8
        j = j + 4usize
    }
    j
}

fn b64_val(c: u8) -> i32 {
    if c >= 65u8 && c <= 90u8 { return (c - 65u8) as i32 }
    if c >= 97u8 && c <= 122u8 { return ((c - 97u8) + 26u8) as i32 }
    if c >= 48u8 && c <= 57u8 { return ((c - 48u8) + 52u8) as i32 }
    if c == 43u8 { return 62 }
    if c == 47u8 { return 63 }
    -1
}

pub fn base64_decode_into(input: &[u8], len: usize, out: &mut [u8]) -> i64 {
    if (len % 4usize) != 0usize { return -1i64 }
    let mut i: usize = 0usize
    let mut j: usize = 0usize
    while i < len {
        let a = b64_val(input[i])
        let b = b64_val(input[i + 1usize])
        if a < 0 || b < 0 { return -1i64 }
        let c_ch = input[i + 2usize]
        let d_ch = input[i + 3usize]
        let c = if c_ch == 61u8 { 0 } else { b64_val(c_ch) }
        let d = if d_ch == 61u8 { 0 } else { b64_val(d_ch) }
        if c < 0 || d < 0 { return -1i64 }
        let v: u32 = ((a as u32) << 18u32) | ((b as u32) << 12u32) | ((c as u32) << 6u32) | (d as u32)
        out[j] = ((v >> 16u32) & 0xFFu32) as u8
        j = j + 1usize
        if c_ch != 61u8 {
            out[j] = ((v >> 8u32) & 0xFFu32) as u8
            j = j + 1usize
        }
        if d_ch != 61u8 {
            out[j] = (v & 0xFFu32) as u8
            j = j + 1usize
        }
        i = i + 4usize
    }
    j as i64
}
