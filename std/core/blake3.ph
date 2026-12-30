// std/core/blake3.ph: Pure safe Phase BLAKE3 cryptographic hash (32-byte digest).
// Implements the official BLAKE3 spec (single-chunk and multi-chunk Merkle tree).
// Zero unsafe blocks. Zero C stdlib calls.

const IV0: u32 = 0x6A09E667u32;
const IV1: u32 = 0xBB67AE85u32;
const IV2: u32 = 0x3C6EF372u32;
const IV3: u32 = 0xA54FF53Au32;
const IV4: u32 = 0x510E527Fu32;
const IV5: u32 = 0x9B05688Cu32;
const IV6: u32 = 0x1F83D9ABu32;
const IV7: u32 = 0x5BE0CD19u32;

const CHUNK_LEN: usize = 1024usize;
const BLOCK_LEN: usize = 64usize;

const FLAG_CHUNK_START: u32 = 1u32;
const FLAG_CHUNK_END: u32 = 2u32;
const FLAG_PARENT: u32 = 4u32;
const FLAG_ROOT: u32 = 8u32;

fn rotr32(x: u32, n: u32) -> u32 {
    (x >> n) | (x << (32u32 - n))
}

fn load_le32(data: &[u8], off: usize) -> u32 {
    let b0 = data[off] as u32;
    let b1 = (data[off + 1usize] as u32) << 8u32;
    let b2 = (data[off + 2usize] as u32) << 16u32;
    let b3 = (data[off + 3usize] as u32) << 24u32;
    b0 | b1 | b2 | b3
}

fn store_le32(out: &mut [u8], off: usize, v: u32) {
    out[off] = (v & 0xFFu32) as u8;
    out[off + 1usize] = ((v >> 8u32) & 0xFFu32) as u8;
    out[off + 2usize] = ((v >> 16u32) & 0xFFu32) as u8;
    out[off + 3usize] = ((v >> 24u32) & 0xFFu32) as u8;
}

fn g_mix(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = wrapping_add(wrapping_add(state[a], state[b]), mx);
    state[d] = rotr32(state[d] ^ state[a], 16u32);
    state[c] = wrapping_add(state[c], state[d]);
    state[b] = rotr32(state[b] ^ state[c], 12u32);
    state[a] = wrapping_add(wrapping_add(state[a], state[b]), my);
    state[d] = rotr32(state[d] ^ state[a], 8u32);
    state[c] = wrapping_add(state[c], state[d]);
    state[b] = rotr32(state[b] ^ state[c], 7u32);
}

fn round_fn(state: &mut [u32; 16], m: &[u32; 16]) {
    g_mix(state, 0usize, 4usize, 8usize, 12usize, m[0usize], m[1usize]);
    g_mix(state, 1usize, 5usize, 9usize, 13usize, m[2usize], m[3usize]);
    g_mix(state, 2usize, 6usize, 10usize, 14usize, m[4usize], m[5usize]);
    g_mix(state, 3usize, 7usize, 11usize, 15usize, m[6usize], m[7usize]);
    g_mix(state, 0usize, 5usize, 10usize, 15usize, m[8usize], m[9usize]);
    g_mix(state, 1usize, 6usize, 11usize, 12usize, m[10usize], m[11usize]);
    g_mix(state, 2usize, 7usize, 8usize, 13usize, m[12usize], m[13usize]);
    g_mix(state, 3usize, 4usize, 9usize, 14usize, m[14usize], m[15usize]);
}

fn permute(m: &mut [u32; 16]) {
    let p0 = m[2usize];
    let p1 = m[6usize];
    let p2 = m[3usize];
    let p3 = m[10usize];
    let p4 = m[7usize];
    let p5 = m[0usize];
    let p6 = m[4usize];
    let p7 = m[13usize];
    let p8 = m[1usize];
    let p9 = m[11usize];
    let p10 = m[12usize];
    let p11 = m[5usize];
    let p12 = m[9usize];
    let p13 = m[14usize];
    let p14 = m[15usize];
    let p15 = m[8usize];
    m[0usize] = p0;
    m[1usize] = p1;
    m[2usize] = p2;
    m[3usize] = p3;
    m[4usize] = p4;
    m[5usize] = p5;
    m[6usize] = p6;
    m[7usize] = p7;
    m[8usize] = p8;
    m[9usize] = p9;
    m[10usize] = p10;
    m[11usize] = p11;
    m[12usize] = p12;
    m[13usize] = p13;
    m[14usize] = p14;
    m[15usize] = p15;
}

fn compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
    out: &mut [u32; 16],
) {
    let mut m: [u32; 16] = [0u32; 16];
    let mut i: usize = 0usize;
    while i < 16usize {
        m[i] = block_words[i];
        i = i + 1usize;
    }

    let mut state: [u32; 16] = [
        cv[0usize], cv[1usize], cv[2usize], cv[3usize],
        cv[4usize], cv[5usize], cv[6usize], cv[7usize],
        IV0, IV1, IV2, IV3,
        (counter & 0xFFFFFFFFu64) as u32,
        ((counter >> 32u64) & 0xFFFFFFFFu64) as u32,
        block_len,
        flags,
    ];

    round_fn(&mut state, &m);
    permute(&mut m);
    round_fn(&mut state, &m);
    permute(&mut m);
    round_fn(&mut state, &m);
    permute(&mut m);
    round_fn(&mut state, &m);
    permute(&mut m);
    round_fn(&mut state, &m);
    permute(&mut m);
    round_fn(&mut state, &m);
    permute(&mut m);
    round_fn(&mut state, &m);

    let mut j: usize = 0usize;
    while j < 8usize {
        state[j] = state[j] ^ state[j + 8usize];
        state[j + 8usize] = state[j + 8usize] ^ cv[j];
        j = j + 1usize;
    }
    let mut k: usize = 0usize;
    while k < 16usize {
        out[k] = state[k];
        k = k + 1usize;
    }
}

fn words_from_block(block: &[u8; 64], words: &mut [u32; 16]) {
    let mut i: usize = 0usize;
    while i < 16usize {
        words[i] = load_le32(block, i * 4usize);
        i = i + 1usize;
    }
}

fn parent_cv(left: &[u32; 8], right: &[u32; 8], out_cv: &mut [u32; 8], is_root: bool) {
    let key: [u32; 8] = [IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7];
    let mut block_words: [u32; 16] = [0u32; 16];
    let mut i: usize = 0usize;
    while i < 8usize {
        block_words[i] = left[i];
        block_words[i + 8usize] = right[i];
        i = i + 1usize;
    }
    let mut flags = FLAG_PARENT;
    if is_root {
        flags = flags | FLAG_ROOT;
    }
    let mut comp: [u32; 16] = [0u32; 16];
    compress(&key, &block_words, 0u64, 64u32, flags, &mut comp);
    let mut j: usize = 0usize;
    while j < 8usize {
        out_cv[j] = comp[j];
        j = j + 1usize;
    }
}

fn hash_chunk(
    data: &[u8],
    chunk_off: usize,
    chunk_len: usize,
    chunk_counter: u64,
    is_only_chunk: bool,
    out_cv: &mut [u32; 8],
) {
    let mut cv: [u32; 8] = [IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7];
    let mut block: [u8; 64] = [0u8; 64];
    let mut words: [u32; 16] = [0u32; 16];
    let mut comp: [u32; 16] = [0u32; 16];

    let mut pos: usize = 0usize;
    let mut blocks_done: usize = 0usize;

    if chunk_len == 0usize {
        let mut flags = FLAG_CHUNK_START | FLAG_CHUNK_END;
        if is_only_chunk {
            flags = flags | FLAG_ROOT;
        }
        compress(&cv, &words, chunk_counter, 0u32, flags, &mut comp);
        let mut j: usize = 0usize;
        while j < 8usize {
            out_cv[j] = comp[j];
            j = j + 1usize;
        }
        return;
    }

    while pos < chunk_len {
        let mut take = chunk_len - pos;
        if take > BLOCK_LEN {
            take = BLOCK_LEN;
        }
        let mut z: usize = 0usize;
        while z < 64usize {
            block[z] = 0u8;
            z = z + 1usize;
        }
        let mut b: usize = 0usize;
        while b < take {
            block[b] = data[chunk_off + pos + b];
            b = b + 1usize;
        }
        words_from_block(&block, &mut words);

        let mut flags = 0u32;
        if blocks_done == 0usize {
            flags = flags | FLAG_CHUNK_START;
        }
        let is_last = (pos + take) == chunk_len;
        if is_last {
            flags = flags | FLAG_CHUNK_END;
            if is_only_chunk {
                flags = flags | FLAG_ROOT;
            }
        }
        compress(&cv, &words, chunk_counter, take as u32, flags, &mut comp);
        let mut j: usize = 0usize;
        while j < 8usize {
            cv[j] = comp[j];
            j = j + 1usize;
        }
        pos = pos + take;
        blocks_done = blocks_done + 1usize;
    }

    let mut r: usize = 0usize;
    while r < 8usize {
        out_cv[r] = cv[r];
        r = r + 1usize;
    }
}

/// Computes the 32-byte BLAKE3 hash of `data[0..data_len]` into `out[0..32]`.
/// Supports arbitrary inputs up to 2^54 chunks via a fixed 54-entry Merkle CV stack.
pub fn blake3(data: &[u8], data_len: usize, out: &mut [u8; 32]) {
    let mut stack: [[u32; 8]; 54] = [[0u32; 8]; 54];
    let mut stack_len: usize = 0usize;
    let mut chunk_cv: [u32; 8] = [0u32; 8];
    let mut merged: [u32; 8] = [0u32; 8];

    if data_len <= CHUNK_LEN {
        hash_chunk(data, 0usize, data_len, 0u64, true, &mut chunk_cv);
        let mut i: usize = 0usize;
        while i < 8usize {
            store_le32(out, i * 4usize, chunk_cv[i]);
            i = i + 1usize;
        }
        return;
    }

    let mut off: usize = 0usize;
    let mut chunk_idx: u64 = 0u64;
    while off < data_len {
        let mut clen = data_len - off;
        if clen > CHUNK_LEN {
            clen = CHUNK_LEN;
        }
        hash_chunk(data, off, clen, chunk_idx, false, &mut chunk_cv);
        let mut total_chunks = chunk_idx + 1u64;
        // Merge completed subtrees whenever the lowest bit of total_chunks is 0
        // (and we are not finalizing the final chunk yet).
        let is_last_chunk = (off + clen) == data_len;
        if !is_last_chunk {
            while (total_chunks & 1u64) == 0u64 && stack_len > 0usize {
                stack_len = stack_len - 1usize;
                parent_cv(&stack[stack_len], &chunk_cv, &mut merged, false);
                let mut m: usize = 0usize;
                while m < 8usize {
                    chunk_cv[m] = merged[m];
                    m = m + 1usize;
                }
                total_chunks = total_chunks >> 1u64;
            }
            if stack_len < 54usize {
                let mut s: usize = 0usize;
                while s < 8usize {
                    stack[stack_len][s] = chunk_cv[s];
                    s = s + 1usize;
                }
                stack_len = stack_len + 1usize;
            }
        } else {
            // Finalize remaining stack entries up to the root.
            while stack_len > 0usize {
                stack_len = stack_len - 1usize;
                let is_root = stack_len == 0usize;
                parent_cv(&stack[stack_len], &chunk_cv, &mut merged, is_root);
                let mut m: usize = 0usize;
                while m < 8usize {
                    chunk_cv[m] = merged[m];
                    m = m + 1usize;
                }
            }
        }
        off = off + clen;
        chunk_idx = chunk_idx + 1u64;
    }

    let mut i: usize = 0usize;
    while i < 8usize {
        store_le32(out, i * 4usize, chunk_cv[i]);
        i = i + 1usize;
    }
}
