// std/core/json_simd.ph: Pure safe Phase replacement for runtime/phase_json_simd.c
// Group 1: FNV-1a 64-bit checksums, simdjson-style branchless escape & prefix-XOR
// masks, structural byte test, and scalar Stage-1 structural indexer/hasher.
//
// Zero unsafe blocks. Zero C stdlib calls.
// The method follows the simdjson paper (https://arxiv.org/abs/1902.08318). The code is our own.

const JSON_FNV1A_OFFSET: u64 = 14695981039346656037u64;
const JSON_FNV1A_PRIME: u64 = 1099511628211u64;

pub fn json_simd_isa_name() -> str {
  "Phase-safe-scalar"
}

pub fn json_fnv1a_update_u32(h0: u64, v: u32) -> u64 {
  let mut h = h0
  h = wrapping_mul(h ^ ((v & 0xFFu32) as u64), JSON_FNV1A_PRIME)
  h = wrapping_mul(h ^ (((v >> 8u32) & 0xFFu32) as u64), JSON_FNV1A_PRIME)
  h = wrapping_mul(h ^ (((v >> 16u32) & 0xFFu32) as u64), JSON_FNV1A_PRIME)
  h = wrapping_mul(h ^ (((v >> 24u32) & 0xFFu32) as u64), JSON_FNV1A_PRIME)
  h
}

pub fn json_fnv1a_update_u64(h0: u64, v: u64) -> u64 {
  let mut h = h0
  let mut i = 0u64
  while i < 8u64 {
    h = wrapping_mul(h ^ ((v >> (i * 8u64)) & 0xFFu64), JSON_FNV1A_PRIME)
    i = i + 1u64
  }
  h
}

pub fn json_fnv1a_u32(data: &[u32], count: usize) -> u64 {
  let mut h = JSON_FNV1A_OFFSET
  let n = if count < data.len { count } else { data.len }
  let mut i = 0usize
  while i < n {
    h = json_fnv1a_update_u32(h, data[i])
    i = i + 1
  }
  h
}

pub fn is_json_structural_byte(c: u8) -> bool {
  let lc = c | 0x20u8
  lc == 0x7Bu8 || lc == 0x7Du8 || c == 58u8 || c == 44u8
}

// Computes a 64-bit mask where bit i is 1 iff byte i is preceded by an odd
// number of consecutive backslashes (within the 64-byte block + carry).
pub fn find_escaped_quote_candidates(backslashes: u64, prev_escaped: &mut u64) -> u64 {
  let even_bits = 0x5555555555555555u64
  let odd_bits = 0xAAAAAAAAAAAAAAAAu64
  let max_u64 = wrapping_sub(0u64, 1u64)

  let prev = *prev_escaped
  let bs = backslashes & (max_u64 ^ prev)
  let starts = bs & (max_u64 ^ (bs << 1u64))
  let even_starts = starts & even_bits
  let odd_starts = starts & odd_bits

  let even_plus = wrapping_add(bs, even_starts)
  let odd_plus = wrapping_add(bs, odd_starts)

  let not_bs = max_u64 ^ bs
  let even_ends = even_plus & not_bs
  let odd_ends = odd_plus & not_bs

  let escaped_ends = (even_ends & odd_bits) | (odd_ends & even_bits) | prev
  *prev_escaped = if odd_plus < bs { 1u64 } else { 0u64 }
  escaped_ends
}

pub fn prefix_xor64(x0: u64) -> u64 {
  let mut x = x0
  x = x ^ (x << 1u64)
  x = x ^ (x << 2u64)
  x = x ^ (x << 4u64)
  x = x ^ (x << 8u64)
  x = x ^ (x << 16u64)
  x = x ^ (x << 32u64)
  x
}

pub fn json_index_structural_ref(buf: &[u8], out_indices: &mut [u32], max_out: usize) -> usize {
  let mut in_string = 0u64
  let mut escaped = 0u64
  let mut out_count = 0usize
  let cap = if max_out < out_indices.len { max_out } else { out_indices.len }
  let mut i = 0usize
  while i < buf.len {
    let c = buf[i]
    if escaped != 0u64 {
      escaped = 0u64
      i = i + 1
      continue
    }
    if c == 92u8 {
      escaped = 1u64
      i = i + 1
      continue
    }
    if c == 34u8 {
      if out_count < cap {
        out_indices[out_count] = i as u32
      }
      out_count = out_count + 1
      in_string = in_string ^ 1u64
      i = i + 1
      continue
    }
    if in_string == 0u64 && is_json_structural_byte(c) {
      if out_count < cap {
        out_indices[out_count] = i as u32
      }
      out_count = out_count + 1
    }
    i = i + 1
  }
  out_count
}

pub fn json_hash_structural_ref(buf: &[u8], tok_count_out: &mut u64, hash_out: &mut u64) {
  let mut in_string = 0u64
  let mut escaped = 0u64
  let mut tok_count = 0u64
  let mut h = JSON_FNV1A_OFFSET
  let mut i = 0usize
  while i < buf.len {
    let c = buf[i]
    if escaped != 0u64 {
      escaped = 0u64
      i = i + 1
      continue
    }
    if c == 92u8 {
      escaped = 1u64
      i = i + 1
      continue
    }
    if c == 34u64 {
      h = json_fnv1a_update_u32(h, i as u32)
      tok_count = tok_count + 1u64
      in_string = in_string ^ 1u64
      i = i + 1
      continue
    }
    if in_string == 0u64 && is_json_structural_byte(c) {
      h = json_fnv1a_update_u32(h, i as u32)
      tok_count = tok_count + 1u64
    }
    i = i + 1
  }
  *tok_count_out = tok_count
  *hash_out = h
}

// Group 2: RFC 3629 UTF-8 validator (scalar reference, zero unsafe).
pub fn is_utf8_cont_byte(b: u8) -> bool {
  (b & 0xC0u8) == 0x80u8
}

// Validates a single multi-byte sequence starting at buf[*idx_io] (>= 0x80).
// Advances *idx_io on success and returns true; otherwise returns false.
pub fn utf8_validate_multibyte_step(buf: &[u8], end: usize, idx_io: &mut usize) -> bool {
  let i = *idx_io
  let limit = if end < buf.len { end } else { buf.len }
  if i >= limit { return false }
  let b0 = buf[i]

  if b0 >= 0xC2u8 && b0 <= 0xDFu8 {
    if i + 1 >= limit { return false }
    let b1 = buf[i + 1]
    if !is_utf8_cont_byte(b1) { return false }
    *idx_io = i + 2
    return true
  }

  if b0 >= 0xE0u8 && b0 <= 0xEFu8 {
    if i + 2 >= limit { return false }
    let b1 = buf[i + 1]
    let b2 = buf[i + 2]
    if !is_utf8_cont_byte(b1) || !is_utf8_cont_byte(b2) { return false }
    if b0 == 0xE0u8 && b1 < 0xA0u8 { return false }
    if b0 == 0xEDu8 && b1 >= 0xA0u8 { return false }
    *idx_io = i + 3
    return true
  }

  if b0 >= 0xF0u8 && b0 <= 0xF4u8 {
    if i + 3 >= limit { return false }
    let b1 = buf[i + 1]
    let b2 = buf[i + 2]
    let b3 = buf[i + 3]
    if !is_utf8_cont_byte(b1) || !is_utf8_cont_byte(b2) || !is_utf8_cont_byte(b3) {
      return false
    }
    if b0 == 0xF0u8 && b1 < 0x90u8 { return false }
    if b0 == 0xF4u8 && b1 > 0x8Fu8 { return false }
    *idx_io = i + 4
    return true
  }

  false
}

pub fn utf8_validate_ref_range(buf: &[u8], start: usize, end: usize) -> bool {
  let limit = if end < buf.len { end } else { buf.len }
  let mut i = start
  while i < limit {
    let b0 = buf[i]
    if b0 < 0x80u8 {
      i = i + 1
      continue
    }
    if !utf8_validate_multibyte_step(buf, limit, &mut i) {
      return false
    }
  }
  true
}

pub fn utf8_validate_ref(buf: &[u8]) -> bool {
  utf8_validate_ref_range(buf, 0usize, buf.len)
}

// Group 3: Chunked NDJSON stream indexer & range hasher (zero unsafe, zero C).
const NDJSON_MAX_CHUNKS: usize = 1024usize;
const NDJSON_BASE_CHUNK: usize = 262144usize;

pub fn json_hash_structural_range(
  buf: &[u8],
  start: usize,
  end: usize,
  tok_count_out: &mut u64,
  hash_out: &mut u64
) {
  let limit = if end < buf.len { end } else { buf.len }
  let mut in_string = 0u64
  let mut escaped = 0u64
  let mut tok_count = 0u64
  let mut h = JSON_FNV1A_OFFSET
  let mut i = start
  while i < limit {
    let c = buf[i]
    if escaped != 0u64 {
      escaped = 0u64
      i = i + 1
      continue
    }
    if c == 92u8 {
      escaped = 1u64
      i = i + 1
      continue
    }
    if c == 34u8 {
      h = json_fnv1a_update_u32(h, i as u32)
      tok_count = tok_count + 1u64
      in_string = in_string ^ 1u64
      i = i + 1
      continue
    }
    if in_string == 0u64 && is_json_structural_byte(c) {
      h = json_fnv1a_update_u32(h, i as u32)
      tok_count = tok_count + 1u64
    }
    i = i + 1
  }
  *tok_count_out = tok_count
  *hash_out = h
}

pub fn ndjson_build_chunks(
  buf: &[u8],
  out_starts: &mut [usize],
  out_ends: &mut [usize]
) -> usize {
  let len = buf.len
  if len == 0usize {
    return 0usize
  }
  let max_c = if NDJSON_MAX_CHUNKS < out_starts.len { NDJSON_MAX_CHUNKS } else { out_starts.len }
  let max_chunks = if max_c < out_ends.len { max_c } else { out_ends.len }
  if max_chunks == 0usize {
    return 0usize
  }
  let mut target = NDJSON_BASE_CHUNK
  if len > target * NDJSON_MAX_CHUNKS {
    target = (len + NDJSON_MAX_CHUNKS - 1usize) / NDJSON_MAX_CHUNKS
  }
  let mut n_chunks = 0usize
  let mut pos = 0usize
  while pos < len && n_chunks < max_chunks {
    let mut end = pos + target
    if end >= len || n_chunks + 1usize == max_chunks {
      end = len
    } else {
      let mut found = false
      let mut k = end
      while k < len {
        if buf[k] == 10u8 {
          end = k + 1usize
          found = true
          break
        }
        k = k + 1usize
      }
      if !found {
        end = len
      }
    }
    out_starts[n_chunks] = pos
    out_ends[n_chunks] = end
    n_chunks = n_chunks + 1usize
    pos = end
  }
  n_chunks
}

pub fn ndjson_batch_index_ref(
  buf: &[u8],
  out_tokens: &mut u64,
  out_utf8_valid: &mut i32,
  out_checksum: &mut u64
) {
  let mut total_tokens = 0u64
  let mut all_valid = 1i32
  let mut combined_hash = JSON_FNV1A_OFFSET
  if buf.len == 0usize {
    *out_tokens = 0u64
    *out_utf8_valid = 1i32
    *out_checksum = combined_hash
    return
  }
  let mut starts: [usize; 1024] = [0usize; 1024]
  let mut ends: [usize; 1024] = [0usize; 1024]
  let n_chunks = ndjson_build_chunks(buf, &mut starts, &mut ends)
  let mut ci = 0usize
  while ci < n_chunks {
    let s = starts[ci]
    let e = ends[ci]
    let ok = utf8_validate_ref_range(buf, s, e)
    let mut tok = 0u64
    let mut h = 0u64
    json_hash_structural_range(buf, s, e, &mut tok, &mut h)
    total_tokens = total_tokens + tok
    if !ok {
      all_valid = 0i32
    }
    combined_hash = json_fnv1a_update_u64(combined_hash, tok)
    combined_hash = json_fnv1a_update_u64(combined_hash, h)
    ci = ci + 1usize
  }
  *out_tokens = total_tokens
  *out_utf8_valid = all_valid
  *out_checksum = combined_hash
}

// Group 4: 64-byte bitmask Stage-1 JSON structural indexer (zero unsafe, zero C).
// Uses hardware popcnt_u64 and ctz_u64 on ARM64 (cnt+addv, rbit+clz).
pub fn emit_mask_indices(
  mask0: u64,
  base_offset: u32,
  out_indices: &mut [u32],
  out_count0: usize,
  max_out: usize
) -> usize {
  let mut mask = mask0
  let mut out_count = out_count0
  let cap = if max_out < out_indices.len { max_out } else { out_indices.len }
  if out_count >= cap {
    return out_count + (popcnt_u64(mask) as usize)
  }
  let avail = cap - out_count
  let n = popcnt_u64(mask) as usize
  if n <= avail {
    while mask != 0u64 {
      let tz = ctz_u64(mask) as u32
      out_indices[out_count] = base_offset + tz
      out_count = out_count + 1usize
      mask = mask & wrapping_sub(mask, 1u64)
    }
    return out_count
  }
  while mask != 0u64 {
    let tz = ctz_u64(mask) as u32
    if out_count < cap {
      out_indices[out_count] = base_offset + tz
    }
    out_count = out_count + 1usize
    mask = mask & wrapping_sub(mask, 1u64)
  }
  out_count
}

pub fn hash_mask_indices(mask0: u64, base_offset: u32, h0: u64, tok_count: &mut u64) -> u64 {
  let mut mask = mask0
  let mut h = h0
  let mut tc = *tok_count
  while mask != 0u64 {
    let tz = ctz_u64(mask) as u32
    h = json_fnv1a_update_u32(h, base_offset + tz)
    tc = tc + 1u64
    mask = mask & wrapping_sub(mask, 1u64)
  }
  *tok_count = tc
  h
}

const SWAR_7F: u64 = 0x7F7F7F7F7F7F7F7Fu64;
const SWAR_80: u64 = 0x8080808080808080u64;
const SWAR_20: u64 = 0x2020202020202020u64;
const SWAR_BS: u64 = 0x5C5C5C5C5C5C5C5Cu64;
const SWAR_Q: u64 = 0x2222222222222222u64;
const SWAR_LB: u64 = 0x7B7B7B7B7B7B7B7Bu64;
const SWAR_RB: u64 = 0x7D7D7D7D7D7D7D7Du64;
const SWAR_COLON: u64 = 0x3A3A3A3A3A3A3A3Au64;
const SWAR_COMMA: u64 = 0x2C2C2C2C2C2C2C2Cu64;
const SWAR_COMPACT: u64 = 0x0102040810204080u64;

fn swar_eq_splat(word: u64, splat: u64) -> u64 {
  let x = word ^ splat
  let y = wrapping_add(x & SWAR_7F, SWAR_7F) | x
  (wrapping_sub(0u64, 1u64) ^ y) & SWAR_80
}

fn swar_pack8(buf: &[u8], off: usize) -> u64 {
  let a = (buf[off] as u64) | ((buf[off + 1usize] as u64) << 8u64) | ((buf[off + 2usize] as u64) << 16u64) | ((buf[off + 3usize] as u64) << 24u64)
  let b = ((buf[off + 4usize] as u64) << 32u64) | ((buf[off + 5usize] as u64) << 40u64) | ((buf[off + 6usize] as u64) << 48u64) | ((buf[off + 7usize] as u64) << 56u64)
  a | b
}

fn swar_compact_hi_bits(m: u64) -> u64 {
  (wrapping_mul(m >> 7u64, SWAR_COMPACT) >> 56u64) & 0xFFu64
}

pub fn scan_json_block64(
  buf: &[u8],
  off: usize,
  bs_mask_out: &mut u64,
  q_mask_out: &mut u64,
  st_mask_out: &mut u64
) {
  let mut bs_mask = 0u64
  let mut q_mask = 0u64
  let mut st_mask = 0u64
  let mut chunk = 0usize
  while chunk < 8usize {
    let w = swar_pack8(buf, off + chunk * 8usize)
    let wlc = w | SWAR_20
    let sh = (chunk * 8usize) as u64
    bs_mask = bs_mask | (swar_compact_hi_bits(swar_eq_splat(w, SWAR_BS)) << sh)
    q_mask = q_mask | (swar_compact_hi_bits(swar_eq_splat(w, SWAR_Q)) << sh)
    let s8 = swar_eq_splat(wlc, SWAR_LB) | swar_eq_splat(wlc, SWAR_RB) | swar_eq_splat(w, SWAR_COLON) | swar_eq_splat(w, SWAR_COMMA)
    st_mask = st_mask | (swar_compact_hi_bits(s8) << sh)
    chunk = chunk + 1usize
  }
  *bs_mask_out = bs_mask
  *q_mask_out = q_mask
  *st_mask_out = st_mask
}

pub fn json_index_structural_scalar_range(
  buf: &[u8],
  start: usize,
  end: usize,
  out_indices: &mut [u32],
  max_out: usize,
  out_count0: usize,
  in_string_io: &mut u64,
  escaped_io: &mut u64
) -> usize {
  let mut in_string = *in_string_io
  let mut escaped = *escaped_io
  let mut out_count = out_count0
  let cap = if max_out < out_indices.len { max_out } else { out_indices.len }
  let limit = if end < buf.len { end } else { buf.len }
  let mut i = start
  while i < limit {
    let c = buf[i]
    if escaped != 0u64 {
      escaped = 0u64
      i = i + 1usize
      continue
    }
    if c == 92u8 {
      escaped = 1u64
      i = i + 1usize
      continue
    }
    if c == 34u8 {
      if out_count < cap {
        out_indices[out_count] = i as u32
      }
      out_count = out_count + 1usize
      in_string = in_string ^ 1u64
      i = i + 1usize
      continue
    }
    if in_string == 0u64 && is_json_structural_byte(c) {
      if out_count < cap {
        out_indices[out_count] = i as u32
      }
      out_count = out_count + 1usize
    }
    i = i + 1usize
  }
  *in_string_io = in_string
  *escaped_io = escaped
  out_count
}

pub fn json_index_structural(buf: &[u8], out_indices: &mut [u32], max_out: usize) -> usize {
  let len = buf.len
  if len == 0usize {
    return 0usize
  }
  let mut prev_escaped = 0u64
  let mut prev_in_string = 0u64
  let mut out_count = 0usize
  let mut i = 0usize
  let max_u64 = wrapping_sub(0u64, 1u64)

  while i + 64usize <= len {
    let mut bs_mask = 0u64
    let mut q_mask = 0u64
    let mut st_mask = 0u64
    scan_json_block64(buf, i, &mut bs_mask, &mut q_mask, &mut st_mask)

    let esc_mask = if (bs_mask | prev_escaped) != 0u64 {
      find_escaped_quote_candidates(bs_mask, &mut prev_escaped)
    } else {
      0u64
    }
    let real_quotes = q_mask & (max_u64 ^ esc_mask)
    let in_string = prefix_xor64(real_quotes) ^ prev_in_string
    prev_in_string = if (in_string & 0x8000000000000000u64) != 0u64 { max_u64 } else { 0u64 }

    let emit_mask = (st_mask & (max_u64 ^ in_string)) | real_quotes
    out_count = emit_mask_indices(emit_mask, i as u32, out_indices, out_count, max_out)
    i = i + 64usize
  }

  if i < len {
    let mut in_str_flag = prev_in_string & 1u64
    out_count = json_index_structural_scalar_range(
      buf, i, len, out_indices, max_out, out_count, &mut in_str_flag, &mut prev_escaped
    )
  }
  out_count
}
