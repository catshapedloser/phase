// std/core/bitnet.ph: Pure safe Phase replacement for runtime/phase_bitnet.c
// Group 1: Deterministic 1,024-token vocabulary tokenizer / detokenizer.
//
// Zero unsafe blocks in public slice API. Zero C stdio (printf/fprintf/fwrite).
// Minimal POSIX boundary:
//   - `write` (unbuffered fd 1 output for phase_bitnet_cpu_vocab_print)
//   - `memcpy` (bounded copy from raw C-ABI pointer into local staging buffer)

extern "C" {
  fn write(fd: i32, buf: *u8, nbyte: usize) -> i64;
  fn memcpy(dst: *mut u8, src: *u8, n: usize) -> *mut u8;
}

const BITNET_FNV1A_OFFSET_BASIS: u32 = 2166136261u32;
const BITNET_FNV1A_PRIME: u32 = 16777619u32;

pub fn bitnet_vocab_root(tok_id: u32) -> str {
  let idx = tok_id & 63u32
  if idx == 0u32 { return "phase" }
  if idx == 1u32 { return "silicon" }
  if idx == 2u32 { return "sme2" }
  if idx == 3u32 { return "metal4" }
  if idx == 4u32 { return "ternary" }
  if idx == 5u32 { return "binary" }
  if idx == 6u32 { return "quantum" }
  if idx == 7u32 { return "tensor" }
  if idx == 8u32 { return "egraph" }
  if idx == 9u32 { return "kernel" }
  if idx == 10u32 { return "memory" }
  if idx == 11u32 { return "cache" }
  if idx == 12u32 { return "region" }
  if idx == 13u32 { return "vector" }
  if idx == 14u32 { return "matrix" }
  if idx == 15u32 { return "stream" }
  if idx == 16u32 { return "decode" }
  if idx == 17u32 { return "neural" }
  if idx == 18u32 { return "engine" }
  if idx == 19u32 { return "physics" }
  if idx == 20u32 { return "swarm" }
  if idx == 21u32 { return "photon" }
  if idx == 22u32 { return "qubit" }
  if idx == 23u32 { return "clifford" }
  if idx == 24u32 { return "lattice" }
  if idx == 25u32 { return "fusion" }
  if idx == 26u32 { return "tile" }
  if idx == 27u32 { return "zero" }
  if idx == 28u32 { return "copy" }
  if idx == 29u32 { return "exact" }
  if idx == 30u32 { return "fast" }
  if idx == 31u32 { return "loop" }
  if idx == 32u32 { return "frame" }
  if idx == 33u32 { return "splitk" }
  if idx == 34u32 { return "flash" }
  if idx == 35u32 { return "rope" }
  if idx == 36u32 { return "swiglu" }
  if idx == 37u32 { return "rmsnorm" }
  if idx == 38u32 { return "bitnet" }
  if idx == 39u32 { return "trit" }
  if idx == 40u32 { return "slab" }
  if idx == 41u32 { return "arena" }
  if idx == 42u32 { return "borrow" }
  if idx == 43u32 { return "linear" }
  if idx == 44u32 { return "affine" }
  if idx == 45u32 { return "noalias" }
  if idx == 46u32 { return "aligned" }
  if idx == 47u32 { return "cold" }
  if idx == 48u32 { return "hot" }
  if idx == 49u32 { return "column" }
  if idx == 50u32 { return "table" }
  if idx == 51u32 { return "graph" }
  if idx == 52u32 { return "verify" }
  if idx == 53u32 { return "proof" }
  if idx == 54u32 { return "witness" }
  if idx == 55u32 { return "dispatch" }
  if idx == 56u32 { return "simd" }
  if idx == 57u32 { return "thread" }
  if idx == 58u32 { return "warp" }
  if idx == 59u32 { return "lane" }
  if idx == 60u32 { return "vocab" }
  if idx == 61u32 { return "logit" }
  if idx == 62u32 { return "argmax" }
  "token"
}

pub fn bitnet_vocab_suffix(tok_id: u32) -> str {
  let idx = (tok_id >> 6u32) & 15u32
  if idx == 0u32 { return "" }
  if idx == 1u32 { return "_v2" }
  if idx == 2u32 { return "_gpu" }
  if idx == 3u32 { return "_cpu" }
  if idx == 4u32 { return "_soa" }
  if idx == 5u32 { return "_t2" }
  if idx == 6u32 { return "_b1" }
  if idx == 7u32 { return "_m5" }
  if idx == 8u32 { return "_l1" }
  if idx == 9u32 { return "_160" }
  if idx == 10u32 { return "_200" }
  if idx == 11u32 { return "_kv" }
  if idx == 12u32 { return "_opt" }
  if idx == 13u32 { return "_rt" }
  if idx == 14u32 { return "_ir" }
  "_ok"
}

fn bitnet_bytes_eq_str(word: &[u8], target: str) -> bool {
  if word.len != target.len {
    return false
  }
  let mut i = 0usize
  while i < word.len {
    if word[i] != str_byte(target, i) {
      return false
    }
    i = i + 1
  }
  true
}

pub fn bitnet_vocab_encode_bytes(word: &[u8]) -> u32 {
  if word.len == 0 {
    return 0u32
  }
  let mut i = 0u32
  while i < 64u32 {
    if bitnet_bytes_eq_str(word, bitnet_vocab_root(i)) {
      return i
    }
    i = i + 1u32
  }
  let mut h = BITNET_FNV1A_OFFSET_BASIS
  let mut j = 0usize
  while j < word.len {
    h = h ^ (word[j] as u32)
    h = wrapping_mul(h, BITNET_FNV1A_PRIME)
    j = j + 1
  }
  h & 1023u32
}

pub fn bitnet_vocab_encode_str(word: str) -> u32 {
  if word.len == 0 {
    return 0u32
  }
  let mut i = 0u32
  while i < 64u32 {
    let target = bitnet_vocab_root(i)
    if word.len == target.len {
      let mut eq = true
      let mut k = 0usize
      while k < word.len {
        if str_byte(word, k) != str_byte(target, k) {
          eq = false
          k = word.len
        } else {
          k = k + 1
        }
      }
      if eq {
        return i
      }
    }
    i = i + 1u32
  }
  let mut h = BITNET_FNV1A_OFFSET_BASIS
  let mut j = 0usize
  while j < word.len {
    h = h ^ (str_byte(word, j) as u32)
    h = wrapping_mul(h, BITNET_FNV1A_PRIME)
    j = j + 1
  }
  h & 1023u32
}

pub fn phase_bitnet_cpu_vocab_encode(word: *u8, len: usize) -> u32 {
  let addr = word as usize
  if addr == 0 || len == 0 {
    return 0u32
  }
  let mut buf: [u8; 64] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  if len <= 64 {
    unsafe {
      let _ = memcpy(&mut buf[0] as *mut u8, word, len)
    }
    return bitnet_vocab_encode_bytes(&buf[0..len])
  }
  // Longer than any root (max root len is 8), so run FNV-1a directly in 64-byte chunks.
  let mut h = BITNET_FNV1A_OFFSET_BASIS
  let mut off = 0usize
  while off < len {
    let rem = len - off
    let chunk = if rem < 64 { rem } else { 64 }
    let p = (addr + off) as *u8
    unsafe {
      let _ = memcpy(&mut buf[0] as *mut u8, p, chunk)
    }
    let mut k = 0usize
    while k < chunk {
      h = h ^ (buf[k] as u32)
      h = wrapping_mul(h, BITNET_FNV1A_PRIME)
      k = k + 1
    }
    off = off + chunk
  }
  h & 1023u32
}

pub fn bitnet_vocab_decode(tok_id: u32) -> str {
  bitnet_vocab_root(tok_id)
}

fn bitnet_write_all_fd1(buf: &[u8]) {
  let mut off = 0usize
  while off < buf.len {
    let rem = buf.len - off
    let mut n = 0i64
    unsafe {
      n = write(1i32, (&buf[off]) as *u8, rem)
    }
    if n <= 0i64 {
      return
    }
    off = off + (n as usize)
  }
}

pub fn bitnet_vocab_print_id(tok_id: u32) {
  let root = bitnet_vocab_root(tok_id)
  let sfx = bitnet_vocab_suffix(tok_id)
  let mut out: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  let mut pos = 0usize
  let mut i = 0usize
  while i < root.len && pos < 32 {
    out[pos] = str_byte(root, i)
    pos = pos + 1
    i = i + 1
  }
  let mut j = 0usize
  while j < sfx.len && pos < 32 {
    out[pos] = str_byte(sfx, j)
    pos = pos + 1
    j = j + 1
  }
  if pos < 32 {
    out[pos] = 40u8
    pos = pos + 1
  }
  let mut digits: [u8; 10] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
  let mut nd = 0usize
  let mut v = tok_id
  if v == 0u32 {
    digits[0] = 48u8
    nd = 1
  } else {
    while v > 0u32 && nd < 10 {
      digits[nd] = ((v % 10u32) + 48u32) as u8
      v = v / 10u32
      nd = nd + 1
    }
  }
  while nd > 0 && pos < 32 {
    nd = nd - 1
    out[pos] = digits[nd]
    pos = pos + 1
  }
  if pos < 32 {
    out[pos] = 41u8
    pos = pos + 1
  }
  if pos < 32 {
    out[pos] = 32u8
    pos = pos + 1
  }
  bitnet_write_all_fd1(&out[0..pos])
}

pub fn phase_bitnet_cpu_vocab_print(tok_id: u32) {
  bitnet_vocab_print_id(tok_id)
}

// ============================================================================
// Group 2: Exact CPU Generalized GQA Attention (runtime/phase_bitnet.c:2666-2737)
// Pure safe Phase slice API.
// Uses libSystem sqrtf/expf for bit-exact IEEE 754 parity with C.
// ============================================================================

extern "C" {
  fn sqrtf(x: f32) -> f32;
  fn expf(x: f32) -> f32;
}

fn bitnet_f32_to_bits(x: f32) -> u32 {
  let mut bits = 0u32
  let mut v = x
  unsafe {
    let _ = memcpy(&mut bits as *mut u32 as *mut u8, &v as *f32 as *u8, 4)
  }
  bits
}

fn bitnet_f32_is_finite(x: f32) -> bool {
  (bitnet_f32_to_bits(x) & 0x7F800000u32) != 0x7F800000u32
}

fn bitnet_f32_is_nan(x: f32) -> bool {
  let b = bitnet_f32_to_bits(x)
  ((b & 0x7F800000u32) == 0x7F800000u32) && ((b & 0x007FFFFFu32) != 0u32)
}

pub fn bitnet_flash_gqa_decode(
  q: &[f32],
  k_cache: &[f32],
  v_cache: &[f32],
  out: &mut [f32],
  n_heads: usize,
  n_kv_heads: usize,
  head_dim: usize,
  seq_len: usize,
  kv_stride: usize,
  _pos: usize
) -> i64 {
  if n_heads == 0 || n_kv_heads == 0 || (n_heads % n_kv_heads) != 0 {
    return -2i64
  }
  if head_dim == 0 || head_dim > 256 || (head_dim & 3) != 0 {
    return -3i64
  }
  if seq_len == 0 || kv_stride < seq_len {
    return -4i64
  }
  let q_need = n_heads * head_dim
  let kv_need = n_kv_heads * kv_stride * head_dim
  if q.len < q_need || out.len < q_need || k_cache.len < kv_need || v_cache.len < kv_need {
    return -1i64
  }

  let kv_ratio = n_heads / n_kv_heads
  let mut root_hd = 1.0f32
  unsafe {
    root_hd = sqrtf(head_dim as f32)
  }
  let scale = 1.0f32 / root_hd
  let mut acc: [f32; 256] = [
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
  ]

  let mut h = 0usize
  while h < n_heads {
    let kvh = h / kv_ratio
    let q_base = h * head_dim
    let kv_base = kvh * kv_stride * head_dim
    let mut m_cur = -1.0e30f32
    let mut l_cur = 0.0f32

    let mut d = 0usize
    while d < head_dim {
      acc[d] = 0.0f32
      d = d + 1
    }

    let mut s = 0usize
    while s < seq_len {
      let s_off = kv_base + s * head_dim
      let mut dot = 0.0f32
      let mut d2 = 0usize
      while d2 < head_dim {
        let qraw = q[q_base + d2]
        let kraw = k_cache[s_off + d2]
        let qv = if bitnet_f32_is_finite(qraw) { qraw } else { 0.0f32 }
        let kv = if bitnet_f32_is_finite(kraw) { kraw } else { 0.0f32 }
        dot = dot + qv * kv
        d2 = d2 + 1
      }
      let mut sc = dot * scale
      if bitnet_f32_is_nan(sc) {
        sc = 0.0f32
      } else if sc > 1.0e30f32 {
        sc = 1.0e30f32
      } else if sc < -1.0e30f32 {
        sc = -1.0e30f32
      }
      let nm = if sc > m_cur { sc } else { m_cur }
      let mut eo = 0.0f32
      let mut ec = 0.0f32
      unsafe {
        eo = expf(m_cur - nm)
        ec = expf(sc - nm)
      }
      if !bitnet_f32_is_finite(eo) { eo = 0.0f32 }
      if !bitnet_f32_is_finite(ec) { ec = 0.0f32 }
      l_cur = l_cur * eo + ec
      if !bitnet_f32_is_finite(l_cur) { l_cur = 0.0f32 }
      let mut d3 = 0usize
      while d3 < head_dim {
        let vraw = v_cache[s_off + d3]
        let vv = if bitnet_f32_is_finite(vraw) { vraw } else { 0.0f32 }
        let nv = acc[d3] * eo + vv * ec
        acc[d3] = if bitnet_f32_is_finite(nv) { nv } else { 0.0f32 }
        d3 = d3 + 1
      }
      m_cur = nm
      s = s + 1
    }

    let mut inv_l = if bitnet_f32_is_finite(l_cur) && l_cur > 0.0f32 {
      1.0f32 / l_cur
    } else {
      0.0f32
    }
    if !bitnet_f32_is_finite(inv_l) { inv_l = 0.0f32 }

    let mut d4 = 0usize
    while d4 < head_dim {
      let ov = acc[d4] * inv_l
      out[q_base + d4] = if bitnet_f32_is_finite(ov) { ov } else { 0.0f32 }
      d4 = d4 + 1
    }
    h = h + 1
  }
  0i64
}

// ============================================================================
// Group 3: Allocation Math, SplitMix64 PRNG, Unbiased 5-Trit Draw & 5-Trit LUT
// Mirrors runtime/phase_bitnet.c:43-57, 92-111, 129-138.
// Pure safe Phase (zero unsafe blocks, zero C dependencies).
// ============================================================================

pub fn bitnet_round128(bytes: usize) -> usize {
  let max_u = wrapping_sub(0usize, 1usize)
  if bytes > max_u - 127usize {
    return 0usize
  }
  let sz = (bytes + 127usize) & (max_u - 127usize)
  if sz == 0usize { 128usize } else { sz }
}

pub fn bitnet_checked_mul_ok(a: usize, b: usize) -> bool {
  let max_u = wrapping_sub(0usize, 1usize)
  if a != 0usize && b > max_u / a {
    return false
  }
  true
}

pub fn bitnet_checked_mul(a: usize, b: usize) -> usize {
  if !bitnet_checked_mul_ok(a, b) {
    return 0usize
  }
  a * b
}

pub fn bitnet_splitmix64(state: &mut u64) -> u64 {
  *state = wrapping_add(*state, 0x9e3779b97f4a7c15u64)
  let mut z = *state
  z = wrapping_mul(z ^ (z >> 30u64), 0xbf58476d1ce4e5b9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94d049bb133111ebu64)
  z ^ (z >> 31u64)
}

pub fn bitnet_draw_trit5_unbiased(rng_state: &mut u64) -> u8 {
  loop {
    let r = bitnet_splitmix64(rng_state)
    let mut j = 0u64
    while j < 8u64 {
      let b = ((r >> (j * 8u64)) & 0xFFu64) as u8
      if b < 243u8 {
        return b
      }
      j = j + 1u64
    }
  }
  0u8
}

pub fn bitnet_decode_trit5(code: u8, out: &mut [i8]) {
  if out.len < 5 {
    return
  }
  let mut v: i32 = if code < 243u8 { code as i32 } else { 121i32 }
  let mut j = 0usize
  while j < 5 {
    out[j] = ((v % 3i32) - 1i32) as i8
    v = v / 3i32
    j = j + 1
  }
}
