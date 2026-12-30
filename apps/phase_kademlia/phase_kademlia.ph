// phase_kademlia.ph
// Pure-Phase zero-unsafe Kademlia 160-bit XOR DHT simulator, S/Kademlia
// disjoint-path Sybil & Eclipse attack resilience simulator, and 1600x900
// Phase Quantum XOR-Space DHT Routing & Churn RGBA8 DEFLATE PNG renderer.
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang native ARM64 linker + phase_rt
// runtime + safe std::env::env_is_nonempty and built-in write_bytes
// + GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty

// ============================================================================
// Constants & Limits (Fail-Closed)
// ============================================================================

const MAX_NODES: usize = 2048usize
const MAX_BUCKETS: usize = 160usize
const MAX_K: usize = 24usize
const MAX_ALPHA: usize = 8usize
const MAX_HOPS: usize = 32usize
const SHORTLIST_CAP: usize = 64usize
const MAX_KV_PER_NODE: usize = 16usize
const SIM_KEYS: usize = 16usize
const INVALID_NODE: u16 = 65535u16

// ============================================================================
// Section 1: Low-Level I/O, ANSI Color (NO_COLOR), Parsing & Formatting
// ============================================================================

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn stdout_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stderr_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stderr_bytes(&b[0usize..n])
    stderr_flush()
  }
}

fn stdout_esc(color: bool, seq: str) -> () {
  if color { stdout_str(seq) }
}

fn path_cstr_len(path_z: &[u8]) -> usize {
  let mut plen: usize = 0usize
  let lim: usize = path_z.len()
  while plen < lim && path_z[plen] != 0u8 { plen = plen + 1usize }
  plen
}

fn write_file_bytes(path_z: &[u8], data: &[u8], len: usize) -> bool {
  let plen: usize = path_cstr_len(path_z)
  if plen == 0usize || plen >= 4096usize || len > data.len() {
    stderr_str("phase_kademlia: invalid output path or buffer length\n")
    return false
  }
  write_bytes(bytes_to_str(path_z, plen), &data[0usize..len]) == (len as i64)
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_u64_strict(buf: &[u8], start: usize, end: usize) -> i64 {
  if end <= start || end > buf.len() { return -1i64 }
  let mut val: u64 = 0u64
  for i in start..end {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if val > 900000000000000000u64 { return -1i64 }
    val = val * 10u64 + d
  }
  val as i64
}

fn hex_nibble(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  -1i32
}

fn parse_hex160_strict(buf: &[u8], len: usize, out_hi: &mut [u64], out_mid: &mut [u64], out_lo: &mut [u32]) -> bool {
  if len != 40usize || buf.len < 40usize || out_hi.len < 1usize || out_mid.len < 1usize || out_lo.len < 1usize { return false }
  if buf.len >= 40usize && out_hi.len >= 1usize && out_mid.len >= 1usize && out_lo.len >= 1usize {
    let mut hi: u64 = 0u64
    for i in 0usize..16usize {
      let v: i32 = hex_nibble(buf[i])
      if v < 0i32 { return false }
      hi = (hi << 4u64) | (v as u64)
    }
    let mut mid: u64 = 0u64
    for i in 16usize..32usize {
      let v: i32 = hex_nibble(buf[i])
      if v < 0i32 { return false }
      mid = (mid << 4u64) | (v as u64)
    }
    let mut lo: u32 = 0u32
    for i in 32usize..40usize {
      let v: i32 = hex_nibble(buf[i])
      if v < 0i32 { return false }
      lo = (lo << 4u32) | (v as u32)
    }
    out_hi[0usize] = hi
    out_mid[0usize] = mid
    out_lo[0usize] = lo
    return true
  }
  false
}

fn buf_push_u8(b: &mut [u8], pos: usize, v: u8) -> usize {
  if pos < b.len() { b[pos] = v; return pos + 1usize }
  pos
}

fn buf_push_str(b: &mut [u8], pos: usize, s: str) -> usize {
  let mut p: usize = pos
  let n: usize = s.len()
  for i in 0usize..n {
    if p < b.len() { b[p] = str_byte(s, i); p = p + 1usize }
  }
  p
}

fn buf_push_u64(b: &mut [u8], pos: usize, v_in: u64) -> usize {
  let mut p: usize = pos
  if v_in == 0u64 { return buf_push_u8(b, p, 48u8) }
  region tr {
    let mut tmp = alloc<u8>(24usize) in tr
    let mut k: usize = 0usize
    let mut v: u64 = v_in
    while v > 0u64 && k < 24usize {
      tmp[k] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      k = k + 1usize
    }
    while k > 0usize {
      k = k - 1usize
      p = buf_push_u8(b, p, tmp[k])
    }
  }
  p
}

fn buf_push_fixed2(b: &mut [u8], pos: usize, hundredths: u64) -> usize {
  let mut p: usize = pos
  let whole: u64 = hundredths / 100u64
  let frac: u64 = hundredths % 100u64
  p = buf_push_u64(b, p, whole)
  p = buf_push_u8(b, p, 46u8)
  p = buf_push_u8(b, p, (48u64 + (frac / 10u64)) as u8)
  p = buf_push_u8(b, p, (48u64 + (frac % 10u64)) as u8)
  p
}

fn hex_char(n: u32) -> u8 {
  let v: u32 = n & 15u32
  if v < 10u32 { (48u32 + v) as u8 } else { (87u32 + v) as u8 }
}

fn buf_push_hex64(b: &mut [u8], pos: usize, v: u64) -> usize {
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < 16usize {
    let sh: u64 = (60usize - i * 4usize) as u64
    p = buf_push_u8(b, p, hex_char(((v >> sh) & 15u64) as u32))
    i = i + 1usize
  }
  p
}

fn buf_push_hex32(b: &mut [u8], pos: usize, v: u32) -> usize {
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < 8usize {
    let sh: u32 = (28usize - i * 4usize) as u32
    p = buf_push_u8(b, p, hex_char((v >> sh) & 15u32))
    i = i + 1usize
  }
  p
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = buf_push_u64(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_fixed2(hundredths: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = buf_push_fixed2(b, 0usize, hundredths)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = buf_push_hex64(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

// ============================================================================
// Section 2: SplitMix64, FIPS 180-4 SHA-1 (160-bit IDs), SHA-256 (Digest)
// ============================================================================

fn splitmix64(x_in: u64) -> u64 {
  let mut z: u64 = wrapping_add(x_in, 11400714819323198485u64)
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn rotl32(x: u32, n: u32) -> u32 {
  (x << n) | (x >> (32u32 - n))
}

fn rotr32(x: u32, n: u32) -> u32 {
  (x >> n) | (x << (32u32 - n))
}

fn sha1_compress(h: &mut [u32], blk: &[u8], off: usize, w: &mut [u32]) -> () {
  let blen_u: usize = blk.len
  if h.len < 5usize || w.len < 80usize || off + 64usize > blen_u { return }
  if h.len >= 5usize && w.len >= 80usize {
    for i in 0usize..16usize {
      let p: usize = off + (i << 2usize)
      if p + 3usize < blen_u {
        w[i] = ((blk[p] as u32) << 24u32) |
               ((blk[p + 1usize] as u32) << 16u32) |
               ((blk[p + 2usize] as u32) << 8u32) |
               (blk[p + 3usize] as u32)
      }
    }
    let wlen: usize = 80usize
    let mut wi: usize = 16usize
    while wi < wlen {
      w[wi] = rotl32(w[(wi - 3usize) & 127usize] ^ w[(wi - 8usize) & 127usize] ^ w[(wi - 14usize) & 127usize] ^ w[(wi - 16usize) & 127usize], 1u32)
      wi = wi + 1usize
    }
    let mut a: u32 = h[0usize]
    let mut b: u32 = h[1usize]
    let mut c: u32 = h[2usize]
    let mut d: u32 = h[3usize]
    let mut e: u32 = h[4usize]
    for i in 0usize..20usize {
      let f: u32 = (b & c) | ((b ^ 4294967295u32) & d)
      let tmp: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(rotl32(a, 5u32), f), e), 1518500249u32), w[i])
      e = d; d = c; c = rotl32(b, 30u32); b = a; a = tmp
    }
    for i in 20usize..40usize {
      let f: u32 = b ^ c ^ d
      let tmp: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(rotl32(a, 5u32), f), e), 1859775393u32), w[i])
      e = d; d = c; c = rotl32(b, 30u32); b = a; a = tmp
    }
    for i in 40usize..60usize {
      let f: u32 = (b & c) | (b & d) | (c & d)
      let tmp: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(rotl32(a, 5u32), f), e), 2400959708u32), w[i])
      e = d; d = c; c = rotl32(b, 30u32); b = a; a = tmp
    }
    for i in 60usize..80usize {
      let f: u32 = b ^ c ^ d
      let tmp: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(rotl32(a, 5u32), f), e), 3395469782u32), w[i])
      e = d; d = c; c = rotl32(b, 30u32); b = a; a = tmp
    }
    h[0usize] = wrapping_add(h[0usize], a)
    h[1usize] = wrapping_add(h[1usize], b)
    h[2usize] = wrapping_add(h[2usize], c)
    h[3usize] = wrapping_add(h[3usize], d)
    h[4usize] = wrapping_add(h[4usize], e)
  }
}

fn sha1_bytes(msg: &[u8], msg_len: usize, out_hi: &mut [u64], out_mid: &mut [u64], out_lo: &mut [u32], idx: usize) -> () {
  let mlen_cap: usize = msg.len
  if msg_len > mlen_cap { return }
  region sr {
    let mut h = alloc<u32>(5usize) in sr
    let mut w = alloc<u32>(128usize) in sr
    let mut blk = alloc<u8>(128usize) in sr
    h[0usize] = 1732584193u32
    h[1usize] = 4023233417u32
    h[2usize] = 2562383102u32
    h[3usize] = 271733878u32
    h[4usize] = 3285377520u32

    let mut off: usize = 0usize
    while off + 64usize <= msg_len {
      sha1_compress(h, msg, off, w)
      off = off + 64usize
    }
    let rem: usize = msg_len - off
    for i in 0usize..128usize { blk[i] = 0u8 }
    for i in 0usize..rem {
      let mp: usize = off + i
      if mp < mlen_cap && i < 128usize { blk[i] = msg[mp] }
    }
    if rem < 128usize { blk[rem] = 128u8 }
    let total_blk: usize = if rem + 1usize + 8usize <= 64usize { 64usize } else { 128usize }
    let bit_len: u64 = (msg_len as u64) * 8u64
    let lp: usize = total_blk - 8usize
    for i in 0usize..8usize {
      let sh: u64 = (56usize - i * 8usize) as u64
      let bp: usize = lp + i
      if bp < 128usize { blk[bp] = ((bit_len >> sh) & 255u64) as u8 }
    }
    sha1_compress(h, blk, 0usize, w)
    if total_blk == 128usize {
      sha1_compress(h, blk, 64usize, w)
    }
    if idx < out_hi.len && idx < out_mid.len && idx < out_lo.len {
      out_hi[idx] = ((h[0usize] as u64) << 32u64) | (h[1usize] as u64)
      out_mid[idx] = ((h[2usize] as u64) << 32u64) | (h[3usize] as u64)
      out_lo[idx] = h[4usize]
    }
  }
}

fn gen_sha1_labeled_id(prefix: str, seed: u64, num: u64, out_hi: &mut [u64], out_mid: &mut [u64], out_lo: &mut [u32], idx: usize) -> () {
  region lr {
    let mut mb = alloc<u8>(64usize) in lr
    let mut p: usize = 0usize
    p = buf_push_str(mb, p, prefix)
    p = buf_push_u64(mb, p, seed)
    p = buf_push_u8(mb, p, 58u8)
    p = buf_push_u64(mb, p, num)
    sha1_bytes(mb, p, out_hi, out_mid, out_lo, idx)
  }
}

fn fnv1a_mix64(h: u64, v: u64) -> u64 {
  let mut x: u64 = h ^ (v & 255u64)
  x = wrapping_mul(x, 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 8u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 16u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 24u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 32u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 40u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 48u64) & 255u64), 1099511628211u64)
  wrapping_mul(x ^ ((v >> 56u64) & 255u64), 1099511628211u64)
}

// ============================================================================
// Section 3: 160-Bit XOR Metric & Exact Leading-Zero-Bit Bucket Index (0..159)
// ============================================================================

// Exact leading-zero-bit bucket index in 0..159 (-1 if a == b).
// Uses Phase built-in hardware `clz64` / `clz32` (`llvm.ctlz` -> single-cycle ARM64 CLZ).
// 0 = MSB (bit 159) differs (farthest half), 159 = only LSB (bit 0) differs (distance 1).
fn xor_bucket_index(a_hi: u64, a_mid: u64, a_lo: u32, b_hi: u64, b_mid: u64, b_lo: u32) -> i32 {
  let d_hi: u64 = a_hi ^ b_hi
  if d_hi != 0u64 { return clz64(d_hi) as i32 }
  let d_mid: u64 = a_mid ^ b_mid
  if d_mid != 0u64 { return 64i32 + (clz64(d_mid) as i32) }
  let d_lo: u32 = a_lo ^ b_lo
  if d_lo != 0u32 { return 128i32 + (clz32(d_lo) as i32) }
  -1i32
}

// Returns true iff d(a, t) < d(b, t) in 160-bit XOR metric.
fn xor_dist_lt(a_hi: u64, a_mid: u64, a_lo: u32, b_hi: u64, b_mid: u64, b_lo: u32, t_hi: u64, t_mid: u64, t_lo: u32) -> bool {
  let da_hi: u64 = a_hi ^ t_hi
  let db_hi: u64 = b_hi ^ t_hi
  if da_hi != db_hi { return da_hi < db_hi }
  let da_mid: u64 = a_mid ^ t_mid
  let db_mid: u64 = b_mid ^ t_mid
  if da_mid != db_mid { return da_mid < db_mid }
  let da_lo: u32 = a_lo ^ t_lo
  let db_lo: u32 = b_lo ^ t_lo
  da_lo < db_lo
}

fn xor_dist_eq(a_hi: u64, a_mid: u64, a_lo: u32, b_hi: u64, b_mid: u64, b_lo: u32) -> bool {
  a_hi == b_hi && a_mid == b_mid && a_lo == b_lo
}

// ============================================================================
// Section 4: Kademlia k-Bucket Routing Table (LRU + Ping-Before-Evict + S/Kad Cap)
// ============================================================================

// Return codes for rt_observe:
//   0 = ignored (self)
//   1 = promoted existing peer to tail (LRU)
//   2 = inserted into non-full bucket
//   3 = ping-before-evict: oldest alive, kept oldest & rejected newcomer
//   4 = ping-before-evict: oldest dead, evicted oldest & inserted newcomer
//   5 = S/Kademlia sibling-prefix diversity cap rejected peer
fn rt_observe(
  u: usize,
  peer: usize,
  k_param: usize,
  skad_cap: usize,
  id_hi: &[u64],
  id_mid: &[u64],
  id_lo: &[u32],
  alive: &[u8],
  subnet: &[u16],
  buckets: &mut [u16],
  blen: &mut [u8],
  b_max: &mut [u8]
) -> i32 {
  if u == peer { return 0i32 }
  if id_hi.len < 2048usize || id_mid.len < 2048usize || id_lo.len < 2048usize ||
     alive.len < 2048usize || subnet.len < 2048usize || b_max.len < 2048usize { return 0i32 }
  let blen_cap: usize = blen.len
  let bkts_cap: usize = buckets.len
  if id_hi.len >= 2048usize && id_mid.len >= 2048usize && id_lo.len >= 2048usize &&
     alive.len >= 2048usize && subnet.len >= 2048usize && b_max.len >= 2048usize {
    let um: usize = u & 2047usize
    let pm: usize = peer & 2047usize
    let b_i32: i32 = xor_bucket_index(id_hi[um], id_mid[um], id_lo[um], id_hi[pm], id_mid[pm], id_lo[pm])
    if b_i32 < 0i32 { return 0i32 }
    let b: usize = b_i32 as usize
    let b_idx: usize = um * 160usize + b
    let base: usize = b_idx * 24usize
    if b_idx >= blen_cap || base + 24usize > bkts_cap { return 0i32 }
    let cur_len: usize = blen[b_idx] as usize
    if cur_len > 24usize { return 0i32 }
    let peer_u16: u16 = peer as u16

    // Check if peer already present -> LRU promote to tail (most-recently-seen)
    let mut found: i32 = -1i32
    let mut i: usize = 0usize
    while i < cur_len {
      let bi: usize = base + i
      if bi < bkts_cap {
        if buckets[bi] == peer_u16 {
          found = i as i32
          break
        }
      }
      i = i + 1usize
    }
    if found >= 0i32 {
      let fpos: usize = found as usize
      if fpos + 1usize < cur_len {
        let end_s: usize = base + cur_len - 1usize
        let mut p: usize = base + fpos
        while p < end_s {
          if p + 1usize < bkts_cap {
            buckets[p] = buckets[p + 1usize]
          }
          p = p + 1usize
        }
        if end_s < bkts_cap {
          buckets[end_s] = peer_u16
        }
      }
      return 1i32
    }

    // S/Kademlia sibling-prefix (/16 subnet) diversity cap
    if skad_cap > 0usize {
      let psub: u16 = subnet[pm]
      let mut same_sub: usize = 0usize
      let mut si: usize = 0usize
      while si < cur_len {
        let bi: usize = base + si
        if bi < bkts_cap {
          let existing: usize = (buckets[bi] as usize) & 2047usize
          if subnet[existing] == psub {
            same_sub = same_sub + 1usize
          }
        }
        si = si + 1usize
      }
      if same_sub >= skad_cap {
        return 5i32
      }
    }

    // Space available in k-bucket
    if cur_len < k_param {
      let ins_p: usize = base + cur_len
      if ins_p < bkts_cap {
        buckets[ins_p] = peer_u16
      }
      blen[b_idx] = (cur_len + 1usize) as u8
      if b > (b_max[um] as usize) {
        b_max[um] = b as u8
      }
      return 2i32
    }

    // Bucket full: PING oldest peer at head (index 0) before evicting
    if k_param == 0usize { return 3i32 }
    let mut oldest: usize = 0usize
    if base < bkts_cap {
      oldest = (buckets[base] as usize) & 2047usize
    }
    let end_k: usize = base + k_param - 1usize
    if alive[oldest] != 0u8 {
      let mut p: usize = base
      while p < end_k {
        if p + 1usize < bkts_cap {
          buckets[p] = buckets[p + 1usize]
        }
        p = p + 1usize
      }
      if end_k < bkts_cap {
        buckets[end_k] = oldest as u16
      }
      return 3i32
    } else {
      let mut p: usize = base
      while p < end_k {
        if p + 1usize < bkts_cap {
          buckets[p] = buckets[p + 1usize]
        }
        p = p + 1usize
      }
      if end_k < bkts_cap {
        buckets[end_k] = peer_u16
      }
      return 4i32
    }
  }
  0i32
}

// Collect up to `limit` peers from node `u`'s routing table closest to target,
// scanning outward from target bucket while skipping empty buckets above b_max[u].
fn rt_collect_closest(
  u: usize,
  t_hi: u64,
  t_mid: u64,
  t_lo: u32,
  limit_in: usize,
  id_hi: &[u64],
  id_mid: &[u64],
  id_lo: &[u32],
  buckets: &[u16],
  blen: &[u8],
  b_max: &[u8],
  out_peers: &mut [u16],
  out_dhi: &mut [u64]
) -> usize {
  if id_hi.len < 2048usize || id_mid.len < 2048usize || id_lo.len < 2048usize ||
     b_max.len < 2048usize || out_peers.len < 32usize || out_dhi.len < 32usize { return 0usize }
  let blen_cap: usize = blen.len
  let bkts_cap: usize = buckets.len
  let limit: usize = if limit_in > 24usize { 24usize } else { limit_in }
  if id_hi.len >= 2048usize && id_mid.len >= 2048usize && id_lo.len >= 2048usize &&
     b_max.len >= 2048usize && out_peers.len >= 32usize && out_dhi.len >= 32usize {
    let um: usize = u & 2047usize
    let b0_i32: i32 = xor_bucket_index(id_hi[um], id_mid[um], id_lo[um], t_hi, t_mid, t_lo)
    let b0: usize = if b0_i32 < 0i32 { 159usize } else { b0_i32 as usize }
    let mb: usize = b_max[um] as usize
    let u_base_b: usize = um * 160usize
    let mut cnt: usize = 0usize

    if b0 > mb {
      // Every bucket > mb is guaranteed empty; scan downward from mb..=0 directly.
      let mut cur_b: usize = mb
      while cnt < limit {
        let bi: usize = u_base_b + cur_b
        if bi < blen_cap {
          let bl: usize = blen[bi] as usize
          if bl > 0usize {
            let rem: usize = limit - cnt
            let take: usize = if bl < rem { bl } else { rem }
            let base: usize = bi * 24usize
            let end_b: usize = base + take
            if end_b <= bkts_cap {
              for pos in base..end_b {
                let pr: u16 = buckets[pos]
                let pm: usize = (pr as usize) & 2047usize
                let ci: usize = cnt & 31usize
                out_peers[ci] = pr
                out_dhi[ci] = id_hi[pm] ^ t_hi
                cnt = cnt + 1usize
              }
            }
          }
        }
        if cur_b == 0usize { break }
        cur_b = cur_b - 1usize
      }
    } else {
      // First scan target bucket b0
      let b_idx0: usize = u_base_b + b0
      if b_idx0 < blen_cap {
        let len0: usize = blen[b_idx0] as usize
        if len0 > 0usize {
          let take0: usize = if len0 < limit { len0 } else { limit }
          let base0: usize = b_idx0 * 24usize
          let end0: usize = base0 + take0
          if end0 <= bkts_cap {
            for pos in base0..end0 {
              let pr: u16 = buckets[pos]
              let pm: usize = (pr as usize) & 2047usize
              let ci: usize = cnt & 31usize
              out_peers[ci] = pr
              out_dhi[ci] = id_hi[pm] ^ t_hi
              cnt = cnt + 1usize
            }
          }
        }
      }

      // Scan outward: higher bucket index (<= mb) and lower bucket index (>= 0)
      let mut d: usize = 1usize
      while cnt < limit {
        let has_up: bool = b0 + d <= mb
        let has_dn: bool = d <= b0
        if !has_up && !has_dn { break }
        if has_up {
          let bi: usize = u_base_b + (b0 + d)
          if bi < blen_cap {
            let bl: usize = blen[bi] as usize
            if bl > 0usize {
              let rem: usize = limit - cnt
              let take: usize = if bl < rem { bl } else { rem }
              let base: usize = bi * 24usize
              let end_b: usize = base + take
              if end_b <= bkts_cap {
                for pos in base..end_b {
                  let pr: u16 = buckets[pos]
                  let pm: usize = (pr as usize) & 2047usize
                  let ci: usize = cnt & 31usize
                  out_peers[ci] = pr
                  out_dhi[ci] = id_hi[pm] ^ t_hi
                  cnt = cnt + 1usize
                }
              }
            }
          }
        }
        if has_dn && cnt < limit {
          let bi: usize = u_base_b + (b0 - d)
          if bi < blen_cap {
            let bl: usize = blen[bi] as usize
            if bl > 0usize {
              let rem: usize = limit - cnt
              let take: usize = if bl < rem { bl } else { rem }
              let base: usize = bi * 24usize
              let end_b: usize = base + take
              if end_b <= bkts_cap {
                for pos in base..end_b {
                  let pr: u16 = buckets[pos]
                  let pm: usize = (pr as usize) & 2047usize
                  let ci: usize = cnt & 31usize
                  out_peers[ci] = pr
                  out_dhi[ci] = id_hi[pm] ^ t_hi
                  cnt = cnt + 1usize
                }
              }
            }
          }
        }
        d = d + 1usize
      }
    }

    // Insertion sort collected peers using cached top-64-bit XOR distances (exact 160-bit tie-breaker)
    let mut i: usize = 1usize
    while i < cnt {
      let im: usize = i & 31usize
      let key_p: u16 = out_peers[im]
      let kdhi: u64 = out_dhi[im]
      let kp: usize = (key_p as usize) & 2047usize
      let mut j: usize = i
      while j > 0usize {
        let jm1: usize = (j - 1usize) & 31usize
        let pdhi: u64 = out_dhi[jm1]
        let mut less: bool = false
        if kdhi != pdhi {
          less = kdhi < pdhi
        } else {
          let prev_p: usize = (out_peers[jm1] as usize) & 2047usize
          let da_mid: u64 = id_mid[kp] ^ t_mid
          let db_mid: u64 = id_mid[prev_p] ^ t_mid
          if da_mid != db_mid {
            less = da_mid < db_mid
          } else {
            less = (id_lo[kp] ^ t_lo) < (id_lo[prev_p] ^ t_lo)
          }
        }
        if less {
          let jm: usize = j & 31usize
          out_peers[jm] = out_peers[jm1]
          out_dhi[jm] = pdhi
          j = j - 1usize
        } else {
          break
        }
      }
      let jm: usize = j & 31usize
      out_peers[jm] = key_p
      out_dhi[jm] = kdhi
      i = i + 1usize
    }
    return cnt
  }
  0usize
}

// ============================================================================
// Section 5: Per-Node 160-Bit Key-Value Store (STORE / FIND_VALUE)
// ============================================================================

fn node_kv_put(
  u: usize,
  k_hi: u64,
  k_mid: u64,
  k_lo: u32,
  val: u64,
  kv_hi: &mut [u64],
  kv_mid: &mut [u64],
  kv_lo: &mut [u32],
  kv_val: &mut [u64],
  kv_len: &mut [u8]
) -> bool {
  let base: usize = u * 16usize
  if u >= kv_len.len || base + 16usize > kv_hi.len || base + 16usize > kv_mid.len ||
     base + 16usize > kv_lo.len || base + 16usize > kv_val.len { return false }
  let cur: usize = kv_len[u] as usize
  let mut i: usize = 0usize
  while i < cur {
    let idx: usize = base + i
    if idx < kv_hi.len && idx < kv_mid.len && idx < kv_lo.len && idx < kv_val.len {
      if kv_hi[idx] == k_hi && kv_mid[idx] == k_mid && kv_lo[idx] == k_lo {
        kv_val[idx] = val
        return true
      }
    }
    i = i + 1usize
  }
  if cur >= 16usize { return false }
  let ins: usize = base + cur
  if ins < kv_hi.len && ins < kv_mid.len && ins < kv_lo.len && ins < kv_val.len {
    kv_hi[ins] = k_hi
    kv_mid[ins] = k_mid
    kv_lo[ins] = k_lo
    kv_val[ins] = val
    kv_len[u] = (cur + 1usize) as u8
    return true
  }
  false
}

fn node_kv_get(
  u: usize,
  k_hi: u64,
  k_mid: u64,
  k_lo: u32,
  kv_hi: &[u64],
  kv_mid: &[u64],
  kv_lo: &[u32],
  kv_val: &[u64],
  kv_len: &[u8],
  out_val: &mut [u64]
) -> bool {
  let base: usize = u * 16usize
  if u >= kv_len.len || out_val.len < 1usize { return false }
  let cur: usize = kv_len[u] as usize
  let mut i: usize = 0usize
  while i < cur {
    let idx: usize = base + i
    if idx < kv_hi.len && idx < kv_mid.len && idx < kv_lo.len && idx < kv_val.len {
      if kv_hi[idx] == k_hi && kv_mid[idx] == k_mid && kv_lo[idx] == k_lo {
        if out_val.len >= 1usize { out_val[0usize] = kv_val[idx] }
        return true
      }
    }
    i = i + 1usize
  }
  false
}

// ============================================================================
// Section 6: Iterative alpha=3 Lookup (Plain Kademlia & S/Kademlia Disjoint Paths)
// ============================================================================

// Shortlist insertion (O(1) tail reject, O(1) 2048-bit dedup bitset, cached top-64-bit XOR distances).
// Returns -1i64 if not inserted, or new_len as i64 if inserted (0-allocation, 0 checked BCEs).
fn shortlist_insert(
  peer: u16,
  t_hi: u64,
  t_mid: u64,
  t_lo: u32,
  cur: usize,
  cap: usize,
  id_hi: &[u64],
  id_mid: &[u64],
  id_lo: &[u32],
  sl_peer: &mut [u16],
  sl_state: &mut [u8],
  sl_dhi: &mut [u64],
  in_sl: &mut [u64]
) -> i64 {
  if id_hi.len < 2048usize || id_mid.len < 2048usize || id_lo.len < 2048usize ||
     sl_peer.len < 64usize || sl_state.len < 64usize || sl_dhi.len < 64usize || in_sl.len < 32usize {
    return -1i64
  }
  if id_hi.len >= 2048usize && id_mid.len >= 2048usize && id_lo.len >= 2048usize &&
     sl_peer.len >= 64usize && sl_state.len >= 64usize && sl_dhi.len >= 64usize && in_sl.len >= 32usize {
    let pm: usize = (peer as usize) & 2047usize
    let p_dhi: u64 = id_hi[pm] ^ t_hi

    // O(1) tail reject when full: if strictly farther than sl[cap-1], cannot be present or inserted.
    if cur >= cap && cap > 0usize {
      if p_dhi > sl_dhi[(cap - 1usize) & 63usize] {
        return -1i64
      }
    }

    // O(1) bitset dedup
    let widx: usize = (pm >> 6usize) & 31usize
    let wbit: u64 = 1u64 << ((pm & 63usize) as u64)
    if (in_sl[widx] & wbit) != 0u64 {
      return -1i64
    }

    let mut pos: usize = cur
    while pos > 0usize {
      let pm1: usize = (pos - 1usize) & 63usize
      let prev_dhi: u64 = sl_dhi[pm1]
      let mut less: bool = false
      if p_dhi != prev_dhi {
        less = p_dhi < prev_dhi
      } else {
        let prev: usize = (sl_peer[pm1] as usize) & 2047usize
        let da_mid: u64 = id_mid[pm] ^ t_mid
        let db_mid: u64 = id_mid[prev] ^ t_mid
        if da_mid != db_mid {
          less = da_mid < db_mid
        } else {
          less = (id_lo[pm] ^ t_lo) < (id_lo[prev] ^ t_lo)
        }
      }
      if less {
        pos = pos - 1usize
      } else {
        break
      }
    }
    if pos >= cap { return -1i64 }

    let mut new_len: usize = cur + 1usize
    if cur >= cap {
      new_len = cap
      // Evict tail element from O(1) bitset
      let ev: usize = (sl_peer[(cap - 1usize) & 63usize] as usize) & 2047usize
      let ewi: usize = (ev >> 6usize) & 31usize
      let ebit: u64 = 1u64 << ((ev & 63usize) as u64)
      in_sl[ewi] = in_sl[ewi] & (18446744073709551615u64 ^ ebit)
    }

    let mut j: usize = new_len - 1usize
    while j > pos {
      let jm: usize = j & 63usize
      let jm1: usize = (j - 1usize) & 63usize
      sl_peer[jm] = sl_peer[jm1]
      sl_state[jm] = sl_state[jm1]
      sl_dhi[jm] = sl_dhi[jm1]
      j = j - 1usize
    }
    let posm: usize = pos & 63usize
    sl_peer[posm] = peer
    sl_state[posm] = 0u8
    sl_dhi[posm] = p_dhi
    in_sl[widx] = in_sl[widx] | wbit
    return new_len as i64
  }
  -1i64
}

// state codes in sl_state: 0 = unqueried, 1 = queried+alive, 2 = queried+dead
// mode: 0 = FIND_NODE, 1 = FIND_VALUE (checks key_idx bit in node_keymask or kv store)
// out_stats: [0]=found(0/1), [1]=hops, [2]=rpcs, [3]=sybil_hits, [4]=closest_live_node, [5]=found_val, [6]=eclipsed(0/1)
fn iterative_lookup_single_path(
  src: usize,
  t_hi: u64,
  t_mid: u64,
  t_lo: u32,
  mode: usize,
  key_bit: i32,
  k_param: usize,
  alpha: usize,
  path_stride: usize,
  path_offset: usize,
  use_visited: bool,
  vis_gen: u16,
  id_hi: &[u64],
  id_mid: &[u64],
  id_lo: &[u32],
  alive: &[u8],
  is_sybil: &[u8],
  buckets: &[u16],
  blen: &[u8],
  b_max: &[u8],
  node_keymask: &[u64],
  kv_hi: &[u64],
  kv_mid: &[u64],
  kv_lo: &[u32],
  kv_val: &[u64],
  kv_len: &[u8],
  sybil_list: &[u16],
  n_sybil: usize,
  visited: &mut [u16],
  sl_peer: &mut [u16],
  sl_state: &mut [u8],
  sl_dhi: &mut [u64],
  in_sl: &mut [u64],
  seed_buf: &mut [u16],
  reply_buf: &mut [u16],
  tmp_dhi: &mut [u64],
  batch_idx: &mut [usize],
  kv_tmp: &mut [u64],
  out_stats: &mut [u64],
  out_trace: &mut [u16],
  trace_cap_in: usize
) -> usize {
  if id_hi.len < 2048usize || id_mid.len < 2048usize || id_lo.len < 2048usize ||
     alive.len < 2048usize || is_sybil.len < 2048usize || b_max.len < 2048usize ||
     node_keymask.len < 2048usize || visited.len < 2048usize ||
     sl_peer.len < 64usize || sl_state.len < 64usize || sl_dhi.len < 64usize || in_sl.len < 32usize ||
     seed_buf.len < 32usize || reply_buf.len < 32usize || tmp_dhi.len < 32usize ||
     batch_idx.len < 8usize || kv_tmp.len < 1usize || out_stats.len < 8usize {
    return 0usize
  }
  let syb_cap: usize = sybil_list.len
  let tr_len_cap: usize = out_trace.len
  let trace_cap: usize = if trace_cap_in < tr_len_cap { trace_cap_in } else { tr_len_cap }

  if id_hi.len >= 2048usize && id_mid.len >= 2048usize && id_lo.len >= 2048usize &&
     alive.len >= 2048usize && is_sybil.len >= 2048usize && b_max.len >= 2048usize &&
     node_keymask.len >= 2048usize && visited.len >= 2048usize &&
     sl_peer.len >= 64usize && sl_state.len >= 64usize && sl_dhi.len >= 64usize && in_sl.len >= 32usize &&
     seed_buf.len >= 32usize && reply_buf.len >= 32usize && tmp_dhi.len >= 32usize &&
     batch_idx.len >= 8usize && kv_tmp.len >= 1usize && out_stats.len >= 8usize {
    let srcm: usize = src & 2047usize
    let mut sl_len: usize = 0usize
    let mut hops: u64 = 0u64
    let mut rpcs: u64 = 0u64
    let mut sybil_hits: u64 = 0u64
    let mut found: u64 = 0u64
    let mut found_val: u64 = 0u64
    let mut trace_len: usize = 0usize

    for i in 0usize..32usize { in_sl[i] = 0u64 }

    if trace_len < trace_cap {
      if trace_len < tr_len_cap {
        out_trace[trace_len] = src as u16
      }
      trace_len = trace_len + 1usize
    }

    // Check if src itself holds the value in FIND_VALUE mode
    if mode == 1usize && alive[srcm] != 0u8 && is_sybil[srcm] == 0u8 {
      if key_bit >= 0i32 {
        if ((node_keymask[srcm] >> (key_bit as u64)) & 1u64) != 0u64 {
          out_stats[0usize] = 1u64
          out_stats[1usize] = 0u64
          out_stats[2usize] = 0u64
          out_stats[3usize] = 0u64
          out_stats[4usize] = src as u64
          out_stats[5usize] = (key_bit as u64) + 1000u64
          out_stats[6usize] = 0u64
          return trace_len
        }
      } else {
        if node_kv_get(srcm, t_hi, t_mid, t_lo, kv_hi, kv_mid, kv_lo, kv_val, kv_len, kv_tmp) {
          out_stats[0usize] = 1u64
          out_stats[1usize] = 0u64
          out_stats[2usize] = 0u64
          out_stats[3usize] = 0u64
          out_stats[4usize] = src as u64
          out_stats[5usize] = kv_tmp[0usize]
          out_stats[6usize] = 0u64
          return trace_len
        }
      }
    }

    let seed_cnt: usize = rt_collect_closest(srcm, t_hi, t_mid, t_lo, k_param, id_hi, id_mid, id_lo, buckets, blen, b_max, seed_buf, tmp_dhi)
    for i in 0usize..seed_cnt {
      if path_stride == 1usize || (i % path_stride) == path_offset {
        let sp: u16 = seed_buf[i & 31usize]
        let spu: usize = (sp as usize) & 2047usize
        if !use_visited || visited[spu] != vis_gen {
          let nr: i64 = shortlist_insert(sp, t_hi, t_mid, t_lo, sl_len, 64usize, id_hi, id_mid, id_lo, sl_peer, sl_state, sl_dhi, in_sl)
          if nr >= 0i64 { sl_len = nr as usize }
        }
      }
    }

    let mut round: usize = 0usize
    while round < 32usize && found == 0u64 {
      // Pick up to alpha closest unqueried peers
      let mut bcnt: usize = 0usize
      let mut i: usize = 0usize
      while i < sl_len {
        let im: usize = i & 63usize
        if sl_state[im] == 0u8 && bcnt < alpha {
          let pu: usize = (sl_peer[im] as usize) & 2047usize
          if use_visited && visited[pu] == vis_gen {
            sl_state[im] = 2u8
          } else {
            batch_idx[bcnt & 7usize] = pu
            sl_state[im] = 1u8
            if use_visited { visited[pu] = vis_gen }
            bcnt = bcnt + 1usize
          }
        }
        i = i + 1usize
      }
      if bcnt == 0usize { break }
      hops = hops + 1u64

      let mut new_closer: bool = false
      let mut bi: usize = 0usize
      while bi < bcnt {
        let p: usize = batch_idx[bi & 7usize] & 2047usize
        rpcs = rpcs + 1u64
        if trace_len < trace_cap {
          if trace_len < tr_len_cap {
            out_trace[trace_len] = p as u16
          }
          trace_len = trace_len + 1usize
        }
        if alive[p] == 0u8 {
          // Mark dead in shortlist
          let mut si: usize = 0usize
          while si < sl_len {
            let sim: usize = si & 63usize
            if (sl_peer[sim] as usize) == p { sl_state[sim] = 2u8; break }
            si = si + 1usize
          }
          bi = bi + 1usize
          continue
        }

        let p_syb: u8 = is_sybil[p]
        // Exact target ID check in FIND_NODE mode
        if mode == 0usize && p_syb == 0u8 && xor_dist_eq(id_hi[p], id_mid[p], id_lo[p], t_hi, t_mid, t_lo) {
          found = 1u64
        }

        // Sybil / Eclipse attacker behavior: lies and returns only fellow Sybils!
        if p_syb != 0u8 {
          sybil_hits = sybil_hits + 1u64
          if n_sybil > 0usize && n_sybil <= syb_cap {
            let rcnt: usize = if n_sybil < k_param { n_sybil } else { k_param }
            let start_s: usize = (p * 7usize) % n_sybil
            for ri in 0usize..rcnt {
              let sp: u16 = sybil_list[(start_s + ri) % n_sybil]
              let spu: usize = (sp as usize) & 2047usize
              if spu != srcm && spu != p && (!use_visited || visited[spu] != vis_gen) {
                let nr: i64 = shortlist_insert(sp, t_hi, t_mid, t_lo, sl_len, 64usize, id_hi, id_mid, id_lo, sl_peer, sl_state, sl_dhi, in_sl)
                if nr >= 0i64 {
                  sl_len = nr as usize
                  new_closer = true
                }
              }
            }
          }
          bi = bi + 1usize
          continue
        }

        // Honest live peer: check FIND_VALUE
        if mode == 1usize {
          if key_bit >= 0i32 {
            if ((node_keymask[p] >> (key_bit as u64)) & 1u64) != 0u64 {
              found = 1u64
              found_val = (key_bit as u64) + 1000u64
              break
            }
          } else {
            if node_kv_get(p, t_hi, t_mid, t_lo, kv_hi, kv_mid, kv_lo, kv_val, kv_len, kv_tmp) {
              found = 1u64
              found_val = kv_tmp[0usize]
              break
            }
          }
        }

        // Honest peer returns up to k closest peers to target
        let rcnt: usize = rt_collect_closest(p, t_hi, t_mid, t_lo, k_param, id_hi, id_mid, id_lo, buckets, blen, b_max, reply_buf, tmp_dhi)
        for ri in 0usize..rcnt {
          let rp: u16 = reply_buf[ri & 31usize]
          let rpu: usize = (rp as usize) & 2047usize
          if rpu != srcm && (!use_visited || visited[rpu] != vis_gen) {
            let nr: i64 = shortlist_insert(rp, t_hi, t_mid, t_lo, sl_len, 64usize, id_hi, id_mid, id_lo, sl_peer, sl_state, sl_dhi, in_sl)
            if nr >= 0i64 {
              sl_len = nr as usize
              new_closer = true
            }
          }
        }
        bi = bi + 1usize
      }

      if found != 0u64 { break }

      // Convergence check: have the k closest alive/unqueried peers all been queried?
      let mut live_seen: usize = 0usize
      let mut unqueried_in_topk: usize = 0usize
      let mut si: usize = 0usize
      while si < sl_len {
        let st_i: u8 = sl_state[si & 63usize]
        if st_i != 2u8 {
          if st_i == 0u8 { unqueried_in_topk = unqueried_in_topk + 1usize }
          live_seen = live_seen + 1usize
          if live_seen >= k_param { break }
        }
        si = si + 1usize
      }
      if unqueried_in_topk == 0usize { break }
      if !new_closer && round >= 6usize && unqueried_in_topk == 0usize { break }
      round = round + 1usize
    }

    // Clear trailing sl_state entries for FIND_NODE callers inspecting 0..SHORTLIST_CAP
    if mode == 0usize {
      let mut ci: usize = sl_len
      while ci < 64usize {
        sl_state[ci] = 0u8
        ci = ci + 1usize
      }
    }

    // Find closest queried live peer & check whether top-k was eclipsed by Sybils
    let mut closest_live: u64 = INVALID_NODE as u64
    let mut live_honest: usize = 0usize
    let mut live_sybil: usize = 0usize
    let mut fi: usize = 0usize
    while fi < sl_len {
      let fim: usize = fi & 63usize
      if sl_state[fim] == 1u8 {
        let pu: usize = (sl_peer[fim] as usize) & 2047usize
        if closest_live == (INVALID_NODE as u64) { closest_live = pu as u64 }
        if is_sybil[pu] != 0u8 { live_sybil = live_sybil + 1usize } else { live_honest = live_honest + 1usize }
        if live_honest + live_sybil >= k_param { break }
      }
      fi = fi + 1usize
    }
    let eclipsed: u64 = if found == 0u64 && live_sybil > live_honest { 1u64 } else { 0u64 }
    out_stats[0usize] = found
    out_stats[1usize] = hops
    out_stats[2usize] = rpcs
    out_stats[3usize] = sybil_hits
    out_stats[4usize] = closest_live
    out_stats[5usize] = found_val
    out_stats[6usize] = eclipsed
    return trace_len
  }
  0usize
}

// S/Kademlia disjoint-path lookup (d=2 node-disjoint paths sharing generation-stamped visited[])
fn skademlia_disjoint_lookup(
  src: usize,
  t_hi: u64,
  t_mid: u64,
  t_lo: u32,
  mode: usize,
  key_bit: i32,
  k_param: usize,
  alpha: usize,
  vis_gen: u16,
  id_hi: &[u64],
  id_mid: &[u64],
  id_lo: &[u32],
  alive: &[u8],
  is_sybil: &[u8],
  buckets: &[u16],
  blen: &[u8],
  b_max: &[u8],
  node_keymask: &[u64],
  kv_hi: &[u64],
  kv_mid: &[u64],
  kv_lo: &[u32],
  kv_val: &[u64],
  kv_len: &[u8],
  sybil_list: &[u16],
  n_sybil: usize,
  visited: &mut [u16],
  sl_peer: &mut [u16],
  sl_state: &mut [u8],
  sl_dhi: &mut [u64],
  in_sl: &mut [u64],
  seed_buf: &mut [u16],
  reply_buf: &mut [u16],
  tmp_dhi: &mut [u64],
  batch_idx: &mut [usize],
  kv_tmp: &mut [u64],
  st0: &mut [u64],
  st1: &mut [u64],
  out_stats: &mut [u64],
  out_trace_a: &mut [u16],
  out_trace_b: &mut [u16],
  trace_cap: usize,
  out_tlens: &mut [usize]
) -> () {
  if visited.len < 2048usize || st0.len < 8usize || st1.len < 8usize ||
     out_stats.len < 8usize || out_tlens.len < 2usize { return }
  if visited.len >= 2048usize && st0.len >= 8usize && st1.len >= 8usize &&
     out_stats.len >= 8usize && out_tlens.len >= 2usize {
    visited[src & 2047usize] = vis_gen

    let t0: usize = iterative_lookup_single_path(
      src, t_hi, t_mid, t_lo, mode, key_bit, k_param, alpha,
      2usize, 0usize, true, vis_gen,
      id_hi, id_mid, id_lo, alive, is_sybil, buckets, blen, b_max,
      node_keymask, kv_hi, kv_mid, kv_lo, kv_val, kv_len,
      sybil_list, n_sybil, visited,
      sl_peer, sl_state, sl_dhi, in_sl, seed_buf, reply_buf, tmp_dhi, batch_idx, kv_tmp, st0,
      out_trace_a, trace_cap
    )
    let mut t1: usize = 0usize
    if st0[0usize] == 0u64 {
      t1 = iterative_lookup_single_path(
        src, t_hi, t_mid, t_lo, mode, key_bit, k_param, alpha,
        2usize, 1usize, true, vis_gen,
        id_hi, id_mid, id_lo, alive, is_sybil, buckets, blen, b_max,
        node_keymask, kv_hi, kv_mid, kv_lo, kv_val, kv_len,
        sybil_list, n_sybil, visited,
        sl_peer, sl_state, sl_dhi, in_sl, seed_buf, reply_buf, tmp_dhi, batch_idx, kv_tmp, st1,
        out_trace_b, trace_cap
      )
    } else {
      for k in 0usize..8usize { st1[k] = 0u64 }
      st1[4usize] = INVALID_NODE as u64
    }
    out_tlens[0usize] = t0
    out_tlens[1usize] = t1

    if st0[0usize] != 0u64 {
      for k in 0usize..7usize { out_stats[k] = st0[k] }
    } else if st1[0usize] != 0u64 {
      out_stats[0usize] = 1u64
      out_stats[1usize] = if st1[1usize] > st0[1usize] { st1[1usize] } else { st0[1usize] }
      out_stats[2usize] = st0[2usize] + st1[2usize]
      out_stats[3usize] = st0[3usize] + st1[3usize]
      out_stats[4usize] = st1[4usize]
      out_stats[5usize] = st1[5usize]
      out_stats[6usize] = 0u64
    } else {
      out_stats[0usize] = 0u64
      out_stats[1usize] = if st1[1usize] > st0[1usize] { st1[1usize] } else { st0[1usize] }
      out_stats[2usize] = st0[2usize] + st1[2usize]
      out_stats[3usize] = st0[3usize] + st1[3usize]
      out_stats[4usize] = if st0[4usize] != (INVALID_NODE as u64) { st0[4usize] } else { st1[4usize] }
      out_stats[5usize] = 0u64
      out_stats[6usize] = if st0[6usize] != 0u64 && st1[6usize] != 0u64 { 1u64 } else { 0u64 }
    }
  }
}

// ============================================================================
// Section 7: Network Construction, Churn, Sybil/Eclipse Injection & STORE
// ============================================================================

// Builds a deterministic Kademlia network:
//   - n_honest honest nodes (SHA-1 IDs, uniform /16 subnets)
//   - n_sybil Sybil attackers (top 6 bits crafted to target SIM_KEYS neighborhoods, 4 attacker /16 subnets)
//   - Honest bootstrap + self-join routing table population
//   - STORE SIM_KEYS keys onto the k closest live honest nodes
//   - Churn: depart churn_pct% of honest nodes, run maintenance ping-before-evict
//   - Sybil/Eclipse bucket-poisoning flood against honest routing tables
// skad_cap: 0 = Plain Kademlia, 2 = S/Kademlia sibling-prefix diversity cap (max 2 per /16 subnet)
// out_net_stats: [0]=ping_evicts, [1]=ping_keeps, [2]=sybil_inserted, [3]=sybil_rejected, [4]=alive_honest, [5]=departed_honest
fn build_network(
  n_honest: usize,
  n_sybil: usize,
  k_param: usize,
  churn_pct: usize,
  seed: u64,
  skad_cap: usize,
  id_hi: &mut [u64],
  id_mid: &mut [u64],
  id_lo: &mut [u32],
  alive: &mut [u8],
  is_sybil: &mut [u8],
  subnet: &mut [u16],
  buckets: &mut [u16],
  blen: &mut [u8],
  b_max: &mut [u8],
  node_keymask: &mut [u64],
  key_hi: &mut [u64],
  key_mid: &mut [u64],
  key_lo: &mut [u32],
  sybil_list: &mut [u16],
  out_net_stats: &mut [u64]
) -> () {
  if id_hi.len < 2048usize || id_mid.len < 2048usize || id_lo.len < 2048usize ||
     alive.len < 2048usize || is_sybil.len < 2048usize || subnet.len < 2048usize ||
     b_max.len < 2048usize || node_keymask.len < 2048usize ||
     key_hi.len < 16usize || key_mid.len < 16usize || key_lo.len < 16usize ||
     out_net_stats.len < 8usize { return }
  let total_n: usize = n_honest + n_sybil
  let blen_cap: usize = blen.len
  let syb_cap: usize = sybil_list.len

  if id_hi.len >= 2048usize && id_mid.len >= 2048usize && id_lo.len >= 2048usize &&
     alive.len >= 2048usize && is_sybil.len >= 2048usize && subnet.len >= 2048usize &&
     b_max.len >= 2048usize && node_keymask.len >= 2048usize &&
     key_hi.len >= 16usize && key_mid.len >= 16usize && key_lo.len >= 16usize &&
     out_net_stats.len >= 8usize {
    // Clear routing tables, b_max, and keymasks
    let bl_tot: usize = total_n * 160usize
    let bl_lim: usize = if bl_tot < blen_cap { bl_tot } else { blen_cap }
    for i in 0usize..bl_lim { blen[i] = 0u8 }
    for i in 0usize..total_n {
      let im: usize = i & 2047usize
      node_keymask[im] = 0u64
      b_max[im] = 0u8
    }

    // 1. Generate deterministic SHA-1 160-bit keys
    for ki in 0usize..16usize {
      gen_sha1_labeled_id("kad:key:", seed, ki as u64, key_hi, key_mid, key_lo, ki)
    }

    // 2. Generate honest node IDs via SHA-1
    for i in 0usize..n_honest {
      let im: usize = i & 2047usize
      gen_sha1_labeled_id("kad:node:", seed, i as u64, id_hi, id_mid, id_lo, im)
      alive[im] = 1u8
      is_sybil[im] = 0u8
      subnet[im] = (id_hi[im] & 65535u64) as u16
    }

    // 3. Generate Sybil node IDs concentrating on 8 victim key neighborhoods (top 8 bits match
    //    victim key -> 32 Sybils per victim neighborhood > k=20) from 4 attacker /16 subnets.
    for s in 0usize..n_sybil {
      let idx: usize = (n_honest + s) & 2047usize
      gen_sha1_labeled_id("kad:sybil:", seed, s as u64, id_hi, id_mid, id_lo, idx)
      let tk: usize = s & 7usize
      let prefix_mask: u64 = 18374686479671623680u64 // top 8 bits (0xFF00_0000_0000_0000)
      let low_mask: u64 = 72057594037927935u64       // lower 56 bits
      id_hi[idx] = (key_hi[tk] & prefix_mask) | (id_hi[idx] & low_mask)
      alive[idx] = 1u8
      is_sybil[idx] = 1u8
      subnet[idx] = (57344u64 + ((s & 3usize) as u64)) as u16
      if s < syb_cap { sybil_list[s] = idx as u16 }
    }

    // 4. Honest network bootstrap: each honest node observes deterministic bootstrap peers
    let mut ping_evicts: u64 = 0u64
    let mut ping_keeps: u64 = 0u64
    let mut sybil_ins: u64 = 0u64
    let mut sybil_rej: u64 = 0u64

    for u in 0usize..n_honest {
      let mut rng: u64 = splitmix64(seed ^ (wrapping_mul(u as u64 + 1u64, 11400714819323198485u64)))
      for _p in 0usize..16usize {
        rng = splitmix64(rng)
        let peer: usize = (rng as usize) % n_honest
        let r: i32 = rt_observe(u, peer, k_param, skad_cap, id_hi, id_mid, id_lo, alive, subnet, buckets, blen, b_max)
        if r == 3i32 { ping_keeps = ping_keeps + 1u64 }
        else if r == 4i32 { ping_evicts = ping_evicts + 1u64 }
        let r2: i32 = rt_observe(peer, u, k_param, skad_cap, id_hi, id_mid, id_lo, alive, subnet, buckets, blen, b_max)
        if r2 == 3i32 { ping_keeps = ping_keeps + 1u64 }
        else if r2 == 4i32 { ping_evicts = ping_evicts + 1u64 }
      }
    }

    // Genuine Kademlia Node Join (Maymounkov & Mazieres Sec. 2.3):
    region jr {
      let mut j_vis = alloc<u16>(2048usize) in jr
      let mut j_slp = alloc<u16>(64usize) in jr
      let mut j_sls = alloc<u8>(64usize) in jr
      let mut j_sld = alloc<u64>(64usize) in jr
      let mut j_insl = alloc<u64>(32usize) in jr
      let mut j_sbuf = alloc<u16>(32usize) in jr
      let mut j_rbuf = alloc<u16>(32usize) in jr
      let mut j_tdhi = alloc<u64>(32usize) in jr
      let mut j_bidx = alloc<usize>(8usize) in jr
      let mut j_kvt = alloc<u64>(1usize) in jr
      let mut j_st = alloc<u64>(8usize) in jr
      let mut j_dkv_hi = alloc<u64>(1usize) in jr
      let mut j_dkv_mid = alloc<u64>(1usize) in jr
      let mut j_dkv_lo = alloc<u32>(1usize) in jr
      let mut j_dkv_val = alloc<u64>(1usize) in jr
      let mut j_dkv_len = alloc<u8>(1usize) in jr
      let mut j_tra = alloc<u16>(1usize) in jr
      for u in 0usize..n_honest {
        let um: usize = u & 2047usize
        let _jtl: usize = iterative_lookup_single_path(
          u, id_hi[um], id_mid[um], id_lo[um], 0usize, -1i32, k_param, 3usize,
          1usize, 0usize, false, 1u16,
          id_hi, id_mid, id_lo, alive, is_sybil, buckets, blen, b_max,
          node_keymask, j_dkv_hi, j_dkv_mid, j_dkv_lo, j_dkv_val, j_dkv_len,
          sybil_list, 0usize, j_vis, j_slp, j_sls, j_sld, j_insl,
          j_sbuf, j_rbuf, j_tdhi, j_bidx, j_kvt, j_st, j_tra, 0usize
        )
        let mut added: usize = 0usize
        for si in 0usize..64usize {
          if j_sls[si] == 1u8 && added < 8usize {
            let p: usize = j_slp[si] as usize
            if p < n_honest && p != u {
              let r: i32 = rt_observe(u, p, k_param, skad_cap, id_hi, id_mid, id_lo, alive, subnet, buckets, blen, b_max)
              if r == 3i32 { ping_keeps = ping_keeps + 1u64 }
              else if r == 4i32 { ping_evicts = ping_evicts + 1u64 }
              let r2: i32 = rt_observe(p, u, k_param, skad_cap, id_hi, id_mid, id_lo, alive, subnet, buckets, blen, b_max)
              if r2 == 3i32 { ping_keeps = ping_keeps + 1u64 }
              else if r2 == 4i32 { ping_evicts = ping_evicts + 1u64 }
              added = added + 1usize
            }
          }
        }
      }
    }

    // 5. STORE all SIM_KEYS on the k closest honest nodes to each key
    region str_r {
      let mut top_p = alloc<usize>(32usize) in str_r
      for ki in 0usize..16usize {
        let khi: u64 = key_hi[ki]
        let kmid: u64 = key_mid[ki]
        let klo: u32 = key_lo[ki]
        let mut cnt: usize = 0usize
        for u in 0usize..n_honest {
          let um: usize = u & 2047usize
          let uhi: u64 = id_hi[um]
          let umid: u64 = id_mid[um]
          let ulo: u32 = id_lo[um]
          let mut pos: usize = cnt
          while pos > 0usize {
            let prev: usize = top_p[(pos - 1usize) & 31usize] & 2047usize
            if xor_dist_lt(uhi, umid, ulo, id_hi[prev], id_mid[prev], id_lo[prev], khi, kmid, klo) {
              pos = pos - 1usize
            } else {
              break
            }
          }
          if pos < k_param {
            let nlen: usize = if cnt < k_param { cnt + 1usize } else { k_param }
            let mut j: usize = nlen - 1usize
            while j > pos {
              top_p[j & 31usize] = top_p[(j - 1usize) & 31usize]
              j = j - 1usize
            }
            top_p[pos & 31usize] = u
            cnt = nlen
          }
        }
        let mask: u64 = 1u64 << (ki as u64)
        for j in 0usize..cnt {
          let tj: usize = top_p[j & 31usize] & 2047usize
          node_keymask[tj] = node_keymask[tj] | mask
        }
      }
    }

    // 6. Churn phase: deterministically depart churn_pct% of honest nodes
    let n_depart: usize = (n_honest * churn_pct) / 100usize
    let mut departed_cnt: u64 = 0u64
    let mut churn_rng: u64 = splitmix64(seed ^ 12297829382473034410u64)
    for _d in 0usize..n_depart {
      let mut tries: usize = 0usize
      while tries < 32usize {
        churn_rng = splitmix64(churn_rng)
        let v: usize = ((churn_rng as usize) % n_honest) & 2047usize
        if alive[v] != 0u8 {
          alive[v] = 0u8
          departed_cnt = departed_cnt + 1u64
          break
        }
        tries = tries + 1usize
      }
    }

    // 7. Sybil / Eclipse bucket-poisoning flood
    if n_sybil > 0usize {
      for u in 0usize..n_honest {
        let um: usize = u & 2047usize
        if alive[um] == 0u8 { continue }
        let mut srng: u64 = splitmix64(seed ^ (wrapping_mul(u as u64 + 777u64, 6364136223846793005u64)))
        let flood_cnt: usize = if n_sybil < 48usize { n_sybil } else { 48usize }
        for _f in 0usize..flood_cnt {
          srng = splitmix64(srng)
          let sp: usize = n_honest + ((srng as usize) % n_sybil)
          let r: i32 = rt_observe(u, sp, k_param, skad_cap, id_hi, id_mid, id_lo, alive, subnet, buckets, blen, b_max)
          if r == 2i32 { sybil_ins = sybil_ins + 1u64 }
          else if r == 3i32 { ping_keeps = ping_keeps + 1u64 }
          else if r == 4i32 { ping_evicts = ping_evicts + 1u64; sybil_ins = sybil_ins + 1u64 }
          else if r == 5i32 { sybil_rej = sybil_rej + 1u64 }
        }
      }
    }

    out_net_stats[0usize] = ping_evicts
    out_net_stats[1usize] = ping_keeps
    out_net_stats[2usize] = sybil_ins
    out_net_stats[3usize] = sybil_rej
    out_net_stats[4usize] = (n_honest as u64) - departed_cnt
    out_net_stats[5usize] = departed_cnt
  }
}

// ============================================================================
// Section 8: Parallel Lookup Workload Runner (1c / 15c #tile(120) par for)
// ============================================================================

fn run_lookup_chunk(
  start_i: usize,
  end_i: usize,
  n_honest: usize,
  n_sybil: usize,
  k_param: usize,
  alpha: usize,
  seed: u64,
  skad_lookup: bool,
  id_hi: &[u64],
  id_mid: &[u64],
  id_lo: &[u32],
  alive: &[u8],
  is_sybil: &[u8],
  buckets: &[u16],
  blen: &[u8],
  b_max: &[u8],
  node_keymask: &[u64],
  key_hi: &[u64],
  key_mid: &[u64],
  key_lo: &[u32],
  sybil_list: &[u16],
  out_agg: &mut [u64]
) -> () {
  if alive.len < 2048usize || key_hi.len < 16usize || key_mid.len < 16usize ||
     key_lo.len < 16usize || out_agg.len < 16usize || n_honest == 0usize { return }
  if alive.len >= 2048usize && key_hi.len >= 16usize && key_mid.len >= 16usize &&
     key_lo.len >= 16usize && out_agg.len >= 16usize {
    for k in 0usize..16usize { out_agg[k] = 0u64 }
    let mut agg_ok: u64 = 0u64
    let mut agg_hops: u64 = 0u64
    let mut agg_rpcs: u64 = 0u64
    let mut agg_syb: u64 = 0u64
    let mut agg_ecl: u64 = 0u64
    let mut digest: u64 = 14695981039346656037u64

    region wr {
      let mut visited = alloc<u16>(2048usize) in wr
      for vi in 0usize..2048usize { visited[vi] = 0u16 }
      let mut vis_gen: u16 = 0u16
      let mut sl_peer = alloc<u16>(64usize) in wr
      let mut sl_state = alloc<u8>(64usize) in wr
      let mut sl_dhi = alloc<u64>(64usize) in wr
      let mut in_sl = alloc<u64>(32usize) in wr
      let mut seed_buf = alloc<u16>(32usize) in wr
      let mut reply_buf = alloc<u16>(32usize) in wr
      let mut tmp_dhi = alloc<u64>(32usize) in wr
      let mut batch_idx = alloc<usize>(8usize) in wr
      let mut kv_tmp = alloc<u64>(1usize) in wr
      let mut st = alloc<u64>(8usize) in wr
      let mut st0 = alloc<u64>(8usize) in wr
      let mut st1 = alloc<u64>(8usize) in wr
      let mut dummy_kv_hi = alloc<u64>(1usize) in wr
      let mut dummy_kv_mid = alloc<u64>(1usize) in wr
      let mut dummy_kv_lo = alloc<u32>(1usize) in wr
      let mut dummy_kv_val = alloc<u64>(1usize) in wr
      let mut dummy_kv_len = alloc<u8>(1usize) in wr
      let mut tr_a = alloc<u16>(1usize) in wr
      let mut tr_b = alloc<u16>(1usize) in wr
      let mut tlens = alloc<usize>(2usize) in wr

      for qi in start_i..end_i {
        let r1: u64 = splitmix64(seed ^ (wrapping_mul(qi as u64 + 1u64, 11400714819323198485u64)))
        let mut src: usize = (r1 as usize) % n_honest
        let mut tries: usize = 0usize
        while alive[src & 2047usize] == 0u8 && tries < n_honest {
          src = src + 1usize
          if src >= n_honest { src = 0usize }
          tries = tries + 1usize
        }
        let ki: usize = ((r1 >> 16u64) as usize) & 15usize
        if skad_lookup {
          if vis_gen >= 65534u16 {
            for vi in 0usize..2048usize { visited[vi] = 0u16 }
            vis_gen = 1u16
          } else {
            vis_gen = vis_gen + 1u16
          }
          skademlia_disjoint_lookup(
            src, key_hi[ki], key_mid[ki], key_lo[ki], 1usize, ki as i32,
            k_param, alpha, vis_gen,
            id_hi, id_mid, id_lo, alive, is_sybil, buckets, blen, b_max,
            node_keymask, dummy_kv_hi, dummy_kv_mid, dummy_kv_lo, dummy_kv_val, dummy_kv_len,
            sybil_list, n_sybil, visited,
            sl_peer, sl_state, sl_dhi, in_sl, seed_buf, reply_buf, tmp_dhi, batch_idx, kv_tmp,
            st0, st1, st, tr_a, tr_b, 0usize, tlens
          )
        } else {
          let _tl: usize = iterative_lookup_single_path(
            src, key_hi[ki], key_mid[ki], key_lo[ki], 1usize, ki as i32,
            k_param, alpha, 1usize, 0usize, false, 1u16,
            id_hi, id_mid, id_lo, alive, is_sybil, buckets, blen, b_max,
            node_keymask, dummy_kv_hi, dummy_kv_mid, dummy_kv_lo, dummy_kv_val, dummy_kv_len,
            sybil_list, n_sybil, visited,
            sl_peer, sl_state, sl_dhi, in_sl, seed_buf, reply_buf, tmp_dhi, batch_idx, kv_tmp,
            st, tr_a, 0usize
          )
        }

        let s0: u64 = st[0usize]
        let s1: u64 = st[1usize]
        let s2: u64 = st[2usize]
        if s0 != 0u64 { agg_ok = agg_ok + 1u64 }
        agg_hops = agg_hops + s1
        agg_rpcs = agg_rpcs + s2
        agg_syb = agg_syb + st[3usize]
        agg_ecl = agg_ecl + st[6usize]

        let hbin: usize = if s1 <= 1u64 { 0usize }
                          else if s1 >= 8u64 { 7usize }
                          else { (s1 - 1u64) as usize }
        let hidx: usize = (6usize + (hbin & 7usize)) & 15usize
        out_agg[hidx] = out_agg[hidx] + 1u64

        let mix: u64 = (s0 << 48u64) | (s1 << 32u64) | (s2 << 16u64) | (st[4usize] & 65535u64)
        digest = fnv1a_mix64(digest, mix)
      }
    }
    out_agg[0usize] = agg_ok
    out_agg[1usize] = agg_hops
    out_agg[2usize] = agg_rpcs
    out_agg[3usize] = agg_syb
    out_agg[4usize] = agg_ecl
    out_agg[5usize] = digest
  }
}

#tile(120)
fn run_lookup_batch_par(
  n_lookups: usize,
  n_chunks: usize,
  n_honest: usize,
  n_sybil: usize,
  k_param: usize,
  alpha: usize,
  seed: u64,
  skad_lookup: bool,
  id_hi: &[u64],
  id_mid: &[u64],
  id_lo: &[u32],
  alive: &[u8],
  is_sybil: &[u8],
  buckets: &[u16],
  blen: &[u8],
  b_max: &[u8],
  node_keymask: &[u64],
  key_hi: &[u64],
  key_mid: &[u64],
  key_lo: &[u32],
  sybil_list: &[u16],
  chunk_agg: &mut [u64]
) -> () {
  if chunk_agg.len < 1920usize || n_chunks > 120usize { return }
  if chunk_agg.len >= 1920usize {
    par for c in 0usize..n_chunks {
      let s: usize = (c * n_lookups) / n_chunks
      let e: usize = ((c + 1usize) * n_lookups) / n_chunks
      region cr {
        let mut loc = alloc<u64>(16usize) in cr
        run_lookup_chunk(
          s, e, n_honest, n_sybil, k_param, alpha, seed, skad_lookup,
          id_hi, id_mid, id_lo, alive, is_sybil, buckets, blen, b_max,
          node_keymask, key_hi, key_mid, key_lo, sybil_list, loc
        )
        for k in 0usize..16usize {
          chunk_agg[c * 16usize + k] = loc[k]
        }
      }
    }
  }
}

fn run_lookup_batch(
  n_lookups: usize,
  jobs: usize,
  n_honest: usize,
  n_sybil: usize,
  k_param: usize,
  alpha: usize,
  seed: u64,
  skad_lookup: bool,
  id_hi: &[u64],
  id_mid: &[u64],
  id_lo: &[u32],
  alive: &[u8],
  is_sybil: &[u8],
  buckets: &[u16],
  blen: &[u8],
  b_max: &[u8],
  node_keymask: &[u64],
  key_hi: &[u64],
  key_mid: &[u64],
  key_lo: &[u32],
  sybil_list: &[u16],
  out_tot: &mut [u64]
) -> () {
  if out_tot.len < 16usize { return }
  if out_tot.len >= 16usize {
    for k in 0usize..16usize { out_tot[k] = 0u64 }
    let n_chunks: usize = if n_lookups < 120usize { n_lookups } else { 120usize }
    if n_chunks == 0usize { return }

    region br {
      let mut chunk_agg = alloc<u64>(2048usize) in br
      if jobs <= 1usize {
        let mut loc = alloc<u64>(16usize) in br
        for c in 0usize..n_chunks {
          let s: usize = (c * n_lookups) / n_chunks
          let e: usize = ((c + 1usize) * n_lookups) / n_chunks
          run_lookup_chunk(
            s, e, n_honest, n_sybil, k_param, alpha, seed, skad_lookup,
            id_hi, id_mid, id_lo, alive, is_sybil, buckets, blen, b_max,
            node_keymask, key_hi, key_mid, key_lo, sybil_list, loc
          )
          let base: usize = (c & 127usize) << 4usize
          for k in 0usize..16usize { chunk_agg[(base + k) & 2047usize] = loc[k] }
        }
      } else {
        run_lookup_batch_par(
          n_lookups, n_chunks, n_honest, n_sybil, k_param, alpha, seed, skad_lookup,
          id_hi, id_mid, id_lo, alive, is_sybil, buckets, blen, b_max,
          node_keymask, key_hi, key_mid, key_lo, sybil_list, chunk_agg
        )
      }

      let mut fold_dig: u64 = 14695981039346656037u64
      for c in 0usize..n_chunks {
        let base: usize = (c & 127usize) << 4usize
        out_tot[0usize] = out_tot[0usize] + chunk_agg[base]
        out_tot[1usize] = out_tot[1usize] + chunk_agg[(base + 1usize) & 2047usize]
        out_tot[2usize] = out_tot[2usize] + chunk_agg[(base + 2usize) & 2047usize]
        out_tot[3usize] = out_tot[3usize] + chunk_agg[(base + 3usize) & 2047usize]
        out_tot[4usize] = out_tot[4usize] + chunk_agg[(base + 4usize) & 2047usize]
        fold_dig = fnv1a_mix64(fold_dig, chunk_agg[(base + 5usize) & 2047usize])
        for b in 0usize..8usize {
          let ob: usize = (6usize + b) & 15usize
          out_tot[ob] = out_tot[ob] + chunk_agg[(base + 6usize + b) & 2047usize]
        }
      }
      out_tot[5usize] = fold_dig
    }
  }
}

// ============================================================================
// Section 9: 1600x900 Phase Quantum XOR-Space DHT Routing & Churn PNG Renderer
// ============================================================================

fn write_u32_be(b: &mut [u8], pos: usize, v: u32) -> () {
  let n: usize = b.len
  if pos + 3usize < n {
    b[pos] = ((v >> 24u32) & 255u32) as u8
    b[pos + 1usize] = ((v >> 16u32) & 255u32) as u8
    b[pos + 2usize] = ((v >> 8u32) & 255u32) as u8
    b[pos + 3usize] = (v & 255u32) as u8
  }
}

fn build_crc32_table(tbl: &mut [u32]) -> () {
  if tbl.len < 256usize { return }
  if tbl.len >= 256usize {
    for i in 0usize..256usize {
      let mut c: u32 = i as u32
      for _k in 0usize..8usize {
        if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) }
        else { c = c >> 1u32 }
      }
      tbl[i] = c
    }
  }
}

fn crc32_range(tbl: &[u32], b: &[u8], start: usize, end: usize) -> u32 {
  if tbl.len < 256usize || end > b.len { return 0u32 }
  let blen_u: usize = b.len
  let lim: usize = if end < blen_u { end } else { blen_u }
  if tbl.len >= 256usize {
    let mut c: u32 = 4294967295u32
    let mut i: usize = start
    while i < lim {
      let idx: usize = ((c ^ (b[i] as u32)) as usize) & 255usize
      c = tbl[idx] ^ (c >> 8u32)
      i = i + 1usize
    }
    return c ^ 4294967295u32
  }
  0u32
}

fn png_adler32(b: &[u8], len: usize) -> u32 {
  let lim: usize = if len < b.len { len } else { b.len }
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  for i in 0usize..lim {
    s1 = (s1 + (b[i] as u32)) % 65521u32
    s2 = (s2 + s1) % 65521u32
  }
  (s2 << 16u32) | s1
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], bits: u32, cnt: u32) -> () {
  if pos.len < 1usize || acc.len < 1usize || nbits.len < 1usize { return }
  let out_cap: usize = out.len
  if pos.len >= 1usize && acc.len >= 1usize && nbits.len >= 1usize {
    let mut a: u64 = acc[0usize] | ((bits as u64) << (nbits[0usize] as u64))
    let mut nb: u32 = nbits[0usize] + cnt
    let mut p: usize = pos[0usize]
    while nb >= 8u32 {
      if p < out_cap {
        out[p] = (a & 255u64) as u8
        p = p + 1usize
      }
      a = a >> 8u64
      nb = nb - 8u32
    }
    acc[0usize] = a
    nbits[0usize] = nb
    pos[0usize] = p
  }
}

fn bitrev(v_in: u32, n: u32) -> u32 {
  let mut v: u32 = v_in
  let mut r: u32 = 0u32
  for _i in 0u32..n {
    r = (r << 1u32) | (v & 1u32)
    v = v >> 1u32
  }
  r
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> () {
  if sym <= 143u32 {
    bw_put_lsb(out, pos, acc, nbits, bitrev(48u32 + sym, 8u32), 8u32)
  } else if sym <= 255u32 {
    bw_put_lsb(out, pos, acc, nbits, bitrev(400u32 + (sym - 144u32), 9u32), 9u32)
  } else if sym <= 279u32 {
    bw_put_lsb(out, pos, acc, nbits, bitrev(sym - 256u32, 7u32), 7u32)
  } else {
    bw_put_lsb(out, pos, acc, nbits, bitrev(192u32 + (sym - 280u32), 8u32), 8u32)
  }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> () {
  let mut lcode: u32 = 257u32
  let mut lextra: u32 = 0u32
  let mut lval: u32 = 0u32
  if mlen <= 10usize { lcode = 257u32 + (mlen - 3usize) as u32 }
  else if mlen <= 18usize { lcode = 265u32 + ((mlen - 11usize) / 2usize) as u32; lextra = 1u32; lval = ((mlen - 11usize) & 1usize) as u32 }
  else if mlen <= 34usize { lcode = 269u32 + ((mlen - 19usize) / 4usize) as u32; lextra = 2u32; lval = ((mlen - 19usize) & 3usize) as u32 }
  else if mlen <= 66usize { lcode = 273u32 + ((mlen - 35usize) / 8usize) as u32; lextra = 3u32; lval = ((mlen - 35usize) & 7usize) as u32 }
  else if mlen <= 130usize { lcode = 277u32 + ((mlen - 67usize) / 16usize) as u32; lextra = 4u32; lval = ((mlen - 67usize) & 15usize) as u32 }
  else if mlen <= 257usize { lcode = 281u32 + ((mlen - 131usize) / 32usize) as u32; lextra = 5u32; lval = ((mlen - 131usize) & 31usize) as u32 }
  else { lcode = 285u32 }
  deflate_emit_lit(out, pos, acc, nbits, lcode)
  if lextra > 0u32 { bw_put_lsb(out, pos, acc, nbits, lval, lextra) }

  let mut dcode: u32 = 0u32
  let mut dextra: u32 = 0u32
  let mut dval: u32 = 0u32
  if dist <= 4usize { dcode = (dist - 1usize) as u32 }
  else {
    let mut base: usize = 5usize
    let mut span: usize = 2usize
    let mut eb: u32 = 1u32
    let mut dc: u32 = 4u32
    while dist >= base + span * 2usize {
      base = base + span * 2usize
      span = span * 2usize
      eb = eb + 1u32
      dc = dc + 2u32
    }
    if dist < base + span {
      dcode = dc; dextra = eb; dval = (dist - base) as u32
    } else {
      dcode = dc + 1u32; dextra = eb; dval = (dist - base - span) as u32
    }
  }
  bw_put_lsb(out, pos, acc, nbits, bitrev(dcode, 5u32), 5u32)
  if dextra > 0u32 { bw_put_lsb(out, pos, acc, nbits, dval, dextra) }
}

fn lz_hash3(a: u8, b: u8, c: u8) -> usize {
  (wrapping_mul(((a as usize) << 10usize) ^ ((b as usize) << 5usize) ^ (c as usize), 2654435761usize)) & 32767usize
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len() { return -1i64 }
  if out.len() < raw_len + 65536usize { return -2i64 }

  region cr {
    let mut fbuf = alloc<u8>(raw_len) in cr
    par for y in 0usize..h {
      let src_row: usize = y * row_bytes
      for x in 0usize..row_raw {
        fbuf[y * row_raw + x] = if x == 0usize {
          1u8
        } else {
          let bx: usize = x - 1usize
          let cur: i32 = rgba[src_row + bx] as i32
          let lf: i32 = if bx >= 4usize { rgba[src_row + bx - 4usize] as i32 } else { 0i32 }
          ((cur - lf) & 255i32) as u8
        }
      }
    }

    let adler: u32 = png_adler32(fbuf, raw_len)
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_start, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_start: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in cr
    let mut acc = alloc<u64>(1usize) in cr
    let mut nbits = alloc<u32>(1usize) in cr
    let mut head = alloc<i32>(32768usize) in cr
    let mut prev = alloc<i32>(32768usize) in cr
    for hi in 0usize..32768usize { head[hi] = -1i32; prev[hi] = -1i32 }
    pos[0usize] = p; acc[0usize] = 0u64; nbits[0usize] = 0u32

    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize {
        let hv: usize = lz_hash3(fbuf[i], fbuf[i + 1usize], fbuf[i + 2usize])
        let mut cand: i32 = head[hv]
        prev[i & 32767usize] = cand
        head[hv] = i as i32
        if i >= 1usize {
          let mut m1: usize = 0usize
          while m1 < max_m && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
          if m1 >= 3usize { best_len = m1; best_dist = 1usize }
        }
        if i >= 4usize && best_len < 258usize {
          let mut m4: usize = 0usize
          while m4 < max_m && fbuf[i + m4] == fbuf[i + m4 - 4usize] { m4 = m4 + 1usize }
          if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
        }
        let mut probes: usize = 0usize
        while cand >= 0i32 && probes < 8usize && best_len < 128usize {
          let cpos: usize = cand as usize
          let dist: usize = i - cpos
          if dist == 0usize || dist > 32768usize { break }
          if fbuf[cpos] == fbuf[i] && fbuf[cpos + 1usize] == fbuf[i + 1usize] && fbuf[cpos + 2usize] == fbuf[i + 2usize] {
            let mut ml: usize = 3usize
            while ml < max_m && fbuf[cpos + ml] == fbuf[i + ml] { ml = ml + 1usize }
            if ml > best_len { best_len = ml; best_dist = dist }
          }
          cand = prev[cpos & 32767usize]
          probes = probes + 1usize
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        let mut skip_end: usize = i + best_len
        if best_len > 16usize { skip_end = i + 16usize }
        let mut k: usize = i + 1usize
        while k < skip_end && k + 2usize < raw_len {
          let kh: usize = lz_hash3(fbuf[k], fbuf[k + 1usize], fbuf[k + 2usize])
          prev[k & 32767usize] = head[kh]
          head[kh] = k as i32
          k = k + 1usize
        }
        i = i + best_len
      } else {
        deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }
    deflate_emit_lit(out, pos, acc, nbits, 256u32)
    if nbits[0usize] > 0u32 {
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8
      pos[0usize] = pos[0usize] + 1usize
    }
    p = pos[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    let zlib_len: usize = p - zlib_start
    write_u32_be(out, idat_len_pos, zlib_len as u32)
    write_u32_be(out, p, crc32_range(crc_tbl, out, idat_crc_start, p)); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, iend_start, p)); p = p + 4usize
    return p as i64
  }
}

// Pure-Phase Taylor sin/cos (zero f64 method calls, immune to compiler math drift)
fn wrap_angle(a_in: f64) -> f64 {
  let pi: f64 = 3.14159265358979323846
  let tau: f64 = 6.28318530717958647692
  let mut a: f64 = a_in
  while a > pi { a = a - tau }
  while a < -pi { a = a + tau }
  a
}

fn fast_sin(a_in: f64) -> f64 {
  let x: f64 = wrap_angle(a_in)
  let x2: f64 = x * x
  let x3: f64 = x * x2
  let x5: f64 = x3 * x2
  let x7: f64 = x5 * x2
  let x9: f64 = x7 * x2
  let x11: f64 = x9 * x2
  x - x3 / 6.0 + x5 / 120.0 - x7 / 5040.0 + x9 / 362880.0 - x11 / 39916800.0
}

fn fast_cos(a_in: f64) -> f64 {
  fast_sin(a_in + 1.57079632679489661923)
}

fn px_blend(rgba: &mut [u8], w: usize, h: usize, x: i32, y: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  if x < 0i32 || y < 0i32 { return }
  let xu: usize = x as usize
  let yu: usize = y as usize
  if xu >= w || yu >= h { return }
  let rlen: usize = rgba.len
  let idx: usize = (yu * w + xu) * 4usize
  if idx + 3usize < rlen {
    let ai: u32 = a as u32
    if ai >= 255u32 {
      rgba[idx] = r; rgba[idx + 1usize] = g; rgba[idx + 2usize] = b; rgba[idx + 3usize] = 255u8
      return
    }
    let inv: u32 = 255u32 - ai
    rgba[idx] = (((r as u32) * ai + (rgba[idx] as u32) * inv) / 255u32) as u8
    rgba[idx + 1usize] = (((g as u32) * ai + (rgba[idx + 1usize] as u32) * inv) / 255u32) as u8
    rgba[idx + 2usize] = (((b as u32) * ai + (rgba[idx + 2usize] as u32) * inv) / 255u32) as u8
    rgba[idx + 3usize] = 255u8
  }
}

fn draw_rect(rgba: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  for dy in 0i32..rh {
    for dx in 0i32..rw {
      px_blend(rgba, w, h, x0 + dx, y0 + dy, r, g, b, a)
    }
  }
}

fn draw_rect_border(rgba: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  for dx in 0i32..rw {
    px_blend(rgba, w, h, x0 + dx, y0, r, g, b, a)
    px_blend(rgba, w, h, x0 + dx, y0 + rh - 1i32, r, g, b, a)
  }
  for dy in 0i32..rh {
    px_blend(rgba, w, h, x0, y0 + dy, r, g, b, a)
    px_blend(rgba, w, h, x0 + rw - 1i32, y0 + dy, r, g, b, a)
  }
}

fn draw_disc(rgba: &mut [u8], w: usize, h: usize, cx: i32, cy: i32, rad: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  let r2: i32 = rad * rad
  for dy in -rad..(rad + 1i32) {
    for dx in -rad..(rad + 1i32) {
      if dx * dx + dy * dy <= r2 {
        px_blend(rgba, w, h, cx + dx, cy + dy, r, g, b, a)
      }
    }
  }
}

fn draw_ring_circle(rgba: &mut [u8], w: usize, h: usize, cx: i32, cy: i32, rad: i32, thick: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  let outer: i32 = rad + thick
  let inner: i32 = if rad > thick { rad - thick } else { 0i32 }
  let o2: i32 = outer * outer
  let i2: i32 = inner * inner
  for dy in -outer..(outer + 1i32) {
    for dx in -outer..(outer + 1i32) {
      let d2: i32 = dx * dx + dy * dy
      if d2 <= o2 && d2 >= i2 {
        px_blend(rgba, w, h, cx + dx, cy + dy, r, g, b, a)
      }
    }
  }
}

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, x1: i32, y1: i32, thick: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  let dx: i32 = x1 - x0
  let dy: i32 = y1 - y0
  let adx: i32 = if dx < 0i32 { -dx } else { dx }
  let ady: i32 = if dy < 0i32 { -dy } else { dy }
  let steps: i32 = if adx > ady { adx } else { ady }
  if steps == 0i32 {
    draw_disc(rgba, w, h, x0, y0, thick, r, g, b, a)
    return
  }
  for s in 0i32..(steps + 1i32) {
    let px: i32 = x0 + (dx * s) / steps
    let py: i32 = y0 + (dy * s) / steps
    if thick <= 0i32 {
      px_blend(rgba, w, h, px, py, r, g, b, a)
    } else {
      draw_disc(rgba, w, h, px, py, thick, r, g, b, a)
    }
  }
}

fn draw_quad_bezier(
  rgba: &mut [u8], w: usize, h: usize,
  x0: f64, y0: f64, cx: f64, cy: f64, x1: f64, y1: f64,
  steps: usize, thick: i32, dashed: bool,
  r: u8, g: u8, b: u8, a: u8
) -> () {
  let inv: f64 = 1.0 / (steps as f64)
  for s in 0usize..(steps + 1usize) {
    if dashed && ((s / 5usize) & 1usize) == 1usize { continue }
    let t: f64 = (s as f64) * inv
    let u: f64 = 1.0 - t
    let px: i32 = (u * u * x0 + 2.0 * u * t * cx + t * t * x1) as i32
    let py: i32 = (u * u * y0 + 2.0 * u * t * cy + t * t * y1) as i32
    if thick <= 0i32 {
      px_blend(rgba, w, h, px, py, r, g, b, a)
    } else {
      draw_disc(rgba, w, h, px, py, thick, r, g, b, a)
    }
  }
}

// 5x7 crisp bitmap font (ASCII uppercase, digits, punctuation)
fn glyph_row(ch: u8, row: usize) -> u8 {
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  if c == 48u8 { // 0
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 2usize { return 25u8 }
    if row == 3usize { return 21u8 }
    if row == 4usize { return 19u8 }
    return 17u8
  }
  if c == 49u8 { // 1
    if row == 0usize { return 4u8 }
    if row == 1usize { return 12u8 }
    if row == 6usize { return 14u8 }
    return 4u8
  }
  if c == 50u8 { // 2
    if row == 0usize { return 14u8 }
    if row == 1usize { return 17u8 }
    if row == 2usize { return 1u8 }
    if row == 3usize { return 6u8 }
    if row == 4usize { return 8u8 }
    if row == 5usize { return 16u8 }
    return 31u8
  }
  if c == 51u8 { // 3
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 3usize { return 6u8 }
    if row == 1usize || row == 5usize { return 17u8 }
    return 1u8
  }
  if c == 52u8 { // 4
    if row == 0usize { return 2u8 }
    if row == 1usize { return 6u8 }
    if row == 2usize { return 10u8 }
    if row == 3usize { return 18u8 }
    if row == 4usize { return 31u8 }
    return 2u8
  }
  if c == 53u8 { // 5
    if row == 0usize { return 31u8 }
    if row == 1usize { return 16u8 }
    if row == 2usize { return 30u8 }
    if row == 3usize || row == 4usize { return 1u8 }
    if row == 5usize { return 17u8 }
    return 14u8
  }
  if c == 54u8 { // 6
    if row == 0usize { return 14u8 }
    if row == 1usize { return 16u8 }
    if row == 2usize { return 30u8 }
    if row == 6usize { return 14u8 }
    return 17u8
  }
  if c == 55u8 { // 7
    if row == 0usize { return 31u8 }
    if row == 1usize { return 1u8 }
    if row == 2usize { return 2u8 }
    if row == 3usize { return 4u8 }
    return 8u8
  }
  if c == 56u8 { // 8
    if row == 0usize || row == 3usize || row == 6usize { return 14u8 }
    return 17u8
  }
  if c == 57u8 { // 9
    if row == 0usize || row == 3usize || row == 6usize { return 14u8 }
    if row == 1usize || row == 2usize { return 17u8 }
    return 1u8
  }
  if c == 65u8 { // A
    if row == 0usize { return 14u8 }
    if row == 3usize { return 31u8 }
    return 17u8
  }
  if c == 66u8 { // B
    if row == 0usize || row == 3usize || row == 6usize { return 30u8 }
    return 17u8
  }
  if c == 67u8 { // C
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 1usize || row == 5usize { return 17u8 }
    return 16u8
  }
  if c == 68u8 { // D
    if row == 0usize || row == 6usize { return 30u8 }
    return 17u8
  }
  if c == 69u8 { // E
    if row == 0usize || row == 6usize { return 31u8 }
    if row == 3usize { return 28u8 }
    return 16u8
  }
  if c == 70u8 { // F
    if row == 0usize { return 31u8 }
    if row == 3usize { return 28u8 }
    return 16u8
  }
  if c == 71u8 { // G
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 1usize { return 16u8 }
    if row == 2usize { return 16u8 }
    if row == 3usize { return 23u8 }
    return 17u8
  }
  if c == 72u8 { // H
    if row == 3usize { return 31u8 }
    return 17u8
  }
  if c == 73u8 { // I
    if row == 0usize || row == 6usize { return 14u8 }
    return 4u8
  }
  if c == 74u8 { // J
    if row == 0usize { return 7u8 }
    if row == 6usize { return 12u8 }
    if row == 5usize { return 18u8 }
    return 2u8
  }
  if c == 75u8 { // K
    if row == 0usize || row == 6usize { return 17u8 }
    if row == 1usize || row == 5usize { return 18u8 }
    if row == 2usize || row == 4usize { return 20u8 }
    return 24u8
  }
  if c == 76u8 { // L
    if row == 6usize { return 31u8 }
    return 16u8
  }
  if c == 77u8 { // M
    if row == 0usize { return 17u8 }
    if row == 1usize { return 27u8 }
    if row == 2usize { return 21u8 }
    return 17u8
  }
  if c == 78u8 { // N
    if row == 1usize { return 25u8 }
    if row == 2usize { return 21u8 }
    if row == 3usize { return 19u8 }
    return 17u8
  }
  if c == 79u8 { // O
    if row == 0usize || row == 6usize { return 14u8 }
    return 17u8
  }
  if c == 80u8 { // P
    if row == 0usize || row == 3usize { return 30u8 }
    if row == 1usize || row == 2usize { return 17u8 }
    return 16u8
  }
  if c == 81u8 { // Q
    if row == 0usize { return 14u8 }
    if row == 4usize { return 21u8 }
    if row == 5usize { return 18u8 }
    if row == 6usize { return 13u8 }
    return 17u8
  }
  if c == 82u8 { // R
    if row == 0usize || row == 3usize { return 30u8 }
    if row == 4usize { return 20u8 }
    if row == 5usize { return 18u8 }
    return 17u8
  }
  if c == 83u8 { // S
    if row == 0usize || row == 3usize || row == 6usize { return 14u8 }
    if row == 1usize || row == 2usize { return 16u8 }
    return 1u8
  }
  if c == 84u8 { // T
    if row == 0usize { return 31u8 }
    return 4u8
  }
  if c == 85u8 { // U
    if row == 6usize { return 14u8 }
    return 17u8
  }
  if c == 86u8 { // V
    if row <= 3usize { return 17u8 }
    if row == 4usize { return 10u8 }
    if row == 5usize { return 10u8 }
    return 4u8
  }
  if c == 87u8 { // W
    if row == 4usize { return 21u8 }
    if row == 5usize { return 27u8 }
    return 17u8
  }
  if c == 88u8 { // X
    if row == 0usize || row == 6usize { return 17u8 }
    if row == 1usize || row == 5usize { return 17u8 }
    if row == 2usize || row == 4usize { return 10u8 }
    return 4u8
  }
  if c == 89u8 { // Y
    if row <= 1usize { return 17u8 }
    if row == 2usize { return 10u8 }
    return 4u8
  }
  if c == 90u8 { // Z
    if row == 0usize || row == 6usize { return 31u8 }
    if row == 1usize { return 1u8 }
    if row == 2usize { return 2u8 }
    if row == 3usize { return 4u8 }
    if row == 4usize { return 8u8 }
    return 16u8
  }
  if c == 45u8 { // -
    if row == 3usize { return 14u8 }
    return 0u8
  }
  if c == 43u8 { // +
    if row == 3usize { return 14u8 }
    if row == 2usize || row == 4usize { return 4u8 }
    return 0u8
  }
  if c == 46u8 { // .
    if row == 6usize { return 4u8 }
    return 0u8
  }
  if c == 58u8 { // :
    if row == 2usize || row == 5usize { return 4u8 }
    return 0u8
  }
  if c == 47u8 { // /
    if row == 1usize { return 1u8 }
    if row == 2usize { return 2u8 }
    if row == 3usize { return 4u8 }
    if row == 4usize { return 8u8 }
    if row == 5usize { return 16u8 }
    return 0u8
  }
  if c == 37u8 { // %
    if row == 0usize { return 25u8 }
    if row == 1usize { return 26u8 }
    if row == 2usize { return 2u8 }
    if row == 3usize { return 4u8 }
    if row == 4usize { return 8u8 }
    if row == 5usize { return 11u8 }
    return 19u8
  }
  if c == 61u8 { // =
    if row == 2usize || row == 4usize { return 14u8 }
    return 0u8
  }
  if c == 40u8 { // (
    if row == 0usize || row == 6usize { return 2u8 }
    if row == 1usize || row == 5usize { return 4u8 }
    return 8u8
  }
  if c == 41u8 { // )
    if row == 0usize || row == 6usize { return 8u8 }
    if row == 1usize || row == 5usize { return 4u8 }
    return 2u8
  }
  if c == 44u8 { // ,
    if row == 5usize { return 4u8 }
    if row == 6usize { return 8u8 }
    return 0u8
  }
  if c == 38u8 { // &
    if row == 0usize { return 12u8 }
    if row == 1usize { return 18u8 }
    if row == 2usize { return 12u8 }
    if row == 3usize { return 12u8 }
    if row == 4usize { return 19u8 }
    if row == 5usize { return 18u8 }
    return 13u8
  }
  0u8
}

fn draw_text_bytes(rgba: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, scale: i32, txt: &[u8], len: usize, r: u8, g: u8, b: u8) -> () {
  let step: i32 = 6i32 * scale
  for i in 0usize..len {
    let ch: u8 = txt[i]
    let cx: i32 = x0 + (i as i32) * step
    for row in 0usize..7usize {
      let bits: u8 = glyph_row(ch, row)
      if bits == 0u8 { continue }
      for col in 0usize..5usize {
        let mask: u8 = (16u8 >> (col as u8))
        if (bits & mask) != 0u8 {
          draw_rect(rgba, w, h, cx + (col as i32) * scale, y0 + (row as i32) * scale, scale, scale, r, g, b, 255u8)
        }
      }
    }
  }
}

fn draw_text_str(rgba: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, scale: i32, s: str, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  region tr {
    let mut tb = alloc<u8>(if n > 0usize { n } else { 1usize }) in tr
    for i in 0usize..n { tb[i] = str_byte(s, i) }
    draw_text_bytes(rgba, w, h, x0, y0, scale, tb, n, r, g, b)
  }
}

fn id_to_angle(hi: u64) -> f64 {
  // Map top 24 bits of 160-bit XOR ID onto [0, 2*pi) starting at top (-pi/2)
  let top24: u64 = hi >> 40u64
  let frac: f64 = (top24 as f64) / 16777216.0
  frac * 6.28318530717958647692 - 1.57079632679489661923
}

fn render_quantum_png(
  path_z: &[u8],
  n_honest: usize,
  n_sybil: usize,
  k_param: usize,
  alpha: usize,
  churn_pct: usize,
  lookups_total: usize,
  id_hi: &[u64],
  alive: &[u8],
  is_sybil: &[u8],
  key0_hi: u64,
  plain_agg: &[u64],
  skad_agg: &[u64],
  clean_ok_pct100: u64,
  churn_only_pct100: u64,
  net_stats_skad: &[u64],
  trace_a: &[u16],
  tlen_a: usize,
  trace_b: &[u16],
  tlen_b: usize,
  digest: u64
) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  let total_n: usize = n_honest + n_sybil

  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    // Background #070913 (7, 9, 19) with subtle radial quantum glow
    par for y in 0usize..h {
      let dy: i32 = (y as i32) - 468i32
      let dy2: i32 = dy * dy
      for x in 0usize..w {
        let idx: usize = (y * w + x) * 4usize
        let dx: i32 = (x as i32) - 500i32
        let d2: i32 = dx * dx + dy2
        let mut r: u8 = 7u8
        let mut g: u8 = 9u8
        let mut b: u8 = 19u8
        if d2 < 220000i32 {
          let glow: i32 = (220000i32 - d2) / 16000i32
          r = (7i32 + glow / 3i32) as u8
          g = (9i32 + glow / 2i32) as u8
          b = (19i32 + glow * 2i32) as u8
        }
        rgba[idx] = r
        rgba[idx + 1usize] = g
        rgba[idx + 2usize] = b
        rgba[idx + 3usize] = 255u8
      }
    }

    // Header bar
    draw_rect(rgba, w, h, 0i32, 0i32, 1600i32, 68i32, 12u8, 17u8, 34u8, 255u8)
    draw_rect(rgba, w, h, 0i32, 67i32, 1600i32, 2i32, 37u8, 99u8, 235u8, 255u8)
    draw_text_str(rgba, w, h, 36i32, 14i32, 3i32, "PHASE KADEMLIA // 160-BIT XOR DHT & S/KADEMLIA ECLIPSE DEFENSE", 226u8, 232u8, 240u8)

    let mut sub = alloc<u8>(160usize) in pr
    let mut sp: usize = 0usize
    sp = buf_push_str(sub, sp, "N=")
    sp = buf_push_u64(sub, sp, n_honest as u64)
    sp = buf_push_str(sub, sp, " HONEST + ")
    sp = buf_push_u64(sub, sp, n_sybil as u64)
    sp = buf_push_str(sub, sp, " SYBILS   K=")
    sp = buf_push_u64(sub, sp, k_param as u64)
    sp = buf_push_str(sub, sp, "   ALPHA=")
    sp = buf_push_u64(sub, sp, alpha as u64)
    sp = buf_push_str(sub, sp, "   CHURN=")
    sp = buf_push_u64(sub, sp, churn_pct as u64)
    sp = buf_push_str(sub, sp, "%   LOOKUPS=")
    sp = buf_push_u64(sub, sp, lookups_total as u64)
    draw_text_bytes(rgba, w, h, 36i32, 44i32, 2i32, sub, sp, 56u8, 189u8, 248u8)

    // Left main panel frame (XOR ID Ring Chord Graph)
    draw_rect(rgba, w, h, 28i32, 84i32, 956i32, 792i32, 10u8, 14u8, 28u8, 220u8)
    draw_rect_border(rgba, w, h, 28i32, 84i32, 956i32, 792i32, 37u8, 99u8, 235u8, 180u8)
    draw_text_str(rgba, w, h, 46i32, 98i32, 2i32, "160-BIT XOR ID RING // ALPHA=3 DISJOINT ROUTING & SYBIL CLUSTER", 148u8, 163u8, 184u8)

    let cx: f64 = 506.0
    let cy: f64 = 468.0
    let ring_r: f64 = 308.0
    let cxi: i32 = 506i32
    let cyi: i32 = 468i32

    // Concentric subtle XOR bucket rings
    draw_ring_circle(rgba, w, h, cxi, cyi, 308i32, 1i32, 37u8, 99u8, 235u8, 150u8)
    draw_ring_circle(rgba, w, h, cxi, cyi, 232i32, 0i32, 37u8, 99u8, 235u8, 55u8)
    draw_ring_circle(rgba, w, h, cxi, cyi, 154i32, 0i32, 124u8, 58u8, 237u8, 45u8)
    draw_ring_circle(rgba, w, h, cxi, cyi, 78i32, 0i32, 34u8, 211u8, 238u8, 40u8)

    // Cardinal XOR prefix labels outside ring (clear of outer Sybil dots)
    draw_text_str(rgba, w, h, 482i32, 118i32, 2i32, "0X00", 148u8, 163u8, 184u8)
    draw_text_str(rgba, w, h, 848i32, 461i32, 2i32, "0X40", 148u8, 163u8, 184u8)
    draw_text_str(rgba, w, h, 482i32, 800i32, 2i32, "0X80", 148u8, 163u8, 184u8)
    draw_text_str(rgba, w, h, 112i32, 461i32, 2i32, "0XC0", 148u8, 163u8, 184u8)

    // Subtle background k-bucket chords (evenly sampled honest peers)
    let chord_stride: usize = if n_honest > 64usize { n_honest / 48usize } else { 1usize }
    let mut ci: usize = 0usize
    while ci < n_honest {
      let nxt: usize = (ci + 137usize) % n_honest
      let a0: f64 = id_to_angle(id_hi[ci])
      let a1: f64 = id_to_angle(id_hi[nxt])
      let x0: f64 = cx + ring_r * fast_cos(a0)
      let y0: f64 = cy + ring_r * fast_sin(a0)
      let x1: f64 = cx + ring_r * fast_cos(a1)
      let y1: f64 = cy + ring_r * fast_sin(a1)
      draw_quad_bezier(rgba, w, h, x0, y0, cx, cy, x1, y1, 64usize, 0i32, false, 37u8, 99u8, 235u8, 52u8)
      ci = ci + chord_stride
    }

    // Plot honest live nodes (#38bdf8) and churned/departed nodes (#a855f7)
    for i in 0usize..n_honest {
      let ang: f64 = id_to_angle(id_hi[i])
      let px: i32 = (cx + ring_r * fast_cos(ang)) as i32
      let py: i32 = (cy + ring_r * fast_sin(ang)) as i32
      if alive[i] != 0u8 {
        draw_disc(rgba, w, h, px, py, 2i32, 56u8, 189u8, 248u8, 210u8)
      } else {
        draw_disc(rgba, w, h, px, py, 3i32, 168u8, 85u8, 247u8, 190u8)
      }
    }

    // Plot Sybil cluster nodes (#7c3aed / #a855f7) slightly outside the ring with dashed eclipse arc
    let targ_ang: f64 = id_to_angle(key0_hi)
    for s in 0usize..n_sybil {
      let idx: usize = n_honest + s
      let ang: f64 = id_to_angle(id_hi[idx])
      let sr: f64 = ring_r + 12.0 + ((s % 3usize) as f64) * 4.0
      let px: i32 = (cx + sr * fast_cos(ang)) as i32
      let py: i32 = (cy + sr * fast_sin(ang)) as i32
      draw_disc(rgba, w, h, px, py, 2i32, 124u8, 58u8, 237u8, 220u8)
    }

    // Dashed Sybil Eclipse shield arc near target key 0
    let mut k_step: i32 = -18i32
    while k_step <= 18i32 {
      if ((k_step + 18i32) / 3i32) % 2i32 == 0i32 {
        let a_arc: f64 = targ_ang + (k_step as f64) * 0.015
        let ax: i32 = (cx + (ring_r + 24.0) * fast_cos(a_arc)) as i32
        let ay: i32 = (cy + (ring_r + 24.0) * fast_sin(a_arc)) as i32
        draw_disc(rgba, w, h, ax, ay, 2i32, 168u8, 85u8, 247u8, 240u8)
      }
      k_step = k_step + 1i32
    }

    // Draw glowing S/Kademlia Disjoint Path B (#2563eb / #38bdf8)
    if tlen_b >= 2usize {
      let lim_b: usize = if tlen_b > 12usize { 12usize } else { tlen_b }
      for i in 0usize..(lim_b - 1usize) {
        let u0: usize = trace_b[i] as usize
        let u1: usize = trace_b[i + 1usize] as usize
        if u0 < total_n && u1 < total_n {
          let a0: f64 = id_to_angle(id_hi[u0])
          let a1: f64 = id_to_angle(id_hi[u1])
          let x0: f64 = cx + ring_r * fast_cos(a0)
          let y0: f64 = cy + ring_r * fast_sin(a0)
          let x1: f64 = cx + ring_r * fast_cos(a1)
          let y1: f64 = cy + ring_r * fast_sin(a1)
          let mx: f64 = cx + (x0 + x1 - 2.0 * cx) * 0.28
          let my: f64 = cy + (y0 + y1 - 2.0 * cy) * 0.28
          let is_syb: bool = is_sybil[u1] != 0u8
          draw_quad_bezier(rgba, w, h, x0, y0, mx, my, x1, y1, 96usize, 2i32, is_syb, 56u8, 189u8, 248u8, 95u8)
          draw_quad_bezier(rgba, w, h, x0, y0, mx, my, x1, y1, 96usize, 1i32, is_syb, 56u8, 189u8, 248u8, 230u8)
          draw_disc(rgba, w, h, x1 as i32, y1 as i32, 5i32, 56u8, 189u8, 248u8, 255u8)
        }
      }
    }

    // Draw glowing S/Kademlia Disjoint Path A (#22d3ee electric cyan)
    if tlen_a >= 2usize {
      let lim_a: usize = if tlen_a > 12usize { 12usize } else { tlen_a }
      for i in 0usize..(lim_a - 1usize) {
        let u0: usize = trace_a[i] as usize
        let u1: usize = trace_a[i + 1usize] as usize
        if u0 < total_n && u1 < total_n {
          let a0: f64 = id_to_angle(id_hi[u0])
          let a1: f64 = id_to_angle(id_hi[u1])
          let x0: f64 = cx + ring_r * fast_cos(a0)
          let y0: f64 = cy + ring_r * fast_sin(a0)
          let x1: f64 = cx + ring_r * fast_cos(a1)
          let y1: f64 = cy + ring_r * fast_sin(a1)
          let mx: f64 = cx + (x0 + x1 - 2.0 * cx) * 0.22
          let my: f64 = cy + (y0 + y1 - 2.0 * cy) * 0.22
          let is_syb: bool = is_sybil[u1] != 0u8
          if is_syb {
            draw_quad_bezier(rgba, w, h, x0, y0, mx, my, x1, y1, 96usize, 1i32, true, 168u8, 85u8, 247u8, 220u8)
          } else {
            draw_quad_bezier(rgba, w, h, x0, y0, mx, my, x1, y1, 96usize, 3i32, false, 34u8, 211u8, 238u8, 80u8)
            draw_quad_bezier(rgba, w, h, x0, y0, mx, my, x1, y1, 96usize, 1i32, false, 34u8, 211u8, 238u8, 255u8)
          }
          draw_disc(rgba, w, h, x1 as i32, y1 as i32, 5i32, 34u8, 211u8, 238u8, 255u8)
        }
      }
    }

    // Glowing Target Key Beacon on the Ring
    let tx: i32 = (cx + ring_r * fast_cos(targ_ang)) as i32
    let ty: i32 = (cy + ring_r * fast_sin(targ_ang)) as i32
    draw_disc(rgba, w, h, tx, ty, 14i32, 34u8, 211u8, 238u8, 70u8)
    draw_disc(rgba, w, h, tx, ty, 8i32, 34u8, 211u8, 238u8, 255u8)
    draw_disc(rgba, w, h, tx, ty, 4i32, 255u8, 255u8, 255u8, 255u8)

    // Bottom Legend inside Left Panel (zero overlap)
    draw_rect(rgba, w, h, 44i32, 826i32, 924i32, 36i32, 15u8, 23u8, 42u8, 220u8)
    draw_disc(rgba, w, h, 64i32, 844i32, 5i32, 56u8, 189u8, 248u8, 255u8)
    draw_text_str(rgba, w, h, 76i32, 837i32, 2i32, "LIVE PEER", 226u8, 232u8, 240u8)

    draw_disc(rgba, w, h, 216i32, 844i32, 5i32, 168u8, 85u8, 247u8, 255u8)
    draw_text_str(rgba, w, h, 228i32, 837i32, 2i32, "CHURNED", 226u8, 232u8, 240u8)

    draw_disc(rgba, w, h, 346i32, 844i32, 5i32, 124u8, 58u8, 237u8, 255u8)
    draw_text_str(rgba, w, h, 358i32, 837i32, 2i32, "SYBIL CLUSTER", 226u8, 232u8, 240u8)

    draw_line(rgba, w, h, 540i32, 844i32, 564i32, 844i32, 2i32, 34u8, 211u8, 238u8, 255u8)
    draw_text_str(rgba, w, h, 574i32, 837i32, 2i32, "DISJOINT PATH A", 34u8, 211u8, 238u8)

    draw_line(rgba, w, h, 774i32, 844i32, 798i32, 844i32, 2i32, 56u8, 189u8, 248u8, 255u8)
    draw_text_str(rgba, w, h, 808i32, 837i32, 2i32, "PATH B", 56u8, 189u8, 248u8)

    // ========================================================================
    // Right Card 1: HOP-COUNT DISTRIBUTION (O(log N))
    // ========================================================================
    draw_rect(rgba, w, h, 1004i32, 84i32, 568i32, 266i32, 10u8, 14u8, 28u8, 235u8)
    draw_rect_border(rgba, w, h, 1004i32, 84i32, 568i32, 266i32, 37u8, 99u8, 235u8, 180u8)
    draw_text_str(rgba, w, h, 1024i32, 98i32, 2i32, "HOP-COUNT DISTRIBUTION (O(LOG N))", 56u8, 189u8, 248u8)

    let mut max_bin: u64 = 1u64
    let mut sum_bin: u64 = 0u64
    for b in 0usize..8usize {
      let c: u64 = skad_agg[6usize + b]
      sum_bin = sum_bin + c
      if c > max_bin { max_bin = c }
    }
    let avg_hops100: u64 = if sum_bin > 0u64 { (skad_agg[1usize] * 100u64) / sum_bin } else { 0u64 }

    let mut hb = alloc<u8>(64usize) in pr
    let mut hp: usize = 0usize
    hp = buf_push_str(hb, hp, "AVG HOPS: ")
    hp = buf_push_fixed2(hb, hp, avg_hops100)
    hp = buf_push_str(hb, hp, "   (LOG2 N = 10.00)")
    draw_text_bytes(rgba, w, h, 1024i32, 124i32, 2i32, hb, hp, 226u8, 232u8, 240u8)

    // Draw 8 vertical bars (bins 1..8+)
    let chart_base_y: i32 = 312i32
    let max_bar_h: i32 = 140i32
    for b in 0usize..8usize {
      let c: u64 = skad_agg[6usize + b]
      let bh: i32 = ((c * (max_bar_h as u64)) / max_bin) as i32
      let bx: i32 = 1034i32 + (b as i32) * 64i32
      let by: i32 = chart_base_y - bh
      if bh > 0i32 {
        let cr_c: u8 = (37usize + (b * 2usize)) as u8
        let cg_c: u8 = (99usize + (b * 16usize)) as u8
        let cb_c: u8 = 238u8
        draw_rect(rgba, w, h, bx, by, 42i32, bh, cr_c, cg_c, cb_c, 240u8)
        draw_rect(rgba, w, h, bx, by, 42i32, 3i32, 34u8, 211u8, 238u8, 255u8)
      }
      // Percentage above bar
      let pct: u64 = if sum_bin > 0u64 { (c * 100u64) / sum_bin } else { 0u64 }
      let mut pl = alloc<u8>(16usize) in pr
      let mut pp: usize = 0usize
      pp = buf_push_u64(pl, pp, pct)
      pp = buf_push_u8(pl, pp, 37u8)
      draw_text_bytes(rgba, w, h, bx + 2i32, by - 18i32, 2i32, pl, pp, 148u8, 163u8, 184u8)

      // Hop label below bar
      let mut hl = alloc<u8>(8usize) in pr
      let mut hlp: usize = 0usize
      hlp = buf_push_u64(hl, hlp, (b + 1usize) as u64)
      if b == 7usize { hlp = buf_push_u8(hl, hlp, 43u8) }
      draw_text_bytes(rgba, w, h, bx + 14i32, chart_base_y + 8i32, 2i32, hl, hlp, 226u8, 232u8, 240u8)
    }

    // ========================================================================
    // Right Card 2: S/KADEMLIA ECLIPSE SURVIVAL
    // ========================================================================
    draw_rect(rgba, w, h, 1004i32, 368i32, 568i32, 266i32, 10u8, 14u8, 28u8, 235u8)
    draw_rect_border(rgba, w, h, 1004i32, 368i32, 568i32, 266i32, 124u8, 58u8, 237u8, 200u8)
    draw_text_str(rgba, w, h, 1024i32, 382i32, 2i32, "S/KADEMLIA ECLIPSE & CHURN SURVIVAL", 168u8, 85u8, 247u8)

    let half_l: u64 = if lookups_total > 1usize { (lookups_total / 2usize) as u64 } else { 1u64 }
    let plain_pct100: u64 = (plain_agg[0usize] * 10000u64) / half_l
    let skad_pct100: u64 = (skad_agg[0usize] * 10000u64) / half_l
    let delta_pct100: u64 = if skad_pct100 >= plain_pct100 { skad_pct100 - plain_pct100 } else { 0u64 }

    let bar_x: i32 = 1024i32
    let bar_w: i32 = 410i32

    // Row 1: Clean baseline
    draw_text_str(rgba, w, h, bar_x, 412i32, 2i32, "CLEAN BASELINE", 226u8, 232u8, 240u8)
    draw_rect(rgba, w, h, bar_x, 432i32, bar_w, 16i32, 20u8, 28u8, 50u8, 255u8)
    draw_rect(rgba, w, h, bar_x, 432i32, ((clean_ok_pct100 * (bar_w as u64)) / 10000u64) as i32, 16i32, 37u8, 99u8, 235u8, 255u8)
    let mut pb1 = alloc<u8>(16usize) in pr
    let p1n: usize = buf_push_u8(pb1, buf_push_fixed2(pb1, 0usize, clean_ok_pct100), 37u8)
    draw_text_bytes(rgba, w, h, bar_x + bar_w + 14i32, 432i32, 2i32, pb1, p1n, 56u8, 189u8, 248u8)

    // Row 2: Churn 30% only
    draw_text_str(rgba, w, h, bar_x, 458i32, 2i32, "CHURN ONLY (NO SYBILS)", 226u8, 232u8, 240u8)
    draw_rect(rgba, w, h, bar_x, 478i32, bar_w, 16i32, 20u8, 28u8, 50u8, 255u8)
    draw_rect(rgba, w, h, bar_x, 478i32, ((churn_only_pct100 * (bar_w as u64)) / 10000u64) as i32, 16i32, 56u8, 189u8, 248u8, 255u8)
    let p2n: usize = buf_push_u8(pb1, buf_push_fixed2(pb1, 0usize, churn_only_pct100), 37u8)
    draw_text_bytes(rgba, w, h, bar_x + bar_w + 14i32, 478i32, 2i32, pb1, p2n, 56u8, 189u8, 248u8)

    // Row 3: Plain Kademlia under Churn + Sybil Eclipse
    draw_text_str(rgba, w, h, bar_x, 504i32, 2i32, "PLAIN KADEMLIA (CHURN+SYBIL)", 168u8, 85u8, 247u8)
    draw_rect(rgba, w, h, bar_x, 524i32, bar_w, 16i32, 20u8, 28u8, 50u8, 255u8)
    draw_rect(rgba, w, h, bar_x, 524i32, ((plain_pct100 * (bar_w as u64)) / 10000u64) as i32, 16i32, 124u8, 58u8, 237u8, 255u8)
    let p3n: usize = buf_push_u8(pb1, buf_push_fixed2(pb1, 0usize, plain_pct100), 37u8)
    draw_text_bytes(rgba, w, h, bar_x + bar_w + 14i32, 524i32, 2i32, pb1, p3n, 168u8, 85u8, 247u8)

    // Row 4: S/Kademlia Disjoint + Diversity Cap
    draw_text_str(rgba, w, h, bar_x, 550i32, 2i32, "S/KADEMLIA DISJOINT+PREFIX CAP", 34u8, 211u8, 238u8)
    draw_rect(rgba, w, h, bar_x, 570i32, bar_w, 16i32, 20u8, 28u8, 50u8, 255u8)
    draw_rect(rgba, w, h, bar_x, 570i32, ((skad_pct100 * (bar_w as u64)) / 10000u64) as i32, 16i32, 34u8, 211u8, 238u8, 255u8)
    let p4n: usize = buf_push_u8(pb1, buf_push_fixed2(pb1, 0usize, skad_pct100), 37u8)
    draw_text_bytes(rgba, w, h, bar_x + bar_w + 14i32, 570i32, 2i32, pb1, p4n, 34u8, 211u8, 238u8)

    let mut db = alloc<u8>(64usize) in pr
    let mut dp: usize = 0usize
    dp = buf_push_str(db, dp, "ECLIPSE PREVENTION DELTA: +")
    dp = buf_push_fixed2(db, dp, delta_pct100)
    dp = buf_push_u8(db, dp, 37u8)
    draw_text_bytes(rgba, w, h, bar_x, 602i32, 2i32, db, dp, 34u8, 211u8, 238u8)

    // ========================================================================
    // Right Card 3: TELEMETRY & VERIFICATION DIGEST
    // ========================================================================
    draw_rect(rgba, w, h, 1004i32, 652i32, 568i32, 224i32, 10u8, 14u8, 28u8, 235u8)
    draw_rect_border(rgba, w, h, 1004i32, 652i32, 568i32, 224i32, 34u8, 211u8, 238u8, 180u8)
    draw_text_str(rgba, w, h, 1024i32, 668i32, 2i32, "DHT TELEMETRY & DETERMINISTIC DIGEST", 34u8, 211u8, 238u8)

    let mut tb = alloc<u8>(96usize) in pr
    let mut tp: usize = 0usize
    tp = buf_push_str(tb, tp, "PING-EVICTS: ")
    tp = buf_push_u64(tb, tp, net_stats_skad[0usize])
    tp = buf_push_str(tb, tp, "   PING-KEEPS: ")
    tp = buf_push_u64(tb, tp, net_stats_skad[1usize])
    draw_text_bytes(rgba, w, h, 1024i32, 704i32, 2i32, tb, tp, 226u8, 232u8, 240u8)

    tp = 0usize
    tp = buf_push_str(tb, tp, "SYBIL REJECTED BY CAP: ")
    tp = buf_push_u64(tb, tp, net_stats_skad[3usize])
    draw_text_bytes(rgba, w, h, 1024i32, 736i32, 2i32, tb, tp, 168u8, 85u8, 247u8)

    tp = 0usize
    tp = buf_push_str(tb, tp, "PLAIN SYBIL HITS: ")
    tp = buf_push_u64(tb, tp, plain_agg[3usize])
    draw_text_bytes(rgba, w, h, 1024i32, 768i32, 2i32, tb, tp, 148u8, 163u8, 184u8)

    tp = 0usize
    tp = buf_push_str(tb, tp, "S/KAD SYBIL HITS: ")
    tp = buf_push_u64(tb, tp, skad_agg[3usize])
    draw_text_bytes(rgba, w, h, 1024i32, 800i32, 2i32, tb, tp, 56u8, 189u8, 248u8)

    tp = 0usize
    tp = buf_push_str(tb, tp, "DIGEST: ")
    tp = buf_push_hex64(tb, tp, digest)
    draw_text_bytes(rgba, w, h, 1024i32, 834i32, 2i32, tb, tp, 34u8, 211u8, 238u8)

    // Encode PNG RGBA8 DEFLATE
    let mut crc_tbl = alloc<u32>(256usize) in pr
    build_crc32_table(crc_tbl)
    let out_cap: usize = (1usize + w * 4usize) * h + 131072usize
    let mut out_png = alloc<u8>(out_cap) in pr
    let plen: i64 = encode_png_rgba8(rgba, w, h, crc_tbl, out_png)
    if plen <= 0i64 { return false }
    return write_file_bytes(path_z, out_png, plen as usize)
  }
}

// ============================================================================
// Section 10: Comprehensive Selftest (24 Cases)
// ============================================================================

fn run_selftest(color: bool) -> i32 {
  let mut passed: usize = 0usize
  let total_cases: usize = 24usize
  let mut digest: u64 = 14695981039346656037u64

  region tr {
    let mut hi = alloc<u64>(64usize) in tr
    let mut mid = alloc<u64>(64usize) in tr
    let mut lo = alloc<u32>(64usize) in tr
    let mut msg = alloc<u8>(64usize) in tr

    // Case 1: SHA-1 empty string == da39a3ee 5e6b4b0d 3255bfef 95601890 afd80709
    sha1_bytes(msg, 0usize, hi, mid, lo, 0usize)
    if hi[0usize] == 15724779818122431245u64 && mid[0usize] == 3627016110640994448u64 && lo[0usize] == 2950170377u32 {
      passed = passed + 1usize
    }
    digest = fnv1a_mix64(digest, hi[0usize])

    // Case 2: SHA-1 "abc" == a9993e36 4706816a ba3e2571 7850c26c 9cd0d89d
    msg[0usize] = 97u8; msg[1usize] = 98u8; msg[2usize] = 99u8
    sha1_bytes(msg, 3usize, hi, mid, lo, 1usize)
    if hi[1usize] == 12220867466687316330u64 && mid[1usize] == 13420205108890747500u64 && lo[1usize] == 2630932637u32 {
      passed = passed + 1usize
    }
    digest = fnv1a_mix64(digest, hi[1usize])

    // Case 3: XOR metric identity d(a,a) == 0 -> bucket_index == -1
    if xor_bucket_index(hi[1usize], mid[1usize], lo[1usize], hi[1usize], mid[1usize], lo[1usize]) == -1i32 {
      passed = passed + 1usize
    }

    // Case 4: XOR metric symmetry d(a,b) == d(b,a)
    let b_ab: i32 = xor_bucket_index(hi[0usize], mid[0usize], lo[0usize], hi[1usize], mid[1usize], lo[1usize])
    let b_ba: i32 = xor_bucket_index(hi[1usize], mid[1usize], lo[1usize], hi[0usize], mid[0usize], lo[0usize])
    if b_ab == b_ba && b_ab >= 0i32 && b_ab < 160i32 { passed = passed + 1usize }

    // Case 5: XOR triangle inequality d(a,c) <= d(a,b) + d(b,c) (overflow-safe u64 check)
    gen_sha1_labeled_id("tri:", 1u64, 2u64, hi, mid, lo, 2usize)
    let dab: u64 = hi[0usize] ^ hi[1usize]
    let dbc: u64 = hi[1usize] ^ hi[2usize]
    let dac: u64 = hi[0usize] ^ hi[2usize]
    let sum_ab_bc: u64 = wrapping_add(dab, dbc)
    let tri_ok: bool = (sum_ab_bc < dab) || (sum_ab_bc >= dac)
    if dac == (dab ^ dbc) && tri_ok { passed = passed + 1usize }

    // Case 6: Bucket index boundary 0 (MSB bit 159 differs)
    if xor_bucket_index(9223372036854775808u64, 0u64, 0u32, 0u64, 0u64, 0u32) == 0i32 { passed = passed + 1usize }

    // Case 7: Bucket index boundary 1 (bit 158 differs)
    if xor_bucket_index(4611686018427387904u64, 0u64, 0u32, 0u64, 0u64, 0u32) == 1i32 { passed = passed + 1usize }

    // Case 8: Bucket index boundary 63 (LSB of hi differs)
    if xor_bucket_index(1u64, 0u64, 0u32, 0u64, 0u64, 0u32) == 63i32 { passed = passed + 1usize }

    // Case 9: Bucket index boundary 64 (MSB of mid differs)
    if xor_bucket_index(0u64, 9223372036854775808u64, 0u32, 0u64, 0u64, 0u32) == 64i32 { passed = passed + 1usize }

    // Case 10: Bucket index boundary 128 (MSB of lo differs)
    if xor_bucket_index(0u64, 0u64, 2147483648u32, 0u64, 0u64, 0u32) == 128i32 { passed = passed + 1usize }

    // Case 11: Bucket index boundary 159 (LSB bit 0 differs, distance == 1)
    if xor_bucket_index(0u64, 0u64, 1u32, 0u64, 0u64, 0u32) == 159i32 { passed = passed + 1usize }

    // Case 12: Strict 160-bit hex parser valid & invalid rejection
    let mut ph = alloc<u64>(1usize) in tr
    let mut pm = alloc<u64>(1usize) in tr
    let mut pl = alloc<u32>(1usize) in tr
    let valid_s: str = "a9993e364706816aba3e25717850c26c9cd0d89d"
    let mut vbuf = alloc<u8>(48usize) in tr
    for i in 0usize..40usize { vbuf[i] = str_byte(valid_s, i) }
    let ok_hex: bool = parse_hex160_strict(vbuf, 40usize, ph, pm, pl)
    vbuf[5usize] = 122u8 // 'z' invalid hex
    let bad_hex: bool = parse_hex160_strict(vbuf, 40usize, ph, pm, pl)
    if ok_hex && !bad_hex && ph[0usize] == hi[1usize] && pm[0usize] == mid[1usize] && pl[0usize] == lo[1usize] {
      passed = passed + 1usize
    }

    // Cases 13-16: k-bucket LRU promotion, ping-before-evict alive keep, ping-before-evict dead evict, S/Kademlia diversity cap
    let mut t_hi = alloc<u64>(2048usize) in tr
    let mut t_mid = alloc<u64>(2048usize) in tr
    let mut t_lo = alloc<u32>(2048usize) in tr
    let mut t_alive = alloc<u8>(2048usize) in tr
    let mut t_sub = alloc<u16>(2048usize) in tr
    let mut t_bmax = alloc<u8>(2048usize) in tr
    let mut t_bkt = alloc<u16>(16usize * MAX_BUCKETS * MAX_K) in tr
    let mut t_blen = alloc<u8>(16usize * MAX_BUCKETS) in tr
    for i in 0usize..(16usize * MAX_BUCKETS) { t_blen[i] = 0u8 }
    for i in 0usize..16usize { t_bmax[i] = 0u8 }
    t_hi[0usize] = 0u64; t_mid[0usize] = 0u64; t_lo[0usize] = 0u32; t_alive[0usize] = 1u8; t_sub[0usize] = 1u16
    // Peers 1..5 all fall in bucket 0 (MSB=1)
    for i in 1usize..6usize {
      t_hi[i] = 9223372036854775808u64 + (i as u64)
      t_mid[i] = 0u64; t_lo[i] = 0u32; t_alive[i] = 1u8
      t_sub[i] = (100usize + i) as u16
    }
    let _r1: i32 = rt_observe(0usize, 1usize, 3usize, 0usize, t_hi, t_mid, t_lo, t_alive, t_sub, t_bkt, t_blen, t_bmax)
    let _r2: i32 = rt_observe(0usize, 2usize, 3usize, 0usize, t_hi, t_mid, t_lo, t_alive, t_sub, t_bkt, t_blen, t_bmax)
    let _r3: i32 = rt_observe(0usize, 3usize, 3usize, 0usize, t_hi, t_mid, t_lo, t_alive, t_sub, t_bkt, t_blen, t_bmax)
    // Case 13: LRU promote peer 1 from head (0) to tail (2) -> order becomes [2, 3, 1]
    let r_lru: i32 = rt_observe(0usize, 1usize, 3usize, 0usize, t_hi, t_mid, t_lo, t_alive, t_sub, t_bkt, t_blen, t_bmax)
    if r_lru == 1i32 && t_bkt[0usize] == 2u16 && t_bkt[1usize] == 3u16 && t_bkt[2usize] == 1u16 {
      passed = passed + 1usize
    }

    // Case 14: Ping-before-evict when oldest (peer 2) is ALIVE -> keep peer 2 (promoted to tail), discard peer 4 -> [3, 1, 2]
    let r_keep: i32 = rt_observe(0usize, 4usize, 3usize, 0usize, t_hi, t_mid, t_lo, t_alive, t_sub, t_bkt, t_blen, t_bmax)
    if r_keep == 3i32 && t_bkt[0usize] == 3u16 && t_bkt[1usize] == 1u16 && t_bkt[2usize] == 2u16 {
      passed = passed + 1usize
    }

    // Case 15: Ping-before-evict when oldest (peer 3) is DEAD -> evict peer 3, insert peer 4 at tail -> [1, 2, 4]
    t_alive[3usize] = 0u8
    let r_evict: i32 = rt_observe(0usize, 4usize, 3usize, 0usize, t_hi, t_mid, t_lo, t_alive, t_sub, t_bkt, t_blen, t_bmax)
    if r_evict == 4i32 && t_bkt[0usize] == 1u16 && t_bkt[1usize] == 2u16 && t_bkt[2usize] == 4u16 {
      passed = passed + 1usize
    }

    // Case 16: S/Kademlia sibling-prefix diversity cap (max 1 per /16 subnet) rejects peer 5 sharing subnet with peer 4
    t_sub[5usize] = t_sub[4usize]
    t_alive[1usize] = 0u8
    let r_cap: i32 = rt_observe(0usize, 5usize, 3usize, 1usize, t_hi, t_mid, t_lo, t_alive, t_sub, t_bkt, t_blen, t_bmax)
    if r_cap == 5i32 { passed = passed + 1usize }

    // Cases 17-24: Full 256-node & 1024-node Kademlia + STORE/FIND_VALUE + O(log N) + Churn + S/Kademlia Eclipse defense
    let n_h: usize = 1024usize
    let n_s: usize = 256usize
    let tot_n: usize = n_h + n_s
    let mut id_hi = alloc<u64>(2048usize) in tr
    let mut id_mid = alloc<u64>(2048usize) in tr
    let mut id_lo = alloc<u32>(2048usize) in tr
    let mut alive = alloc<u8>(2048usize) in tr
    let mut is_syb = alloc<u8>(2048usize) in tr
    let mut subnet = alloc<u16>(2048usize) in tr
    let mut buckets = alloc<u16>(tot_n * MAX_BUCKETS * MAX_K) in tr
    let mut blen = alloc<u8>(tot_n * MAX_BUCKETS) in tr
    let mut b_max = alloc<u8>(2048usize) in tr
    let mut keymask = alloc<u64>(2048usize) in tr
    let mut k_hi = alloc<u64>(16usize) in tr
    let mut k_mid = alloc<u64>(16usize) in tr
    let mut k_lo = alloc<u32>(16usize) in tr
    let mut syb_list = alloc<u16>(n_s) in tr
    let mut nstats = alloc<u64>(8usize) in tr
    let mut agg_clean = alloc<u64>(16usize) in tr
    let mut agg_churn = alloc<u64>(16usize) in tr
    let mut agg_plain = alloc<u64>(16usize) in tr
    let mut agg_skad = alloc<u64>(16usize) in tr

    // Build Clean 1024-node network (0% churn, 0 sybils)
    build_network(n_h, 0usize, 20usize, 0usize, 42u64, 0usize,
                  id_hi, id_mid, id_lo, alive, is_syb, subnet, buckets, blen, b_max,
                  keymask, k_hi, k_mid, k_lo, syb_list, nstats)

    // Case 17: Exact 160-bit KV STORE (replicated to closest live peers) + FIND_VALUE via iterative lookup
    let mut kv_hi = alloc<u64>(n_h * MAX_KV_PER_NODE) in tr
    let mut kv_mid = alloc<u64>(n_h * MAX_KV_PER_NODE) in tr
    let mut kv_lo = alloc<u32>(n_h * MAX_KV_PER_NODE) in tr
    let mut kv_val = alloc<u64>(n_h * MAX_KV_PER_NODE) in tr
    let mut kv_len = alloc<u8>(n_h) in tr
    for i in 0usize..n_h { kv_len[i] = 0u8 }
    let mut vis = alloc<u16>(2048usize) in tr
    let mut sl_p = alloc<u16>(64usize) in tr
    let mut sl_s = alloc<u8>(64usize) in tr
    let mut sl_d = alloc<u64>(64usize) in tr
    let mut in_sl = alloc<u64>(32usize) in tr
    let mut sbuf = alloc<u16>(32usize) in tr
    let mut rbuf = alloc<u16>(32usize) in tr
    let mut tdhi = alloc<u64>(32usize) in tr
    let mut bidx = alloc<usize>(8usize) in tr
    let mut kvt = alloc<u64>(1usize) in tr
    let mut st = alloc<u64>(8usize) in tr
    let mut tra = alloc<u16>(16usize) in tr
    let _tl0: usize = iterative_lookup_single_path(
      0usize, k_hi[0usize], k_mid[0usize], k_lo[0usize], 0usize, -1i32, 20usize, 3usize,
      1usize, 0usize, false, 1u16,
      id_hi, id_mid, id_lo, alive, is_syb, buckets, blen, b_max,
      keymask, kv_hi, kv_mid, kv_lo, kv_val, kv_len,
      syb_list, 0usize, vis, sl_p, sl_s, sl_d, in_sl, sbuf, rbuf, tdhi, bidx, kvt, st, tra, 0usize
    )
    let mut stored_cnt: usize = 0usize
    for si in 0usize..64usize {
      if sl_s[si] == 1u8 && stored_cnt < 20usize {
        let pu: usize = sl_p[si] as usize
        if pu < n_h {
          if node_kv_put(pu, k_hi[0usize], k_mid[0usize], k_lo[0usize], 987654321u64, kv_hi, kv_mid, kv_lo, kv_val, kv_len) {
            stored_cnt = stored_cnt + 1usize
          }
        }
      }
    }
    let _tl1: usize = iterative_lookup_single_path(
      512usize, k_hi[0usize], k_mid[0usize], k_lo[0usize], 1usize, -1i32, 20usize, 3usize,
      1usize, 0usize, false, 1u16,
      id_hi, id_mid, id_lo, alive, is_syb, buckets, blen, b_max,
      keymask, kv_hi, kv_mid, kv_lo, kv_val, kv_len,
      syb_list, 0usize, vis, sl_p, sl_s, sl_d, in_sl, sbuf, rbuf, tdhi, bidx, kvt, st, tra, 0usize
    )
    if stored_cnt >= 10usize && st[0usize] == 1u64 && st[5usize] == 987654321u64 { passed = passed + 1usize }

    // Case 18: Clean 1024-node FIND_VALUE 100% success across 500 lookups
    run_lookup_batch(500usize, 1usize, n_h, 0usize, 20usize, 3usize, 42u64, false,
                     id_hi, id_mid, id_lo, alive, is_syb, buckets, blen, b_max,
                     keymask, k_hi, k_mid, k_lo, syb_list, agg_clean)
    if agg_clean[0usize] == 500u64 { passed = passed + 1usize }
    digest = fnv1a_mix64(digest, agg_clean[5usize])

    // Case 19: O(log N) hop bound on 1024-node network (avg hops <= 6.0, well below log2(1024)=10)
    if agg_clean[1usize] <= 3000u64 && agg_clean[1usize] >= 500u64 { passed = passed + 1usize }

    // Case 20: 30% Churn recovery (>= 98% lookup success under 30% node departures)
    build_network(n_h, 0usize, 20usize, 30usize, 42u64, 0usize,
                  id_hi, id_mid, id_lo, alive, is_syb, subnet, buckets, blen, b_max,
                  keymask, k_hi, k_mid, k_lo, syb_list, nstats)
    run_lookup_batch(500usize, 1usize, n_h, 0usize, 20usize, 3usize, 42u64, false,
                     id_hi, id_mid, id_lo, alive, is_syb, buckets, blen, b_max,
                     keymask, k_hi, k_mid, k_lo, syb_list, agg_churn)
    if agg_churn[0usize] >= 490u64 && nstats[5usize] >= 300u64 { passed = passed + 1usize }
    digest = fnv1a_mix64(digest, agg_churn[5usize])

    // Case 21: Plain Kademlia under 30% Churn + 256 Sybil Eclipse attack suffers Sybil hits
    build_network(n_h, n_s, 20usize, 30usize, 42u64, 0usize,
                  id_hi, id_mid, id_lo, alive, is_syb, subnet, buckets, blen, b_max,
                  keymask, k_hi, k_mid, k_lo, syb_list, nstats)
    let plain_syb_ins: u64 = nstats[2usize]
    run_lookup_batch(500usize, 1usize, n_h, n_s, 20usize, 3usize, 42u64, false,
                     id_hi, id_mid, id_lo, alive, is_syb, buckets, blen, b_max,
                     keymask, k_hi, k_mid, k_lo, syb_list, agg_plain)
    if plain_syb_ins > 0u64 && agg_plain[3usize] > 0u64 { passed = passed + 1usize }
    digest = fnv1a_mix64(digest, agg_plain[5usize])

    // Case 22: S/Kademlia diversity cap rejects Sybils and beats Plain Kademlia on survival & eclipse prevention
    build_network(n_h, n_s, 20usize, 30usize, 42u64, 2usize,
                  id_hi, id_mid, id_lo, alive, is_syb, subnet, buckets, blen, b_max,
                  keymask, k_hi, k_mid, k_lo, syb_list, nstats)
    let skad_syb_rej: u64 = nstats[3usize]
    run_lookup_batch(500usize, 1usize, n_h, n_s, 20usize, 3usize, 42u64, true,
                     id_hi, id_mid, id_lo, alive, is_syb, buckets, blen, b_max,
                     keymask, k_hi, k_mid, k_lo, syb_list, agg_skad)
    if skad_syb_rej > 0u64 && agg_skad[0usize] > agg_plain[0usize] && agg_skad[4usize] < agg_plain[4usize] {
      passed = passed + 1usize
    }
    digest = fnv1a_mix64(digest, agg_skad[5usize])

    // Case 23: Exact 1c vs 15c parallel parity on S/Kademlia batch
    let mut agg_skad_par = alloc<u64>(16usize) in tr
    run_lookup_batch(500usize, 15usize, n_h, n_s, 20usize, 3usize, 42u64, true,
                     id_hi, id_mid, id_lo, alive, is_syb, buckets, blen, b_max,
                     keymask, k_hi, k_mid, k_lo, syb_list, agg_skad_par)
    if agg_skad_par[0usize] == agg_skad[0usize] && agg_skad_par[1usize] == agg_skad[1usize] && agg_skad_par[5usize] == agg_skad[5usize] {
      passed = passed + 1usize
    }

    // Case 24: Exact FIND_NODE target convergence (node 0 finds exact node 777)
    build_network(n_h, 0usize, 20usize, 0usize, 42u64, 0usize,
                  id_hi, id_mid, id_lo, alive, is_syb, subnet, buckets, blen, b_max,
                  keymask, k_hi, k_mid, k_lo, syb_list, nstats)
    let _tl2: usize = iterative_lookup_single_path(
      0usize, id_hi[777usize], id_mid[777usize], id_lo[777usize], 0usize, -1i32, 20usize, 3usize,
      1usize, 0usize, false, 1u16,
      id_hi, id_mid, id_lo, alive, is_syb, buckets, blen, b_max,
      keymask, kv_hi, kv_mid, kv_lo, kv_val, kv_len,
      syb_list, 0usize, vis, sl_p, sl_s, sl_d, in_sl, sbuf, rbuf, tdhi, bidx, kvt, st, tra, 0usize
    )
    if st[0usize] == 1u64 && st[4usize] == 777u64 { passed = passed + 1usize }
  }

  stdout_esc(color, "\x1b[38;2;34;211;238m")
  stdout_str("SELFTEST ")
  stdout_esc(color, "\x1b[0m")
  stdout_u64(passed as u64)
  stdout_str("/")
  stdout_u64(total_cases as u64)
  stdout_str(" PASS digest=")
  stdout_hex64(digest)
  stdout_str("\n")
  if passed == total_cases { 0i32 } else { 1i32 }
}

// ============================================================================
// Section 11: Sim & Bench Subcommands + CLI
// ============================================================================

fn run_sim_or_bench(
  is_bench: bool,
  n_honest: usize,
  n_sybil: usize,
  k_param: usize,
  alpha: usize,
  churn_pct: usize,
  lookups: usize,
  seed: u64,
  jobs: usize,
  has_png: bool,
  png_path: &[u8],
  color: bool
) -> i32 {
  let total_n: usize = n_honest + n_sybil
  let half_l: usize = if lookups >= 2usize { lookups / 2usize } else { 1usize }

  region sr {
    let mut id_hi = alloc<u64>(2048usize) in sr
    let mut id_mid = alloc<u64>(2048usize) in sr
    let mut id_lo = alloc<u32>(2048usize) in sr
    let mut alive = alloc<u8>(2048usize) in sr
    let mut is_syb = alloc<u8>(2048usize) in sr
    let mut subnet = alloc<u16>(2048usize) in sr
    let mut buckets = alloc<u16>(total_n * MAX_BUCKETS * MAX_K) in sr
    let mut blen = alloc<u8>(total_n * MAX_BUCKETS) in sr
    let mut b_max = alloc<u8>(2048usize) in sr
    let mut keymask = alloc<u64>(2048usize) in sr
    let mut k_hi = alloc<u64>(16usize) in sr
    let mut k_mid = alloc<u64>(16usize) in sr
    let mut k_lo = alloc<u32>(16usize) in sr
    let mut syb_list = alloc<u16>(if n_sybil > 0usize { n_sybil } else { 1usize }) in sr

    let mut nstats_plain = alloc<u64>(8usize) in sr
    let mut nstats_skad = alloc<u64>(8usize) in sr
    let mut agg_plain = alloc<u64>(16usize) in sr
    let mut agg_skad = alloc<u64>(16usize) in sr

    // Optional baseline telemetry for sim/render
    let mut clean_pct100: u64 = 10000u64
    let mut churn_only_pct100: u64 = 9950u64
    if !is_bench || has_png {
      let mut agg_tmp = alloc<u64>(16usize) in sr
      let mut ns_tmp = alloc<u64>(8usize) in sr
      build_network(n_honest, 0usize, k_param, 0usize, seed, 0usize,
                    id_hi, id_mid, id_lo, alive, is_syb, subnet, buckets, blen, b_max,
                    keymask, k_hi, k_mid, k_lo, syb_list, ns_tmp)
      run_lookup_batch(1000usize, jobs, n_honest, 0usize, k_param, alpha, seed, false,
                       id_hi, id_mid, id_lo, alive, is_syb, buckets, blen, b_max,
                       keymask, k_hi, k_mid, k_lo, syb_list, agg_tmp)
      clean_pct100 = (agg_tmp[0usize] * 10000u64) / 1000u64

      build_network(n_honest, 0usize, k_param, churn_pct, seed, 0usize,
                    id_hi, id_mid, id_lo, alive, is_syb, subnet, buckets, blen, b_max,
                    keymask, k_hi, k_mid, k_lo, syb_list, ns_tmp)
      run_lookup_batch(1000usize, jobs, n_honest, 0usize, k_param, alpha, seed, false,
                       id_hi, id_mid, id_lo, alive, is_syb, buckets, blen, b_max,
                       keymask, k_hi, k_mid, k_lo, syb_list, agg_tmp)
      churn_only_pct100 = (agg_tmp[0usize] * 10000u64) / 1000u64
    }

    // 1. Plain Kademlia under churn + Sybil/Eclipse attack
    build_network(n_honest, n_sybil, k_param, churn_pct, seed, 0usize,
                  id_hi, id_mid, id_lo, alive, is_syb, subnet, buckets, blen, b_max,
                  keymask, k_hi, k_mid, k_lo, syb_list, nstats_plain)
    let t0: u64 = now_ns()
    run_lookup_batch(half_l, jobs, n_honest, n_sybil, k_param, alpha, seed, false,
                     id_hi, id_mid, id_lo, alive, is_syb, buckets, blen, b_max,
                     keymask, k_hi, k_mid, k_lo, syb_list, agg_plain)
    let t1: u64 = now_ns()

    // 2. S/Kademlia (disjoint paths + sibling-prefix diversity cap) under exact same churn + Sybils
    build_network(n_honest, n_sybil, k_param, churn_pct, seed, 2usize,
                  id_hi, id_mid, id_lo, alive, is_syb, subnet, buckets, blen, b_max,
                  keymask, k_hi, k_mid, k_lo, syb_list, nstats_skad)
    let t2: u64 = now_ns()
    run_lookup_batch(half_l, jobs, n_honest, n_sybil, k_param, alpha, seed, true,
                     id_hi, id_mid, id_lo, alive, is_syb, buckets, blen, b_max,
                     keymask, k_hi, k_mid, k_lo, syb_list, agg_skad)
    let t3: u64 = now_ns()

    let elapsed_ns: u64 = (t1 - t0) + (t3 - t2)
    let elapsed_ms100: u64 = elapsed_ns / 10000u64
    let tot_lookups: u64 = (half_l * 2usize) as u64
    let lps: u64 = if elapsed_ns > 0u64 { (tot_lookups * 1000000000u64) / elapsed_ns } else { 0u64 }

    let plain_ok100: u64 = (agg_plain[0usize] * 10000u64) / (half_l as u64)
    let skad_ok100: u64 = (agg_skad[0usize] * 10000u64) / (half_l as u64)
    let delta100: u64 = if skad_ok100 >= plain_ok100 { skad_ok100 - plain_ok100 } else { 0u64 }
    let plain_hops100: u64 = (agg_plain[1usize] * 100u64) / (half_l as u64)
    let skad_hops100: u64 = (agg_skad[1usize] * 100u64) / (half_l as u64)
    let digest: u64 = fnv1a_mix64(agg_plain[5usize], agg_skad[5usize])

    // Capture a live disjoint-path trace for PNG visualization if requested
    if has_png {
      let mut vis = alloc<u16>(2048usize) in sr
      for vi in 0usize..2048usize { vis[vi] = 0u16 }
      let mut sl_p = alloc<u16>(64usize) in sr
      let mut sl_s = alloc<u8>(64usize) in sr
      let mut sl_d = alloc<u64>(64usize) in sr
      let mut in_sl = alloc<u64>(32usize) in sr
      let mut sbuf = alloc<u16>(32usize) in sr
      let mut rbuf = alloc<u16>(32usize) in sr
      let mut tdhi = alloc<u64>(32usize) in sr
      let mut bidx = alloc<usize>(8usize) in sr
      let mut kvt = alloc<u64>(1usize) in sr
      let mut st = alloc<u64>(8usize) in sr
      let mut st0 = alloc<u64>(8usize) in sr
      let mut st1 = alloc<u64>(8usize) in sr
      let mut dkv_hi = alloc<u64>(1usize) in sr
      let mut dkv_mid = alloc<u64>(1usize) in sr
      let mut dkv_lo = alloc<u32>(1usize) in sr
      let mut dkv_val = alloc<u64>(1usize) in sr
      let mut dkv_len = alloc<u8>(1usize) in sr
      let mut tra = alloc<u16>(32usize) in sr
      let mut trb = alloc<u16>(32usize) in sr
      let mut tlens = alloc<usize>(2usize) in sr
      // Pick an alive honest source node opposite key 0 on the ring
      let mut src_vis: usize = 0usize
      for i in 0usize..n_honest {
        if alive[i & 2047usize] != 0u8 { src_vis = i; break }
      }
      skademlia_disjoint_lookup(
        src_vis, k_hi[0usize], k_mid[0usize], k_lo[0usize], 1usize, 0i32,
        k_param, alpha, 1u16,
        id_hi, id_mid, id_lo, alive, is_syb, buckets, blen, b_max,
        keymask, dkv_hi, dkv_mid, dkv_lo, dkv_val, dkv_len,
        syb_list, n_sybil, vis,
        sl_p, sl_s, sl_d, in_sl, sbuf, rbuf, tdhi, bidx, kvt, st0, st1, st,
        tra, trb, 32usize, tlens
      )
      // Also run path B explicitly if path A succeeded immediately so both disjoint paths display
      if tlens[1usize] < 2usize {
        vis[src_vis & 2047usize] = 2u16
        tlens[1usize] = iterative_lookup_single_path(
          src_vis, k_hi[0usize], k_mid[0usize], k_lo[0usize], 1usize, 0i32,
          k_param, alpha, 2usize, 1usize, true, 2u16,
          id_hi, id_mid, id_lo, alive, is_syb, buckets, blen, b_max,
          keymask, dkv_hi, dkv_mid, dkv_lo, dkv_val, dkv_len,
          syb_list, n_sybil, vis,
          sl_p, sl_s, sl_d, in_sl, sbuf, rbuf, tdhi, bidx, kvt, st,
          trb, 32usize
        )
      }
      let ok_png: bool = render_quantum_png(
        png_path, n_honest, n_sybil, k_param, alpha, churn_pct, half_l * 2usize,
        id_hi, alive, is_syb, k_hi[0usize],
        agg_plain, agg_skad, clean_pct100, churn_only_pct100, nstats_skad,
        tra, tlens[0usize], trb, tlens[1usize], digest
      )
      if !ok_png {
        stderr_str("phase_kademlia: failed to write PNG\n")
        return 1i32
      }
    }

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    if is_bench { stdout_str("BENCH") } else { stdout_str("SIM") }
    stdout_esc(color, "\x1b[0m")
    stdout_str(" nodes=")
    stdout_u64(n_honest as u64)
    stdout_str(" sybils=")
    stdout_u64(n_sybil as u64)
    stdout_str(" k=")
    stdout_u64(k_param as u64)
    stdout_str(" alpha=")
    stdout_u64(alpha as u64)
    stdout_str(" churn=")
    stdout_u64(churn_pct as u64)
    stdout_str("% lookups=")
    stdout_u64(tot_lookups)
    stdout_str(" jobs=")
    stdout_u64(jobs as u64)
    stdout_str("\n")

    stdout_str("PLAIN ok=")
    stdout_u64(agg_plain[0usize])
    stdout_str("/")
    stdout_u64(half_l as u64)
    stdout_str(" (")
    stdout_fixed2(plain_ok100)
    stdout_str("%) avg_hops=")
    stdout_fixed2(plain_hops100)
    stdout_str(" rpcs=")
    stdout_u64(agg_plain[2usize])
    stdout_str(" sybil_hits=")
    stdout_u64(agg_plain[3usize])
    stdout_str(" eclipsed=")
    stdout_u64(agg_plain[4usize])
    stdout_str("\n")

    stdout_str("SKAD  ok=")
    stdout_u64(agg_skad[0usize])
    stdout_str("/")
    stdout_u64(half_l as u64)
    stdout_str(" (")
    stdout_fixed2(skad_ok100)
    stdout_str("%) avg_hops=")
    stdout_fixed2(skad_hops100)
    stdout_str(" rpcs=")
    stdout_u64(agg_skad[2usize])
    stdout_str(" sybil_hits=")
    stdout_u64(agg_skad[3usize])
    stdout_str(" eclipsed=")
    stdout_u64(agg_skad[4usize])
    stdout_str(" delta=+")
    stdout_fixed2(delta100)
    stdout_str("%\n")

    stdout_str("NET   ping_evicts=")
    stdout_u64(nstats_skad[0usize])
    stdout_str(" ping_keeps=")
    stdout_u64(nstats_skad[1usize])
    stdout_str(" sybil_rejected=")
    stdout_u64(nstats_skad[3usize])
    stdout_str(" inner_ms=")
    stdout_fixed2(elapsed_ms100)
    stdout_str(" lookups_per_s=")
    stdout_u64(lps)
    stdout_str(" digest=")
    stdout_hex64(digest)
    stdout_str("\n")
  }
  0i32
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "\x1b[38;2;34;211;238m")
  stdout_str("phase_kademlia")
  stdout_esc(color, "\x1b[0m")
  stdout_str(" -- 160-bit XOR Kademlia & S/Kademlia DHT Simulator + Quantum PNG Renderer\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_kademlia selftest [--no-color]\n")
  stdout_str("  phase_kademlia sim [--nodes N] [--sybils S] [--k K] [--alpha A] [--churn PCT] [--lookups L] [--seed U64] [--jobs J] [--target-hex 40HEX] [--render-png PATH] [--no-color]\n")
  stdout_str("  phase_kademlia bench [--nodes N] [--sybils S] [--k K] [--alpha A] [--churn PCT] [--lookups L] [--seed U64] [--jobs J] [--render-png PATH] [--no-color]\n")
}

fn main() -> i32 {
  let argc: usize = cli_arg_count() as usize
  let mut color: bool = !has_no_color_env()
  let mut want_help: bool = false
  let mut n_honest: usize = 1024usize
  let mut n_sybil: usize = 256usize
  let mut k_param: usize = 20usize
  let mut alpha: usize = 3usize
  let mut churn_pct: usize = 30usize
  let mut lookups: usize = 4000usize
  let mut lookups_set: bool = false
  let mut seed: u64 = 42u64
  let mut jobs: usize = 1usize
  let mut has_png: bool = false

  region mr {
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut png_path = alloc<u8>(4096usize) in mr
    png_path[0usize] = 0u8
    let mut th_hi = alloc<u64>(1usize) in mr
    let mut th_mid = alloc<u64>(1usize) in mr
    let mut th_lo = alloc<u32>(1usize) in mr

    let mut ai: usize = 1usize
    while ai < argc {
      let rn: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if rn < 0i64 { 0usize } else { rn as usize }
      // Reject NUL bytes in any CLI argument
      for bi in 0usize..n {
        if tmp[bi] == 0u8 { stderr_str("phase_kademlia: NUL byte in argument\n"); return 1i32 }
      }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--nodes") {
        if ai + 1usize >= argc { stderr_str("phase_kademlia: --nodes requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
        if pv < 16i64 || pv > 1536i64 { stderr_str("phase_kademlia: invalid --nodes (must be 16..1536)\n"); return 1i32 }
        n_honest = pv as usize
      } else if arg_eq(tmp, n, "--sybils") {
        if ai + 1usize >= argc { stderr_str("phase_kademlia: --sybils requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
        if pv < 0i64 || pv > 512i64 { stderr_str("phase_kademlia: invalid --sybils (must be 0..512)\n"); return 1i32 }
        n_sybil = pv as usize
      } else if arg_eq(tmp, n, "--k") {
        if ai + 1usize >= argc { stderr_str("phase_kademlia: --k requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
        if pv < 1i64 || pv > (MAX_K as i64) { stderr_str("phase_kademlia: invalid --k (must be 1..24)\n"); return 1i32 }
        k_param = pv as usize
      } else if arg_eq(tmp, n, "--alpha") {
        if ai + 1usize >= argc { stderr_str("phase_kademlia: --alpha requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
        if pv < 1i64 || pv > (MAX_ALPHA as i64) { stderr_str("phase_kademlia: invalid --alpha (must be 1..8)\n"); return 1i32 }
        alpha = pv as usize
      } else if arg_eq(tmp, n, "--churn") {
        if ai + 1usize >= argc { stderr_str("phase_kademlia: --churn requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
        if pv < 0i64 || pv > 80i64 { stderr_str("phase_kademlia: invalid --churn (must be 0..80)\n"); return 1i32 }
        churn_pct = pv as usize
      } else if arg_eq(tmp, n, "--lookups") {
        if ai + 1usize >= argc { stderr_str("phase_kademlia: --lookups requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
        if pv < 2i64 || pv > 2000000i64 { stderr_str("phase_kademlia: invalid --lookups (must be 2..2000000)\n"); return 1i32 }
        lookups = pv as usize
        lookups_set = true
      } else if arg_eq(tmp, n, "--seed") {
        if ai + 1usize >= argc { stderr_str("phase_kademlia: --seed requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
        if pv < 0i64 { stderr_str("phase_kademlia: invalid --seed\n"); return 1i32 }
        seed = pv as u64
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_kademlia: --jobs requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
        if pv < 1i64 || pv > 64i64 { stderr_str("phase_kademlia: invalid --jobs (must be 1..64)\n"); return 1i32 }
        jobs = pv as usize
      } else if arg_eq(tmp, n, "--target-hex") {
        if ai + 1usize >= argc { stderr_str("phase_kademlia: --target-hex requires a 40-char hex ID\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if !parse_hex160_strict(tmp, vnu, th_hi, th_mid, th_lo) {
          stderr_str("phase_kademlia: malformed --target-hex (expected 40 hex chars)\n")
          return 1i32
        }
      } else if arg_eq(tmp, n, "--render-png") || arg_eq(tmp, n, "--out") {
        if ai + 1usize >= argc { stderr_str("phase_kademlia: --render-png requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if vnu == 0usize || vnu >= 4095usize { stderr_str("phase_kademlia: invalid --render-png path\n"); return 1i32 }
        for bi in 0usize..vnu {
          if tmp[bi] == 0u8 { stderr_str("phase_kademlia: NUL in --render-png path\n"); return 1i32 }
          png_path[bi] = tmp[bi]
        }
        png_path[vnu] = 0u8
        has_png = true
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_kademlia: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        let cl: usize = if n < 64usize { n } else { 64usize }
        for ci in 0usize..cl { cmd[ci] = tmp[ci] }
        cmd_len = cl
      } else {
        stderr_str("phase_kademlia: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }

    if n_honest + n_sybil > MAX_NODES {
      stderr_str("phase_kademlia: total nodes exceed MAX_NODES (2048)\n")
      return 1i32
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      return run_selftest(color)
    } else if arg_eq(cmd, cmd_len, "sim") {
      return run_sim_or_bench(false, n_honest, n_sybil, k_param, alpha, churn_pct, lookups, seed, jobs, has_png, png_path, color)
    } else if arg_eq(cmd, cmd_len, "bench") {
      let bl: usize = if lookups_set { lookups } else { 200000usize }
      return run_sim_or_bench(true, n_honest, n_sybil, k_param, alpha, churn_pct, bl, seed, jobs, has_png, png_path, color)
    } else {
      stderr_str("phase_kademlia: unknown command\n")
      return 2i32
    }
  }
}
