// phase_fst.ph
// Pure-Phase zero-unsafe Minimal Acyclic Finite State Transducer (Daciuk et al.
// 2000 incremental sorted-input FST builder with output weight pushing and
// open-addressing suffix state deduplication), exact lookup, sorted prefix and
// inclusive/exclusive range streaming, compiled Levenshtein DFA fuzzy search
// (edit_dist <= 2), compact varint binary .fst format with IEEE CRC-32, and
// 15-core `par for` query batch benchmark.
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang native ARM64 linker + phase_rt
// runtime + macOS libSystem POSIX syscalls (open, creat, lseek, read, write,
// close, getenv, strlen) and GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};

// ============================================================================
// 1. Constants, Error Codes, and Limits
// ============================================================================

const OK: i32 = 0i32
const ERR_UNSORTED: i32 = -1i32
const ERR_DUP_KEY: i32 = -2i32
const ERR_KEY_TOO_LONG: i32 = -3i32
const ERR_CAPACITY: i32 = -4i32
const ERR_BAD_MAGIC: i32 = -5i32
const ERR_BAD_VERSION: i32 = -6i32
const ERR_BAD_CRC: i32 = -7i32
const ERR_TRUNCATED: i32 = -8i32
const ERR_CORRUPT: i32 = -9i32
const ERR_BAD_DIST: i32 = -10i32
const ERR_BAD_INPUT: i32 = -11i32
const ERR_IO: i32 = -12i32

const NONE_U32: u32 = 4294967295u32
const MAX_KEY_LEN: usize = 256usize
const FRONTIER_SLOTS: usize = 257usize
const FRONTIER_TR_CAP: usize = 65792usize // 257 * 256

const FST_HEADER_LEN: usize = 32usize
const FST_VERSION: u32 = 1u32

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const LEV_MAX_STATES: usize = 4096usize
const LEV_HT_CAP: usize = 8192usize
const LEV_HT_MASK: usize = 8191usize

const BENCH_N_CHUNKS: usize = 120usize

// ============================================================================
// 2. I/O, ANSI, Hashing, CRC-32, and Varint Helpers
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_UNSORTED { return "ERR_UNSORTED" }
  if rc == ERR_DUP_KEY { return "ERR_DUP_KEY" }
  if rc == ERR_KEY_TOO_LONG { return "ERR_KEY_TOO_LONG" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_BAD_MAGIC { return "ERR_BAD_MAGIC" }
  if rc == ERR_BAD_VERSION { return "ERR_BAD_VERSION" }
  if rc == ERR_BAD_CRC { return "ERR_BAD_CRC" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_CORRUPT { return "ERR_CORRUPT" }
  if rc == ERR_BAD_DIST { return "ERR_BAD_DIST" }
  if rc == ERR_BAD_INPUT { return "ERR_BAD_INPUT" }
  if rc == ERR_IO { return "ERR_IO" }
  "ERR_UNKNOWN"
}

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

fn stdout_bytes(buf: &[u8], off: usize, len: usize) -> () {
  if len > 0usize && off + len <= buf.len() {
    let _w: i64 = write_stdout_bytes(&buf[off..(off + len)])
  }
}

fn stdout_esc(color: bool, seq: str) -> () {
  if !color { return }
  let n: usize = seq.len()
  region r {
    let mut b = alloc<u8>(n + 1usize) in r
    b[0usize] = 27u8
    for i in 0usize..n { b[i + 1usize] = str_byte(seq, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..(n + 1usize)])
  }
}

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  if val == 0u64 {
    if off < buf.len() { buf[off] = 48u8 }
    return 1usize
  }
  let mut tmp: u64 = val
  let mut n: usize = 0usize
  while tmp > 0u64 { n = n + 1usize; tmp = tmp / 10u64 }
  let mut v: u64 = val
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    if off + i < buf.len() { buf[off + i] = (48u64 + (v % 10u64)) as u8 }
    v = v / 10u64
  }
  n
}

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_f64_2(v: f64) -> () {
  let mut x: f64 = v
  if x < 0.0f64 { stdout_str("-"); x = 0.0f64 - x }
  let scaled: u64 = ((x * 100.0f64) + 0.5f64) as u64
  stdout_u64(scaled / 100u64)
  let frac: u64 = scaled % 100u64
  region r {
    let mut b = alloc<u8>(3usize) in r
    b[0usize] = 46u8
    b[1usize] = (48u64 + (frac / 10u64)) as u8
    b[2usize] = (48u64 + (frac % 10u64)) as u8
    let _w: i64 = write_stdout_bytes(&b[0usize..3usize])
  }
}

fn stdout_hex32(v: u32) -> () {
  region r {
    let mut b = alloc<u8>(8usize) in r
    for i in 0usize..8usize {
      let shift: u32 = ((7usize - i) * 4usize) as u32
      let nib: u32 = (v >> shift) & 15u32
      b[i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..8usize])
  }
}

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let shift: u64 = ((15usize - i) * 4usize) as u64
      let nib: u32 = ((v >> shift) & 15u64) as u32
      b[i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_u64_arg(buf: &[u8], off: usize, len: usize) -> i64 {
  if len == 0usize || off + len > buf.len() { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if v > 922337203685477580u64 { return -1i64 }
    v = v * 10u64 + d
  }
  v as i64
}

fn parse_u64_exact(buf: &[u8], off: usize, len: usize, out_val: &mut [u64]) -> bool {
  if len == 0usize || off + len > buf.len() { return false }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return false }
    let d: u64 = (c - 48u8) as u64
    if v > 1844674407370955161u64 { return false }
    if v == 1844674407370955161u64 && d > 5u64 { return false }
    v = v * 10u64 + d
  }
  out_val[0usize] = v
  true
}

fn fnv1a_byte(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), FNV_PRIME)
}

fn fnv1a_u32(h: u64, v: u32) -> u64 {
  let mut x: u64 = h
  x = wrapping_mul(x ^ ((v & 255u32) as u64), FNV_PRIME)
  x = wrapping_mul(x ^ (((v >> 8u32) & 255u32) as u64), FNV_PRIME)
  x = wrapping_mul(x ^ (((v >> 16u32) & 255u32) as u64), FNV_PRIME)
  x = wrapping_mul(x ^ (((v >> 24u32) & 255u32) as u64), FNV_PRIME)
  x
}

fn fnv1a_u64(h: u64, v: u64) -> u64 {
  let mut x: u64 = h
  x = wrapping_mul(x ^ (v & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 8u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 16u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 24u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 32u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 40u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 48u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 56u64) & 255u64), FNV_PRIME)
  x
}

fn fnv1a_slice(h_in: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = h_in
  for i in 0usize..len {
    h = wrapping_mul(h ^ (buf[off + i] as u64), FNV_PRIME)
  }
  h
}

fn crc32_ieee(buf: &[u8], len: usize) -> u32 {
  region cr {
    let mut tbl = alloc<u32>(256usize) in cr
    for i in 0usize..256usize {
      let mut c: u32 = i as u32
      for _k in 0usize..8usize {
        if (c & 1u32) != 0u32 {
          c = (c >> 1u32) ^ 0xEDB88320u32
        } else {
          c = c >> 1u32
        }
      }
      tbl[i] = c
    }
    let mut crc: u32 = 0xFFFFFFFFu32
    for i in 0usize..len {
      let idx: usize = ((crc ^ (buf[i] as u32)) & 255u32) as usize
      crc = (crc >> 8u32) ^ tbl[idx]
    }
    return crc ^ 0xFFFFFFFFu32
  }
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) -> () {
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64) -> () {
  write_u32_le(buf, off, (v & 0xFFFFFFFFu64) as u32)
  write_u32_le(buf, off + 4usize, ((v >> 32u64) & 0xFFFFFFFFu64) as u32)
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
  (buf[off] as u32) |
  ((buf[off + 1usize] as u32) << 8u32) |
  ((buf[off + 2usize] as u32) << 16u32) |
  ((buf[off + 3usize] as u32) << 24u32)
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
  let lo: u64 = read_u32_le(buf, off) as u64
  let hi: u64 = read_u32_le(buf, off + 4usize) as u64
  lo | (hi << 32u64)
}

fn varint_put(buf: &mut [u8], pos: usize, val: u64) -> i64 {
  let mut v: u64 = val
  let mut p: usize = pos
  while v >= 128u64 {
    if p >= buf.len() { return -1i64 }
    buf[p] = ((v & 127u64) | 128u64) as u8
    p = p + 1usize
    v = v >> 7u64
  }
  if p >= buf.len() { return -1i64 }
  buf[p] = (v & 127u64) as u8
  (p + 1usize) as i64
}

fn varint_get(buf: &[u8], pos: usize, end: usize, out_val: &mut [u64]) -> i64 {
  let mut p: usize = pos
  let mut shift: u64 = 0u64
  let mut v: u64 = 0u64
  while p < end {
    let b: u8 = buf[p]
    p = p + 1usize
    if shift >= 64u64 { return -1i64 }
    if shift == 63u64 && (b & 127u8) > 1u8 { return -1i64 }
    v = v | (((b & 127u8) as u64) << shift)
    if (b & 128u8) == 0u8 {
      out_val[0usize] = v
      return p as i64
    }
    shift = shift + 7u64
  }
  -1i64
}

fn read_file_bytes(path_buf: &[u8], path_len: usize, out: &mut [u8], out_len: &mut [usize]) -> i32 {
  if path_len == 0usize || path_len > path_buf.len() || out_len.len() < 1usize { return ERR_IO }
  let fd: i32 = open_ro(&path_buf[0usize..path_len])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > out.len() {
    let _c: i32 = close_fd(fd)
    return ERR_CAPACITY
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let mut got: usize = 0usize
  let want: usize = sz as usize
  while got < want && want <= out.len() {
    let r: i64 = read_fd_range(fd, &mut out[got..want], want - got)
    if r <= 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
    got = got + (r as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  OK
}

fn write_file_bytes(path_buf: &[u8], path_len: usize, data: &[u8], data_len: usize) -> i32 {
  if path_len == 0usize || path_len > path_buf.len() || data_len > data.len() { return ERR_IO }
  let fd: i32 = creat_file(&path_buf[0usize..path_len], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < data_len && data_len <= data.len() {
    let w: i64 = write_fd_range(fd, &data[sent..data_len], data_len - sent)
    if w <= 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
    sent = sent + (w as usize)
  }
  let _c: i32 = close_fd(fd)
  OK
}

// ============================================================================
// 3. Daciuk et al. (2000) Incremental Minimal Acyclic FST Builder
// ============================================================================

fn fst_hash_frontier(
  d: usize,
  f_is_final: &[u8],
  f_final_out: &[u64],
  f_tr_len: &[usize],
  f_tr_label: &[u8],
  f_tr_target: &[u32],
  f_tr_out: &[u64]
) -> u64 {
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_byte(h, f_is_final[d])
  h = fnv1a_u64(h, f_final_out[d])
  let n: usize = f_tr_len[d]
  h = fnv1a_u32(h, n as u32)
  let base: usize = d * 256usize
  for j in 0usize..n {
    let idx: usize = base + j
    h = fnv1a_byte(h, f_tr_label[idx])
    h = fnv1a_u32(h, f_tr_target[idx])
    h = fnv1a_u64(h, f_tr_out[idx])
  }
  h
}

fn fst_state_eq_frontier(
  sid: u32,
  d: usize,
  f_is_final: &[u8],
  f_final_out: &[u64],
  f_tr_len: &[usize],
  f_tr_label: &[u8],
  f_tr_target: &[u32],
  f_tr_out: &[u64],
  st_tr_start: &[u32],
  st_tr_len: &[u32],
  st_is_final: &[u8],
  st_final_out: &[u64],
  tr_label: &[u8],
  tr_target: &[u32],
  tr_out: &[u64]
) -> bool {
  let si: usize = sid as usize
  if st_is_final[si] != f_is_final[d] { return false }
  if st_final_out[si] != f_final_out[d] { return false }
  let n: usize = f_tr_len[d]
  if (st_tr_len[si] as usize) != n { return false }
  let fbase: usize = d * 256usize
  let tbase: usize = st_tr_start[si] as usize
  for j in 0usize..n {
    let fi: usize = fbase + j
    let ti: usize = tbase + j
    if tr_label[ti] != f_tr_label[fi] { return false }
    if tr_target[ti] != f_tr_target[fi] { return false }
    if tr_out[ti] != f_tr_out[fi] { return false }
  }
  true
}

fn fst_freeze_state(
  d: usize,
  f_is_final: &[u8],
  f_final_out: &[u64],
  f_tr_len: &[usize],
  f_tr_label: &[u8],
  f_tr_target: &[u32],
  f_tr_out: &[u64],
  st_tr_start: &mut [u32],
  st_tr_len: &mut [u32],
  st_is_final: &mut [u8],
  st_final_out: &mut [u64],
  tr_label: &mut [u8],
  tr_target: &mut [u32],
  tr_out: &mut [u64],
  ht_slots: &mut [u32],
  ht_mask: usize,
  counts: &mut [usize], // [0]=n_states, [1]=n_trans, [2]=n_keys, [3]=trie_states
  out_sid: &mut [u32]
) -> i32 {
  let h: u64 = fst_hash_frontier(d, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out)
  let mut slot: usize = (h as usize) & ht_mask
  let max_probes: usize = ht_mask + 1usize
  for _p in 0usize..max_probes {
    let cand: u32 = ht_slots[slot]
    if cand == NONE_U32 {
      let n_st: usize = counts[0usize]
      let n_tr: usize = counts[1usize]
      let k: usize = f_tr_len[d]
      if n_st >= st_tr_start.len() || n_tr + k > tr_label.len() {
        return ERR_CAPACITY
      }
      if (n_st + 1usize) * 4usize >= (ht_mask + 1usize) * 3usize {
        return ERR_CAPACITY
      }
      st_tr_start[n_st] = n_tr as u32
      st_tr_len[n_st] = k as u32
      st_is_final[n_st] = f_is_final[d]
      st_final_out[n_st] = f_final_out[d]
      let fbase: usize = d * 256usize
      for j in 0usize..k {
        tr_label[n_tr + j] = f_tr_label[fbase + j]
        tr_target[n_tr + j] = f_tr_target[fbase + j]
        tr_out[n_tr + j] = f_tr_out[fbase + j]
      }
      let sid: u32 = n_st as u32
      ht_slots[slot] = sid
      counts[0usize] = n_st + 1usize
      counts[1usize] = n_tr + k
      out_sid[0usize] = sid
      return OK
    }
    if fst_state_eq_frontier(
      cand, d, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out
    ) {
      out_sid[0usize] = cand
      return OK
    }
    slot = (slot + 1usize) & ht_mask
  }
  ERR_CAPACITY
}

fn fst_builder_insert(
  key: &[u8],
  koff: usize,
  klen: usize,
  val: u64,
  prev_key: &mut [u8],
  prev_len_arr: &mut [usize],
  f_is_final: &mut [u8],
  f_final_out: &mut [u64],
  f_tr_len: &mut [usize],
  f_tr_label: &mut [u8],
  f_tr_target: &mut [u32],
  f_tr_out: &mut [u64],
  st_tr_start: &mut [u32],
  st_tr_len: &mut [u32],
  st_is_final: &mut [u8],
  st_final_out: &mut [u64],
  tr_label: &mut [u8],
  tr_target: &mut [u32],
  tr_out: &mut [u64],
  ht_slots: &mut [u32],
  ht_mask: usize,
  counts: &mut [usize]
) -> i32 {
  if klen > MAX_KEY_LEN { return ERR_KEY_TOO_LONG }
  let n_keys: usize = counts[2usize]
  if n_keys == 0usize {
    f_is_final[0usize] = 0u8
    f_final_out[0usize] = 0u64
    f_tr_len[0usize] = 0usize
    for i in 0usize..klen {
      let b: u8 = key[koff + i]
      let base: usize = i * 256usize
      f_tr_label[base] = b
      f_tr_target[base] = 0u32
      f_tr_out[base] = if i == 0usize { val } else { 0u64 }
      f_tr_len[i] = 1usize
      f_is_final[i + 1usize] = 0u8
      f_final_out[i + 1usize] = 0u64
      f_tr_len[i + 1usize] = 0usize
      prev_key[i] = b
    }
    f_is_final[klen] = 1u8
    f_final_out[klen] = if klen == 0usize { val } else { 0u64 }
    prev_len_arr[0usize] = klen
    counts[2usize] = 1usize
    counts[3usize] = 1usize + klen
    return OK
  }

  let prev_len: usize = prev_len_arr[0usize]
  let min_l: usize = if klen < prev_len { klen } else { prev_len }
  let mut lcp: usize = 0usize
  while lcp < min_l && key[koff + lcp] == prev_key[lcp] {
    lcp = lcp + 1usize
  }
  if lcp == klen && lcp == prev_len { return ERR_DUP_KEY }
  if lcp == klen { return ERR_UNSORTED }
  if lcp < prev_len && key[koff + lcp] < prev_key[lcp] { return ERR_UNSORTED }

  // 1. Freeze frontier states from prev_len down to lcp + 1
  region sidr {
    let mut sid_out = alloc<u32>(1usize) in sidr
    let mut d: usize = prev_len
    while d > lcp {
      let rc: i32 = fst_freeze_state(
        d, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
        st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
        ht_slots, ht_mask, counts, sid_out
      )
      if rc != OK { return rc }
      let parent_d: usize = d - 1usize
      let last_j: usize = f_tr_len[parent_d] - 1usize
      f_tr_target[parent_d * 256usize + last_j] = sid_out[0usize]
      d = parent_d
    }
  }

  // 2. Output weight pushing along common prefix 0..lcp (BEFORE extending frontier)
  let mut rem: u64 = val
  for i in 0usize..lcp {
    let last_j: usize = f_tr_len[i] - 1usize
    let idx: usize = i * 256usize + last_j
    let cur_out: u64 = f_tr_out[idx]
    let common: u64 = if cur_out < rem { cur_out } else { rem }
    let diff: u64 = cur_out - common
    f_tr_out[idx] = common
    rem = rem - common
    if diff > 0u64 {
      let nxt: usize = i + 1usize
      let ntr: usize = f_tr_len[nxt]
      let nbase: usize = nxt * 256usize
      for j in 0usize..ntr {
        f_tr_out[nbase + j] = f_tr_out[nbase + j] + diff
      }
      if f_is_final[nxt] != 0u8 {
        f_final_out[nxt] = f_final_out[nxt] + diff
      }
    }
  }

  // 3. Extend frontier from lcp..klen
  for i in lcp..klen {
    let b: u8 = key[koff + i]
    let ntr: usize = f_tr_len[i]
    if ntr >= 256usize { return ERR_CAPACITY }
    let idx: usize = i * 256usize + ntr
    f_tr_label[idx] = b
    f_tr_target[idx] = 0u32
    f_tr_out[idx] = if i == lcp { rem } else { 0u64 }
    f_tr_len[i] = ntr + 1usize
    f_is_final[i + 1usize] = 0u8
    f_final_out[i + 1usize] = 0u64
    f_tr_len[i + 1usize] = 0usize
    prev_key[i] = b
  }
  f_is_final[klen] = 1u8
  f_final_out[klen] = 0u64
  prev_len_arr[0usize] = klen
  counts[2usize] = n_keys + 1usize
  counts[3usize] = counts[3usize] + (klen - lcp)
  OK
}

fn fst_builder_finish(
  prev_len: usize,
  f_is_final: &[u8],
  f_final_out: &[u64],
  f_tr_len: &[usize],
  f_tr_label: &[u8],
  f_tr_target: &mut [u32],
  f_tr_out: &[u64],
  st_tr_start: &mut [u32],
  st_tr_len: &mut [u32],
  st_is_final: &mut [u8],
  st_final_out: &mut [u64],
  tr_label: &mut [u8],
  tr_target: &mut [u32],
  tr_out: &mut [u64],
  ht_slots: &mut [u32],
  ht_mask: usize,
  counts: &mut [usize],
  out_root: &mut [u32]
) -> i32 {
  if counts[2usize] == 0usize {
    out_root[0usize] = NONE_U32
    return OK
  }
  region sidr {
    let mut sid_out = alloc<u32>(1usize) in sidr
    let mut d: usize = prev_len
    while d > 0usize {
      let rc: i32 = fst_freeze_state(
        d, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
        st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
        ht_slots, ht_mask, counts, sid_out
      )
      if rc != OK { return rc }
      let parent_d: usize = d - 1usize
      let last_j: usize = f_tr_len[parent_d] - 1usize
      f_tr_target[parent_d * 256usize + last_j] = sid_out[0usize]
      d = parent_d
    }
    let rc0: i32 = fst_freeze_state(
      0usize, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
      ht_slots, ht_mask, counts, sid_out
    )
    if rc0 != OK { return rc0 }
    out_root[0usize] = sid_out[0usize]
    OK
  }
}

// ============================================================================
// 4. Compact Binary .fst Serialization & Deserialization with IEEE CRC-32
// ============================================================================

fn fst_serialize(
  n_states: usize,
  n_trans: usize,
  root_id: u32,
  n_keys: u64,
  st_tr_start: &[u32],
  st_tr_len: &[u32],
  st_is_final: &[u8],
  st_final_out: &[u64],
  tr_label: &[u8],
  tr_target: &[u32],
  tr_out: &[u64],
  out_buf: &mut [u8],
  out_len: &mut [usize],
  out_crc: &mut [u32]
) -> i32 {
  if out_buf.len() < FST_HEADER_LEN + 4usize { return ERR_CAPACITY }
  // Magic "PFST"
  out_buf[0usize] = 80u8
  out_buf[1usize] = 70u8
  out_buf[2usize] = 83u8
  out_buf[3usize] = 84u8
  write_u32_le(out_buf, 4usize, FST_VERSION)
  write_u32_le(out_buf, 8usize, n_states as u32)
  write_u32_le(out_buf, 12usize, n_trans as u32)
  write_u32_le(out_buf, 16usize, root_id)
  write_u32_le(out_buf, 20usize, 0u32)
  write_u64_le(out_buf, 24usize, n_keys)

  let mut pos: usize = FST_HEADER_LEN
  for s in 0usize..n_states {
    let is_fin: u8 = st_is_final[s]
    let fout: u64 = st_final_out[s]
    let k: usize = st_tr_len[s] as usize
    let mut hdr: u8 = if is_fin != 0u8 { 1u8 } else { 0u8 }
    if fout != 0u64 { hdr = hdr | 2u8 }
    if k < 63usize {
      hdr = hdr | ((k as u8) << 2u8)
      if pos >= out_buf.len() { return ERR_CAPACITY }
      out_buf[pos] = hdr
      pos = pos + 1usize
    } else {
      hdr = hdr | (63u8 << 2u8)
      if pos + 2usize > out_buf.len() { return ERR_CAPACITY }
      out_buf[pos] = hdr
      out_buf[pos + 1usize] = (k - 63usize) as u8
      pos = pos + 2usize
    }
    if fout != 0u64 {
      let np: i64 = varint_put(out_buf, pos, fout)
      if np < 0i64 { return ERR_CAPACITY }
      pos = np as usize
    }
    let tbase: usize = st_tr_start[s] as usize
    for j in 0usize..k {
      let ti: usize = tbase + j
      if pos >= out_buf.len() { return ERR_CAPACITY }
      out_buf[pos] = tr_label[ti]
      pos = pos + 1usize
      let tgt: u32 = tr_target[ti]
      let delta: u64 = ((s as u32) - tgt) as u64
      let tout: u64 = tr_out[ti]
      let coded: u64 = (delta << 1u64) | (if tout != 0u64 { 1u64 } else { 0u64 })
      let np1: i64 = varint_put(out_buf, pos, coded)
      if np1 < 0i64 { return ERR_CAPACITY }
      pos = np1 as usize
      if tout != 0u64 {
        let np2: i64 = varint_put(out_buf, pos, tout)
        if np2 < 0i64 { return ERR_CAPACITY }
        pos = np2 as usize
      }
    }
  }
  if pos + 4usize > out_buf.len() { return ERR_CAPACITY }
  let crc: u32 = crc32_ieee(out_buf, pos)
  write_u32_le(out_buf, pos, crc)
  out_len[0usize] = pos + 4usize
  out_crc[0usize] = crc
  OK
}

fn fst_deserialize(
  buf: &[u8],
  buf_len: usize,
  st_tr_start: &mut [u32],
  st_tr_len: &mut [u32],
  st_is_final: &mut [u8],
  st_final_out: &mut [u64],
  tr_label: &mut [u8],
  tr_target: &mut [u32],
  tr_out: &mut [u64],
  meta: &mut [u64] // [0]=n_states, [1]=n_trans, [2]=root_id, [3]=n_keys, [4]=crc32
) -> i32 {
  if buf_len < FST_HEADER_LEN + 4usize { return ERR_TRUNCATED }
  if buf[0usize] != 80u8 || buf[1usize] != 70u8 || buf[2usize] != 83u8 || buf[3usize] != 84u8 {
    return ERR_BAD_MAGIC
  }
  let ver: u32 = read_u32_le(buf, 4usize)
  if ver != FST_VERSION { return ERR_BAD_VERSION }

  let payload_end: usize = buf_len - 4usize
  let stored_crc: u32 = read_u32_le(buf, payload_end)
  let calc_crc: u32 = crc32_ieee(buf, payload_end)
  if stored_crc != calc_crc { return ERR_BAD_CRC }

  let n_states: usize = read_u32_le(buf, 8usize) as usize
  let n_trans: usize = read_u32_le(buf, 12usize) as usize
  let root_id: u32 = read_u32_le(buf, 16usize)
  let flags: u32 = read_u32_le(buf, 20usize)
  let n_keys: u64 = read_u64_le(buf, 24usize)
  if flags != 0u32 { return ERR_CORRUPT }
  if n_states > st_tr_start.len() || n_trans > tr_label.len() { return ERR_CAPACITY }
  if n_keys == 0u64 {
    if n_states != 0usize || n_trans != 0usize || root_id != NONE_U32 { return ERR_CORRUPT }
  } else {
    if n_states == 0usize || (root_id as usize) >= n_states { return ERR_CORRUPT }
  }

  region vr {
    let mut vtmp = alloc<u64>(1usize) in vr
    let mut pos: usize = FST_HEADER_LEN
    let mut tcur: usize = 0usize
    for s in 0usize..n_states {
      if pos >= payload_end { return ERR_TRUNCATED }
      let hdr: u8 = buf[pos]
      pos = pos + 1usize
      let is_fin: u8 = hdr & 1u8
      let has_fout: bool = (hdr & 2u8) != 0u8
      let raw_k: usize = (hdr >> 2u8) as usize
      let mut k: usize = raw_k
      if raw_k == 63usize {
        if pos >= payload_end { return ERR_TRUNCATED }
        k = 63usize + (buf[pos] as usize)
        pos = pos + 1usize
      }
      if k > 256usize || tcur + k > n_trans { return ERR_CORRUPT }
      let mut fout: u64 = 0u64
      if has_fout {
        let np: i64 = varint_get(buf, pos, payload_end, vtmp)
        if np < 0i64 { return ERR_TRUNCATED }
        pos = np as usize
        fout = vtmp[0usize]
      }
      st_tr_start[s] = tcur as u32
      st_tr_len[s] = k as u32
      st_is_final[s] = is_fin
      st_final_out[s] = fout
      let mut prev_lbl: i32 = -1i32
      for j in 0usize..k {
        if pos >= payload_end { return ERR_TRUNCATED }
        let lbl: u8 = buf[pos]
        pos = pos + 1usize
        if (lbl as i32) <= prev_lbl { return ERR_CORRUPT }
        prev_lbl = lbl as i32
        let np1: i64 = varint_get(buf, pos, payload_end, vtmp)
        if np1 < 0i64 { return ERR_TRUNCATED }
        pos = np1 as usize
        let coded: u64 = vtmp[0usize]
        let has_out: bool = (coded & 1u64) != 0u64
        let delta: u64 = coded >> 1u64
        if delta == 0u64 || delta > (s as u64) { return ERR_CORRUPT }
        let tgt: u32 = (s as u32) - (delta as u32)
        let mut tout: u64 = 0u64
        if has_out {
          let np2: i64 = varint_get(buf, pos, payload_end, vtmp)
          if np2 < 0i64 { return ERR_TRUNCATED }
          pos = np2 as usize
          tout = vtmp[0usize]
        }
        tr_label[tcur + j] = lbl
        tr_target[tcur + j] = tgt
        tr_out[tcur + j] = tout
      }
      tcur = tcur + k
    }
    if pos != payload_end || tcur != n_trans { return ERR_CORRUPT }
    meta[0usize] = n_states as u64
    meta[1usize] = n_trans as u64
    meta[2usize] = root_id as u64
    meta[3usize] = n_keys
    meta[4usize] = stored_crc as u64
    OK
  }
}

// ============================================================================
// 5. FST Queries: Exact Get, Contains, Prefix Scan, Range Scan
// ============================================================================

fn fst_find_edge(
  sid: u32,
  b: u8,
  st_tr_start: &[u32],
  st_tr_len: &[u32],
  tr_label: &[u8]
) -> i64 {
  let si: usize = sid as usize
  let start: usize = st_tr_start[si] as usize
  let n: usize = st_tr_len[si] as usize
  if n == 0usize { return -1i64 }
  if start > tr_label.len() || n > tr_label.len() - start { return -1i64 }
  if n <= 8usize {
    for i in 0usize..n {
      let lbl: u8 = tr_label[start + i]
      if lbl == b { return (start + i) as i64 }
      if lbl > b { return -1i64 }
    }
    return -1i64
  }
  let mut lo: usize = 0usize
  let mut hi: usize = n
  while lo < hi {
    let mid: usize = lo + ((hi - lo) >> 1usize)
    let lbl: u8 = tr_label[start + mid]
    if lbl == b { return (start + mid) as i64 }
    if lbl < b { lo = mid + 1usize } else { hi = mid }
  }
  -1i64
}

fn fst_get(
  root_id: u32,
  key: &[u8],
  koff: usize,
  klen: usize,
  st_tr_start: &[u32],
  st_tr_len: &[u32],
  st_is_final: &[u8],
  st_final_out: &[u64],
  tr_label: &[u8],
  tr_target: &[u32],
  tr_out: &[u64],
  out_val: &mut [u64]
) -> bool {
  if root_id == NONE_U32 { return false }
  let mut sid: u32 = root_id
  let mut acc: u64 = 0u64
  for i in 0usize..klen {
    let e: i64 = fst_find_edge(sid, key[koff + i], st_tr_start, st_tr_len, tr_label)
    if e < 0i64 { return false }
    let ei: usize = e as usize
    acc = acc + tr_out[ei]
    sid = tr_target[ei]
  }
  let si: usize = sid as usize
  if st_is_final[si] != 0u8 {
    out_val[0usize] = acc + st_final_out[si]
    return true
  }
  false
}

// Prefix scan: accumulates count, sum of values, and FNV-1a digest over all
// matching (key, val) pairs in exact lexicographical order. Optionally prints
// up to print_limit matches to stdout when do_print is true (outside par for).
fn fst_prefix_scan(
  root_id: u32,
  pfx: &[u8],
  poff: usize,
  plen: usize,
  st_tr_start: &[u32],
  st_tr_len: &[u32],
  st_is_final: &[u8],
  st_final_out: &[u64],
  tr_label: &[u8],
  tr_target: &[u32],
  tr_out: &[u64],
  stk_sid: &mut [u32],
  stk_idx: &mut [usize],
  stk_acc: &mut [u64],
  key_buf: &mut [u8],
  out_stats: &mut [u64] // [0]=count, [1]=sum_val, [2]=digest
) -> () {
  out_stats[0usize] = 0u64
  out_stats[1usize] = 0u64
  out_stats[2usize] = FNV_OFFSET
  if root_id == NONE_U32 || plen > MAX_KEY_LEN { return }
  let mut sid: u32 = root_id
  let mut acc: u64 = 0u64
  for i in 0usize..plen {
    let b: u8 = pfx[poff + i]
    let e: i64 = fst_find_edge(sid, b, st_tr_start, st_tr_len, tr_label)
    if e < 0i64 { return }
    let ei: usize = e as usize
    acc = acc + tr_out[ei]
    sid = tr_target[ei]
    key_buf[i] = b
  }

  let mut cnt: u64 = 0u64
  let mut vsum: u64 = 0u64
  let mut h: u64 = FNV_OFFSET

  if st_is_final[sid as usize] != 0u8 {
    let v: u64 = acc + st_final_out[sid as usize]
    cnt = cnt + 1u64
    vsum = wrapping_add(vsum, v)
    h = fnv1a_slice(h, key_buf, 0usize, plen)
    h = fnv1a_u64(h, v)
  }

  let mut sp: usize = 0usize
  stk_sid[0usize] = sid
  stk_idx[0usize] = 0usize
  stk_acc[0usize] = acc
  sp = 1usize

  while sp > 0usize {
    let top: usize = sp - 1usize
    let cur_sid: u32 = stk_sid[top]
    let cur_j: usize = stk_idx[top]
    let ntr: usize = st_tr_len[cur_sid as usize] as usize
    if cur_j >= ntr {
      sp = top
    } else {
      stk_idx[top] = cur_j + 1usize
      let ei: usize = (st_tr_start[cur_sid as usize] as usize) + cur_j
      let b: u8 = tr_label[ei]
      let nxt_sid: u32 = tr_target[ei]
      let nxt_acc: u64 = stk_acc[top] + tr_out[ei]
      let depth: usize = plen + top
      if depth < MAX_KEY_LEN {
        key_buf[depth] = b
        let klen: usize = depth + 1usize
        if st_is_final[nxt_sid as usize] != 0u8 {
          let v: u64 = nxt_acc + st_final_out[nxt_sid as usize]
          cnt = cnt + 1u64
          vsum = wrapping_add(vsum, v)
          h = fnv1a_slice(h, key_buf, 0usize, klen)
          h = fnv1a_u64(h, v)
        }
        if st_tr_len[nxt_sid as usize] > 0u32 && sp < FRONTIER_SLOTS {
          stk_sid[sp] = nxt_sid
          stk_idx[sp] = 0usize
          stk_acc[sp] = nxt_acc
          sp = sp + 1usize
        }
      }
    }
  }
  out_stats[0usize] = cnt
  out_stats[1usize] = vsum
  out_stats[2usize] = h
}

// Lexicographical compare of a[0..alen] vs b[boff..boff+blen]
fn bytes_cmp(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> i32 {
  let m: usize = if alen < blen { alen } else { blen }
  for i in 0usize..m {
    let ca: u8 = a[aoff + i]
    let cb: u8 = b[boff + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
  }
  if alen < blen { return -1i32 }
  if alen > blen { return 1i32 }
  0i32
}

// Range scan over [lo, hi] with configurable lo_incl / hi_incl bounds.
// Prunes subtrees outside [lo, hi] using gt_lo / lt_hi prefix tracking.
fn fst_range_scan(
  root_id: u32,
  lo: &[u8], lo_off: usize, lo_len: usize, lo_incl: bool,
  hi: &[u8], hi_off: usize, hi_len: usize, hi_incl: bool,
  st_tr_start: &[u32],
  st_tr_len: &[u32],
  st_is_final: &[u8],
  st_final_out: &[u64],
  tr_label: &[u8],
  tr_target: &[u32],
  tr_out: &[u64],
  out_stats: &mut [u64] // [0]=count, [1]=sum_val, [2]=digest
) -> () {
  out_stats[0usize] = 0u64
  out_stats[1usize] = 0u64
  out_stats[2usize] = FNV_OFFSET
  if root_id == NONE_U32 { return }
  let c_lh: i32 = bytes_cmp(lo, lo_off, lo_len, hi, hi_off, hi_len)
  if c_lh > 0i32 || (c_lh == 0i32 && (!lo_incl || !hi_incl)) { return }

  region rr {
    let mut stk_sid = alloc<u32>(FRONTIER_SLOTS) in rr
    let mut stk_idx = alloc<usize>(FRONTIER_SLOTS) in rr
    let mut stk_acc = alloc<u64>(FRONTIER_SLOTS) in rr
    let mut stk_gt = alloc<u8>(FRONTIER_SLOTS) in rr // 1 if prefix strictly > lo
    let mut stk_lt = alloc<u8>(FRONTIER_SLOTS) in rr // 1 if prefix strictly < hi
    let mut key_buf = alloc<u8>(MAX_KEY_LEN + 1usize) in rr

    let mut cnt: u64 = 0u64
    let mut vsum: u64 = 0u64
    let mut h: u64 = FNV_OFFSET

    // Check empty key at root
    if st_is_final[root_id as usize] != 0u8 {
      let ok_lo: bool = if lo_len == 0usize { lo_incl } else { false }
      let ok_hi: bool = if hi_len == 0usize { hi_incl } else { true }
      if ok_lo && ok_hi {
        let v: u64 = st_final_out[root_id as usize]
        cnt = cnt + 1u64
        vsum = wrapping_add(vsum, v)
        h = fnv1a_u64(h, v)
      }
    }

    stk_sid[0usize] = root_id
    stk_idx[0usize] = 0usize
    stk_acc[0usize] = 0u64
    stk_gt[0usize] = 0u8
    stk_lt[0usize] = 0u8
    let mut sp: usize = 1usize

    while sp > 0usize {
      let top: usize = sp - 1usize
      let cur_sid: u32 = stk_sid[top]
      let cur_j: usize = stk_idx[top]
      let ntr: usize = st_tr_len[cur_sid as usize] as usize
      if cur_j >= ntr {
        sp = top
      } else {
        stk_idx[top] = cur_j + 1usize
        let ei: usize = (st_tr_start[cur_sid as usize] as usize) + cur_j
        let b: u8 = tr_label[ei]
        let gt_lo: u8 = stk_gt[top]
        let lt_hi: u8 = stk_lt[top]
        let depth: usize = top

        // Lower-bound pruning
        let mut skip: bool = false
        let mut nxt_gt: u8 = gt_lo
        if gt_lo == 0u8 {
          if depth < lo_len {
            let lb: u8 = lo[lo_off + depth]
            if b < lb { skip = true }
            else if b > lb { nxt_gt = 1u8 }
          } else {
            nxt_gt = 1u8
          }
        }

        // Upper-bound pruning
        let mut nxt_lt: u8 = lt_hi
        if !skip && lt_hi == 0u8 {
          if depth < hi_len {
            let hb: u8 = hi[hi_off + depth]
            if b > hb {
              // Transitions are sorted: remaining edges also > hb!
              stk_idx[top] = ntr
              skip = true
            } else if b < hb {
              nxt_lt = 1u8
            }
          } else {
            // Current prefix already == hi, any extra byte > hi!
            stk_idx[top] = ntr
            skip = true
          }
        }

        if !skip && depth < MAX_KEY_LEN {
          let nxt_sid: u32 = tr_target[ei]
          let nxt_acc: u64 = stk_acc[top] + tr_out[ei]
          key_buf[depth] = b
          let klen: usize = depth + 1usize
          if st_is_final[nxt_sid as usize] != 0u8 {
            let ok_lo: bool = if nxt_gt != 0u8 { true } else if klen < lo_len { false } else { lo_incl }
            let ok_hi: bool = if nxt_lt != 0u8 { true } else if klen < hi_len { true } else { hi_incl }
            if ok_lo && ok_hi {
              let v: u64 = nxt_acc + st_final_out[nxt_sid as usize]
              cnt = cnt + 1u64
              vsum = wrapping_add(vsum, v)
              h = fnv1a_slice(h, key_buf, 0usize, klen)
              h = fnv1a_u64(h, v)
            }
          }
          if st_tr_len[nxt_sid as usize] > 0u32 && sp < FRONTIER_SLOTS {
            stk_sid[sp] = nxt_sid
            stk_idx[sp] = 0usize
            stk_acc[sp] = nxt_acc
            stk_gt[sp] = nxt_gt
            stk_lt[sp] = nxt_lt
            sp = sp + 1usize
          }
        }
      }
    }
    out_stats[0usize] = cnt
    out_stats[1usize] = vsum
    out_stats[2usize] = h
  }
}

// ============================================================================
// 6. Compiled Levenshtein Automaton (DFA) for edit_dist in {0, 1, 2}
// ============================================================================
// Each reachable NFA state vector v[0..=m] (capped at d+1) is uniquely encoded
// by (offset << 10) | w0 | (w1 << 2) | (w2 << 4) | (w3 << 6) | (w4 << 8),
// where offset is the first index i with v[i] <= d, and w[k] = v[offset + k]
// for k in 0..=2*d (at most 5 values in {0,1,2,3}). Dead state has ID 0.

fn lev_step_code(
  code: u32,
  q: &[u8], qoff: usize, qlen: usize,
  max_d: u32,
  ch: i32 // 0..255 for concrete byte, -1 for OTHER (wildcard non-matching byte)
) -> u32
  requires qoff + qlen <= q.len()
{
  let cap: u32 = max_d + 1u32
  let off: usize = (code >> 10u32) as usize
  let w0: u32 = code & 3u32
  let w1: u32 = (code >> 2u32) & 3u32
  let w2: u32 = (code >> 4u32) & 3u32
  let w3: u32 = (code >> 6u32) & 3u32
  let w4: u32 = (code >> 8u32) & 3u32

  // k=0: cur[off-1] = cap, nxt[off-1] = cap
  let t0: u32 = w0 + 1u32
  let n0: u32 = if t0 < cap { t0 } else { cap }

  let mut n1: u32 = cap
  let mut n2: u32 = cap
  let mut n3: u32 = cap
  let mut n4: u32 = cap
  let mut n5: u32 = cap

  // k=1 (pos = off + 1)
  if off < qlen {
    let cost1: u32 = if ch >= 0i32 && (q[qoff + off] as i32) == ch { 0u32 } else { 1u32 }
    let a1: u32 = w1 + 1u32
    let b1: u32 = n0 + 1u32
    let c1: u32 = w0 + cost1
    let mut m1: u32 = if a1 < b1 { a1 } else { b1 }
    if c1 < m1 { m1 = c1 }
    if m1 < cap { n1 = m1 }
  }
  // k=2 (pos = off + 2)
  if max_d >= 1u32 && off + 1usize < qlen {
    let cost2: u32 = if ch >= 0i32 && (q[qoff + off + 1usize] as i32) == ch { 0u32 } else { 1u32 }
    let a2: u32 = w2 + 1u32
    let b2: u32 = n1 + 1u32
    let c2: u32 = w1 + cost2
    let mut m2: u32 = if a2 < b2 { a2 } else { b2 }
    if c2 < m2 { m2 = c2 }
    if m2 < cap { n2 = m2 }
  }
  // k=3 (pos = off + 3)
  if max_d >= 1u32 && off + 2usize < qlen {
    let cur3: u32 = if max_d >= 2u32 { w3 } else { cap }
    let cost3: u32 = if ch >= 0i32 && (q[qoff + off + 2usize] as i32) == ch { 0u32 } else { 1u32 }
    let a3: u32 = cur3 + 1u32
    let b3: u32 = n2 + 1u32
    let c3: u32 = w2 + cost3
    let mut m3: u32 = if a3 < b3 { a3 } else { b3 }
    if c3 < m3 { m3 = c3 }
    if m3 < cap { n3 = m3 }
  }
  // k=4 (pos = off + 4)
  if max_d == 2u32 && off + 3usize < qlen {
    let cost4: u32 = if ch >= 0i32 && (q[qoff + off + 3usize] as i32) == ch { 0u32 } else { 1u32 }
    let a4: u32 = w4 + 1u32
    let b4: u32 = n3 + 1u32
    let c4: u32 = w3 + cost4
    let mut m4: u32 = if a4 < b4 { a4 } else { b4 }
    if c4 < m4 { m4 = c4 }
    if m4 < cap { n4 = m4 }
  }
  // k=5 (pos = off + 5)
  if max_d == 2u32 && off + 4usize < qlen {
    let cost5: u32 = if ch >= 0i32 && (q[qoff + off + 4usize] as i32) == ch { 0u32 } else { 1u32 }
    let b5: u32 = n4 + 1u32
    let c5: u32 = w4 + cost5
    let m5: u32 = if b5 < c5 { b5 } else { c5 }
    if m5 < cap { n5 = m5 }
  }

  let span: usize = (2u32 * max_d + 1u32) as usize
  let packed_n: u32 = n0 | (n1 << 2u32) | (n2 << 4u32) | (n3 << 6u32) | (n4 << 8u32) | (n5 << 10u32)
  let cap_mask: u32 = cap | (cap << 2u32) | (cap << 4u32) | (cap << 6u32) | (cap << 8u32)

  if n0 <= max_d {
    let r: u32 = if span == 5usize { packed_n & 1023u32 }
      else if span == 3usize { (packed_n & 63u32) | (cap << 6u32) | (cap << 8u32) }
      else { (packed_n & 3u32) | (cap_mask & 1020u32) }
    return ((off as u32) << 10u32) | r
  }
  if n1 <= max_d {
    let s1: u32 = packed_n >> 2u32
    let r: u32 = if span == 5usize { s1 & 1023u32 }
      else if span == 3usize { (s1 & 63u32) | (cap << 6u32) | (cap << 8u32) }
      else { (s1 & 3u32) | (cap_mask & 1020u32) }
    return (((off + 1usize) as u32) << 10u32) | r
  }
  if n2 <= max_d {
    let s2: u32 = packed_n >> 4u32
    let r: u32 = if span == 5usize { (s2 & 255u32) | (cap << 8u32) }
      else if span == 3usize { (s2 & 63u32) | (cap << 6u32) | (cap << 8u32) }
      else { (s2 & 3u32) | (cap_mask & 1020u32) }
    return (((off + 2usize) as u32) << 10u32) | r
  }
  if n3 <= max_d {
    let s3: u32 = packed_n >> 6u32
    let r: u32 = if span == 5usize { (s3 & 63u32) | (cap << 6u32) | (cap << 8u32) }
      else if span == 3usize { (s3 & 63u32) | (cap << 6u32) | (cap << 8u32) }
      else { (s3 & 3u32) | (cap_mask & 1020u32) }
    return (((off + 3usize) as u32) << 10u32) | r
  }
  if n4 <= max_d {
    let s4: u32 = packed_n >> 8u32
    let r: u32 = (s4 & 15u32) | (cap << 4u32) | (cap << 6u32) | (cap << 8u32)
    return (((off + 4usize) as u32) << 10u32) | r
  }
  if n5 <= max_d {
    let r: u32 = n5 | (cap << 2u32) | (cap << 4u32) | (cap << 6u32) | (cap << 8u32)
    return (((off + 5usize) as u32) << 10u32) | r
  }
  NONE_U32
}

fn lev_intern_state(
  code: u32,
  qlen: usize,
  max_d: u32,
  ht_keys: &mut [u32],
  ht_vals: &mut [u32],
  dfa_code: &mut [u32],
  dfa_match: &mut [u8],
  n_states: &mut [usize]
) -> u32
  requires ht_keys.len() >= LEV_HT_CAP
  requires ht_vals.len() >= LEV_HT_CAP
  requires dfa_code.len() >= LEV_MAX_STATES
  requires dfa_match.len() >= LEV_MAX_STATES
  requires n_states.len() >= 1usize
{
  if code == NONE_U32 { return 0u32 } // DEAD state
  let mut slot: usize = (wrapping_mul(code as u64, 2654435761u64) as usize) & LEV_HT_MASK
  for _p in 0usize..LEV_HT_CAP {
    let k: u32 = ht_keys[slot]
    if k == NONE_U32 {
      let id: usize = n_states[0usize]
      if id >= LEV_MAX_STATES { return 0u32 }
      ht_keys[slot] = code
      ht_vals[slot] = id as u32
      dfa_code[id] = code
      let off: usize = (code >> 10u32) as usize
      let span: usize = (2u32 * max_d + 1u32) as usize
      let mut is_m: u8 = 0u8
      if qlen >= off && (qlen - off) < span {
        let j: u32 = (qlen - off) as u32
        let wj: u32 = (code >> (j * 2u32)) & 3u32
        if wj <= max_d { is_m = 1u8 }
      }
      dfa_match[id] = is_m
      n_states[0usize] = id + 1usize
      return id as u32
    }
    if k == code { return ht_vals[slot] }
    slot = (slot + 1usize) & LEV_HT_MASK
  }
  0u32
}

fn lev_compile_dfa(
  q: &[u8], qoff: usize, qlen: usize,
  max_d: u32,
  dfa_match: &mut [u8],
  dfa_def: &mut [u32],
  dfa_n_sp: &mut [u8],
  dfa_sp_lbl: &mut [u8],  // LEV_MAX_STATES * 5
  dfa_sp_nxt: &mut [u32], // LEV_MAX_STATES * 5
  ht_keys: &mut [u32],
  ht_vals: &mut [u32],
  dfa_code: &mut [u32],
  n_states: &mut [usize]
) -> i32
  requires qoff + qlen <= q.len()
  requires dfa_match.len() >= LEV_MAX_STATES
  requires dfa_def.len() >= LEV_MAX_STATES
  requires dfa_n_sp.len() >= LEV_MAX_STATES
  requires dfa_sp_lbl.len() >= LEV_MAX_STATES * 5usize
  requires dfa_sp_nxt.len() >= LEV_MAX_STATES * 5usize
  requires ht_keys.len() >= LEV_HT_CAP
  requires ht_vals.len() >= LEV_HT_CAP
  requires dfa_code.len() >= LEV_MAX_STATES
  requires n_states.len() >= 1usize
{
  if max_d > 2u32 { return ERR_BAD_DIST }
  if qlen > MAX_KEY_LEN { return ERR_KEY_TOO_LONG }
  for i in 0usize..LEV_HT_CAP { ht_keys[i] = NONE_U32 }
  // State 0 = DEAD
  dfa_match[0usize] = 0u8
  dfa_def[0usize] = 0u32
  dfa_n_sp[0usize] = 0u8
  dfa_code[0usize] = NONE_U32
  n_states[0usize] = 1usize

  let cap: u32 = max_d + 1u32
  let mut w0: u32 = 0u32
  let mut w1: u32 = if 1usize <= qlen && 1u32 <= max_d { 1u32 } else { cap }
  let mut w2: u32 = if 2usize <= qlen && 2u32 <= max_d { 2u32 } else { cap }
  let w3: u32 = cap
  let w4: u32 = cap
  let start_code: u32 = w0 | (w1 << 2u32) | (w2 << 4u32) | (w3 << 6u32) | (w4 << 8u32)
  let _s1: u32 = lev_intern_state(start_code, qlen, max_d, ht_keys, ht_vals, dfa_code, dfa_match, n_states)

  let span: usize = (2u32 * max_d + 1u32) as usize
  let mut cur: usize = 1usize
  while cur < n_states[0usize] {
    let code: u32 = dfa_code[cur]
    let off: usize = (code >> 10u32) as usize
    // Default transition (OTHER byte)
    let def_code: u32 = lev_step_code(code, q, qoff, qlen, max_d, -1i32)
    let def_id: u32 = lev_intern_state(def_code, qlen, max_d, ht_keys, ht_vals, dfa_code, dfa_match, n_states)
    dfa_def[cur] = def_id

    // Collect distinct bytes in q[off .. min(qlen, off + span)]
    let base: usize = cur * 5usize
    let mut n_sp: usize = 0usize
    let end_i: usize = if off + span < qlen { off + span } else { qlen }
    for qi in off..end_i {
      let ch: u8 = q[qoff + qi]
      let mut dup: bool = false
      for j in 0usize..n_sp {
        if dfa_sp_lbl[base + j] == ch { dup = true }
      }
      if !dup {
        let nxt_code: u32 = lev_step_code(code, q, qoff, qlen, max_d, ch as i32)
        let nxt_id: u32 = lev_intern_state(nxt_code, qlen, max_d, ht_keys, ht_vals, dfa_code, dfa_match, n_states)
        if nxt_id != def_id {
          dfa_sp_lbl[base + n_sp] = ch
          dfa_sp_nxt[base + n_sp] = nxt_id
          n_sp = n_sp + 1usize
        }
      }
    }
    // Sort the <= 5 special labels by byte value (insertion sort)
    for a in 1usize..n_sp {
      let kl: u8 = dfa_sp_lbl[base + a]
      let kn: u32 = dfa_sp_nxt[base + a]
      let mut b: usize = a
      while b > 0usize && dfa_sp_lbl[base + b - 1usize] > kl {
        dfa_sp_lbl[base + b] = dfa_sp_lbl[base + b - 1usize]
        dfa_sp_nxt[base + b] = dfa_sp_nxt[base + b - 1usize]
        b = b - 1usize
      }
      dfa_sp_lbl[base + b] = kl
      dfa_sp_nxt[base + b] = kn
    }
    dfa_n_sp[cur] = n_sp as u8
    cur = cur + 1usize
  }
  OK
}

fn lev_dfa_step(
  dfa_s: u32,
  lbl: u8,
  dfa_def: &[u32],
  dfa_n_sp: &[u8],
  dfa_sp_lbl: &[u8],
  dfa_sp_nxt: &[u32]
) -> u32 {
  let si: usize = dfa_s as usize
  let n_sp: usize = dfa_n_sp[si] as usize
  let base: usize = si * 5usize
  for j in 0usize..n_sp {
    let sl: u8 = dfa_sp_lbl[base + j]
    if sl == lbl { return dfa_sp_nxt[base + j] }
    if sl > lbl { return dfa_def[si] }
  }
  dfa_def[si]
}

// Intersect compiled Levenshtein DFA with FST in sorted lexicographical order.
// When dfa_def[dfa_s] == 0 (DEAD), jumps directly to the <= 5 special labels
// via fst_find_edge instead of scanning all FST transitions!
fn fst_fuzzy_dfa_search(
  root_id: u32,
  dfa_match: &[u8],
  dfa_def: &[u32],
  dfa_n_sp: &[u8],
  dfa_sp_lbl: &[u8],
  dfa_sp_nxt: &[u32],
  st_tr_start: &[u32],
  st_tr_len: &[u32],
  st_is_final: &[u8],
  st_final_out: &[u64],
  tr_label: &[u8],
  tr_target: &[u32],
  tr_out: &[u64],
  stk_sid: &mut [u32],
  stk_dfa: &mut [u32],
  stk_idx: &mut [usize],
  stk_acc: &mut [u64],
  key_buf: &mut [u8],
  out_stats: &mut [u64] // [0]=count, [1]=sum_val, [2]=digest
) -> () {
  out_stats[0usize] = 0u64
  out_stats[1usize] = 0u64
  out_stats[2usize] = FNV_OFFSET
  if root_id == NONE_U32 { return }

  let mut cnt: u64 = 0u64
  let mut vsum: u64 = 0u64
  let mut h: u64 = FNV_OFFSET

  if st_is_final[root_id as usize] != 0u8 && dfa_match[1usize] != 0u8 {
    let v: u64 = st_final_out[root_id as usize]
    cnt = cnt + 1u64
    vsum = wrapping_add(vsum, v)
    h = fnv1a_u64(h, v)
  }

  stk_sid[0usize] = root_id
  stk_dfa[0usize] = 1u32
  stk_idx[0usize] = 0usize
  stk_acc[0usize] = 0u64
  let mut sp: usize = 1usize

  while sp > 0usize {
    let top: usize = sp - 1usize
    let cur_sid: u32 = stk_sid[top]
    let cur_dfa: u32 = stk_dfa[top]
    let cur_j: usize = stk_idx[top]
    let def_nxt: u32 = dfa_def[cur_dfa as usize]
    let ntr: usize = st_tr_len[cur_sid as usize] as usize

    if def_nxt == 0u32 {
      // Fast path: only <= 5 special labels can stay alive!
      let n_sp: usize = dfa_n_sp[cur_dfa as usize] as usize
      if cur_j >= n_sp {
        sp = top
      } else {
        stk_idx[top] = cur_j + 1usize
        let sbase: usize = (cur_dfa as usize) * 5usize
        let lbl: u8 = dfa_sp_lbl[sbase + cur_j]
        let nxt_dfa: u32 = dfa_sp_nxt[sbase + cur_j]
        if nxt_dfa != 0u32 {
          let e: i64 = fst_find_edge(cur_sid, lbl, st_tr_start, st_tr_len, tr_label)
          if e >= 0i64 && top < MAX_KEY_LEN {
            let ei: usize = e as usize
            let nxt_sid: u32 = tr_target[ei]
            let nxt_acc: u64 = stk_acc[top] + tr_out[ei]
            key_buf[top] = lbl
            let klen: usize = top + 1usize
            if st_is_final[nxt_sid as usize] != 0u8 && dfa_match[nxt_dfa as usize] != 0u8 {
              let v: u64 = nxt_acc + st_final_out[nxt_sid as usize]
              cnt = cnt + 1u64
              vsum = wrapping_add(vsum, v)
              h = fnv1a_slice(h, key_buf, 0usize, klen)
              h = fnv1a_u64(h, v)
            }
            if st_tr_len[nxt_sid as usize] > 0u32 && sp < FRONTIER_SLOTS {
              stk_sid[sp] = nxt_sid
              stk_dfa[sp] = nxt_dfa
              stk_idx[sp] = 0usize
              stk_acc[sp] = nxt_acc
              sp = sp + 1usize
            }
          }
        }
      }
    } else {
      // General path: iterate FST edges (already sorted by label)
      if cur_j >= ntr {
        sp = top
      } else {
        stk_idx[top] = cur_j + 1usize
        let ei: usize = (st_tr_start[cur_sid as usize] as usize) + cur_j
        let lbl: u8 = tr_label[ei]
        let nxt_dfa: u32 = lev_dfa_step(cur_dfa, lbl, dfa_def, dfa_n_sp, dfa_sp_lbl, dfa_sp_nxt)
        if nxt_dfa != 0u32 && top < MAX_KEY_LEN {
          let nxt_sid: u32 = tr_target[ei]
          let nxt_acc: u64 = stk_acc[top] + tr_out[ei]
          key_buf[top] = lbl
          let klen: usize = top + 1usize
          if st_is_final[nxt_sid as usize] != 0u8 && dfa_match[nxt_dfa as usize] != 0u8 {
            let v: u64 = nxt_acc + st_final_out[nxt_sid as usize]
            cnt = cnt + 1u64
            vsum = wrapping_add(vsum, v)
            h = fnv1a_slice(h, key_buf, 0usize, klen)
            h = fnv1a_u64(h, v)
          }
          if st_tr_len[nxt_sid as usize] > 0u32 && sp < FRONTIER_SLOTS {
            stk_sid[sp] = nxt_sid
            stk_dfa[sp] = nxt_dfa
            stk_idx[sp] = 0usize
            stk_acc[sp] = nxt_acc
            sp = sp + 1usize
          }
        }
      }
    }
  }
  out_stats[0usize] = cnt
  out_stats[1usize] = vsum
  out_stats[2usize] = h
}

// Brute-force Wagner-Fischer Levenshtein distance (for exact selftest oracle)
fn levenshtein_bf(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> u32 {
  region lr {
    let mut prev = alloc<u32>(blen + 1usize) in lr
    let mut curr = alloc<u32>(blen + 1usize) in lr
    for j in 0usize..(blen + 1usize) { prev[j] = j as u32 }
    for i in 1usize..(alen + 1usize) {
      curr[0usize] = i as u32
      let ca: u8 = a[aoff + i - 1usize]
      for j in 1usize..(blen + 1usize) {
        let cost: u32 = if ca == b[boff + j - 1usize] { 0u32 } else { 1u32 }
        let d1: u32 = prev[j] + 1u32
        let d2: u32 = curr[j - 1usize] + 1u32
        let d3: u32 = prev[j - 1usize] + cost
        let mut m: u32 = if d1 < d2 { d1 } else { d2 }
        if d3 < m { m = d3 }
        curr[j] = m
      }
      for j in 0usize..(blen + 1usize) { prev[j] = curr[j] }
    }
    prev[blen]
  }
}

// ============================================================================
// 7. Deterministic 500,000-Key Benchmark Corpus Generator
// ============================================================================

fn dict_put(buf: &mut [u8], len_arr: &mut [usize], offs: &mut [usize], lens: &mut [usize], idx: usize, s: str) -> () {
  let n: usize = s.len()
  let p: usize = len_arr[0usize]
  offs[idx] = p
  lens[idx] = n
  for i in 0usize..n { buf[p + i] = str_byte(s, i) }
  len_arr[0usize] = p + n
}

fn init_bench_dicts(
  dbuf: &mut [u8], dlen: &mut [usize],
  l0_off: &mut [usize], l0_len: &mut [usize],
  l1_off: &mut [usize], l1_len: &mut [usize],
  l2_off: &mut [usize], l2_len: &mut [usize],
  l3_off: &mut [usize], l3_len: &mut [usize]
) -> () {
  dlen[0usize] = 0usize
  // 25 sorted prefix-free L0 services
  dict_put(dbuf, dlen, l0_off, l0_len, 0usize, "analytics")
  dict_put(dbuf, dlen, l0_off, l0_len, 1usize, "archive")
  dict_put(dbuf, dlen, l0_off, l0_len, 2usize, "auth")
  dict_put(dbuf, dlen, l0_off, l0_len, 3usize, "billing")
  dict_put(dbuf, dlen, l0_off, l0_len, 4usize, "catalog")
  dict_put(dbuf, dlen, l0_off, l0_len, 5usize, "checkout")
  dict_put(dbuf, dlen, l0_off, l0_len, 6usize, "cluster")
  dict_put(dbuf, dlen, l0_off, l0_len, 7usize, "compute")
  dict_put(dbuf, dlen, l0_off, l0_len, 8usize, "config")
  dict_put(dbuf, dlen, l0_off, l0_len, 9usize, "content")
  dict_put(dbuf, dlen, l0_off, l0_len, 10usize, "delivery")
  dict_put(dbuf, dlen, l0_off, l0_len, 11usize, "dispatch")
  dict_put(dbuf, dlen, l0_off, l0_len, 12usize, "gateway")
  dict_put(dbuf, dlen, l0_off, l0_len, 13usize, "identity")
  dict_put(dbuf, dlen, l0_off, l0_len, 14usize, "ingest")
  dict_put(dbuf, dlen, l0_off, l0_len, 15usize, "inventory")
  dict_put(dbuf, dlen, l0_off, l0_len, 16usize, "ledger")
  dict_put(dbuf, dlen, l0_off, l0_len, 17usize, "logging")
  dict_put(dbuf, dlen, l0_off, l0_len, 18usize, "metrics")
  dict_put(dbuf, dlen, l0_off, l0_len, 19usize, "network")
  dict_put(dbuf, dlen, l0_off, l0_len, 20usize, "payment")
  dict_put(dbuf, dlen, l0_off, l0_len, 21usize, "profile")
  dict_put(dbuf, dlen, l0_off, l0_len, 22usize, "routing")
  dict_put(dbuf, dlen, l0_off, l0_len, 23usize, "search")
  dict_put(dbuf, dlen, l0_off, l0_len, 24usize, "storage")

  // 20 sorted prefix-free L1 modules
  dict_put(dbuf, dlen, l1_off, l1_len, 0usize, "access")
  dict_put(dbuf, dlen, l1_off, l1_len, 1usize, "batch")
  dict_put(dbuf, dlen, l1_off, l1_len, 2usize, "cache")
  dict_put(dbuf, dlen, l1_off, l1_len, 3usize, "client")
  dict_put(dbuf, dlen, l1_off, l1_len, 4usize, "codec")
  dict_put(dbuf, dlen, l1_off, l1_len, 5usize, "cursor")
  dict_put(dbuf, dlen, l1_off, l1_len, 6usize, "engine")
  dict_put(dbuf, dlen, l1_off, l1_len, 7usize, "filter")
  dict_put(dbuf, dlen, l1_off, l1_len, 8usize, "format")
  dict_put(dbuf, dlen, l1_off, l1_len, 9usize, "health")
  dict_put(dbuf, dlen, l1_off, l1_len, 10usize, "index")
  dict_put(dbuf, dlen, l1_off, l1_len, 11usize, "kernel")
  dict_put(dbuf, dlen, l1_off, l1_len, 12usize, "loader")
  dict_put(dbuf, dlen, l1_off, l1_len, 13usize, "mapper")
  dict_put(dbuf, dlen, l1_off, l1_len, 14usize, "parser")
  dict_put(dbuf, dlen, l1_off, l1_len, 15usize, "policy")
  dict_put(dbuf, dlen, l1_off, l1_len, 16usize, "reader")
  dict_put(dbuf, dlen, l1_off, l1_len, 17usize, "router")
  dict_put(dbuf, dlen, l1_off, l1_len, 18usize, "schema")
  dict_put(dbuf, dlen, l1_off, l1_len, 19usize, "worker")

  // 25 sorted prefix-free L2 objects
  dict_put(dbuf, dlen, l2_off, l2_len, 0usize, "account")
  dict_put(dbuf, dlen, l2_off, l2_len, 1usize, "address")
  dict_put(dbuf, dlen, l2_off, l2_len, 2usize, "balance")
  dict_put(dbuf, dlen, l2_off, l2_len, 3usize, "bucket")
  dict_put(dbuf, dlen, l2_off, l2_len, 4usize, "channel")
  dict_put(dbuf, dlen, l2_off, l2_len, 5usize, "command")
  dict_put(dbuf, dlen, l2_off, l2_len, 6usize, "counter")
  dict_put(dbuf, dlen, l2_off, l2_len, 7usize, "dataset")
  dict_put(dbuf, dlen, l2_off, l2_len, 8usize, "element")
  dict_put(dbuf, dlen, l2_off, l2_len, 9usize, "feature")
  dict_put(dbuf, dlen, l2_off, l2_len, 10usize, "handler")
  dict_put(dbuf, dlen, l2_off, l2_len, 11usize, "invoice")
  dict_put(dbuf, dlen, l2_off, l2_len, 12usize, "journal")
  dict_put(dbuf, dlen, l2_off, l2_len, 13usize, "license")
  dict_put(dbuf, dlen, l2_off, l2_len, 14usize, "message")
  dict_put(dbuf, dlen, l2_off, l2_len, 15usize, "package")
  dict_put(dbuf, dlen, l2_off, l2_len, 16usize, "payload")
  dict_put(dbuf, dlen, l2_off, l2_len, 17usize, "pointer")
  dict_put(dbuf, dlen, l2_off, l2_len, 18usize, "profile")
  dict_put(dbuf, dlen, l2_off, l2_len, 19usize, "project")
  dict_put(dbuf, dlen, l2_off, l2_len, 20usize, "receipt")
  dict_put(dbuf, dlen, l2_off, l2_len, 21usize, "request")
  dict_put(dbuf, dlen, l2_off, l2_len, 22usize, "segment")
  dict_put(dbuf, dlen, l2_off, l2_len, 23usize, "session")
  dict_put(dbuf, dlen, l2_off, l2_len, 24usize, "version")

  // 64 sorted prefix-free L3 suffixes (24 extensions + 40 actions)
  dict_put(dbuf, dlen, l3_off, l3_len, 0usize, ".bin")
  dict_put(dbuf, dlen, l3_off, l3_len, 1usize, ".cbor")
  dict_put(dbuf, dlen, l3_off, l3_len, 2usize, ".cfg")
  dict_put(dbuf, dlen, l3_off, l3_len, 3usize, ".csv")
  dict_put(dbuf, dlen, l3_off, l3_len, 4usize, ".dat")
  dict_put(dbuf, dlen, l3_off, l3_len, 5usize, ".fst")
  dict_put(dbuf, dlen, l3_off, l3_len, 6usize, ".gz")
  dict_put(dbuf, dlen, l3_off, l3_len, 7usize, ".html")
  dict_put(dbuf, dlen, l3_off, l3_len, 8usize, ".idx")
  dict_put(dbuf, dlen, l3_off, l3_len, 9usize, ".ini")
  dict_put(dbuf, dlen, l3_off, l3_len, 10usize, ".json")
  dict_put(dbuf, dlen, l3_off, l3_len, 11usize, ".log")
  dict_put(dbuf, dlen, l3_off, l3_len, 12usize, ".map")
  dict_put(dbuf, dlen, l3_off, l3_len, 13usize, ".md")
  dict_put(dbuf, dlen, l3_off, l3_len, 14usize, ".msg")
  dict_put(dbuf, dlen, l3_off, l3_len, 15usize, ".pb")
  dict_put(dbuf, dlen, l3_off, l3_len, 16usize, ".raw")
  dict_put(dbuf, dlen, l3_off, l3_len, 17usize, ".sql")
  dict_put(dbuf, dlen, l3_off, l3_len, 18usize, ".tar")
  dict_put(dbuf, dlen, l3_off, l3_len, 19usize, ".toml")
  dict_put(dbuf, dlen, l3_off, l3_len, 20usize, ".tsv")
  dict_put(dbuf, dlen, l3_off, l3_len, 21usize, ".txt")
  dict_put(dbuf, dlen, l3_off, l3_len, 22usize, ".xml")
  dict_put(dbuf, dlen, l3_off, l3_len, 23usize, ".yaml")
  dict_put(dbuf, dlen, l3_off, l3_len, 24usize, "/append")
  dict_put(dbuf, dlen, l3_off, l3_len, 25usize, "/backup")
  dict_put(dbuf, dlen, l3_off, l3_len, 26usize, "/cancel")
  dict_put(dbuf, dlen, l3_off, l3_len, 27usize, "/commit")
  dict_put(dbuf, dlen, l3_off, l3_len, 28usize, "/compact")
  dict_put(dbuf, dlen, l3_off, l3_len, 29usize, "/create")
  dict_put(dbuf, dlen, l3_off, l3_len, 30usize, "/decode")
  dict_put(dbuf, dlen, l3_off, l3_len, 31usize, "/delete")
  dict_put(dbuf, dlen, l3_off, l3_len, 32usize, "/detail")
  dict_put(dbuf, dlen, l3_off, l3_len, 33usize, "/digest")
  dict_put(dbuf, dlen, l3_off, l3_len, 34usize, "/encode")
  dict_put(dbuf, dlen, l3_off, l3_len, 35usize, "/export")
  dict_put(dbuf, dlen, l3_off, l3_len, 36usize, "/filter")
  dict_put(dbuf, dlen, l3_off, l3_len, 37usize, "/format")
  dict_put(dbuf, dlen, l3_off, l3_len, 38usize, "/import")
  dict_put(dbuf, dlen, l3_off, l3_len, 39usize, "/insert")
  dict_put(dbuf, dlen, l3_off, l3_len, 40usize, "/invoke")
  dict_put(dbuf, dlen, l3_off, l3_len, 41usize, "/lookup")
  dict_put(dbuf, dlen, l3_off, l3_len, 42usize, "/merged")
  dict_put(dbuf, dlen, l3_off, l3_len, 43usize, "/modify")
  dict_put(dbuf, dlen, l3_off, l3_len, 44usize, "/notify")
  dict_put(dbuf, dlen, l3_off, l3_len, 45usize, "/prefix")
  dict_put(dbuf, dlen, l3_off, l3_len, 46usize, "/public")
  dict_put(dbuf, dlen, l3_off, l3_len, 47usize, "/recent")
  dict_put(dbuf, dlen, l3_off, l3_len, 48usize, "/reduce")
  dict_put(dbuf, dlen, l3_off, l3_len, 49usize, "/reload")
  dict_put(dbuf, dlen, l3_off, l3_len, 50usize, "/remove")
  dict_put(dbuf, dlen, l3_off, l3_len, 51usize, "/repair")
  dict_put(dbuf, dlen, l3_off, l3_len, 52usize, "/replay")
  dict_put(dbuf, dlen, l3_off, l3_len, 53usize, "/report")
  dict_put(dbuf, dlen, l3_off, l3_len, 54usize, "/revoke")
  dict_put(dbuf, dlen, l3_off, l3_len, 55usize, "/rotate")
  dict_put(dbuf, dlen, l3_off, l3_len, 56usize, "/search")
  dict_put(dbuf, dlen, l3_off, l3_len, 57usize, "/select")
  dict_put(dbuf, dlen, l3_off, l3_len, 58usize, "/status")
  dict_put(dbuf, dlen, l3_off, l3_len, 59usize, "/stream")
  dict_put(dbuf, dlen, l3_off, l3_len, 60usize, "/submit")
  dict_put(dbuf, dlen, l3_off, l3_len, 61usize, "/update")
  dict_put(dbuf, dlen, l3_off, l3_len, 62usize, "/verify")
  dict_put(dbuf, dlen, l3_off, l3_len, 63usize, "/writes")
}

fn bench_keep_raw(raw_idx: u64) -> bool {
  let m: u64 = wrapping_mul(raw_idx, 2654435761u64) & 0xFFFFFFFFu64
  ((m >> 12u64) & 7u64) < 6u64
}

fn format_bench_key(
  raw_idx: usize,
  dbuf: &[u8],
  l0_off: &[usize], l0_len: &[usize],
  l1_off: &[usize], l1_len: &[usize],
  l2_off: &[usize], l2_len: &[usize],
  l3_off: &[usize], l3_len: &[usize],
  out: &mut [u8]
) -> usize {
  let i3: usize = raw_idx & 63usize
  let r1: usize = raw_idx >> 6usize
  let i2: usize = r1 % 25usize
  let r2: usize = r1 / 25usize
  let i1: usize = r2 % 20usize
  let i0: usize = r2 / 20usize

  let mut p: usize = 0usize
  let o0: usize = l0_off[i0]; let n0: usize = l0_len[i0]
  for j in 0usize..n0 { out[p] = dbuf[o0 + j]; p = p + 1usize }
  out[p] = 47u8; p = p + 1usize
  let o1: usize = l1_off[i1]; let n1: usize = l1_len[i1]
  for j in 0usize..n1 { out[p] = dbuf[o1 + j]; p = p + 1usize }
  out[p] = 47u8; p = p + 1usize
  let o2: usize = l2_off[i2]; let n2: usize = l2_len[i2]
  for j in 0usize..n2 { out[p] = dbuf[o2 + j]; p = p + 1usize }
  let o3: usize = l3_off[i3]; let n3: usize = l3_len[i3]
  for j in 0usize..n3 { out[p] = dbuf[o3 + j]; p = p + 1usize }
  p
}

// ============================================================================
// 8. Selftest (24 Cases: Minimization, Algebra, Queries, Levenshtein Oracle,
//    CRC-32 Roundtrip, and Fail-Closed Rejections)
// ============================================================================

fn st_insert_str(
  s: str,
  val: u64,
  prev_key: &mut [u8], prev_len_arr: &mut [usize],
  f_is_final: &mut [u8], f_final_out: &mut [u64], f_tr_len: &mut [usize],
  f_tr_label: &mut [u8], f_tr_target: &mut [u32], f_tr_out: &mut [u64],
  st_tr_start: &mut [u32], st_tr_len: &mut [u32], st_is_final: &mut [u8], st_final_out: &mut [u64],
  tr_label: &mut [u8], tr_target: &mut [u32], tr_out: &mut [u64],
  ht_slots: &mut [u32], ht_mask: usize, counts: &mut [usize]
) -> i32 {
  region sr {
    let n: usize = s.len()
    let mut k = alloc<u8>(n + 1usize) in sr
    for i in 0usize..n { k[i] = str_byte(s, i) }
    fst_builder_insert(
      k, 0usize, n, val, prev_key, prev_len_arr,
      f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
      ht_slots, ht_mask, counts
    )
  }
}

fn st_get_str(
  root_id: u32, s: str,
  st_tr_start: &[u32], st_tr_len: &[u32], st_is_final: &[u8], st_final_out: &[u64],
  tr_label: &[u8], tr_target: &[u32], tr_out: &[u64], out_val: &mut [u64]
) -> bool {
  region sr {
    let n: usize = s.len()
    let mut k = alloc<u8>(n + 1usize) in sr
    for i in 0usize..n { k[i] = str_byte(s, i) }
    fst_get(root_id, k, 0usize, n, st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val)
  }
}

fn cmd_selftest(color: bool) -> i32 {
  region tr {
    let st_cap: usize = 32768usize
    let tr_cap: usize = 65536usize
    let ht_cap: usize = 65536usize
    let ht_mask: usize = ht_cap - 1usize

    let mut prev_key = alloc<u8>(MAX_KEY_LEN + 1usize) in tr
    let mut prev_len_arr = alloc<usize>(1usize) in tr
    let mut f_is_final = alloc<u8>(FRONTIER_SLOTS) in tr
    let mut f_final_out = alloc<u64>(FRONTIER_SLOTS) in tr
    let mut f_tr_len = alloc<usize>(FRONTIER_SLOTS) in tr
    let mut f_tr_label = alloc<u8>(FRONTIER_TR_CAP) in tr
    let mut f_tr_target = alloc<u32>(FRONTIER_TR_CAP) in tr
    let mut f_tr_out = alloc<u64>(FRONTIER_TR_CAP) in tr

    let mut st_tr_start = alloc<u32>(st_cap) in tr
    let mut st_tr_len = alloc<u32>(st_cap) in tr
    let mut st_is_final = alloc<u8>(st_cap) in tr
    let mut st_final_out = alloc<u64>(st_cap) in tr
    let mut tr_label = alloc<u8>(tr_cap) in tr
    let mut tr_target = alloc<u32>(tr_cap) in tr
    let mut tr_out = alloc<u64>(tr_cap) in tr
    let mut ht_slots = alloc<u32>(ht_cap) in tr
    let mut counts = alloc<usize>(4usize) in tr
    let mut root_arr = alloc<u32>(1usize) in tr
    let mut out_val = alloc<u64>(1usize) in tr
    let mut out_stats = alloc<u64>(3usize) in tr
    let mut bin_buf = alloc<u8>(262144usize) in tr
    let mut bin_len = alloc<usize>(1usize) in tr
    let mut bin_crc = alloc<u32>(1usize) in tr
    let mut meta = alloc<u64>(5usize) in tr

    let mut stk_sid = alloc<u32>(FRONTIER_SLOTS) in tr
    let mut stk_dfa = alloc<u32>(FRONTIER_SLOTS) in tr
    let mut stk_idx = alloc<usize>(FRONTIER_SLOTS) in tr
    let mut stk_acc = alloc<u64>(FRONTIER_SLOTS) in tr
    let mut key_buf = alloc<u8>(MAX_KEY_LEN + 1usize) in tr

    let mut dfa_match = alloc<u8>(LEV_MAX_STATES) in tr
    let mut dfa_def = alloc<u32>(LEV_MAX_STATES) in tr
    let mut dfa_n_sp = alloc<u8>(LEV_MAX_STATES) in tr
    let mut dfa_sp_lbl = alloc<u8>(LEV_MAX_STATES * 5usize) in tr
    let mut dfa_sp_nxt = alloc<u32>(LEV_MAX_STATES * 5usize) in tr
    let mut dfa_ht_k = alloc<u32>(LEV_HT_CAP) in tr
    let mut dfa_ht_v = alloc<u32>(LEV_HT_CAP) in tr
    let mut dfa_code = alloc<u32>(LEV_MAX_STATES) in tr
    let mut dfa_nst = alloc<usize>(1usize) in tr

    let mut pass: usize = 0usize
    let total: usize = 24usize
    let mut digest: u64 = FNV_OFFSET

    // --- Case 1: Empty FST (0 keys) build, serialize, reload, queries ---
    for i in 0usize..ht_cap { ht_slots[i] = NONE_U32 }
    counts[0usize] = 0usize; counts[1usize] = 0usize; counts[2usize] = 0usize; counts[3usize] = 0usize
    prev_len_arr[0usize] = 0usize
    let rc1f: i32 = fst_builder_finish(0usize, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts, root_arr)
    let rc1s: i32 = fst_serialize(counts[0usize], counts[1usize], root_arr[0usize], counts[2usize] as u64,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, bin_buf, bin_len, bin_crc)
    let rc1d: i32 = fst_deserialize(bin_buf, bin_len[0usize], st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, meta)
    let f1: bool = st_get_str(meta[2usize] as u32, "a", st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val)
    if rc1f == OK && rc1s == OK && rc1d == OK && meta[3usize] == 0u64 && !f1 {
      pass = pass + 1usize
      digest = fnv1a_u32(digest, bin_crc[0usize])
    }

    // --- Case 2: Single-key FST ---
    for i in 0usize..ht_cap { ht_slots[i] = NONE_U32 }
    counts[0usize] = 0usize; counts[1usize] = 0usize; counts[2usize] = 0usize; counts[3usize] = 0usize
    let _r2a: i32 = st_insert_str("alpha", 42u64, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    let _r2f: i32 = fst_builder_finish(prev_len_arr[0usize], f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts, root_arr)
    let f2h: bool = st_get_str(root_arr[0usize], "alpha", st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val)
    let v2h: u64 = out_val[0usize]
    let f2m: bool = st_get_str(root_arr[0usize], "alph", st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val)
    if f2h && v2h == 42u64 && !f2m && counts[0usize] == 6usize {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, v2h)
    }

    // --- Case 3: Empty-string key + prefix chain ---
    for i in 0usize..ht_cap { ht_slots[i] = NONE_U32 }
    counts[0usize] = 0usize; counts[1usize] = 0usize; counts[2usize] = 0usize; counts[3usize] = 0usize
    let _r3a: i32 = st_insert_str("", 7u64, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    let _r3b: i32 = st_insert_str("a", 8u64, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    let _r3c: i32 = st_insert_str("ab", 3u64, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    let _r3f: i32 = fst_builder_finish(prev_len_arr[0usize], f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts, root_arr)
    let g30: bool = st_get_str(root_arr[0usize], "", st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val)
    let v30: u64 = out_val[0usize]
    let g31: bool = st_get_str(root_arr[0usize], "a", st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val)
    let v31: u64 = out_val[0usize]
    let g32: bool = st_get_str(root_arr[0usize], "ab", st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val)
    let v32: u64 = out_val[0usize]
    if g30 && v30 == 7u64 && g31 && v31 == 8u64 && g32 && v32 == 3u64 {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, v30 + v31 + v32)
    }

    // --- Case 4: Classic BurntSushi / Daciuk minimization proof ("mon","thurs","tues","tyes") ---
    for i in 0usize..ht_cap { ht_slots[i] = NONE_U32 }
    counts[0usize] = 0usize; counts[1usize] = 0usize; counts[2usize] = 0usize; counts[3usize] = 0usize
    let _r4a: i32 = st_insert_str("mon", 2u64, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    let _r4b: i32 = st_insert_str("thurs", 5u64, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    let _r4c: i32 = st_insert_str("tues", 3u64, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    let _r4d: i32 = st_insert_str("tyes", 99u64, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    let _r4f: i32 = fst_builder_finish(prev_len_arr[0usize], f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts, root_arr)
    // Naive trie has 15 states; minimal FST merges "es" and final sink -> 9 states!
    let ok4_1: bool = st_get_str(root_arr[0usize], "mon", st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val) && out_val[0usize] == 2u64
    let ok4_2: bool = st_get_str(root_arr[0usize], "thurs", st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val) && out_val[0usize] == 5u64
    let ok4_3: bool = st_get_str(root_arr[0usize], "tues", st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val) && out_val[0usize] == 3u64
    let ok4_4: bool = st_get_str(root_arr[0usize], "tyes", st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val) && out_val[0usize] == 99u64
    if ok4_1 && ok4_2 && ok4_3 && ok4_4 && counts[0usize] < counts[3usize] && counts[0usize] == 9usize {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, counts[0usize] as u64)
    }

    // --- Case 5: Output weight pushing algebra (large u64, non-monotonic, zeros) ---
    for i in 0usize..ht_cap { ht_slots[i] = NONE_U32 }
    counts[0usize] = 0usize; counts[1usize] = 0usize; counts[2usize] = 0usize; counts[3usize] = 0usize
    let big1: u64 = 18446744073709486080u64 // 0xFFFFFFFFFFFF0000
    let big2: u64 = 18446744073709551615u64 // 0xFFFFFFFFFFFFFFFF
    let _r5a: i32 = st_insert_str("k/a", big1, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    let _r5b: i32 = st_insert_str("k/aa", 0u64, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    let _r5c: i32 = st_insert_str("k/ab", big2, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    let _r5d: i32 = st_insert_str("k/b", 123456789012345u64, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    let _r5f: i32 = fst_builder_finish(prev_len_arr[0usize], f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts, root_arr)
    let ok5_1: bool = st_get_str(root_arr[0usize], "k/a", st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val) && out_val[0usize] == big1
    let ok5_2: bool = st_get_str(root_arr[0usize], "k/aa", st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val) && out_val[0usize] == 0u64
    let ok5_3: bool = st_get_str(root_arr[0usize], "k/ab", st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val) && out_val[0usize] == big2
    let ok5_4: bool = st_get_str(root_arr[0usize], "k/b", st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val) && out_val[0usize] == 123456789012345u64
    if ok5_1 && ok5_2 && ok5_3 && ok5_4 {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, big1 ^ big2)
    }

    // Build a 400-key dictionary for Cases 6..14 (exact, prefix, range, Levenshtein d=0/1/2 oracle, round-trip, compression)
    let mut dbuf = alloc<u8>(4096usize) in tr
    let mut dlen = alloc<usize>(1usize) in tr
    let mut l0_off = alloc<usize>(25usize) in tr
    let mut l0_len = alloc<usize>(25usize) in tr
    let mut l1_off = alloc<usize>(20usize) in tr
    let mut l1_len = alloc<usize>(20usize) in tr
    let mut l2_off = alloc<usize>(25usize) in tr
    let mut l2_len = alloc<usize>(25usize) in tr
    let mut l3_off = alloc<usize>(64usize) in tr
    let mut l3_len = alloc<usize>(64usize) in tr
    init_bench_dicts(dbuf, dlen, l0_off, l0_len, l1_off, l1_len, l2_off, l2_len, l3_off, l3_len)

    // Store 400 keys in flat buffer for brute-force Levenshtein oracle
    let n_dict: usize = 400usize
    let mut dict_bytes = alloc<u8>(16384usize) in tr
    let mut dict_koff = alloc<usize>(n_dict) in tr
    let mut dict_klen = alloc<usize>(n_dict) in tr
    let mut dict_kval = alloc<u64>(n_dict) in tr
    let mut dict_pos: usize = 0usize

    for i in 0usize..ht_cap { ht_slots[i] = NONE_U32 }
    counts[0usize] = 0usize; counts[1usize] = 0usize; counts[2usize] = 0usize; counts[3usize] = 0usize
    let mut ktmp = alloc<u8>(64usize) in tr
    let mut emitted: usize = 0usize
    let mut raw_i: usize = 0usize
    while emitted < n_dict {
      if bench_keep_raw(raw_i as u64) {
        let kl: usize = format_bench_key(raw_i, dbuf, l0_off, l0_len, l1_off, l1_len, l2_off, l2_len, l3_off, l3_len, ktmp)
        let v: u64 = (emitted as u64) * 3u64 + 7u64
        dict_koff[emitted] = dict_pos
        dict_klen[emitted] = kl
        dict_kval[emitted] = v
        for j in 0usize..kl { dict_bytes[dict_pos + j] = ktmp[j] }
        dict_pos = dict_pos + kl
        let _ins: i32 = fst_builder_insert(
          ktmp, 0usize, kl, v, prev_key, prev_len_arr,
          f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
          st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
          ht_slots, ht_mask, counts
        )
        emitted = emitted + 1usize
      }
      raw_i = raw_i + 1usize
    }
    let _fin6: i32 = fst_builder_finish(prev_len_arr[0usize], f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts, root_arr)
    let dict_root: u32 = root_arr[0usize]

    // --- Case 6: Exact get & contains on all 400 keys + 50 misses ---
    let mut ok6: bool = true
    for i in 0usize..n_dict {
      let found: bool = fst_get(dict_root, dict_bytes, dict_koff[i], dict_klen[i],
        st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val)
      if !found || out_val[0usize] != dict_kval[i] { ok6 = false }
    }
    for i in 0usize..50usize {
      let kl: usize = dict_klen[i]
      for j in 0usize..kl { ktmp[j] = dict_bytes[dict_koff[i] + j] }
      ktmp[kl - 1usize] = 126u8 // '~' mutation -> guaranteed miss
      if fst_get(dict_root, ktmp, 0usize, kl, st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val) {
        ok6 = false
      }
    }
    if ok6 {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, 600u64)
    }

    // --- Case 7: Prefix sorted scan (empty, matching prefix, missing prefix) ---
    fst_prefix_scan(dict_root, ktmp, 0usize, 0usize, st_tr_start, st_tr_len, st_is_final, st_final_out,
      tr_label, tr_target, tr_out, stk_sid, stk_idx, stk_acc, key_buf, out_stats)
    let c7_all: u64 = out_stats[0usize]
    let d7_all: u64 = out_stats[2usize]
    // Prefix = "analytics/access/account/" (25 bytes)
    let p7_str: str = "analytics/access/account/"
    for j in 0usize..p7_str.len() { ktmp[j] = str_byte(p7_str, j) }
    fst_prefix_scan(dict_root, ktmp, 0usize, p7_str.len(), st_tr_start, st_tr_len, st_is_final, st_final_out,
      tr_label, tr_target, tr_out, stk_sid, stk_idx, stk_acc, key_buf, out_stats)
    let c7_sub: u64 = out_stats[0usize]
    let d7_sub: u64 = out_stats[2usize]
    // Verify against brute-force scan
    let mut bf7_c: u64 = 0u64
    let mut bf7_h: u64 = FNV_OFFSET
    for i in 0usize..n_dict {
      if dict_klen[i] >= p7_str.len() {
        let mut eq: bool = true
        for j in 0usize..p7_str.len() {
          if dict_bytes[dict_koff[i] + j] != ktmp[j] { eq = false }
        }
        if eq {
          bf7_c = bf7_c + 1u64
          bf7_h = fnv1a_slice(bf7_h, dict_bytes, dict_koff[i], dict_klen[i])
          bf7_h = fnv1a_u64(bf7_h, dict_kval[i])
        }
      }
    }
    // Missing prefix
    let p7_miss: str = "zzzzz/"
    for j in 0usize..p7_miss.len() { ktmp[j] = str_byte(p7_miss, j) }
    fst_prefix_scan(dict_root, ktmp, 0usize, p7_miss.len(), st_tr_start, st_tr_len, st_is_final, st_final_out,
      tr_label, tr_target, tr_out, stk_sid, stk_idx, stk_acc, key_buf, out_stats)
    if c7_all == 400u64 && c7_sub == bf7_c && d7_sub == bf7_h && c7_sub > 0u64 && out_stats[0usize] == 0u64 {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, d7_all ^ d7_sub)
    }

    // --- Case 8: Range inclusive [lo, hi] ---
    let mut lo_buf = alloc<u8>(64usize) in tr
    let mut hi_buf = alloc<u8>(64usize) in tr
    let lo_l8: usize = dict_klen[50usize]
    let hi_l8: usize = dict_klen[150usize]
    for j in 0usize..lo_l8 { lo_buf[j] = dict_bytes[dict_koff[50usize] + j] }
    for j in 0usize..hi_l8 { hi_buf[j] = dict_bytes[dict_koff[150usize] + j] }
    fst_range_scan(dict_root, lo_buf, 0usize, lo_l8, true,
      hi_buf, 0usize, hi_l8, true,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_stats)
    let c8: u64 = out_stats[0usize]
    let d8: u64 = out_stats[2usize]
    let mut bf8_h: u64 = FNV_OFFSET
    for i in 50usize..151usize {
      bf8_h = fnv1a_slice(bf8_h, dict_bytes, dict_koff[i], dict_klen[i])
      bf8_h = fnv1a_u64(bf8_h, dict_kval[i])
    }
    if c8 == 101u64 && d8 == bf8_h {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, d8)
    }

    // --- Case 9: Range exclusive (lo, hi), [lo, hi), (lo, hi], and empty lo > hi ---
    fst_range_scan(dict_root, lo_buf, 0usize, lo_l8, false,
      hi_buf, 0usize, hi_l8, false,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_stats)
    let c9_oo: u64 = out_stats[0usize]
    fst_range_scan(dict_root, lo_buf, 0usize, lo_l8, true,
      hi_buf, 0usize, hi_l8, false,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_stats)
    let c9_co: u64 = out_stats[0usize]
    fst_range_scan(dict_root, lo_buf, 0usize, lo_l8, false,
      hi_buf, 0usize, hi_l8, true,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_stats)
    let c9_oc: u64 = out_stats[0usize]
    fst_range_scan(dict_root, hi_buf, 0usize, hi_l8, true,
      lo_buf, 0usize, lo_l8, true,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_stats)
    let c9_emp: u64 = out_stats[0usize]
    if c9_oo == 99u64 && c9_co == 100u64 && c9_oc == 100u64 && c9_emp == 0u64 {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, c9_oo + c9_co + c9_oc)
    }

    // --- Case 10: Levenshtein DFA d=0 exact match ---
    let k10_off: usize = dict_koff[77usize]
    let k10_len: usize = dict_klen[77usize]
    let rc10: i32 = if k10_off + k10_len <= dict_bytes.len() {
      lev_compile_dfa(dict_bytes, k10_off, k10_len, 0u32,
        dfa_match, dfa_def, dfa_n_sp, dfa_sp_lbl, dfa_sp_nxt, dfa_ht_k, dfa_ht_v, dfa_code, dfa_nst)
    } else { ERR_BAD_INPUT }
    fst_fuzzy_dfa_search(dict_root, dfa_match, dfa_def, dfa_n_sp, dfa_sp_lbl, dfa_sp_nxt,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
      stk_sid, stk_dfa, stk_idx, stk_acc, key_buf, out_stats)
    if rc10 == OK && out_stats[0usize] == 1u64 && out_stats[1usize] == dict_kval[77usize] {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, out_stats[2usize])
    }

    // --- Case 11: Levenshtein DFA d=1 vs brute-force oracle (30 queries: sub/del/ins) ---
    let mut ok11: bool = true
    let mut h11: u64 = FNV_OFFSET
    for qi in 0usize..30usize {
      let src: usize = (qi * 13usize) % n_dict
      let sl: usize = dict_klen[src]
      let mut ql: usize = sl
      if qi % 3usize == 0usize {
        // Substitution
        for j in 0usize..sl { ktmp[j] = dict_bytes[dict_koff[src] + j] }
        ktmp[sl - 2usize] = 120u8 // 'x'
      } else if qi % 3usize == 1usize {
        // Deletion
        let mut p: usize = 0usize
        for j in 0usize..sl {
          if j != sl - 3usize { ktmp[p] = dict_bytes[dict_koff[src] + j]; p = p + 1usize }
        }
        ql = p
      } else {
        // Insertion
        let mut p: usize = 0usize
        for j in 0usize..sl {
          if j == sl - 2usize { ktmp[p] = 113u8; p = p + 1usize }
          ktmp[p] = dict_bytes[dict_koff[src] + j]; p = p + 1usize
        }
        ql = p
      }
      let rcd: i32 = if 0usize + ql <= ktmp.len() {
        lev_compile_dfa(ktmp, 0usize, ql, 1u32,
          dfa_match, dfa_def, dfa_n_sp, dfa_sp_lbl, dfa_sp_nxt, dfa_ht_k, dfa_ht_v, dfa_code, dfa_nst)
      } else { ERR_BAD_INPUT }
      fst_fuzzy_dfa_search(dict_root, dfa_match, dfa_def, dfa_n_sp, dfa_sp_lbl, dfa_sp_nxt,
        st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
        stk_sid, stk_dfa, stk_idx, stk_acc, key_buf, out_stats)
      // Brute-force oracle
      let mut bf_c: u64 = 0u64
      let mut bf_h: u64 = FNV_OFFSET
      for i in 0usize..n_dict {
        if levenshtein_bf(ktmp, 0usize, ql, dict_bytes, dict_koff[i], dict_klen[i]) <= 1u32 {
          bf_c = bf_c + 1u64
          bf_h = fnv1a_slice(bf_h, dict_bytes, dict_koff[i], dict_klen[i])
          bf_h = fnv1a_u64(bf_h, dict_kval[i])
        }
      }
      if rcd != OK || out_stats[0usize] != bf_c || out_stats[2usize] != bf_h || bf_c == 0u64 { ok11 = false }
      h11 = fnv1a_u64(h11, bf_h)
    }
    if ok11 {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, h11)
    }

    // --- Case 12: Levenshtein DFA d=2 vs brute-force oracle (30 queries: 2 edits) ---
    let mut ok12: bool = true
    let mut h12: u64 = FNV_OFFSET
    for qi in 0usize..30usize {
      let src: usize = (qi * 11usize + 5usize) % n_dict
      let sl: usize = dict_klen[src]
      let mut ql: usize = sl
      if qi % 3usize == 0usize {
        // 2 substitutions
        for j in 0usize..sl { ktmp[j] = dict_bytes[dict_koff[src] + j] }
        ktmp[sl - 1usize] = 122u8
        ktmp[sl - 4usize] = 113u8
      } else if qi % 3usize == 1usize {
        // 1 deletion + 1 substitution
        let mut p: usize = 0usize
        for j in 0usize..sl {
          if j != sl - 2usize { ktmp[p] = dict_bytes[dict_koff[src] + j]; p = p + 1usize }
        }
        ktmp[p - 3usize] = 120u8
        ql = p
      } else {
        // Transposition (2 Levenshtein edits)
        for j in 0usize..sl { ktmp[j] = dict_bytes[dict_koff[src] + j] }
        let t: u8 = ktmp[sl - 2usize]
        ktmp[sl - 2usize] = ktmp[sl - 3usize]
        ktmp[sl - 3usize] = t
      }
      let rcd: i32 = if 0usize + ql <= ktmp.len() {
        lev_compile_dfa(ktmp, 0usize, ql, 2u32,
          dfa_match, dfa_def, dfa_n_sp, dfa_sp_lbl, dfa_sp_nxt, dfa_ht_k, dfa_ht_v, dfa_code, dfa_nst)
      } else { ERR_BAD_INPUT }
      fst_fuzzy_dfa_search(dict_root, dfa_match, dfa_def, dfa_n_sp, dfa_sp_lbl, dfa_sp_nxt,
        st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
        stk_sid, stk_dfa, stk_idx, stk_acc, key_buf, out_stats)
      // Brute-force oracle
      let mut bf_c: u64 = 0u64
      let mut bf_h: u64 = FNV_OFFSET
      for i in 0usize..n_dict {
        if levenshtein_bf(ktmp, 0usize, ql, dict_bytes, dict_koff[i], dict_klen[i]) <= 2u32 {
          bf_c = bf_c + 1u64
          bf_h = fnv1a_slice(bf_h, dict_bytes, dict_koff[i], dict_klen[i])
          bf_h = fnv1a_u64(bf_h, dict_kval[i])
        }
      }
      if rcd != OK || out_stats[0usize] != bf_c || out_stats[2usize] != bf_h || bf_c == 0u64 { ok12 = false }
      h12 = fnv1a_u64(h12, bf_h)
    }
    if ok12 {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, h12)
    }

    // --- Case 13: Compact binary .fst serialize -> CRC-32 -> deserialize round-trip ---
    let rc13s: i32 = fst_serialize(counts[0usize], counts[1usize], dict_root, counts[2usize] as u64,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, bin_buf, bin_len, bin_crc)
    let saved_crc13: u32 = bin_crc[0usize]
    let saved_len13: usize = bin_len[0usize]
    let rc13d: i32 = fst_deserialize(bin_buf, saved_len13, st_tr_start, st_tr_len, st_is_final, st_final_out,
      tr_label, tr_target, tr_out, meta)
    let mut ok13: bool = rc13s == OK && rc13d == OK && meta[3usize] == (n_dict as u64) && (meta[4usize] as u32) == saved_crc13
    for i in 0usize..n_dict {
      if !fst_get(meta[2usize] as u32, dict_bytes, dict_koff[i], dict_klen[i],
        st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val) || out_val[0usize] != dict_kval[i] {
        ok13 = false
      }
    }
    if ok13 {
      pass = pass + 1usize
      digest = fnv1a_u32(digest, saved_crc13)
    }

    // --- Case 14: Real byte & state compression proof vs raw keys & naive trie ---
    if saved_len13 < dict_pos && counts[0usize] < counts[3usize] {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, saved_len13 as u64)
    }

    // --- Case 15: Fail-closed unsorted key ---
    for i in 0usize..ht_cap { ht_slots[i] = NONE_U32 }
    counts[0usize] = 0usize; counts[1usize] = 0usize; counts[2usize] = 0usize; counts[3usize] = 0usize
    let _r15a: i32 = st_insert_str("beta", 1u64, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    let r15b: i32 = st_insert_str("alpha", 2u64, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    if r15b == ERR_UNSORTED {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, 15u64)
    }

    // --- Case 16: Fail-closed duplicate key ---
    let r16: i32 = st_insert_str("beta", 3u64, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    if r16 == ERR_DUP_KEY {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, 16u64)
    }

    // --- Case 17: Fail-closed invalid edit_dist > 2 ---
    let r17: i32 = lev_compile_dfa(dict_bytes, 0usize, 5usize, 3u32,
      dfa_match, dfa_def, dfa_n_sp, dfa_sp_lbl, dfa_sp_nxt, dfa_ht_k, dfa_ht_v, dfa_code, dfa_nst)
    if r17 == ERR_BAD_DIST {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, 17u64)
    }

    // --- Case 18: Fail-closed bad magic ---
    bin_buf[0usize] = 88u8
    let r18: i32 = fst_deserialize(bin_buf, saved_len13, st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, meta)
    bin_buf[0usize] = 80u8
    if r18 == ERR_BAD_MAGIC {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, 18u64)
    }

    // --- Case 19: Fail-closed bad version ---
    bin_buf[4usize] = 9u8
    let r19: i32 = fst_deserialize(bin_buf, saved_len13, st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, meta)
    bin_buf[4usize] = 1u8
    if r19 == ERR_BAD_VERSION {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, 19u64)
    }

    // --- Case 20: Fail-closed single-bit flip rejected by CRC-32 ---
    bin_buf[FST_HEADER_LEN + 2usize] = bin_buf[FST_HEADER_LEN + 2usize] ^ 1u8
    let r20: i32 = fst_deserialize(bin_buf, saved_len13, st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, meta)
    bin_buf[FST_HEADER_LEN + 2usize] = bin_buf[FST_HEADER_LEN + 2usize] ^ 1u8
    if r20 == ERR_BAD_CRC {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, 20u64)
    }

    // --- Case 21: Fail-closed truncated .fst file ---
    let r21a: i32 = fst_deserialize(bin_buf, 12usize, st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, meta)
    let r21b: i32 = fst_deserialize(bin_buf, saved_len13 - 5usize, st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, meta)
    if r21a == ERR_TRUNCATED && r21b == ERR_BAD_CRC {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, 21u64)
    }

    // --- Case 22: Fail-closed key exceeding MAX_KEY_LEN (256 B) ---
    let mut long_k = alloc<u8>(300usize) in tr
    for i in 0usize..300usize { long_k[i] = 97u8 }
    let r22: i32 = fst_builder_insert(
      long_k, 0usize, 257usize, 1u64, prev_key, prev_len_arr,
      f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
      ht_slots, ht_mask, counts
    )
    if r22 == ERR_KEY_TOO_LONG {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, 22u64)
    }

    // --- Case 23: Fail-closed state arena capacity exceeded ---
    region tiny {
      let mut t_ss = alloc<u32>(2usize) in tiny
      let mut t_sl = alloc<u32>(2usize) in tiny
      let mut t_sf = alloc<u8>(2usize) in tiny
      let mut t_so = alloc<u64>(2usize) in tiny
      let mut t_tl = alloc<u8>(4usize) in tiny
      let mut t_tt = alloc<u32>(4usize) in tiny
      let mut t_to = alloc<u64>(4usize) in tiny
      let mut t_ht = alloc<u32>(8usize) in tiny
      for i in 0usize..8usize { t_ht[i] = NONE_U32 }
      counts[0usize] = 0usize; counts[1usize] = 0usize; counts[2usize] = 0usize; counts[3usize] = 0usize
      let _ra: i32 = st_insert_str("abcd", 1u64, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
        t_ss, t_sl, t_sf, t_so, t_tl, t_tt, t_to, t_ht, 7usize, counts)
      let rb: i32 = fst_builder_finish(prev_len_arr[0usize], f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
        t_ss, t_sl, t_sf, t_so, t_tl, t_tt, t_to, t_ht, 7usize, counts, root_arr)
      if rb == ERR_CAPACITY {
        pass = pass + 1usize
        digest = fnv1a_u64(digest, 23u64)
      }
    }

    // --- Case 24: Unsorted prefix key ("ab" after "abc") rejected ---
    for i in 0usize..ht_cap { ht_slots[i] = NONE_U32 }
    counts[0usize] = 0usize; counts[1usize] = 0usize; counts[2usize] = 0usize; counts[3usize] = 0usize
    let _r24a: i32 = st_insert_str("abc", 1u64, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    let r24b: i32 = st_insert_str("ab", 2u64, prev_key, prev_len_arr, f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, ht_slots, ht_mask, counts)
    if r24b == ERR_UNSORTED {
      pass = pass + 1usize
      digest = fnv1a_u64(digest, 24u64)
    }

    stdout_esc(color, "[38;2;80;220;140m")
    stdout_str("phase_fst selftest")
    stdout_esc(color, "[0m")
    stdout_str(" pass="); stdout_u64(pass as u64)
    stdout_str("/"); stdout_u64(total as u64)
    stdout_str(" dict_crc32="); stdout_hex32(saved_crc13)
    stdout_str(" digest="); stdout_hex64(digest)
    stdout_str("\n")
    if pass == total { return 0i32 }
    return 1i32
  }
}

// ============================================================================
// 9. Benchmark (500,000 Keys Build + Serialize + 500k Exact + 50k Prefix + 5k Fuzzy)
// ============================================================================

fn bench_query_chunk(
  ci: usize,
  n_keys: usize,
  n_exact: usize,
  n_pfx: usize,
  n_fuzzy: usize,
  root_id: u32,
  raw_ids: &[u32],
  dbuf: &[u8],
  l0_off: &[usize], l0_len: &[usize],
  l1_off: &[usize], l1_len: &[usize],
  l2_off: &[usize], l2_len: &[usize],
  l3_off: &[usize], l3_len: &[usize],
  st_tr_start: &[u32], st_tr_len: &[u32], st_is_final: &[u8], st_final_out: &[u64],
  tr_label: &[u8], tr_target: &[u32], tr_out: &[u64],
  out_exact_hits: &mut [u64],
  out_pfx_hits: &mut [u64],
  out_fuzzy_hits: &mut [u64],
  out_hash: &mut [u64],
  out_slot: usize
) -> () {
  region wr {
    let mut ktmp = alloc<u8>(64usize) in wr
    let mut qtmp = alloc<u8>(64usize) in wr
    let mut out_val = alloc<u64>(1usize) in wr
    let mut stats = alloc<u64>(3usize) in wr
    let mut stk_sid = alloc<u32>(FRONTIER_SLOTS) in wr
    let mut stk_dfa = alloc<u32>(FRONTIER_SLOTS) in wr
    let mut stk_idx = alloc<usize>(FRONTIER_SLOTS) in wr
    let mut stk_acc = alloc<u64>(FRONTIER_SLOTS) in wr
    let mut key_buf = alloc<u8>(MAX_KEY_LEN + 1usize) in wr

    let mut dfa_match = alloc<u8>(LEV_MAX_STATES) in wr
    let mut dfa_def = alloc<u32>(LEV_MAX_STATES) in wr
    let mut dfa_n_sp = alloc<u8>(LEV_MAX_STATES) in wr
    let mut dfa_sp_lbl = alloc<u8>(LEV_MAX_STATES * 5usize) in wr
    let mut dfa_sp_nxt = alloc<u32>(LEV_MAX_STATES * 5usize) in wr
    let mut dfa_ht_k = alloc<u32>(LEV_HT_CAP) in wr
    let mut dfa_ht_v = alloc<u32>(LEV_HT_CAP) in wr
    let mut dfa_code = alloc<u32>(LEV_MAX_STATES) in wr
    let mut dfa_nst = alloc<usize>(1usize) in wr

    let mut ex_hits: u64 = 0u64
    let mut pf_hits: u64 = 0u64
    let mut fz_hits: u64 = 0u64
    let mut h: u64 = FNV_OFFSET

    // 1. Exact lookups slice
    let es: usize = (ci * n_exact) / BENCH_N_CHUNKS
    let ee: usize = ((ci + 1usize) * n_exact) / BENCH_N_CHUNKS
    for q in es..ee {
      let idx: usize = ((q * 100003usize) + 17usize) % n_keys
      let kl: usize = format_bench_key(raw_ids[idx] as usize, dbuf, l0_off, l0_len, l1_off, l1_len, l2_off, l2_len, l3_off, l3_len, ktmp)
      if q % 5usize == 4usize {
        // Near-miss mutation
        ktmp[kl - 1usize] = 126u8
      }
      if fst_get(root_id, ktmp, 0usize, kl, st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val) {
        ex_hits = ex_hits + 1u64
        h = fnv1a_u64(h, out_val[0usize])
      }
    }

    // 2. Prefix scans slice
    let ps: usize = (ci * n_pfx) / BENCH_N_CHUNKS
    let pe: usize = ((ci + 1usize) * n_pfx) / BENCH_N_CHUNKS
    for q in ps..pe {
      let idx: usize = ((q * 7919usize) + 31usize) % n_keys
      let kl: usize = format_bench_key(raw_ids[idx] as usize, dbuf, l0_off, l0_len, l1_off, l1_len, l2_off, l2_len, l3_off, l3_len, ktmp)
      let pl: usize = if kl > 4usize { kl - 4usize } else { kl }
      fst_prefix_scan(root_id, ktmp, 0usize, pl, st_tr_start, st_tr_len, st_is_final, st_final_out,
        tr_label, tr_target, tr_out, stk_sid, stk_idx, stk_acc, key_buf, stats)
      pf_hits = pf_hits + stats[0usize]
      h = fnv1a_u64(h, stats[2usize])
    }

    // 3. Levenshtein fuzzy queries slice (half d=1, half d=2)
    let fs: usize = (ci * n_fuzzy) / BENCH_N_CHUNKS
    let fe: usize = ((ci + 1usize) * n_fuzzy) / BENCH_N_CHUNKS
    let half_f: usize = n_fuzzy / 2usize
    for q in fs..fe {
      let idx: usize = ((q * 997usize) + 13usize) % n_keys
      let kl: usize = format_bench_key(raw_ids[idx] as usize, dbuf, l0_off, l0_len, l1_off, l1_len, l2_off, l2_len, l3_off, l3_len, ktmp)
      let mut ql: usize = kl
      let dist: u32 = if q < half_f { 1u32 } else { 2u32 }
      if dist == 1u32 {
        for j in 0usize..kl { qtmp[j] = ktmp[j] }
        qtmp[kl - 2usize] = 120u8 // 'x'
      } else {
        for j in 0usize..kl { qtmp[j] = ktmp[j] }
        qtmp[kl - 1usize] = 122u8 // 'z'
        qtmp[kl - 3usize] = 113u8 // 'q'
      }
      let _rc: i32 = if 0usize + ql <= qtmp.len() {
        lev_compile_dfa(qtmp, 0usize, ql, dist,
          dfa_match, dfa_def, dfa_n_sp, dfa_sp_lbl, dfa_sp_nxt, dfa_ht_k, dfa_ht_v, dfa_code, dfa_nst)
      } else { ERR_BAD_INPUT }
      fst_fuzzy_dfa_search(root_id, dfa_match, dfa_def, dfa_n_sp, dfa_sp_lbl, dfa_sp_nxt,
        st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
        stk_sid, stk_dfa, stk_idx, stk_acc, key_buf, stats)
      fz_hits = fz_hits + stats[0usize]
      h = fnv1a_u64(h, stats[2usize])
    }

    out_exact_hits[out_slot] = ex_hits
    out_pfx_hits[out_slot] = pf_hits
    out_fuzzy_hits[out_slot] = fz_hits
    out_hash[out_slot] = h
  }
}

fn cmd_bench(n_keys: usize, jobs: usize, color: bool) -> i32 {
  if n_keys == 0usize || n_keys > 550000usize {
    stderr_str("phase_fst error: --keys must be in 1..550000\n")
    return 2i32
  }
  region br {
    let mut dbuf = alloc<u8>(4096usize) in br
    let mut dlen = alloc<usize>(1usize) in br
    let mut l0_off = alloc<usize>(25usize) in br
    let mut l0_len = alloc<usize>(25usize) in br
    let mut l1_off = alloc<usize>(20usize) in br
    let mut l1_len = alloc<usize>(20usize) in br
    let mut l2_off = alloc<usize>(25usize) in br
    let mut l2_len = alloc<usize>(25usize) in br
    let mut l3_off = alloc<usize>(64usize) in br
    let mut l3_len = alloc<usize>(64usize) in br
    init_bench_dicts(dbuf, dlen, l0_off, l0_len, l1_off, l1_len, l2_off, l2_len, l3_off, l3_len)

    // Precompute selected raw_ids so query workers can reconstruct keys in O(1)
    let mut raw_ids = alloc<u32>(n_keys) in br
    let mut sel: usize = 0usize
    let mut raw_i: usize = 0usize
    while sel < n_keys && raw_i < 800000usize {
      if bench_keep_raw(raw_i as u64) {
        raw_ids[sel] = raw_i as u32
        sel = sel + 1usize
      }
      raw_i = raw_i + 1usize
    }
    if sel < n_keys {
      stderr_str("phase_fst error: ERR_CAPACITY\n")
      return 1i32
    }

    let st_cap: usize = 131072usize
    let tr_cap: usize = 262144usize
    let mut st_tr_start = alloc<u32>(st_cap) in br
    let mut st_tr_len = alloc<u32>(st_cap) in br
    let mut st_is_final = alloc<u8>(st_cap) in br
    let mut st_final_out = alloc<u64>(st_cap) in br
    let mut tr_label = alloc<u8>(tr_cap) in br
    let mut tr_target = alloc<u32>(tr_cap) in br
    let mut tr_out = alloc<u64>(tr_cap) in br
    let mut counts = alloc<usize>(4usize) in br
    let mut root_arr = alloc<u32>(1usize) in br
    let mut raw_bytes: u64 = 0u64
    let mut fst_bytes: u64 = 0u64
    let mut fst_crc: u32 = 0u32

    let t0: u64 = now_ns()
    // Build + serialize inside inner region so hash table & temp buffers are freed before queries
    region bld {
      let ht_cap: usize = 131072usize
      let ht_mask: usize = ht_cap - 1usize
      let mut ht_slots = alloc<u32>(ht_cap) in bld
      for i in 0usize..ht_cap { ht_slots[i] = NONE_U32 }
      let mut prev_key = alloc<u8>(MAX_KEY_LEN + 1usize) in bld
      let mut prev_len_arr = alloc<usize>(1usize) in bld
      let mut f_is_final = alloc<u8>(FRONTIER_SLOTS) in bld
      let mut f_final_out = alloc<u64>(FRONTIER_SLOTS) in bld
      let mut f_tr_len = alloc<usize>(FRONTIER_SLOTS) in bld
      let mut f_tr_label = alloc<u8>(FRONTIER_TR_CAP) in bld
      let mut f_tr_target = alloc<u32>(FRONTIER_TR_CAP) in bld
      let mut f_tr_out = alloc<u64>(FRONTIER_TR_CAP) in bld
      let mut ktmp = alloc<u8>(64usize) in bld

      counts[0usize] = 0usize; counts[1usize] = 0usize; counts[2usize] = 0usize; counts[3usize] = 0usize
      prev_len_arr[0usize] = 0usize

      for i in 0usize..n_keys {
        let kl: usize = format_bench_key(raw_ids[i] as usize, dbuf, l0_off, l0_len, l1_off, l1_len, l2_off, l2_len, l3_off, l3_len, ktmp)
        raw_bytes = raw_bytes + (kl as u64) + 1u64
        let rc: i32 = fst_builder_insert(
          ktmp, 0usize, kl, i as u64, prev_key, prev_len_arr,
          f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
          st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
          ht_slots, ht_mask, counts
        )
        if rc != OK {
          stderr_str("phase_fst bench build error: "); stderr_str(err_name(rc)); stderr_str("\n")
          return 1i32
        }
      }
      let rcf: i32 = fst_builder_finish(
        prev_len_arr[0usize], f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
        st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
        ht_slots, ht_mask, counts, root_arr
      )
      if rcf != OK {
        stderr_str("phase_fst bench finish error: "); stderr_str(err_name(rcf)); stderr_str("\n")
        return 1i32
      }
      let mut bin_buf = alloc<u8>(16777216usize) in bld
      let mut bin_len = alloc<usize>(1usize) in bld
      let mut bin_crc = alloc<u32>(1usize) in bld
      let rcs: i32 = fst_serialize(
        counts[0usize], counts[1usize], root_arr[0usize], counts[2usize] as u64,
        st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
        bin_buf, bin_len, bin_crc
      )
      if rcs != OK {
        stderr_str("phase_fst bench serialize error: "); stderr_str(err_name(rcs)); stderr_str("\n")
        return 1i32
      }
      fst_bytes = bin_len[0usize] as u64
      fst_crc = bin_crc[0usize]
    }
    let t1: u64 = now_ns()

    let n_exact: usize = n_keys
    let n_pfx: usize = n_keys / 10usize
    let n_fuzzy: usize = n_keys / 100usize
    let root_id: u32 = root_arr[0usize]

    let mut c_ex = alloc<u64>(BENCH_N_CHUNKS) in br
    let mut c_pf = alloc<u64>(BENCH_N_CHUNKS) in br
    let mut c_fz = alloc<u64>(BENCH_N_CHUNKS) in br
    let mut c_hh = alloc<u64>(BENCH_N_CHUNKS) in br
    for i in 0usize..BENCH_N_CHUNKS {
      c_ex[i] = 0u64; c_pf[i] = 0u64; c_fz[i] = 0u64; c_hh[i] = FNV_OFFSET
    }

    if jobs <= 1usize {
      for ci in 0usize..BENCH_N_CHUNKS {
        bench_query_chunk(
          ci, n_keys, n_exact, n_pfx, n_fuzzy, root_id, raw_ids, dbuf,
          l0_off, l0_len, l1_off, l1_len, l2_off, l2_len, l3_off, l3_len,
          st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
          c_ex, c_pf, c_fz, c_hh, ci
        )
      }
    } else {
      // Tile to match BENCH_N_CHUNKS (120) so GCD dynamically balances P/E cores,
      // and dispatch heavier d=2 chunks (60..119) first (LPT order).
      #tile(120)
      par for wi in 0usize..BENCH_N_CHUNKS {
        let ci: usize = (BENCH_N_CHUNKS - 1usize) - wi
        region loc {
          let mut le = alloc<u64>(1usize) in loc
          let mut lp = alloc<u64>(1usize) in loc
          let mut lf = alloc<u64>(1usize) in loc
          let mut lh = alloc<u64>(1usize) in loc
          bench_query_chunk(
            ci, n_keys, n_exact, n_pfx, n_fuzzy, root_id, raw_ids, dbuf,
            l0_off, l0_len, l1_off, l1_len, l2_off, l2_len, l3_off, l3_len,
            st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
            le, lp, lf, lh, 0usize
          )
          c_ex[wi] = le[0usize]
          c_pf[wi] = lp[0usize]
          c_fz[wi] = lf[0usize]
          c_hh[wi] = lh[0usize]
        }
      }
    }
    let t2: u64 = now_ns()

    let mut tot_ex: u64 = 0u64
    let mut tot_pf: u64 = 0u64
    let mut tot_fz: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET
    digest = fnv1a_u32(digest, fst_crc)
    for ci in 0usize..BENCH_N_CHUNKS {
      let slot: usize = if jobs <= 1usize { ci } else { (BENCH_N_CHUNKS - 1usize) - ci }
      tot_ex = tot_ex + c_ex[slot]
      tot_pf = tot_pf + c_pf[slot]
      tot_fz = tot_fz + c_fz[slot]
      digest = fnv1a_u64(digest, c_hh[slot])
    }

    let build_ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
    let query_ms: f64 = ((t2 - t1) as f64) / 1000000.0f64
    let total_ms: f64 = ((t2 - t0) as f64) / 1000000.0f64
    let ratio: f64 = if fst_bytes > 0u64 { (raw_bytes as f64) / (fst_bytes as f64) } else { 0.0f64 }

    stdout_esc(color, "[38;2;90;200;255m")
    stdout_str("phase_fst bench")
    stdout_esc(color, "[0m")
    stdout_str(" keys="); stdout_u64(n_keys as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" states="); stdout_u64(counts[0usize] as u64)
    stdout_str(" trie_states="); stdout_u64(counts[3usize] as u64)
    stdout_str(" trans="); stdout_u64(counts[1usize] as u64)
    stdout_str(" raw_bytes="); stdout_u64(raw_bytes)
    stdout_str(" fst_bytes="); stdout_u64(fst_bytes)
    stdout_str(" ratio="); stdout_f64_2(ratio)
    stdout_str("x exact_hits="); stdout_u64(tot_ex)
    stdout_str(" pfx_hits="); stdout_u64(tot_pf)
    stdout_str(" fuzzy_hits="); stdout_u64(tot_fz)
    stdout_str(" build_ms="); stdout_f64_2(build_ms)
    stdout_str(" query_ms="); stdout_f64_2(query_ms)
    stdout_str(" total_ms="); stdout_f64_2(total_ms)
    stdout_str(" crc32="); stdout_hex32(fst_crc)
    stdout_str(" digest="); stdout_hex64(digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 10. File CLI Commands (build, info, get, prefix, range, fuzzy) & Entrypoint
// ============================================================================

fn cmd_build(in_path: &[u8], in_len: usize, out_path: &[u8], out_len: usize, color: bool) -> i32 {
  region br {
    let mut fbuf = alloc<u8>(33554432usize) in br
    let mut flen = alloc<usize>(1usize) in br
    let rrc: i32 = read_file_bytes(in_path, in_len, fbuf, flen)
    if rrc != OK {
      stderr_str("phase_fst error: "); stderr_str(err_name(rrc)); stderr_str("\n")
      return 1i32
    }
    let st_cap: usize = 1048576usize
    let tr_cap: usize = 2097152usize
    let ht_cap: usize = 2097152usize
    let ht_mask: usize = ht_cap - 1usize

    let mut st_tr_start = alloc<u32>(st_cap) in br
    let mut st_tr_len = alloc<u32>(st_cap) in br
    let mut st_is_final = alloc<u8>(st_cap) in br
    let mut st_final_out = alloc<u64>(st_cap) in br
    let mut tr_label = alloc<u8>(tr_cap) in br
    let mut tr_target = alloc<u32>(tr_cap) in br
    let mut tr_out = alloc<u64>(tr_cap) in br
    let mut ht_slots = alloc<u32>(ht_cap) in br
    for i in 0usize..ht_cap { ht_slots[i] = NONE_U32 }
    let mut prev_key = alloc<u8>(MAX_KEY_LEN + 1usize) in br
    let mut prev_len_arr = alloc<usize>(1usize) in br
    let mut f_is_final = alloc<u8>(FRONTIER_SLOTS) in br
    let mut f_final_out = alloc<u64>(FRONTIER_SLOTS) in br
    let mut f_tr_len = alloc<usize>(FRONTIER_SLOTS) in br
    let mut f_tr_label = alloc<u8>(FRONTIER_TR_CAP) in br
    let mut f_tr_target = alloc<u32>(FRONTIER_TR_CAP) in br
    let mut f_tr_out = alloc<u64>(FRONTIER_TR_CAP) in br
    let mut counts = alloc<usize>(4usize) in br
    let mut root_arr = alloc<u32>(1usize) in br
    let mut vtmp = alloc<u64>(1usize) in br
    counts[0usize] = 0usize; counts[1usize] = 0usize; counts[2usize] = 0usize; counts[3usize] = 0usize
    prev_len_arr[0usize] = 0usize

    let total_len: usize = flen[0usize]
    let mut pos: usize = 0usize
    let mut ordinal: u64 = 0u64
    while pos < total_len {
      let line_start: usize = pos
      while pos < total_len && fbuf[pos] != 10u8 { pos = pos + 1usize }
      let mut line_end: usize = pos
      if pos < total_len && fbuf[pos] == 10u8 { pos = pos + 1usize }
      if line_end > line_start && fbuf[line_end - 1usize] == 13u8 { line_end = line_end - 1usize }
      // Find optional tab separator
      let mut tab_pos: usize = line_end
      for j in line_start..line_end {
        if fbuf[j] == 9u8 && tab_pos == line_end { tab_pos = j }
      }
      let klen: usize = tab_pos - line_start
      let mut val: u64 = ordinal
      if tab_pos < line_end {
        if !parse_u64_exact(fbuf, tab_pos + 1usize, line_end - (tab_pos + 1usize), vtmp) {
          stderr_str("phase_fst error: ERR_BAD_INPUT\n")
          return 1i32
        }
        val = vtmp[0usize]
      }
      let rc: i32 = fst_builder_insert(
        fbuf, line_start, klen, val, prev_key, prev_len_arr,
        f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
        st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
        ht_slots, ht_mask, counts
      )
      if rc != OK {
        stderr_str("phase_fst error: "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      ordinal = ordinal + 1u64
    }
    let rcf: i32 = fst_builder_finish(
      prev_len_arr[0usize], f_is_final, f_final_out, f_tr_len, f_tr_label, f_tr_target, f_tr_out,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
      ht_slots, ht_mask, counts, root_arr
    )
    if rcf != OK {
      stderr_str("phase_fst error: "); stderr_str(err_name(rcf)); stderr_str("\n")
      return 1i32
    }
    let mut bin_buf = alloc<u8>(16777216usize) in br
    let mut bin_len = alloc<usize>(1usize) in br
    let mut bin_crc = alloc<u32>(1usize) in br
    let rcs: i32 = fst_serialize(
      counts[0usize], counts[1usize], root_arr[0usize], counts[2usize] as u64,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
      bin_buf, bin_len, bin_crc
    )
    if rcs != OK {
      stderr_str("phase_fst error: "); stderr_str(err_name(rcs)); stderr_str("\n")
      return 1i32
    }
    let rcw: i32 = write_file_bytes(out_path, out_len, bin_buf, bin_len[0usize])
    if rcw != OK {
      stderr_str("phase_fst error: "); stderr_str(err_name(rcw)); stderr_str("\n")
      return 1i32
    }
    stdout_esc(color, "[38;2;80;220;140m")
    stdout_str("OK")
    stdout_esc(color, "[0m")
    stdout_str(" keys="); stdout_u64(counts[2usize] as u64)
    stdout_str(" states="); stdout_u64(counts[0usize] as u64)
    stdout_str(" trie_states="); stdout_u64(counts[3usize] as u64)
    stdout_str(" trans="); stdout_u64(counts[1usize] as u64)
    stdout_str(" bytes="); stdout_u64(bin_len[0usize] as u64)
    stdout_str(" crc32="); stdout_hex32(bin_crc[0usize])
    stdout_str("\n")
    0i32
  }
}

fn cmd_query_file(
  mode: u32, // 0=info, 1=get, 2=prefix, 3=range, 4=fuzzy
  fst_path: &[u8], fst_plen: usize,
  a1: &[u8], a1_len: usize,
  a2: &[u8], a2_len: usize,
  lo_incl: bool, hi_incl: bool,
  color: bool
) -> i32 {
  region qr {
    let mut fbuf = alloc<u8>(16777216usize) in qr
    let mut flen = alloc<usize>(1usize) in qr
    let rrc: i32 = read_file_bytes(fst_path, fst_plen, fbuf, flen)
    if rrc != OK {
      stderr_str("phase_fst error: "); stderr_str(err_name(rrc)); stderr_str("\n")
      return 1i32
    }
    let st_cap: usize = 1048576usize
    let tr_cap: usize = 2097152usize
    let mut st_tr_start = alloc<u32>(st_cap) in qr
    let mut st_tr_len = alloc<u32>(st_cap) in qr
    let mut st_is_final = alloc<u8>(st_cap) in qr
    let mut st_final_out = alloc<u64>(st_cap) in qr
    let mut tr_label = alloc<u8>(tr_cap) in qr
    let mut tr_target = alloc<u32>(tr_cap) in qr
    let mut tr_out = alloc<u64>(tr_cap) in qr
    let mut meta = alloc<u64>(5usize) in qr
    let drc: i32 = fst_deserialize(
      fbuf, flen[0usize], st_tr_start, st_tr_len, st_is_final, st_final_out,
      tr_label, tr_target, tr_out, meta
    )
    if drc != OK {
      stderr_str("phase_fst error: "); stderr_str(err_name(drc)); stderr_str("\n")
      return 1i32
    }
    let root_id: u32 = meta[2usize] as u32
    if mode == 0u32 {
      stdout_esc(color, "[38;2;90;200;255m")
      stdout_str("phase_fst info")
      stdout_esc(color, "[0m")
      stdout_str(" keys="); stdout_u64(meta[3usize])
      stdout_str(" states="); stdout_u64(meta[0usize])
      stdout_str(" trans="); stdout_u64(meta[1usize])
      stdout_str(" bytes="); stdout_u64(flen[0usize] as u64)
      stdout_str(" crc32="); stdout_hex32(meta[4usize] as u32)
      stdout_str("\n")
      return 0i32
    }
    if mode == 1u32 {
      let mut out_val = alloc<u64>(1usize) in qr
      let found: bool = fst_get(root_id, a1, 0usize, a1_len, st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, out_val)
      if found {
        stdout_esc(color, "[38;2;80;220;140m")
        stdout_str("FOUND")
        stdout_esc(color, "[0m")
        stdout_str(" value="); stdout_u64(out_val[0usize]); stdout_str("\n")
      } else {
        stdout_esc(color, "[38;2;255;180;80m")
        stdout_str("NOT_FOUND")
        stdout_esc(color, "[0m")
        stdout_str("\n")
      }
      return 0i32
    }
    let mut stats = alloc<u64>(3usize) in qr
    let mut stk_sid = alloc<u32>(FRONTIER_SLOTS) in qr
    let mut stk_dfa = alloc<u32>(FRONTIER_SLOTS) in qr
    let mut stk_idx = alloc<usize>(FRONTIER_SLOTS) in qr
    let mut stk_acc = alloc<u64>(FRONTIER_SLOTS) in qr
    let mut key_buf = alloc<u8>(MAX_KEY_LEN + 1usize) in qr

    if mode == 2u32 {
      fst_prefix_scan(root_id, a1, 0usize, a1_len, st_tr_start, st_tr_len, st_is_final, st_final_out,
        tr_label, tr_target, tr_out, stk_sid, stk_idx, stk_acc, key_buf, stats)
      stdout_esc(color, "[38;2;90;200;255m")
      stdout_str("prefix")
      stdout_esc(color, "[0m")
      stdout_str(" matches="); stdout_u64(stats[0usize])
      stdout_str(" sum="); stdout_u64(stats[1usize])
      stdout_str(" digest="); stdout_hex64(stats[2usize]); stdout_str("\n")
      return 0i32
    }
    if mode == 3u32 {
      fst_range_scan(root_id, a1, 0usize, a1_len, lo_incl, a2, 0usize, a2_len, hi_incl,
        st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out, stats)
      stdout_esc(color, "[38;2;90;200;255m")
      stdout_str("range")
      stdout_esc(color, "[0m")
      stdout_str(" matches="); stdout_u64(stats[0usize])
      stdout_str(" sum="); stdout_u64(stats[1usize])
      stdout_str(" digest="); stdout_hex64(stats[2usize]); stdout_str("\n")
      return 0i32
    }
    // mode == 4: fuzzy
    let dv: i64 = parse_u64_arg(a2, 0usize, a2_len)
    if dv < 0i64 || dv > 2i64 {
      stderr_str("phase_fst error: ERR_BAD_DIST\n")
      return 1i32
    }
    let mut dfa_match = alloc<u8>(LEV_MAX_STATES) in qr
    let mut dfa_def = alloc<u32>(LEV_MAX_STATES) in qr
    let mut dfa_n_sp = alloc<u8>(LEV_MAX_STATES) in qr
    let mut dfa_sp_lbl = alloc<u8>(LEV_MAX_STATES * 5usize) in qr
    let mut dfa_sp_nxt = alloc<u32>(LEV_MAX_STATES * 5usize) in qr
    let mut dfa_ht_k = alloc<u32>(LEV_HT_CAP) in qr
    let mut dfa_ht_v = alloc<u32>(LEV_HT_CAP) in qr
    let mut dfa_code = alloc<u32>(LEV_MAX_STATES) in qr
    let mut dfa_nst = alloc<usize>(1usize) in qr
    let crc: i32 = if 0usize + a1_len <= a1.len() {
      lev_compile_dfa(a1, 0usize, a1_len, dv as u32,
        dfa_match, dfa_def, dfa_n_sp, dfa_sp_lbl, dfa_sp_nxt, dfa_ht_k, dfa_ht_v, dfa_code, dfa_nst)
    } else { ERR_BAD_INPUT }
    if crc != OK {
      stderr_str("phase_fst error: "); stderr_str(err_name(crc)); stderr_str("\n")
      return 1i32
    }
    fst_fuzzy_dfa_search(root_id, dfa_match, dfa_def, dfa_n_sp, dfa_sp_lbl, dfa_sp_nxt,
      st_tr_start, st_tr_len, st_is_final, st_final_out, tr_label, tr_target, tr_out,
      stk_sid, stk_dfa, stk_idx, stk_acc, key_buf, stats)
    stdout_esc(color, "[38;2;90;200;255m")
    stdout_str("fuzzy")
    stdout_esc(color, "[0m")
    stdout_str(" dist="); stdout_u64(dv as u64)
    stdout_str(" dfa_states="); stdout_u64(dfa_nst[0usize] as u64)
    stdout_str(" matches="); stdout_u64(stats[0usize])
    stdout_str(" sum="); stdout_u64(stats[1usize])
    stdout_str(" digest="); stdout_hex64(stats[2usize]); stdout_str("\n")
    0i32
  }
}

fn print_usage(color: bool) -> () {
  stdout_esc(color, "[1m")
  stdout_str("phase_fst - Pure-Phase Minimal Acyclic FST & Levenshtein DFA Engine\n")
  stdout_esc(color, "[0m")
  stdout_str("Usage:\n")
  stdout_str("  phase_fst build <sorted.tsv> <out.fst> [--no-color]\n")
  stdout_str("  phase_fst info <file.fst> [--no-color]\n")
  stdout_str("  phase_fst get <file.fst> <key> [--no-color]\n")
  stdout_str("  phase_fst prefix <file.fst> <pfx> [--no-color]\n")
  stdout_str("  phase_fst range <file.fst> <lo> <hi> [--excl-lo] [--excl-hi] [--no-color]\n")
  stdout_str("  phase_fst fuzzy <file.fst> <query> <dist:0|1|2> [--no-color]\n")
  stdout_str("  phase_fst selftest [--no-color]\n")
  stdout_str("  phase_fst bench [--keys 500000] [--jobs 1|15] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut a1 = alloc<u8>(4096usize) in mr
    let mut a1_len: usize = 0usize
    let mut a2 = alloc<u8>(4096usize) in mr
    let mut a2_len: usize = 0usize
    let mut a3 = alloc<u8>(4096usize) in mr
    let mut a3_len: usize = 0usize
    let mut n_pos: usize = 0usize
    let mut n_keys: usize = 500000usize
    let mut jobs: usize = 1usize
    let mut lo_incl: bool = true
    let mut hi_incl: bool = true
    let mut want_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let ni: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if ni < 0i64 { 0usize } else { ni as usize }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--excl-lo") {
        lo_incl = false
      } else if arg_eq(tmp, n, "--excl-hi") {
        hi_incl = false
      } else if arg_eq(tmp, n, "--keys") {
        if ai + 1usize >= argc { stderr_str("phase_fst: --keys requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, 0usize, vn)
        if pv <= 0i64 { stderr_str("phase_fst: invalid --keys\n"); return 2i32 }
        n_keys = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_fst: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, 0usize, vn)
        if pv <= 0i64 { stderr_str("phase_fst: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_fst: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 64usize { stderr_str("phase_fst: unknown command\n"); return 2i32 }
        for i in 0usize..n { cmd[i] = tmp[i] }
        cmd_len = n
      } else if n_pos == 0usize {
        for i in 0usize..n { a1[i] = tmp[i] }
        a1_len = n; n_pos = 1usize
      } else if n_pos == 1usize {
        for i in 0usize..n { a2[i] = tmp[i] }
        a2_len = n; n_pos = 2usize
      } else if n_pos == 2usize {
        for i in 0usize..n { a3[i] = tmp[i] }
        a3_len = n; n_pos = 3usize
      } else {
        stderr_str("phase_fst: unexpected argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_usage(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "selftest") { return cmd_selftest(color) }
    if arg_eq(cmd, cmd_len, "bench") { return cmd_bench(n_keys, jobs, color) }
    if arg_eq(cmd, cmd_len, "build") {
      if n_pos != 2usize { stderr_str("phase_fst: build requires <in.tsv> <out.fst>\n"); return 2i32 }
      return cmd_build(a1, a1_len, a2, a2_len, color)
    }
    if arg_eq(cmd, cmd_len, "info") {
      if n_pos != 1usize { stderr_str("phase_fst: info requires <file.fst>\n"); return 2i32 }
      return cmd_query_file(0u32, a1, a1_len, a2, 0usize, a3, 0usize, true, true, color)
    }
    if arg_eq(cmd, cmd_len, "get") {
      if n_pos != 2usize { stderr_str("phase_fst: get requires <file.fst> <key>\n"); return 2i32 }
      return cmd_query_file(1u32, a1, a1_len, a2, a2_len, a3, 0usize, true, true, color)
    }
    if arg_eq(cmd, cmd_len, "prefix") {
      if n_pos != 2usize { stderr_str("phase_fst: prefix requires <file.fst> <pfx>\n"); return 2i32 }
      return cmd_query_file(2u32, a1, a1_len, a2, a2_len, a3, 0usize, true, true, color)
    }
    if arg_eq(cmd, cmd_len, "range") {
      if n_pos != 3usize { stderr_str("phase_fst: range requires <file.fst> <lo> <hi>\n"); return 2i32 }
      return cmd_query_file(3u32, a1, a1_len, a2, a2_len, a3, a3_len, lo_incl, hi_incl, color)
    }
    if arg_eq(cmd, cmd_len, "fuzzy") {
      if n_pos != 3usize { stderr_str("phase_fst: fuzzy requires <file.fst> <query> <dist>\n"); return 2i32 }
      return cmd_query_file(4u32, a1, a1_len, a2, a2_len, a3, a3_len, true, true, color)
    }
    stderr_str("phase_fst: unknown command\n")
    return 2i32
  }
}
