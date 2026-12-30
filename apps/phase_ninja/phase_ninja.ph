// phase_ninja.ph
// Pure-Phase, zero-unsafe Ninja build-file parser, GCC/Clang .d depfile
// scanner, deterministic incremental DAG planner with 3-color DFS cycle
// detection & restat pruning, and pool-aware critical-path parallel scheduler.
//
// Zero unsafe, zero external libraries, pure ASCII source.

use std::env::{env_get_bytes};
use std::fs::{open_ro, stat_fields, fstat_fields, read_fd_range, close_fd};
// Zero extern "C", zero unsafe: pure safe Phase runtime builtins + std::env.

// ============================================================================
// Constants & Error Codes
// ============================================================================

const OK: i32 = 0i32
const ERR_SYNTAX: i32 = 1i32
const ERR_UNKNOWN_RULE: i32 = 2i32
const ERR_DUP_OUTPUT: i32 = 3i32
const ERR_CYCLE: i32 = 4i32
const ERR_MISSING_INPUT: i32 = 5i32
const ERR_INCLUDE_CYCLE: i32 = 6i32
const ERR_BAD_POOL: i32 = 7i32
const ERR_NUL_BYTE: i32 = 8i32
const ERR_IO: i32 = 9i32
const ERR_CAPACITY: i32 = 10i32
const ERR_UNKNOWN_TARGET: i32 = 11i32
const ERR_UNKNOWN_POOL: i32 = 12i32
const ERR_DUP_RULE: i32 = 13i32
const ERR_DUP_POOL: i32 = 14i32

// Arena capacity indices in caps[0..12]
const CAP_STR: usize = 0usize
const CAP_NODES: usize = 1usize
const CAP_HT: usize = 2usize
const CAP_EDGES: usize = 3usize
const CAP_OUTS: usize = 4usize
const CAP_INS: usize = 5usize
const CAP_DINS: usize = 6usize
const CAP_RULES: usize = 7usize
const CAP_POOLS: usize = 8usize
const CAP_VARS: usize = 9usize
const CAP_SCOPES: usize = 10usize
const CAP_ADJ: usize = 11usize

// Arena metadata indices in meta[0..20]
const M_STR_USED: usize = 0usize
const M_N_NODES: usize = 1usize
const M_N_EDGES: usize = 2usize
const M_N_OUTS: usize = 3usize
const M_N_INS: usize = 4usize
const M_N_DINS: usize = 5usize
const M_N_RULES: usize = 6usize
const M_N_POOLS: usize = 7usize
const M_N_VARS: usize = 8usize
const M_N_SCOPES: usize = 9usize
const M_N_DEFAULTS: usize = 10usize
const M_N_ADJ: usize = 11usize
const M_DIRTY_EDGES: usize = 12usize
const M_RESTAT_PRUNED: usize = 13usize
const M_CP_MAX: usize = 14usize
const M_MAKESPAN: usize = 15usize
const M_FIFO_MAKESPAN: usize = 16usize
const M_DEP_RULES: usize = 17usize
const M_DEP_DEPS: usize = 18usize
const M_ERR_CODE: usize = 19usize

// Node flag bits
const NF_CHANGED: u8 = 1u8
const NF_RESTAT_SAME: u8 = 2u8
const NF_DEFAULT: u8 = 4u8
const NF_EXISTS: u8 = 8u8

// Virtual file table caps (used in selftest & include stack)
const MAX_VFILES: usize = 16usize
const MAX_INC_DEPTH: usize = 32usize
const MAX_FILE_BYTES: usize = 16777216usize

// ============================================================================
// Section 1: Low-Level I/O, ANSI Color (NO_COLOR), Hash & Buffer Helpers
// ============================================================================

fn fnv1a_init() -> u64 {
  14695981039346656037u64
}

fn fnv1a_u64(h: u64, v: u64) -> u64 {
  let p: u64 = 1099511628211u64
  let r0: u64 = wrapping_mul(h ^ (v & 255u64), p)
  let r1: u64 = wrapping_mul(r0 ^ ((v >> 8u64) & 255u64), p)
  let r2: u64 = wrapping_mul(r1 ^ ((v >> 16u64) & 255u64), p)
  let r3: u64 = wrapping_mul(r2 ^ ((v >> 24u64) & 255u64), p)
  let r4: u64 = wrapping_mul(r3 ^ ((v >> 32u64) & 255u64), p)
  let r5: u64 = wrapping_mul(r4 ^ ((v >> 40u64) & 255u64), p)
  let r6: u64 = wrapping_mul(r5 ^ ((v >> 48u64) & 255u64), p)
  wrapping_mul(r6 ^ ((v >> 56u64) & 255u64), p)
}

fn fnv1a_mix_u8(h: u64, c: u8) -> u64 {
  wrapping_mul(h ^ (c as u64), 1099511628211u64)
}

fn fnv1a_mix_nodes(
  h0: u64, sep: u8, str_buf: &[u8], node_off: &[u32], node_len: &[u32],
  edge_items: &[i32], start: usize, cnt: usize
) -> u64 {
  let mut h: u64 = h0
  for k in 0usize..cnt {
    if k > 0usize { h = wrapping_mul(h ^ (sep as u64), 1099511628211u64) }
    let nid: usize = edge_items[start + k] as usize
    h = fnv1a_mix_slice(h, str_buf, node_off[nid] as usize, node_len[nid] as usize)
  }
  h
}

fn slice_has_byte(buf: &[u8], start: usize, len: usize, target: u8) -> bool {
  for i in 0usize..len {
    if buf[start + i] == target { return true }
  }
  false
}

// Fast internal 4-byte word hash for node_ht (does not affect canonical FNV-1a output digests).
fn ht_hash_slice(buf: &[u8], start: usize, len: usize) -> u64 {
  let s: &[u8] = &buf[start..(start + len)]
  let mut h: u64 = wrapping_mul(len as u64, 11400714819323198485u64)
  let mut i: usize = 0usize
  while i + 4usize <= len {
    let w: u64 = (s[i] as u64) | ((s[i + 1usize] as u64) << 8u64) | ((s[i + 2usize] as u64) << 16u64) | ((s[i + 3usize] as u64) << 24u64)
    h = wrapping_mul(h ^ w, 11400714819323198485u64)
    i = i + 4usize
  }
  while i < len {
    h = wrapping_mul(h ^ (s[i] as u64), 1099511628211u64)
    i = i + 1usize
  }
  h ^ (h >> 32u64)
}

fn fnv1a_slice(buf: &[u8], start: usize, len: usize) -> u64 {
  fnv1a_mix_slice(14695981039346656037u64, buf, start, len)
}

fn fnv1a_mix_slice(h0: u64, buf: &[u8], start: usize, len: usize) -> u64 {
  let mut h: u64 = h0
  for i in 0usize..len {
    h = wrapping_mul(h ^ (buf[start + i] as u64), 1099511628211u64)
  }
  h
}

fn write_err_str(s: str) -> i32 {
  let n: usize = s.len()
  if n > 0usize {
    region er {
      let mut b = alloc<u8>(n) in er
      for i in 0usize..n { b[i] = str_byte(s, i) }
      let _w: i64 = write_stderr_bytes(&b[0usize..n])
      stderr_flush()
    }
  }
  0i32
}

fn write_err_slice(buf: &[u8], start: usize, len: usize) -> i32 {
  if len > 0usize {
    let _w: i64 = write_stderr_bytes(&buf[start..(start + len)])
    stderr_flush()
  }
  0i32
}

fn write_out_str(s: str) -> i32 {
  let n: usize = s.len()
  if n > 0usize {
    region or {
      let mut b = alloc<u8>(n) in or
      for i in 0usize..n { b[i] = str_byte(s, i) }
      let _w: i64 = write_stdout_bytes(&b[0usize..n])
    }
  }
  0i32
}

fn write_out_i64(v: i64) -> i32 {
  region nr {
    let mut b = alloc<u8>(32usize) in nr
    let mut pos: usize = 0usize
    let mut u: u64 = 0u64
    if v < 0i64 {
      b[0usize] = 45u8
      pos = 1usize
      u = (0i64 - v) as u64
    } else {
      u = v as u64
    }
    let mut rev = alloc<u8>(32usize) in nr
    let mut rlen: usize = 0usize
    if u == 0u64 {
      rev[0usize] = 48u8
      rlen = 1usize
    } else {
      while u > 0u64 {
        rev[rlen] = (48u64 + (u % 10u64)) as u8
        u = u / 10u64
        rlen = rlen + 1usize
      }
    }
    for i in 0usize..rlen { b[pos + i] = rev[rlen - 1usize - i] }
    let _w: i64 = write_stdout_bytes(&b[0usize..(pos + rlen)])
  }
  0i32
}

fn write_out_hex64(v: u64) -> i32 {
  region hr {
    let mut b = alloc<u8>(16usize) in hr
    for i in 0usize..16usize {
      let shift: u64 = ((15usize - i) * 4usize) as u64
      let nib: u32 = ((v >> shift) & 15u64) as u32
      b[i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
  0i32
}

fn write_out_f64_2(v: f64) -> i32 {
  let mut x: f64 = v
  let mut neg: bool = false
  if x < 0.0 { neg = true; x = 0.0 - x }
  let scaled: u64 = floor(x * 100.0 + 0.5) as u64
  if neg && scaled > 0u64 { let _m = write_out_str("-") }
  let whole: u64 = scaled / 100u64
  let frac: u64 = scaled % 100u64
  let _w0 = write_out_i64(whole as i64)
  region fr {
    let mut b = alloc<u8>(3usize) in fr
    b[0usize] = 46u8
    b[1usize] = (48u64 + (frac / 10u64)) as u8
    b[2usize] = (48u64 + (frac % 10u64)) as u8
    let _w1: i64 = write_stdout_bytes(&b[0usize..3usize])
  }
  0i32
}

fn has_no_color_env() -> bool {
  region er {
    let mut v = alloc<u8>(64usize) in er
    return env_get_bytes("NO_COLOR", v) > 0i64
  }
}

fn emit_ansi(use_color: bool, code: str) -> i32 {
  if !use_color { return 0i32 }
  region ar {
    let n: usize = code.len()
    let mut b = alloc<u8>(n + 1usize) in ar
    b[0usize] = 27u8
    for i in 0usize..n { b[i + 1usize] = str_byte(code, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..(n + 1usize)])
  }
  0i32
}

fn buf_eq_str(buf: &[u8], len: usize, s: str) -> bool {
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(s, i) { return false }
  }
  true
}

fn slice_eq_str(buf: &[u8], start: usize, len: usize, s: str) -> bool {
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[start + i] != str_byte(s, i) { return false }
  }
  true
}

fn slice_eq(a: &[u8], a0: usize, alen: usize, b: &[u8], b0: usize, blen: usize) -> bool {
  if alen != blen { return false }
  if alen == 0usize { return true }
  if a0 > a.len() || alen > a.len() - a0 || b0 > b.len() || alen > b.len() - b0 { return false }
  let a_last: usize = a0 + alen - 1usize
  let b_last: usize = b0 + alen - 1usize
  if a[a0] != b[b0] { return false }
  if a[a_last] != b[b_last] { return false }
  let mut i: usize = 1usize
  let lim: usize = alen - 1usize
  while i < lim {
    let ai: usize = a0 + i
    let bi: usize = b0 + i
    if a[ai] != b[bi] { return false }
    i = i + 1usize
  }
  true
}

fn parse_i64_slice(buf: &[u8], start: usize, len: usize, out_val: &mut [i64]) -> bool {
  if len == 0usize { return false }
  let mut neg: bool = false
  let mut i: usize = 0usize
  if buf[start] == 45u8 {
    neg = true
    i = 1usize
    if len == 1usize { return false }
  }
  let mut acc: i64 = 0i64
  while i < len {
    let c: u8 = buf[start + i]
    if c < 48u8 || c > 57u8 { return false }
    if acc > 900000000000000000i64 { return false }
    acc = acc * 10i64 + ((c - 48u8) as i64)
    i = i + 1usize
  }
  out_val[0usize] = if neg { 0i64 - acc } else { acc }
  true
}

fn is_ident_char(c: u8) -> bool {
  (c >= 97u8 && c <= 122u8) || (c >= 65u8 && c <= 90u8) || (c >= 48u8 && c <= 57u8) || c == 95u8 || c == 45u8
}

fn is_brace_ident_char(c: u8) -> bool {
  is_ident_char(c) || c == 46u8
}

fn read_all_file(path_z: &[u8], out_buf: &mut [u8], max_cap: usize, out_len: &mut [usize]) -> i32 {
  let mut plen: usize = 0usize
  while plen < path_z.len() && path_z[plen] != 0u8 { plen = plen + 1usize }
  if plen == 0usize { return ERR_IO }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let sz_u: u64 = st_f[4usize]
  if sz_u > (max_cap as u64) || sz_u > (out_buf.len() as u64) {
    let _c: i32 = close_fd(fd)
    return ERR_CAPACITY
  }
  let total: usize = sz_u as usize
  let mut got: usize = 0usize
  while got < total {
    let rem: usize = total - got
    let n: i64 = read_fd_range(fd, &mut out_buf[got..total], rem)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  for i in 0usize..total {
    if out_buf[i] == 0u8 { return ERR_NUL_BYTE }
  }
  out_len[0usize] = total
  OK
}

fn file_exists_fs(path_buf: &[u8], start: usize, len: usize) -> bool {
  if len == 0usize || len >= 1023usize { return false }
  region fr {
    let mut pz = alloc<u8>(len + 1usize) in fr
    for i in 0usize..len { pz[i] = path_buf[start + i] }
    let mut st_f: [u64; 8] = [0u64; 8]
    stat_fields(&pz[0usize..len], &mut st_f) == 0i32
  }
}

fn append_bytes(dst: &mut [u8], dst_cap: usize, pos: &mut [usize], src: &[u8], s0: usize, slen: usize) -> bool {
  let p: usize = pos[0usize]
  if p + slen > dst_cap { return false }
  for i in 0usize..slen { dst[p + i] = src[s0 + i] }
  pos[0usize] = p + slen
  true
}

fn append_str(dst: &mut [u8], dst_cap: usize, pos: &mut [usize], s: str) -> bool {
  let slen: usize = s.len()
  let p: usize = pos[0usize]
  if p + slen > dst_cap { return false }
  for i in 0usize..slen { dst[p + i] = str_byte(s, i) }
  pos[0usize] = p + slen
  true
}

fn append_u64_dec(dst: &mut [u8], dst_cap: usize, pos: &mut [usize], v: u64) -> bool {
  let mut tmp: [u8; 24] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let mut n: usize = 0usize
  let mut x: u64 = v
  if x == 0u64 {
    tmp[0usize] = 48u8
    n = 1usize
  } else {
    while x > 0u64 {
      tmp[n] = (48u64 + (x % 10u64)) as u8
      x = x / 10u64
      n = n + 1usize
    }
  }
  let p: usize = pos[0usize]
  if p + n > dst_cap { return false }
  for i in 0usize..n { dst[p + i] = tmp[n - 1usize - i] }
  pos[0usize] = p + n
  true
}

// ============================================================================
// Section 2: Arena Initialization, Interning & Variable Scoping
// ============================================================================

fn eq2(b: &[u8], o: usize, l: usize, c0: u8, c1: u8) -> bool {
  if l != 2usize || o >= b.len() || o + 1usize >= b.len() { return false }
  b[o] == c0 && b[o + 1usize] == c1
}
fn eq3(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8) -> bool {
  if l != 3usize || o + 2usize >= b.len() { return false }
  b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2
}
fn eq4(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8) -> bool {
  if l != 4usize || o + 3usize >= b.len() { return false }
  b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2 && b[o + 3usize] == c3
}
fn eq5(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8, c4: u8) -> bool {
  if l != 5usize || o + 4usize >= b.len() { return false }
  b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2 && b[o + 3usize] == c3 && b[o + 4usize] == c4
}
fn eq6(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8, c4: u8, c5: u8) -> bool {
  if l != 6usize || o + 5usize >= b.len() { return false }
  b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2 && b[o + 3usize] == c3 && b[o + 4usize] == c4 && b[o + 5usize] == c5
}
fn eq7(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8, c4: u8, c5: u8, c6: u8) -> bool {
  if l != 7usize || o + 6usize >= b.len() { return false }
  b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2 && b[o + 3usize] == c3 && b[o + 4usize] == c4 && b[o + 5usize] == c5 && b[o + 6usize] == c6
}
fn eq8(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8, c4: u8, c5: u8, c6: u8, c7: u8) -> bool {
  if l != 8usize || o + 7usize >= b.len() { return false }
  b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2 && b[o + 3usize] == c3 && b[o + 4usize] == c4 && b[o + 5usize] == c5 && b[o + 6usize] == c6 && b[o + 7usize] == c7
}
fn append_byte(dst: &mut [u8], dst_cap: usize, pos: &mut [usize], c: u8) -> bool {
  let p: usize = pos[0usize]
  if p >= dst_cap { return false }
  dst[p] = c
  pos[0usize] = p + 1usize
  true
}

fn str_intern(
  str_buf: &mut [u8], cap_str: usize, meta: &mut [usize],
  src: &[u8], s0: usize, slen: usize, out_off: &mut [u32]
) -> bool {
  let used: usize = meta[M_STR_USED]
  if used + slen > cap_str { return false }
  for i in 0usize..slen { str_buf[used + i] = src[s0 + i] }
  out_off[0usize] = used as u32
  meta[M_STR_USED] = used + slen
  true
}

fn str_intern_lit(
  str_buf: &mut [u8], cap_str: usize, meta: &mut [usize],
  s: str, out_off: &mut [u32]
) -> bool {
  let slen: usize = s.len()
  let used: usize = meta[M_STR_USED]
  if used + slen > cap_str { return false }
  for i in 0usize..slen { str_buf[used + i] = str_byte(s, i) }
  out_off[0usize] = used as u32
  meta[M_STR_USED] = used + slen
  true
}

fn init_graph(
  caps: &[usize], meta: &mut [usize], str_buf: &mut [u8],
  node_ht: &mut [i32],
  pool_off: &mut [u32], pool_len: &mut [u32], pool_depth: &mut [i32],
  rule_name_off: &mut [u32], rule_name_len: &mut [u32], rule_scope: &mut [i32],
  rule_cmd_off: &mut [u32], rule_cmd_len: &mut [u32],
  rule_depf_off: &mut [u32], rule_depf_len: &mut [u32],
  rule_desc_off: &mut [u32], rule_desc_len: &mut [u32],
  rule_pool_off: &mut [u32], rule_pool_len: &mut [u32],
  rule_rsp_off: &mut [u32], rule_rsp_len: &mut [u32],
  rule_restat_off: &mut [u32], rule_restat_len: &mut [u32],
  rule_cost: &mut [i32],
  scope_parent: &mut [i32], scope_var_head: &mut [i32]
) -> i32 {
  for i in 0usize..20usize { meta[i] = 0usize }
  let ht_sz: usize = caps[CAP_HT]
  for i in 0usize..ht_sz { node_ht[i] = -1i32 }

  // Scope 0: root
  scope_parent[0usize] = -1i32
  scope_var_head[0usize] = -1i32
  meta[M_N_SCOPES] = 1usize

  // Pool 0: default (unpooled, depth 0 = unlimited)
  pool_off[0usize] = 0u32
  pool_len[0usize] = 0u32
  pool_depth[0usize] = 0i32

  // Pool 1: built-in console (depth 1)
  let used0: usize = meta[M_STR_USED]
  if used0 + 12usize > caps[CAP_STR] { return ERR_CAPACITY }
  // "console"
  str_buf[used0] = 99u8; str_buf[used0 + 1usize] = 111u8; str_buf[used0 + 2usize] = 110u8
  str_buf[used0 + 3usize] = 115u8; str_buf[used0 + 4usize] = 111u8; str_buf[used0 + 5usize] = 108u8; str_buf[used0 + 6usize] = 101u8
  pool_off[1usize] = used0 as u32
  pool_len[1usize] = 7u32
  pool_depth[1usize] = 1i32
  meta[M_N_POOLS] = 2usize

  // Rule 0: built-in phony
  let used1: usize = used0 + 7usize
  str_buf[used1] = 112u8; str_buf[used1 + 1usize] = 104u8; str_buf[used1 + 2usize] = 111u8
  str_buf[used1 + 3usize] = 110u8; str_buf[used1 + 4usize] = 121u8
  meta[M_STR_USED] = used1 + 5usize
  rule_name_off[0usize] = used1 as u32
  rule_name_len[0usize] = 5u32
  rule_scope[0usize] = 0i32
  rule_cmd_off[0usize] = 0u32; rule_cmd_len[0usize] = 0u32
  rule_depf_off[0usize] = 0u32; rule_depf_len[0usize] = 0u32
  rule_desc_off[0usize] = 0u32; rule_desc_len[0usize] = 0u32
  rule_pool_off[0usize] = 0u32; rule_pool_len[0usize] = 0u32
  rule_rsp_off[0usize] = 0u32; rule_rsp_len[0usize] = 0u32
  rule_restat_off[0usize] = 0u32; rule_restat_len[0usize] = 0u32
  rule_cost[0usize] = 0i32
  meta[M_N_RULES] = 1usize
  OK
}

fn intern_node(
  caps: &[usize], meta: &mut [usize], str_buf: &mut [u8],
  node_ht: &mut [i32], node_off: &mut [u32], node_len: &mut [u32],
  node_prod: &mut [i32], node_flags: &mut [u8],
  src: &[u8], s0: usize, slen: usize
) -> i32 {
  let ht_cap: usize = caps[CAP_HT]
  let mask: usize = ht_cap - 1usize
  let h: u64 = ht_hash_slice(src, s0, slen)
  let mut slot: usize = (h as usize) & mask
  let mut steps: usize = 0usize
  while steps < ht_cap {
    let idx: i32 = node_ht[slot]
    if idx < 0i32 {
      let nid: usize = meta[M_N_NODES]
      if nid >= caps[CAP_NODES] { return -1i32 }
      let used: usize = meta[M_STR_USED]
      if used + slen > caps[CAP_STR] { return -1i32 }
      for i in 0usize..slen { str_buf[used + i] = src[s0 + i] }
      meta[M_STR_USED] = used + slen
      node_off[nid] = used as u32
      node_len[nid] = slen as u32
      node_prod[nid] = -1i32
      node_flags[nid] = 0u8
      node_ht[slot] = nid as i32
      meta[M_N_NODES] = nid + 1usize
      return nid as i32
    }
    let u: usize = idx as usize
    if (node_len[u] as usize) == slen {
      let no: usize = node_off[u] as usize
      if slen == 0usize || (str_buf[no] == src[s0] && str_buf[no + slen - 1usize] == src[s0 + slen - 1usize] && slice_eq(str_buf, no, slen, src, s0, slen)) {
        return idx
      }
    }
    slot = (slot + 1usize) & mask
    steps = steps + 1usize
  }
  -1i32
}

fn find_node(
  caps: &[usize], str_buf: &[u8],
  node_ht: &[i32], node_off: &[u32], node_len: &[u32],
  src: &[u8], s0: usize, slen: usize
) -> i32 {
  let ht_cap: usize = caps[CAP_HT]
  let mask: usize = ht_cap - 1usize
  let h: u64 = ht_hash_slice(src, s0, slen)
  let mut slot: usize = (h as usize) & mask
  let mut steps: usize = 0usize
  while steps < ht_cap {
    let idx: i32 = node_ht[slot]
    if idx < 0i32 { return -1i32 }
    let u: usize = idx as usize
    if (node_len[u] as usize) == slen {
      let no: usize = node_off[u] as usize
      if slen == 0usize || (str_buf[no] == src[s0] && str_buf[no + slen - 1usize] == src[s0 + slen - 1usize] && slice_eq(str_buf, no, slen, src, s0, slen)) {
        return idx
      }
    }
    slot = (slot + 1usize) & mask
    steps = steps + 1usize
  }
  -1i32
}

fn find_pool(
  meta: &[usize], str_buf: &[u8],
  pool_off: &[u32], pool_len: &[u32],
  src: &[u8], s0: usize, slen: usize
) -> i32 {
  if slen == 0usize { return 0i32 }
  let np: usize = meta[M_N_POOLS]
  for i in 1usize..np {
    if (pool_len[i] as usize) == slen && slice_eq(str_buf, pool_off[i] as usize, slen, src, s0, slen) {
      return i as i32
    }
  }
  -1i32
}

fn find_rule_in_scope(
  meta: &[usize], str_buf: &[u8],
  rule_name_off: &[u32], rule_name_len: &[u32], rule_scope: &[i32],
  scope_parent: &[i32], cur_scope: i32,
  src: &[u8], s0: usize, slen: usize
) -> i32 {
  let nr: usize = meta[M_N_RULES]
  let mut sc: i32 = cur_scope
  while sc >= 0i32 {
    let mut i: usize = nr
    while i > 0usize {
      i = i - 1usize
      if rule_scope[i] == sc && (rule_name_len[i] as usize) == slen {
        if slice_eq(str_buf, rule_name_off[i] as usize, slen, src, s0, slen) {
          return i as i32
        }
      }
    }
    sc = scope_parent[sc as usize]
  }
  -1i32
}

fn set_var(
  caps: &[usize], meta: &mut [usize], str_buf: &mut [u8],
  scope_var_head: &mut [i32],
  var_name_off: &mut [u32], var_name_len: &mut [u32],
  var_val_off: &mut [u32], var_val_len: &mut [u32],
  var_hash: &mut [u64], var_prev: &mut [i32],
  scope_id: i32,
  name_src: &[u8], n0: usize, nlen: usize,
  val_src: &[u8], v0: usize, vlen: usize
) -> i32 {
  let h: u64 = ht_hash_slice(name_src, n0, nlen)
  // Check if variable already exists in this exact scope -> shadow in place
  let mut cur: i32 = scope_var_head[scope_id as usize]
  while cur >= 0i32 {
    let u: usize = cur as usize
    if var_hash[u] == h && (var_name_len[u] as usize) == nlen {
      if slice_eq(str_buf, var_name_off[u] as usize, nlen, name_src, n0, nlen) {
        let used: usize = meta[M_STR_USED]
        if used + vlen > caps[CAP_STR] { return ERR_CAPACITY }
        for i in 0usize..vlen { str_buf[used + i] = val_src[v0 + i] }
        meta[M_STR_USED] = used + vlen
        var_val_off[u] = used as u32
        var_val_len[u] = vlen as u32
        return OK
      }
    }
    cur = var_prev[u]
  }
  let vid: usize = meta[M_N_VARS]
  if vid >= caps[CAP_VARS] { return ERR_CAPACITY }
  let used: usize = meta[M_STR_USED]
  if used + nlen + vlen > caps[CAP_STR] { return ERR_CAPACITY }
  for i in 0usize..nlen { str_buf[used + i] = name_src[n0 + i] }
  let voff: usize = used + nlen
  for i in 0usize..vlen { str_buf[voff + i] = val_src[v0 + i] }
  meta[M_STR_USED] = voff + vlen
  var_name_off[vid] = used as u32
  var_name_len[vid] = nlen as u32
  var_val_off[vid] = voff as u32
  var_val_len[vid] = vlen as u32
  var_hash[vid] = h
  var_prev[vid] = scope_var_head[scope_id as usize]
  scope_var_head[scope_id as usize] = vid as i32
  meta[M_N_VARS] = vid + 1usize
  OK
}

// 1-slot MRU variable cache: vc = [scope_id+1 (0=empty), name_off, name_len, val_off, val_len]
fn lookup_var_cached(
  str_buf: &[u8], scope_parent: &[i32], scope_var_head: &[i32],
  var_name_off: &[u32], var_name_len: &[u32],
  var_val_off: &[u32], var_val_len: &[u32],
  var_hash: &[u64], var_prev: &[i32],
  scope_id: i32,
  name_src: &[u8], n0: usize, nlen: usize,
  vc: &mut [usize],
  out_off: &mut [usize], out_len: &mut [usize]
) -> bool {
  let want_tag: usize = (scope_id + 1i32) as usize
  if vc[0usize] == want_tag && vc[2usize] == nlen {
    let co: usize = vc[1usize]
    if nlen == 0usize || (str_buf[co] == name_src[n0] && slice_eq(str_buf, co, nlen, name_src, n0, nlen)) {
      out_off[0usize] = vc[3usize]
      out_len[0usize] = vc[4usize]
      return true
    }
  }
  let h: u64 = ht_hash_slice(name_src, n0, nlen)
  let mut sc: i32 = scope_id
  while sc >= 0i32 {
    let mut cur: i32 = scope_var_head[sc as usize]
    while cur >= 0i32 {
      let u: usize = cur as usize
      if var_hash[u] == h && (var_name_len[u] as usize) == nlen {
        let no: usize = var_name_off[u] as usize
        if slice_eq(str_buf, no, nlen, name_src, n0, nlen) {
          let vo: usize = var_val_off[u] as usize
          let vl: usize = var_val_len[u] as usize
          vc[0usize] = want_tag
          vc[1usize] = no
          vc[2usize] = nlen
          vc[3usize] = vo
          vc[4usize] = vl
          out_off[0usize] = vo
          out_len[0usize] = vl
          return true
        }
      }
      cur = var_prev[u]
    }
    sc = scope_parent[sc as usize]
  }
  false
}

fn lookup_var(
  str_buf: &[u8], scope_parent: &[i32], scope_var_head: &[i32],
  var_name_off: &[u32], var_name_len: &[u32],
  var_val_off: &[u32], var_val_len: &[u32],
  var_hash: &[u64], var_prev: &[i32],
  scope_id: i32,
  name_src: &[u8], n0: usize, nlen: usize,
  out_off: &mut [usize], out_len: &mut [usize]
) -> bool {
  let mut vc: [usize; 5] = [0usize, 0usize, 0usize, 0usize, 0usize]
  lookup_var_cached(str_buf, scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev, scope_id, name_src, n0, nlen, &mut vc, out_off, out_len)
}

// Expand Ninja $var / ${var} / $$ / $: / $  with optional build-edge override
// scope (bvar_*) and built-in $in / $out / $in_newline / $out_newline.
fn expand_ninja_str(
  src: &[u8], s0: usize, slen: usize,
  str_buf: &[u8], scope_parent: &[i32], scope_var_head: &[i32],
  var_name_off: &[u32], var_name_len: &[u32],
  var_val_off: &[u32], var_val_len: &[u32],
  var_hash: &[u64], var_prev: &[i32],
  scope_id: i32,
  bvar_cnt: usize, bvar_noff: &[usize], bvar_nlen: &[usize], bvar_voff: &[usize], bvar_vlen: &[usize],
  bvar_buf: &[u8],
  in_str: &[u8], in_len: usize,
  out_str: &[u8], out_len: usize,
  in_nl_str: &[u8], in_nl_len: usize,
  out_nl_str: &[u8], out_nl_len: usize,
  allow_builtins: bool,
  dst: &mut [u8], dst_cap: usize, out_dlen: &mut [usize]
) -> i32 {
  let mut dpos: usize = 0usize
  let mut i: usize = 0usize
  let mut voff: [usize; 1] = [0usize]
  let mut vlen: [usize; 1] = [0usize]
  while i < slen {
    let c: u8 = src[s0 + i]
    if c != 36u8 {
      if dpos >= dst_cap { return ERR_CAPACITY }
      dst[dpos] = c
      dpos = dpos + 1usize
      i = i + 1usize
      continue
    }
    // Found '$'
    if i + 1usize >= slen { return ERR_SYNTAX }
    let nx: u8 = src[s0 + i + 1usize]
    if nx == 36u8 || nx == 58u8 || nx == 32u8 {
      // $$, $:, $ 
      if dpos >= dst_cap { return ERR_CAPACITY }
      dst[dpos] = nx
      dpos = dpos + 1usize
      i = i + 2usize
      continue
    }
    if nx == 10u8 || nx == 13u8 {
      // Line continuation $\n or $\r\n
      i = i + 2usize
      if nx == 13u8 && i < slen && src[s0 + i] == 10u8 { i = i + 1usize }
      while i < slen && src[s0 + i] == 32u8 { i = i + 1usize }
      continue
    }
    let mut vn0: usize = 0usize
    let mut vnlen: usize = 0usize
    if nx == 123u8 {
      // ${var}
      let start_v: usize = i + 2usize
      let mut j: usize = start_v
      while j < slen && is_brace_ident_char(src[s0 + j]) { j = j + 1usize }
      if j >= slen || src[s0 + j] != 125u8 || j == start_v { return ERR_SYNTAX }
      vn0 = s0 + start_v
      vnlen = j - start_v
      i = j + 1usize
    } else if is_ident_char(nx) {
      let start_v: usize = i + 1usize
      let mut j: usize = start_v
      while j < slen && is_ident_char(src[s0 + j]) { j = j + 1usize }
      vn0 = s0 + start_v
      vnlen = j - start_v
      i = j
    } else {
      return ERR_SYNTAX
    }

    // 1. Check built-in $in / $out / $in_newline / $out_newline
    let mut resolved: bool = false
    if allow_builtins {
      if eq2(src, vn0, vnlen, 105u8, 110u8) {
        if dpos + in_len > dst_cap { return ERR_CAPACITY }
        for k in 0usize..in_len { dst[dpos + k] = in_str[k] }
        dpos = dpos + in_len
        resolved = true
      } else if eq3(src, vn0, vnlen, 111u8, 117u8, 116u8) {
        if dpos + out_len > dst_cap { return ERR_CAPACITY }
        for k in 0usize..out_len { dst[dpos + k] = out_str[k] }
        dpos = dpos + out_len
        resolved = true
      } else if vnlen == 10usize && src[vn0] == 105u8 && src[vn0 + 1usize] == 110u8 && src[vn0 + 2usize] == 95u8 && eq7(src, vn0 + 3usize, 7usize, 110u8, 101u8, 119u8, 108u8, 105u8, 110u8, 101u8) {
        if dpos + in_nl_len > dst_cap { return ERR_CAPACITY }
        for k in 0usize..in_nl_len { dst[dpos + k] = in_nl_str[k] }
        dpos = dpos + in_nl_len
        resolved = true
      } else if vnlen == 11usize && eq3(src, vn0, 3usize, 111u8, 117u8, 116u8) && src[vn0 + 3usize] == 95u8 && eq7(src, vn0 + 4usize, 7usize, 110u8, 101u8, 119u8, 108u8, 105u8, 110u8, 101u8) {
        if dpos + out_nl_len > dst_cap { return ERR_CAPACITY }
        for k in 0usize..out_nl_len { dst[dpos + k] = out_nl_str[k] }
        dpos = dpos + out_nl_len
        resolved = true
      }
    }
    // 2. Check build-local bindings (latest wins)
    if !resolved && bvar_cnt > 0usize {
      let mut bi: usize = bvar_cnt
      while bi > 0usize {
        bi = bi - 1usize
        if bvar_nlen[bi] == vnlen && slice_eq(bvar_buf, bvar_noff[bi], vnlen, src, vn0, vnlen) {
          let vl: usize = bvar_vlen[bi]
          let vo: usize = bvar_voff[bi]
          if dpos + vl > dst_cap { return ERR_CAPACITY }
          for k in 0usize..vl { dst[dpos + k] = bvar_buf[vo + k] }
          dpos = dpos + vl
          resolved = true
          break
        }
      }
    }
    // 3. Check scope chain
    if !resolved {
      if lookup_var(str_buf, scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev, scope_id, src, vn0, vnlen, &mut voff, &mut vlen) {
        let vl: usize = vlen[0usize]
        let vo: usize = voff[0usize]
        if dpos + vl > dst_cap { return ERR_CAPACITY }
        for k in 0usize..vl { dst[dpos + k] = str_buf[vo + k] }
        dpos = dpos + vl
      }
    }
  }
  out_dlen[0usize] = dpos
  OK
}

// Streaming FNV-1a expansion: hashes rule templates directly with zero buffer copies.
fn expand_hash_ninja_str(
  h0: u64,
  src: &[u8], s0: usize, slen: usize,
  str_buf: &[u8], scope_parent: &[i32], scope_var_head: &[i32],
  var_name_off: &[u32], var_name_len: &[u32],
  var_val_off: &[u32], var_val_len: &[u32],
  var_hash: &[u64], var_prev: &[i32],
  scope_id: i32,
  bvar_cnt: usize, bvar_noff: &[usize], bvar_nlen: &[usize], bvar_voff: &[usize], bvar_vlen: &[usize],
  bvar_buf: &[u8],
  node_off: &[u32], node_len: &[u32],
  edge_outs: &[i32], out_start: usize, out_cnt: usize,
  edge_ins: &[i32], in_start: usize, in_cnt: usize,
  out_h: &mut [u64]
) -> i32 {
  let mut h: u64 = h0
  let mut i: usize = 0usize
  let mut voff: [usize; 1] = [0usize]
  let mut vlen: [usize; 1] = [0usize]
  let prime: u64 = 1099511628211u64
  while i < slen {
    let c: u8 = src[s0 + i]
    if c != 36u8 {
      h = wrapping_mul(h ^ (c as u64), prime)
      i = i + 1usize
      continue
    }
    if i + 1usize >= slen { return ERR_SYNTAX }
    let nx: u8 = src[s0 + i + 1usize]
    if nx == 36u8 || nx == 58u8 || nx == 32u8 {
      h = wrapping_mul(h ^ (nx as u64), prime)
      i = i + 2usize
      continue
    }
    if nx == 10u8 || nx == 13u8 {
      i = i + 2usize
      if nx == 13u8 && i < slen && src[s0 + i] == 10u8 { i = i + 1usize }
      while i < slen && src[s0 + i] == 32u8 { i = i + 1usize }
      continue
    }
    let mut vn0: usize = 0usize
    let mut vnlen: usize = 0usize
    if nx == 123u8 {
      let start_v: usize = i + 2usize
      let mut j: usize = start_v
      while j < slen && is_brace_ident_char(src[s0 + j]) { j = j + 1usize }
      if j >= slen || src[s0 + j] != 125u8 || j == start_v { return ERR_SYNTAX }
      vn0 = s0 + start_v
      vnlen = j - start_v
      i = j + 1usize
    } else if is_ident_char(nx) {
      let start_v: usize = i + 1usize
      let mut j: usize = start_v
      while j < slen && is_ident_char(src[s0 + j]) { j = j + 1usize }
      vn0 = s0 + start_v
      vnlen = j - start_v
      i = j
    } else {
      return ERR_SYNTAX
    }

    let mut resolved: bool = false
    if eq2(src, vn0, vnlen, 105u8, 110u8) {
      h = fnv1a_mix_nodes(h, 32u8, str_buf, node_off, node_len, edge_ins, in_start, in_cnt)
      resolved = true
    } else if eq3(src, vn0, vnlen, 111u8, 117u8, 116u8) {
      h = fnv1a_mix_nodes(h, 32u8, str_buf, node_off, node_len, edge_outs, out_start, out_cnt)
      resolved = true
    } else if vnlen == 10usize && src[vn0] == 105u8 && src[vn0 + 1usize] == 110u8 && src[vn0 + 2usize] == 95u8 && eq7(src, vn0 + 3usize, 7usize, 110u8, 101u8, 119u8, 108u8, 105u8, 110u8, 101u8) {
      h = fnv1a_mix_nodes(h, 10u8, str_buf, node_off, node_len, edge_ins, in_start, in_cnt)
      resolved = true
    } else if vnlen == 11usize && eq3(src, vn0, 3usize, 111u8, 117u8, 116u8) && src[vn0 + 3usize] == 95u8 && eq7(src, vn0 + 4usize, 7usize, 110u8, 101u8, 119u8, 108u8, 105u8, 110u8, 101u8) {
      h = fnv1a_mix_nodes(h, 10u8, str_buf, node_off, node_len, edge_outs, out_start, out_cnt)
      resolved = true
    }
    if !resolved && bvar_cnt > 0usize {
      let mut bi: usize = bvar_cnt
      while bi > 0usize {
        bi = bi - 1usize
        if bvar_nlen[bi] == vnlen && slice_eq(bvar_buf, bvar_noff[bi], vnlen, src, vn0, vnlen) {
          h = fnv1a_mix_slice(h, bvar_buf, bvar_voff[bi], bvar_vlen[bi])
          resolved = true
          break
        }
      }
    }
    if !resolved {
      if lookup_var(str_buf, scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev, scope_id, src, vn0, vnlen, &mut voff, &mut vlen) {
        h = fnv1a_mix_slice(h, str_buf, voff[0usize], vlen[0usize])
      }
    }
  }
  out_h[0usize] = h
  OK
}

// ============================================================================
// Section 3: GCC/Clang .d Makefile Depfile Scanner
// ============================================================================

fn parse_depfile_buf(
  buf: &[u8], len: usize,
  attach_to_graph: bool,
  caps: &[usize], meta: &mut [usize], str_buf: &mut [u8],
  node_ht: &mut [i32], node_off: &mut [u32], node_len: &mut [u32],
  node_prod: &mut [i32], node_flags: &mut [u8],
  edge_din_head: &mut [i32], din_node: &mut [i32], din_next: &mut [i32],
  tok_buf: &mut [u8], tok_cap: usize,
  out_digest: &mut [u64]
) -> i32 {
  if len > buf.len() || tok_cap > tok_buf.len() || caps.len() <= CAP_DINS || meta.len() <= M_DEP_DEPS || out_digest.len() < 1usize {
    return ERR_CAPACITY
  }
  let mut h: u64 = fnv1a_init()
  let mut n_rules: usize = 0usize
  let mut n_deps: usize = 0usize
  let mut pos: usize = 0usize
  let cap_dins: usize = caps[CAP_DINS]
  let mut n_dins: usize = meta[M_N_DINS]
  let mut tgt_edges: [i32; 32] = [-1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32]

  while pos < len {
    // Skip blank lines and # comments
    while pos < len {
      let wc: u8 = buf[pos]
      if wc != 32u8 && wc != 9u8 && wc != 10u8 && wc != 13u8 { break }
      pos = pos + 1usize
    }
    if pos >= len { break }
    let c0: u8 = buf[pos]
    if c0 == 0u8 { return ERR_NUL_BYTE }
    if c0 == 35u8 {
      while pos < len {
        let cc: u8 = buf[pos]
        if cc == 10u8 { break }
        if cc == 0u8 { return ERR_NUL_BYTE }
        pos = pos + 1usize
      }
      continue
    }

    // Parse targets before ':'
    let mut n_tgts: usize = 0usize
    let mut found_colon: bool = false
    while pos < len {
      while pos < len {
        let wc: u8 = buf[pos]
        if wc != 32u8 && wc != 9u8 { break }
        pos = pos + 1usize
      }
      if pos >= len { break }
      let tc: u8 = buf[pos]
      if tc == 10u8 || tc == 13u8 { break }
      if tc == 92u8 && pos + 1usize < len {
        let nx: u8 = buf[pos + 1usize]
        if nx == 10u8 || nx == 13u8 {
          pos = pos + 2usize
          if pos < len && nx == 13u8 && buf[pos] == 10u8 { pos = pos + 1usize }
          continue
        }
      }
      if tc == 58u8 {
        found_colon = true
        pos = pos + 1usize
        break
      }
      // Read target token (zero-copy fast path when no '\' or '$$')
      let t_start: usize = pos
      let mut t_esc: bool = false
      while pos < len {
        let c: u8 = buf[pos]
        if c > 92u8 {
          pos = pos + 1usize
          continue
        }
        if c == 0u8 { return ERR_NUL_BYTE }
        if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 || c == 58u8 { break }
        if c == 92u8 || c == 36u8 {
          t_esc = true
          break
        }
        pos = pos + 1usize
      }
      if !t_esc {
        let tlen: usize = pos - t_start
        if tlen > tok_cap { return ERR_CAPACITY }
        if tlen > 0usize {
          h = fnv1a_u64(h, 1u64)
          h = fnv1a_mix_slice(h, buf, t_start, tlen)
          if attach_to_graph && n_tgts < 32usize {
            let tn: i32 = find_node(caps, str_buf, node_ht, node_off, node_len, buf, t_start, tlen)
            let mut te: i32 = -1i32
            if tn >= 0i32 {
              let tnu: usize = tn as usize
              if tnu >= node_prod.len() { return ERR_CAPACITY }
              te = node_prod[tnu]
            }
            tgt_edges[n_tgts] = te
          }
          n_tgts = n_tgts + 1usize
        }
      } else {
        let mut tlen: usize = pos - t_start
        if tlen > tok_cap { return ERR_CAPACITY }
        for k in 0usize..tlen {
          let sk: usize = t_start + k
          if sk >= len || k >= tok_cap { return ERR_CAPACITY }
          tok_buf[k] = buf[sk]
        }
        while pos < len {
          let c: u8 = buf[pos]
          if c > 92u8 {
            if tlen >= tok_cap { return ERR_CAPACITY }
            tok_buf[tlen] = c
            tlen = tlen + 1usize
            pos = pos + 1usize
            continue
          }
          if c == 0u8 { return ERR_NUL_BYTE }
          if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 || c == 58u8 { break }
          if c == 92u8 && pos + 1usize < len {
            let nx: u8 = buf[pos + 1usize]
            if nx == 32u8 || nx == 35u8 || nx == 58u8 || nx == 92u8 {
              if tlen >= tok_cap { return ERR_CAPACITY }
              tok_buf[tlen] = nx
              tlen = tlen + 1usize
              pos = pos + 2usize
              continue
            }
            if nx == 10u8 || nx == 13u8 { break }
          }
          if c == 36u8 && pos + 1usize < len && buf[pos + 1usize] == 36u8 {
            if tlen >= tok_cap { return ERR_CAPACITY }
            tok_buf[tlen] = 36u8
            tlen = tlen + 1usize
            pos = pos + 2usize
            continue
          }
          if tlen >= tok_cap { return ERR_CAPACITY }
          tok_buf[tlen] = c
          tlen = tlen + 1usize
          pos = pos + 1usize
        }
        if tlen > 0usize {
          h = fnv1a_u64(h, 1u64)
          h = fnv1a_mix_slice(h, tok_buf, 0usize, tlen)
          if attach_to_graph && n_tgts < 32usize {
            let tn: i32 = find_node(caps, str_buf, node_ht, node_off, node_len, tok_buf, 0usize, tlen)
            let mut te: i32 = -1i32
            if tn >= 0i32 {
              let tnu: usize = tn as usize
              if tnu >= node_prod.len() { return ERR_CAPACITY }
              te = node_prod[tnu]
            }
            tgt_edges[n_tgts] = te
          }
          n_tgts = n_tgts + 1usize
        }
      }
    }
    if !found_colon || n_tgts == 0usize { return ERR_SYNTAX }
    n_rules = n_rules + 1usize

    // Parse deps until unescaped newline
    while pos < len {
      while pos < len {
        let wc: u8 = buf[pos]
        if wc != 32u8 && wc != 9u8 { break }
        pos = pos + 1usize
      }
      if pos >= len { break }
      let dc: u8 = buf[pos]
      if dc == 10u8 || dc == 13u8 {
        pos = pos + 1usize
        break
      }
      if dc == 35u8 {
        while pos < len && buf[pos] != 10u8 { pos = pos + 1usize }
        break
      }
      if dc == 92u8 && pos + 1usize < len {
        let nx: u8 = buf[pos + 1usize]
        if nx == 10u8 || nx == 13u8 {
          pos = pos + 2usize
          if pos < len && nx == 13u8 && buf[pos] == 10u8 { pos = pos + 1usize }
          continue
        }
      }
      // Read dep token (zero-copy fast path when no '\' or '$$')
      let d_start: usize = pos
      let mut d_esc: bool = false
      while pos < len {
        let c: u8 = buf[pos]
        if c > 92u8 {
          pos = pos + 1usize
          continue
        }
        if c == 0u8 { return ERR_NUL_BYTE }
        if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 { break }
        if c == 92u8 || c == 36u8 {
          d_esc = true
          break
        }
        pos = pos + 1usize
      }
      if !d_esc {
        let tlen: usize = pos - d_start
        if tlen > tok_cap { return ERR_CAPACITY }
        if tlen > 0usize {
          h = fnv1a_u64(h, 2u64)
          h = fnv1a_mix_slice(h, buf, d_start, tlen)
          n_deps = n_deps + 1usize
          if attach_to_graph {
            meta[M_N_DINS] = n_dins
            let dn: i32 = intern_node(caps, meta, str_buf, node_ht, node_off, node_len, node_prod, node_flags, buf, d_start, tlen)
            if dn < 0i32 { return ERR_CAPACITY }
            let max_t: usize = if n_tgts < 32usize { n_tgts } else { 32usize }
            for ti in 0usize..max_t {
              let te: i32 = tgt_edges[ti]
              if te >= 0i32 {
                let teu: usize = te as usize
                if n_dins >= cap_dins || n_dins >= din_node.len() || n_dins >= din_next.len() || teu >= edge_din_head.len() {
                  return ERR_CAPACITY
                }
                din_node[n_dins] = dn
                din_next[n_dins] = edge_din_head[teu]
                edge_din_head[teu] = n_dins as i32
                n_dins = n_dins + 1usize
              }
            }
          }
        }
      } else {
        let mut tlen: usize = pos - d_start
        if tlen > tok_cap { return ERR_CAPACITY }
        for k in 0usize..tlen {
          let sk: usize = d_start + k
          if sk >= len || k >= tok_cap { return ERR_CAPACITY }
          tok_buf[k] = buf[sk]
        }
        while pos < len {
          let c: u8 = buf[pos]
          if c > 92u8 {
            if tlen >= tok_cap { return ERR_CAPACITY }
            tok_buf[tlen] = c
            tlen = tlen + 1usize
            pos = pos + 1usize
            continue
          }
          if c == 0u8 { return ERR_NUL_BYTE }
          if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 { break }
          if c == 92u8 && pos + 1usize < len {
            let nx: u8 = buf[pos + 1usize]
            if nx == 32u8 || nx == 35u8 || nx == 58u8 || nx == 92u8 {
              if tlen >= tok_cap { return ERR_CAPACITY }
              tok_buf[tlen] = nx
              tlen = tlen + 1usize
              pos = pos + 2usize
              continue
            }
            if nx == 10u8 || nx == 13u8 { break }
          }
          if c == 36u8 && pos + 1usize < len && buf[pos + 1usize] == 36u8 {
            if tlen >= tok_cap { return ERR_CAPACITY }
            tok_buf[tlen] = 36u8
            tlen = tlen + 1usize
            pos = pos + 2usize
            continue
          }
          if tlen >= tok_cap { return ERR_CAPACITY }
          tok_buf[tlen] = c
          tlen = tlen + 1usize
          pos = pos + 1usize
        }
        if tlen > 0usize {
          h = fnv1a_u64(h, 2u64)
          h = fnv1a_mix_slice(h, tok_buf, 0usize, tlen)
          n_deps = n_deps + 1usize
          if attach_to_graph {
            meta[M_N_DINS] = n_dins
            let dn: i32 = intern_node(caps, meta, str_buf, node_ht, node_off, node_len, node_prod, node_flags, tok_buf, 0usize, tlen)
            if dn < 0i32 { return ERR_CAPACITY }
            let max_t: usize = if n_tgts < 32usize { n_tgts } else { 32usize }
            for ti in 0usize..max_t {
              let te: i32 = tgt_edges[ti]
              if te >= 0i32 {
                let teu: usize = te as usize
                if n_dins >= cap_dins || n_dins >= din_node.len() || n_dins >= din_next.len() || teu >= edge_din_head.len() {
                  return ERR_CAPACITY
                }
                din_node[n_dins] = dn
                din_next[n_dins] = edge_din_head[teu]
                edge_din_head[teu] = n_dins as i32
                n_dins = n_dins + 1usize
              }
            }
          }
        }
      }
    }
  }
  meta[M_N_DINS] = n_dins
  meta[M_DEP_RULES] = meta[M_DEP_RULES] + n_rules
  meta[M_DEP_DEPS] = meta[M_DEP_DEPS] + n_deps
  out_digest[0usize] = h
  OK
}

// ============================================================================
// Section 4: Ninja .ninja Parser (with include / subninja & virtual FS)
// ============================================================================

fn default_rule_cost(buf: &[u8], off: usize, len: usize) -> i32 {
  if eq5(buf, off, len, 112u8, 104u8, 111u8, 110u8, 121u8) { return 0i32 } // phony
  if eq4(buf, off, len, 108u8, 105u8, 110u8, 107u8) { return 35i32 } // link
  if eq2(buf, off, len, 97u8, 114u8) { return 12i32 } // ar
  if eq3(buf, off, len, 99u8, 120u8, 120u8) { return 14i32 } // cxx
  if eq2(buf, off, len, 99u8, 99u8) { return 10i32 } // cc
  if eq5(buf, off, len, 114u8, 117u8, 115u8, 116u8, 99u8) { return 18i32 } // rustc
  if eq3(buf, off, len, 103u8, 101u8, 110u8) { return 5i32 } // gen
  10i32
}

// Read one logical line (handling $\n continuation) into line_buf.
// Returns false at EOF. Sets out_indented[0] = 1 if line started with space/tab.
fn read_logical_line(
  src: &[u8], src_len: usize, pos: &mut [usize],
  line_buf: &mut [u8], line_cap: usize,
  out_llen: &mut [usize], out_indented: &mut [u8]
) -> i32 {
  let mut p: usize = pos[0usize]
  if p >= src_len { return 0i32 } // EOF
  out_indented[0usize] = if src[p] == 32u8 || src[p] == 9u8 { 1u8 } else { 0u8 }
  let mut lpos: usize = 0usize
  let mut rem_cap: usize = line_cap
  while p < src_len {
    let c: u8 = src[p]
    if c > 36u8 {
      if lpos >= rem_cap { return -1i32 }
      line_buf[lpos] = c
      lpos = lpos + 1usize
      p = p + 1usize
      continue
    }
    if c == 10u8 {
      p = p + 1usize
      break
    }
    if c == 36u8 && p + 1usize < src_len && (src[p + 1usize] == 10u8 || src[p + 1usize] == 13u8) {
      p = p + 2usize
      if src[p - 1usize] == 13u8 && p < src_len && src[p] == 10u8 { p = p + 1usize }
      while p < src_len && src[p] == 32u8 { p = p + 1usize }
      continue
    }
    if c == 13u8 {
      p = p + 1usize
      if p < src_len && src[p] == 10u8 { p = p + 1usize }
      break
    }
    if c == 0u8 { return -2i32 } // NUL
    if lpos >= line_cap { return -1i32 }
    line_buf[lpos] = c
    lpos = lpos + 1usize
    p = p + 1usize
  }
  pos[0usize] = p
  out_llen[0usize] = lpos
  1i32
}

// Read one path token on a build/default line, expanding $var / $$ / $: / $ 
// Stops at unescaped space, tab, ':', '|'.
fn read_path_token(
  line: &[u8], llen: usize, pos: &mut [usize],
  stop_colon: bool, stop_pipe: bool,
  str_buf: &[u8], scope_parent: &[i32], scope_var_head: &[i32],
  var_name_off: &[u32], var_name_len: &[u32],
  var_val_off: &[u32], var_val_len: &[u32],
  var_hash: &[u64], var_prev: &[i32],
  scope_id: i32,
  vc: &mut [usize],
  dst: &mut [u8], dst_cap: usize, out_dlen: &mut [usize]
) -> i32 {
  let mut p: usize = pos[0usize]
  let mut dpos: usize = 0usize
  let mut voff: [usize; 1] = [0usize]
  let mut vlen: [usize; 1] = [0usize]
  while p < llen {
    let c: u8 = line[p]
    if c == 32u8 || c == 9u8 { break }
    if stop_colon && c == 58u8 { break }
    if stop_pipe && c == 124u8 { break }
    if c == 36u8 {
      if p + 1usize >= llen { return ERR_SYNTAX }
      let nx: u8 = line[p + 1usize]
      if nx == 36u8 || nx == 58u8 || nx == 32u8 {
        if dpos >= dst_cap { return ERR_CAPACITY }
        dst[dpos] = nx
        dpos = dpos + 1usize
        p = p + 2usize
        continue
      }
      let mut vn0: usize = 0usize
      let mut vnlen: usize = 0usize
      if nx == 123u8 {
        let st: usize = p + 2usize
        let mut j: usize = st
        while j < llen && is_brace_ident_char(line[j]) { j = j + 1usize }
        if j >= llen || line[j] != 125u8 || j == st { return ERR_SYNTAX }
        vn0 = st
        vnlen = j - st
        p = j + 1usize
      } else if is_ident_char(nx) {
        let st: usize = p + 1usize
        let mut j: usize = st
        while j < llen && is_ident_char(line[j]) { j = j + 1usize }
        vn0 = st
        vnlen = j - st
        p = j
      } else {
        return ERR_SYNTAX
      }
      if lookup_var_cached(str_buf, scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev, scope_id, line, vn0, vnlen, vc, &mut voff, &mut vlen) {
        let vl: usize = vlen[0usize]
        let vo: usize = voff[0usize]
        if dpos + vl > dst_cap { return ERR_CAPACITY }
        for k in 0usize..vl { dst[dpos + k] = str_buf[vo + k] }
        dpos = dpos + vl
      }
      continue
    }
    if dpos >= dst_cap { return ERR_CAPACITY }
    dst[dpos] = c
    dpos = dpos + 1usize
    p = p + 1usize
  }
  pos[0usize] = p
  out_dlen[0usize] = dpos
  OK
}

// Finalize pending build edge: expand rule command/depfile/rspfile/pool/restat/cost
// Compile a rule command into pre-hashed prefix + literal mid/suf segments
// for $in/$out templates (100% general, zero external deps, invalidates on var_gen).
fn try_compile_rule_tpl(
  rid: usize, scope_id: i32, var_gen: usize,
  str_buf: &[u8],
  rule_cmd_off: &[u32], rule_cmd_len: &[u32],
  rule_desc_len: &[u32], rule_depf_off: &[u32], rule_depf_len: &[u32], rule_rsp_len: &[u32],
  rule_pool_off: &[u32], rule_pool_len: &[u32],
  rule_restat_off: &[u32], rule_restat_len: &[u32],
  pool_off: &[u32], pool_len: &[u32], meta: &[usize],
  scope_parent: &[i32], scope_var_head: &[i32],
  var_name_off: &[u32], var_name_len: &[u32],
  var_val_off: &[u32], var_val_len: &[u32],
  var_hash: &[u64], var_prev: &[i32],
  rt_rid: &mut [i32], rt_scope: &mut [i32], rt_gen: &mut [usize], rt_kind: &mut [u8],
  rt_pre_h: &mut [u64], rt_mid_off: &mut [u16], rt_mid_len: &mut [u16],
  rt_suf_off: &mut [u16], rt_suf_len: &mut [u16],
  rt_dep_kind: &mut [u8], rt_dep_pre_h: &mut [u64], rt_dep_suf_len: &mut [u16],
  rt_pool_id: &mut [i32], rt_restat: &mut [u8],
  rt_buf: &mut [u8], rt_used: &mut [usize]
) -> bool {
  if rid >= rule_desc_len.len() || rid >= rule_rsp_len.len() || rid >= rule_pool_len.len() || rid >= rule_pool_off.len() || rid >= rule_restat_len.len() || rid >= rule_restat_off.len() || rid >= rule_cmd_off.len() || rid >= rule_cmd_len.len() || rid >= rule_depf_len.len() || rid >= rule_depf_off.len() || rt_used.len() < 1usize {
    return false
  }
  if rule_desc_len[rid] > 0u32 || rule_rsp_len[rid] > 0u32 { return false }
  let rplen: usize = rule_pool_len[rid] as usize
  let mut pid: i32 = 0i32
  if rplen > 0usize {
    let rpoff: usize = rule_pool_off[rid] as usize
    if slice_has_byte(str_buf, rpoff, rplen, 36u8) { return false }
    pid = find_pool(meta, str_buf, pool_off, pool_len, str_buf, rpoff, rplen)
    if pid < 0i32 { return false }
  }
  let rrlen: usize = rule_restat_len[rid] as usize
  let mut restat_v: u8 = 0u8
  if rrlen > 0usize {
    let rroff: usize = rule_restat_off[rid] as usize
    if rroff >= str_buf.len() || slice_has_byte(str_buf, rroff, rrlen, 36u8) { return false }
    if !(rrlen == 1usize && str_buf[rroff] == 48u8) { restat_v = 1u8 }
  }

  let s: usize = rid & 7usize
  if s >= rt_rid.len() || s >= rt_scope.len() || s >= rt_gen.len() || s >= rt_kind.len() || s >= rt_pre_h.len() || s >= rt_mid_off.len() || s >= rt_mid_len.len() || s >= rt_suf_off.len() || s >= rt_suf_len.len() || s >= rt_dep_kind.len() || s >= rt_dep_pre_h.len() || s >= rt_dep_suf_len.len() || s >= rt_pool_id.len() || s >= rt_restat.len() {
    return false
  }
  let cmd_off: usize = rule_cmd_off[rid] as usize
  let cmd_len: usize = rule_cmd_len[rid] as usize
  if cmd_off > str_buf.len() || cmd_len > str_buf.len() - cmd_off { return false }
  let cmd_end: usize = cmd_off + cmd_len
  let mut h: u64 = fnv1a_init()
  let mut phase: i32 = 0i32 // 0=pre, 1=mid, 2=suf
  let mut kind: u8 = 0u8
  let mid_o: usize = rt_used[0usize]
  let mut mid_l: usize = 0usize
  let mut suf_o: usize = 0usize
  let mut suf_l: usize = 0usize
  let mut voff: [usize; 1] = [0usize]
  let mut vlen: [usize; 1] = [0usize]
  let mut p: usize = cmd_off
  let rt_cap: usize = if rt_buf.len() < 256usize { rt_buf.len() } else { 256usize }

  while p < cmd_end {
    let c: u8 = str_buf[p]
    if c != 36u8 {
      if phase == 0i32 {
        h = fnv1a_mix_u8(h, c)
      } else if phase == 1i32 {
        let di: usize = mid_o + mid_l
        if di >= rt_cap { return false }
        rt_buf[di] = c
        mid_l = mid_l + 1usize
      } else {
        let di: usize = suf_o + suf_l
        if di >= rt_cap { return false }
        rt_buf[di] = c
        suf_l = suf_l + 1usize
      }
      p = p + 1usize
      continue
    }
    let p1: usize = p + 1usize
    if p1 >= cmd_end { return false }
    let nx: u8 = str_buf[p1]
    if !is_ident_char(nx) { return false }
    let st: usize = p1
    let mut j: usize = p1
    while j < cmd_end {
      if !is_ident_char(str_buf[j]) { break }
      j = j + 1usize
    }
    let vnl: usize = j - p1
    p = j
    if eq2(str_buf, st, vnl, 105u8, 110u8) {
      if phase == 0i32 { kind = 1u8; phase = 1i32 }
      else if phase == 1i32 && kind == 2u8 { phase = 2i32; suf_o = mid_o + mid_l }
      else { return false }
    } else if eq3(str_buf, st, vnl, 111u8, 117u8, 116u8) {
      if phase == 0i32 { kind = 2u8; phase = 1i32 }
      else if phase == 1i32 && kind == 1u8 { phase = 2i32; suf_o = mid_o + mid_l }
      else { return false }
    } else if phase == 0i32 {
      if lookup_var(str_buf, scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev, scope_id, str_buf, st, vnl, &mut voff, &mut vlen) {
        h = fnv1a_mix_slice(h, str_buf, voff[0usize], vlen[0usize])
      }
    } else {
      return false
    }
  }
  if kind == 0u8 || phase != 2i32 { return false }

  // Check depfile (0=empty, 1="$out.d")
  let dflen: usize = rule_depf_len[rid] as usize
  let mut dk: u8 = 0u8
  let mut dph: u64 = fnv1a_init()
  let mut dsl: u16 = 0u16
  if dflen > 0usize {
    let dfo: usize = rule_depf_off[rid] as usize
    if dflen != 6usize || dfo > str_buf.len() || str_buf.len() - dfo < 6usize {
      return false
    }
    if str_buf[dfo] == 36u8 && eq3(str_buf, dfo + 1usize, 3usize, 111u8, 117u8, 116u8) && str_buf[dfo + 4usize] == 46u8 && str_buf[dfo + 5usize] == 100u8 {
      dk = 1u8
      dph = fnv1a_u64(dph, 17u64)
      dsl = 2u16
    } else {
      return false
    }
  }

  rt_rid[s] = rid as i32
  rt_scope[s] = scope_id
  rt_gen[s] = var_gen
  rt_kind[s] = kind
  rt_pre_h[s] = h
  rt_mid_off[s] = mid_o as u16
  rt_mid_len[s] = mid_l as u16
  rt_suf_off[s] = suf_o as u16
  rt_suf_len[s] = suf_l as u16
  rt_dep_kind[s] = dk
  rt_dep_pre_h[s] = dph
  rt_dep_suf_len[s] = dsl
  rt_pool_id[s] = pid
  rt_restat[s] = restat_v
  rt_used[0usize] = mid_o + mid_l + suf_l
  true
}

fn try_eval_rule_tpl(
  eid: usize, rid: usize, scope_id: i32, var_gen: usize,
  str_buf: &[u8], node_off: &[u32], node_len: &[u32],
  edge_out_start: &[u32], edge_exp_out_cnt: &[u32],
  edge_in_start: &[u32], edge_exp_in_cnt: &[u32],
  edge_outs: &[i32], edge_ins: &[i32],
  edge_cmd_hash: &mut [u64], edge_desc_hash: &mut [u64],
  edge_pool: &mut [i32], edge_restat: &mut [u8], edge_dur: &mut [i32],
  rule_cost: &[i32],
  rt_rid: &[i32], rt_scope: &[i32], rt_gen: &[usize], rt_kind: &[u8],
  rt_pre_h: &[u64], rt_mid_off: &[u16], rt_mid_len: &[u16],
  rt_suf_off: &[u16], rt_suf_len: &[u16],
  rt_dep_kind: &[u8], rt_dep_pre_h: &[u64],
  rt_pool_id: &[i32], rt_restat: &[u8], rt_buf: &[u8]
) -> bool {
  let s: usize = rid & 7usize
  if s >= rt_rid.len() || s >= rt_scope.len() || s >= rt_gen.len() || s >= rt_kind.len() || s >= rt_pre_h.len() || s >= rt_mid_off.len() || s >= rt_mid_len.len() || s >= rt_suf_off.len() || s >= rt_suf_len.len() || s >= rt_dep_kind.len() || s >= rt_dep_pre_h.len() || s >= rt_pool_id.len() || s >= rt_restat.len() {
    return false
  }
  let rk: u8 = rt_kind[s]
  if rt_rid[s] != (rid as i32) || rt_scope[s] != scope_id || rt_gen[s] != var_gen || rk == 0u8 {
    return false
  }
  if eid >= edge_in_start.len() || eid >= edge_exp_in_cnt.len() || eid >= edge_out_start.len() || eid >= edge_exp_out_cnt.len() || eid >= edge_cmd_hash.len() || eid >= edge_desc_hash.len() || eid >= edge_pool.len() || eid >= edge_restat.len() || eid >= edge_dur.len() || rid >= rule_cost.len() {
    return false
  }
  let is0: usize = edge_in_start[eid] as usize
  let icnt: usize = edge_exp_in_cnt[eid] as usize
  let os0: usize = edge_out_start[eid] as usize
  let ocnt: usize = edge_exp_out_cnt[eid] as usize
  let mo: usize = rt_mid_off[s] as usize
  let ml: usize = rt_mid_len[s] as usize
  let mut h: u64 = rt_pre_h[s]
  if rk == 1u8 {
    h = fnv1a_mix_nodes(h, 32u8, str_buf, node_off, node_len, edge_ins, is0, icnt)
    h = fnv1a_mix_slice(h, rt_buf, mo, ml)
    h = fnv1a_mix_nodes(h, 32u8, str_buf, node_off, node_len, edge_outs, os0, ocnt)
  } else {
    h = fnv1a_mix_nodes(h, 32u8, str_buf, node_off, node_len, edge_outs, os0, ocnt)
    h = fnv1a_mix_slice(h, rt_buf, mo, ml)
    h = fnv1a_mix_nodes(h, 32u8, str_buf, node_off, node_len, edge_ins, is0, icnt)
  }
  let sl: usize = rt_suf_len[s] as usize
  if sl > 0usize {
    h = fnv1a_mix_slice(h, rt_buf, rt_suf_off[s] as usize, sl)
  }
  edge_cmd_hash[eid] = h
  let dph: u64 = rt_dep_pre_h[s]
  if rt_dep_kind[s] == 1u8 {
    let mut dh: u64 = fnv1a_mix_nodes(dph, 32u8, str_buf, node_off, node_len, edge_outs, os0, ocnt)
    dh = fnv1a_mix_u8(dh, 46u8)
    dh = fnv1a_mix_u8(dh, 100u8)
    edge_desc_hash[eid] = dh
  } else {
    edge_desc_hash[eid] = dph
  }
  edge_pool[eid] = rt_pool_id[s]
  edge_restat[eid] = rt_restat[s]
  edge_dur[eid] = rule_cost[rid]
  true
}

fn try_eval_or_compile_rule_tpl(
  eid: usize, rid: usize, scope_id: i32, var_gen: usize,
  str_buf: &[u8], node_off: &[u32], node_len: &[u32],
  rule_cmd_off: &[u32], rule_cmd_len: &[u32],
  rule_desc_len: &[u32], rule_depf_off: &[u32], rule_depf_len: &[u32], rule_rsp_len: &[u32],
  rule_pool_off: &[u32], rule_pool_len: &[u32],
  rule_restat_off: &[u32], rule_restat_len: &[u32],
  pool_off: &[u32], pool_len: &[u32], meta: &[usize],
  scope_parent: &[i32], scope_var_head: &[i32],
  var_name_off: &[u32], var_name_len: &[u32],
  var_val_off: &[u32], var_val_len: &[u32],
  var_hash: &[u64], var_prev: &[i32],
  edge_out_start: &[u32], edge_exp_out_cnt: &[u32],
  edge_in_start: &[u32], edge_exp_in_cnt: &[u32],
  edge_outs: &[i32], edge_ins: &[i32],
  edge_cmd_hash: &mut [u64], edge_desc_hash: &mut [u64],
  edge_pool: &mut [i32], edge_restat: &mut [u8], edge_dur: &mut [i32],
  rule_cost: &[i32],
  rt_rid: &mut [i32], rt_scope: &mut [i32], rt_gen: &mut [usize], rt_kind: &mut [u8],
  rt_pre_h: &mut [u64], rt_mid_off: &mut [u16], rt_mid_len: &mut [u16],
  rt_suf_off: &mut [u16], rt_suf_len: &mut [u16],
  rt_dep_kind: &mut [u8], rt_dep_pre_h: &mut [u64], rt_dep_suf_len: &mut [u16],
  rt_pool_id: &mut [i32], rt_restat: &mut [u8],
  rt_buf: &mut [u8], rt_used: &mut [usize]
) -> bool {
  if try_eval_rule_tpl(
    eid, rid, scope_id, var_gen, str_buf, node_off, node_len,
    edge_out_start, edge_exp_out_cnt, edge_in_start, edge_exp_in_cnt,
    edge_outs, edge_ins, edge_cmd_hash, edge_desc_hash, edge_pool, edge_restat, edge_dur, rule_cost,
    rt_rid, rt_scope, rt_gen, rt_kind, rt_pre_h, rt_mid_off, rt_mid_len, rt_suf_off, rt_suf_len,
    rt_dep_kind, rt_dep_pre_h, rt_pool_id, rt_restat, rt_buf
  ) {
    return true
  }
  if !try_compile_rule_tpl(
    rid, scope_id, var_gen, str_buf,
    rule_cmd_off, rule_cmd_len, rule_desc_len, rule_depf_off, rule_depf_len, rule_rsp_len,
    rule_pool_off, rule_pool_len, rule_restat_off, rule_restat_len,
    pool_off, pool_len, meta, scope_parent, scope_var_head,
    var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
    rt_rid, rt_scope, rt_gen, rt_kind, rt_pre_h, rt_mid_off, rt_mid_len, rt_suf_off, rt_suf_len,
    rt_dep_kind, rt_dep_pre_h, rt_dep_suf_len, rt_pool_id, rt_restat, rt_buf, rt_used
  ) {
    return false
  }
  try_eval_rule_tpl(
    eid, rid, scope_id, var_gen, str_buf, node_off, node_len,
    edge_out_start, edge_exp_out_cnt, edge_in_start, edge_exp_in_cnt,
    edge_outs, edge_ins, edge_cmd_hash, edge_desc_hash, edge_pool, edge_restat, edge_dur, rule_cost,
    rt_rid, rt_scope, rt_gen, rt_kind, rt_pre_h, rt_mid_off, rt_mid_len, rt_suf_off, rt_suf_len,
    rt_dep_kind, rt_dep_pre_h, rt_pool_id, rt_restat, rt_buf
  )
}

fn finalize_build_edge(
  eid: usize, scope_id: i32,
  caps: &[usize], meta: &mut [usize], str_buf: &[u8],
  node_off: &[u32], node_len: &[u32],
  pool_off: &[u32], pool_len: &[u32],
  rule_cmd_off: &[u32], rule_cmd_len: &[u32],
  rule_depf_off: &[u32], rule_depf_len: &[u32],
  rule_desc_off: &[u32], rule_desc_len: &[u32],
  rule_pool_off: &[u32], rule_pool_len: &[u32],
  rule_rsp_off: &[u32], rule_rsp_len: &[u32],
  rule_restat_off: &[u32], rule_restat_len: &[u32],
  rule_cost: &[i32],
  scope_parent: &[i32], scope_var_head: &[i32],
  var_name_off: &[u32], var_name_len: &[u32],
  var_val_off: &[u32], var_val_len: &[u32],
  var_hash: &[u64], var_prev: &[i32],
  edge_rule: &[i32], edge_pool: &mut [i32], edge_restat: &mut [u8], edge_dur: &mut [i32],
  edge_out_start: &[u32], edge_exp_out_cnt: &[u32],
  edge_in_start: &[u32], edge_exp_in_cnt: &[u32],
  edge_outs: &[i32], edge_ins: &[i32],
  edge_cmd_hash: &mut [u64], edge_desc_hash: &mut [u64],
  bvar_cnt: usize, bvar_noff: &[usize], bvar_nlen: &[usize], bvar_voff: &[usize], bvar_vlen: &[usize],
  bvar_buf: &[u8],
  sc_in: &mut [u8], sc_out: &mut [u8], sc_innl: &mut [u8], sc_outnl: &mut [u8],
  sc_exp: &mut [u8], sc_cap: usize
) -> i32 {
  if eid >= edge_rule.len() || eid >= edge_in_start.len() || eid >= edge_exp_in_cnt.len() || eid >= edge_out_start.len() || eid >= edge_exp_out_cnt.len() || eid >= edge_cmd_hash.len() || eid >= edge_desc_hash.len() || eid >= edge_pool.len() || eid >= edge_restat.len() || eid >= edge_dur.len() {
    return ERR_CAPACITY
  }
  let rid_i: i32 = edge_rule[eid]
  if rid_i < 0i32 { return ERR_CAPACITY }
  let rid: usize = rid_i as usize
  if rid >= rule_cmd_len.len() || rid >= rule_cmd_off.len() || rid >= rule_desc_len.len() || rid >= rule_desc_off.len() || rid >= rule_depf_len.len() || rid >= rule_depf_off.len() || rid >= rule_rsp_len.len() || rid >= rule_rsp_off.len() || rid >= rule_pool_len.len() || rid >= rule_pool_off.len() || rid >= rule_restat_len.len() || rid >= rule_restat_off.len() || rid >= rule_cost.len() {
    return ERR_CAPACITY
  }
  let is0: usize = edge_in_start[eid] as usize
  let icnt: usize = edge_exp_in_cnt[eid] as usize
  let os0: usize = edge_out_start[eid] as usize
  let ocnt: usize = edge_exp_out_cnt[eid] as usize
  let mut h_tmp: [u64; 1] = [0u64]
  let mut elen: [usize; 1] = [0usize]

  // Stream command FNV-1a directly (zero sc_in/sc_out/sc_exp copies)
  let mut ch: u64 = fnv1a_init()
  let cmd_len: u32 = rule_cmd_len[rid]
  if cmd_len > 0u32 {
    let rc: i32 = expand_hash_ninja_str(
      ch, str_buf, rule_cmd_off[rid] as usize, cmd_len as usize,
      str_buf, scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
      scope_id, bvar_cnt, bvar_noff, bvar_nlen, bvar_voff, bvar_vlen, bvar_buf,
      node_off, node_len, edge_outs, os0, ocnt, edge_ins, is0, icnt, &mut h_tmp
    )
    if rc != OK { return rc }
    ch = h_tmp[0usize]
  }
  edge_cmd_hash[eid] = ch

  // Stream description + depfile + rspfile directly into desc_hash
  let mut dh: u64 = fnv1a_init()
  let desc_len: u32 = rule_desc_len[rid]
  if desc_len > 0u32 {
    let rc: i32 = expand_hash_ninja_str(
      dh, str_buf, rule_desc_off[rid] as usize, desc_len as usize,
      str_buf, scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
      scope_id, bvar_cnt, bvar_noff, bvar_nlen, bvar_voff, bvar_vlen, bvar_buf,
      node_off, node_len, edge_outs, os0, ocnt, edge_ins, is0, icnt, &mut h_tmp
    )
    if rc != OK { return rc }
    dh = h_tmp[0usize]
  }
  let depf_len: u32 = rule_depf_len[rid]
  if depf_len > 0u32 {
    dh = fnv1a_u64(dh, 17u64)
    let rc: i32 = expand_hash_ninja_str(
      dh, str_buf, rule_depf_off[rid] as usize, depf_len as usize,
      str_buf, scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
      scope_id, bvar_cnt, bvar_noff, bvar_nlen, bvar_voff, bvar_vlen, bvar_buf,
      node_off, node_len, edge_outs, os0, ocnt, edge_ins, is0, icnt, &mut h_tmp
    )
    if rc != OK { return rc }
    dh = h_tmp[0usize]
  }
  let rsp_len: u32 = rule_rsp_len[rid]
  if rsp_len > 0u32 {
    dh = fnv1a_u64(dh, 31u64)
    let rc: i32 = expand_hash_ninja_str(
      dh, str_buf, rule_rsp_off[rid] as usize, rsp_len as usize,
      str_buf, scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
      scope_id, bvar_cnt, bvar_noff, bvar_nlen, bvar_voff, bvar_vlen, bvar_buf,
      node_off, node_len, edge_outs, os0, ocnt, edge_ins, is0, icnt, &mut h_tmp
    )
    if rc != OK { return rc }
    dh = h_tmp[0usize]
  }
  edge_desc_hash[eid] = dh

  // Single-pass scan over build-level overrides (pool, restat, cost)
  let mut pool_id: i32 = 0i32
  let mut has_bpool: bool = false
  let mut restat_v: u8 = 0u8
  let mut has_brestat: bool = false
  let mut dur: i32 = rule_cost[rid]
  let mut has_bcost: bool = false
  let mut iv: [i64; 1] = [0i64]
  if bvar_cnt > 0usize {
    if bvar_cnt > bvar_nlen.len() || bvar_cnt > bvar_noff.len() || bvar_cnt > bvar_vlen.len() || bvar_cnt > bvar_voff.len() {
      return ERR_CAPACITY
    }
    let mut bi: usize = bvar_cnt
    while bi > 0usize {
      bi = bi - 1usize
      let nl: usize = bvar_nlen[bi]
      let no: usize = bvar_noff[bi]
      let vl: usize = bvar_vlen[bi]
      let vo: usize = bvar_voff[bi]
      if nl == 4usize {
        if !has_bpool && eq4(bvar_buf, no, 4usize, 112u8, 111u8, 111u8, 108u8) { // pool
          has_bpool = true
          if vl > 0usize {
            pool_id = find_pool(meta, str_buf, pool_off, pool_len, bvar_buf, vo, vl)
            if pool_id < 0i32 { return ERR_UNKNOWN_POOL }
          }
        } else if !has_bcost && eq4(bvar_buf, no, 4usize, 99u8, 111u8, 115u8, 116u8) { // cost
          has_bcost = true
          if !parse_i64_slice(bvar_buf, vo, vl, &mut iv) || iv[0usize] < 0i64 || iv[0usize] > 1000000i64 {
            return ERR_SYNTAX
          }
          dur = iv[0usize] as i32
        }
      } else if !has_brestat && nl == 6usize && eq6(bvar_buf, no, 6usize, 114u8, 101u8, 115u8, 116u8, 97u8, 116u8) { // restat
        has_brestat = true
        if vo < bvar_buf.len() && vl > 0usize && !(vl == 1usize && bvar_buf[vo] == 48u8) {
          restat_v = 1u8
        }
      }
    }
  }

  let rplen: usize = rule_pool_len[rid] as usize
  if !has_bpool && rplen > 0usize {
    let rpoff: usize = rule_pool_off[rid] as usize
    if !slice_has_byte(str_buf, rpoff, rplen, 36u8) {
      pool_id = find_pool(meta, str_buf, pool_off, pool_len, str_buf, rpoff, rplen)
      if pool_id < 0i32 { return ERR_UNKNOWN_POOL }
    } else {
      let mut in_p: [usize; 1] = [0usize]
      let mut out_p: [usize; 1] = [0usize]
      for k in 0usize..icnt {
        let ik: usize = is0 + k
        if ik >= edge_ins.len() { return ERR_CAPACITY }
        let ni: i32 = edge_ins[ik]
        if ni < 0i32 { return ERR_CAPACITY }
        let nid: usize = ni as usize
        if nid >= node_off.len() || nid >= node_len.len() { return ERR_CAPACITY }
        if k > 0usize { let _a = append_byte(sc_in, sc_cap, &mut in_p, 32u8) }
        let _a2 = append_bytes(sc_in, sc_cap, &mut in_p, str_buf, node_off[nid] as usize, node_len[nid] as usize)
      }
      for k in 0usize..ocnt {
        let ok_i: usize = os0 + k
        if ok_i >= edge_outs.len() { return ERR_CAPACITY }
        let ni: i32 = edge_outs[ok_i]
        if ni < 0i32 { return ERR_CAPACITY }
        let nid: usize = ni as usize
        if nid >= node_off.len() || nid >= node_len.len() { return ERR_CAPACITY }
        if k > 0usize { let _a = append_byte(sc_out, sc_cap, &mut out_p, 32u8) }
        let _a2 = append_bytes(sc_out, sc_cap, &mut out_p, str_buf, node_off[nid] as usize, node_len[nid] as usize)
      }
      let rc: i32 = expand_ninja_str(
        str_buf, rpoff, rplen,
        str_buf, scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
        scope_id, bvar_cnt, bvar_noff, bvar_nlen, bvar_voff, bvar_vlen, bvar_buf,
        sc_in, in_p[0usize], sc_out, out_p[0usize], sc_innl, 0usize, sc_outnl, 0usize,
        true, sc_exp, sc_cap, &mut elen
      )
      if rc != OK { return rc }
      if elen[0usize] > 0usize {
        pool_id = find_pool(meta, str_buf, pool_off, pool_len, sc_exp, 0usize, elen[0usize])
        if pool_id < 0i32 { return ERR_UNKNOWN_POOL }
      }
    }
  }
  edge_pool[eid] = pool_id

  let rrlen: usize = rule_restat_len[rid] as usize
  if !has_brestat && rrlen > 0usize {
    let rroff: usize = rule_restat_off[rid] as usize
    if !slice_has_byte(str_buf, rroff, rrlen, 36u8) {
      if rroff >= str_buf.len() { return ERR_CAPACITY }
      if !(rrlen == 1usize && str_buf[rroff] == 48u8) {
        restat_v = 1u8
      }
    } else {
      let rc: i32 = expand_ninja_str(
        str_buf, rroff, rrlen,
        str_buf, scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
        scope_id, bvar_cnt, bvar_noff, bvar_nlen, bvar_voff, bvar_vlen, bvar_buf,
        sc_in, 0usize, sc_out, 0usize, sc_innl, 0usize, sc_outnl, 0usize,
        true, sc_exp, sc_cap, &mut elen
      )
      if rc != OK { return rc }
      let el: usize = elen[0usize]
      if el > 0usize && sc_exp.len() >= 1usize && !(el == 1usize && sc_exp[0usize] == 48u8) {
        restat_v = 1u8
      }
    }
  }
  edge_restat[eid] = restat_v
  edge_dur[eid] = dur
  OK
}

// Shared zero-copy build-statement parser: operates directly on `line[lstart..llen]`.
// Returns OK on success (setting out_eid[0] = new edge id), or negative/ERR_* on fail-closed error.
fn parse_build_body(
  line: &[u8], lstart: usize, llen: usize,
  scope_id: i32,
  caps: &[usize], meta: &mut [usize], str_buf: &mut [u8],
  node_ht: &mut [i32], node_off: &mut [u32], node_len: &mut [u32],
  node_prod: &mut [i32], node_flags: &mut [u8],
  rule_name_off: &[u32], rule_name_len: &[u32], rule_scope: &[i32], rule_cost: &[i32],
  scope_parent: &[i32], scope_var_head: &[i32],
  var_name_off: &[u32], var_name_len: &[u32],
  var_val_off: &[u32], var_val_len: &[u32],
  var_hash: &[u64], var_prev: &[i32],
  edge_rule: &mut [i32], edge_pool: &mut [i32], edge_restat: &mut [u8], edge_dur: &mut [i32],
  edge_out_start: &mut [u32], edge_exp_out_cnt: &mut [u32], edge_imp_out_cnt: &mut [u32],
  edge_in_start: &mut [u32], edge_exp_in_cnt: &mut [u32], edge_imp_in_cnt: &mut [u32], edge_oo_in_cnt: &mut [u32],
  edge_outs: &mut [i32], edge_ins: &mut [i32], edge_din_head: &mut [i32],
  edge_cmd_hash: &mut [u64], edge_desc_hash: &mut [u64],
  tok_buf: &mut [u8], tok_cap: usize,
  vc: &mut [usize], rule_cache: &mut [i32],
  err_msg: &mut [u8], err_len: &mut [usize],
  out_eid: &mut [usize]
) -> i32 {
  if meta.len() < 20usize || caps.len() < 12usize || out_eid.len() < 1usize || err_len.len() < 1usize || vc.len() < 5usize || rule_cache.len() < 2usize {
    return ERR_CAPACITY
  }
  if llen > line.len() || tok_cap > tok_buf.len() { return ERR_CAPACITY }
  let eid: usize = meta[2usize]
  if eid >= caps[3usize] || eid >= edge_rule.len() || eid >= edge_pool.len() || eid >= edge_restat.len() || eid >= edge_dur.len() || eid >= edge_out_start.len() || eid >= edge_exp_out_cnt.len() || eid >= edge_imp_out_cnt.len() || eid >= edge_in_start.len() || eid >= edge_exp_in_cnt.len() || eid >= edge_imp_in_cnt.len() || eid >= edge_oo_in_cnt.len() || eid >= edge_din_head.len() || eid >= edge_cmd_hash.len() || eid >= edge_desc_hash.len() {
    return ERR_CAPACITY
  }
  let out_start: usize = meta[3usize]
  let mut exp_outs: usize = 0usize
  let mut imp_outs: usize = 0usize
  let mut in_imp_out: bool = false
  let mut found_colon: bool = false
  let mut p: usize = lstart
  let mut lp: [usize; 1] = [lstart]
  let mut elen_a: [usize; 1] = [0usize]
  let want_vtag: usize = (scope_id + 1i32) as usize
  let cap_outs: usize = caps[4usize]
  let cap_ins: usize = caps[5usize]
  while p < llen {
    while p < llen {
      let wc: u8 = line[p]
      if wc != 32u8 && wc != 9u8 { break }
      p = p + 1usize
    }
    if p >= llen { break }
    let c: u8 = line[p]
    if c == 58u8 {
      found_colon = true
      p = p + 1usize
      break
    }
    if c == 124u8 {
      if in_imp_out { return ERR_SYNTAX }
      in_imp_out = true
      p = p + 1usize
      continue
    }
    let t0: usize = p
    let mut tscan: usize = t0
    let mut has_dlr: bool = false
    while tscan < llen {
      let tc: u8 = line[tscan]
      if tc == 32u8 || tc == 9u8 || tc == 58u8 || tc == 124u8 { break }
      if tc == 36u8 { has_dlr = true; break }
      tscan = tscan + 1usize
    }
    let mut nid: i32 = -1i32
    let mut tok_done: bool = false
    let vc0: usize = vc[0usize]
    let vc1: usize = vc[1usize]
    let vc2: usize = vc[2usize]
    let vc3: usize = vc[3usize]
    let vc4: usize = vc[4usize]
    if !has_dlr {
      let tlen: usize = tscan - t0
      p = tscan
      if tlen == 0usize { return ERR_SYNTAX }
      nid = intern_node(caps, meta, str_buf, node_ht, node_off, node_len, node_prod, node_flags, line, t0, tlen)
      if nid >= 0i32 {
        let niu: usize = nid as usize
        if niu >= node_prod.len() { return ERR_CAPACITY }
        if node_prod[niu] >= 0i32 {
          let mut ep: [usize; 1] = [0usize]
          let _a1 = append_bytes(err_msg, 512usize, &mut ep, line, t0, tlen)
          err_len[0usize] = ep[0usize]
          return ERR_DUP_OUTPUT
        }
      }
    } else if tscan == t0 && vc0 == want_vtag && t0 + 1usize + vc2 < llen {
      let v_end: usize = t0 + 1usize + vc2
      if !is_ident_char(line[v_end]) && slice_eq(str_buf, vc1, vc2, line, t0 + 1usize, vc2) {
        let vl: usize = vc4
        let vo: usize = vc3
        let mut dpos: usize = vl
        if dpos > tok_cap || vo > str_buf.len() || vl > str_buf.len() - vo { return ERR_CAPACITY }
        for k in 0usize..vl {
          let sk: usize = vo + k
          if sk >= str_buf.len() { return ERR_CAPACITY }
          tok_buf[k] = str_buf[sk]
        }
        let mut q: usize = v_end
        let mut ok_fast: bool = true
        while q < llen {
          let qc: u8 = line[q]
          if qc == 32u8 || qc == 9u8 || qc == 58u8 || qc == 124u8 { break }
          if qc == 36u8 { ok_fast = false; break }
          if dpos >= tok_cap { return ERR_CAPACITY }
          tok_buf[dpos] = qc
          dpos = dpos + 1usize
          q = q + 1usize
        }
        if ok_fast {
          p = q
          if dpos == 0usize { return ERR_SYNTAX }
          nid = intern_node(caps, meta, str_buf, node_ht, node_off, node_len, node_prod, node_flags, tok_buf, 0usize, dpos)
          tok_done = true
          if nid >= 0i32 {
            let niu: usize = nid as usize
            if niu >= node_prod.len() { return ERR_CAPACITY }
            if node_prod[niu] >= 0i32 {
              let mut ep: [usize; 1] = [0usize]
              let _a1 = append_bytes(err_msg, 512usize, &mut ep, tok_buf, 0usize, dpos)
              err_len[0usize] = ep[0usize]
              return ERR_DUP_OUTPUT
            }
          }
        }
      }
    }
    if has_dlr && !tok_done {
      lp[0usize] = t0
      let trc: i32 = read_path_token(
        line, llen, &mut lp, true, true,
        str_buf, scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
        scope_id, vc, tok_buf, tok_cap, &mut elen_a
      )
      if trc != OK { return trc }
      p = lp[0usize]
      let tlen: usize = elen_a[0usize]
      if tlen == 0usize { return ERR_SYNTAX }
      nid = intern_node(caps, meta, str_buf, node_ht, node_off, node_len, node_prod, node_flags, tok_buf, 0usize, tlen)
      if nid >= 0i32 {
        let niu: usize = nid as usize
        if niu >= node_prod.len() { return ERR_CAPACITY }
        if node_prod[niu] >= 0i32 {
          let mut ep: [usize; 1] = [0usize]
          let _a1 = append_bytes(err_msg, 512usize, &mut ep, tok_buf, 0usize, tlen)
          err_len[0usize] = ep[0usize]
          return ERR_DUP_OUTPUT
        }
      }
    }
    if nid < 0i32 { return ERR_CAPACITY }
    let niu: usize = nid as usize
    if niu >= node_prod.len() { return ERR_CAPACITY }
    node_prod[niu] = eid as i32
    let oi: usize = meta[3usize]
    if oi >= cap_outs || oi >= edge_outs.len() { return ERR_CAPACITY }
    edge_outs[oi] = nid
    meta[3usize] = oi + 1usize
    if in_imp_out { imp_outs = imp_outs + 1usize } else { exp_outs = exp_outs + 1usize }
  }
  if !found_colon || (exp_outs + imp_outs) == 0usize { return ERR_SYNTAX }

  while p < llen {
    let wc: u8 = line[p]
    if wc != 32u8 && wc != 9u8 { break }
    p = p + 1usize
  }
  let rn0: usize = p
  while p < llen {
    if !is_ident_char(line[p]) { break }
    p = p + 1usize
  }
  let rnlen: usize = p - rn0
  if rnlen == 0usize { return ERR_SYNTAX }
  let mut rid: i32 = -1i32
  let rc0: i32 = rule_cache[0usize]
  if rc0 >= 0i32 && rule_cache[1usize] == scope_id {
    let lru: usize = rc0 as usize
    if lru >= rule_name_len.len() || lru >= rule_name_off.len() { return ERR_CAPACITY }
    if (rule_name_len[lru] as usize) == rnlen && slice_eq(str_buf, rule_name_off[lru] as usize, rnlen, line, rn0, rnlen) {
      rid = rc0
    }
  }
  if rid < 0i32 {
    rid = find_rule_in_scope(meta, str_buf, rule_name_off, rule_name_len, rule_scope, scope_parent, scope_id, line, rn0, rnlen)
    if rid >= 0i32 {
      rule_cache[0usize] = rid
      rule_cache[1usize] = scope_id
    }
  }
  if rid < 0i32 {
    let mut ep: [usize; 1] = [0usize]
    let _a1 = append_bytes(err_msg, 512usize, &mut ep, line, rn0, rnlen)
    err_len[0usize] = ep[0usize]
    return ERR_UNKNOWN_RULE
  }

  let in_start: usize = meta[4usize]
  let mut exp_ins: usize = 0usize
  let mut imp_ins: usize = 0usize
  let mut oo_ins: usize = 0usize
  let mut in_sec: i32 = 0i32
  while p < llen {
    while p < llen {
      let wc: u8 = line[p]
      if wc != 32u8 && wc != 9u8 { break }
      p = p + 1usize
    }
    if p >= llen { break }
    if line[p] == 124u8 {
      let p1: usize = p + 1usize
      if p1 < llen && line[p1] == 124u8 {
        if in_sec >= 2i32 { return ERR_SYNTAX }
        in_sec = 2i32
        p = p + 2usize
      } else {
        if in_sec >= 1i32 { return ERR_SYNTAX }
        in_sec = 1i32
        p = p1
      }
      continue
    }
    let t0: usize = p
    let mut tscan: usize = t0
    let mut has_dlr: bool = false
    while tscan < llen {
      let tc: u8 = line[tscan]
      if tc == 32u8 || tc == 9u8 || tc == 124u8 { break }
      if tc == 36u8 { has_dlr = true; break }
      tscan = tscan + 1usize
    }
    let mut nid: i32 = -1i32
    let mut tok_done: bool = false
    let vc0: usize = vc[0usize]
    let vc1: usize = vc[1usize]
    let vc2: usize = vc[2usize]
    let vc3: usize = vc[3usize]
    let vc4: usize = vc[4usize]
    if !has_dlr {
      let tlen: usize = tscan - t0
      p = tscan
      if tlen == 0usize { return ERR_SYNTAX }
      nid = intern_node(caps, meta, str_buf, node_ht, node_off, node_len, node_prod, node_flags, line, t0, tlen)
    } else if tscan == t0 && vc0 == want_vtag && t0 + 1usize + vc2 < llen {
      let v_end: usize = t0 + 1usize + vc2
      if !is_ident_char(line[v_end]) && slice_eq(str_buf, vc1, vc2, line, t0 + 1usize, vc2) {
        let vl: usize = vc4
        let vo: usize = vc3
        let mut dpos: usize = vl
        if dpos > tok_cap || vo > str_buf.len() || vl > str_buf.len() - vo { return ERR_CAPACITY }
        for k in 0usize..vl {
          let sk: usize = vo + k
          if sk >= str_buf.len() { return ERR_CAPACITY }
          tok_buf[k] = str_buf[sk]
        }
        let mut q: usize = v_end
        let mut ok_fast: bool = true
        while q < llen {
          let qc: u8 = line[q]
          if qc == 32u8 || qc == 9u8 || qc == 124u8 { break }
          if qc == 36u8 { ok_fast = false; break }
          if dpos >= tok_cap { return ERR_CAPACITY }
          tok_buf[dpos] = qc
          dpos = dpos + 1usize
          q = q + 1usize
        }
        if ok_fast {
          p = q
          if dpos == 0usize { return ERR_SYNTAX }
          nid = intern_node(caps, meta, str_buf, node_ht, node_off, node_len, node_prod, node_flags, tok_buf, 0usize, dpos)
          tok_done = true
        }
      }
    }
    if has_dlr && !tok_done {
      lp[0usize] = t0
      let trc: i32 = read_path_token(
        line, llen, &mut lp, false, true,
        str_buf, scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
        scope_id, vc, tok_buf, tok_cap, &mut elen_a
      )
      if trc != OK { return trc }
      p = lp[0usize]
      let tlen: usize = elen_a[0usize]
      if tlen == 0usize { return ERR_SYNTAX }
      nid = intern_node(caps, meta, str_buf, node_ht, node_off, node_len, node_prod, node_flags, tok_buf, 0usize, tlen)
    }
    if nid < 0i32 { return ERR_CAPACITY }
    let ii: usize = meta[4usize]
    if ii >= cap_ins || ii >= edge_ins.len() { return ERR_CAPACITY }
    edge_ins[ii] = nid
    meta[4usize] = ii + 1usize
    if in_sec == 0i32 { exp_ins = exp_ins + 1usize }
    else if in_sec == 1i32 { imp_ins = imp_ins + 1usize }
    else { oo_ins = oo_ins + 1usize }
  }

  let ridu: usize = rid as usize
  if ridu >= rule_cost.len() { return ERR_CAPACITY }
  edge_rule[eid] = rid
  edge_pool[eid] = 0i32
  edge_restat[eid] = 0u8
  edge_dur[eid] = rule_cost[ridu]
  edge_out_start[eid] = out_start as u32
  edge_exp_out_cnt[eid] = exp_outs as u32
  edge_imp_out_cnt[eid] = imp_outs as u32
  edge_in_start[eid] = in_start as u32
  edge_exp_in_cnt[eid] = exp_ins as u32
  edge_imp_in_cnt[eid] = imp_ins as u32
  edge_oo_in_cnt[eid] = oo_ins as u32
  edge_din_head[eid] = -1i32
  edge_cmd_hash[eid] = 0u64
  edge_desc_hash[eid] = 0u64
  meta[2usize] = eid + 1usize
  out_eid[0usize] = eid
  OK
}

// Parse a .ninja buffer (supporting include/subninja via virtual file table or disk).
fn parse_ninja_buf(
  src: &[u8], src_len: usize,
  file_name: &[u8], fname_len: usize,
  scope_id: i32, inc_depth: usize,
  inc_stack_buf: &mut [u8], inc_stack_off: &mut [usize], inc_stack_len: &mut [usize], inc_stack_used: &mut [usize],
  vfile_cnt: usize, vfile_names: &[u8], vfile_noff: &[usize], vfile_nlen: &[usize],
  vfile_data: &[u8], vfile_doff: &[usize], vfile_dlen: &[usize],
  caps: &[usize], meta: &mut [usize], str_buf: &mut [u8],
  node_ht: &mut [i32], node_off: &mut [u32], node_len: &mut [u32],
  node_prod: &mut [i32], node_flags: &mut [u8],
  pool_off: &mut [u32], pool_len: &mut [u32], pool_depth: &mut [i32],
  rule_name_off: &mut [u32], rule_name_len: &mut [u32], rule_scope: &mut [i32],
  rule_cmd_off: &mut [u32], rule_cmd_len: &mut [u32],
  rule_depf_off: &mut [u32], rule_depf_len: &mut [u32],
  rule_desc_off: &mut [u32], rule_desc_len: &mut [u32],
  rule_pool_off: &mut [u32], rule_pool_len: &mut [u32],
  rule_rsp_off: &mut [u32], rule_rsp_len: &mut [u32],
  rule_restat_off: &mut [u32], rule_restat_len: &mut [u32],
  rule_cost: &mut [i32],
  scope_parent: &mut [i32], scope_var_head: &mut [i32],
  var_name_off: &mut [u32], var_name_len: &mut [u32],
  var_val_off: &mut [u32], var_val_len: &mut [u32],
  var_hash: &mut [u64], var_prev: &mut [i32],
  edge_rule: &mut [i32], edge_pool: &mut [i32], edge_restat: &mut [u8], edge_dur: &mut [i32],
  edge_out_start: &mut [u32], edge_exp_out_cnt: &mut [u32], edge_imp_out_cnt: &mut [u32],
  edge_in_start: &mut [u32], edge_exp_in_cnt: &mut [u32], edge_imp_in_cnt: &mut [u32], edge_oo_in_cnt: &mut [u32],
  edge_outs: &mut [i32], edge_ins: &mut [i32], edge_din_head: &mut [i32],
  edge_cmd_hash: &mut [u64], edge_desc_hash: &mut [u64],
  defaults: &mut [i32],
  // Pre-allocated scratch buffers (zero alloc inside parse!)
  line_buf: &mut [u8], line_cap: usize,
  tok_buf: &mut [u8], tok_cap: usize,
  bvar_buf: &mut [u8], bvar_cap: usize,
  sc_in: &mut [u8], sc_out: &mut [u8], sc_innl: &mut [u8], sc_outnl: &mut [u8], sc_exp: &mut [u8], sc_cap: usize,
  err_msg: &mut [u8], err_len: &mut [usize]
) -> i32 {
  if inc_depth >= MAX_INC_DEPTH { return ERR_INCLUDE_CYCLE }
  if meta.len() < 20usize || caps.len() < 12usize || src_len > src.len() || fname_len > file_name.len() || inc_stack_used.len() < 1usize || inc_stack_off.len() <= inc_depth || inc_stack_len.len() <= inc_depth || line_cap > line_buf.len() || tok_cap > tok_buf.len() || bvar_cap > bvar_buf.len() || err_len.len() < 1usize {
    return ERR_CAPACITY
  }
  // Check include cycle on stack
  for d in 0usize..inc_depth {
    if inc_stack_len[d] == fname_len && slice_eq(inc_stack_buf, inc_stack_off[d], fname_len, file_name, 0usize, fname_len) {
      let mut ep: [usize; 1] = [0usize]
      let _a1 = append_bytes(err_msg, 512usize, &mut ep, file_name, 0usize, fname_len)
      err_len[0usize] = ep[0usize]
      return ERR_INCLUDE_CYCLE
    }
  }
  let prev_stack_used: usize = inc_stack_used[0usize]
  if prev_stack_used > inc_stack_buf.len() || fname_len > inc_stack_buf.len() - prev_stack_used || prev_stack_used + fname_len > 8192usize { return ERR_CAPACITY }
  for i in 0usize..fname_len {
    let di: usize = prev_stack_used + i
    if di >= inc_stack_buf.len() { return ERR_CAPACITY }
    inc_stack_buf[di] = file_name[i]
  }
  inc_stack_off[inc_depth] = prev_stack_used
  inc_stack_len[inc_depth] = fname_len
  inc_stack_used[0usize] = prev_stack_used + fname_len

  // Parser block state: 0=none, 1=rule, 2=pool, 3=build
  let mut blk_kind: i32 = 0i32
  let mut blk_id: usize = 0usize
  let mut blk_has_cost: bool = false
  let mut blk_cost_val: i32 = 0i32
  let mut pool_has_depth: bool = false
  let mut rule_has_cmd: bool = false

  let mut bvar_noff: [usize; 32] = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
  let mut bvar_nlen: [usize; 32] = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
  let mut bvar_voff: [usize; 32] = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
  let mut bvar_vlen: [usize; 32] = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
  let mut bvar_cnt: usize = 0usize
  let mut bvar_used: usize = 0usize
  let mut last_rule_id: i32 = -1i32
  let mut last_rule_scope: i32 = -1i32
  let mut vc: [usize; 5] = [0usize, 0usize, 0usize, 0usize, 0usize]
  let mut rule_cache: [i32; 2] = [-1i32, -1i32]
  let mut out_eid_a: [usize; 1] = [0usize]
  let mut var_gen: usize = 1usize
  let mut rt_rid: [i32; 8] = [-1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32]
  let mut rt_scope: [i32; 8] = [-1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32]
  let mut rt_gen: [usize; 8] = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
  let mut rt_kind: [u8; 8] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let mut rt_pre_h: [u64; 8] = [0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64]
  let mut rt_mid_off: [u16; 8] = [0u16, 0u16, 0u16, 0u16, 0u16, 0u16, 0u16, 0u16]
  let mut rt_mid_len: [u16; 8] = [0u16, 0u16, 0u16, 0u16, 0u16, 0u16, 0u16, 0u16]
  let mut rt_suf_off: [u16; 8] = [0u16, 0u16, 0u16, 0u16, 0u16, 0u16, 0u16, 0u16]
  let mut rt_suf_len: [u16; 8] = [0u16, 0u16, 0u16, 0u16, 0u16, 0u16, 0u16, 0u16]
  let mut rt_dep_kind: [u8; 8] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let mut rt_dep_pre_h: [u64; 8] = [0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64]
  let mut rt_dep_suf_len: [u16; 8] = [0u16, 0u16, 0u16, 0u16, 0u16, 0u16, 0u16, 0u16]
  let mut rt_pool_id: [i32; 8] = [-1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32]
  let mut rt_restat: [u8; 8] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let mut rt_buf: [u8; 256] = [
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
  ]
  let mut rt_used: usize = 0usize

  let mut pos: [usize; 1] = [0usize]
  let mut llen_a: [usize; 1] = [0usize]
  let mut ind_a: [u8; 1] = [0u8]
  let mut elen_a: [usize; 1] = [0usize]
  let mut iv_a: [i64; 1] = [0i64]
  let mut off_tmp: [u32; 1] = [0u32]

  while true {
    // Zero-copy fast path for plain 'build ...' lines with no $\n continuation, CR, or NUL
    let p_zc: usize = pos[0usize]
    let mut zc_build_hdr: bool = false
    if p_zc + 6usize < src_len {
      let p1: usize = p_zc + 1usize
      let p2: usize = p_zc + 2usize
      let p3: usize = p_zc + 3usize
      let p4: usize = p_zc + 4usize
      let p5: usize = p_zc + 5usize
      if p5 < src_len && src[p_zc] == 98u8 && src[p1] == 117u8 && src[p2] == 105u8 && src[p3] == 108u8 && src[p4] == 100u8 && src[p5] == 32u8 {
        zc_build_hdr = true
      }
    }
    if zc_build_hdr {
      let mut q: usize = p_zc + 6usize
      let mut zc_ok: bool = true
      while q < src_len {
        let qc: u8 = src[q]
        if qc > 36u8 { q = q + 1usize; continue }
        if qc == 10u8 { break }
        if qc == 0u8 { inc_stack_used[0usize] = prev_stack_used; return ERR_NUL_BYTE }
        if qc == 13u8 { zc_ok = false; break }
        let q1: usize = q + 1usize
        if qc == 36u8 && q1 < src_len {
          let qn: u8 = src[q1]
          if qn == 10u8 || qn == 13u8 { zc_ok = false; break }
        }
        q = q + 1usize
      }
      if zc_ok && (q - p_zc) <= line_cap {
        if blk_kind != 0i32 {
          if blk_kind == 1i32 && !rule_has_cmd { inc_stack_used[0usize] = prev_stack_used; return ERR_SYNTAX }
          if blk_kind == 2i32 && !pool_has_depth { inc_stack_used[0usize] = prev_stack_used; return ERR_BAD_POOL }
          if blk_kind == 3i32 {
            if blk_id >= edge_rule.len() || blk_id >= edge_dur.len() { inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY }
            let rid_blk: usize = edge_rule[blk_id] as usize
            let mut tpl_ok: bool = false
            let mut only_cost: bool = blk_has_cost && bvar_cnt == 0usize
            let mut cost_override: i32 = blk_cost_val
            if !only_cost && bvar_cnt == 1usize && eq4(bvar_buf, bvar_noff[0usize], bvar_nlen[0usize], 99u8, 111u8, 115u8, 116u8) {
              if parse_i64_slice(bvar_buf, bvar_voff[0usize], bvar_vlen[0usize], &mut iv_a) && iv_a[0usize] >= 0i64 && iv_a[0usize] <= 1000000i64 {
                only_cost = true
                cost_override = iv_a[0usize] as i32
              }
            }
            if bvar_cnt == 0usize || only_cost {
              let mut rtu_a: [usize; 1] = [rt_used]
              tpl_ok = try_eval_or_compile_rule_tpl(
                blk_id, rid_blk, scope_id, var_gen, str_buf, node_off, node_len,
                rule_cmd_off, rule_cmd_len, rule_desc_len, rule_depf_off, rule_depf_len, rule_rsp_len,
                rule_pool_off, rule_pool_len, rule_restat_off, rule_restat_len,
                pool_off, pool_len, meta, scope_parent, scope_var_head,
                var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
                edge_out_start, edge_exp_out_cnt, edge_in_start, edge_exp_in_cnt,
                edge_outs, edge_ins, edge_cmd_hash, edge_desc_hash, edge_pool, edge_restat, edge_dur, rule_cost,
                &mut rt_rid, &mut rt_scope, &mut rt_gen, &mut rt_kind, &mut rt_pre_h,
                &mut rt_mid_off, &mut rt_mid_len, &mut rt_suf_off, &mut rt_suf_len,
                &mut rt_dep_kind, &mut rt_dep_pre_h, &mut rt_dep_suf_len,
                &mut rt_pool_id, &mut rt_restat, &mut rt_buf, &mut rtu_a
              )
              rt_used = rtu_a[0usize]
            }
            if tpl_ok && only_cost { edge_dur[blk_id] = cost_override }
            if !tpl_ok {
              let frc: i32 = finalize_build_edge(
                blk_id, scope_id, caps, meta, str_buf, node_off, node_len, pool_off, pool_len,
                rule_cmd_off, rule_cmd_len, rule_depf_off, rule_depf_len, rule_desc_off, rule_desc_len,
                rule_pool_off, rule_pool_len, rule_rsp_off, rule_rsp_len, rule_restat_off, rule_restat_len, rule_cost,
                scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
                edge_rule, edge_pool, edge_restat, edge_dur, edge_out_start, edge_exp_out_cnt, edge_in_start, edge_exp_in_cnt,
                edge_outs, edge_ins, edge_cmd_hash, edge_desc_hash,
                bvar_cnt, &bvar_noff, &bvar_nlen, &bvar_voff, &bvar_vlen, bvar_buf,
                sc_in, sc_out, sc_innl, sc_outnl, sc_exp, sc_cap
              )
              if frc != OK { inc_stack_used[0usize] = prev_stack_used; return frc }
              if blk_has_cost && bvar_cnt == 0usize { edge_dur[blk_id] = blk_cost_val }
            }
            bvar_cnt = 0usize
            bvar_used = 0usize
          }
          blk_kind = 0i32
        }
        let brc: i32 = parse_build_body(
          src, p_zc + 6usize, q, scope_id,
          caps, meta, str_buf, node_ht, node_off, node_len, node_prod, node_flags,
          rule_name_off, rule_name_len, rule_scope, rule_cost,
          scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
          edge_rule, edge_pool, edge_restat, edge_dur,
          edge_out_start, edge_exp_out_cnt, edge_imp_out_cnt,
          edge_in_start, edge_exp_in_cnt, edge_imp_in_cnt, edge_oo_in_cnt,
          edge_outs, edge_ins, edge_din_head, edge_cmd_hash, edge_desc_hash,
          tok_buf, tok_cap, &mut vc, &mut rule_cache, err_msg, err_len, &mut out_eid_a
        )
        if brc != OK { inc_stack_used[0usize] = prev_stack_used; return brc }
        blk_kind = 3i32
        blk_id = out_eid_a[0usize]
        blk_has_cost = false
        bvar_cnt = 0usize
        bvar_used = 0usize
        pos[0usize] = if q < src_len { q + 1usize } else { q }
        continue
      }
    }
    // Zero-copy fast path for '  cost = <digits>\n' on an open build block
    let mut zc_cost_hdr: bool = false
    if blk_kind == 3i32 && p_zc + 9usize < src_len {
      let c1: usize = p_zc + 1usize
      let c2: usize = p_zc + 2usize
      let c3: usize = p_zc + 3usize
      let c4: usize = p_zc + 4usize
      let c5: usize = p_zc + 5usize
      let c6: usize = p_zc + 6usize
      let c7: usize = p_zc + 7usize
      let c8: usize = p_zc + 8usize
      if c8 < src_len && src[p_zc] == 32u8 && src[c1] == 32u8 && src[c2] == 99u8 && src[c3] == 111u8 && src[c4] == 115u8 && src[c5] == 116u8 && src[c6] == 32u8 && src[c7] == 61u8 && src[c8] == 32u8 {
        zc_cost_hdr = true
      }
    }
    if zc_cost_hdr {
      let mut q: usize = p_zc + 9usize
      let mut acc: i64 = 0i64
      let mut ok_c: bool = true
      while q < src_len {
        let qc: u8 = src[q]
        if qc == 10u8 { break }
        if qc < 48u8 || qc > 57u8 || acc > 100000i64 { ok_c = false; break }
        acc = acc * 10i64 + ((qc - 48u8) as i64)
        q = q + 1usize
      }
      if ok_c && q > p_zc + 9usize && acc <= 1000000i64 {
        blk_has_cost = true
        blk_cost_val = acc as i32
        pos[0usize] = if q < src_len { q + 1usize } else { q }
        continue
      }
    }
    let lr: i32 = read_logical_line(src, src_len, &mut pos, line_buf, line_cap, &mut llen_a, &mut ind_a)
    if lr == -2i32 { inc_stack_used[0usize] = prev_stack_used; return ERR_NUL_BYTE }
    if lr == -1i32 { inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY }
    if lr == 0i32 { break }
    let llen: usize = llen_a[0usize]
    if llen > line_buf.len() { inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY }
    let indented: bool = ind_a[0usize] != 0u8

    // Trim leading spaces/tabs to check empty or '#' comment
    let mut p: usize = 0usize
    while p < llen {
      let wc: u8 = line_buf[p]
      if wc != 32u8 && wc != 9u8 { break }
      p = p + 1usize
    }
    if p >= llen { continue }
    if line_buf[p] == 35u8 { continue }

    // If not indented, finalize any open block
    if !indented && blk_kind != 0i32 {
      if blk_kind == 1i32 && !rule_has_cmd {
        inc_stack_used[0usize] = prev_stack_used
        return ERR_SYNTAX
      }
      if blk_kind == 2i32 && !pool_has_depth {
        inc_stack_used[0usize] = prev_stack_used
        return ERR_BAD_POOL
      }
      if blk_kind == 3i32 {
        if blk_id >= edge_rule.len() || blk_id >= edge_dur.len() { inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY }
        let rid_blk: usize = edge_rule[blk_id] as usize
        let mut tpl_ok: bool = false
        let mut only_cost: bool = blk_has_cost && bvar_cnt == 0usize
        let mut cost_override: i32 = blk_cost_val
        if !only_cost && bvar_cnt == 1usize && eq4(bvar_buf, bvar_noff[0usize], bvar_nlen[0usize], 99u8, 111u8, 115u8, 116u8) {
          if parse_i64_slice(bvar_buf, bvar_voff[0usize], bvar_vlen[0usize], &mut iv_a) && iv_a[0usize] >= 0i64 && iv_a[0usize] <= 1000000i64 {
            only_cost = true
            cost_override = iv_a[0usize] as i32
          }
        }
        if bvar_cnt == 0usize || only_cost {
          let mut rtu_a: [usize; 1] = [rt_used]
          tpl_ok = try_eval_or_compile_rule_tpl(
            blk_id, rid_blk, scope_id, var_gen, str_buf, node_off, node_len,
            rule_cmd_off, rule_cmd_len, rule_desc_len, rule_depf_off, rule_depf_len, rule_rsp_len,
            rule_pool_off, rule_pool_len, rule_restat_off, rule_restat_len,
            pool_off, pool_len, meta, scope_parent, scope_var_head,
            var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
            edge_out_start, edge_exp_out_cnt, edge_in_start, edge_exp_in_cnt,
            edge_outs, edge_ins, edge_cmd_hash, edge_desc_hash, edge_pool, edge_restat, edge_dur, rule_cost,
            &mut rt_rid, &mut rt_scope, &mut rt_gen, &mut rt_kind, &mut rt_pre_h,
            &mut rt_mid_off, &mut rt_mid_len, &mut rt_suf_off, &mut rt_suf_len,
            &mut rt_dep_kind, &mut rt_dep_pre_h, &mut rt_dep_suf_len,
            &mut rt_pool_id, &mut rt_restat, &mut rt_buf, &mut rtu_a
          )
          rt_used = rtu_a[0usize]
        }
        if tpl_ok && only_cost {
          edge_dur[blk_id] = cost_override
        }
        if !tpl_ok {
          let frc: i32 = finalize_build_edge(
            blk_id, scope_id, caps, meta, str_buf, node_off, node_len, pool_off, pool_len,
            rule_cmd_off, rule_cmd_len, rule_depf_off, rule_depf_len, rule_desc_off, rule_desc_len,
            rule_pool_off, rule_pool_len, rule_rsp_off, rule_rsp_len, rule_restat_off, rule_restat_len, rule_cost,
            scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
            edge_rule, edge_pool, edge_restat, edge_dur, edge_out_start, edge_exp_out_cnt, edge_in_start, edge_exp_in_cnt,
            edge_outs, edge_ins, edge_cmd_hash, edge_desc_hash,
            bvar_cnt, &bvar_noff, &bvar_nlen, &bvar_voff, &bvar_vlen, bvar_buf,
            sc_in, sc_out, sc_innl, sc_outnl, sc_exp, sc_cap
          )
          if frc != OK { inc_stack_used[0usize] = prev_stack_used; return frc }
        }
        bvar_cnt = 0usize
        bvar_used = 0usize
      }
      blk_kind = 0i32
    }

    if indented {
      if blk_kind == 0i32 { inc_stack_used[0usize] = prev_stack_used; return ERR_SYNTAX }
      // Parse indented "key = value"
      let k0: usize = p
      while p < llen {
        if !is_ident_char(line_buf[p]) { break }
        p = p + 1usize
      }
      let klen: usize = p - k0
      while p < llen {
        let wc: u8 = line_buf[p]
        if wc != 32u8 && wc != 9u8 { break }
        p = p + 1usize
      }
      if klen == 0usize || p >= llen {
        inc_stack_used[0usize] = prev_stack_used
        return ERR_SYNTAX
      }
      if line_buf[p] != 61u8 {
        inc_stack_used[0usize] = prev_stack_used
        return ERR_SYNTAX
      }
      p = p + 1usize
      while p < llen {
        let wc: u8 = line_buf[p]
        if wc != 32u8 && wc != 9u8 { break }
        p = p + 1usize
      }
      let mut vend: usize = llen
      while vend > p {
        let vp: usize = vend - 1usize
        if vp >= llen { break }
        let wc: u8 = line_buf[vp]
        if wc != 32u8 && wc != 9u8 { break }
        vend = vp
      }
      let vlen: usize = vend - p

      if blk_kind == 1i32 {
        // Rule variable (stored raw for lazy expansion at build time)
        if !str_intern(str_buf, caps[CAP_STR], meta, line_buf, p, vlen, &mut off_tmp) {
          inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY
        }
        let voff: u32 = off_tmp[0usize]
        if blk_id >= rule_cmd_off.len() || blk_id >= rule_cmd_len.len() || blk_id >= rule_depf_off.len() || blk_id >= rule_depf_len.len() || blk_id >= rule_desc_off.len() || blk_id >= rule_desc_len.len() || blk_id >= rule_pool_off.len() || blk_id >= rule_pool_len.len() || blk_id >= rule_rsp_off.len() || blk_id >= rule_rsp_len.len() || blk_id >= rule_restat_off.len() || blk_id >= rule_restat_len.len() || blk_id >= rule_cost.len() {
          inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY
        }
        if eq7(line_buf, k0, klen, 99u8, 111u8, 109u8, 109u8, 97u8, 110u8, 100u8) { // command
          rule_cmd_off[blk_id] = voff; rule_cmd_len[blk_id] = vlen as u32; rule_has_cmd = true
        } else if eq7(line_buf, k0, klen, 100u8, 101u8, 112u8, 102u8, 105u8, 108u8, 101u8) { // depfile
          rule_depf_off[blk_id] = voff; rule_depf_len[blk_id] = vlen as u32
        } else if klen == 11usize && eq4(line_buf, k0, 4usize, 100u8, 101u8, 115u8, 99u8) && eq7(line_buf, k0 + 4usize, 7usize, 114u8, 105u8, 112u8, 116u8, 105u8, 111u8, 110u8) { // description
          rule_desc_off[blk_id] = voff; rule_desc_len[blk_id] = vlen as u32
        } else if eq4(line_buf, k0, klen, 112u8, 111u8, 111u8, 108u8) { // pool
          rule_pool_off[blk_id] = voff; rule_pool_len[blk_id] = vlen as u32
        } else if eq7(line_buf, k0, klen, 114u8, 115u8, 112u8, 102u8, 105u8, 108u8, 101u8) { // rspfile
          rule_rsp_off[blk_id] = voff; rule_rsp_len[blk_id] = vlen as u32
        } else if eq6(line_buf, k0, klen, 114u8, 101u8, 115u8, 116u8, 97u8, 116u8) { // restat
          rule_restat_off[blk_id] = voff; rule_restat_len[blk_id] = vlen as u32
        } else if eq4(line_buf, k0, klen, 99u8, 111u8, 115u8, 116u8) { // cost
          if !parse_i64_slice(line_buf, p, vlen, &mut iv_a) || iv_a[0usize] < 0i64 || iv_a[0usize] > 1000000i64 {
            inc_stack_used[0usize] = prev_stack_used; return ERR_SYNTAX
          }
          rule_cost[blk_id] = iv_a[0usize] as i32
        }
        // Other standard rule keys (deps, rspfile_content, generator, msvc_deps_prefix) accepted cleanly
      } else if blk_kind == 2i32 {
        // Pool variable: depth = <pos int>
        if !eq5(line_buf, k0, klen, 100u8, 101u8, 112u8, 116u8, 104u8) { // depth
          inc_stack_used[0usize] = prev_stack_used; return ERR_BAD_POOL
        }
        let erc: i32 = expand_ninja_str(
          line_buf, p, vlen, str_buf, scope_parent, scope_var_head,
          var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
          scope_id, 0usize, &bvar_noff, &bvar_nlen, &bvar_voff, &bvar_vlen, bvar_buf,
          sc_in, 0usize, sc_out, 0usize, sc_innl, 0usize, sc_outnl, 0usize,
          false, tok_buf, tok_cap, &mut elen_a
        )
        if erc != OK { inc_stack_used[0usize] = prev_stack_used; return erc }
        if !parse_i64_slice(tok_buf, 0usize, elen_a[0usize], &mut iv_a) || iv_a[0usize] <= 0i64 || iv_a[0usize] > 1000000i64 {
          inc_stack_used[0usize] = prev_stack_used; return ERR_BAD_POOL
        }
        if blk_id >= pool_depth.len() { inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY }
        pool_depth[blk_id] = iv_a[0usize] as i32
        pool_has_depth = true
      } else if blk_kind == 3i32 {
        // Fast path for literal "cost = <int>" (skips expand_ninja_str + bvar_buf copy)
        if klen == 4usize && eq4(line_buf, k0, 4usize, 99u8, 111u8, 115u8, 116u8) && !slice_has_byte(line_buf, p, vlen, 36u8) {
          if !parse_i64_slice(line_buf, p, vlen, &mut iv_a) || iv_a[0usize] < 0i64 || iv_a[0usize] > 1000000i64 {
            inc_stack_used[0usize] = prev_stack_used; return ERR_SYNTAX
          }
          blk_has_cost = true
          blk_cost_val = iv_a[0usize] as i32
          continue
        }
        // Build edge variable binding (eagerly expanded in current scope)
        if bvar_cnt >= 32usize { inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY }
        let erc: i32 = expand_ninja_str(
          line_buf, p, vlen, str_buf, scope_parent, scope_var_head,
          var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
          scope_id, bvar_cnt, &bvar_noff, &bvar_nlen, &bvar_voff, &bvar_vlen, bvar_buf,
          sc_in, 0usize, sc_out, 0usize, sc_innl, 0usize, sc_outnl, 0usize,
          false, tok_buf, tok_cap, &mut elen_a
        )
        if erc != OK { inc_stack_used[0usize] = prev_stack_used; return erc }
        let evlen: usize = elen_a[0usize]
        if bvar_used > bvar_cap || klen > bvar_cap - bvar_used || evlen > bvar_cap - bvar_used - klen || k0 > llen || klen > llen - k0 || evlen > tok_cap {
          inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY
        }
        for k in 0usize..klen {
          let dk: usize = bvar_used + k
          let sk: usize = k0 + k
          if dk >= bvar_cap || sk >= llen { inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY }
          bvar_buf[dk] = line_buf[sk]
        }
        bvar_noff[bvar_cnt] = bvar_used
        bvar_nlen[bvar_cnt] = klen
        bvar_used = bvar_used + klen
        for k in 0usize..evlen {
          let dk: usize = bvar_used + k
          if dk >= bvar_cap { inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY }
          bvar_buf[dk] = tok_buf[k]
        }
        bvar_voff[bvar_cnt] = bvar_used
        bvar_vlen[bvar_cnt] = evlen
        bvar_used = bvar_used + evlen
        bvar_cnt = bvar_cnt + 1usize
      }
      continue
    }

    // Top-level statement: read first word
    let w0: usize = p
    while p < llen {
      if !is_ident_char(line_buf[p]) { break }
      p = p + 1usize
    }
    let wlen: usize = p - w0
    if wlen == 0usize { inc_stack_used[0usize] = prev_stack_used; return ERR_SYNTAX }
    while p < llen {
      let wc: u8 = line_buf[p]
      if wc != 32u8 && wc != 9u8 { break }
      p = p + 1usize
    }

    // Check if variable assignment: "<ident> = <val>"
    if p < llen && line_buf[p] == 61u8 {
      p = p + 1usize
      while p < llen {
        let wc: u8 = line_buf[p]
        if wc != 32u8 && wc != 9u8 { break }
        p = p + 1usize
      }
      let mut vend: usize = llen
      while vend > p {
        let vp: usize = vend - 1usize
        if vp >= llen { break }
        let wc: u8 = line_buf[vp]
        if wc != 32u8 && wc != 9u8 { break }
        vend = vp
      }
      let erc: i32 = expand_ninja_str(
        line_buf, p, vend - p, str_buf, scope_parent, scope_var_head,
        var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
        scope_id, 0usize, &bvar_noff, &bvar_nlen, &bvar_voff, &bvar_vlen, bvar_buf,
        sc_in, 0usize, sc_out, 0usize, sc_innl, 0usize, sc_outnl, 0usize,
        false, tok_buf, tok_cap, &mut elen_a
      )
      if erc != OK { inc_stack_used[0usize] = prev_stack_used; return erc }
      let vrc: i32 = set_var(
        caps, meta, str_buf, scope_var_head,
        var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
        scope_id, line_buf, w0, wlen, tok_buf, 0usize, elen_a[0usize]
      )
      if vrc != OK { inc_stack_used[0usize] = prev_stack_used; return vrc }
      vc[0usize] = 0usize
      var_gen = var_gen + 1usize
      continue
    }

    // Keywords: rule, pool, build, default, include, subninja
    if eq4(line_buf, w0, wlen, 114u8, 117u8, 108u8, 101u8) { // rule
      let n0: usize = p
      while p < llen {
        if !is_ident_char(line_buf[p]) { break }
        p = p + 1usize
      }
      let nlen: usize = p - n0
      if nlen == 0usize { inc_stack_used[0usize] = prev_stack_used; return ERR_SYNTAX }
      if eq5(line_buf, n0, nlen, 112u8, 104u8, 111u8, 110u8, 121u8) { inc_stack_used[0usize] = prev_stack_used; return ERR_DUP_RULE }
      // Check duplicate in same scope
      let nr: usize = meta[6usize]
      if nr > rule_scope.len() || nr > rule_name_len.len() || nr > rule_name_off.len() { inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY }
      for ri in 0usize..nr {
        if rule_scope[ri] == scope_id && (rule_name_len[ri] as usize) == nlen {
          if slice_eq(str_buf, rule_name_off[ri] as usize, nlen, line_buf, n0, nlen) {
            inc_stack_used[0usize] = prev_stack_used; return ERR_DUP_RULE
          }
        }
      }
      if nr >= caps[7usize] || nr >= rule_cmd_off.len() || nr >= rule_cmd_len.len() || nr >= rule_depf_off.len() || nr >= rule_depf_len.len() || nr >= rule_desc_off.len() || nr >= rule_desc_len.len() || nr >= rule_pool_off.len() || nr >= rule_pool_len.len() || nr >= rule_rsp_off.len() || nr >= rule_rsp_len.len() || nr >= rule_restat_off.len() || nr >= rule_restat_len.len() || nr >= rule_cost.len() {
        inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY
      }
      if !str_intern(str_buf, caps[CAP_STR], meta, line_buf, n0, nlen, &mut off_tmp) {
        inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY
      }
      rule_name_off[nr] = off_tmp[0usize]
      rule_name_len[nr] = nlen as u32
      rule_scope[nr] = scope_id
      rule_cmd_off[nr] = 0u32; rule_cmd_len[nr] = 0u32
      rule_depf_off[nr] = 0u32; rule_depf_len[nr] = 0u32
      rule_desc_off[nr] = 0u32; rule_desc_len[nr] = 0u32
      rule_pool_off[nr] = 0u32; rule_pool_len[nr] = 0u32
      rule_rsp_off[nr] = 0u32; rule_rsp_len[nr] = 0u32
      rule_restat_off[nr] = 0u32; rule_restat_len[nr] = 0u32
      rule_cost[nr] = default_rule_cost(line_buf, n0, nlen)
      meta[6usize] = nr + 1usize
      blk_kind = 1i32
      blk_id = nr
      rule_has_cmd = false
      continue
    }

    if eq4(line_buf, w0, wlen, 112u8, 111u8, 111u8, 108u8) { // pool
      let n0: usize = p
      while p < llen {
        if !is_ident_char(line_buf[p]) { break }
        p = p + 1usize
      }
      let nlen: usize = p - n0
      if nlen == 0usize { inc_stack_used[0usize] = prev_stack_used; return ERR_BAD_POOL }
      if find_pool(meta, str_buf, pool_off, pool_len, line_buf, n0, nlen) >= 0i32 {
        inc_stack_used[0usize] = prev_stack_used; return ERR_DUP_POOL
      }
      let np: usize = meta[7usize]
      if np >= caps[8usize] || np >= pool_off.len() || np >= pool_len.len() || np >= pool_depth.len() { inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY }
      if !str_intern(str_buf, caps[CAP_STR], meta, line_buf, n0, nlen, &mut off_tmp) {
        inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY
      }
      pool_off[np] = off_tmp[0usize]
      pool_len[np] = nlen as u32
      pool_depth[np] = 0i32
      meta[7usize] = np + 1usize
      blk_kind = 2i32
      blk_id = np
      pool_has_depth = false
      continue
    }

    if eq5(line_buf, w0, wlen, 98u8, 117u8, 105u8, 108u8, 100u8) { // build
      let brc: i32 = parse_build_body(
        line_buf, p, llen, scope_id,
        caps, meta, str_buf, node_ht, node_off, node_len, node_prod, node_flags,
        rule_name_off, rule_name_len, rule_scope, rule_cost,
        scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
        edge_rule, edge_pool, edge_restat, edge_dur,
        edge_out_start, edge_exp_out_cnt, edge_imp_out_cnt,
        edge_in_start, edge_exp_in_cnt, edge_imp_in_cnt, edge_oo_in_cnt,
        edge_outs, edge_ins, edge_din_head, edge_cmd_hash, edge_desc_hash,
        tok_buf, tok_cap, &mut vc, &mut rule_cache, err_msg, err_len, &mut out_eid_a
      )
      if brc != OK { inc_stack_used[0usize] = prev_stack_used; return brc }
      blk_kind = 3i32
      blk_id = out_eid_a[0usize]
      blk_has_cost = false
      bvar_cnt = 0usize
      bvar_used = 0usize
      continue
    }

    if eq7(line_buf, w0, wlen, 100u8, 101u8, 102u8, 97u8, 117u8, 108u8, 116u8) { // default
      let mut lp: [usize; 1] = [p]
      let mut any_d: bool = false
      while lp[0usize] < llen {
        let mut p_d: usize = lp[0usize]
        while p_d < llen {
          let wc: u8 = line_buf[p_d]
          if wc != 32u8 && wc != 9u8 { break }
          p_d = p_d + 1usize
        }
        lp[0usize] = p_d
        if p_d >= llen { break }
        let trc: i32 = read_path_token(
          line_buf, llen, &mut lp, false, false,
          str_buf, scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
          scope_id, &mut vc, tok_buf, tok_cap, &mut elen_a
        )
        if trc != OK { inc_stack_used[0usize] = prev_stack_used; return trc }
        let tlen: usize = elen_a[0usize]
        if tlen > 0usize {
          let nid: i32 = intern_node(caps, meta, str_buf, node_ht, node_off, node_len, node_prod, node_flags, tok_buf, 0usize, tlen)
          if nid < 0i32 { inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY }
          let niu: usize = nid as usize
          if niu >= node_flags.len() { inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY }
          let dc: usize = meta[10usize]
          if dc < caps[1usize] && dc < defaults.len() {
            defaults[dc] = nid
            meta[10usize] = dc + 1usize
          }
          node_flags[niu] = node_flags[niu] | NF_DEFAULT
          any_d = true
        }
      }
      if !any_d { inc_stack_used[0usize] = prev_stack_used; return ERR_SYNTAX }
      continue
    }

    let is_inc_kw: bool = eq7(line_buf, w0, wlen, 105u8, 110u8, 99u8, 108u8, 117u8, 100u8, 101u8)
    let is_sub_kw: bool = eq8(line_buf, w0, wlen, 115u8, 117u8, 98u8, 110u8, 105u8, 110u8, 106u8, 97u8)
    if is_inc_kw || is_sub_kw {
      let is_sub: bool = is_sub_kw
      let mut lp: [usize; 1] = [p]
      let trc: i32 = read_path_token(
        line_buf, llen, &mut lp, false, false,
        str_buf, scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
        scope_id, &mut vc, tok_buf, tok_cap, &mut elen_a
      )
      if trc != OK || elen_a[0usize] == 0usize { inc_stack_used[0usize] = prev_stack_used; return ERR_SYNTAX }
      let plen: usize = elen_a[0usize]
      if plen >= 512usize { inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY }
      // Check virtual file table (pure, zero disk I/O inside parser)
      let mut found_vf: i32 = -1i32
      if vfile_cnt > vfile_nlen.len() || vfile_cnt > vfile_noff.len() || vfile_cnt > vfile_doff.len() || vfile_cnt > vfile_dlen.len() {
        inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY
      }
      for vi in 0usize..vfile_cnt {
        if vfile_nlen[vi] == plen && slice_eq(vfile_names, vfile_noff[vi], plen, tok_buf, 0usize, plen) {
          found_vf = vi as i32
          break
        }
      }
      if found_vf < 0i32 {
        inc_stack_used[0usize] = prev_stack_used
        return ERR_IO
      }
      let mut child_scope: i32 = scope_id
      if is_sub {
        let ns: usize = meta[9usize]
        if ns >= caps[10usize] || ns >= scope_parent.len() || ns >= scope_var_head.len() { inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY }
        scope_parent[ns] = scope_id
        scope_var_head[ns] = -1i32
        meta[9usize] = ns + 1usize
        child_scope = ns as i32
      }
      let vi: usize = found_vf as usize
      if vi >= vfile_cnt { inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY }
      let vdo: usize = vfile_doff[vi]
      let vdl: usize = vfile_dlen[vi]
      let vno: usize = vfile_noff[vi]
      let vnl: usize = vfile_nlen[vi]
      if vdo > vfile_data.len() || vdl > vfile_data.len() - vdo || vno > vfile_names.len() || vnl > vfile_names.len() - vno {
        inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY
      }
      let rrc: i32 = parse_ninja_buf(
        &vfile_data[vdo..(vdo + vdl)], vdl,
        &vfile_names[vno..(vno + vnl)], vnl,
        child_scope, inc_depth + 1usize,
        inc_stack_buf, inc_stack_off, inc_stack_len, inc_stack_used,
        vfile_cnt, vfile_names, vfile_noff, vfile_nlen, vfile_data, vfile_doff, vfile_dlen,
        caps, meta, str_buf, node_ht, node_off, node_len, node_prod, node_flags,
        pool_off, pool_len, pool_depth,
        rule_name_off, rule_name_len, rule_scope, rule_cmd_off, rule_cmd_len, rule_depf_off, rule_depf_len,
        rule_desc_off, rule_desc_len, rule_pool_off, rule_pool_len, rule_rsp_off, rule_rsp_len, rule_restat_off, rule_restat_len, rule_cost,
        scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
        edge_rule, edge_pool, edge_restat, edge_dur, edge_out_start, edge_exp_out_cnt, edge_imp_out_cnt,
        edge_in_start, edge_exp_in_cnt, edge_imp_in_cnt, edge_oo_in_cnt, edge_outs, edge_ins, edge_din_head,
        edge_cmd_hash, edge_desc_hash, defaults,
        line_buf, line_cap, tok_buf, tok_cap, bvar_buf, bvar_cap,
        sc_in, sc_out, sc_innl, sc_outnl, sc_exp, sc_cap, err_msg, err_len
      )
      if rrc != OK { inc_stack_used[0usize] = prev_stack_used; return rrc }
      continue
    }

    // Unknown top-level keyword
    inc_stack_used[0usize] = prev_stack_used
    return ERR_SYNTAX
  }

  // Finalize trailing open block at EOF
  if blk_kind == 1i32 && !rule_has_cmd {
    inc_stack_used[0usize] = prev_stack_used
    return ERR_SYNTAX
  }
  if blk_kind == 2i32 && !pool_has_depth {
    inc_stack_used[0usize] = prev_stack_used
    return ERR_BAD_POOL
  }
  if blk_kind == 3i32 {
    let frc: i32 = finalize_build_edge(
      blk_id, scope_id, caps, meta, str_buf, node_off, node_len, pool_off, pool_len,
      rule_cmd_off, rule_cmd_len, rule_depf_off, rule_depf_len, rule_desc_off, rule_desc_len,
      rule_pool_off, rule_pool_len, rule_rsp_off, rule_rsp_len, rule_restat_off, rule_restat_len, rule_cost,
      scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
      edge_rule, edge_pool, edge_restat, edge_dur, edge_out_start, edge_exp_out_cnt, edge_in_start, edge_exp_in_cnt,
      edge_outs, edge_ins, edge_cmd_hash, edge_desc_hash,
      bvar_cnt, &bvar_noff, &bvar_nlen, &bvar_voff, &bvar_vlen, bvar_buf,
      sc_in, sc_out, sc_innl, sc_outnl, sc_exp, sc_cap
    )
    if frc != OK { inc_stack_used[0usize] = prev_stack_used; return frc }
    if blk_has_cost && bvar_cnt == 0usize {
      if blk_id >= edge_dur.len() { inc_stack_used[0usize] = prev_stack_used; return ERR_CAPACITY }
      edge_dur[blk_id] = blk_cost_val
    }
  }

  inc_stack_used[0usize] = prev_stack_used
  OK
}

// ============================================================================
// Section 5: Validation, 3-Color DFS Cycle Detection, Dirty/Restat & Scheduler
// ============================================================================

fn validate_and_topo(
  check_inputs: i32,
  caps: &[usize], meta: &mut [usize], str_buf: &[u8],
  node_off: &[u32], node_len: &[u32], node_prod: &[i32], node_flags: &[u8],
  edge_out_start: &[u32], edge_outs: &[i32],
  edge_in_start: &[u32], edge_exp_in_cnt: &[u32], edge_imp_in_cnt: &[u32], edge_oo_in_cnt: &[u32],
  edge_ins: &[i32], edge_din_head: &[i32], din_node: &[i32], din_next: &[i32],
  defaults: &[i32],
  // Scratch arrays of size CAP_EDGES
  color: &mut [u8], dfs_edge: &mut [i32], dfs_stage: &mut [i32], dfs_din: &mut [i32],
  topo: &mut [i32],
  err_msg: &mut [u8], err_len: &mut [usize]
) -> i32 {
  if meta.len() < 20usize || caps.len() < 12usize || err_len.len() < 1usize { return ERR_CAPACITY }
  let n_edges: usize = meta[2usize]
  // 1. Validate default targets exist as build outputs
  let n_def: usize = meta[10usize]
  if n_def > defaults.len() || n_edges > color.len() || n_edges > edge_in_start.len() || n_edges > edge_exp_in_cnt.len() || n_edges > edge_imp_in_cnt.len() || n_edges > edge_oo_in_cnt.len() || n_edges > edge_din_head.len() || n_edges > topo.len() || n_edges > dfs_edge.len() || n_edges > dfs_stage.len() || n_edges > dfs_din.len() {
    return ERR_CAPACITY
  }
  for i in 0usize..n_def {
    let d_i: i32 = defaults[i]
    if d_i < 0i32 { return ERR_UNKNOWN_TARGET }
    let nid: usize = d_i as usize
    if nid >= node_prod.len() || nid >= node_off.len() || nid >= node_len.len() { return ERR_CAPACITY }
    if node_prod[nid] < 0i32 {
      let mut ep: [usize; 1] = [0usize]
      let _a1 = append_bytes(err_msg, 512usize, &mut ep, str_buf, node_off[nid] as usize, node_len[nid] as usize)
      err_len[0usize] = ep[0usize]
      return ERR_UNKNOWN_TARGET
    }
  }

  // 2. Validate required inputs if requested (1=manifest NF_EXISTS; pure)
  if check_inputs != 0i32 {
    for e in 0usize..n_edges {
      let is0: usize = edge_in_start[e] as usize
      let tot_in: usize = (edge_exp_in_cnt[e] + edge_imp_in_cnt[e] + edge_oo_in_cnt[e]) as usize
      if is0 > edge_ins.len() || tot_in > edge_ins.len() - is0 { return ERR_CAPACITY }
      for k in 0usize..tot_in {
        let ik: usize = is0 + k
        if ik >= edge_ins.len() { return ERR_CAPACITY }
        let ni: i32 = edge_ins[ik]
        if ni < 0i32 { return ERR_CAPACITY }
        let nid: usize = ni as usize
        if nid >= node_prod.len() || nid >= node_flags.len() || nid >= node_off.len() || nid >= node_len.len() { return ERR_CAPACITY }
        if node_prod[nid] < 0i32 && (node_flags[nid] & NF_EXISTS) == 0u8 {
          let mut ep: [usize; 1] = [0usize]
          let _a1 = append_bytes(err_msg, 512usize, &mut ep, str_buf, node_off[nid] as usize, node_len[nid] as usize)
          err_len[0usize] = ep[0usize]
          return ERR_MISSING_INPUT
        }
      }
    }
  }

  // 3. Iterative 3-color DFS (0=white, 1=gray, 2=black) + post-order topo sort
  for e in 0usize..n_edges { color[e] = 0u8 }
  let mut topo_cnt: usize = 0usize
  let cap_e: usize = caps[3usize]
  let lim_e: usize = if cap_e < dfs_edge.len() { cap_e } else { dfs_edge.len() }

  for start_e in 0usize..n_edges {
    if color[start_e] != 0u8 { continue }
    if dfs_edge.len() < 1usize || dfs_stage.len() < 1usize || dfs_din.len() < 1usize { return ERR_CAPACITY }
    let mut sp: usize = 0usize
    color[start_e] = 1u8
    dfs_edge[0usize] = start_e as i32
    dfs_stage[0usize] = 0i32
    dfs_din[0usize] = edge_din_head[start_e]
    sp = 1usize

    while sp > 0usize {
      let top: usize = sp - 1usize
      if top >= dfs_edge.len() || top >= dfs_stage.len() || top >= dfs_din.len() { return ERR_CAPACITY }
      let ui: i32 = dfs_edge[top]
      if ui < 0i32 { return ERR_CAPACITY }
      let u: usize = ui as usize
      if u >= n_edges { return ERR_CAPACITY }
      let is_u: usize = edge_in_start[u] as usize
      let tot_in: usize = (edge_exp_in_cnt[u] + edge_imp_in_cnt[u] + edge_oo_in_cnt[u]) as usize
      let mut next_pred: i32 = -1i32
      let mut st: usize = dfs_stage[top] as usize

      while st < tot_in {
        let k: usize = st
        st = st + 1usize
        let ik: usize = is_u + k
        if ik >= edge_ins.len() { return ERR_CAPACITY }
        let ni: i32 = edge_ins[ik]
        if ni < 0i32 { return ERR_CAPACITY }
        let nid: usize = ni as usize
        if nid >= node_prod.len() { return ERR_CAPACITY }
        let p: i32 = node_prod[nid]
        if p >= 0i32 {
          next_pred = p
          break
        }
      }
      dfs_stage[top] = st as i32
      if next_pred < 0i32 {
        let mut dk_i: i32 = dfs_din[top]
        while dk_i >= 0i32 {
          let dk: usize = dk_i as usize
          if dk >= din_next.len() || dk >= din_node.len() { return ERR_CAPACITY }
          dk_i = din_next[dk]
          let ni: i32 = din_node[dk]
          if ni < 0i32 { return ERR_CAPACITY }
          let nid: usize = ni as usize
          if nid >= node_prod.len() { return ERR_CAPACITY }
          let p: i32 = node_prod[nid]
          if p >= 0i32 {
            next_pred = p
            break
          }
        }
        dfs_din[top] = dk_i
      }

      if next_pred >= 0i32 {
        let v: usize = next_pred as usize
        if v >= n_edges { return ERR_CAPACITY }
        let cv: u8 = color[v]
        if cv == 1u8 {
          // Cycle detected! Reconstruct exact edge chain from stack
          let mut cyc_start: usize = 0usize
          if sp > dfs_edge.len() { return ERR_CAPACITY }
          for si in 0usize..sp {
            if dfs_edge[si] == next_pred { cyc_start = si; break }
          }
          let mut ep: [usize; 1] = [0usize]
          for si in cyc_start..sp {
            if si >= dfs_edge.len() { return ERR_CAPACITY }
            let ce_i: i32 = dfs_edge[si]
            if ce_i < 0i32 { return ERR_CAPACITY }
            let ce: usize = ce_i as usize
            if ce >= edge_out_start.len() { return ERR_CAPACITY }
            let eos: usize = edge_out_start[ce] as usize
            if eos >= edge_outs.len() { return ERR_CAPACITY }
            let out_ni: i32 = edge_outs[eos]
            if out_ni < 0i32 { return ERR_CAPACITY }
            let out_n: usize = out_ni as usize
            if out_n >= node_off.len() || out_n >= node_len.len() { return ERR_CAPACITY }
            let _a1 = append_bytes(err_msg, 512usize, &mut ep, str_buf, node_off[out_n] as usize, node_len[out_n] as usize)
            let _a2 = append_byte(err_msg, 512usize, &mut ep, 32u8)
            let _a3 = append_byte(err_msg, 512usize, &mut ep, 45u8)
            let _a4 = append_byte(err_msg, 512usize, &mut ep, 62u8)
            let _a5 = append_byte(err_msg, 512usize, &mut ep, 32u8)
          }
          if v >= edge_out_start.len() { return ERR_CAPACITY }
          let eos_v: usize = edge_out_start[v] as usize
          if eos_v >= edge_outs.len() { return ERR_CAPACITY }
          let first_ni: i32 = edge_outs[eos_v]
          if first_ni < 0i32 { return ERR_CAPACITY }
          let first_n: usize = first_ni as usize
          if first_n >= node_off.len() || first_n >= node_len.len() { return ERR_CAPACITY }
          let _a6 = append_bytes(err_msg, 512usize, &mut ep, str_buf, node_off[first_n] as usize, node_len[first_n] as usize)
          err_len[0usize] = ep[0usize]
          return ERR_CYCLE
        }
        if cv == 0u8 {
          if sp >= lim_e || sp >= dfs_edge.len() || sp >= dfs_stage.len() || sp >= dfs_din.len() { return ERR_CAPACITY }
          color[v] = 1u8
          dfs_edge[sp] = next_pred
          dfs_stage[sp] = 0i32
          dfs_din[sp] = edge_din_head[v]
          sp = sp + 1usize
        }
      } else {
        if topo_cnt >= n_edges { return ERR_CAPACITY }
        color[u] = 2u8
        topo[topo_cnt] = ui
        topo_cnt = topo_cnt + 1usize
        sp = sp - 1usize
      }
    }
  }
  OK
}

// Skew-heap comparison: if cp_mode, higher cp[a] wins (tie: smaller edge id);
// if FIFO mode, smaller edge id wins.
fn prio_better(a: i32, b: i32, cp: &[i64], cp_mode: bool) -> bool {
  if cp_mode {
    let ai: usize = a as usize
    let bi: usize = b as usize
    if a >= 0i32 && b >= 0i32 && ai < cp.len() && bi < cp.len() {
      let ca: i64 = cp[ai]
      let cb: i64 = cp[bi]
      if ca != cb { return ca > cb }
    }
  }
  a < b
}

// Iterative skew-heap merge (zero recursion, O(log N) amortized)
// Returns -1i32 on fail-closed bounds violation (caller propagates ERR_CAPACITY).
fn skew_merge(
  a0: i32, b0: i32, cp: &[i64], cp_mode: bool,
  hl: &mut [i32], hr: &mut [i32]
) -> i32 {
  if a0 < 0i32 { return b0 }
  if b0 < 0i32 { return a0 }
  let mut a: i32 = a0
  let mut b: i32 = b0
  if !prio_better(a, b, cp, cp_mode) {
    let t: i32 = a; a = b; b = t
  }
  let root: i32 = a
  let mut cur: i32 = a
  let mut cu: usize = cur as usize
  if cur < 0i32 || cu >= hl.len() || cu >= hr.len() { return -1i32 }
  a = hr[cu]
  hr[cu] = hl[cu]
  while a >= 0i32 && b >= 0i32 {
    if !prio_better(a, b, cp, cp_mode) {
      let t: i32 = a; a = b; b = t
    }
    hl[cu] = a
    cur = a
    cu = cur as usize
    if cur < 0i32 || cu >= hl.len() || cu >= hr.len() { return -1i32 }
    a = hr[cu]
    hr[cu] = hl[cu]
  }
  hl[cu] = if a >= 0i32 { a } else { b }
  root
}

fn schedule_dirty(
  cp_mode: bool, workers: i32,
  meta: &[usize], pool_depth: &[i32],
  edge_pool: &[i32], edge_dur: &[i32],
  dirty: &[u8], cp: &[i64],
  adj_head: &[i32], adj_to: &[i32], adj_next: &[i32],
  in_deg_orig: &[i32],
  // Scratch arrays
  in_deg: &mut [i32],
  hl: &mut [i32], hr: &mut [i32],
  pool_root: &mut [i32], pool_active: &mut [i32],
  run_end: &mut [i64], run_edge: &mut [i32],
  out_start: &mut [i64], out_end: &mut [i64]
) -> i64 {
  if meta.len() < 8usize { return -1i64 }
  let n_edges: usize = meta[2usize]
  let n_pools: usize = meta[7usize]
  if n_pools > pool_root.len() || n_pools > pool_active.len() || n_pools > pool_depth.len() { return -1i64 }
  if n_edges > dirty.len() || n_edges > in_deg_orig.len() || n_edges > in_deg.len() || n_edges > hl.len() || n_edges > hr.len() || n_edges > edge_pool.len() || n_edges > edge_dur.len() || n_edges > adj_head.len() || n_edges > out_start.len() || n_edges > out_end.len() || n_edges > run_end.len() || n_edges > run_edge.len() {
    return -1i64
  }
  for p in 0usize..n_pools {
    pool_root[p] = -1i32
    pool_active[p] = 0i32
  }
  for e in 0usize..n_edges {
    if dirty[e] != 0u8 {
      let idg: i32 = in_deg_orig[e]
      in_deg[e] = idg
      hl[e] = -1i32
      hr[e] = -1i32
      if idg == 0i32 {
        let ep_i: i32 = edge_pool[e]
        if ep_i < 0i32 { return -1i64 }
        let p: usize = ep_i as usize
        if p >= n_pools { return -1i64 }
        let mr: i32 = skew_merge(pool_root[p], e as i32, cp, cp_mode, hl, hr)
        if mr < 0i32 { return -1i64 }
        pool_root[p] = mr
      }
    }
  }

  let mut cur_time: i64 = 0i64
  let mut busy: i32 = 0i32
  let mut run_cnt: usize = 0usize

  while true {
    // Dispatch runnable jobs while workers available
    while busy < workers {
      let mut best_p: i32 = -1i32
      let mut best_e: i32 = -1i32
      for p in 0usize..n_pools {
        let r: i32 = pool_root[p]
        if r < 0i32 { continue }
        let pd: i32 = pool_depth[p]
        let cap_p: i32 = if pd <= 0i32 { workers } else { pd }
        if pool_active[p] >= cap_p { continue }
        if best_e < 0i32 || prio_better(r, best_e, cp, cp_mode) {
          best_e = r
          best_p = p as i32
        }
      }
      if best_e < 0i32 { break }
      let bp: usize = best_p as usize
      let be: usize = best_e as usize
      if bp >= n_pools || be >= n_edges { return -1i64 }
      let hl_be: i32 = hl[be]
      let hr_be: i32 = hr[be]
      let mr_pop: i32 = skew_merge(hl_be, hr_be, cp, cp_mode, hl, hr)
      if (hl_be >= 0i32 || hr_be >= 0i32) && mr_pop < 0i32 { return -1i64 }
      pool_root[bp] = mr_pop
      hl[be] = -1i32
      hr[be] = -1i32
      out_start[be] = cur_time
      let fin: i64 = cur_time + (edge_dur[be] as i64)
      out_end[be] = fin
      busy = busy + 1i32
      pool_active[bp] = pool_active[bp] + 1i32

      // Push (fin, best_e) into binary min-heap
      let mut idx: usize = run_cnt
      if idx >= run_end.len() || idx >= run_edge.len() { return -1i64 }
      run_end[idx] = fin
      run_edge[idx] = best_e
      run_cnt = run_cnt + 1usize
      while idx > 0usize {
        if idx >= run_end.len() || idx >= run_edge.len() { return -1i64 }
        let parent: usize = (idx - 1usize) / 2usize
        if parent >= run_end.len() || parent >= run_edge.len() { return -1i64 }
        let r_e_idx: i64 = run_end[idx]
        let r_e_par: i64 = run_end[parent]
        let r_i_idx: i32 = run_edge[idx]
        let r_i_par: i32 = run_edge[parent]
        if r_e_idx < r_e_par || (r_e_idx == r_e_par && r_i_idx < r_i_par) {
          run_end[parent] = r_e_idx; run_end[idx] = r_e_par
          run_edge[parent] = r_i_idx; run_edge[idx] = r_i_par
          idx = parent
        } else {
          break
        }
      }
    }

    if run_cnt == 0usize { break }
    if run_end.len() < 1usize || run_edge.len() < 1usize { return -1i64 }
    let next_t: i64 = run_end[0usize]
    cur_time = next_t

    // Pop all jobs finishing at next_t
    while run_cnt > 0usize && run_end[0usize] == next_t {
      let fe_i: i32 = run_edge[0usize]
      if fe_i < 0i32 { return -1i64 }
      let fe: usize = fe_i as usize
      if fe >= n_edges { return -1i64 }
      run_cnt = run_cnt - 1usize
      if run_cnt > 0usize {
        if run_cnt >= run_end.len() || run_cnt >= run_edge.len() { return -1i64 }
        run_end[0usize] = run_end[run_cnt]
        run_edge[0usize] = run_edge[run_cnt]
        let mut idx: usize = 0usize
        while true {
          if idx >= run_end.len() || idx >= run_edge.len() { return -1i64 }
          let l: usize = idx * 2usize + 1usize
          let r: usize = l + 1usize
          let mut sm: usize = idx
          let mut sm_e: i64 = run_end[idx]
          let mut sm_i: i32 = run_edge[idx]
          if l < run_cnt && l < run_end.len() && l < run_edge.len() {
            let l_e: i64 = run_end[l]
            let l_i: i32 = run_edge[l]
            if l_e < sm_e || (l_e == sm_e && l_i < sm_i) {
              sm = l; sm_e = l_e; sm_i = l_i
            }
          }
          if r < run_cnt && r < run_end.len() && r < run_edge.len() {
            let r_e: i64 = run_end[r]
            let r_i: i32 = run_edge[r]
            if r_e < sm_e || (r_e == sm_e && r_i < sm_i) {
              sm = r; sm_e = r_e; sm_i = r_i
            }
          }
          if sm != idx {
            let idx_e: i64 = run_end[idx]
            let idx_i: i32 = run_edge[idx]
            run_end[sm] = idx_e; run_end[idx] = sm_e
            run_edge[sm] = idx_i; run_edge[idx] = sm_i
            idx = sm
          } else {
            break
          }
        }
      }
      busy = busy - 1i32
      let fp_i: i32 = edge_pool[fe]
      if fp_i < 0i32 { return -1i64 }
      let fp: usize = fp_i as usize
      if fp >= n_pools { return -1i64 }
      pool_active[fp] = pool_active[fp] - 1i32

      // Unlock dependents
      let mut ai: i32 = adj_head[fe]
      while ai >= 0i32 {
        let aiu: usize = ai as usize
        if aiu >= adj_to.len() || aiu >= adj_next.len() { return -1i64 }
        let cu_i: i32 = adj_to[aiu]
        if cu_i < 0i32 { return -1i64 }
        let cu: usize = cu_i as usize
        if cu >= n_edges { return -1i64 }
        let nd: i32 = in_deg[cu] - 1i32
        in_deg[cu] = nd
        if nd == 0i32 {
          let cp_i: i32 = edge_pool[cu]
          if cp_i < 0i32 { return -1i64 }
          let cp_pool: usize = cp_i as usize
          if cp_pool >= n_pools { return -1i64 }
          let mr: i32 = skew_merge(pool_root[cp_pool], cu_i, cp, cp_mode, hl, hr)
          if mr < 0i32 { return -1i64 }
          pool_root[cp_pool] = mr
        }
        ai = adj_next[aiu]
      }
    }
  }
  cur_time
}

// Full planning pipeline: dirty propagation + restat pruning + critical-path DP
// + critical-path scheduler (and optional FIFO baseline) + canonical digest.
fn plan_and_schedule(
  clean_build: bool, want_fifo: bool, workers: i32,
  caps: &[usize], meta: &mut [usize],
  node_prod: &[i32], node_flags: &mut [u8],
  pool_depth: &[i32],
  edge_pool: &[i32], edge_restat: &[u8], edge_dur: &[i32],
  edge_out_start: &[u32], edge_exp_out_cnt: &[u32], edge_imp_out_cnt: &[u32],
  edge_in_start: &[u32], edge_exp_in_cnt: &[u32], edge_imp_in_cnt: &[u32], edge_oo_in_cnt: &[u32],
  edge_outs: &[i32], edge_ins: &[i32], edge_din_head: &[i32], din_node: &[i32], din_next: &[i32],
  edge_cmd_hash: &[u64], edge_desc_hash: &[u64],
  defaults: &[i32],
  topo: &[i32],
  // Scratch arrays
  wanted: &mut [u8], dirty: &mut [u8], restat_no_chg: &mut [u8],
  adj_head: &mut [i32], adj_to: &mut [i32], adj_next: &mut [i32],
  in_deg_orig: &mut [i32], last_seen: &mut [i32],
  cp: &mut [i64],
  in_deg: &mut [i32], hl: &mut [i32], hr: &mut [i32],
  pool_root: &mut [i32], pool_active: &mut [i32],
  run_end: &mut [i64], run_edge: &mut [i32],
  sched_start: &mut [i64], sched_end: &mut [i64],
  out_digest: &mut [u64]
) -> i32 {
  if meta.len() < 20usize || caps.len() < 12usize || out_digest.len() < 1usize { return ERR_CAPACITY }
  let n_edges: usize = meta[M_N_EDGES]
  let n_def: usize = meta[M_N_DEFAULTS]
  if n_def > defaults.len() || n_edges > wanted.len() || n_edges > dirty.len() || n_edges > restat_no_chg.len() || n_edges > adj_head.len() || n_edges > in_deg_orig.len() || n_edges > last_seen.len() || n_edges > cp.len() || n_edges > topo.len() || n_edges > edge_in_start.len() || n_edges > edge_exp_in_cnt.len() || n_edges > edge_imp_in_cnt.len() || n_edges > edge_oo_in_cnt.len() || n_edges > edge_out_start.len() || n_edges > edge_exp_out_cnt.len() || n_edges > edge_imp_out_cnt.len() || n_edges > edge_din_head.len() || n_edges > edge_restat.len() || n_edges > edge_dur.len() || n_edges > edge_cmd_hash.len() || n_edges > edge_desc_hash.len() || n_edges > sched_start.len() || n_edges > sched_end.len() {
    return ERR_CAPACITY
  }

  // 1. Determine wanted edges (if default targets exist, mark transitive closure; else all edges)
  if n_def == 0usize {
    for e in 0usize..n_edges { wanted[e] = 1u8 }
  } else {
    for e in 0usize..n_edges { wanted[e] = 0u8 }
    for i in 0usize..n_def {
      let di: i32 = defaults[i]
      if di < 0i32 { return ERR_CAPACITY }
      let dnid: usize = di as usize
      if dnid >= node_prod.len() { return ERR_CAPACITY }
      let pe: i32 = node_prod[dnid]
      if pe >= 0i32 {
        let peu: usize = pe as usize
        if peu >= n_edges { return ERR_CAPACITY }
        wanted[peu] = 1u8
      }
    }
    // Walk reverse topo to mark all transitive dependencies of default targets
    let mut ti: usize = n_edges
    while ti > 0usize {
      ti = ti - 1usize
      let ei: i32 = topo[ti]
      if ei < 0i32 { return ERR_CAPACITY }
      let e: usize = ei as usize
      if e >= n_edges { return ERR_CAPACITY }
      if wanted[e] == 0u8 { continue }
      let is0: usize = edge_in_start[e] as usize
      let tot_in: usize = (edge_exp_in_cnt[e] + edge_imp_in_cnt[e] + edge_oo_in_cnt[e]) as usize
      for k in 0usize..tot_in {
        let ik: usize = is0 + k
        if ik >= edge_ins.len() { return ERR_CAPACITY }
        let ni: i32 = edge_ins[ik]
        if ni < 0i32 { return ERR_CAPACITY }
        let nid: usize = ni as usize
        if nid >= node_prod.len() { return ERR_CAPACITY }
        let p: i32 = node_prod[nid]
        if p >= 0i32 {
          let pu: usize = p as usize
          if pu >= n_edges { return ERR_CAPACITY }
          wanted[pu] = 1u8
        }
      }
      let mut dk: i32 = edge_din_head[e]
      while dk >= 0i32 {
        let dku: usize = dk as usize
        if dku >= din_node.len() || dku >= din_next.len() { return ERR_CAPACITY }
        let ni: i32 = din_node[dku]
        if ni < 0i32 { return ERR_CAPACITY }
        let nid: usize = ni as usize
        if nid >= node_prod.len() { return ERR_CAPACITY }
        let p: i32 = node_prod[nid]
        if p >= 0i32 {
          let pu: usize = p as usize
          if pu >= n_edges { return ERR_CAPACITY }
          wanted[pu] = 1u8
        }
        dk = din_next[dku]
      }
    }
  }

  // 2. Dirty propagation + restat short-circuiting in topological order
  let mut dirty_cnt: usize = 0usize
  let mut restat_pruned: usize = 0usize
  for e in 0usize..n_edges {
    dirty[e] = 0u8
    restat_no_chg[e] = 0u8
    adj_head[e] = -1i32
    in_deg_orig[e] = 0i32
    last_seen[e] = -1i32
    cp[e] = 0i64
  }
  for ti in 0usize..n_edges {
    let ei: i32 = topo[ti]
    if ei < 0i32 { return ERR_CAPACITY }
    let e: usize = ei as usize
    if e >= n_edges { return ERR_CAPACITY }
    if wanted[e] == 0u8 { continue }
    let mut is_dirty: bool = clean_build
    let mut saw_restat_unchanged: bool = false
    let is0: usize = edge_in_start[e] as usize
    // Only explicit + implicit inputs trigger dirty (NOT order-only!)
    let trig_in: usize = (edge_exp_in_cnt[e] + edge_imp_in_cnt[e]) as usize
    for k in 0usize..trig_in {
      let ik: usize = is0 + k
      if ik >= edge_ins.len() { return ERR_CAPACITY }
      let ni: i32 = edge_ins[ik]
      if ni < 0i32 { return ERR_CAPACITY }
      let nid: usize = ni as usize
      if nid >= node_flags.len() || nid >= node_prod.len() { return ERR_CAPACITY }
      if (node_flags[nid] & NF_CHANGED) != 0u8 {
        is_dirty = true
      } else {
        let p: i32 = node_prod[nid]
        if p >= 0i32 {
          let pu: usize = p as usize
          if pu >= n_edges { return ERR_CAPACITY }
          if restat_no_chg[pu] != 0u8 { saw_restat_unchanged = true }
        }
      }
    }
    let mut dk: i32 = edge_din_head[e]
    while dk >= 0i32 {
      let dku: usize = dk as usize
      if dku >= din_node.len() || dku >= din_next.len() { return ERR_CAPACITY }
      let ni: i32 = din_node[dku]
      if ni < 0i32 { return ERR_CAPACITY }
      let nid: usize = ni as usize
      if nid >= node_flags.len() || nid >= node_prod.len() { return ERR_CAPACITY }
      if (node_flags[nid] & NF_CHANGED) != 0u8 {
        is_dirty = true
      } else {
        let p: i32 = node_prod[nid]
        if p >= 0i32 {
          let pu: usize = p as usize
          if pu >= n_edges { return ERR_CAPACITY }
          if restat_no_chg[pu] != 0u8 { saw_restat_unchanged = true }
        }
      }
      dk = din_next[dku]
    }

    if is_dirty {
      dirty[e] = 1u8
      dirty_cnt = dirty_cnt + 1usize
      let os0: usize = edge_out_start[e] as usize
      let ocnt: usize = (edge_exp_out_cnt[e] + edge_imp_out_cnt[e]) as usize
      let mut all_same: bool = edge_restat[e] != 0u8 && ocnt > 0usize
      if all_same {
        for k in 0usize..ocnt {
          let ok_i: usize = os0 + k
          if ok_i >= edge_outs.len() { return ERR_CAPACITY }
          let oni: i32 = edge_outs[ok_i]
          if oni < 0i32 { return ERR_CAPACITY }
          let on: usize = oni as usize
          if on >= node_flags.len() { return ERR_CAPACITY }
          if (node_flags[on] & NF_RESTAT_SAME) == 0u8 {
            all_same = false
            break
          }
        }
      }
      if all_same {
        restat_no_chg[e] = 1u8
      } else {
        for k in 0usize..ocnt {
          let ok_i: usize = os0 + k
          if ok_i >= edge_outs.len() { return ERR_CAPACITY }
          let oni: i32 = edge_outs[ok_i]
          if oni < 0i32 { return ERR_CAPACITY }
          let on: usize = oni as usize
          if on >= node_flags.len() { return ERR_CAPACITY }
          node_flags[on] = node_flags[on] | NF_CHANGED
        }
      }
    } else if saw_restat_unchanged {
      restat_pruned = restat_pruned + 1usize
    }
  }
  meta[M_DIRTY_EDGES] = dirty_cnt
  meta[M_RESTAT_PRUNED] = restat_pruned

  // 3. Build deduplicated forward consumer adjacency list over dirty subgraph
  let mut adj_cnt: usize = 0usize
  let cap_adj: usize = caps[CAP_ADJ]
  let adj_lim: usize = if cap_adj < adj_to.len() && cap_adj < adj_next.len() { cap_adj } else if adj_to.len() < adj_next.len() { adj_to.len() } else { adj_next.len() }
  for e in 0usize..n_edges {
    if dirty[e] == 0u8 { continue }
    let is0: usize = edge_in_start[e] as usize
    // All inputs (including order-only!) enforce ordering between dirty edges
    let tot_in: usize = (edge_exp_in_cnt[e] + edge_imp_in_cnt[e] + edge_oo_in_cnt[e]) as usize
    for k in 0usize..tot_in {
      let ik: usize = is0 + k
      if ik >= edge_ins.len() { return ERR_CAPACITY }
      let ni: i32 = edge_ins[ik]
      if ni < 0i32 { return ERR_CAPACITY }
      let nid: usize = ni as usize
      if nid >= node_prod.len() { return ERR_CAPACITY }
      let p: i32 = node_prod[nid]
      if p >= 0i32 {
        let pu: usize = p as usize
        if pu >= n_edges { return ERR_CAPACITY }
        if dirty[pu] != 0u8 && last_seen[pu] != (e as i32) {
          last_seen[pu] = e as i32
          if adj_cnt >= adj_lim || adj_cnt >= adj_to.len() || adj_cnt >= adj_next.len() { return ERR_CAPACITY }
          adj_to[adj_cnt] = e as i32
          adj_next[adj_cnt] = adj_head[pu]
          adj_head[pu] = adj_cnt as i32
          adj_cnt = adj_cnt + 1usize
          in_deg_orig[e] = in_deg_orig[e] + 1i32
        }
      }
    }
    let mut dk: i32 = edge_din_head[e]
    while dk >= 0i32 {
      let dku: usize = dk as usize
      if dku >= din_node.len() || dku >= din_next.len() { return ERR_CAPACITY }
      let ni: i32 = din_node[dku]
      if ni < 0i32 { return ERR_CAPACITY }
      let nid: usize = ni as usize
      if nid >= node_prod.len() { return ERR_CAPACITY }
      let p: i32 = node_prod[nid]
      if p >= 0i32 {
        let pu: usize = p as usize
        if pu >= n_edges { return ERR_CAPACITY }
        if dirty[pu] != 0u8 && last_seen[pu] != (e as i32) {
          last_seen[pu] = e as i32
          if adj_cnt >= adj_lim || adj_cnt >= adj_to.len() || adj_cnt >= adj_next.len() { return ERR_CAPACITY }
          adj_to[adj_cnt] = e as i32
          adj_next[adj_cnt] = adj_head[pu]
          adj_head[pu] = adj_cnt as i32
          adj_cnt = adj_cnt + 1usize
          in_deg_orig[e] = in_deg_orig[e] + 1i32
        }
      }
      dk = din_next[dku]
    }
  }
  meta[M_N_ADJ] = adj_cnt

  // 4. Critical-path DP (reverse topo order)
  let mut max_cp: i64 = 0i64
  let mut ti: usize = n_edges
  while ti > 0usize {
    ti = ti - 1usize
    let ei: i32 = topo[ti]
    if ei < 0i32 { return ERR_CAPACITY }
    let e: usize = ei as usize
    if e >= n_edges { return ERR_CAPACITY }
    if dirty[e] == 0u8 { continue }
    let mut best_succ: i64 = 0i64
    let mut ai: i32 = adj_head[e]
    while ai >= 0i32 {
      let aiu: usize = ai as usize
      if aiu >= adj_to.len() || aiu >= adj_next.len() { return ERR_CAPACITY }
      let ci: i32 = adj_to[aiu]
      if ci < 0i32 { return ERR_CAPACITY }
      let c: usize = ci as usize
      if c >= n_edges { return ERR_CAPACITY }
      let cc: i64 = cp[c]
      if cc > best_succ { best_succ = cc }
      ai = adj_next[aiu]
    }
    let v: i64 = (edge_dur[e] as i64) + best_succ
    cp[e] = v
    if v > max_cp { max_cp = v }
  }
  meta[M_CP_MAX] = max_cp as usize

  // 5. Optional FIFO baseline schedule
  if want_fifo {
    let fms: i64 = schedule_dirty(
      false, workers, meta, pool_depth, edge_pool, edge_dur, dirty, cp,
      adj_head, adj_to, adj_next, in_deg_orig,
      in_deg, hl, hr, pool_root, pool_active, run_end, run_edge, sched_start, sched_end
    )
    if fms < 0i64 { return ERR_CAPACITY }
    meta[M_FIFO_MAKESPAN] = fms as usize
  } else {
    meta[M_FIFO_MAKESPAN] = 0usize
  }

  // 6. Critical-path weighted priority schedule
  let ms: i64 = schedule_dirty(
    true, workers, meta, pool_depth, edge_pool, edge_dur, dirty, cp,
    adj_head, adj_to, adj_next, in_deg_orig,
    in_deg, hl, hr, pool_root, pool_active, run_end, run_edge, sched_start, sched_end
  )
  if ms < 0i64 { return ERR_CAPACITY }
  meta[M_MAKESPAN] = ms as usize

  // 7. Canonical 64-bit FNV-1a digest
  let mut h: u64 = fnv1a_init()
  h = fnv1a_u64(h, meta[M_N_NODES] as u64)
  h = fnv1a_u64(h, meta[M_N_EDGES] as u64)
  h = fnv1a_u64(h, meta[M_N_POOLS] as u64)
  h = fnv1a_u64(h, meta[M_DIRTY_EDGES] as u64)
  h = fnv1a_u64(h, meta[M_RESTAT_PRUNED] as u64)
  h = fnv1a_u64(h, meta[M_CP_MAX] as u64)
  h = fnv1a_u64(h, meta[M_MAKESPAN] as u64)
  for e in 0usize..n_edges {
    h = fnv1a_u64(h, edge_cmd_hash[e])
    h = fnv1a_u64(h, edge_desc_hash[e])
    h = fnv1a_u64(h, dirty[e] as u64)
    if dirty[e] != 0u8 {
      h = fnv1a_u64(h, sched_start[e] as u64)
      h = fnv1a_u64(h, sched_end[e] as u64)
    }
  }
  out_digest[0usize] = h
  OK
}

// ============================================================================
// Section 6: Synthetic Multi-Layer C++/Rust Build Graph Generator (for Bench)
// ============================================================================

fn app_sus(dst: &mut [u8], cap: usize, pos: &mut [usize], a: str, u: u64, b: str) -> bool {
  append_str(dst, cap, pos, a) && append_u64_dec(dst, cap, pos, u) && append_str(dst, cap, pos, b)
}

fn gen_bench_shard(
  shard_id: usize, n_targets: usize,
  ninja_buf: &mut [u8], ninja_cap: usize, out_nlen: &mut [usize],
  dep_buf: &mut [u8], dep_cap: usize, out_dlen: &mut [usize]
) -> bool {
  let mut np: [usize; 1] = [0usize]
  let mut dp: [usize; 1] = [0usize]

  if !app_sus(ninja_buf, ninja_cap, &mut np, "builddir = out/s", shard_id as u64, "\ncc = clang\ncxx = clang++\ncflags = -O2 -Wall\nldflags = -lm\n") { return false }
  if !append_str(ninja_buf, ninja_cap, &mut np, "pool codegen_pool\n  depth = 4\npool link_pool\n  depth = 2\n") { return false }
  if !append_str(ninja_buf, ninja_cap, &mut np, "rule gen\n  command = gen $in -o $out\n  restat = 1\n  pool = codegen_pool\n") { return false }
  if !append_str(ninja_buf, ninja_cap, &mut np, "rule cc\n  command = $cc $cflags -c $in -o $out\n  depfile = $out.d\n  deps = gcc\n") { return false }
  if !append_str(ninja_buf, ninja_cap, &mut np, "rule cxx\n  command = $cxx $cflags -c $in -o $out\n  depfile = $out.d\n") { return false }
  if !append_str(ninja_buf, ninja_cap, &mut np, "rule ar\n  command = ar rcs $out $in\n") { return false }
  if !append_str(ninja_buf, ninja_cap, &mut np, "rule link\n  command = $cxx $ldflags $in -o $out\n  pool = link_pool\n") { return false }

  // Layer breakdown summing to exact n_targets (requires n_targets >= 20):
  // 1 dir.stamp + n_gen + n_obj + n_lib + n_bin + 1 all = n_targets
  let rem: usize = n_targets - 2usize
  let n_gen: usize = (rem * 10usize) / 100usize
  let n_lib: usize = (rem * 12usize) / 100usize
  let n_bin: usize = (rem * 3usize) / 100usize
  let n_gen_eff: usize = if n_gen < 2usize { 2usize } else { n_gen }
  let n_lib_eff: usize = if n_lib < 2usize { 2usize } else { n_lib }
  let n_bin_eff: usize = if n_bin < 1usize { 1usize } else { n_bin }
  let n_obj_eff: usize = rem - n_gen_eff - n_lib_eff - n_bin_eff

  // 1. Order-only directory stamp
  if !append_str(ninja_buf, ninja_cap, &mut np, "build $builddir/dir.stamp: gen src/dir.cfg\n  cost = 2\n") { return false }

  // 2. Codegen headers (restat=1, pool=codegen_pool)
  for g in 0usize..n_gen_eff {
    if !app_sus(ninja_buf, ninja_cap, &mut np, "build $builddir/g", g as u64, ".h: gen src/i") { return false }
    if !append_u64_dec(ninja_buf, ninja_cap, &mut np, g as u64) { return false }
    if !append_str(ninja_buf, ninja_cap, &mut np, ".idl || $builddir/dir.stamp\n") { return false }
  }

  // 3. Object files (cc / cxx) with implicit generated header + order-only stamp
  for o in 0usize..n_obj_eff {
    let g_idx: usize = (o + shard_id) % n_gen_eff
    if !append_str(ninja_buf, ninja_cap, &mut np, "build $builddir/o") || !append_u64_dec(ninja_buf, ninja_cap, &mut np, o as u64) { return false }
    if (o & 1usize) == 0usize {
      if !append_str(ninja_buf, ninja_cap, &mut np, ".o: cc src/f") { return false }
    } else {
      if !append_str(ninja_buf, ninja_cap, &mut np, ".o: cxx src/f") { return false }
    }
    if !append_u64_dec(ninja_buf, ninja_cap, &mut np, o as u64) { return false }
    if !append_str(ninja_buf, ninja_cap, &mut np, ".c | $builddir/g") { return false }
    if !append_u64_dec(ninja_buf, ninja_cap, &mut np, g_idx as u64) { return false }
    if !append_str(ninja_buf, ninja_cap, &mut np, ".h || $builddir/dir.stamp\n") { return false }
    if (o & 7usize) == 0usize {
      let c_val: u64 = 12u64 + (((o + shard_id) % 9usize) as u64) * 3u64
      if !app_sus(ninja_buf, ninja_cap, &mut np, "  cost = ", c_val, "\n") { return false }
    }
    // Emit .d depfile line for every 4th object
    if (o & 3usize) == 0usize {
      let g2: usize = (g_idx + 1usize) % n_gen_eff
      if !app_sus(dep_buf, dep_cap, &mut dp, "out/s", shard_id as u64, "/o") { return false }
      if !append_u64_dec(dep_buf, dep_cap, &mut dp, o as u64) { return false }
      if !app_sus(dep_buf, dep_cap, &mut dp, ".o: out/s", shard_id as u64, "/g") { return false }
      if !append_u64_dec(dep_buf, dep_cap, &mut dp, g2 as u64) { return false }
      if !append_str(dep_buf, dep_cap, &mut dp, ".h \\\n  inc/common\\ hdr.h\n") { return false }
    }
  }

  // 4. Static libraries grouping objects
  for l in 0usize..n_lib_eff {
    if !app_sus(ninja_buf, ninja_cap, &mut np, "build $builddir/l", l as u64, ".a: ar") { return false }
    let mut k: usize = 0usize
    while k < 6usize {
      let oi: usize = (l * 6usize + k) % n_obj_eff
      if !app_sus(ninja_buf, ninja_cap, &mut np, " $builddir/o", oi as u64, ".o") { return false }
      k = k + 1usize
    }
    if !append_str(ninja_buf, ninja_cap, &mut np, "\n") { return false }
  }

  // 5. Binaries linking static libraries (pool=link_pool)
  for b in 0usize..n_bin_eff {
    if !app_sus(ninja_buf, ninja_cap, &mut np, "build $builddir/b", b as u64, ": link") { return false }
    for k in 0usize..4usize {
      let li: usize = (b * 4usize + k) % n_lib_eff
      if !app_sus(ninja_buf, ninja_cap, &mut np, " $builddir/l", li as u64, ".a") { return false }
    }
    if !append_str(ninja_buf, ninja_cap, &mut np, "\n") { return false }
  }

  // 6. Phony 'all' + default
  if !append_str(ninja_buf, ninja_cap, &mut np, "build all: phony") { return false }
  for b in 0usize..n_bin_eff {
    if !append_str(ninja_buf, ninja_cap, &mut np, " $builddir/b") { return false }
    if !append_u64_dec(ninja_buf, ninja_cap, &mut np, b as u64) { return false }
  }
  if !append_str(ninja_buf, ninja_cap, &mut np, "\ndefault all\n") { return false }

  out_nlen[0usize] = np[0usize]
  out_dlen[0usize] = dp[0usize]
  true
}

// Mark incremental changes + restat-unchanged nodes on a bench shard (zero alloc)
fn mark_bench_changes(
  shard_id: usize,
  meta: &[usize], str_buf: &[u8],
  node_off: &[u32], node_len: &[u32], node_prod: &[i32], node_flags: &mut [u8]
) -> i32 {
  let nn: usize = meta[M_N_NODES]
  for n in 0usize..nn {
    let off: usize = node_off[n] as usize
    let len: usize = node_len[n] as usize
    if node_prod[n] < 0i32 {
      // Mark ~25% of leaf source files as changed
      if ((n + shard_id) & 3usize) == 0usize {
        node_flags[n] = node_flags[n] | NF_CHANGED
      }
    } else if len >= 2usize && str_buf[off + len - 2usize] == 46u8 && str_buf[off + len - 1usize] == 104u8 {
      // Half of generated .h headers report restat-unchanged
      if (((n >> 1usize) + shard_id) & 1usize) == 0usize {
        node_flags[n] = node_flags[n] | NF_RESTAT_SAME
      }
    }
  }
  0i32
}

// ============================================================================
// Section 7: 24-Case Comprehensive Selftest (Exact 3-Way Parity)
// ============================================================================

fn copy_str_to(dst: &mut [u8], off: usize, s: str) -> usize {
  let n: usize = s.len()
  for i in 0usize..n { dst[off + i] = str_byte(s, i) }
  n
}

fn run_one_selftest_case(
  case_id: usize,
  ninja_src: str, dep_src: str,
  vf1_name: str, vf1_src: str,
  vf2_name: str, vf2_src: str,
  changed_csv: str, unchanged_csv: str, exists_csv: str,
  check_inputs: i32, workers: i32, want_fifo: bool,
  expect_rc: i32,
  out_case_digest: &mut [u64],
  out_meta: &mut [usize]
) -> bool {
  region tr {
    let cap_str: usize = 65536usize
    let cap_nodes: usize = 512usize
    let cap_ht: usize = 1024usize
    let cap_edges: usize = 256usize
    let cap_outs: usize = 512usize
    let cap_ins: usize = 1024usize
    let cap_dins: usize = 512usize
    let cap_rules: usize = 32usize
    let cap_pools: usize = 16usize
    let cap_vars: usize = 128usize
    let cap_scopes: usize = 32usize
    let cap_adj: usize = 1024usize

    let mut caps = alloc<usize>(12usize) in tr
    caps[0usize] = cap_str
    caps[1usize] = cap_nodes
    caps[2usize] = cap_ht
    caps[3usize] = cap_edges
    caps[4usize] = cap_outs
    caps[5usize] = cap_ins
    caps[6usize] = cap_dins
    caps[7usize] = cap_rules
    caps[8usize] = cap_pools
    caps[9usize] = cap_vars
    caps[10usize] = cap_scopes
    caps[11usize] = cap_adj

    let mut meta = alloc<usize>(20usize) in tr
    let mut str_buf = alloc<u8>(cap_str) in tr
    let mut node_ht = alloc<i32>(cap_ht) in tr
    let mut node_off = alloc<u32>(cap_nodes) in tr
    let mut node_len = alloc<u32>(cap_nodes) in tr
    let mut node_prod = alloc<i32>(cap_nodes) in tr
    let mut node_flags = alloc<u8>(cap_nodes) in tr
    let mut pool_off = alloc<u32>(cap_pools) in tr
    let mut pool_len = alloc<u32>(cap_pools) in tr
    let mut pool_depth = alloc<i32>(cap_pools) in tr
    let mut rule_name_off = alloc<u32>(cap_rules) in tr
    let mut rule_name_len = alloc<u32>(cap_rules) in tr
    let mut rule_scope = alloc<i32>(cap_rules) in tr
    let mut rule_cmd_off = alloc<u32>(cap_rules) in tr
    let mut rule_cmd_len = alloc<u32>(cap_rules) in tr
    let mut rule_depf_off = alloc<u32>(cap_rules) in tr
    let mut rule_depf_len = alloc<u32>(cap_rules) in tr
    let mut rule_desc_off = alloc<u32>(cap_rules) in tr
    let mut rule_desc_len = alloc<u32>(cap_rules) in tr
    let mut rule_pool_off = alloc<u32>(cap_rules) in tr
    let mut rule_pool_len = alloc<u32>(cap_rules) in tr
    let mut rule_rsp_off = alloc<u32>(cap_rules) in tr
    let mut rule_rsp_len = alloc<u32>(cap_rules) in tr
    let mut rule_restat_off = alloc<u32>(cap_rules) in tr
    let mut rule_restat_len = alloc<u32>(cap_rules) in tr
    let mut rule_cost = alloc<i32>(cap_rules) in tr
    let mut scope_parent = alloc<i32>(cap_scopes) in tr
    let mut scope_var_head = alloc<i32>(cap_scopes) in tr
    let mut var_name_off = alloc<u32>(cap_vars) in tr
    let mut var_name_len = alloc<u32>(cap_vars) in tr
    let mut var_val_off = alloc<u32>(cap_vars) in tr
    let mut var_val_len = alloc<u32>(cap_vars) in tr
    let mut var_hash = alloc<u64>(cap_vars) in tr
    let mut var_prev = alloc<i32>(cap_vars) in tr
    let mut edge_rule = alloc<i32>(cap_edges) in tr
    let mut edge_pool = alloc<i32>(cap_edges) in tr
    let mut edge_restat = alloc<u8>(cap_edges) in tr
    let mut edge_dur = alloc<i32>(cap_edges) in tr
    let mut edge_out_start = alloc<u32>(cap_edges) in tr
    let mut edge_exp_out_cnt = alloc<u32>(cap_edges) in tr
    let mut edge_imp_out_cnt = alloc<u32>(cap_edges) in tr
    let mut edge_in_start = alloc<u32>(cap_edges) in tr
    let mut edge_exp_in_cnt = alloc<u32>(cap_edges) in tr
    let mut edge_imp_in_cnt = alloc<u32>(cap_edges) in tr
    let mut edge_oo_in_cnt = alloc<u32>(cap_edges) in tr
    let mut edge_outs = alloc<i32>(cap_outs) in tr
    let mut edge_ins = alloc<i32>(cap_ins) in tr
    let mut edge_din_head = alloc<i32>(cap_edges) in tr
    let mut din_node = alloc<i32>(cap_dins) in tr
    let mut din_next = alloc<i32>(cap_dins) in tr
    let mut edge_cmd_hash = alloc<u64>(cap_edges) in tr
    let mut edge_desc_hash = alloc<u64>(cap_edges) in tr
    let mut defaults = alloc<i32>(cap_nodes) in tr

    let mut line_buf = alloc<u8>(4096usize) in tr
    let mut tok_buf = alloc<u8>(4096usize) in tr
    let mut bvar_buf = alloc<u8>(4096usize) in tr
    let mut sc_in = alloc<u8>(4096usize) in tr
    let mut sc_out = alloc<u8>(4096usize) in tr
    let mut sc_innl = alloc<u8>(4096usize) in tr
    let mut sc_outnl = alloc<u8>(4096usize) in tr
    let mut sc_exp = alloc<u8>(4096usize) in tr
    let mut err_msg = alloc<u8>(512usize) in tr
    let mut err_len = alloc<usize>(1usize) in tr
    let mut inc_sbuf = alloc<u8>(8192usize) in tr
    let mut inc_soff = alloc<usize>(MAX_INC_DEPTH) in tr
    let mut inc_slen = alloc<usize>(MAX_INC_DEPTH) in tr
    let mut inc_sused = alloc<usize>(1usize) in tr
    inc_sused[0usize] = 0usize

    let _ig = init_graph(
      caps, meta, str_buf, node_ht, pool_off, pool_len, pool_depth,
      rule_name_off, rule_name_len, rule_scope, rule_cmd_off, rule_cmd_len,
      rule_depf_off, rule_depf_len, rule_desc_off, rule_desc_len,
      rule_pool_off, rule_pool_len, rule_rsp_off, rule_rsp_len,
      rule_restat_off, rule_restat_len, rule_cost, scope_parent, scope_var_head
    )

    // Populate virtual files
    let mut vnames = alloc<u8>(512usize) in tr
    let mut vnoff = alloc<usize>(4usize) in tr
    let mut vnlen = alloc<usize>(4usize) in tr
    let mut vdata = alloc<u8>(4096usize) in tr
    let mut vdoff = alloc<usize>(4usize) in tr
    let mut vdlen = alloc<usize>(4usize) in tr
    let mut vcnt: usize = 0usize
    let mut vn_u: usize = 0usize
    let mut vd_u: usize = 0usize
    if vf1_name.len() > 0usize {
      vnoff[vcnt] = vn_u; vnlen[vcnt] = copy_str_to(vnames, vn_u, vf1_name); vn_u = vn_u + vnlen[vcnt]
      vdoff[vcnt] = vd_u; vdlen[vcnt] = copy_str_to(vdata, vd_u, vf1_src); vd_u = vd_u + vdlen[vcnt]
      vcnt = vcnt + 1usize
    }
    if vf2_name.len() > 0usize {
      vnoff[vcnt] = vn_u; vnlen[vcnt] = copy_str_to(vnames, vn_u, vf2_name); vn_u = vn_u + vnlen[vcnt]
      vdoff[vcnt] = vd_u; vdlen[vcnt] = copy_str_to(vdata, vd_u, vf2_src); vd_u = vd_u + vdlen[vcnt]
      vcnt = vcnt + 1usize
    }

    let mut nbuf = alloc<u8>(ninja_src.len() + 2usize) in tr
    let nlen: usize = copy_str_to(nbuf, 0usize, ninja_src)
    // Special NUL test on case 23
    if case_id == 23usize && nlen > 4usize {
      nbuf[nlen - 2usize] = 0u8
    }
    let mut fname = alloc<u8>(32usize) in tr
    let fnlen: usize = copy_str_to(fname, 0usize, "build.ninja")

    let mut rc: i32 = parse_ninja_buf(
      nbuf, nlen, fname, fnlen, 0i32, 0usize,
      inc_sbuf, inc_soff, inc_slen, inc_sused,
      vcnt, vnames, vnoff, vnlen, vdata, vdoff, vdlen,
      caps, meta, str_buf, node_ht, node_off, node_len, node_prod, node_flags,
      pool_off, pool_len, pool_depth,
      rule_name_off, rule_name_len, rule_scope, rule_cmd_off, rule_cmd_len, rule_depf_off, rule_depf_len,
      rule_desc_off, rule_desc_len, rule_pool_off, rule_pool_len, rule_rsp_off, rule_rsp_len, rule_restat_off, rule_restat_len, rule_cost,
      scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
      edge_rule, edge_pool, edge_restat, edge_dur, edge_out_start, edge_exp_out_cnt, edge_imp_out_cnt,
      edge_in_start, edge_exp_in_cnt, edge_imp_in_cnt, edge_oo_in_cnt, edge_outs, edge_ins, edge_din_head,
      edge_cmd_hash, edge_desc_hash, defaults,
      line_buf, 4096usize, tok_buf, 4096usize, bvar_buf, 4096usize,
      sc_in, sc_out, sc_innl, sc_outnl, sc_exp, 4096usize, err_msg, err_len
    )

    let mut dep_dig: [u64; 1] = [0u64]
    if rc == OK && dep_src.len() > 0usize {
      let mut dbuf = alloc<u8>(dep_src.len() + 1usize) in tr
      let dlen: usize = copy_str_to(dbuf, 0usize, dep_src)
      rc = parse_depfile_buf(
        dbuf, dlen, meta[M_N_EDGES] > 0usize,
        caps, meta, str_buf, node_ht, node_off, node_len, node_prod, node_flags,
        edge_din_head, din_node, din_next, tok_buf, 4096usize, &mut dep_dig
      )
    }

    // Apply CSV node flags: changed, unchanged (restat), exists
    if rc == OK && changed_csv.len() > 0usize {
      let mut cb = alloc<u8>(changed_csv.len() + 1usize) in tr
      let cl: usize = copy_str_to(cb, 0usize, changed_csv)
      let mut i: usize = 0usize
      while i < cl {
        let s0: usize = i
        while i < cl && cb[i] != 44u8 { i = i + 1usize }
        let nid: i32 = find_node(caps, str_buf, node_ht, node_off, node_len, cb, s0, i - s0)
        if nid >= 0i32 { node_flags[nid as usize] = node_flags[nid as usize] | NF_CHANGED }
        if i < cl { i = i + 1usize }
      }
    }
    if rc == OK && unchanged_csv.len() > 0usize {
      let mut ub = alloc<u8>(unchanged_csv.len() + 1usize) in tr
      let ul: usize = copy_str_to(ub, 0usize, unchanged_csv)
      let mut i: usize = 0usize
      while i < ul {
        let s0: usize = i
        while i < ul && ub[i] != 44u8 { i = i + 1usize }
        let nid: i32 = find_node(caps, str_buf, node_ht, node_off, node_len, ub, s0, i - s0)
        if nid >= 0i32 { node_flags[nid as usize] = node_flags[nid as usize] | NF_RESTAT_SAME }
        if i < ul { i = i + 1usize }
      }
    }
    if rc == OK && exists_csv.len() > 0usize {
      let mut eb = alloc<u8>(exists_csv.len() + 1usize) in tr
      let el: usize = copy_str_to(eb, 0usize, exists_csv)
      let mut i: usize = 0usize
      while i < el {
        let s0: usize = i
        while i < el && eb[i] != 44u8 { i = i + 1usize }
        let nid: i32 = find_node(caps, str_buf, node_ht, node_off, node_len, eb, s0, i - s0)
        if nid >= 0i32 { node_flags[nid as usize] = node_flags[nid as usize] | NF_EXISTS }
        if i < el { i = i + 1usize }
      }
    }

    let mut color = alloc<u8>(cap_edges) in tr
    let mut dfs_edge = alloc<i32>(cap_edges) in tr
    let mut dfs_stage = alloc<i32>(cap_edges) in tr
    let mut dfs_din = alloc<i32>(cap_edges) in tr
    let mut topo = alloc<i32>(cap_edges) in tr
    let mut plan_dig: [u64; 1] = [0u64]

    if rc == OK {
      rc = validate_and_topo(
        check_inputs, caps, meta, str_buf, node_off, node_len, node_prod, node_flags,
        edge_out_start, edge_outs, edge_in_start, edge_exp_in_cnt, edge_imp_in_cnt, edge_oo_in_cnt,
        edge_ins, edge_din_head, din_node, din_next, defaults,
        color, dfs_edge, dfs_stage, dfs_din, topo, err_msg, err_len
      )
    }

    if rc == OK {
      let mut wanted = alloc<u8>(cap_edges) in tr
      let mut dirty = alloc<u8>(cap_edges) in tr
      let mut restat_no_chg = alloc<u8>(cap_edges) in tr
      let mut adj_head = alloc<i32>(cap_edges) in tr
      let mut adj_to = alloc<i32>(cap_adj) in tr
      let mut adj_next = alloc<i32>(cap_adj) in tr
      let mut in_deg_orig = alloc<i32>(cap_edges) in tr
      let mut last_seen = alloc<i32>(cap_edges) in tr
      let mut cp = alloc<i64>(cap_edges) in tr
      let mut in_deg = alloc<i32>(cap_edges) in tr
      let mut hl = alloc<i32>(cap_edges) in tr
      let mut hr = alloc<i32>(cap_edges) in tr
      let mut pool_root = alloc<i32>(cap_pools) in tr
      let mut pool_active = alloc<i32>(cap_pools) in tr
      let mut run_end = alloc<i64>(cap_edges) in tr
      let mut run_edge = alloc<i32>(cap_edges) in tr
      let mut sched_start = alloc<i64>(cap_edges) in tr
      let mut sched_end = alloc<i64>(cap_edges) in tr
      let clean: bool = changed_csv.len() == 0usize
      rc = plan_and_schedule(
        clean, want_fifo, workers, caps, meta, node_prod, node_flags, pool_depth,
        edge_pool, edge_restat, edge_dur, edge_out_start, edge_exp_out_cnt, edge_imp_out_cnt,
        edge_in_start, edge_exp_in_cnt, edge_imp_in_cnt, edge_oo_in_cnt,
        edge_outs, edge_ins, edge_din_head, din_node, din_next, edge_cmd_hash, edge_desc_hash,
        defaults, topo, wanted, dirty, restat_no_chg, adj_head, adj_to, adj_next,
        in_deg_orig, last_seen, cp, in_deg, hl, hr, pool_root, pool_active,
        run_end, run_edge, sched_start, sched_end, &mut plan_dig
      )
    }

    for i in 0usize..20usize { out_meta[i] = meta[i] }
    let mut cd: u64 = fnv1a_init()
    cd = fnv1a_u64(cd, case_id as u64)
    cd = fnv1a_u64(cd, rc as u64)
    if rc == OK {
      cd = fnv1a_u64(cd, plan_dig[0usize])
      cd = fnv1a_u64(cd, dep_dig[0usize])
      cd = fnv1a_u64(cd, meta[M_FIFO_MAKESPAN] as u64)
    }
    out_case_digest[0usize] = cd
    rc == expect_rc
  }
}

fn run_selftest(use_color: bool) -> i32 {
  let mut passed: usize = 0usize
  let total: usize = 24usize
  let mut overall: u64 = fnv1a_init()
  let mut cd: [u64; 1] = [0u64]
  let mut m: [usize; 20] = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]

  // 1. basic_rule_build
  if run_one_selftest_case(1usize, "rule cc\n  command = gcc -c $in -o $out\nbuild a.o: cc a.c\n", "", "", "", "", "", "", "", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_N_EDGES] == 1usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 2. var_shadowing_top
  if run_one_selftest_case(2usize, "f = -O1\nrule cc\n  command = cc $f $in -o $out\nbuild a.o: cc a.c\nf = -O3\nbuild b.o: cc b.c\n", "", "", "", "", "", "", "", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_N_EDGES] == 2usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 3. var_shadowing_build
  if run_one_selftest_case(3usize, "f = -O1\nrule cc\n  command = cc $f $in -o $out\nbuild a.o: cc a.c\n  f = -O2 -g\nbuild b.o: cc b.c\n", "", "", "", "", "", "", "", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_N_EDGES] == 2usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 4. var_braces_and_escapes
  if run_one_selftest_case(4usize, "dir = out\nrule cc\n  command = echo $$ $${dir} ${dir} $in_newline $out_newline\nbuild ${dir}/a$ b.o: cc src/a$:b.c\n", "", "", "", "", "", "", "", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_N_EDGES] == 1usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 5. line_continuation & comments
  if run_one_selftest_case(5usize, "# header comment\nrule cc\n  command = cc $\n    -O2 $in -o $out\nbuild a.o: cc $\n    a.c\n", "", "", "", "", "", "", "", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_N_EDGES] == 1usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 6. multi_out_imp_out
  if run_one_selftest_case(6usize, "rule gen\n  command = gen $in $out\nbuild a.c a.h | a.map: gen a.idl\nbuild a.o: phony a.map\n", "", "", "", "", "", "", "", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_N_EDGES] == 2usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 7. imp_and_order_only (changing order-only dep does NOT make consumer dirty!)
  if run_one_selftest_case(7usize, "rule gen\n  command = mk $out\nrule cc\n  command = cc $in -o $out\nbuild dir.ok: gen dir.in\nbuild a.o: cc a.c | a.h || dir.ok\n", "", "", "", "", "", "dir.in", "", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_DIRTY_EDGES] == 1usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 8. pool_depth_throttle (link_pool depth=1 forces 3x35=105ms even with 4 workers!)
  if run_one_selftest_case(8usize, "pool lp\n  depth = 1\nrule link\n  command = ld $in -o $out\n  pool = lp\nbuild b1: link a.o\nbuild b2: link a.o\nbuild b3: link a.o\n", "", "", "", "", "", "", "", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_MAKESPAN] == 105usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 9. restat_pruning (g.h unchanged prunes a.o and app)
  if run_one_selftest_case(9usize, "rule gen\n  command = gen $in -o $out\n  restat = 1\nrule cc\n  command = cc $in -o $out\nbuild g.h: gen g.idl\nbuild a.o: cc a.c | g.h\nbuild app: phony a.o\n", "", "", "", "", "", "g.idl", "g.h", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_DIRTY_EDGES] == 1usize && m[M_RESTAT_PRUNED] == 1usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 10. restat_changed_propagates (g.h changed rebuilds all 3)
  if run_one_selftest_case(10usize, "rule gen\n  command = gen $in -o $out\n  restat = 1\nrule cc\n  command = cc $in -o $out\nbuild g.h: gen g.idl\nbuild a.o: cc a.c | g.h\nbuild app: phony a.o\n", "", "", "", "", "", "g.idl", "", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_DIRTY_EDGES] == 3usize && m[M_RESTAT_PRUNED] == 0usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 11. depfile_basic_and_cont
  if run_one_selftest_case(11usize, "", "a.o: a.c \\\n  b.h c.h\n", "", "", "", "", "", "", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_DEP_RULES] == 1usize && m[M_DEP_DEPS] == 3usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 12. depfile_escapes_multi_tgt
  if run_one_selftest_case(12usize, "", "a.o b.o: my\\ path/foo.h bar$$baz.h # tail\n", "", "", "", "", "", "", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_DEP_RULES] == 1usize && m[M_DEP_DEPS] == 2usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 13. depfile_merge_dirty (header in .d triggers rebuild of a.o)
  if run_one_selftest_case(13usize, "rule cc\n  command = cc $in -o $out\n  depfile = $out.d\nbuild a.o: cc a.c\nbuild b.o: cc b.c\n", "a.o: a.c inc/secret.h\n", "", "", "", "", "inc/secret.h", "", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_DIRTY_EDGES] == 1usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 14. include_shared_scope
  if run_one_selftest_case(14usize, "x = 1\ninclude inc.ninja\nbuild b.o: cc b.c\n", "", "inc.ninja", "x = 2\nrule cc\n  command = cc $x $in -o $out\nbuild a.o: cc a.c\n", "", "", "", "", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_N_EDGES] == 2usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 15. subninja_isolated_scope (subninja shadows x without leaking to parent)
  if run_one_selftest_case(15usize, "x = parent\nrule cc\n  command = cc $x $in -o $out\nsubninja sub.ninja\nbuild p.o: cc p.c\n", "", "sub.ninja", "x = child\nbuild c.o: cc c.c\n", "", "", "", "", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_N_EDGES] == 2usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 16. critical_path_beats_fifo (2 workers: 2 short jobs first in FIFO delay long chain!)
  // Jobs: s1(5), s2(5), c1(10)->c2(10)->c3(10) (chain=30).
  // FIFO with 2 workers: [0..5] s1,s2; [5..15] c1; [15..25] c2; [25..35] c3 => 35ms!
  // CP with 2 workers: [0..10] c1 + [0..5] s1 + [5..10] s2; [10..20] c2; [20..30] c3 => 30ms!
  if run_one_selftest_case(16usize, "rule t\n  command = run $out\nbuild s1: t\n  cost = 5\nbuild s2: t\n  cost = 5\nbuild c1: t\n  cost = 10\nbuild c2: t c1\n  cost = 10\nbuild c3: t c2\n  cost = 10\n", "", "", "", "", "", "", "", "", 0i32, 2i32, true, OK, &mut cd, &mut m) && m[M_MAKESPAN] == 30usize && m[M_FIFO_MAKESPAN] == 35usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 17. default_targets (only default target's subgraph planned)
  if run_one_selftest_case(17usize, "rule cc\n  command = cc $in -o $out\nbuild a.o: cc a.c\nbuild unused.o: cc u.c\ndefault a.o\n", "", "", "", "", "", "", "", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_DIRTY_EDGES] == 1usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 18. empty_graph
  if run_one_selftest_case(18usize, "# only comments\n\n", "", "", "", "", "", "", "", "", 0i32, 4i32, false, OK, &mut cd, &mut m) && m[M_N_EDGES] == 0usize && m[M_MAKESPAN] == 0usize {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 19. reject_cycle_3color
  if run_one_selftest_case(19usize, "rule cc\n  command = cc $in -o $out\nbuild a.o: cc c.o\nbuild b.o: cc a.o\nbuild c.o: cc b.o\n", "", "", "", "", "", "", "", "", 0i32, 4i32, false, ERR_CYCLE, &mut cd, &mut m) {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 20. reject_dup_output
  if run_one_selftest_case(20usize, "rule cc\n  command = cc $in -o $out\nbuild a.o: cc x.c\nbuild a.o: cc y.c\n", "", "", "", "", "", "", "", "", 0i32, 4i32, false, ERR_DUP_OUTPUT, &mut cd, &mut m) {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 21. reject_unknown_rule
  if run_one_selftest_case(21usize, "build a.o: no_such_rule a.c\n", "", "", "", "", "", "", "", "", 0i32, 4i32, false, ERR_UNKNOWN_RULE, &mut cd, &mut m) {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 22. reject_include_cycle
  if run_one_selftest_case(22usize, "include a.ninja\n", "", "a.ninja", "include b.ninja\n", "b.ninja", "include a.ninja\n", "", "", "", 0i32, 4i32, false, ERR_INCLUDE_CYCLE, &mut cd, &mut m) {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 23. reject_nul_byte (case_id 23 injects NUL into buffer)
  if run_one_selftest_case(23usize, "rule cc\n  command = cc $in -o $out\n", "", "", "", "", "", "", "", "", 0i32, 4i32, false, ERR_NUL_BYTE, &mut cd, &mut m) {
    passed = passed + 1usize; overall = fnv1a_u64(overall, cd[0usize])
  }
  // 24. reject_bad_pool_depth & missing_input (run both checks!)
  let ok24a: bool = run_one_selftest_case(24usize, "pool bad\n  depth = 0\n", "", "", "", "", "", "", "", "", 0i32, 4i32, false, ERR_BAD_POOL, &mut cd, &mut m)
  let d24a: u64 = cd[0usize]
  let ok24b: bool = run_one_selftest_case(25usize, "rule cc\n  command = cc $in -o $out\nbuild a.o: cc missing.c\n", "", "", "", "", "", "", "", "other.c", 1i32, 4i32, false, ERR_MISSING_INPUT, &mut cd, &mut m)
  let d24b: u64 = cd[0usize]
  if ok24a && ok24b {
    passed = passed + 1usize
    overall = fnv1a_u64(overall, d24a)
    overall = fnv1a_u64(overall, d24b)
  }

  let _ca = emit_ansi(use_color, if passed == total { "[1;32m" } else { "[1;31m" })
  let _s0 = write_out_str("SELFTEST ")
  let _s1 = write_out_i64(passed as i64)
  let _s2 = write_out_str("/")
  let _s3 = write_out_i64(total as i64)
  let _s4 = write_out_str(" digest=")
  let _s5 = write_out_hex64(overall)
  let _s6 = write_out_str("\n")
  let _cr = emit_ansi(use_color, "[0m")
  stdout_flush()
  if passed == total { 0i32 } else { 1i32 }
}

// ============================================================================
// Section 8: Matched-Core 50,000+ Target Benchmark (1c & 15c Zero-Alloc par for)
// ============================================================================

fn run_bench_worker_slice(
  w_start: usize, w_end: usize, workers: i32,
  caps: &[usize],
  all_ninja: &[u8], ninja_off: &[usize], ninja_len: &[usize],
  all_dep: &[u8], dep_off: &[usize], dep_len: &[usize],
  shard_digests: &mut [u64], shard_dirty: &mut [i64], shard_pruned: &mut [i64], shard_makespan: &mut [i64],
  shard_rc: &mut [i32]
) -> i32 {
  let c_str: usize = caps[CAP_STR]
  let c_nodes: usize = caps[CAP_NODES]
  let c_ht: usize = caps[CAP_HT]
  let c_edges: usize = caps[CAP_EDGES]
  let c_outs: usize = caps[CAP_OUTS]
  let c_ins: usize = caps[CAP_INS]
  let c_dins: usize = caps[CAP_DINS]
  let c_rules: usize = caps[CAP_RULES]
  let c_pools: usize = caps[CAP_POOLS]
  let c_vars: usize = caps[CAP_VARS]
  let c_scopes: usize = caps[CAP_SCOPES]
  let c_adj: usize = caps[CAP_ADJ]
  let mut err_len: [usize; 1] = [0usize]
  let mut inc_sused: [usize; 1] = [0usize]
  let mut dep_dig: [u64; 1] = [0u64]
  let mut plan_dig: [u64; 1] = [0u64]
  let fname: [u8; 11] = [98u8, 117u8, 105u8, 108u8, 100u8, 46u8, 110u8, 105u8, 110u8, 106u8, 97u8]
  let empty_u8: [u8; 1] = [0u8]
  let empty_usz: [usize; 1] = [0usize]

  region lr {
    let mut meta = alloc<usize>(20usize) in lr
    let mut str_buf = alloc<u8>(c_str) in lr
    let mut node_ht = alloc<i32>(c_ht) in lr
    let mut node_off = alloc<u32>(c_nodes) in lr
    let mut node_len = alloc<u32>(c_nodes) in lr
    let mut node_prod = alloc<i32>(c_nodes) in lr
    let mut node_flags = alloc<u8>(c_nodes) in lr
    let mut pool_off = alloc<u32>(c_pools) in lr
    let mut pool_len = alloc<u32>(c_pools) in lr
    let mut pool_depth = alloc<i32>(c_pools) in lr
    let mut rule_name_off = alloc<u32>(c_rules) in lr
    let mut rule_name_len = alloc<u32>(c_rules) in lr
    let mut rule_scope = alloc<i32>(c_rules) in lr
    let mut rule_cmd_off = alloc<u32>(c_rules) in lr
    let mut rule_cmd_len = alloc<u32>(c_rules) in lr
    let mut rule_depf_off = alloc<u32>(c_rules) in lr
    let mut rule_depf_len = alloc<u32>(c_rules) in lr
    let mut rule_desc_off = alloc<u32>(c_rules) in lr
    let mut rule_desc_len = alloc<u32>(c_rules) in lr
    let mut rule_pool_off = alloc<u32>(c_rules) in lr
    let mut rule_pool_len = alloc<u32>(c_rules) in lr
    let mut rule_rsp_off = alloc<u32>(c_rules) in lr
    let mut rule_rsp_len = alloc<u32>(c_rules) in lr
    let mut rule_restat_off = alloc<u32>(c_rules) in lr
    let mut rule_restat_len = alloc<u32>(c_rules) in lr
    let mut rule_cost = alloc<i32>(c_rules) in lr
    let mut scope_parent = alloc<i32>(c_scopes) in lr
    let mut scope_var_head = alloc<i32>(c_scopes) in lr
    let mut var_name_off = alloc<u32>(c_vars) in lr
    let mut var_name_len = alloc<u32>(c_vars) in lr
    let mut var_val_off = alloc<u32>(c_vars) in lr
    let mut var_val_len = alloc<u32>(c_vars) in lr
    let mut var_hash = alloc<u64>(c_vars) in lr
    let mut var_prev = alloc<i32>(c_vars) in lr
    let mut edge_rule = alloc<i32>(c_edges) in lr
    let mut edge_pool = alloc<i32>(c_edges) in lr
    let mut edge_restat = alloc<u8>(c_edges) in lr
    let mut edge_dur = alloc<i32>(c_edges) in lr
    let mut edge_out_start = alloc<u32>(c_edges) in lr
    let mut edge_exp_out_cnt = alloc<u32>(c_edges) in lr
    let mut edge_imp_out_cnt = alloc<u32>(c_edges) in lr
    let mut edge_in_start = alloc<u32>(c_edges) in lr
    let mut edge_exp_in_cnt = alloc<u32>(c_edges) in lr
    let mut edge_imp_in_cnt = alloc<u32>(c_edges) in lr
    let mut edge_oo_in_cnt = alloc<u32>(c_edges) in lr
    let mut edge_outs = alloc<i32>(c_outs) in lr
    let mut edge_ins = alloc<i32>(c_ins) in lr
    let mut edge_din_head = alloc<i32>(c_edges) in lr
    let mut din_node = alloc<i32>(c_dins) in lr
    let mut din_next = alloc<i32>(c_dins) in lr
    let mut edge_cmd_hash = alloc<u64>(c_edges) in lr
    let mut edge_desc_hash = alloc<u64>(c_edges) in lr
    let mut defaults = alloc<i32>(c_nodes) in lr
    let mut line_buf = alloc<u8>(2048usize) in lr
    let mut tok_buf = alloc<u8>(2048usize) in lr
    let mut bvar_buf = alloc<u8>(2048usize) in lr
    let mut sc_in = alloc<u8>(2048usize) in lr
    let mut sc_out = alloc<u8>(2048usize) in lr
    let mut sc_innl = alloc<u8>(2048usize) in lr
    let mut sc_outnl = alloc<u8>(2048usize) in lr
    let mut sc_exp = alloc<u8>(2048usize) in lr
    let mut err_msg = alloc<u8>(512usize) in lr
    let mut inc_sbuf = alloc<u8>(8192usize) in lr
    let mut inc_soff = alloc<usize>(MAX_INC_DEPTH) in lr
    let mut inc_slen = alloc<usize>(MAX_INC_DEPTH) in lr
    let mut color = alloc<u8>(c_edges) in lr
    let mut dfs_edge = alloc<i32>(c_edges) in lr
    let mut dfs_stage = alloc<i32>(c_edges) in lr
    let mut dfs_din = alloc<i32>(c_edges) in lr
    let mut topo = alloc<i32>(c_edges) in lr
    let mut wanted = alloc<u8>(c_edges) in lr
    let mut dirty = alloc<u8>(c_edges) in lr
    let mut restat_no_chg = alloc<u8>(c_edges) in lr
    let mut adj_head = alloc<i32>(c_edges) in lr
    let mut adj_to = alloc<i32>(c_adj) in lr
    let mut adj_next = alloc<i32>(c_adj) in lr
    let mut in_deg_orig = alloc<i32>(c_edges) in lr
    let mut last_seen = alloc<i32>(c_edges) in lr
    let mut cp = alloc<i64>(c_edges) in lr
    let mut in_deg = alloc<i32>(c_edges) in lr
    let mut hl = alloc<i32>(c_edges) in lr
    let mut hr = alloc<i32>(c_edges) in lr
    let mut pool_root = alloc<i32>(c_pools) in lr
    let mut pool_active = alloc<i32>(c_pools) in lr
    let mut run_end = alloc<i64>(c_edges) in lr
    let mut run_edge = alloc<i32>(c_edges) in lr
    let mut sched_start = alloc<i64>(c_edges) in lr
    let mut sched_end = alloc<i64>(c_edges) in lr

    for si in w_start..w_end {
      let lo: usize = si - w_start
      let irc: i32 = init_graph(
        caps, meta, str_buf, node_ht, pool_off, pool_len, pool_depth,
        rule_name_off, rule_name_len, rule_scope, rule_cmd_off, rule_cmd_len,
        rule_depf_off, rule_depf_len, rule_desc_off, rule_desc_len,
        rule_pool_off, rule_pool_len, rule_rsp_off, rule_rsp_len,
        rule_restat_off, rule_restat_len, rule_cost, scope_parent, scope_var_head
      )
      if irc != OK { shard_rc[lo] = irc; return irc }
      inc_sused[0usize] = 0usize
      let no0: usize = ninja_off[si]
      let nl0: usize = ninja_len[si]
      let do0: usize = dep_off[si]
      let dl0: usize = dep_len[si]
      let mut rc: i32 = parse_ninja_buf(
        &all_ninja[no0..(no0 + nl0)], nl0, &fname, 11usize, 0i32, 0usize,
        inc_sbuf, inc_soff, inc_slen, &mut inc_sused,
        0usize, &empty_u8, &empty_usz, &empty_usz, &empty_u8, &empty_usz, &empty_usz,
        caps, meta, str_buf, node_ht, node_off, node_len, node_prod, node_flags,
        pool_off, pool_len, pool_depth,
        rule_name_off, rule_name_len, rule_scope, rule_cmd_off, rule_cmd_len, rule_depf_off, rule_depf_len,
        rule_desc_off, rule_desc_len, rule_pool_off, rule_pool_len, rule_rsp_off, rule_rsp_len, rule_restat_off, rule_restat_len, rule_cost,
        scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
        edge_rule, edge_pool, edge_restat, edge_dur, edge_out_start, edge_exp_out_cnt, edge_imp_out_cnt,
        edge_in_start, edge_exp_in_cnt, edge_imp_in_cnt, edge_oo_in_cnt, edge_outs, edge_ins, edge_din_head,
        edge_cmd_hash, edge_desc_hash, defaults,
        line_buf, 2048usize, tok_buf, 2048usize, bvar_buf, 2048usize,
        sc_in, sc_out, sc_innl, sc_outnl, sc_exp, 2048usize, err_msg, &mut err_len
      )
      if rc == OK {
        rc = parse_depfile_buf(
          &all_dep[do0..(do0 + dl0)], dl0, true, caps, meta, str_buf,
          node_ht, node_off, node_len, node_prod, node_flags,
          edge_din_head, din_node, din_next, tok_buf, 2048usize, &mut dep_dig
        )
      }
      if rc == OK {
        let _mc = mark_bench_changes(si, meta, str_buf, node_off, node_len, node_prod, node_flags)
        rc = validate_and_topo(
          0i32, caps, meta, str_buf, node_off, node_len, node_prod, node_flags,
          edge_out_start, edge_outs, edge_in_start, edge_exp_in_cnt, edge_imp_in_cnt, edge_oo_in_cnt,
          edge_ins, edge_din_head, din_node, din_next, defaults,
          color, dfs_edge, dfs_stage, dfs_din, topo, err_msg, &mut err_len
        )
      }
      if rc == OK {
        rc = plan_and_schedule(
          false, false, workers, caps, meta, node_prod, node_flags, pool_depth,
          edge_pool, edge_restat, edge_dur, edge_out_start, edge_exp_out_cnt, edge_imp_out_cnt,
          edge_in_start, edge_exp_in_cnt, edge_imp_in_cnt, edge_oo_in_cnt,
          edge_outs, edge_ins, edge_din_head, din_node, din_next, edge_cmd_hash, edge_desc_hash,
          defaults, topo, wanted, dirty, restat_no_chg, adj_head, adj_to, adj_next,
          in_deg_orig, last_seen, cp, in_deg, hl, hr, pool_root, pool_active,
          run_end, run_edge, sched_start, sched_end, &mut plan_dig
        )
      }
      shard_rc[lo] = rc
      if rc != OK { return rc }
      shard_digests[lo] = fnv1a_u64(plan_dig[0usize], dep_dig[0usize])
      shard_dirty[lo] = meta[M_DIRTY_EDGES] as i64
      shard_pruned[lo] = meta[M_RESTAT_PRUNED] as i64
      shard_makespan[lo] = meta[M_MAKESPAN] as i64
    }
    OK
  }
}

fn run_bench(n_shards: usize, n_targets: usize, workers: i32, jobs: usize, use_color: bool) -> i32 {
  let n_lanes: usize = if jobs <= 1usize { 1usize } else { 64usize }
  let chunk: usize = (n_shards + n_lanes - 1usize) / n_lanes

  // Per-lane arena capacities (tightly sized for L2 cache locality; fail-closed if exceeded)
  let c_str: usize = if n_targets <= 1024usize { 40960usize } else { 81920usize }
  let c_nodes: usize = if n_targets <= 1024usize { 2560usize } else { 5120usize }
  let c_ht: usize = if n_targets <= 1024usize { 4096usize } else { 8192usize }
  let c_edges: usize = if n_targets <= 1024usize { 1024usize } else { 2048usize }
  let c_outs: usize = if n_targets <= 1024usize { 1024usize } else { 2048usize }
  let c_ins: usize = if n_targets <= 1024usize { 4096usize } else { 8192usize }
  let c_dins: usize = if n_targets <= 1024usize { 1024usize } else { 2048usize }
  let c_rules: usize = 16usize
  let c_pools: usize = 8usize
  let c_vars: usize = 32usize
  let c_scopes: usize = 8usize
  let c_adj: usize = if n_targets <= 1024usize { 4096usize } else { 8192usize }
  let ninja_cap: usize = if n_targets <= 1024usize { 106496usize } else { 212992usize }
  let dep_cap: usize = if n_targets <= 1024usize { 24576usize } else { 49152usize }

  region br {
    let mut caps = alloc<usize>(12usize) in br
    caps[CAP_STR] = c_str; caps[CAP_NODES] = c_nodes; caps[CAP_HT] = c_ht
    caps[CAP_EDGES] = c_edges; caps[CAP_OUTS] = c_outs; caps[CAP_INS] = c_ins
    caps[CAP_DINS] = c_dins; caps[CAP_RULES] = c_rules; caps[CAP_POOLS] = c_pools
    caps[CAP_VARS] = c_vars; caps[CAP_SCOPES] = c_scopes; caps[CAP_ADJ] = c_adj

    let mut shard_digests = alloc<u64>(n_lanes * chunk) in br
    let mut shard_dirty = alloc<i64>(n_lanes * chunk) in br
    let mut shard_pruned = alloc<i64>(n_lanes * chunk) in br
    let mut shard_makespan = alloc<i64>(n_lanes * chunk) in br
    let mut shard_rc = alloc<i32>(n_lanes * chunk) in br

    // Pre-generate all shard .ninja and .d corpora before timing
    let mut all_ninja = alloc<u8>(n_shards * ninja_cap) in br
    let mut ninja_off = alloc<usize>(n_shards) in br
    let mut ninja_len = alloc<usize>(n_shards) in br
    let mut all_dep = alloc<u8>(n_shards * dep_cap) in br
    let mut dep_off = alloc<usize>(n_shards) in br
    let mut dep_len = alloc<usize>(n_shards) in br
    let mut nl_tmp: [usize; 1] = [0usize]
    let mut dl_tmp: [usize; 1] = [0usize]
    let mut nu: usize = 0usize
    let mut du: usize = 0usize
    for si in 0usize..n_shards {
      ninja_off[si] = nu
      dep_off[si] = du
      if !gen_bench_shard(si, n_targets, &mut all_ninja[nu..(nu + ninja_cap)], ninja_cap, &mut nl_tmp, &mut all_dep[du..(du + dep_cap)], dep_cap, &mut dl_tmp) {
        let _e = write_err_str("ERR: benchmark generation capacity exceeded\n")
        return 1i32
      }
      ninja_len[si] = nl_tmp[0usize]
      dep_len[si] = dl_tmp[0usize]
      nu = nu + nl_tmp[0usize]
      du = du + dl_tmp[0usize]
    }

    let t0: i64 = now_ns() as i64
    if n_lanes == 1usize {
      let _r = run_bench_worker_slice(
        0usize, n_shards, workers, caps,
        all_ninja, ninja_off, ninja_len, all_dep, dep_off, dep_len,
        shard_digests, shard_dirty, shard_pruned, shard_makespan, shard_rc
      )
    } else {
      #tile(15, 15)
      par for lane in 0usize..n_lanes {
        for _d in 0usize..1usize {
          let s0: usize = lane * chunk
          let s1_raw: usize = s0 + chunk
          let s1: usize = if s1_raw < n_shards { s1_raw } else { n_shards }
          if s0 < s1 {
            let _r = run_bench_worker_slice(
              s0, s1, workers, caps,
              all_ninja, ninja_off, ninja_len, all_dep, dep_off, dep_len,
              &mut shard_digests[(lane * chunk)..((lane + 1usize) * chunk)],
              &mut shard_dirty[(lane * chunk)..((lane + 1usize) * chunk)],
              &mut shard_pruned[(lane * chunk)..((lane + 1usize) * chunk)],
              &mut shard_makespan[(lane * chunk)..((lane + 1usize) * chunk)],
              &mut shard_rc[(lane * chunk)..((lane + 1usize) * chunk)]
            )
          }
        }
      }
    }
    let t1: i64 = now_ns() as i64

    let mut total_dirty: i64 = 0i64
    let mut total_pruned: i64 = 0i64
    let mut total_ms: i64 = 0i64
    let mut digest: u64 = fnv1a_init()
    for si in 0usize..n_shards {
      if shard_rc[si] != OK {
        let _e = write_err_str("ERR: benchmark shard failed\n")
        return 1i32
      }
      digest = fnv1a_u64(digest, shard_digests[si])
      total_dirty = total_dirty + shard_dirty[si]
      total_pruned = total_pruned + shard_pruned[si]
      total_ms = total_ms + shard_makespan[si]
    }
    let elapsed_ms: f64 = ((t1 - t0) as f64) / 1000000.0
    let total_targets: i64 = (n_shards * n_targets) as i64

    let _ca = emit_ansi(use_color, "[1;36m")
    let _b0 = write_out_str("BENCH shards="); let _b1 = write_out_i64(n_shards as i64)
    let _b2 = write_out_str(" targets="); let _b3 = write_out_i64(total_targets)
    let _b4 = write_out_str(" jobs="); let _b5 = write_out_i64(jobs as i64)
    let _b6 = write_out_str(" dirty="); let _b7 = write_out_i64(total_dirty)
    let _b8 = write_out_str(" pruned="); let _b9 = write_out_i64(total_pruned)
    let _ba = write_out_str(" makespan_sum="); let _bb = write_out_i64(total_ms)
    let _bc = write_out_str(" ms="); let _bd = write_out_f64_2(elapsed_ms)
    let _be = write_out_str(" digest="); let _bf = write_out_hex64(digest)
    let _bg = write_out_str("\n")
    let _cr = emit_ansi(use_color, "[0m")
    stdout_flush()
    0i32
  }
}

// ============================================================================
// Section 9: CLI Commands (parse, depfile, plan, help, main)
// ============================================================================

fn emit_rc_err(rc: i32, err_msg: &[u8], err_len: usize) -> i32 {
  let _p = write_err_str("error: ")
  if rc == ERR_SYNTAX { let _e = write_err_str("syntax error") }
  else if rc == ERR_UNKNOWN_RULE { let _e = write_err_str("unknown rule") }
  else if rc == ERR_DUP_OUTPUT { let _e = write_err_str("duplicate build output") }
  else if rc == ERR_CYCLE { let _e = write_err_str("dependency cycle") }
  else if rc == ERR_MISSING_INPUT { let _e = write_err_str("missing required input") }
  else if rc == ERR_INCLUDE_CYCLE { let _e = write_err_str("include cycle") }
  else if rc == ERR_BAD_POOL { let _e = write_err_str("invalid pool depth") }
  else if rc == ERR_NUL_BYTE { let _e = write_err_str("NUL byte in input") }
  else if rc == ERR_IO { let _e = write_err_str("cannot read file") }
  else if rc == ERR_CAPACITY { let _e = write_err_str("capacity limit exceeded") }
  else if rc == ERR_UNKNOWN_TARGET { let _e = write_err_str("unknown default target") }
  else if rc == ERR_UNKNOWN_POOL { let _e = write_err_str("unknown pool") }
  else if rc == ERR_DUP_RULE { let _e = write_err_str("duplicate rule") }
  else if rc == ERR_DUP_POOL { let _e = write_err_str("duplicate pool") }
  else { let _e = write_err_str("plan failed") }
  if err_len > 0usize {
    let _c = write_err_str(": ")
    let _m = write_err_slice(err_msg, 0usize, err_len)
  }
  let _nl = write_err_str("\n")
  1i32
}

fn run_file_command(
  is_plan: bool,
  in_path: &[u8], in_plen: usize,
  has_dep: bool, dep_path: &[u8],
  changed_buf: &[u8], changed_len: usize,
  unchanged_buf: &[u8], unchanged_len: usize,
  check_fs: bool, workers: i32, use_color: bool
) -> i32 {
  region fr {
    let mut fbuf = alloc<u8>(MAX_FILE_BYTES) in fr
    let mut flen = alloc<usize>(1usize) in fr
    let rrc: i32 = read_all_file(in_path, fbuf, MAX_FILE_BYTES, flen)
    if rrc != OK {
      let empty: [u8; 1] = [0u8]
      return emit_rc_err(rrc, &empty, 0usize)
    }

    // Extract base_dir for relative include/subninja
    let mut base_len: usize = 0usize
    for i in 0usize..in_plen {
      if in_path[i] == 47u8 { base_len = i }
    }

    // Large single-graph arena supporting 65,536+ targets!
    let cap_str: usize = 8388608usize
    let cap_nodes: usize = 131072usize
    let cap_ht: usize = 262144usize
    let cap_edges: usize = 65536usize
    let cap_outs: usize = 131072usize
    let cap_ins: usize = 262144usize
    let cap_dins: usize = 131072usize
    let cap_rules: usize = 512usize
    let cap_pools: usize = 64usize
    let cap_vars: usize = 4096usize
    let cap_scopes: usize = 256usize
    let cap_adj: usize = 262144usize

    let mut caps = alloc<usize>(12usize) in fr
    caps[0usize] = cap_str
    caps[1usize] = cap_nodes
    caps[2usize] = cap_ht
    caps[3usize] = cap_edges
    caps[4usize] = cap_outs
    caps[5usize] = cap_ins
    caps[6usize] = cap_dins
    caps[7usize] = cap_rules
    caps[8usize] = cap_pools
    caps[9usize] = cap_vars
    caps[10usize] = cap_scopes
    caps[11usize] = cap_adj

    let mut meta = alloc<usize>(20usize) in fr
    let mut str_buf = alloc<u8>(cap_str) in fr
    let mut node_ht = alloc<i32>(cap_ht) in fr
    let mut node_off = alloc<u32>(cap_nodes) in fr
    let mut node_len = alloc<u32>(cap_nodes) in fr
    let mut node_prod = alloc<i32>(cap_nodes) in fr
    let mut node_flags = alloc<u8>(cap_nodes) in fr
    let mut pool_off = alloc<u32>(cap_pools) in fr
    let mut pool_len = alloc<u32>(cap_pools) in fr
    let mut pool_depth = alloc<i32>(cap_pools) in fr
    let mut rule_name_off = alloc<u32>(cap_rules) in fr
    let mut rule_name_len = alloc<u32>(cap_rules) in fr
    let mut rule_scope = alloc<i32>(cap_rules) in fr
    let mut rule_cmd_off = alloc<u32>(cap_rules) in fr
    let mut rule_cmd_len = alloc<u32>(cap_rules) in fr
    let mut rule_depf_off = alloc<u32>(cap_rules) in fr
    let mut rule_depf_len = alloc<u32>(cap_rules) in fr
    let mut rule_desc_off = alloc<u32>(cap_rules) in fr
    let mut rule_desc_len = alloc<u32>(cap_rules) in fr
    let mut rule_pool_off = alloc<u32>(cap_rules) in fr
    let mut rule_pool_len = alloc<u32>(cap_rules) in fr
    let mut rule_rsp_off = alloc<u32>(cap_rules) in fr
    let mut rule_rsp_len = alloc<u32>(cap_rules) in fr
    let mut rule_restat_off = alloc<u32>(cap_rules) in fr
    let mut rule_restat_len = alloc<u32>(cap_rules) in fr
    let mut rule_cost = alloc<i32>(cap_rules) in fr
    let mut scope_parent = alloc<i32>(cap_scopes) in fr
    let mut scope_var_head = alloc<i32>(cap_scopes) in fr
    let mut var_name_off = alloc<u32>(cap_vars) in fr
    let mut var_name_len = alloc<u32>(cap_vars) in fr
    let mut var_val_off = alloc<u32>(cap_vars) in fr
    let mut var_val_len = alloc<u32>(cap_vars) in fr
    let mut var_hash = alloc<u64>(cap_vars) in fr
    let mut var_prev = alloc<i32>(cap_vars) in fr
    let mut edge_rule = alloc<i32>(cap_edges) in fr
    let mut edge_pool = alloc<i32>(cap_edges) in fr
    let mut edge_restat = alloc<u8>(cap_edges) in fr
    let mut edge_dur = alloc<i32>(cap_edges) in fr
    let mut edge_out_start = alloc<u32>(cap_edges) in fr
    let mut edge_exp_out_cnt = alloc<u32>(cap_edges) in fr
    let mut edge_imp_out_cnt = alloc<u32>(cap_edges) in fr
    let mut edge_in_start = alloc<u32>(cap_edges) in fr
    let mut edge_exp_in_cnt = alloc<u32>(cap_edges) in fr
    let mut edge_imp_in_cnt = alloc<u32>(cap_edges) in fr
    let mut edge_oo_in_cnt = alloc<u32>(cap_edges) in fr
    let mut edge_outs = alloc<i32>(cap_outs) in fr
    let mut edge_ins = alloc<i32>(cap_ins) in fr
    let mut edge_din_head = alloc<i32>(cap_edges) in fr
    let mut din_node = alloc<i32>(cap_dins) in fr
    let mut din_next = alloc<i32>(cap_dins) in fr
    let mut edge_cmd_hash = alloc<u64>(cap_edges) in fr
    let mut edge_desc_hash = alloc<u64>(cap_edges) in fr
    let mut defaults = alloc<i32>(cap_nodes) in fr

    let mut line_buf = alloc<u8>(65536usize) in fr
    let mut tok_buf = alloc<u8>(65536usize) in fr
    let mut bvar_buf = alloc<u8>(65536usize) in fr
    let mut sc_in = alloc<u8>(65536usize) in fr
    let mut sc_out = alloc<u8>(65536usize) in fr
    let mut sc_innl = alloc<u8>(65536usize) in fr
    let mut sc_outnl = alloc<u8>(65536usize) in fr
    let mut sc_exp = alloc<u8>(65536usize) in fr
    let mut err_msg = alloc<u8>(512usize) in fr
    let mut err_len = alloc<usize>(1usize) in fr
    err_len[0usize] = 0usize
    let mut inc_sbuf = alloc<u8>(8192usize) in fr
    let mut inc_soff = alloc<usize>(MAX_INC_DEPTH) in fr
    let mut inc_slen = alloc<usize>(MAX_INC_DEPTH) in fr
    let mut inc_sused = alloc<usize>(1usize) in fr
    inc_sused[0usize] = 0usize

    let _ig = init_graph(
      caps, meta, str_buf, node_ht, pool_off, pool_len, pool_depth,
      rule_name_off, rule_name_len, rule_scope, rule_cmd_off, rule_cmd_len,
      rule_depf_off, rule_depf_len, rule_desc_off, rule_desc_len,
      rule_pool_off, rule_pool_len, rule_rsp_off, rule_rsp_len,
      rule_restat_off, rule_restat_len, rule_cost, scope_parent, scope_var_head
    )

    // Preload any disk include/subninja files transitively into virtual file table
    let mut vnames = alloc<u8>(8192usize) in fr
    let mut vnoff = alloc<usize>(MAX_VFILES) in fr
    let mut vnlen = alloc<usize>(MAX_VFILES) in fr
    let mut vdata = alloc<u8>(2097152usize) in fr
    let mut vdoff = alloc<usize>(MAX_VFILES) in fr
    let mut vdlen = alloc<usize>(MAX_VFILES) in fr
    let mut vcnt: usize = 0usize
    let mut vnu: usize = 0usize
    let mut vdu: usize = 0usize
    // Scan root + newly loaded virtual files for include/subninja directives
    let mut scan_idx: i32 = -1i32
    while scan_idx < (vcnt as i32) {
      let cur_len: usize = if scan_idx < 0i32 { flen[0usize] } else { vdlen[scan_idx as usize] }
      let cur_off: usize = if scan_idx < 0i32 { 0usize } else { vdoff[scan_idx as usize] }
      let mut sp: usize = 0usize
      while sp < cur_len {
        let mut ls: usize = sp
        while sp < cur_len && (if scan_idx < 0i32 { fbuf[sp] } else { vdata[cur_off + sp] }) != 10u8 { sp = sp + 1usize }
        let le: usize = sp
        if sp < cur_len { sp = sp + 1usize }
        // Check if line starts with "include " or "subninja "
        let mut p0: usize = ls
        let mut is_inc: bool = false
        if le - p0 > 8usize {
          let mut m1: bool = true
          let kw1: str = "include "
          for k in 0usize..8usize {
            let b: u8 = if scan_idx < 0i32 { fbuf[p0 + k] } else { vdata[cur_off + p0 + k] }
            if b != str_byte(kw1, k) { m1 = false; break }
          }
          if m1 { p0 = p0 + 8usize; is_inc = true }
        }
        if !is_inc && le - p0 > 9usize {
          let mut m2: bool = true
          let kw2: str = "subninja "
          for k in 0usize..9usize {
            let b: u8 = if scan_idx < 0i32 { fbuf[p0 + k] } else { vdata[cur_off + p0 + k] }
            if b != str_byte(kw2, k) { m2 = false; break }
          }
          if m2 { p0 = p0 + 9usize; is_inc = true }
        }
        if is_inc {
          while p0 < le && ((if scan_idx < 0i32 { fbuf[p0] } else { vdata[cur_off + p0] }) == 32u8) { p0 = p0 + 1usize }
          let mut pe: usize = le
          while pe > p0 {
            let b: u8 = if scan_idx < 0i32 { fbuf[pe - 1usize] } else { vdata[cur_off + pe - 1usize] }
            if b == 32u8 || b == 9u8 || b == 13u8 { pe = pe - 1usize } else { break }
          }
          let plen: usize = pe - p0
          if plen > 0usize && plen < 256usize && vcnt < MAX_VFILES {
            let mut relp = alloc<u8>(256usize) in fr
            for k in 0usize..plen {
              relp[k] = if scan_idx < 0i32 { fbuf[p0 + k] } else { vdata[cur_off + p0 + k] }
            }
            let mut already: bool = false
            for vi in 0usize..vcnt {
              if vnlen[vi] == plen && slice_eq(vnames, vnoff[vi], plen, relp, 0usize, plen) { already = true; break }
            }
            if !already {
              let mut full_p = alloc<u8>(1024usize) in fr
              let mut fp: [usize; 1] = [0usize]
              if relp[0usize] != 47u8 && base_len > 0usize {
                let _b0 = append_bytes(full_p, 1023usize, &mut fp, in_path, 0usize, base_len)
                let _b1 = append_str(full_p, 1023usize, &mut fp, "/")
              }
              let _b2 = append_bytes(full_p, 1023usize, &mut fp, relp, 0usize, plen)
              full_p[fp[0usize]] = 0u8
              let mut ilen = alloc<usize>(1usize) in fr
              let rem_cap: usize = 2097152usize - vdu
              if vnu + plen <= 8192usize && rem_cap > 0usize {
                let irc: i32 = read_all_file(full_p, &mut vdata[vdu..2097152usize], rem_cap, ilen)
                if irc == OK {
                  vnoff[vcnt] = vnu; vnlen[vcnt] = plen
                  for k in 0usize..plen { vnames[vnu + k] = relp[k] }
                  vnu = vnu + plen
                  vdoff[vcnt] = vdu; vdlen[vcnt] = ilen[0usize]
                  vdu = vdu + ilen[0usize]
                  vcnt = vcnt + 1usize
                }
              }
            }
          }
        }
      }
      scan_idx = scan_idx + 1i32
    }

    let mut rc: i32 = parse_ninja_buf(
      fbuf, flen[0usize], in_path, in_plen, 0i32, 0usize,
      inc_sbuf, inc_soff, inc_slen, inc_sused,
      vcnt, vnames, vnoff, vnlen, vdata, vdoff, vdlen,
      caps, meta, str_buf, node_ht, node_off, node_len, node_prod, node_flags,
      pool_off, pool_len, pool_depth,
      rule_name_off, rule_name_len, rule_scope, rule_cmd_off, rule_cmd_len, rule_depf_off, rule_depf_len,
      rule_desc_off, rule_desc_len, rule_pool_off, rule_pool_len, rule_rsp_off, rule_rsp_len, rule_restat_off, rule_restat_len, rule_cost,
      scope_parent, scope_var_head, var_name_off, var_name_len, var_val_off, var_val_len, var_hash, var_prev,
      edge_rule, edge_pool, edge_restat, edge_dur, edge_out_start, edge_exp_out_cnt, edge_imp_out_cnt,
      edge_in_start, edge_exp_in_cnt, edge_imp_in_cnt, edge_oo_in_cnt, edge_outs, edge_ins, edge_din_head,
      edge_cmd_hash, edge_desc_hash, defaults,
      line_buf, 65536usize, tok_buf, 65536usize, bvar_buf, 65536usize,
      sc_in, sc_out, sc_innl, sc_outnl, sc_exp, 65536usize, err_msg, err_len
    )
    if rc != OK { return emit_rc_err(rc, err_msg, err_len[0usize]) }

    let mut dep_dig: [u64; 1] = [0u64]
    if has_dep {
      let mut dlen = alloc<usize>(1usize) in fr
      let drc: i32 = read_all_file(dep_path, fbuf, MAX_FILE_BYTES, dlen)
      if drc != OK { return emit_rc_err(drc, err_msg, 0usize) }
      rc = parse_depfile_buf(
        fbuf, dlen[0usize], true, caps, meta, str_buf,
        node_ht, node_off, node_len, node_prod, node_flags,
        edge_din_head, din_node, din_next, tok_buf, 16384usize, &mut dep_dig
      )
      if rc != OK { return emit_rc_err(rc, err_msg, err_len[0usize]) }
    }

    if changed_len > 0usize {
      let mut i: usize = 0usize
      while i < changed_len {
        let s0: usize = i
        while i < changed_len && changed_buf[i] != 44u8 { i = i + 1usize }
        let nid: i32 = find_node(caps, str_buf, node_ht, node_off, node_len, changed_buf, s0, i - s0)
        if nid >= 0i32 { node_flags[nid as usize] = node_flags[nid as usize] | NF_CHANGED }
        if i < changed_len { i = i + 1usize }
      }
    }
    if unchanged_len > 0usize {
      let mut i: usize = 0usize
      while i < unchanged_len {
        let s0: usize = i
        while i < unchanged_len && unchanged_buf[i] != 44u8 { i = i + 1usize }
        let nid: i32 = find_node(caps, str_buf, node_ht, node_off, node_len, unchanged_buf, s0, i - s0)
        if nid >= 0i32 { node_flags[nid as usize] = node_flags[nid as usize] | NF_RESTAT_SAME }
        if i < unchanged_len { i = i + 1usize }
      }
    }

    let mut color = alloc<u8>(cap_edges) in fr
    let mut dfs_edge = alloc<i32>(cap_edges) in fr
    let mut dfs_stage = alloc<i32>(cap_edges) in fr
    let mut dfs_din = alloc<i32>(cap_edges) in fr
    let mut topo = alloc<i32>(cap_edges) in fr
    if check_fs {
      let nn: usize = meta[1usize]
      if nn > cap_nodes { return emit_rc_err(ERR_CAPACITY, err_msg, 0usize) }
      for nid in 0usize..nn {
        if node_prod[nid] < 0i32 {
          if file_exists_fs(str_buf, node_off[nid] as usize, node_len[nid] as usize) {
            node_flags[nid] = node_flags[nid] | NF_EXISTS
          }
        }
      }
    }
    let chk_m: i32 = if check_fs { 1i32 } else { 0i32 }
    rc = validate_and_topo(
      chk_m, caps, meta, str_buf, node_off, node_len, node_prod, node_flags,
      edge_out_start, edge_outs, edge_in_start, edge_exp_in_cnt, edge_imp_in_cnt, edge_oo_in_cnt,
      edge_ins, edge_din_head, din_node, din_next, defaults,
      color, dfs_edge, dfs_stage, dfs_din, topo, err_msg, err_len
    )
    if rc != OK { return emit_rc_err(rc, err_msg, err_len[0usize]) }

    let mut wanted = alloc<u8>(cap_edges) in fr
    let mut dirty = alloc<u8>(cap_edges) in fr
    let mut restat_no_chg = alloc<u8>(cap_edges) in fr
    let mut adj_head = alloc<i32>(cap_edges) in fr
    let mut adj_to = alloc<i32>(cap_adj) in fr
    let mut adj_next = alloc<i32>(cap_adj) in fr
    let mut in_deg_orig = alloc<i32>(cap_edges) in fr
    let mut last_seen = alloc<i32>(cap_edges) in fr
    let mut cp = alloc<i64>(cap_edges) in fr
    let mut in_deg = alloc<i32>(cap_edges) in fr
    let mut hl = alloc<i32>(cap_edges) in fr
    let mut hr = alloc<i32>(cap_edges) in fr
    let mut pool_root = alloc<i32>(cap_pools) in fr
    let mut pool_active = alloc<i32>(cap_pools) in fr
    let mut run_end = alloc<i64>(cap_edges) in fr
    let mut run_edge = alloc<i32>(cap_edges) in fr
    let mut sched_start = alloc<i64>(cap_edges) in fr
    let mut sched_end = alloc<i64>(cap_edges) in fr
    let mut plan_dig: [u64; 1] = [0u64]

    rc = plan_and_schedule(
      changed_len == 0usize, is_plan, workers, caps, meta, node_prod, node_flags, pool_depth,
      edge_pool, edge_restat, edge_dur, edge_out_start, edge_exp_out_cnt, edge_imp_out_cnt,
      edge_in_start, edge_exp_in_cnt, edge_imp_in_cnt, edge_oo_in_cnt,
      edge_outs, edge_ins, edge_din_head, din_node, din_next, edge_cmd_hash, edge_desc_hash,
      defaults, topo, wanted, dirty, restat_no_chg, adj_head, adj_to, adj_next,
      in_deg_orig, last_seen, cp, in_deg, hl, hr, pool_root, pool_active,
      run_end, run_edge, sched_start, sched_end, &mut plan_dig
    )
    if rc != OK { return emit_rc_err(rc, err_msg, err_len[0usize]) }

    let _ca = emit_ansi(use_color, "[1;36m")
    if is_plan {
      let _o0 = write_out_str("PLAN nodes="); let _o1 = write_out_i64(meta[M_N_NODES] as i64)
      let _o2 = write_out_str(" edges="); let _o3 = write_out_i64(meta[M_N_EDGES] as i64)
      let _o4 = write_out_str(" dirty="); let _o5 = write_out_i64(meta[M_DIRTY_EDGES] as i64)
      let _o6 = write_out_str(" pruned="); let _o7 = write_out_i64(meta[M_RESTAT_PRUNED] as i64)
      let _o8 = write_out_str(" cp="); let _o9 = write_out_i64(meta[M_CP_MAX] as i64)
      let _oa = write_out_str(" makespan="); let _ob = write_out_i64(meta[M_MAKESPAN] as i64)
      let _oc = write_out_str(" fifo="); let _od = write_out_i64(meta[M_FIFO_MAKESPAN] as i64)
      let _oe = write_out_str(" digest="); let _of = write_out_hex64(plan_dig[0usize])
      let _og = write_out_str("\n")
    } else {
      let _o0 = write_out_str("PARSE nodes="); let _o1 = write_out_i64(meta[M_N_NODES] as i64)
      let _o2 = write_out_str(" edges="); let _o3 = write_out_i64(meta[M_N_EDGES] as i64)
      let _o4 = write_out_str(" rules="); let _o5 = write_out_i64(meta[M_N_RULES] as i64)
      let _o6 = write_out_str(" pools="); let _o7 = write_out_i64(meta[M_N_POOLS] as i64)
      let _o8 = write_out_str(" digest="); let _o9 = write_out_hex64(plan_dig[0usize])
      let _oa = write_out_str("\n")
    }
    let _cr = emit_ansi(use_color, "[0m")
    stdout_flush()
    0i32
  }
}

fn run_depfile_command(in_path: &[u8], use_color: bool) -> i32 {
  region dr {
    let mut fbuf = alloc<u8>(MAX_FILE_BYTES) in dr
    let mut flen = alloc<usize>(1usize) in dr
    let rrc: i32 = read_all_file(in_path, fbuf, MAX_FILE_BYTES, flen)
    if rrc != OK {
      let empty: [u8; 1] = [0u8]
      return emit_rc_err(rrc, &empty, 0usize)
    }
    let mut caps = alloc<usize>(12usize) in dr
    caps[CAP_STR] = 16usize; caps[CAP_NODES] = 16usize; caps[CAP_HT] = 16usize
    caps[CAP_EDGES] = 16usize; caps[CAP_OUTS] = 16usize; caps[CAP_INS] = 16usize
    caps[CAP_DINS] = 16usize; caps[CAP_RULES] = 16usize; caps[CAP_POOLS] = 16usize
    caps[CAP_VARS] = 16usize; caps[CAP_SCOPES] = 16usize; caps[CAP_ADJ] = 16usize
    let mut meta = alloc<usize>(20usize) in dr
    for i in 0usize..20usize { meta[i] = 0usize }
    let mut d_str = alloc<u8>(16usize) in dr
    let mut d_ht = alloc<i32>(16usize) in dr
    let mut d_off = alloc<u32>(16usize) in dr
    let mut d_len = alloc<u32>(16usize) in dr
    let mut d_prod = alloc<i32>(16usize) in dr
    let mut d_flags = alloc<u8>(16usize) in dr
    let mut d_dinh = alloc<i32>(16usize) in dr
    let mut d_dn = alloc<i32>(16usize) in dr
    let mut d_dnx = alloc<i32>(16usize) in dr
    let mut tok_buf = alloc<u8>(16384usize) in dr
    let mut dig: [u64; 1] = [0u64]
    let rc: i32 = parse_depfile_buf(
      fbuf, flen[0usize], false, caps, meta, d_str,
      d_ht, d_off, d_len, d_prod, d_flags,
      d_dinh, d_dn, d_dnx, tok_buf, 16384usize, &mut dig
    )
    if rc != OK {
      let empty: [u8; 1] = [0u8]
      return emit_rc_err(rc, &empty, 0usize)
    }
    let _ca = emit_ansi(use_color, "[1;36m")
    let _o0 = write_out_str("DEPFILE rules="); let _o1 = write_out_i64(meta[M_DEP_RULES] as i64)
    let _o2 = write_out_str(" deps="); let _o3 = write_out_i64(meta[M_DEP_DEPS] as i64)
    let _o4 = write_out_str(" digest="); let _o5 = write_out_hex64(dig[0usize])
    let _o6 = write_out_str("\n")
    let _cr = emit_ansi(use_color, "[0m")
    stdout_flush()
    0i32
  }
}

fn print_help(use_color: bool) -> i32 {
  let _ca = emit_ansi(use_color, "[1;36m")
  let _h0 = write_out_str("phase_ninja - Pure-Phase Zero-Unsafe Ninja Build Parser, Depfile Scanner & Critical-Path Scheduler\n")
  let _cr = emit_ansi(use_color, "[0m")
  let _h1 = write_out_str("Usage:\n")
  let _h2 = write_out_str("  phase_ninja selftest [--no-color]\n")
  let _h3 = write_out_str("  phase_ninja parse <file.ninja> [--no-color]\n")
  let _h4 = write_out_str("  phase_ninja depfile <file.d> [--no-color]\n")
  let _h5 = write_out_str("  phase_ninja plan <file.ninja> [--depfile <f.d>] [--changed a,b] [--unchanged a] [--workers N] [--check-fs] [--no-color]\n")
  let _h6 = write_out_str("  phase_ninja bench [--shards N] [--targets M] [--workers W] [--jobs 1|15] [--no-color]\n")
  stdout_flush()
  0i32
}

fn main() -> i32 {
  let mut use_color: bool = !has_no_color_env()
  let mut mode: i32 = 0i32 // 0=help, 1=selftest, 2=parse, 3=plan, 4=depfile, 5=bench
  let mut has_in: bool = false
  let mut in_plen: usize = 0usize
  let mut has_dep: bool = false
  let mut changed_len: usize = 0usize
  let mut unchanged_len: usize = 0usize
  let mut check_fs: bool = false
  let mut workers: i32 = 8i32
  let mut n_shards: usize = 128usize
  let mut n_targets: usize = 1000usize
  let mut jobs: usize = 1usize

  region mr {
    let mut abuf = alloc<u8>(4096usize) in mr
    let mut in_path = alloc<u8>(1024usize) in mr
    let mut dep_path = alloc<u8>(1024usize) in mr
    let mut changed_buf = alloc<u8>(4096usize) in mr
    let mut unchanged_buf = alloc<u8>(4096usize) in mr
    let mut iv = alloc<i64>(1usize) in mr

    let argc: i64 = cli_arg_count()
    let mut ai: usize = 1usize
    while (ai as i64) < argc {
      let an: i64 = cli_arg_bytes(ai, abuf)
      if an <= 0i64 { ai = ai + 1usize; continue }
      let alen: usize = an as usize
      if buf_eq_str(abuf, alen, "--help") || buf_eq_str(abuf, alen, "-h") || (buf_eq_str(abuf, alen, "help") && mode == 0i32) {
        mode = 0i32
      } else if buf_eq_str(abuf, alen, "--no-color") {
        use_color = false
      } else if buf_eq_str(abuf, alen, "selftest") && mode == 0i32 {
        mode = 1i32
      } else if buf_eq_str(abuf, alen, "parse") && mode == 0i32 {
        mode = 2i32
      } else if buf_eq_str(abuf, alen, "plan") && mode == 0i32 {
        mode = 3i32
      } else if buf_eq_str(abuf, alen, "depfile") && mode == 0i32 {
        mode = 4i32
      } else if buf_eq_str(abuf, alen, "bench") && mode == 0i32 {
        mode = 5i32
      } else if buf_eq_str(abuf, alen, "--check-fs") {
        check_fs = true
      } else if buf_eq_str(abuf, alen, "--depfile") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --depfile requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, dep_path)
        if vn <= 0i64 || (vn as usize) >= 1023usize { let _e = write_err_str("ERR: invalid --depfile\n"); return 2i32 }
        dep_path[vn as usize] = 0u8
        has_dep = true
      } else if buf_eq_str(abuf, alen, "--changed") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --changed requires csv\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, changed_buf)
        if vn < 0i64 || (vn as usize) >= 4095usize { let _e = write_err_str("ERR: invalid --changed\n"); return 2i32 }
        changed_len = vn as usize
      } else if buf_eq_str(abuf, alen, "--unchanged") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --unchanged requires csv\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, unchanged_buf)
        if vn < 0i64 || (vn as usize) >= 4095usize { let _e = write_err_str("ERR: invalid --unchanged\n"); return 2i32 }
        unchanged_len = vn as usize
      } else if buf_eq_str(abuf, alen, "--workers") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --workers requires integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 || !parse_i64_slice(abuf, 0usize, vn as usize, iv) || iv[0usize] < 1i64 || iv[0usize] > 256i64 {
          let _e = write_err_str("ERR: --workers must be 1..256\n"); return 2i32
        }
        workers = iv[0usize] as i32
      } else if buf_eq_str(abuf, alen, "--shards") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --shards requires integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 || !parse_i64_slice(abuf, 0usize, vn as usize, iv) || iv[0usize] < 1i64 || iv[0usize] > 2000i64 {
          let _e = write_err_str("ERR: --shards must be 1..2000\n"); return 2i32
        }
        n_shards = iv[0usize] as usize
      } else if buf_eq_str(abuf, alen, "--targets") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --targets requires integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 || !parse_i64_slice(abuf, 0usize, vn as usize, iv) || iv[0usize] < 20i64 || iv[0usize] > 2000i64 {
          let _e = write_err_str("ERR: --targets must be 20..2000\n"); return 2i32
        }
        n_targets = iv[0usize] as usize
      } else if buf_eq_str(abuf, alen, "--jobs") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --jobs requires 1..15\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 || !parse_i64_slice(abuf, 0usize, vn as usize, iv) || iv[0usize] < 1i64 || iv[0usize] > 15i64 {
          let _e = write_err_str("ERR: --jobs must be 1..15\n"); return 2i32
        }
        jobs = iv[0usize] as usize
      } else if (mode == 2i32 || mode == 3i32 || mode == 4i32) && !has_in && abuf[0usize] != 45u8 {
        if alen >= 1023usize { let _e = write_err_str("ERR: path too long\n"); return 2i32 }
        for k in 0usize..alen { in_path[k] = abuf[k] }
        in_path[alen] = 0u8
        in_plen = alen
        has_in = true
      } else {
        let _e = write_err_str("ERR: unknown command or flag\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if mode == 0i32 { return print_help(use_color) }
    if mode == 1i32 { return run_selftest(use_color) }
    if mode == 5i32 { return run_bench(n_shards, n_targets, workers, jobs, use_color) }
    if !has_in {
      let _e = write_err_str("ERR: missing input file path\n")
      return 2i32
    }
    if mode == 4i32 { return run_depfile_command(in_path, use_color) }
    return run_file_command(mode == 3i32, in_path, in_plen, has_dep, dep_path, changed_buf, changed_len, unchanged_buf, unchanged_len, check_fs, workers, use_color)
  }
}
