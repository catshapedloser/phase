// phase_hcl.ph - Pure-Phase Zero-Unsafe HCL2 + .env + .ini Infrastructure Config
// Parser, Cycle-Detecting Expression/Variable Resolver, JSON Exporter, and
// Secret-Redacting Linter.
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 link + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, lseek, read, close, getenv, strlen)
// and GCD dispatch_apply_f for `par for`.

use std::env::{env_get_bytes};
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd};
// Zero extern "C", zero unsafe: pure safe Phase runtime builtins + std::env.

// ============================================================================
// 1. Constants & Error Codes
// ============================================================================

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const OK: i32 = 0i32
const ERR_SYNTAX: i32 = -1i32
const ERR_UNCLOSED_STRING: i32 = -2i32
const ERR_UNCLOSED_COMMENT: i32 = -3i32
const ERR_UNCLOSED_HEREDOC: i32 = -4i32
const ERR_UNCLOSED_INTERP: i32 = -5i32
const ERR_MAX_DEPTH: i32 = -6i32
const ERR_DUP_KEY: i32 = -7i32
const ERR_DUP_SECTION: i32 = -8i32
const ERR_CYCLE: i32 = -9i32
const ERR_UNDEF_REF: i32 = -10i32
const ERR_TYPE: i32 = -11i32
const ERR_CAPACITY: i32 = -12i32

const FMT_HCL: i32 = 0i32
const FMT_ENV: i32 = 1i32
const FMT_INI: i32 = 2i32

const MAX_DEPTH: usize = 32usize

// Node kinds in flat AST / Value arena
const NK_NULL: u8 = 0u8
const NK_BOOL: u8 = 1u8
const NK_NUM: u8 = 2u8
const NK_STR: u8 = 3u8
const NK_LIST: u8 = 4u8
const NK_OBJ: u8 = 5u8
const NK_VAR_REF: u8 = 6u8
const NK_LOCAL_REF: u8 = 7u8
const NK_TEMPLATE: u8 = 8u8
const NK_TERNARY: u8 = 9u8
const NK_EQ: u8 = 10u8
const NK_NEQ: u8 = 11u8
const NK_CONCAT: u8 = 12u8
const NK_BLOCK: u8 = 13u8
const NK_ENV_REF: u8 = 14u8

// Secret kinds
const SEC_NONE: i32 = 0i32
const SEC_AWS_KEY: i32 = 1i32
const SEC_GCP_KEY: i32 = 2i32
const SEC_PRIVATE_KEY: i32 = 3i32
const SEC_API_TOKEN: i32 = 4i32
const SEC_SECRET_KEY: i32 = 5i32

// Arena capacities per parse
const MAX_NODES: usize = 512usize
const MAX_ITEMS: usize = 512usize
const MAX_STR_BUF: usize = 16384usize
const MAX_SYMS: usize = 128usize
const MAX_OUT_BUF: usize = 16384usize
const MAX_WK_U: usize = 16384usize
const MAX_WK_B: usize = 4096usize

// ============================================================================
// 2. Low-level Helpers, I/O & Hashing
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_SYNTAX { return "ERR_SYNTAX" }
  if rc == ERR_UNCLOSED_STRING { return "ERR_UNCLOSED_STRING" }
  if rc == ERR_UNCLOSED_COMMENT { return "ERR_UNCLOSED_COMMENT" }
  if rc == ERR_UNCLOSED_HEREDOC { return "ERR_UNCLOSED_HEREDOC" }
  if rc == ERR_UNCLOSED_INTERP { return "ERR_UNCLOSED_INTERP" }
  if rc == ERR_MAX_DEPTH { return "ERR_MAX_DEPTH" }
  if rc == ERR_DUP_KEY { return "ERR_DUP_KEY" }
  if rc == ERR_DUP_SECTION { return "ERR_DUP_SECTION" }
  if rc == ERR_CYCLE { return "ERR_CYCLE" }
  if rc == ERR_UNDEF_REF { return "ERR_UNDEF_REF" }
  if rc == ERR_TYPE { return "ERR_TYPE" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  "ERR_UNKNOWN"
}

fn secret_kind_name(k: i32) -> str {
  if k == SEC_AWS_KEY { return "AWS_KEY" }
  if k == SEC_GCP_KEY { return "GCP_KEY" }
  if k == SEC_PRIVATE_KEY { return "PRIVATE_KEY" }
  if k == SEC_API_TOKEN { return "API_TOKEN" }
  if k == SEC_SECRET_KEY { return "SECRET_KEY" }
  "NONE"
}

fn fnv_byte(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), FNV_PRIME)
}

fn fnv_slice(h: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut x: u64 = h
  let mut i: usize = 0usize
  while i < len {
    x = wrapping_mul(x ^ (buf[off + i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  x
}

fn fnv_str(h: u64, s: str) -> u64 {
  let mut x: u64 = h
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n {
    x = wrapping_mul(x ^ (str_byte(s, i) as u64), FNV_PRIME)
    i = i + 1usize
  }
  x
}

fn write_u64_dec(dst: &mut [u8], off: usize, val: u64) -> usize {
  if val == 0u64 {
    dst[off] = 48u8
    return 1usize
  }
  let mut tmp: u64 = val
  let mut n: usize = 0usize
  let mut rev = alloc_stack_digits(val)
  let _r: u64 = rev
  // compute digits
  let mut v: u64 = val
  while v > 0u64 {
    n = n + 1usize
    v = v / 10u64
  }
  let mut idx: usize = n
  tmp = val
  while idx > 0usize {
    idx = idx - 1usize
    dst[off + idx] = (48u64 + (tmp % 10u64)) as u8
    tmp = tmp / 10u64
  }
  n
}

fn alloc_stack_digits(v: u64) -> u64 { v }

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
  }
}

fn stdout_slice(buf: &[u8], off: usize, len: usize) -> () {
  if len == 0usize { return }
  let _w: i64 = write_stdout_bytes(&buf[off..(off + len)])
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

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_hex_u64(v: u64) -> () {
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

fn stdout_fixed2(hundredths: u64) -> () {
  stdout_u64(hundredths / 100u64)
  let frac: u64 = hundredths % 100u64
  region r {
    let mut b = alloc<u8>(3usize) in r
    b[0usize] = 46u8
    b[1usize] = (48u64 + (frac / 10u64)) as u8
    b[2usize] = (48u64 + (frac % 10u64)) as u8
    let _w: i64 = write_stdout_bytes(&b[0usize..3usize])
  }
}

fn has_no_color_env() -> bool {
  region er {
    let mut v = alloc<u8>(64usize) in er
    return env_get_bytes("NO_COLOR", v) > 0i64
  }
}

fn read_file_all(path_z: &[u8], out: &mut [u8], cap: usize) -> i64 {
  let mut plen: usize = 0usize
  while plen < path_z.len() && path_z[plen] != 0u8 {
    plen = plen + 1usize
  }
  if plen == 0usize { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
    let _c: i32 = close_fd(fd)
    return -2i64
  }
  let need: usize = st_f[4usize] as usize
  if need > cap || need > out.len() { let _c: i32 = close_fd(fd); return -3i64 }
  let mut got: usize = 0usize
  while got < need {
    let rem: usize = need - got
    let n: i64 = read_fd_range(fd, &mut out[got..need], rem)
    if n <= 0i64 { let _c: i32 = close_fd(fd); return -4i64 }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  got as i64
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> usize {
  let mut i: usize = 0usize
  while i < n {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
  n
}

fn copy_str(dst: &mut [u8], doff: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n {
    dst[doff + i] = str_byte(s, i)
    i = i + 1usize
  }
  n
}

fn bytes_eq_same(a: &[u8], off1: usize, len1: usize, off2: usize, len2: usize) -> bool {
  if len1 != len2 { return false }
  let mut i: usize = 0usize
  while i < len1 {
    if a[off1 + i] != a[off2 + i] { return false }
    i = i + 1usize
  }
  true
}

fn sbuf_copy_self(sbuf: &mut [u8], sp: &mut [usize], off: usize, len: usize) -> i32
  requires sbuf.len() >= 16384usize && sp.len() >= 1usize
{
  let p: usize = sp[0usize]
  if p + len > 16384usize { return ERR_CAPACITY }
  let mut i: usize = 0usize
  while i < len {
    sbuf[p + i] = sbuf[off + i]
    i = i + 1usize
  }
  sp[0usize] = p + len
  p as i32
}

fn bytes_eq(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> bool {
  if alen != blen { return false }
  let mut i: usize = 0usize
  while i < alen {
    if a[aoff + i] != b[boff + i] { return false }
    i = i + 1usize
  }
  true
}

fn slice_eq_str(a: &[u8], aoff: usize, alen: usize, s: str) -> bool {
  let sl: usize = s.len()
  if alen != sl { return false }
  let mut i: usize = 0usize
  while i < alen {
    if a[aoff + i] != str_byte(s, i) { return false }
    i = i + 1usize
  }
  true
}

fn arg_eq(buf: &[u8], len: usize, s: str) -> bool {
  slice_eq_str(buf, 0usize, len, s)
}

fn parse_u64_arg(buf: &[u8], len: usize) -> i64 {
  if len == 0usize { return -1i64 }
  let mut v: u64 = 0u64
  let mut i: usize = 0usize
  while i < len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    v = v * 10u64 + ((c - 48u8) as u64)
    i = i + 1usize
  }
  v as i64
}

fn is_alpha(c: u8) -> bool {
  (c >= 65u8 && c <= 90u8) || (c >= 97u8 && c <= 122u8) || c == 95u8
}

fn is_alnum(c: u8) -> bool {
  is_alpha(c) || (c >= 48u8 && c <= 57u8)
}

fn is_hcl_ident_cont(c: u8) -> bool {
  is_alnum(c) || c == 45u8
}

fn is_digit(c: u8) -> bool {
  c >= 48u8 && c <= 57u8
}

fn is_upper_alnum(c: u8) -> bool {
  (c >= 65u8 && c <= 90u8) || (c >= 48u8 && c <= 57u8)
}

fn to_lower(c: u8) -> u8 {
  if c >= 65u8 && c <= 90u8 { c + 32u8 } else { c }
}

fn eq2(b: &[u8], o: usize, l: usize, c0: u8, c1: u8) -> bool {
  l == 2usize && b[o] == c0 && b[o + 1usize] == c1
}
fn eq3(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8) -> bool {
  l == 3usize && b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2
}
fn eq4(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8) -> bool {
  l == 4usize && b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2 && b[o + 3usize] == c3
}
fn eq5(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8, c4: u8) -> bool {
  l == 5usize && b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2 && b[o + 3usize] == c3 && b[o + 4usize] == c4
}
fn eq6(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8, c4: u8, c5: u8) -> bool {
  l == 6usize && b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2 && b[o + 3usize] == c3 && b[o + 4usize] == c4 && b[o + 5usize] == c5
}
fn eq7(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8, c4: u8, c5: u8, c6: u8) -> bool {
  l == 7usize && b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2 && b[o + 3usize] == c3 && b[o + 4usize] == c4 && b[o + 5usize] == c5 && b[o + 6usize] == c6
}
fn eq8(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8, c4: u8, c5: u8, c6: u8, c7: u8) -> bool {
  l == 8usize && b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2 && b[o + 3usize] == c3 && b[o + 4usize] == c4 && b[o + 5usize] == c5 && b[o + 6usize] == c6 && b[o + 7usize] == c7
}

fn has_ci5(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8, c4: u8) -> bool {
  if l < 5usize { return false }
  let mut i: usize = 0usize
  while i + 5usize <= l {
    if to_lower(b[o+i])==c0 && to_lower(b[o+i+1usize])==c1 && to_lower(b[o+i+2usize])==c2 && to_lower(b[o+i+3usize])==c3 && to_lower(b[o+i+4usize])==c4 { return true }
    i = i + 1usize
  }
  false
}
fn has_ci6(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8, c4: u8, c5: u8) -> bool {
  if l < 6usize { return false }
  let mut i: usize = 0usize
  while i + 6usize <= l {
    if to_lower(b[o+i])==c0 && to_lower(b[o+i+1usize])==c1 && to_lower(b[o+i+2usize])==c2 && to_lower(b[o+i+3usize])==c3 && to_lower(b[o+i+4usize])==c4 && to_lower(b[o+i+5usize])==c5 { return true }
    i = i + 1usize
  }
  false
}
fn has_ci7(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8, c4: u8, c5: u8, c6: u8) -> bool {
  if l < 7usize { return false }
  let mut i: usize = 0usize
  while i + 7usize <= l {
    if to_lower(b[o+i])==c0 && to_lower(b[o+i+1usize])==c1 && to_lower(b[o+i+2usize])==c2 && to_lower(b[o+i+3usize])==c3 && to_lower(b[o+i+4usize])==c4 && to_lower(b[o+i+5usize])==c5 && to_lower(b[o+i+6usize])==c6 { return true }
    i = i + 1usize
  }
  false
}
fn has_pem_priv(b: &[u8], o: usize, l: usize) -> bool {
  // Check for "-----BEGIN " and "PRIVATE KEY-----"
  if l < 27usize { return false }
  let mut has_b: bool = false
  let mut has_e: bool = false
  let mut i: usize = 0usize
  while i + 11usize <= l {
    if b[o+i]==45u8 && b[o+i+1usize]==45u8 && b[o+i+2usize]==45u8 && b[o+i+3usize]==45u8 && b[o+i+4usize]==45u8 &&
       to_lower(b[o+i+5usize])==98u8 && to_lower(b[o+i+6usize])==101u8 && to_lower(b[o+i+7usize])==103u8 &&
       to_lower(b[o+i+8usize])==105u8 && to_lower(b[o+i+9usize])==110u8 && b[o+i+10usize]==32u8 {
      has_b = true; break
    }
    i = i + 1usize
  }
  if !has_b { return false }
  i = 0usize
  while i + 16usize <= l {
    if to_lower(b[o+i])==112u8 && to_lower(b[o+i+1usize])==114u8 && to_lower(b[o+i+2usize])==105u8 &&
       to_lower(b[o+i+3usize])==118u8 && to_lower(b[o+i+4usize])==97u8 && to_lower(b[o+i+5usize])==116u8 &&
       to_lower(b[o+i+6usize])==101u8 && b[o+i+7usize]==32u8 && to_lower(b[o+i+8usize])==107u8 &&
       to_lower(b[o+i+9usize])==101u8 && to_lower(b[o+i+10usize])==121u8 && b[o+i+11usize]==45u8 &&
       b[o+i+12usize]==45u8 && b[o+i+13usize]==45u8 && b[o+i+14usize]==45u8 && b[o+i+15usize]==45u8 {
      has_e = true; break
    }
    i = i + 1usize
  }
  has_e
}

fn push_lit_true(dst: &mut [u8], off: usize) -> usize {
  dst[off]=116u8; dst[off+1usize]=114u8; dst[off+2usize]=117u8; dst[off+3usize]=101u8; 4usize
}
fn push_lit_false(dst: &mut [u8], off: usize) -> usize {
  dst[off]=102u8; dst[off+1usize]=97u8; dst[off+2usize]=108u8; dst[off+3usize]=115u8; dst[off+4usize]=101u8; 5usize
}
fn push_lit_null(dst: &mut [u8], off: usize) -> usize {
  dst[off]=110u8; dst[off+1usize]=117u8; dst[off+2usize]=108u8; dst[off+3usize]=108u8; 4usize
}
fn push_lit_global(dst: &mut [u8], off: usize) -> usize {
  dst[off]=95u8; dst[off+1usize]=103u8; dst[off+2usize]=108u8; dst[off+3usize]=111u8; dst[off+4usize]=98u8; dst[off+5usize]=97u8; dst[off+6usize]=108u8; 7usize
}
fn out_push_redacted(out: &mut [u8], op: &mut [usize], sk: i32) -> i32
  requires out.len() >= 16384usize && op.len() >= 1usize
{
  let p: usize = op[0usize]
  if p + 32usize > 16384usize { return ERR_CAPACITY }
  if sk == SEC_AWS_KEY {
    let b: [u8; 20] = [34u8,91u8,82u8,69u8,68u8,65u8,67u8,84u8,69u8,68u8,58u8,65u8,87u8,83u8,95u8,75u8,69u8,89u8,93u8,34u8]
    let _c: usize = copy_bytes(out, p, &b, 0usize, 20usize)
    op[0usize] = p + 20usize
  } else if sk == SEC_GCP_KEY {
    let b: [u8; 20] = [34u8,91u8,82u8,69u8,68u8,65u8,67u8,84u8,69u8,68u8,58u8,71u8,67u8,80u8,95u8,75u8,69u8,89u8,93u8,34u8]
    let _c: usize = copy_bytes(out, p, &b, 0usize, 20usize)
    op[0usize] = p + 20usize
  } else if sk == SEC_PRIVATE_KEY {
    let b: [u8; 24] = [34u8,91u8,82u8,69u8,68u8,65u8,67u8,84u8,69u8,68u8,58u8,80u8,82u8,73u8,86u8,65u8,84u8,69u8,95u8,75u8,69u8,89u8,93u8,34u8]
    let _c: usize = copy_bytes(out, p, &b, 0usize, 24usize)
    op[0usize] = p + 24usize
  } else if sk == SEC_API_TOKEN {
    let b: [u8; 22] = [34u8,91u8,82u8,69u8,68u8,65u8,67u8,84u8,69u8,68u8,58u8,65u8,80u8,73u8,95u8,84u8,79u8,75u8,69u8,78u8,93u8,34u8]
    let _c: usize = copy_bytes(out, p, &b, 0usize, 22usize)
    op[0usize] = p + 22usize
  } else {
    let b: [u8; 23] = [34u8,91u8,82u8,69u8,68u8,65u8,67u8,84u8,69u8,68u8,58u8,83u8,69u8,67u8,82u8,69u8,84u8,95u8,75u8,69u8,89u8,93u8,34u8]
    let _c: usize = copy_bytes(out, p, &b, 0usize, 23usize)
    op[0usize] = p + 23usize
  }
  OK
}


// ============================================================================
// 3. Flat AST & Parser State
// ============================================================================
// Node arrays (size MAX_NODES):
//   n_kind[id]: NK_*
//   n_a[id]:    str_off / bool(0|1) / child_start / cond_id / lhs_id
//   n_b[id]:    str_len / child_count / true_id / rhs_id
//   n_c[id]:    false_id / label_start (for NK_BLOCK)
//   n_d[id]:    label_count (for NK_BLOCK)
//
// Item arrays (size MAX_ITEMS) for lists, objects, templates, concat args, blocks:
//   it_koff[i], it_klen[i], it_val[i]
//
// Symbol table (size MAX_SYMS) for var.*, local.*, and .env keys:
//   sym_kind[i]: 0=var, 1=local, 2=env
//   sym_noff[i], sym_nlen[i]: name in sbuf
//   sym_expr[i]: AST node id
//   sym_val[i]:  resolved AST node id
//   sym_state[i]: 0=unvisited, 1=visiting, 2=visited

fn sbuf_push_slice(sbuf: &mut [u8], sp: &mut [usize], src: &[u8], off: usize, len: usize) -> i32
  requires sbuf.len() >= 16384usize && sp.len() >= 1usize
{
  let p: usize = sp[0usize]
  if p + len > 16384usize { return ERR_CAPACITY }
  let _c: usize = copy_bytes(sbuf, p, src, off, len)
  sp[0usize] = p + len
  p as i32
}

fn sbuf_push_byte(sbuf: &mut [u8], sp: &mut [usize], b: u8) -> i32
  requires sbuf.len() >= 16384usize && sp.len() >= 1usize
{
  let p: usize = sp[0usize]
  if p + 1usize > 16384usize { return ERR_CAPACITY }
  sbuf[p] = b
  sp[0usize] = p + 1usize
  p as i32
}

fn new_node(
  n_kind: &mut [u8], n_a: &mut [usize], n_b: &mut [usize], n_c: &mut [usize], n_d: &mut [usize],
  ncnt: &mut [usize], kind: u8, a: usize, b: usize, c: usize, d: usize
) -> i32
  requires n_kind.len() >= 512usize && n_a.len() >= 512usize && n_b.len() >= 512usize && n_c.len() >= 512usize && n_d.len() >= 512usize && ncnt.len() >= 1usize
{
  let id: usize = ncnt[0usize]
  if id >= 512usize { return ERR_CAPACITY }
  n_kind[id] = kind
  n_a[id] = a
  n_b[id] = b
  n_c[id] = c
  n_d[id] = d
  ncnt[0usize] = id + 1usize
  id as i32
}

fn add_sym(
  sym_kind: &mut [u8], sym_noff: &mut [usize], sym_nlen: &mut [usize],
  sym_expr: &mut [usize], sym_val: &mut [usize], sym_state: &mut [u8],
  scnt: &mut [usize], sbuf: &[u8], kind: u8, noff: usize, nlen: usize, expr_id: usize
) -> i32
  requires sym_kind.len() >= 128usize && sym_noff.len() >= 128usize && sym_nlen.len() >= 128usize && sym_expr.len() >= 128usize && sym_val.len() >= 128usize && sym_state.len() >= 128usize && scnt.len() >= 1usize && sbuf.len() >= 16384usize
{
  let n: usize = scnt[0usize]
  let mut i: usize = 0usize
  while i < n {
    if sym_kind[i] == kind && bytes_eq(sbuf, sym_noff[i], sym_nlen[i], sbuf, noff, nlen) {
      return ERR_DUP_KEY
    }
    i = i + 1usize
  }
  if n >= 128usize { return ERR_CAPACITY }
  sym_kind[n] = kind
  sym_noff[n] = noff
  sym_nlen[n] = nlen
  sym_expr[n] = expr_id
  sym_val[n] = 0usize
  sym_state[n] = 0u8
  scnt[0usize] = n + 1usize
  n as i32
}

fn find_sym(
  sym_kind: &[u8], sym_noff: &[usize], sym_nlen: &[usize], scnt: usize,
  sbuf: &[u8], kind: u8, noff: usize, nlen: usize
) -> i32
  requires scnt <= sym_kind.len() && scnt <= sym_noff.len() && scnt <= sym_nlen.len() && sbuf.len() >= 16384usize
{
  let mut i: usize = 0usize
  while i < scnt {
    if sym_kind[i] == kind && bytes_eq(sbuf, sym_noff[i], sym_nlen[i], sbuf, noff, nlen) {
      return i as i32
    }
    i = i + 1usize
  }
  -1i32
}

// ============================================================================
// 4. HCL2 Lexer & Recursive-Descent Parser
// ============================================================================

fn hcl_skip_ws_comments(src: &[u8], len: usize, pos: &mut [usize], skip_nl: bool) -> i32
  requires len <= src.len() && pos.len() >= 1usize
{
  let mut p: usize = pos[0usize]
  while p < len {
    let c: u8 = src[p]
    if c == 32u8 || c == 9u8 || c == 13u8 || (skip_nl && c == 10u8) {
      p = p + 1usize
    } else if c == 35u8 {
      // # line comment
      while p < len && src[p] != 10u8 { p = p + 1usize }
    } else if c == 47u8 && p + 1usize < len && src[p + 1usize] == 47u8 {
      // // line comment
      p = p + 2usize
      while p < len && src[p] != 10u8 { p = p + 1usize }
    } else if c == 47u8 && p + 1usize < len && src[p + 1usize] == 42u8 {
      // /* block comment */
      p = p + 2usize
      let mut closed: bool = false
      while p + 1usize < len {
        if src[p] == 42u8 && src[p + 1usize] == 47u8 {
          p = p + 2usize
          closed = true
          break
        }
        p = p + 1usize
      }
      if !closed { pos[0usize] = p; return ERR_UNCLOSED_COMMENT }
    } else {
      break
    }
  }
  pos[0usize] = p
  OK
}

fn hcl_read_ident(src: &[u8], len: usize, pos: &mut [usize], sbuf: &mut [u8], sp: &mut [usize], out_len: &mut [usize]) -> i32
  requires len <= src.len() && pos.len() >= 1usize && sbuf.len() >= 16384usize && sp.len() >= 1usize && out_len.len() >= 1usize
{
  let p0: usize = pos[0usize]
  if p0 >= len || !is_alpha(src[p0]) { return ERR_SYNTAX }
  let mut p: usize = p0 + 1usize
  while p < len && is_hcl_ident_cont(src[p]) { p = p + 1usize }
  let ilen: usize = p - p0
  let off: i32 = sbuf_push_slice(sbuf, sp, src, p0, ilen)
  if off < 0i32 { return off }
  pos[0usize] = p
  out_len[0usize] = ilen
  off
}

fn hcl_parse_quoted_or_template(
  src: &[u8], len: usize, pos: &mut [usize], depth: usize,
  sbuf: &mut [u8], sp: &mut [usize],
  n_kind: &mut [u8], n_a: &mut [usize], n_b: &mut [usize], n_c: &mut [usize], n_d: &mut [usize], ncnt: &mut [usize],
  it_koff: &mut [usize], it_klen: &mut [usize], it_val: &mut [usize], icnt: &mut [usize],
  tmp_len: &mut [usize], wk_u: &mut [usize], wk_up: usize
) -> i32
  requires len <= src.len() && pos.len() >= 1usize && sbuf.len() >= 16384usize && sp.len() >= 1usize && n_kind.len() >= 512usize && n_a.len() >= 512usize && n_b.len() >= 512usize && n_c.len() >= 512usize && n_d.len() >= 512usize && ncnt.len() >= 1usize && it_koff.len() >= 512usize && it_klen.len() >= 512usize && it_val.len() >= 512usize && icnt.len() >= 1usize && tmp_len.len() >= 1usize && wk_u.len() >= 16384usize
{
  if depth > MAX_DEPTH { return ERR_MAX_DEPTH }
  if wk_up + 32usize > wk_u.len() { return ERR_CAPACITY }
  let mut p: usize = pos[0usize]
  if p >= len || src[p] != 34u8 { return ERR_SYNTAX }
  p = p + 1usize

  let pbase: usize = wk_up
  let mut pcnt: usize = 0usize
  let mut has_interp: bool = false

  let mut seg_start: usize = sp[0usize]
  let mut seg_len: usize = 0usize

  while p < len {
    let c: u8 = src[p]
    if c == 34u8 {
      p = p + 1usize
      pos[0usize] = p
      if !has_interp {
        return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_STR, seg_start, seg_len, 0usize, 0usize)
      }
      if seg_len > 0usize {
        if pcnt >= 32usize { return ERR_CAPACITY }
        let sn: i32 = new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_STR, seg_start, seg_len, 0usize, 0usize)
        if sn < 0i32 { return sn }
        wk_u[pbase + pcnt] = sn as usize
        pcnt = pcnt + 1usize
      }
      let istart: usize = icnt[0usize]
      if istart + pcnt > 512usize || istart + pcnt > it_koff.len() || istart + pcnt > it_klen.len() || istart + pcnt > it_val.len() { return ERR_CAPACITY }
      for i in 0usize..pcnt {
        it_koff[istart + i] = 0usize
        it_klen[istart + i] = 0usize
        it_val[istart + i] = wk_u[pbase + i]
      }
      icnt[0usize] = istart + pcnt
      return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_TEMPLATE, istart, pcnt, 0usize, 0usize)
    } else if c == 10u8 {
      return ERR_UNCLOSED_STRING
    } else if c == 92u8 {
      if p + 1usize >= len { return ERR_UNCLOSED_STRING }
      let e: u8 = src[p + 1usize]
      let mut ch: u8 = e
      if e == 110u8 { ch = 10u8 }
      else if e == 114u8 { ch = 13u8 }
      else if e == 116u8 { ch = 9u8 }
      else if e == 34u8 { ch = 34u8 }
      else if e == 92u8 { ch = 92u8 }
      else { return ERR_SYNTAX }
      let pr: i32 = sbuf_push_byte(sbuf, sp, ch)
      if pr < 0i32 { return pr }
      seg_len = seg_len + 1usize
      p = p + 2usize
    } else if c == 36u8 && p + 1usize < len && src[p + 1usize] == 123u8 {
      // ${ expr }
      has_interp = true
      if seg_len > 0usize {
        if pcnt >= 32usize { return ERR_CAPACITY }
        let sn: i32 = new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_STR, seg_start, seg_len, 0usize, 0usize)
        if sn < 0i32 { return sn }
        wk_u[pbase + pcnt] = sn as usize
        pcnt = pcnt + 1usize
      }
      p = p + 2usize
      pos[0usize] = p
      let expr_id: i32 = hcl_parse_expr(
        src, len, pos, depth + 1usize, sbuf, sp,
        n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
        tmp_len, wk_u, wk_up + 32usize
      )
      if expr_id < 0i32 { return expr_id }
      let ws_rc: i32 = hcl_skip_ws_comments(src, len, pos, true)
      if ws_rc != OK { return ws_rc }
      p = pos[0usize]
      if p >= len || src[p] != 125u8 { return ERR_UNCLOSED_INTERP }
      p = p + 1usize
      if pcnt >= 32usize { return ERR_CAPACITY }
      wk_u[pbase + pcnt] = expr_id as usize
      pcnt = pcnt + 1usize
      seg_start = sp[0usize]
      seg_len = 0usize
    } else {
      let pr: i32 = sbuf_push_byte(sbuf, sp, c)
      if pr < 0i32 { return pr }
      seg_len = seg_len + 1usize
      p = p + 1usize
    }
  }
  ERR_UNCLOSED_STRING
}

fn hcl_parse_heredoc(
  src: &[u8], len: usize, pos: &mut [usize],
  sbuf: &mut [u8], sp: &mut [usize],
  n_kind: &mut [u8], n_a: &mut [usize], n_b: &mut [usize], n_c: &mut [usize], n_d: &mut [usize], ncnt: &mut [usize]
) -> i32
  requires len <= src.len() && pos.len() >= 1usize && sbuf.len() >= 16384usize && sp.len() >= 1usize && n_kind.len() >= 512usize && n_a.len() >= 512usize && n_b.len() >= 512usize && n_c.len() >= 512usize && n_d.len() >= 512usize && ncnt.len() >= 1usize
{
  let mut p: usize = pos[0usize]
  if p + 2usize > len || src[p] != 60u8 || src[p + 1usize] != 60u8 { return ERR_SYNTAX }
  p = p + 2usize
  let mut indented: bool = false
  if p < len && src[p] == 45u8 {
    indented = true
    p = p + 1usize
  }
  let m0: usize = p
  while p < len && is_hcl_ident_cont(src[p]) { p = p + 1usize }
  let mlen: usize = p - m0
  if mlen == 0usize { return ERR_SYNTAX }
  // consume to end of line
  while p < len && (src[p] == 32u8 || src[p] == 9u8 || src[p] == 13u8) { p = p + 1usize }
  if p >= len || src[p] != 10u8 { return ERR_UNCLOSED_HEREDOC }
  p = p + 1usize

  let body_start: usize = p
  let mut body_end: usize = p
  let mut found: bool = false
  let mut min_indent: usize = 999999usize

  while p < len {
    let ls: usize = p
    let mut le: usize = p
    while le < len && src[le] != 10u8 { le = le + 1usize }
    let mut trim_le: usize = le
    if trim_le > ls && src[trim_le - 1usize] == 13u8 { trim_le = trim_le - 1usize }

    let mut ind: usize = 0usize
    while ls + ind < trim_le && (src[ls + ind] == 32u8 || src[ls + ind] == 9u8) { ind = ind + 1usize }

    let check_start: usize = if indented { ls + ind } else { ls }
    if trim_le - check_start == mlen && bytes_eq(src, check_start, mlen, src, m0, mlen) {
      body_end = ls
      p = if le < len { le + 1usize } else { le }
      found = true
      break
    }

    if indented && (ls + ind < trim_le) {
      if ind < min_indent { min_indent = ind }
    }
    p = if le < len { le + 1usize } else { le }
  }
  if !found { return ERR_UNCLOSED_HEREDOC }
  if min_indent == 999999usize { min_indent = 0usize }

  let out_off: usize = sp[0usize]
  let mut q: usize = body_start
  while q < body_end {
    let ls: usize = q
    let mut le: usize = q
    while le < body_end && src[le] != 10u8 { le = le + 1usize }
    let mut trim_le: usize = le
    if trim_le > ls && src[trim_le - 1usize] == 13u8 { trim_le = trim_le - 1usize }
    let mut start_copy: usize = ls
    if indented {
      let mut strip: usize = 0usize
      while strip < min_indent && start_copy < trim_le && (src[start_copy] == 32u8 || src[start_copy] == 9u8) {
        start_copy = start_copy + 1usize
        strip = strip + 1usize
      }
    }
    let pr: i32 = sbuf_push_slice(sbuf, sp, src, start_copy, trim_le - start_copy)
    if pr < 0i32 { return pr }
    if le < body_end {
      let pn: i32 = sbuf_push_byte(sbuf, sp, 10u8)
      if pn < 0i32 { return pn }
      q = le + 1usize
    } else {
      q = le
    }
  }
  let out_len: usize = sp[0usize] - out_off
  pos[0usize] = p
  new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_STR, out_off, out_len, 0usize, 0usize)
}

fn hcl_parse_primary(
  src: &[u8], len: usize, pos: &mut [usize], depth: usize,
  sbuf: &mut [u8], sp: &mut [usize],
  n_kind: &mut [u8], n_a: &mut [usize], n_b: &mut [usize], n_c: &mut [usize], n_d: &mut [usize], ncnt: &mut [usize],
  it_koff: &mut [usize], it_klen: &mut [usize], it_val: &mut [usize], icnt: &mut [usize],
  tmp_len: &mut [usize], wk_u: &mut [usize], wk_up: usize
) -> i32
  requires len <= src.len() && pos.len() >= 1usize && sbuf.len() >= 16384usize && sp.len() >= 1usize && n_kind.len() >= 512usize && n_a.len() >= 512usize && n_b.len() >= 512usize && n_c.len() >= 512usize && n_d.len() >= 512usize && ncnt.len() >= 1usize && it_koff.len() >= 512usize && it_klen.len() >= 512usize && it_val.len() >= 512usize && icnt.len() >= 1usize && tmp_len.len() >= 1usize && wk_u.len() >= 16384usize
{
  if depth > MAX_DEPTH { return ERR_MAX_DEPTH }
  let ws_rc: i32 = hcl_skip_ws_comments(src, len, pos, true)
  if ws_rc != OK { return ws_rc }
  let p: usize = pos[0usize]
  if p >= len { return ERR_SYNTAX }
  let c: u8 = src[p]

  // Quoted string or template
  if c == 34u8 {
    return hcl_parse_quoted_or_template(
      src, len, pos, depth + 1usize, sbuf, sp,
      n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
      tmp_len, wk_u, wk_up
    )
  }

  // Heredoc <<EOF or <<-EOF
  if c == 60u8 && p + 1usize < len && src[p + 1usize] == 60u8 {
    return hcl_parse_heredoc(src, len, pos, sbuf, sp, n_kind, n_a, n_b, n_c, n_d, ncnt)
  }

  // Parenthesized expression
  if c == 40u8 {
    pos[0usize] = p + 1usize
    let inner: i32 = hcl_parse_expr(
      src, len, pos, depth + 1usize, sbuf, sp,
      n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
      tmp_len, wk_u, wk_up
    )
    if inner < 0i32 { return inner }
    let w2: i32 = hcl_skip_ws_comments(src, len, pos, true)
    if w2 != OK { return w2 }
    if pos[0usize] >= len || src[pos[0usize]] != 41u8 { return ERR_SYNTAX }
    pos[0usize] = pos[0usize] + 1usize
    return inner
  }

  // List [ ... ]
  if c == 91u8 {
    if depth + 1usize > MAX_DEPTH { return ERR_MAX_DEPTH }
    if wk_up + 64usize > wk_u.len() { return ERR_CAPACITY }
    pos[0usize] = p + 1usize
    let vbase: usize = wk_up
    let mut vcnt: usize = 0usize
    while true {
      let w: i32 = hcl_skip_ws_comments(src, len, pos, true)
      if w != OK { return w }
      if pos[0usize] >= len { return ERR_SYNTAX }
      if src[pos[0usize]] == 93u8 {
        pos[0usize] = pos[0usize] + 1usize
        break
      }
      if vcnt >= 64usize { return ERR_CAPACITY }
      let el: i32 = hcl_parse_expr(
        src, len, pos, depth + 1usize, sbuf, sp,
        n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
        tmp_len, wk_u, wk_up + 64usize
      )
      if el < 0i32 { return el }
      wk_u[vbase + vcnt] = el as usize
      vcnt = vcnt + 1usize
      let w2: i32 = hcl_skip_ws_comments(src, len, pos, true)
      if w2 != OK { return w2 }
      let pe: usize = pos[0usize]
      if pe >= len { return ERR_SYNTAX }
      let ec: u8 = src[pe]
      if ec == 44u8 {
        pos[0usize] = pe + 1usize
      } else if ec == 93u8 {
        pos[0usize] = pe + 1usize
        break
      } else {
        return ERR_SYNTAX
      }
    }
    let istart: usize = icnt[0usize]
    if istart + vcnt > 512usize || istart + vcnt > it_koff.len() || istart + vcnt > it_klen.len() || istart + vcnt > it_val.len() { return ERR_CAPACITY }
    for i in 0usize..vcnt {
      it_koff[istart + i] = 0usize
      it_klen[istart + i] = 0usize
      it_val[istart + i] = wk_u[vbase + i]
    }
    icnt[0usize] = istart + vcnt
    return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_LIST, istart, vcnt, 0usize, 0usize)
  }

  // Object { ... }
  if c == 123u8 {
    if depth + 1usize > MAX_DEPTH { return ERR_MAX_DEPTH }
    if wk_up + 192usize > wk_u.len() { return ERR_CAPACITY }
    pos[0usize] = p + 1usize
    let kbase: usize = wk_up
    let lbase: usize = wk_up + 64usize
    let vbase: usize = wk_up + 128usize
    let mut vcnt: usize = 0usize
    while true {
      let w: i32 = hcl_skip_ws_comments(src, len, pos, true)
      if w != OK { return w }
      if pos[0usize] >= len { return ERR_SYNTAX }
      if src[pos[0usize]] == 125u8 {
        pos[0usize] = pos[0usize] + 1usize
        break
      }
      if vcnt >= 64usize { return ERR_CAPACITY }
      let mut koff: usize = 0usize
      let mut klen: usize = 0usize
      if src[pos[0usize]] == 34u8 {
        let kn: i32 = hcl_parse_quoted_or_template(
          src, len, pos, depth + 1usize, sbuf, sp,
          n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
          tmp_len, wk_u, wk_up + 192usize
        )
        if kn < 0i32 { return kn }
        if kn >= 512i32 { return ERR_CAPACITY }
        if n_kind[kn as usize] != NK_STR { return ERR_SYNTAX }
        koff = n_a[kn as usize]
        klen = n_b[kn as usize]
      } else {
        let ko: i32 = hcl_read_ident(src, len, pos, sbuf, sp, tmp_len)
        if ko < 0i32 { return ko }
        koff = ko as usize
        klen = tmp_len[0usize]
      }
      // check dup key in object
      for j in 0usize..vcnt {
        if bytes_eq_same(sbuf, wk_u[kbase + j], wk_u[lbase + j], koff, klen) { return ERR_DUP_KEY }
      }
      let w2: i32 = hcl_skip_ws_comments(src, len, pos, true)
      if w2 != OK { return w2 }
      if pos[0usize] >= len || (src[pos[0usize]] != 61u8 && src[pos[0usize]] != 58u8) {
        return ERR_SYNTAX
      }
      pos[0usize] = pos[0usize] + 1usize
      let ev: i32 = hcl_parse_expr(
        src, len, pos, depth + 1usize, sbuf, sp,
        n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
        tmp_len, wk_u, wk_up + 192usize
      )
      if ev < 0i32 { return ev }
      wk_u[kbase + vcnt] = koff
      wk_u[lbase + vcnt] = klen
      wk_u[vbase + vcnt] = ev as usize
      vcnt = vcnt + 1usize
      let w3: i32 = hcl_skip_ws_comments(src, len, pos, false)
      if w3 != OK { return w3 }
      let pe: usize = pos[0usize]
      if pe >= len { return ERR_SYNTAX }
      let ec: u8 = src[pe]
      if ec == 44u8 || ec == 10u8 {
        pos[0usize] = pe + 1usize
      } else if ec == 125u8 {
        pos[0usize] = pe + 1usize
        break
      } else {
        return ERR_SYNTAX
      }
    }
    let istart: usize = icnt[0usize]
    if istart + vcnt > 512usize || istart + vcnt > it_koff.len() || istart + vcnt > it_klen.len() || istart + vcnt > it_val.len() { return ERR_CAPACITY }
    for i in 0usize..vcnt {
      it_koff[istart + i] = wk_u[kbase + i]
      it_klen[istart + i] = wk_u[lbase + i]
      it_val[istart + i] = wk_u[vbase + i]
    }
    icnt[0usize] = istart + vcnt
    return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_OBJ, istart, vcnt, 0usize, 0usize)
  }

  // Number
  if is_digit(c) || (c == 45u8 && p + 1usize < len && is_digit(src[p + 1usize])) {
    let n0: usize = p
    let mut q: usize = p
    if src[q] == 45u8 { q = q + 1usize }
    while q < len && is_digit(src[q]) { q = q + 1usize }
    if q < len && src[q] == 46u8 && q + 1usize < len && is_digit(src[q + 1usize]) {
      q = q + 1usize
      while q < len && is_digit(src[q]) { q = q + 1usize }
    }
    let noff: i32 = sbuf_push_slice(sbuf, sp, src, n0, q - n0)
    if noff < 0i32 { return noff }
    pos[0usize] = q
    return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_NUM, noff as usize, q - n0, 0usize, 0usize)
  }

  // Keywords, var.x, local.x, concat(...)
  if is_alpha(c) {
    let ioff: i32 = hcl_read_ident(src, len, pos, sbuf, sp, tmp_len)
    if ioff < 0i32 { return ioff }
    let ilen: usize = tmp_len[0usize]
    if eq4(sbuf, ioff as usize, ilen, 116u8, 114u8, 117u8, 101u8) {
      return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_BOOL, 1usize, 0usize, 0usize, 0usize)
    }
    if eq5(sbuf, ioff as usize, ilen, 102u8, 97u8, 108u8, 115u8, 101u8) {
      return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_BOOL, 0usize, 0usize, 0usize, 0usize)
    }
    if eq4(sbuf, ioff as usize, ilen, 110u8, 117u8, 108u8, 108u8) {
      return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_NULL, 0usize, 0usize, 0usize, 0usize)
    }
    if eq3(sbuf, ioff as usize, ilen, 118u8, 97u8, 114u8) {
      if pos[0usize] >= len || src[pos[0usize]] != 46u8 { return ERR_SYNTAX }
      pos[0usize] = pos[0usize] + 1usize
      let voff: i32 = hcl_read_ident(src, len, pos, sbuf, sp, tmp_len)
      if voff < 0i32 { return voff }
      return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_VAR_REF, voff as usize, tmp_len[0usize], 0usize, 0usize)
    }
    if eq5(sbuf, ioff as usize, ilen, 108u8, 111u8, 99u8, 97u8, 108u8) {
      if pos[0usize] >= len || src[pos[0usize]] != 46u8 { return ERR_SYNTAX }
      pos[0usize] = pos[0usize] + 1usize
      let loff: i32 = hcl_read_ident(src, len, pos, sbuf, sp, tmp_len)
      if loff < 0i32 { return loff }
      return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_LOCAL_REF, loff as usize, tmp_len[0usize], 0usize, 0usize)
    }
    if eq6(sbuf, ioff as usize, ilen, 99u8, 111u8, 110u8, 99u8, 97u8, 116u8) {
      let w: i32 = hcl_skip_ws_comments(src, len, pos, true)
      if w != OK { return w }
      if pos[0usize] >= len || src[pos[0usize]] != 40u8 { return ERR_SYNTAX }
      if wk_up + 32usize > wk_u.len() { return ERR_CAPACITY }
      pos[0usize] = pos[0usize] + 1usize
      let abase: usize = wk_up
      let mut acnt: usize = 0usize
      while true {
        let w2: i32 = hcl_skip_ws_comments(src, len, pos, true)
        if w2 != OK { return w2 }
        if pos[0usize] >= len { return ERR_SYNTAX }
        if src[pos[0usize]] == 41u8 {
          pos[0usize] = pos[0usize] + 1usize
          break
        }
        if acnt >= 32usize { return ERR_CAPACITY }
        let a: i32 = hcl_parse_expr(
          src, len, pos, depth + 1usize, sbuf, sp,
          n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
          tmp_len, wk_u, wk_up + 32usize
        )
        if a < 0i32 { return a }
        wk_u[abase + acnt] = a as usize
        acnt = acnt + 1usize
        let w3: i32 = hcl_skip_ws_comments(src, len, pos, true)
        if w3 != OK { return w3 }
        let pe: usize = pos[0usize]
        if pe >= len { return ERR_SYNTAX }
        let ec: u8 = src[pe]
        if ec == 44u8 {
          pos[0usize] = pe + 1usize
        } else if ec == 41u8 {
          pos[0usize] = pe + 1usize
          break
        } else {
          return ERR_SYNTAX
        }
      }
      let istart: usize = icnt[0usize]
      if istart + acnt > 512usize || istart + acnt > it_koff.len() || istart + acnt > it_klen.len() || istart + acnt > it_val.len() { return ERR_CAPACITY }
      for i in 0usize..acnt {
        it_koff[istart + i] = 0usize
        it_klen[istart + i] = 0usize
        it_val[istart + i] = wk_u[abase + i]
      }
      icnt[0usize] = istart + acnt
      return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_CONCAT, istart, acnt, 0usize, 0usize)
    }
    return ERR_UNDEF_REF
  }

  ERR_SYNTAX
}

fn hcl_parse_eq(
  src: &[u8], len: usize, pos: &mut [usize], depth: usize,
  sbuf: &mut [u8], sp: &mut [usize],
  n_kind: &mut [u8], n_a: &mut [usize], n_b: &mut [usize], n_c: &mut [usize], n_d: &mut [usize], ncnt: &mut [usize],
  it_koff: &mut [usize], it_klen: &mut [usize], it_val: &mut [usize], icnt: &mut [usize],
  tmp_len: &mut [usize], wk_u: &mut [usize], wk_up: usize
) -> i32
  requires len <= src.len() && pos.len() >= 1usize && sbuf.len() >= 16384usize && sp.len() >= 1usize && n_kind.len() >= 512usize && n_a.len() >= 512usize && n_b.len() >= 512usize && n_c.len() >= 512usize && n_d.len() >= 512usize && ncnt.len() >= 1usize && it_koff.len() >= 512usize && it_klen.len() >= 512usize && it_val.len() >= 512usize && icnt.len() >= 1usize && tmp_len.len() >= 1usize && wk_u.len() >= 16384usize
{
  let lhs: i32 = hcl_parse_primary(
    src, len, pos, depth, sbuf, sp,
    n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
    tmp_len, wk_u, wk_up
  )
  if lhs < 0i32 { return lhs }
  let w: i32 = hcl_skip_ws_comments(src, len, pos, false)
  if w != OK { return w }
  let p: usize = pos[0usize]
  if p + 1usize < len && src[p] == 61u8 && src[p + 1usize] == 61u8 {
    pos[0usize] = p + 2usize
    let rhs: i32 = hcl_parse_primary(
      src, len, pos, depth + 1usize, sbuf, sp,
      n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
      tmp_len, wk_u, wk_up
    )
    if rhs < 0i32 { return rhs }
    return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_EQ, lhs as usize, rhs as usize, 0usize, 0usize)
  }
  if p + 1usize < len && src[p] == 33u8 && src[p + 1usize] == 61u8 {
    pos[0usize] = p + 2usize
    let rhs: i32 = hcl_parse_primary(
      src, len, pos, depth + 1usize, sbuf, sp,
      n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
      tmp_len, wk_u, wk_up
    )
    if rhs < 0i32 { return rhs }
    return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_NEQ, lhs as usize, rhs as usize, 0usize, 0usize)
  }
  lhs
}

fn hcl_parse_expr(
  src: &[u8], len: usize, pos: &mut [usize], depth: usize,
  sbuf: &mut [u8], sp: &mut [usize],
  n_kind: &mut [u8], n_a: &mut [usize], n_b: &mut [usize], n_c: &mut [usize], n_d: &mut [usize], ncnt: &mut [usize],
  it_koff: &mut [usize], it_klen: &mut [usize], it_val: &mut [usize], icnt: &mut [usize],
  tmp_len: &mut [usize], wk_u: &mut [usize], wk_up: usize
) -> i32
  requires len <= src.len() && pos.len() >= 1usize && sbuf.len() >= 16384usize && sp.len() >= 1usize && n_kind.len() >= 512usize && n_a.len() >= 512usize && n_b.len() >= 512usize && n_c.len() >= 512usize && n_d.len() >= 512usize && ncnt.len() >= 1usize && it_koff.len() >= 512usize && it_klen.len() >= 512usize && it_val.len() >= 512usize && icnt.len() >= 1usize && tmp_len.len() >= 1usize && wk_u.len() >= 16384usize
{
  if depth > MAX_DEPTH { return ERR_MAX_DEPTH }
  let cond: i32 = hcl_parse_eq(
    src, len, pos, depth, sbuf, sp,
    n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
    tmp_len, wk_u, wk_up
  )
  if cond < 0i32 { return cond }
  let w: i32 = hcl_skip_ws_comments(src, len, pos, false)
  if w != OK { return w }
  if pos[0usize] < len && src[pos[0usize]] == 63u8 {
    pos[0usize] = pos[0usize] + 1usize
    let tv: i32 = hcl_parse_expr(
      src, len, pos, depth + 1usize, sbuf, sp,
      n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
      tmp_len, wk_u, wk_up
    )
    if tv < 0i32 { return tv }
    let w2: i32 = hcl_skip_ws_comments(src, len, pos, true)
    if w2 != OK { return w2 }
    if pos[0usize] >= len || src[pos[0usize]] != 58u8 { return ERR_SYNTAX }
    pos[0usize] = pos[0usize] + 1usize
    let fv: i32 = hcl_parse_expr(
      src, len, pos, depth + 1usize, sbuf, sp,
      n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
      tmp_len, wk_u, wk_up
    )
    if fv < 0i32 { return fv }
    return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_TERNARY, cond as usize, tv as usize, fv as usize, 0usize)
  }
  cond
}

fn hcl_parse_body(
  src: &[u8], len: usize, pos: &mut [usize], depth: usize, expect_brace: bool,
  sbuf: &mut [u8], sp: &mut [usize],
  n_kind: &mut [u8], n_a: &mut [usize], n_b: &mut [usize], n_c: &mut [usize], n_d: &mut [usize], ncnt: &mut [usize],
  it_koff: &mut [usize], it_klen: &mut [usize], it_val: &mut [usize], icnt: &mut [usize],
  sym_kind: &mut [u8], sym_noff: &mut [usize], sym_nlen: &mut [usize],
  sym_expr: &mut [usize], sym_val: &mut [usize], sym_state: &mut [u8], scnt: &mut [usize],
  tmp_len: &mut [usize], wk_u: &mut [usize], wk_up: usize, wk_b: &mut [u8], wk_bp: usize
) -> i32
  requires len <= src.len() && pos.len() >= 1usize && sbuf.len() >= 16384usize && sp.len() >= 1usize && n_kind.len() >= 512usize && n_a.len() >= 512usize && n_b.len() >= 512usize && n_c.len() >= 512usize && n_d.len() >= 512usize && ncnt.len() >= 1usize && it_koff.len() >= 512usize && it_klen.len() >= 512usize && it_val.len() >= 512usize && icnt.len() >= 1usize && sym_kind.len() >= 128usize && sym_noff.len() >= 128usize && sym_nlen.len() >= 128usize && sym_expr.len() >= 128usize && sym_val.len() >= 128usize && sym_state.len() >= 128usize && scnt.len() >= 1usize && tmp_len.len() >= 1usize && wk_u.len() >= 16384usize && wk_b.len() >= 4096usize
{
  if depth > MAX_DEPTH { return ERR_MAX_DEPTH }
  if wk_up + 208usize > wk_u.len() { return ERR_CAPACITY }
  if wk_bp + 64usize > wk_b.len() { return ERR_CAPACITY }
  let kbase: usize = wk_up
  let lbase: usize = wk_up + 64usize
  let vbase: usize = wk_up + 128usize
  let lobase: usize = wk_up + 192usize
  let llbase: usize = wk_up + 200usize
  let abase: usize = wk_bp
  let mut vcnt: usize = 0usize

  while true {
    let w: i32 = hcl_skip_ws_comments(src, len, pos, true)
    if w != OK { return w }
    if pos[0usize] >= len {
      if expect_brace { return ERR_SYNTAX }
      break
    }
    if expect_brace && src[pos[0usize]] == 125u8 {
      pos[0usize] = pos[0usize] + 1usize
      break
    }
    if vcnt >= 64usize { return ERR_CAPACITY }
    let ko: i32 = hcl_read_ident(src, len, pos, sbuf, sp, tmp_len)
    if ko < 0i32 { return ko }
    let koff: usize = ko as usize
    let klen: usize = tmp_len[0usize]
    let w2: i32 = hcl_skip_ws_comments(src, len, pos, false)
    if w2 != OK { return w2 }
    if pos[0usize] < len && src[pos[0usize]] == 61u8 {
      // attribute: key = expr
      for j in 0usize..vcnt {
        if wk_b[abase + j] == 1u8 && bytes_eq_same(sbuf, wk_u[kbase + j], wk_u[lbase + j], koff, klen) {
          return ERR_DUP_KEY
        }
      }
      pos[0usize] = pos[0usize] + 1usize
      let ev: i32 = hcl_parse_expr(
        src, len, pos, depth + 1usize, sbuf, sp,
        n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
        tmp_len, wk_u, wk_up + 208usize
      )
      if ev < 0i32 { return ev }
      wk_u[kbase + vcnt] = koff
      wk_u[lbase + vcnt] = klen
      wk_u[vbase + vcnt] = ev as usize
      wk_b[abase + vcnt] = 1u8
      vcnt = vcnt + 1usize
    } else {
      // block: type [label...] { body }
      let mut lcnt: usize = 0usize
      while true {
        let w3: i32 = hcl_skip_ws_comments(src, len, pos, false)
        if w3 != OK { return w3 }
        if pos[0usize] >= len { return ERR_SYNTAX }
        if src[pos[0usize]] == 123u8 {
          pos[0usize] = pos[0usize] + 1usize
          break
        }
        if lcnt >= 8usize { return ERR_CAPACITY }
        if src[pos[0usize]] == 34u8 {
          let ln: i32 = hcl_parse_quoted_or_template(
            src, len, pos, depth + 1usize, sbuf, sp,
            n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
            tmp_len, wk_u, wk_up + 208usize
          )
          if ln < 0i32 { return ln }
          if n_kind[ln as usize] != NK_STR { return ERR_SYNTAX }
          wk_u[lobase + lcnt] = n_a[ln as usize]
          wk_u[llbase + lcnt] = n_b[ln as usize]
          lcnt = lcnt + 1usize
        } else if is_alpha(src[pos[0usize]]) {
          let lo: i32 = hcl_read_ident(src, len, pos, sbuf, sp, tmp_len)
          if lo < 0i32 { return lo }
          wk_u[lobase + lcnt] = lo as usize
          wk_u[llbase + lcnt] = tmp_len[0usize]
          lcnt = lcnt + 1usize
        } else {
          return ERR_SYNTAX
        }
      }
      let body_id: i32 = hcl_parse_body(
        src, len, pos, depth + 1usize, true, sbuf, sp,
        n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
        sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, scnt,
        tmp_len, wk_u, wk_up + 208usize, wk_b, wk_bp + 64usize
      )
      if body_id < 0i32 { return body_id }

      // Register variable / locals symbols at top-level
      if !expect_brace && eq8(sbuf, koff, klen, 118u8, 97u8, 114u8, 105u8, 97u8, 98u8, 108u8, 101u8) && lcnt == 1usize {
        // find "default" attribute in body_id
        let b_start: usize = n_a[body_id as usize]
        let b_cnt: usize = n_b[body_id as usize]
        let mut def_node: i32 = -1i32
        for bi in 0usize..b_cnt {
          if eq7(sbuf, it_koff[b_start + bi], it_klen[b_start + bi], 100u8, 101u8, 102u8, 97u8, 117u8, 108u8, 116u8) {
            def_node = it_val[b_start + bi] as i32
            break
          }
        }
        if def_node >= 0i32 {
          let sr: i32 = add_sym(
            sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, scnt,
            sbuf, 0u8, wk_u[lobase], wk_u[llbase], def_node as usize
          )
          if sr < 0i32 { return sr }
        }
      } else if !expect_brace && eq6(sbuf, koff, klen, 108u8, 111u8, 99u8, 97u8, 108u8, 115u8) && lcnt == 0usize {
        let b_start: usize = n_a[body_id as usize]
        let b_cnt: usize = n_b[body_id as usize]
        for bi in 0usize..b_cnt {
          let sr: i32 = add_sym(
            sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, scnt,
            sbuf, 1u8, it_koff[b_start + bi], it_klen[b_start + bi], it_val[b_start + bi]
          )
          if sr < 0i32 { return sr }
        }
      }

      // Build composite key for block: type or type.label1.label2
      let bk_off: usize = sp[0usize]
      let p1: i32 = sbuf_copy_self(sbuf, sp, koff, klen)
      if p1 < 0i32 { return p1 }
      for li in 0usize..lcnt {
        let pd: i32 = sbuf_push_byte(sbuf, sp, 46u8)
        if pd < 0i32 { return pd }
        let pl: i32 = sbuf_copy_self(sbuf, sp, wk_u[lobase + li], wk_u[llbase + li])
        if pl < 0i32 { return pl }
      }
      let bk_len: usize = sp[0usize] - bk_off
      wk_u[kbase + vcnt] = bk_off
      wk_u[lbase + vcnt] = bk_len
      wk_u[vbase + vcnt] = body_id as usize
      wk_b[abase + vcnt] = 0u8
      vcnt = vcnt + 1usize
    }
  }

  let istart: usize = icnt[0usize]
  if istart + vcnt > 512usize || istart + vcnt > it_koff.len() || istart + vcnt > it_klen.len() || istart + vcnt > it_val.len() { return ERR_CAPACITY }
  for i in 0usize..vcnt {
    it_koff[istart + i] = wk_u[kbase + i]
    it_klen[istart + i] = wk_u[lbase + i]
    it_val[istart + i] = wk_u[vbase + i]
  }
  icnt[0usize] = istart + vcnt
  new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_OBJ, istart, vcnt, 0usize, 0usize)
}

// ============================================================================
// 5. .env Parser (export, quoting, escapes, inline comments, ${VAR} expansion)
// ============================================================================

fn parse_env_doc(
  src: &[u8], len: usize,
  sbuf: &mut [u8], sp: &mut [usize],
  n_kind: &mut [u8], n_a: &mut [usize], n_b: &mut [usize], n_c: &mut [usize], n_d: &mut [usize], ncnt: &mut [usize],
  it_koff: &mut [usize], it_klen: &mut [usize], it_val: &mut [usize], icnt: &mut [usize],
  sym_kind: &mut [u8], sym_noff: &mut [usize], sym_nlen: &mut [usize],
  sym_expr: &mut [usize], sym_val: &mut [usize], sym_state: &mut [u8], scnt: &mut [usize],
  wk_u: &mut [usize]
) -> i32
  requires len <= src.len() && sbuf.len() >= 16384usize && sp.len() >= 1usize && n_kind.len() >= 512usize && n_a.len() >= 512usize && n_b.len() >= 512usize && n_c.len() >= 512usize && n_d.len() >= 512usize && ncnt.len() >= 1usize && it_koff.len() >= 512usize && it_klen.len() >= 512usize && it_val.len() >= 512usize && icnt.len() >= 1usize && sym_kind.len() >= 128usize && sym_noff.len() >= 128usize && sym_nlen.len() >= 128usize && sym_expr.len() >= 128usize && sym_val.len() >= 128usize && sym_state.len() >= 128usize && scnt.len() >= 1usize && wk_u.len() >= 16384usize
{
  let kbase: usize = 0usize
  let lbase: usize = 64usize
  let vbase: usize = 128usize
  let pbase: usize = 192usize
  let mut vcnt: usize = 0usize

  let mut p: usize = 0usize
  while p < len {
    while p < len {
      let wc: u8 = src[p]
      if wc != 32u8 && wc != 9u8 && wc != 13u8 && wc != 10u8 { break }
      p = p + 1usize
    }
    if p >= len { break }
    let fc: u8 = src[p]
    if fc == 35u8 {
      while p < len && src[p] != 10u8 { p = p + 1usize }
      continue
    }
    // optional "export "
    if p + 7usize <= len && eq6(src, p, 6usize, 101u8, 120u8, 112u8, 111u8, 114u8, 116u8) {
      let sc: u8 = src[p + 6usize]
      if sc == 32u8 || sc == 9u8 {
        p = p + 7usize
        while p < len && (src[p] == 32u8 || src[p] == 9u8) { p = p + 1usize }
      }
    }
    // key
    if p >= len || !is_alpha(src[p]) { return ERR_SYNTAX }
    let k0: usize = p
    while p < len && is_alnum(src[p]) { p = p + 1usize }
    let klen: usize = p - k0
    while p < len && (src[p] == 32u8 || src[p] == 9u8) { p = p + 1usize }
    if p >= len || src[p] != 61u8 { return ERR_SYNTAX }
    p = p + 1usize
    while p < len && (src[p] == 32u8 || src[p] == 9u8) { p = p + 1usize }

    let koff_i: i32 = sbuf_push_slice(sbuf, sp, src, k0, klen)
    if koff_i < 0i32 { return koff_i }
    let koff: usize = koff_i as usize

    let mut val_node: i32 = 0i32
    if p < len && src[p] == 39u8 {
      // single-quoted literal
      p = p + 1usize
      let v0: usize = p
      while p < len {
        let qc: u8 = src[p]
        if qc == 39u8 { break }
        if qc == 10u8 { return ERR_UNCLOSED_STRING }
        p = p + 1usize
      }
      if p >= len { return ERR_UNCLOSED_STRING }
      let voff: i32 = sbuf_push_slice(sbuf, sp, src, v0, p - v0)
      if voff < 0i32 { return voff }
      val_node = new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_STR, voff as usize, p - v0, 0usize, 0usize)
      if val_node < 0i32 { return val_node }
      p = p + 1usize
      while p < len {
        let tc: u8 = src[p]
        if tc == 10u8 { break }
        if tc == 35u8 { while p < len && src[p] != 10u8 { p = p + 1usize }; break }
        if tc != 32u8 && tc != 9u8 && tc != 13u8 { return ERR_SYNTAX }
        p = p + 1usize
      }
    } else if p < len && src[p] == 34u8 {
      // double-quoted with escapes & ${VAR}
      p = p + 1usize
      let mut pcnt: usize = 0usize
      let mut has_ref: bool = false
      let mut seg_s: usize = sp[0usize]
      let mut seg_l: usize = 0usize
      let mut closed: bool = false
      while p < len {
        let c: u8 = src[p]
        if c == 34u8 { p = p + 1usize; closed = true; break }
        if c == 10u8 { return ERR_UNCLOSED_STRING }
        if c == 92u8 {
          if p + 1usize >= len { return ERR_UNCLOSED_STRING }
          let e: u8 = src[p + 1usize]
          let mut ch: u8 = e
          if e == 110u8 { ch = 10u8 }
          else if e == 114u8 { ch = 13u8 }
          else if e == 116u8 { ch = 9u8 }
          else if e == 34u8 { ch = 34u8 }
          else if e == 92u8 { ch = 92u8 }
          else { return ERR_SYNTAX }
          let pr: i32 = sbuf_push_byte(sbuf, sp, ch)
          if pr < 0i32 { return pr }
          seg_l = seg_l + 1usize
          p = p + 2usize
        } else if c == 36u8 && p + 1usize < len && src[p + 1usize] == 123u8 {
          has_ref = true
          if seg_l > 0usize {
            if pcnt >= 32usize { return ERR_CAPACITY }
            let sn: i32 = new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_STR, seg_s, seg_l, 0usize, 0usize)
            if sn < 0i32 { return sn }
            wk_u[pbase + pcnt] = sn as usize
            pcnt = pcnt + 1usize
          }
          p = p + 2usize
          let r0: usize = p
          while p < len && is_alnum(src[p]) { p = p + 1usize }
          if p == r0 || p >= len || src[p] != 125u8 { return ERR_UNCLOSED_INTERP }
          let roff: i32 = sbuf_push_slice(sbuf, sp, src, r0, p - r0)
          if roff < 0i32 { return roff }
          let rn: i32 = new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_ENV_REF, roff as usize, p - r0, 0usize, 0usize)
          if rn < 0i32 { return rn }
          if pcnt >= 32usize { return ERR_CAPACITY }
          wk_u[pbase + pcnt] = rn as usize
          pcnt = pcnt + 1usize
          p = p + 1usize
          seg_s = sp[0usize]
          seg_l = 0usize
        } else {
          let pr: i32 = sbuf_push_byte(sbuf, sp, c)
          if pr < 0i32 { return pr }
          seg_l = seg_l + 1usize
          p = p + 1usize
        }
      }
      if !closed { return ERR_UNCLOSED_STRING }
      if !has_ref {
        val_node = new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_STR, seg_s, seg_l, 0usize, 0usize)
      } else {
        if seg_l > 0usize {
          if pcnt >= 32usize { return ERR_CAPACITY }
          let sn: i32 = new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_STR, seg_s, seg_l, 0usize, 0usize)
          if sn < 0i32 { return sn }
          wk_u[pbase + pcnt] = sn as usize
          pcnt = pcnt + 1usize
        }
        let istart: usize = icnt[0usize]
        if istart + pcnt > 512usize || istart + pcnt > it_koff.len() || istart + pcnt > it_klen.len() || istart + pcnt > it_val.len() { return ERR_CAPACITY }
        for i in 0usize..pcnt {
          it_koff[istart + i] = 0usize
          it_klen[istart + i] = 0usize
          it_val[istart + i] = wk_u[pbase + i]
        }
        icnt[0usize] = istart + pcnt
        val_node = new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_TEMPLATE, istart, pcnt, 0usize, 0usize)
      }
      if val_node < 0i32 { return val_node }
      while p < len {
        let tc: u8 = src[p]
        if tc == 10u8 { break }
        if tc == 35u8 { while p < len && src[p] != 10u8 { p = p + 1usize }; break }
        if tc != 32u8 && tc != 9u8 && tc != 13u8 { return ERR_SYNTAX }
        p = p + 1usize
      }
    } else {
      // unquoted value up to inline # comment or newline
      let v0: usize = p
      let mut ve: usize = p
      while p < len {
        let uc: u8 = src[p]
        if uc == 10u8 || uc == 13u8 { break }
        if uc == 35u8 && p > v0 {
          let prev: u8 = src[p - 1usize]
          if prev == 32u8 || prev == 9u8 {
            while p < len && src[p] != 10u8 { p = p + 1usize }
            break
          }
        }
        p = p + 1usize
        ve = p
      }
      while ve > v0 && (src[ve - 1usize] == 32u8 || src[ve - 1usize] == 9u8) { ve = ve - 1usize }
      // check for ${VAR} in unquoted value
      let mut pcnt: usize = 0usize
      let mut has_ref: bool = false
      let mut seg_s: usize = sp[0usize]
      let mut seg_l: usize = 0usize
      let mut q: usize = v0
      while q < ve {
        if src[q] == 36u8 && q + 1usize < ve && src[q + 1usize] == 123u8 {
          has_ref = true
          if seg_l > 0usize {
            if pcnt >= 32usize { return ERR_CAPACITY }
            let sn: i32 = new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_STR, seg_s, seg_l, 0usize, 0usize)
            if sn < 0i32 { return sn }
            wk_u[pbase + pcnt] = sn as usize
            pcnt = pcnt + 1usize
          }
          q = q + 2usize
          let r0: usize = q
          while q < ve && is_alnum(src[q]) { q = q + 1usize }
          if q == r0 || q >= ve || src[q] != 125u8 { return ERR_UNCLOSED_INTERP }
          let roff: i32 = sbuf_push_slice(sbuf, sp, src, r0, q - r0)
          if roff < 0i32 { return roff }
          let rn: i32 = new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_ENV_REF, roff as usize, q - r0, 0usize, 0usize)
          if rn < 0i32 { return rn }
          if pcnt >= 32usize { return ERR_CAPACITY }
          wk_u[pbase + pcnt] = rn as usize
          pcnt = pcnt + 1usize
          q = q + 1usize
          seg_s = sp[0usize]
          seg_l = 0usize
        } else {
          let pr: i32 = sbuf_push_byte(sbuf, sp, src[q])
          if pr < 0i32 { return pr }
          seg_l = seg_l + 1usize
          q = q + 1usize
        }
      }
      if !has_ref {
        val_node = new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_STR, seg_s, seg_l, 0usize, 0usize)
      } else {
        if seg_l > 0usize {
          if pcnt >= 32usize { return ERR_CAPACITY }
          let sn: i32 = new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_STR, seg_s, seg_l, 0usize, 0usize)
          if sn < 0i32 { return sn }
          wk_u[pbase + pcnt] = sn as usize
          pcnt = pcnt + 1usize
        }
        let istart: usize = icnt[0usize]
        if istart + pcnt > 512usize || istart + pcnt > it_koff.len() || istart + pcnt > it_klen.len() || istart + pcnt > it_val.len() { return ERR_CAPACITY }
        for i in 0usize..pcnt {
          it_koff[istart + i] = 0usize
          it_klen[istart + i] = 0usize
          it_val[istart + i] = wk_u[pbase + i]
        }
        icnt[0usize] = istart + pcnt
        val_node = new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_TEMPLATE, istart, pcnt, 0usize, 0usize)
      }
      if val_node < 0i32 { return val_node }
    }

    let sr: i32 = add_sym(
      sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, scnt,
      sbuf, 2u8, koff, klen, val_node as usize
    )
    if sr < 0i32 { return sr }
    if vcnt >= 64usize { return ERR_CAPACITY }
    wk_u[kbase + vcnt] = koff
    wk_u[lbase + vcnt] = klen
    wk_u[vbase + vcnt] = val_node as usize
    vcnt = vcnt + 1usize
  }

  let istart: usize = icnt[0usize]
  if istart + vcnt > 512usize || istart + vcnt > it_koff.len() || istart + vcnt > it_klen.len() || istart + vcnt > it_val.len() { return ERR_CAPACITY }
  for i in 0usize..vcnt {
    it_koff[istart + i] = wk_u[kbase + i]
    it_klen[istart + i] = wk_u[lbase + i]
    it_val[istart + i] = wk_u[vbase + i]
  }
  icnt[0usize] = istart + vcnt
  new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_OBJ, istart, vcnt, 0usize, 0usize)
}

// ============================================================================
// 6. .ini Parser (sections, keys, comments, duplicates rejected)
// ============================================================================

fn parse_ini_doc(
  src: &[u8], len: usize,
  sbuf: &mut [u8], sp: &mut [usize],
  n_kind: &mut [u8], n_a: &mut [usize], n_b: &mut [usize], n_c: &mut [usize], n_d: &mut [usize], ncnt: &mut [usize],
  it_koff: &mut [usize], it_klen: &mut [usize], it_val: &mut [usize], icnt: &mut [usize],
  wk_u: &mut [usize]
) -> i32
  requires len <= src.len() && sbuf.len() >= 16384usize && sp.len() >= 1usize && n_kind.len() >= 512usize && n_a.len() >= 512usize && n_b.len() >= 512usize && n_c.len() >= 512usize && n_d.len() >= 512usize && ncnt.len() >= 1usize && it_koff.len() >= 512usize && it_klen.len() >= 512usize && it_val.len() >= 512usize && icnt.len() >= 1usize && wk_u.len() >= 16384usize
{
  let skbase: usize = 0usize
  let slbase: usize = 32usize
  let svbase: usize = 64usize
  let mut sec_cnt: usize = 0usize

  let ckbase: usize = 96usize
  let clbase: usize = 160usize
  let cvbase: usize = 224usize
  let mut cur_cnt: usize = 0usize
  let mut has_sec: bool = false
  let mut cur_sec_off: usize = 0usize
  let mut cur_sec_len: usize = 0usize

  let mut p: usize = 0usize
  while p < len {
    while p < len {
      let wc: u8 = src[p]
      if wc != 32u8 && wc != 9u8 && wc != 13u8 && wc != 10u8 { break }
      p = p + 1usize
    }
    if p >= len { break }
    let fc: u8 = src[p]
    if fc == 35u8 || fc == 59u8 {
      while p < len && src[p] != 10u8 { p = p + 1usize }
      continue
    }
    if fc == 91u8 {
      // flush previous section
      if has_sec || cur_cnt > 0usize {
        let istart: usize = icnt[0usize]
        if istart + cur_cnt > 512usize || istart + cur_cnt > it_koff.len() || istart + cur_cnt > it_klen.len() || istart + cur_cnt > it_val.len() { return ERR_CAPACITY }
        for i in 0usize..cur_cnt {
          it_koff[istart + i] = wk_u[ckbase + i]
          it_klen[istart + i] = wk_u[clbase + i]
          it_val[istart + i] = wk_u[cvbase + i]
        }
        icnt[0usize] = istart + cur_cnt
        let sn: i32 = new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_OBJ, istart, cur_cnt, 0usize, 0usize)
        if sn < 0i32 { return sn }
        if sec_cnt >= 32usize { return ERR_CAPACITY }
        if !has_sec {
          let goff: usize = sp[0usize]
          if goff + 7usize > 16384usize { return ERR_CAPACITY }
          let _g: usize = push_lit_global(sbuf, goff)
          sp[0usize] = goff + 7usize
          wk_u[skbase + sec_cnt] = goff
          wk_u[slbase + sec_cnt] = 7usize
        } else {
          wk_u[skbase + sec_cnt] = cur_sec_off
          wk_u[slbase + sec_cnt] = cur_sec_len
        }
        wk_u[svbase + sec_cnt] = sn as usize
        sec_cnt = sec_cnt + 1usize
        cur_cnt = 0usize
      }
      p = p + 1usize
      let s0: usize = p
      while p < len {
        let sc: u8 = src[p]
        if sc == 93u8 || sc == 10u8 { break }
        p = p + 1usize
      }
      if p >= len || src[p] != 93u8 { return ERR_SYNTAX }
      let mut se: usize = p
      let mut ss: usize = s0
      while ss < se {
        let sc: u8 = src[ss]
        if sc != 32u8 && sc != 9u8 { break }
        ss = ss + 1usize
      }
      while se > ss {
        let ec: u8 = src[se - 1usize]
        if ec != 32u8 && ec != 9u8 { break }
        se = se - 1usize
      }
      if se == ss { return ERR_SYNTAX }
      p = p + 1usize
      while p < len {
        let tc: u8 = src[p]
        if tc == 10u8 { break }
        if tc == 35u8 || tc == 59u8 { while p < len && src[p] != 10u8 { p = p + 1usize }; break }
        if tc != 32u8 && tc != 9u8 && tc != 13u8 { return ERR_SYNTAX }
        p = p + 1usize
      }
      let soff_i: i32 = sbuf_push_slice(sbuf, sp, src, ss, se - ss)
      if soff_i < 0i32 { return soff_i }
      // check duplicate section
      for j in 0usize..sec_cnt {
        if bytes_eq_same(sbuf, wk_u[skbase + j], wk_u[slbase + j], soff_i as usize, se - ss) {
          return ERR_DUP_SECTION
        }
      }
      cur_sec_off = soff_i as usize
      cur_sec_len = se - ss
      has_sec = true
      continue
    }

    // key = value or key : value
    let k0: usize = p
    while p < len {
      let kc: u8 = src[p]
      if kc == 61u8 || kc == 58u8 || kc == 10u8 { break }
      p = p + 1usize
    }
    if p >= len { return ERR_SYNTAX }
    let sep: u8 = src[p]
    if sep != 61u8 && sep != 58u8 { return ERR_SYNTAX }
    let mut ke: usize = p
    while ke > k0 {
      let ec: u8 = src[ke - 1usize]
      if ec != 32u8 && ec != 9u8 { break }
      ke = ke - 1usize
    }
    if ke == k0 { return ERR_SYNTAX }
    p = p + 1usize
    while p < len {
      let wc: u8 = src[p]
      if wc != 32u8 && wc != 9u8 { break }
      p = p + 1usize
    }

    let v0: usize = p
    let mut ve: usize = p
    while p < len {
      let vc: u8 = src[p]
      if vc == 10u8 || vc == 13u8 { break }
      if (vc == 35u8 || vc == 59u8) && p > v0 {
        let prev: u8 = src[p - 1usize]
        if prev == 32u8 || prev == 9u8 {
          while p < len && src[p] != 10u8 { p = p + 1usize }
          break
        }
      }
      p = p + 1usize
      ve = p
    }
    while ve > v0 {
      let ec: u8 = src[ve - 1usize]
      if ec != 32u8 && ec != 9u8 { break }
      ve = ve - 1usize
    }

    let koff_i: i32 = sbuf_push_slice(sbuf, sp, src, k0, ke - k0)
    if koff_i < 0i32 { return koff_i }
    for j in 0usize..cur_cnt {
      if bytes_eq_same(sbuf, wk_u[ckbase + j], wk_u[clbase + j], koff_i as usize, ke - k0) {
        return ERR_DUP_KEY
      }
    }
    let voff_i: i32 = sbuf_push_slice(sbuf, sp, src, v0, ve - v0)
    if voff_i < 0i32 { return voff_i }
    let vn: i32 = new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_STR, voff_i as usize, ve - v0, 0usize, 0usize)
    if vn < 0i32 { return vn }
    if cur_cnt >= 64usize { return ERR_CAPACITY }
    wk_u[ckbase + cur_cnt] = koff_i as usize
    wk_u[clbase + cur_cnt] = ke - k0
    wk_u[cvbase + cur_cnt] = vn as usize
    cur_cnt = cur_cnt + 1usize
  }

  // flush final section
  if has_sec || cur_cnt > 0usize {
    let istart: usize = icnt[0usize]
    if istart + cur_cnt > 512usize || istart + cur_cnt > it_koff.len() || istart + cur_cnt > it_klen.len() || istart + cur_cnt > it_val.len() { return ERR_CAPACITY }
    for i in 0usize..cur_cnt {
      it_koff[istart + i] = wk_u[ckbase + i]
      it_klen[istart + i] = wk_u[clbase + i]
      it_val[istart + i] = wk_u[cvbase + i]
    }
    icnt[0usize] = istart + cur_cnt
    let sn: i32 = new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_OBJ, istart, cur_cnt, 0usize, 0usize)
    if sn < 0i32 { return sn }
    if sec_cnt >= 32usize { return ERR_CAPACITY }
    if !has_sec {
      let goff: usize = sp[0usize]
      if goff + 7usize > 16384usize { return ERR_CAPACITY }
      let _g: usize = push_lit_global(sbuf, goff)
      sp[0usize] = goff + 7usize
      wk_u[skbase + sec_cnt] = goff
      wk_u[slbase + sec_cnt] = 7usize
    } else {
      wk_u[skbase + sec_cnt] = cur_sec_off
      wk_u[slbase + sec_cnt] = cur_sec_len
    }
    wk_u[svbase + sec_cnt] = sn as usize
    sec_cnt = sec_cnt + 1usize
  }

  let istart: usize = icnt[0usize]
  if istart + sec_cnt > 512usize || istart + sec_cnt > it_koff.len() || istart + sec_cnt > it_klen.len() || istart + sec_cnt > it_val.len() { return ERR_CAPACITY }
  for i in 0usize..sec_cnt {
    it_koff[istart + i] = wk_u[skbase + i]
    it_klen[istart + i] = wk_u[slbase + i]
    it_val[istart + i] = wk_u[svbase + i]
  }
  icnt[0usize] = istart + sec_cnt
  new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_OBJ, istart, sec_cnt, 0usize, 0usize)
}

// ============================================================================
// 7. Cycle-Detecting Expression & Variable Resolver
// ============================================================================

fn node_to_string_append(
  id: usize, sbuf: &mut [u8], sp: &mut [usize],
  n_kind: &[u8], n_a: &[usize], n_b: &[usize]
) -> i32
  requires n_kind.len() >= 512usize && n_a.len() >= 512usize && n_b.len() >= 512usize && sbuf.len() >= 16384usize && sp.len() >= 1usize
{
  let k: u8 = n_kind[id]
  if k == NK_STR || k == NK_NUM {
    return sbuf_copy_self(sbuf, sp, n_a[id], n_b[id])
  }
  if k == NK_BOOL {
    let p: usize = sp[0usize]
    if p + 5usize > 16384usize { return ERR_CAPACITY }
    let n: usize = if n_a[id] != 0usize { push_lit_true(sbuf, p) } else { push_lit_false(sbuf, p) }
    sp[0usize] = p + n
    return p as i32
  }
  if k == NK_NULL {
    let p: usize = sp[0usize]
    if p + 4usize > 16384usize { return ERR_CAPACITY }
    let _c: usize = push_lit_null(sbuf, p)
    sp[0usize] = p + 4usize
    return p as i32
  }
  ERR_TYPE
}

fn nodes_equal(a: usize, b: usize, sbuf: &[u8], n_kind: &[u8], n_a: &[usize], n_b: &[usize]) -> bool
  requires n_kind.len() >= 512usize && n_a.len() >= 512usize && n_b.len() >= 512usize && sbuf.len() >= 16384usize
{
  if n_kind[a] != n_kind[b] { return false }
  let k: u8 = n_kind[a]
  if k == NK_NULL { return true }
  if k == NK_BOOL { return n_a[a] == n_a[b] }
  if k == NK_STR || k == NK_NUM {
    return bytes_eq(sbuf, n_a[a], n_b[a], sbuf, n_a[b], n_b[b])
  }
  false
}

fn resolve_sym(
  idx: usize, depth: usize,
  sbuf: &mut [u8], sp: &mut [usize],
  n_kind: &mut [u8], n_a: &mut [usize], n_b: &mut [usize], n_c: &mut [usize], n_d: &mut [usize], ncnt: &mut [usize],
  it_koff: &mut [usize], it_klen: &mut [usize], it_val: &mut [usize], icnt: &mut [usize],
  sym_kind: &mut [u8], sym_noff: &mut [usize], sym_nlen: &mut [usize],
  sym_expr: &mut [usize], sym_val: &mut [usize], sym_state: &mut [u8], scnt: usize,
  wk_u: &mut [usize], wk_up: usize
) -> i32
  requires sbuf.len() >= 16384usize && sp.len() >= 1usize && n_kind.len() >= 512usize && n_a.len() >= 512usize && n_b.len() >= 512usize && n_c.len() >= 512usize && n_d.len() >= 512usize && ncnt.len() >= 1usize && it_koff.len() >= 512usize && it_klen.len() >= 512usize && it_val.len() >= 512usize && icnt.len() >= 1usize && sym_kind.len() >= 128usize && sym_noff.len() >= 128usize && sym_nlen.len() >= 128usize && sym_expr.len() >= 128usize && sym_val.len() >= 128usize && sym_state.len() >= 128usize && scnt <= 128usize && wk_u.len() >= 16384usize
{
  if idx >= 128usize { return ERR_CAPACITY }
  if sym_state[idx] == 2u8 { return sym_val[idx] as i32 }
  if sym_state[idx] == 1u8 { return ERR_CYCLE }
  sym_state[idx] = 1u8
  let r: i32 = resolve_node(
    sym_expr[idx], depth + 1usize, sbuf, sp,
    n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
    sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, scnt,
    wk_u, wk_up
  )
  if r < 0i32 { return r }
  sym_val[idx] = r as usize
  sym_state[idx] = 2u8
  r
}

fn resolve_node(
  id: usize, depth: usize,
  sbuf: &mut [u8], sp: &mut [usize],
  n_kind: &mut [u8], n_a: &mut [usize], n_b: &mut [usize], n_c: &mut [usize], n_d: &mut [usize], ncnt: &mut [usize],
  it_koff: &mut [usize], it_klen: &mut [usize], it_val: &mut [usize], icnt: &mut [usize],
  sym_kind: &mut [u8], sym_noff: &mut [usize], sym_nlen: &mut [usize],
  sym_expr: &mut [usize], sym_val: &mut [usize], sym_state: &mut [u8], scnt: usize,
  wk_u: &mut [usize], wk_up: usize
) -> i32
  requires sbuf.len() >= 16384usize && sp.len() >= 1usize && n_kind.len() >= 512usize && n_a.len() >= 512usize && n_b.len() >= 512usize && n_c.len() >= 512usize && n_d.len() >= 512usize && ncnt.len() >= 1usize && it_koff.len() >= 512usize && it_klen.len() >= 512usize && it_val.len() >= 512usize && icnt.len() >= 1usize && sym_kind.len() >= 128usize && sym_noff.len() >= 128usize && sym_nlen.len() >= 128usize && sym_expr.len() >= 128usize && sym_val.len() >= 128usize && sym_state.len() >= 128usize && scnt <= 128usize && wk_u.len() >= 16384usize
{
  if depth > MAX_DEPTH { return ERR_MAX_DEPTH }
  if id >= 512usize { return ERR_CAPACITY }
  let k: u8 = n_kind[id]
  if k == NK_NULL || k == NK_BOOL || k == NK_NUM || k == NK_STR {
    return id as i32
  }
  if k == NK_VAR_REF || k == NK_LOCAL_REF || k == NK_ENV_REF {
    let sk: u8 = if k == NK_VAR_REF { 0u8 } else if k == NK_LOCAL_REF { 1u8 } else { 2u8 }
    let idx: i32 = find_sym(sym_kind, sym_noff, sym_nlen, scnt, sbuf, sk, n_a[id], n_b[id])
    if idx < 0i32 { return ERR_UNDEF_REF }
    return resolve_sym(
      idx as usize, depth + 1usize, sbuf, sp,
      n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
      sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, scnt,
      wk_u, wk_up
    )
  }
  if k == NK_TEMPLATE {
    if wk_up + 32usize > wk_u.len() { return ERR_CAPACITY }
    let start: usize = n_a[id]
    let cnt: usize = n_b[id]
    let rbase: usize = wk_up
    for i in 0usize..cnt {
      let rv: i32 = resolve_node(
        it_val[start + i], depth + 1usize, sbuf, sp,
        n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
        sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, scnt,
        wk_u, wk_up + 32usize
      )
      if rv < 0i32 { return rv }
      wk_u[rbase + i] = rv as usize
    }
    let out_off: usize = sp[0usize]
    for i in 0usize..cnt {
      let ar: i32 = node_to_string_append(wk_u[rbase + i], sbuf, sp, n_kind, n_a, n_b)
      if ar < 0i32 { return ar }
    }
    let out_len: usize = sp[0usize] - out_off
    return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_STR, out_off, out_len, 0usize, 0usize)
  }
  if k == NK_EQ || k == NK_NEQ {
    let lv: i32 = resolve_node(
      n_a[id], depth + 1usize, sbuf, sp,
      n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
      sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, scnt,
      wk_u, wk_up
    )
    if lv < 0i32 { return lv }
    let rv: i32 = resolve_node(
      n_b[id], depth + 1usize, sbuf, sp,
      n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
      sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, scnt,
      wk_u, wk_up
    )
    if rv < 0i32 { return rv }
    let eq: bool = nodes_equal(lv as usize, rv as usize, sbuf, n_kind, n_a, n_b)
    let res: usize = if (k == NK_EQ && eq) || (k == NK_NEQ && !eq) { 1usize } else { 0usize }
    return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_BOOL, res, 0usize, 0usize, 0usize)
  }
  if k == NK_TERNARY {
    let cv: i32 = resolve_node(
      n_a[id], depth + 1usize, sbuf, sp,
      n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
      sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, scnt,
      wk_u, wk_up
    )
    if cv < 0i32 { return cv }
    if n_kind[cv as usize] != NK_BOOL { return ERR_TYPE }
    let branch: usize = if n_a[cv as usize] != 0usize { n_b[id] } else { n_c[id] }
    return resolve_node(
      branch, depth + 1usize, sbuf, sp,
      n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
      sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, scnt,
      wk_u, wk_up
    )
  }
  if k == NK_CONCAT {
    let start: usize = n_a[id]
    let cnt: usize = n_b[id]
    if cnt == 0usize {
      return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_STR, 0usize, 0usize, 0usize, 0usize)
    }
    if wk_up + 32usize > wk_u.len() { return ERR_CAPACITY }
    let rbase: usize = wk_up
    for i in 0usize..cnt {
      let rv: i32 = resolve_node(
        it_val[start + i], depth + 1usize, sbuf, sp,
        n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
        sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, scnt,
        wk_u, wk_up + 32usize
      )
      if rv < 0i32 { return rv }
      wk_u[rbase + i] = rv as usize
    }
    if n_kind[wk_u[rbase]] == NK_LIST {
      let mut total: usize = 0usize
      for i in 0usize..cnt {
        if n_kind[wk_u[rbase + i]] != NK_LIST { return ERR_TYPE }
        total = total + n_b[wk_u[rbase + i]]
      }
      let istart: usize = icnt[0usize]
      if istart + total > 512usize || istart + total > it_koff.len() || istart + total > it_klen.len() || istart + total > it_val.len() { return ERR_CAPACITY }
      let mut idx: usize = istart
      for i in 0usize..cnt {
        let ls: usize = n_a[wk_u[rbase + i]]
        let lc: usize = n_b[wk_u[rbase + i]]
        for j in 0usize..lc {
          it_koff[idx] = 0usize
          it_klen[idx] = 0usize
          it_val[idx] = it_val[ls + j]
          idx = idx + 1usize
        }
      }
      icnt[0usize] = istart + total
      return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_LIST, istart, total, 0usize, 0usize)
    } else {
      let out_off: usize = sp[0usize]
      for i in 0usize..cnt {
        let ar: i32 = node_to_string_append(wk_u[rbase + i], sbuf, sp, n_kind, n_a, n_b)
        if ar < 0i32 { return ar }
      }
      let out_len: usize = sp[0usize] - out_off
      return new_node(n_kind, n_a, n_b, n_c, n_d, ncnt, NK_STR, out_off, out_len, 0usize, 0usize)
    }
  }
  if k == NK_LIST || k == NK_OBJ {
    let start: usize = n_a[id]
    let cnt: usize = n_b[id]
    for i in 0usize..cnt {
      let rv: i32 = resolve_node(
        it_val[start + i], depth + 1usize, sbuf, sp,
        n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
        sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, scnt,
        wk_u, wk_up
      )
      if rv < 0i32 { return rv }
      it_val[start + i] = rv as usize
    }
    return id as i32
  }
  ERR_SYNTAX
}

// ============================================================================
// 8. Secret-Redacting Linter
// ============================================================================

fn contains_ci(buf: &[u8], off: usize, len: usize, pat: str) -> bool {
  let pl: usize = pat.len()
  if pl == 0usize || len < pl { return false }
  let mut i: usize = 0usize
  while i + pl <= len {
    let mut ok: bool = true
    let mut j: usize = 0usize
    while j < pl {
      if to_lower(buf[off + i + j]) != to_lower(str_byte(pat, j)) {
        ok = false
        break
      }
      j = j + 1usize
    }
    if ok { return true }
    i = i + 1usize
  }
  false
}

fn classify_secret(sbuf: &[u8], koff: usize, klen: usize, voff: usize, vlen: usize) -> i32
  requires sbuf.len() >= 16384usize
{
  if vlen == 0usize { return SEC_NONE }
  if has_pem_priv(sbuf, voff, vlen) { return SEC_PRIVATE_KEY }
  if vlen >= 20usize {
    let mut i: usize = 0usize
    while i + 20usize <= vlen {
      if eq4(sbuf, voff + i, 4usize, 65u8, 75u8, 73u8, 65u8) || eq4(sbuf, voff + i, 4usize, 65u8, 83u8, 73u8, 65u8) {
        let mut ok: bool = true
        for j in 4usize..20usize {
          if !is_upper_alnum(sbuf[voff + i + j]) { ok = false; break }
        }
        if ok { return SEC_AWS_KEY }
      }
      i = i + 1usize
    }
  }
  if vlen >= 39usize {
    let mut i: usize = 0usize
    while i + 39usize <= vlen {
      if eq4(sbuf, voff + i, 4usize, 65u8, 73u8, 122u8, 97u8) {
        let mut ok: bool = true
        for j in 4usize..39usize {
          let c: u8 = sbuf[voff + i + j]
          if !(is_alnum(c) || c == 45u8) { ok = false; break }
        }
        if ok { return SEC_GCP_KEY }
      }
      i = i + 1usize
    }
  }
  if vlen >= 16usize {
    if eq4(sbuf, voff, 4usize, 103u8, 104u8, 112u8, 95u8) || eq4(sbuf, voff, 4usize, 103u8, 104u8, 111u8, 95u8) ||
       eq3(sbuf, voff, 3usize, 115u8, 107u8, 45u8) || eq5(sbuf, voff, 5usize, 120u8, 111u8, 120u8, 98u8, 45u8) ||
       eq5(sbuf, voff, 5usize, 120u8, 111u8, 120u8, 112u8, 45u8) {
      return SEC_API_TOKEN
    }
  }
  if klen > 0usize {
    if has_ci6(sbuf, koff, klen, 115u8, 101u8, 99u8, 114u8, 101u8, 116u8) ||
       has_ci6(sbuf, koff, klen, 112u8, 97u8, 115u8, 115u8, 119u8, 111u8) ||
       has_ci6(sbuf, koff, klen, 112u8, 97u8, 115u8, 115u8, 119u8, 100u8) ||
       has_ci7(sbuf, koff, klen, 97u8, 112u8, 105u8, 95u8, 107u8, 101u8, 121u8) ||
       has_ci6(sbuf, koff, klen, 97u8, 112u8, 105u8, 107u8, 101u8, 121u8) ||
       has_ci5(sbuf, koff, klen, 116u8, 111u8, 107u8, 101u8, 110u8) ||
       has_ci7(sbuf, koff, klen, 112u8, 114u8, 105u8, 118u8, 97u8, 116u8, 101u8) {
      return SEC_SECRET_KEY
    }
  }
  SEC_NONE
}

// ============================================================================
// 9. Canonical JSON Exporter (with optional secret redaction)
// ============================================================================

fn out_push_esc2(out: &mut [u8], op: &mut [usize], a: u8, b: u8) -> i32
  requires out.len() >= 16384usize && op.len() >= 1usize
{
  let p: usize = op[0usize]
  if p + 2usize > 16384usize { return ERR_CAPACITY }
  out[p] = a; out[p + 1usize] = b; op[0usize] = p + 2usize; OK
}
fn out_push_byte(out: &mut [u8], op: &mut [usize], b: u8) -> i32
  requires out.len() >= 16384usize && op.len() >= 1usize
{
  let p: usize = op[0usize]
  if p >= 16384usize { return ERR_CAPACITY }
  out[p] = b
  op[0usize] = p + 1usize
  OK
}

fn out_push_str(out: &mut [u8], op: &mut [usize], s: str) -> i32
  requires out.len() >= 16384usize && op.len() >= 1usize
{
  let n: usize = s.len()
  let p: usize = op[0usize]
  if p + n > 16384usize { return ERR_CAPACITY }
  let _c: usize = copy_str(out, p, s)
  op[0usize] = p + n
  OK
}

fn out_push_json_str(out: &mut [u8], op: &mut [usize], sbuf: &[u8], off: usize, len: usize) -> i32
  requires out.len() >= 16384usize && op.len() >= 1usize && sbuf.len() >= 16384usize
{
  let r0: i32 = out_push_byte(out, op, 34u8)
  if r0 != OK { return r0 }
  let mut i: usize = 0usize
  while i < len {
    let c: u8 = sbuf[off + i]
    if c == 34u8 { let r: i32 = out_push_esc2(out, op, 92u8, 34u8); if r != OK { return r } }
    else if c == 92u8 { let r: i32 = out_push_esc2(out, op, 92u8, 92u8); if r != OK { return r } }
    else if c == 10u8 { let r: i32 = out_push_esc2(out, op, 92u8, 110u8); if r != OK { return r } }
    else if c == 13u8 { let r: i32 = out_push_esc2(out, op, 92u8, 114u8); if r != OK { return r } }
    else if c == 9u8 { let r: i32 = out_push_esc2(out, op, 92u8, 116u8); if r != OK { return r } }
    else { let r: i32 = out_push_byte(out, op, c); if r != OK { return r } }
    i = i + 1usize
  }
  out_push_byte(out, op, 34u8)
}

fn export_json_node(
  id: usize, koff: usize, klen: usize, redact: bool,
  sbuf: &[u8], n_kind: &[u8], n_a: &[usize], n_b: &[usize],
  it_koff: &[usize], it_klen: &[usize], it_val: &[usize],
  out: &mut [u8], op: &mut [usize], sec_cnt: &mut [usize]
) -> i32
  requires sbuf.len() >= 16384usize && n_kind.len() >= 512usize && n_a.len() >= 512usize && n_b.len() >= 512usize && it_koff.len() >= 512usize && it_klen.len() >= 512usize && it_val.len() >= 512usize && out.len() >= 16384usize && op.len() >= 1usize && sec_cnt.len() >= 1usize
{
  if id >= 512usize { return ERR_CAPACITY }
  let k: u8 = n_kind[id]
  if k == NK_NULL { let p: usize = op[0usize]; if p + 4usize > 16384usize { return ERR_CAPACITY }; let _n: usize = push_lit_null(out, p); op[0usize] = p + 4usize; return OK }
  if k == NK_BOOL {
    let p: usize = op[0usize]; if p + 5usize > 16384usize { return ERR_CAPACITY }
    let n: usize = if n_a[id] != 0usize { push_lit_true(out, p) } else { push_lit_false(out, p) }
    op[0usize] = p + n; return OK
  }
  if k == NK_NUM {
    let p: usize = op[0usize]
    if p + n_b[id] > 16384usize { return ERR_CAPACITY }
    let _c: usize = copy_bytes(out, p, sbuf, n_a[id], n_b[id])
    op[0usize] = p + n_b[id]
    return OK
  }
  if k == NK_STR {
    let sk: i32 = classify_secret(sbuf, koff, klen, n_a[id], n_b[id])
    if sk != SEC_NONE {
      sec_cnt[0usize] = sec_cnt[0usize] + 1usize
      if redact { return out_push_redacted(out, op, sk) }
    }
    return out_push_json_str(out, op, sbuf, n_a[id], n_b[id])
  }
  if k == NK_LIST {
    let r0: i32 = out_push_byte(out, op, 91u8)
    if r0 != OK { return r0 }
    let start: usize = n_a[id]
    let cnt: usize = n_b[id]
    for i in 0usize..cnt {
      if i > 0usize {
        let rc: i32 = out_push_byte(out, op, 44u8)
        if rc != OK { return rc }
      }
      let re: i32 = export_json_node(
        it_val[start + i], 0usize, 0usize, redact,
        sbuf, n_kind, n_a, n_b, it_koff, it_klen, it_val, out, op, sec_cnt
      )
      if re != OK { return re }
    }
    return out_push_byte(out, op, 93u8)
  }
  if k == NK_OBJ {
    let r0: i32 = out_push_byte(out, op, 123u8)
    if r0 != OK { return r0 }
    let start: usize = n_a[id]
    let cnt: usize = n_b[id]
    for i in 0usize..cnt {
      if i > 0usize {
        let rc: i32 = out_push_byte(out, op, 44u8)
        if rc != OK { return rc }
      }
      let rk: i32 = out_push_json_str(out, op, sbuf, it_koff[start + i], it_klen[start + i])
      if rk != OK { return rk }
      let rc2: i32 = out_push_byte(out, op, 58u8)
      if rc2 != OK { return rc2 }
      let rv: i32 = export_json_node(
        it_val[start + i], it_koff[start + i], it_klen[start + i], redact,
        sbuf, n_kind, n_a, n_b, it_koff, it_klen, it_val, out, op, sec_cnt
      )
      if rv != OK { return rv }
    }
    return out_push_byte(out, op, 125u8)
  }
  ERR_SYNTAX
}

// ============================================================================
// 10. Unified Pipeline: Parse -> Resolve -> Lint/Export JSON -> Digest
// ============================================================================

fn process_config(
  src: &[u8], len: usize, fmt: i32, redact: bool,
  sbuf: &mut [u8],
  n_kind: &mut [u8], n_a: &mut [usize], n_b: &mut [usize], n_c: &mut [usize], n_d: &mut [usize],
  it_koff: &mut [usize], it_klen: &mut [usize], it_val: &mut [usize],
  sym_kind: &mut [u8], sym_noff: &mut [usize], sym_nlen: &mut [usize],
  sym_expr: &mut [usize], sym_val: &mut [usize], sym_state: &mut [u8],
  out: &mut [u8], out_len: &mut [usize], sec_cnt: &mut [usize],
  sp: &mut [usize], ncnt: &mut [usize], icnt: &mut [usize], scnt: &mut [usize],
  pos: &mut [usize], op: &mut [usize], tmp_len: &mut [usize],
  wk_u: &mut [usize], wk_b: &mut [u8]
) -> i32
  requires sbuf.len() >= 16384usize && n_kind.len() >= 512usize && n_a.len() >= 512usize && n_b.len() >= 512usize && n_c.len() >= 512usize && n_d.len() >= 512usize && it_koff.len() >= 512usize && it_klen.len() >= 512usize && it_val.len() >= 512usize && sym_kind.len() >= 128usize && sym_noff.len() >= 128usize && sym_nlen.len() >= 128usize && sym_expr.len() >= 128usize && sym_val.len() >= 128usize && sym_state.len() >= 128usize && out.len() >= 16384usize && out_len.len() >= 1usize && sec_cnt.len() >= 1usize && sp.len() >= 1usize && ncnt.len() >= 1usize && icnt.len() >= 1usize && scnt.len() >= 1usize && pos.len() >= 1usize && op.len() >= 1usize && tmp_len.len() >= 1usize && wk_u.len() >= 16384usize && wk_b.len() >= 4096usize
{
  if len > src.len() { return ERR_CAPACITY }
  sp[0usize] = 0usize
  ncnt[0usize] = 0usize
  icnt[0usize] = 0usize
  scnt[0usize] = 0usize
  pos[0usize] = 0usize

  let mut root: i32 = 0i32
  if fmt == FMT_HCL {
    root = hcl_parse_body(
      src, len, pos, 0usize, false, sbuf, sp,
      n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
      sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, scnt,
      tmp_len, wk_u, 0usize, wk_b, 0usize
    )
  } else if fmt == FMT_ENV {
    root = parse_env_doc(
      src, len, sbuf, sp,
      n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
      sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, scnt,
      wk_u
    )
  } else {
    root = parse_ini_doc(
      src, len, sbuf, sp,
      n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
      wk_u
    )
  }
  if root < 0i32 { return root }

  // Resolve all symbols first to catch cycles even in unused locals/vars
  let sn: usize = scnt[0usize]
  if sn > 128usize { return ERR_CAPACITY }
  for i in 0usize..sn {
    let sr: i32 = resolve_sym(
      i, 0usize, sbuf, sp,
      n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
      sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, sn,
      wk_u, 0usize
    )
    if sr < 0i32 { return sr }
  }

  let rr: i32 = resolve_node(
    root as usize, 0usize, sbuf, sp,
    n_kind, n_a, n_b, n_c, n_d, ncnt, it_koff, it_klen, it_val, icnt,
    sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state, sn,
    wk_u, 0usize
  )
  if rr < 0i32 { return rr }

  op[0usize] = 0usize
  sec_cnt[0usize] = 0usize
  let er: i32 = export_json_node(
    rr as usize, 0usize, 0usize, redact,
    sbuf, n_kind, n_a, n_b, it_koff, it_klen, it_val, out, op, sec_cnt
  )
  if er != OK { return er }
  out_len[0usize] = op[0usize]
  OK
}

// ============================================================================
// 11. Built-in 36-Case Parity Corpus (HCL2 + .env + .ini + Adversarial)
// ============================================================================

fn parity_case_fmt(i: usize) -> i32 {
  if i < 20usize { return FMT_HCL }
  if i < 28usize { return FMT_ENV }
  FMT_INI
}

fn parity_case_expect_ok(i: usize) -> bool {
  if i == 11usize || i == 12usize || i == 13usize || i == 14usize || i == 15usize ||
     i == 16usize || i == 17usize || i == 18usize || i == 19usize { return false }
  if i == 24usize || i == 25usize || i == 26usize || i == 27usize { return false }
  if i == 32usize || i == 33usize || i == 34usize || i == 35usize { return false }
  true
}

fn parity_case_src(i: usize) -> str {
  // 0..10: Valid HCL2 cases
  if i == 0usize { return "region = \"us-east-1\"\ncount = 3\nenabled = true\n" }
  if i == 1usize { return "# hash comment\n// slash comment\n/* block\ncomment */\npi = 3.14\nneg = -42\nempty = null\n" }
  if i == 2usize { return "variable \"env\" {\n  default = \"prod\"\n}\nlocals {\n  prefix = \"app-${var.env}\"\n}\nresource \"aws_s3_bucket\" \"logs\" {\n  bucket = \"${local.prefix}-logs\"\n}\n" }
  if i == 3usize { return "variable \"is_prod\" { default = true }\noutput \"tier\" {\n  value = var.is_prod ? \"large\" : \"small\"\n}\n" }
  if i == 4usize { return "variable \"a\" { default = \"hello\" }\nvariable \"b\" { default = \"world\" }\nmsg = concat(var.a, \"-\", var.b)\n" }
  if i == 5usize { return "a = [1, 2, 3,]\nb = concat([\"x\", \"y\"], [\"z\"])\n" }
  if i == 6usize { return "cfg = {\n  host = \"db.internal\"\n  port = 5432\n  tls = true\n}\n" }
  if i == 7usize { return "script = <<EOF\nline1\n  line2\nEOF\n" }
  if i == 8usize { return "script = <<-EOF\n    line1\n      line2\n  EOF\n" }
  if i == 9usize { return "variable \"x\" { default = \"ok\" }\nmatch = var.x == \"ok\" ? true : false\nneq = var.x != \"no\" ? 1 : 0\n" }
  if i == 10usize { return "provider \"aws\" {\n  access_key = \"AKIA\x49OSFODNN7EXAMPLE\"\n  gcp_key = \"AIza\x53yD-1234567890abcdefGHIJKLMNOPQRSTU\"\n  api_token = \"ghp\x5f1234567890abcdef123456\"\n  pem = \"-----BEGIN RSA PRIVATE KEY-----\\nMIIE\\n-----END RSA PRIVATE KEY-----\"\n  db_password = \"supersecret123\"\n}\n" }

  // 11..19: Adversarial HCL2 rejections
  if i == 11usize { return "locals {\n  a = local.b\n  b = local.a\n}\n" }
  if i == 12usize { return "locals {\n  a = local.b\n  b = local.c\n  c = local.a\n}\n" }
  if i == 13usize { return "x = var.missing\n" }
  if i == 14usize { return "x = \"hello ${local.nope}\"\n" }
  if i == 15usize { return "a = 1\na = 2\n" }
  if i == 16usize { return "s = <<EOF\nhello\nworld\n" }
  if i == 17usize { return "/* unclosed comment\na = 1\n" }
  if i == 18usize { return "s = \"unclosed\n" }
  if i == 19usize { return "a = [[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]\n" }

  // 20..23: Valid .env cases
  if i == 20usize { return "# app env\nexport PORT=8080\nHOST=localhost # inline comment\n" }
  if i == 21usize { return "BASE=/opt/app\nBIN=\"${BASE}/bin\"\nRAW='${BASE}/raw'\n" }
  if i == 22usize { return "MSG=\"line1\\nline2\\t\\\"ok\\\"\"\n" }
  if i == 23usize { return "AWS_ACCESS_KEY_ID=AKIA\x31234567890ABCDEF\nAPP_SECRET=mytopsecret\n" }

  // 24..27: Adversarial .env rejections
  if i == 24usize { return "A=${B}\nB=${A}\n" }
  if i == 25usize { return "A=${MISSING}\n" }
  if i == 26usize { return "A=1\nA=2\n" }
  if i == 27usize { return "A=\"unclosed\n" }

  // 28..31: Valid .ini cases
  if i == 28usize { return "; global comment\n[server]\nhost = 127.0.0.1\nport = 8080 # inline\n" }
  if i == 29usize { return "[db]\nuser : admin\npassword : s3cr3t\n[cache]\nttl = 60\n" }
  if i == 30usize { return "global_k = global_v\n[sec1]\na = b\n" }
  if i == 31usize { return "[auth]\ntoken = sk-abcdef1234567890xyz\n" }

  // 32..35: Adversarial .ini rejections
  if i == 32usize { return "[server]\nhost = a\nhost = b\n" }
  if i == 33usize { return "[server]\na = 1\n[server]\nb = 2\n" }
  if i == 34usize { return "[unclosed\na = 1\n" }
  "no_equals_line\n"
}

fn run_parity(color: bool, dump: bool) -> i32 {
  region pr {
    let mut sbuf = alloc<u8>(MAX_STR_BUF) in pr
    let mut n_kind = alloc<u8>(MAX_NODES) in pr
    let mut n_a = alloc<usize>(MAX_NODES) in pr
    let mut n_b = alloc<usize>(MAX_NODES) in pr
    let mut n_c = alloc<usize>(MAX_NODES) in pr
    let mut n_d = alloc<usize>(MAX_NODES) in pr
    let mut it_koff = alloc<usize>(MAX_ITEMS) in pr
    let mut it_klen = alloc<usize>(MAX_ITEMS) in pr
    let mut it_val = alloc<usize>(MAX_ITEMS) in pr
    let mut sym_kind = alloc<u8>(MAX_SYMS) in pr
    let mut sym_noff = alloc<usize>(MAX_SYMS) in pr
    let mut sym_nlen = alloc<usize>(MAX_SYMS) in pr
    let mut sym_expr = alloc<usize>(MAX_SYMS) in pr
    let mut sym_val = alloc<usize>(MAX_SYMS) in pr
    let mut sym_state = alloc<u8>(MAX_SYMS) in pr
    let mut src_buf = alloc<u8>(4096usize) in pr
    let mut out_buf = alloc<u8>(MAX_OUT_BUF) in pr
    let mut out_len = alloc<usize>(1usize) in pr
    let mut sec_cnt = alloc<usize>(1usize) in pr
    let mut sp = alloc<usize>(1usize) in pr
    let mut ncnt = alloc<usize>(1usize) in pr
    let mut icnt = alloc<usize>(1usize) in pr
    let mut scnt = alloc<usize>(1usize) in pr
    let mut pos = alloc<usize>(1usize) in pr
    let mut op = alloc<usize>(1usize) in pr
    let mut tmp_len = alloc<usize>(1usize) in pr
    let mut wk_u = alloc<usize>(MAX_WK_U) in pr
    let mut wk_b = alloc<u8>(MAX_WK_B) in pr

    let mut pass: usize = 0usize
    let mut dig: u64 = FNV_OFFSET
    for i in 0usize..36usize {
      let s: str = parity_case_src(i)
      let slen: usize = copy_str(src_buf, 0usize, s)
      if slen > src_buf.len() { return 1i32 }
      let fmt: i32 = parity_case_fmt(i)
      let exp_ok: bool = parity_case_expect_ok(i)
      let rc: i32 = process_config(
        src_buf, slen, fmt, true, sbuf,
        n_kind, n_a, n_b, n_c, n_d, it_koff, it_klen, it_val,
        sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state,
        out_buf, out_len, sec_cnt,
        sp, ncnt, icnt, scnt, pos, op, tmp_len, wk_u, wk_b
      )
      let got_ok: bool = rc == OK
      if got_ok == exp_ok {
        pass = pass + 1usize
      } else {
        stderr_str("PARITY MISMATCH case=")
        stderr_str(err_name(rc))
        stderr_str("\n")
      }
      if got_ok {
        dig = fnv_byte(dig, 79u8)
        dig = fnv_slice(dig, out_buf, 0usize, out_len[0usize])
        dig = fnv_byte(dig, (sec_cnt[0usize] & 255usize) as u8)
        if dump {
          stdout_str("C"); stdout_u64(i as u64); stdout_str("|OK|sec=")
          stdout_u64(sec_cnt[0usize] as u64); stdout_str("|")
          stdout_slice(out_buf, 0usize, out_len[0usize]); stdout_str("\n")
        }
      } else {
        dig = fnv_byte(dig, 69u8)
        dig = fnv_str(dig, err_name(rc))
        if dump {
          stdout_str("C"); stdout_u64(i as u64); stdout_str("|ERR|")
          stdout_str(err_name(rc)); stdout_str("\n")
        }
      }
    }

    let all_ok: bool = pass == 36usize
    stdout_esc(color, "[1m")
    if all_ok { stdout_esc(color, "[38;2;34;211;238m"); stdout_str("PARITY PASS") }
    else { stdout_esc(color, "[38;2;245;158;11m"); stdout_str("PARITY FAIL") }
    stdout_esc(color, "[0m")
    stdout_str(" cases="); stdout_u64(pass as u64); stdout_str("/36")
    stdout_str(" digest="); stdout_hex_u64(dig); stdout_str("\n")
    if all_ok { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 12. Benchmark (Matched 1c & 15c `par for`, 8-template mixed HCL2/.env/.ini)
// ============================================================================

fn bench_tpl_fmt(idx: usize) -> i32 {
  if idx < 4usize { return FMT_HCL }
  if idx < 6usize { return FMT_ENV }
  FMT_INI
}

fn bench_tpl_src(idx: usize) -> str {
  if idx == 0usize {
    return "variable \"env\" { default = \"prod\" }\nlocals { name = \"svc-${var.env}\" }\nresource \"aws_s3_bucket\" \"b\" {\n  bucket = \"${local.name}-data\"\n  acl = \"private\"\n}\n"
  }
  if idx == 1usize {
    return "variable \"prod\" { default = true }\noutput \"size\" {\n  value = var.prod ? \"xlarge\" : \"micro\"\n}\n"
  }
  if idx == 2usize {
    return "provider \"aws\" {\n  region = \"us-west-2\"\n  access_key = \"AKIA\x49OSFODNN7EXAMPLE\"\n  tags = { team = \"infra\", tier = \"core\" }\n}\n"
  }
  if idx == 3usize {
    return "script = <<-EOF\n    echo hello\n    echo world\n  EOF\nitems = concat([\"a\", \"b\"], [\"c\"])\n"
  }
  if idx == 4usize {
    return "export APP_ENV=production\nBASE=/srv/app\nLOG_DIR=\"${BASE}/logs\" # path\n"
  }
  if idx == 5usize {
    return "AWS_ACCESS_KEY_ID=AKIA\x31234567890ABCDEF\nDB_PASSWORD=topsecret\nPORT=8080\n"
  }
  if idx == 6usize {
    return "[server]\nhost = 10.0.0.1\nport = 8443 # tls\n[metrics]\nenabled = true\n"
  }
  "[auth]\napi_key = ghp\x5f1234567890abcdef123456\n[pool]\nmax_conn = 64\n"
}

fn run_bench_chunk(
  start: usize, end: usize,
  bank: &[u8], boff: &[usize], blen: &[usize], bfmt: &[i32]
) -> u64 {
  region cr {
    let mut sbuf = alloc<u8>(MAX_STR_BUF) in cr
    let mut n_kind = alloc<u8>(MAX_NODES) in cr
    let mut n_a = alloc<usize>(MAX_NODES) in cr
    let mut n_b = alloc<usize>(MAX_NODES) in cr
    let mut n_c = alloc<usize>(MAX_NODES) in cr
    let mut n_d = alloc<usize>(MAX_NODES) in cr
    let mut it_koff = alloc<usize>(MAX_ITEMS) in cr
    let mut it_klen = alloc<usize>(MAX_ITEMS) in cr
    let mut it_val = alloc<usize>(MAX_ITEMS) in cr
    let mut sym_kind = alloc<u8>(MAX_SYMS) in cr
    let mut sym_noff = alloc<usize>(MAX_SYMS) in cr
    let mut sym_nlen = alloc<usize>(MAX_SYMS) in cr
    let mut sym_expr = alloc<usize>(MAX_SYMS) in cr
    let mut sym_val = alloc<usize>(MAX_SYMS) in cr
    let mut sym_state = alloc<u8>(MAX_SYMS) in cr
    let mut out_buf = alloc<u8>(MAX_OUT_BUF) in cr
    let mut out_len = alloc<usize>(1usize) in cr
    let mut sec_cnt = alloc<usize>(1usize) in cr
    let mut sp = alloc<usize>(1usize) in cr
    let mut ncnt = alloc<usize>(1usize) in cr
    let mut icnt = alloc<usize>(1usize) in cr
    let mut scnt = alloc<usize>(1usize) in cr
    let mut pos = alloc<usize>(1usize) in cr
    let mut op = alloc<usize>(1usize) in cr
    let mut tmp_len = alloc<usize>(1usize) in cr
    let mut wk_u = alloc<usize>(MAX_WK_U) in cr
    let mut wk_b = alloc<u8>(MAX_WK_B) in cr

    let mut acc: u64 = 0u64
    let mut err: i32 = OK
    let mut i: usize = start
    while i < end {
      let tid: usize = i & 7usize
      let off: usize = boff[tid]
      let ln: usize = blen[tid]
      if off + ln > bank.len() { err = ERR_CAPACITY; break }
      let rc: i32 = process_config(
        &bank[off..(off + ln)], ln, bfmt[tid], true, sbuf,
        n_kind, n_a, n_b, n_c, n_d, it_koff, it_klen, it_val,
        sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state,
        out_buf, out_len, sec_cnt,
        sp, ncnt, icnt, scnt, pos, op, tmp_len, wk_u, wk_b
      )
      if rc != OK { err = rc; break }
      let mut h: u64 = fnv_slice(FNV_OFFSET, out_buf, 0usize, out_len[0usize])
      h = fnv_byte(h, (sec_cnt[0usize] & 255usize) as u8)
      acc = acc ^ (h + wrapping_mul(i as u64, 2654435761u64))
      i = i + 1usize
    }
    if err != OK { return 0u64 }
    acc
  }
}

fn run_bench(blocks: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut bank = alloc<u8>(4096usize) in br
    let mut boff = alloc<usize>(8usize) in br
    let mut blen = alloc<usize>(8usize) in br
    let mut bfmt = alloc<i32>(8usize) in br
    let mut bp: usize = 0usize
    for i in 0usize..8usize {
      let s: str = bench_tpl_src(i)
      boff[i] = bp
      let ln: usize = copy_str(bank, bp, s)
      blen[i] = ln
      bfmt[i] = bench_tpl_fmt(i)
      bp = bp + ln
    }

    let n_chunks: usize = if jobs <= 1usize { 1usize } else { 120usize }
    let mut c_err = alloc<i32>(n_chunks) in br
    let mut c_dig = alloc<u64>(n_chunks) in br
    for c in 0usize..n_chunks { c_err[c] = OK; c_dig[c] = 0u64 }

    let t0: u64 = now_ns()
    if n_chunks == 1usize {
      c_dig[0usize] = run_bench_chunk(0usize, blocks, bank, boff, blen, bfmt)
    } else {
      #tile(15)
      par for c in 0usize..n_chunks {
        let s: usize = (blocks * c) / n_chunks
        let e: usize = (blocks * (c + 1usize)) / n_chunks
        c_dig[c] = run_bench_chunk(s, e, bank, boff, blen, bfmt)
      }
    }
    let t1: u64 = now_ns()

    let mut digest: u64 = 0u64
    for c in 0usize..n_chunks {
      if c_err[c] != OK {
        stderr_str("phase_hcl bench: internal error ")
        stderr_str(err_name(c_err[c]))
        stderr_str("\n")
        return 1i32
      }
      digest = digest ^ c_dig[c]
    }
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let bps: u64 = ((blocks as u64) * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH OK"); stdout_esc(color, "[0m")
    stdout_str(" blocks="); stdout_u64(blocks as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" ms="); stdout_fixed2(ms_100)
    stdout_str(" blocks_s="); stdout_u64(bps)
    stdout_str(" digest="); stdout_hex_u64(digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 13. CLI Entry Point
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("phase_hcl"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase HCL2 + .env + .ini Parser, Resolver & Secret-Redacting Linter\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_hcl parse  [--format hcl|env|ini] [--redact] [--no-color] <file>\n")
  stdout_str("  phase_hcl lint   [--format hcl|env|ini] [--no-color] <file>\n")
  stdout_str("  phase_hcl parity [--dump] [--no-color]\n")
  stdout_str("  phase_hcl bench  [--blocks 60000] [--jobs 1|15] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let mut color: bool = !has_no_color_env()
    let mut want_help: bool = false
    let mut dump: bool = false
    let mut redact: bool = false
    let mut fmt: i32 = FMT_HCL
    let mut blocks: usize = 60000usize
    let mut jobs: usize = 1usize

    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos_arg = alloc<u8>(4096usize) in mr
    let mut pos_len: usize = 0usize
    let mut has_pos: bool = false
    let mut tmp = alloc<u8>(4096usize) in mr

    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut ai: usize = 1usize
    while ai < argc {
      let nr: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if nr < 0i64 { 0usize } else { nr as usize }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--dump") {
        dump = true
      } else if arg_eq(tmp, n, "--redact") {
        redact = true
      } else if arg_eq(tmp, n, "--format") {
        if ai + 1usize >= argc { stderr_str("phase_hcl: --format requires hcl|env|ini\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "hcl") { fmt = FMT_HCL }
        else if arg_eq(tmp, vnu, "env") { fmt = FMT_ENV }
        else if arg_eq(tmp, vnu, "ini") { fmt = FMT_INI }
        else { stderr_str("phase_hcl: invalid --format\n"); return 2i32 }
      } else if arg_eq(tmp, n, "--blocks") {
        if ai + 1usize >= argc { stderr_str("phase_hcl: --blocks requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_arg(tmp, vnu)
        if pv < 1i64 { stderr_str("phase_hcl: invalid --blocks\n"); return 2i32 }
        blocks = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_hcl: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_arg(tmp, vnu)
        if pv < 1i64 { stderr_str("phase_hcl: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_hcl: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_hcl: unknown command\n"); return 2i32 }
        cmd_len = copy_bytes(cmd, 0usize, tmp, 0usize, n)
      } else if !has_pos {
        if n >= 4095usize { stderr_str("phase_hcl: path too long\n"); return 2i32 }
        pos_len = copy_bytes(pos_arg, 0usize, tmp, 0usize, n)
        pos_arg[pos_len] = 0u8
        has_pos = true
      } else {
        stderr_str("phase_hcl: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "parity") || arg_eq(cmd, cmd_len, "selftest") {
      return run_parity(color, dump)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      return run_bench(blocks, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "parse") || arg_eq(cmd, cmd_len, "lint") {
      if !has_pos { stderr_str("phase_hcl: file path required\n"); return 2i32 }
      let is_lint: bool = arg_eq(cmd, cmd_len, "lint")
      let do_redact: bool = is_lint || redact
      let mut in_buf = alloc<u8>(65536usize) in mr
      let rl: i64 = read_file_all(pos_arg, in_buf, 65536usize)
      if rl < 0i64 { stderr_str("phase_hcl: failed to read file\n"); return 1i32 }
      if (rl as usize) > in_buf.len() { stderr_str("phase_hcl: file too large\n"); return 1i32 }

      let mut sbuf = alloc<u8>(MAX_STR_BUF) in mr
      let mut n_kind = alloc<u8>(MAX_NODES) in mr
      let mut n_a = alloc<usize>(MAX_NODES) in mr
      let mut n_b = alloc<usize>(MAX_NODES) in mr
      let mut n_c = alloc<usize>(MAX_NODES) in mr
      let mut n_d = alloc<usize>(MAX_NODES) in mr
      let mut it_koff = alloc<usize>(MAX_ITEMS) in mr
      let mut it_klen = alloc<usize>(MAX_ITEMS) in mr
      let mut it_val = alloc<usize>(MAX_ITEMS) in mr
      let mut sym_kind = alloc<u8>(MAX_SYMS) in mr
      let mut sym_noff = alloc<usize>(MAX_SYMS) in mr
      let mut sym_nlen = alloc<usize>(MAX_SYMS) in mr
      let mut sym_expr = alloc<usize>(MAX_SYMS) in mr
      let mut sym_val = alloc<usize>(MAX_SYMS) in mr
      let mut sym_state = alloc<u8>(MAX_SYMS) in mr
      let mut out_buf = alloc<u8>(MAX_OUT_BUF) in mr
      let mut out_len = alloc<usize>(1usize) in mr
      let mut sec_cnt = alloc<usize>(1usize) in mr
      let mut sp = alloc<usize>(1usize) in mr
      let mut ncnt = alloc<usize>(1usize) in mr
      let mut icnt = alloc<usize>(1usize) in mr
      let mut scnt = alloc<usize>(1usize) in mr
      let mut pos = alloc<usize>(1usize) in mr
      let mut op = alloc<usize>(1usize) in mr
      let mut tmp_len = alloc<usize>(1usize) in mr
      let mut wk_u = alloc<usize>(MAX_WK_U) in mr
      let mut wk_b = alloc<u8>(MAX_WK_B) in mr

      let rc: i32 = process_config(
        in_buf, rl as usize, fmt, do_redact, sbuf,
        n_kind, n_a, n_b, n_c, n_d, it_koff, it_klen, it_val,
        sym_kind, sym_noff, sym_nlen, sym_expr, sym_val, sym_state,
        out_buf, out_len, sec_cnt,
        sp, ncnt, icnt, scnt, pos, op, tmp_len, wk_u, wk_b
      )
      if rc != OK {
        stderr_str("phase_hcl: REJECTED ")
        stderr_str(err_name(rc))
        stderr_str("\n")
        return 1i32
      }
      let dig: u64 = fnv_slice(FNV_OFFSET, out_buf, 0usize, out_len[0usize])
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      if is_lint { stdout_str("LINT OK") } else { stdout_str("PARSE OK") }
      stdout_esc(color, "[0m")
      stdout_str(" secrets="); stdout_u64(sec_cnt[0usize] as u64)
      stdout_str(" digest="); stdout_hex_u64(dig)
      stdout_str("\n")
      stdout_slice(out_buf, 0usize, out_len[0usize])
      stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_hcl: unknown command (try --help)\n")
    2i32
  }
}
