// phase_simplex.ph
// Pure-Phase zero-unsafe Two-Phase Bounded-Variable Simplex LP Solver,
// Bland's Anti-Cycling Rule, Independent Primal-Dual KKT Optimality Verifier,
// Fail-Closed MPS Parser/Serializer, and Branch-and-Bound MILP Solver.
//
// Core capabilities:
//   - Strict fail-closed MPS parser (NAME, OBJSENSE, ROWS N/L/G/E, COLUMNS
//     including MARKER 'INTORG'/'INTEND', RHS, BOUNDS UP/LO/FX/FR/BV/LI/UI/MI/PL,
//     ENDATA) + canonical MPS serializer for exact round-trip verification.
//   - Bounded-Variable Two-Phase Simplex solver:
//       * Handles general bounds [lb, ub], fixed FX, free FR, and mixed L/G/E rows
//       * Phase I auxiliary problem finding basic feasible solution or proving INFEASIBLE
//       * Artificial basis drive-out + redundant equality handling
//       * Phase II with Dantzig pricing + automatic Bland's anti-cycling fallback on
//         degeneracy (guaranteed finite termination on Beale's 1955 cycling LP!)
//       * Exact UNBOUNDED detection & bound-flip acceleration
//       * Clean reduced-cost drift polish & exact dual vector y recovery from B^{-1}
//   - Independent primal-dual KKT optimality certificate verifier checking:
//       primal bounds, primal Ax (<=,>=,=) b, dual sign, dual reduced costs A^T y,
//       complementary slackness, and strong duality |P(x) - D(y,s,t)| <= eps.
//   - Branch-and-Bound MILP solver:
//       * Compact parent-chain node arena + best-bound binary min-heap
//       * Most-fractional integer branching + best-bound pruning
//       * Verifies KKT certificate on every LP relaxation and exact integer
//         feasibility on every incumbent -> proven global integer optimality.
//   - 26-case spec selftest (including Beale cycling LP, KKT negative controls,
//     corrupt MPS attacks, brute-force MILP oracle proofs, 1c vs 15c determinism)
//   - Matched-core 1c / 15c `par for` 256-instance LP + MILP benchmark suite.
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// getenv, strlen) and GCD dispatch_apply_f for `par for`.

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// 1. Constants, Status & Error Codes, Capacities
// ============================================================================

const OK: i32 = 0i32
const STATUS_OPTIMAL: i32 = 1i32
const STATUS_INFEASIBLE: i32 = 2i32
const STATUS_UNBOUNDED: i32 = 3i32

const ERR_SYNTAX: i32 = -1i32
const ERR_NUL_BYTE: i32 = -2i32
const ERR_IO: i32 = -3i32
const ERR_MISSING_ENDATA: i32 = -4i32
const ERR_NO_OBJ: i32 = -5i32
const ERR_ROW_TYPE: i32 = -6i32
const ERR_DUP_ROW: i32 = -7i32
const ERR_UNKNOWN_ROW: i32 = -8i32
const ERR_UNKNOWN_COL: i32 = -9i32
const ERR_BOUND_TYPE: i32 = -10i32
const ERR_BAD_NUM: i32 = -11i32
const ERR_CAPACITY: i32 = -12i32
const ERR_ITER_LIMIT: i32 = -13i32
const ERR_NODE_LIMIT: i32 = -14i32
const ERR_KKT_PRIMAL_BND: i32 = -15i32
const ERR_KKT_PRIMAL_ROW: i32 = -16i32
const ERR_KKT_DUAL_SIGN: i32 = -17i32
const ERR_KKT_DUAL_RC: i32 = -18i32
const ERR_KKT_COMP_SLACK: i32 = -19i32
const ERR_KKT_DUALITY: i32 = -20i32
const ERR_KKT_NONFINITE: i32 = -21i32
const ERR_MILP_INTEGRALITY: i32 = -22i32
const ERR_CERT_SYNTAX: i32 = -23i32

const SENSE_MIN: u8 = 0u8
const SENSE_MAX: u8 = 1u8

const ROW_L: u8 = 0u8
const ROW_G: u8 = 1u8
const ROW_E: u8 = 2u8

const STATE_LO: u8 = 0u8
const STATE_UP: u8 = 1u8
const STATE_BASIC: u8 = 2u8

const VAR_FIXED: u8 = 0u8
const VAR_SHIFT_LO: u8 = 1u8
const VAR_SHIFT_UP: u8 = 2u8
const VAR_FREE: u8 = 3u8

const NONE_USIZE: usize = 18446744073709551615usize
const NAME_STRIDE: usize = 32usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const MAX_FILE_BYTES: usize = 8388608usize
const CLI_MAX_M: usize = 256usize
const CLI_MAX_N: usize = 512usize
const CLI_MAX_FREE_N: usize = 64usize

const EPS_RC: f64 = 1.0e-9f64
const EPS_PIV: f64 = 1.0e-10f64
const EPS_RATIO: f64 = 1.0e-12f64
const EPS_ZERO: f64 = 1.0e-15f64
const EPS_FEAS: f64 = 1.0e-7f64
const EPS_KKT: f64 = 1.0e-6f64
const EPS_INT: f64 = 1.0e-6f64
const DEGEN_SWITCH: usize = 16usize
const MAX_PIVOTS: usize = 200000usize

// ============================================================================
// 2. Pure-Phase Math, I/O, ANSI (NO_COLOR), Hashing, PRNG, Parsing/Formatting
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_SYNTAX { return "ERR_SYNTAX" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_MISSING_ENDATA { return "ERR_MISSING_ENDATA" }
  if rc == ERR_NO_OBJ { return "ERR_NO_OBJ" }
  if rc == ERR_ROW_TYPE { return "ERR_ROW_TYPE" }
  if rc == ERR_DUP_ROW { return "ERR_DUP_ROW" }
  if rc == ERR_UNKNOWN_ROW { return "ERR_UNKNOWN_ROW" }
  if rc == ERR_UNKNOWN_COL { return "ERR_UNKNOWN_COL" }
  if rc == ERR_BOUND_TYPE { return "ERR_BOUND_TYPE" }
  if rc == ERR_BAD_NUM { return "ERR_BAD_NUM" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_ITER_LIMIT { return "ERR_ITER_LIMIT" }
  if rc == ERR_NODE_LIMIT { return "ERR_NODE_LIMIT" }
  if rc == ERR_KKT_PRIMAL_BND { return "ERR_KKT_PRIMAL_BND" }
  if rc == ERR_KKT_PRIMAL_ROW { return "ERR_KKT_PRIMAL_ROW" }
  if rc == ERR_KKT_DUAL_SIGN { return "ERR_KKT_DUAL_SIGN" }
  if rc == ERR_KKT_DUAL_RC { return "ERR_KKT_DUAL_RC" }
  if rc == ERR_KKT_COMP_SLACK { return "ERR_KKT_COMP_SLACK" }
  if rc == ERR_KKT_DUALITY { return "ERR_KKT_DUALITY" }
  if rc == ERR_KKT_NONFINITE { return "ERR_KKT_NONFINITE" }
  if rc == ERR_MILP_INTEGRALITY { return "ERR_MILP_INTEGRALITY" }
  if rc == ERR_CERT_SYNTAX { return "ERR_CERT_SYNTAX" }
  "ERR_UNKNOWN"
}

fn status_name(st: i32) -> str {
  if st == STATUS_OPTIMAL { return "OPTIMAL" }
  if st == STATUS_INFEASIBLE { return "INFEASIBLE" }
  if st == STATUS_UNBOUNDED { return "UNBOUNDED" }
  "ERROR"
}

fn abs_f64(x: f64) -> f64 {
  if x < 0.0f64 { return 0.0f64 - x }
  return x
}

fn max_f64(a: f64, b: f64) -> f64 {
  if a > b { return a }
  return b
}

fn min_f64(a: f64, b: f64) -> f64 {
  if a < b { return a }
  return b
}

fn is_finite_f64(x: f64) -> bool {
  if x != x { return false }
  if x > 1.0e300f64 || x < -1.0e300f64 { return false }
  return true
}

fn floor_f64(x: f64) -> f64 {
  if !is_finite_f64(x) { return x }
  if abs_f64(x) >= 4503599627370496.0f64 { return x }
  let t: i64 = x as i64
  let tf: f64 = t as f64
  if tf > x { return tf - 1.0f64 }
  return tf
}

fn ceil_f64(x: f64) -> f64 {
  return 0.0f64 - floor_f64(0.0f64 - x)
}

fn round_f64(x: f64) -> f64 {
  return floor_f64(x + 0.5f64)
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

fn copy_str_to_buf(s: str, buf: &mut [u8], off: usize) -> usize {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n && off + i < buf.len() {
    buf[off + i] = str_byte(s, i)
    i = i + 1usize
  }
  return i
}

fn copy_bytes_to_buf(src: &[u8], s_off: usize, slen: usize, dst: &mut [u8], d_off: usize) -> usize {
  let mut i: usize = 0usize
  while i < slen && d_off + i < dst.len() && s_off + i < src.len() {
    dst[d_off + i] = src[s_off + i]
    i = i + 1usize
  }
  return i
}

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  if val == 0u64 {
    if off < buf.len() { buf[off] = 48u8 }
    return 1usize
  }
  region r {
    let mut tmp = alloc<u8>(24usize) in r
    let mut n: usize = 0usize
    let mut v: u64 = val
    while v > 0u64 && n < 24usize {
      tmp[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    for i in 0usize..n {
      if off + i < buf.len() {
        buf[off + i] = tmp[n - 1usize - i]
      }
    }
    return n
  }
}

fn write_i64_dec(buf: &mut [u8], off: usize, val: i64) -> usize {
  if val < 0i64 {
    if off < buf.len() { buf[off] = 45u8 }
    let mag: u64 = 0u64 - (val as u64)
    return 1usize + write_u64_dec(buf, off + 1usize, mag)
  }
  return write_u64_dec(buf, off, val as u64)
}

fn write_f64_fixed(buf: &mut [u8], off: usize, v_in: f64, decs: usize, trim_zeros: bool) -> usize {
  let mut p: usize = off
  let mut x: f64 = v_in
  if !is_finite_f64(x) {
    return copy_str_to_buf("0", buf, off)
  }
  if abs_f64(x) < 1.0e-12f64 { x = 0.0f64 }
  if x < 0.0f64 {
    if p < buf.len() { buf[p] = 45u8 }
    p = p + 1usize
    x = 0.0f64 - x
  }
  let mut scale_u: u64 = 1u64
  for _i in 0usize..decs { scale_u = scale_u * 10u64 }
  let scale_f: f64 = scale_u as f64
  let whole_f: f64 = floor_f64(x)
  let frac_f: f64 = x - whole_f
  let mut frac_u: u64 = floor_f64(frac_f * scale_f + 0.5f64) as u64
  let mut whole_u: u64 = whole_f as u64
  if frac_u >= scale_u {
    whole_u = whole_u + 1u64
    frac_u = frac_u - scale_u
  }
  p = p + write_u64_dec(buf, p, whole_u)
  if decs == 0usize || (trim_zeros && frac_u == 0u64) {
    return p - off
  }
  region r {
    let mut fbuf = alloc<u8>(16usize) in r
    let mut fv: u64 = frac_u
    for i in 0usize..decs {
      fbuf[decs - 1usize - i] = (48u64 + (fv % 10u64)) as u8
      fv = fv / 10u64
    }
    let mut dlen: usize = decs
    if trim_zeros {
      while dlen > 0usize && fbuf[dlen - 1usize] == 48u8 {
        dlen = dlen - 1usize
      }
    }
    if dlen > 0usize {
      if p < buf.len() { buf[p] = 46u8 }
      p = p + 1usize
      for i in 0usize..dlen {
        if p < buf.len() { buf[p] = fbuf[i] }
        p = p + 1usize
      }
    }
    return p - off
  }
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_u64_dec(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_i64(v: i64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_i64_dec(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    let mut x: u64 = v
    for i in 0usize..16usize {
      let nib: u8 = (x & 15u64) as u8
      b[15usize - i] = if nib < 10u8 { 48u8 + nib } else { 87u8 + nib }
      x = x >> 4u64
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_f64_2(v: f64) -> () {
  region r {
    let mut b = alloc<u8>(48usize) in r
    let n: usize = write_f64_fixed(b, 0usize, v, 2usize, false)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_f64_6(v: f64) -> () {
  region r {
    let mut b = alloc<u8>(48usize) in r
    let n: usize = write_f64_fixed(b, 0usize, v, 6usize, false)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn arg_eq(buf: &[u8], len: usize, s: str) -> bool {
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(s, i) { return false }
  }
  return true
}

fn tok_eq_str(buf: &[u8], st: usize, en: usize, s: str) -> bool {
  let len: usize = en - st
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[st + i] != str_byte(s, i) { return false }
  }
  return true
}

fn parse_u64_arg(buf: &[u8], len: usize) -> i64 {
  if len == 0usize || len > 18usize { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    v = v * 10u64 + ((c - 48u8) as u64)
  }
  return v as i64
}

fn pow10_f64(exp_in: i32) -> f64 {
  let mut e: i32 = exp_in
  let mut neg: bool = false
  if e < 0i32 {
    neg = true
    e = 0i32 - e
  }
  let mut res: f64 = 1.0f64
  let mut base: f64 = 10.0f64
  while e > 0i32 {
    if (e & 1i32) != 0i32 {
      res = res * base
    }
    base = base * base
    e = e >> 1i32
  }
  if neg { return 1.0f64 / res }
  return res
}

fn parse_f64_slice(buf: &[u8], st: usize, en: usize, out_v: &mut [f64]) -> bool
  requires en <= buf.len()
  requires out_v.len() >= 1usize
{
  if st >= en { return false }
  let mut p: usize = st
  let mut neg: bool = false
  if buf[p] == 45u8 {
    neg = true
    p = p + 1usize
  } else if buf[p] == 43u8 {
    p = p + 1usize
  }
  if p >= en { return false }

  let mut mant: f64 = 0.0f64
  let mut digits: usize = 0usize
  let mut seen_dot: bool = false
  let mut exp10: i32 = 0i32

  while p < en {
    let c: u8 = buf[p]
    if c >= 48u8 && c <= 57u8 {
      let d: f64 = (c - 48u8) as f64
      if digits < 18usize {
        mant = mant * 10.0f64 + d
        if seen_dot { exp10 = exp10 - 1i32 }
      } else {
        if !seen_dot { exp10 = exp10 + 1i32 }
      }
      digits = digits + 1usize
      p = p + 1usize
    } else if c == 46u8 {
      if seen_dot { return false }
      seen_dot = true
      p = p + 1usize
    } else if c == 101u8 || c == 69u8 {
      p = p + 1usize
      break
    } else {
      return false
    }
  }

  if digits == 0usize { return false }

  if p < en || (p == en && (buf[en - 1usize] == 101u8 || buf[en - 1usize] == 69u8)) {
    if p >= en { return false }
    let mut eneg: bool = false
    if buf[p] == 45u8 {
      eneg = true
      p = p + 1usize
    } else if buf[p] == 43u8 {
      p = p + 1usize
    }
    if p >= en { return false }
    let mut eval: i32 = 0i32
    let mut edig: usize = 0usize
    while p < en {
      let c: u8 = buf[p]
      if c < 48u8 || c > 57u8 { return false }
      if eval < 10000i32 {
        eval = eval * 10i32 + ((c - 48u8) as i32)
      }
      edig = edig + 1usize
      p = p + 1usize
    }
    if edig == 0usize { return false }
    if eneg { exp10 = exp10 - eval } else { exp10 = exp10 + eval }
  }

  if mant == 0.0f64 {
    out_v[0usize] = 0.0f64
    return true
  }
  if exp10 > 290i32 || exp10 < -290i32 { return false }
  let val: f64 = mant * pow10_f64(exp10)
  if !is_finite_f64(val) { return false }
  out_v[0usize] = if neg { 0.0f64 - val } else { val }
  return true
}

fn read_file_bytes(path: &[u8], plen: usize, out_buf: &mut [u8], out_len: &mut [usize]) -> i32 {
  if plen == 0usize || plen > path.len() { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_IO }
  }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  if (sz as usize) > out_buf.len() {
    let _c: i32 = close_fd(fd)
    return ERR_CAPACITY
  }
  let _s0: i64 = lseek_fd(fd, 0i64, seek_set())
  let want: usize = sz as usize
  let mut got: usize = 0usize
  while got < want {
    let n: i64 = read_fd_range(fd, &mut out_buf[got..want], want - got)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  return OK
}

fn write_file_bytes(path: &[u8], plen: usize, data: &[u8], dlen: usize) -> i32 {
  if plen == 0usize || plen > path.len() || dlen > data.len() { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_IO }
  }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < dlen {
    let n: i64 = write_fd_range(fd, &data[sent..dlen], dlen - sent)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  return OK
}

fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  let mut x: u64 = v
  for _i in 0usize..8usize {
    h = wrapping_mul(h ^ (x & 255u64), FNV_PRIME)
    x = x >> 8u64
  }
  return h
}

fn fnv1a_obj(h_in: u64, obj: f64) -> u64 {
  let q: i64 = round_f64(obj * 10000.0f64) as i64
  return fnv1a_u64(h_in, q as u64)
}

fn sm64_next(st: &mut [u64]) -> u64 {
  st[0usize] = wrapping_add(st[0usize], 11400714819323198485u64)
  let mut z: u64 = st[0usize]
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  return z ^ (z >> 31u64)
}

fn is_hspace(c: u8) -> bool {
  return c == 32u8 || c == 9u8
}

// ============================================================================
// 3. Name Table Helpers, Strict Fail-Closed MPS Parser & Canonical Serializer
// ============================================================================

fn name_eq(ntab: &[u8], lens: &[u8], idx: usize, buf: &[u8], st: usize, en: usize) -> bool {
  let len: usize = en - st
  if len != (lens[idx] as usize) { return false }
  let base: usize = idx * NAME_STRIDE
  for i in 0usize..len {
    if ntab[base + i] != buf[st + i] { return false }
  }
  return true
}

fn find_name(ntab: &[u8], lens: &[u8], count: usize, buf: &[u8], st: usize, en: usize) -> usize {
  for i in 0usize..count {
    if name_eq(ntab, lens, i, buf, st, en) { return i }
  }
  return NONE_USIZE
}

fn store_name(ntab: &mut [u8], lens: &mut [u8], idx: usize, buf: &[u8], st: usize, en: usize) -> bool {
  let len: usize = en - st
  if len == 0usize || len >= NAME_STRIDE { return false }
  let base: usize = idx * NAME_STRIDE
  for i in 0usize..len {
    ntab[base + i] = buf[st + i]
  }
  lens[idx] = len as u8
  return true
}

fn store_name_str(ntab: &mut [u8], lens: &mut [u8], idx: usize, s: str) -> () {
  let len: usize = s.len()
  let base: usize = idx * NAME_STRIDE
  let mut i: usize = 0usize
  while i < len && i + 1usize < NAME_STRIDE {
    ntab[base + i] = str_byte(s, i)
    i = i + 1usize
  }
  lens[idx] = i as u8
}

fn store_name_prefix_idx(ntab: &mut [u8], lens: &mut [u8], idx: usize, prefix: str, num: usize) -> () {
  let base: usize = idx * NAME_STRIDE
  let mut p: usize = 0usize
  let plen: usize = prefix.len()
  while p < plen && p + 1usize < NAME_STRIDE {
    ntab[base + p] = str_byte(prefix, p)
    p = p + 1usize
  }
  region r {
    let mut nb = alloc<u8>(24usize) in r
    let nl: usize = write_u64_dec(nb, 0usize, num as u64)
    for i in 0usize..nl {
      if p + 1usize < NAME_STRIDE {
        ntab[base + p] = nb[i]
        p = p + 1usize
      }
    }
  }
  lens[idx] = p as u8
}

fn split_line_tokens(
  buf: &[u8], ls: usize, le: usize,
  tok_s: &mut [usize], tok_e: &mut [usize], max_toks: usize
) -> usize {
  let mut cnt: usize = 0usize
  let mut p: usize = ls
  while p < le {
    while p < le && is_hspace(buf[p]) { p = p + 1usize }
    if p >= le { break }
    let s: usize = p
    while p < le && !is_hspace(buf[p]) { p = p + 1usize }
    if cnt < max_toks {
      tok_s[cnt] = s
      tok_e[cnt] = p
    }
    cnt = cnt + 1usize
  }
  return cnt
}

// Parse strict MPS format into LP/MILP arrays.
// out_meta: [0]=m, [1]=n, [2]=sense(0=MIN,1=MAX), [3]=has_any_int(0/1)
// out_obj_off: [0]=obj_offset
// Note: row_names / col_names store up to max_m / max_n names (stride NAME_STRIDE).
fn parse_mps(
  buf: &[u8], len: usize, max_m: usize, max_n: usize,
  out_meta: &mut [usize], out_obj_off: &mut [f64],
  a_mat: &mut [f64], b_vec: &mut [f64], row_type: &mut [u8],
  c_vec: &mut [f64], has_lb: &mut [u8], lb: &mut [f64],
  has_ub: &mut [u8], ub: &mut [f64], is_int: &mut [u8],
  row_names: &mut [u8], row_nlens: &mut [u8],
  col_names: &mut [u8], col_nlens: &mut [u8]
) -> i32
  requires len <= buf.len()
  requires out_meta.len() >= 4usize
  requires out_obj_off.len() >= 1usize
  requires a_mat.len() >= max_m * max_n
  requires b_vec.len() >= max_m
  requires row_type.len() >= max_m
  requires c_vec.len() >= max_n
  requires has_lb.len() >= max_n
  requires lb.len() >= max_n
  requires has_ub.len() >= max_n
  requires ub.len() >= max_n
  requires is_int.len() >= max_n
  requires row_nlens.len() >= max_m
  requires col_nlens.len() >= max_n
{
  if len == 0usize { return ERR_SYNTAX }
  for i in 0usize..len {
    if buf[i] == 0u8 { return ERR_NUL_BYTE }
  }

  region pr {
    let mut tok_s = alloc<usize>(8usize) in pr
    let mut tok_e = alloc<usize>(8usize) in pr
    let mut val_tmp = alloc<f64>(1usize) in pr
    let mut free_names = alloc<u8>(CLI_MAX_FREE_N * NAME_STRIDE) in pr
    let mut free_nlens = alloc<u8>(CLI_MAX_FREE_N) in pr
    let mut col_lo_explicit = alloc<u8>(max_n) in pr
    let mut rhs_name = alloc<u8>(NAME_STRIDE) in pr
    let mut rhs_nlen: usize = 0usize
    let mut bnd_name = alloc<u8>(NAME_STRIDE) in pr
    let mut bnd_nlen: usize = 0usize
    if tok_s.len() < 8usize || tok_e.len() < 8usize || val_tmp.len() < 1usize || col_lo_explicit.len() < max_n {
      return ERR_CAPACITY
    }

    // Zero output buffers cleanly up to needed dimensions later; track counts
    let mut m: usize = 0usize
    let mut n: usize = 0usize
    let mut n_free: usize = 0usize
    let mut has_obj: bool = false
    let mut obj_name = alloc<u8>(NAME_STRIDE) in pr
    let mut obj_nlen: usize = 0usize
    let mut sense: usize = SENSE_MIN as usize
    let mut obj_offset: f64 = 0.0f64

    let mut seen_name: bool = false
    let mut seen_rows: bool = false
    let mut seen_cols: bool = false
    let mut seen_rhs: bool = false
    let mut seen_bounds: bool = false
    let mut seen_endata: bool = false
    let mut in_int_marker: bool = false

    // Sections: 0=none, 1=OBJSENSE, 2=ROWS, 3=COLUMNS, 4=RHS, 5=BOUNDS
    let mut sec: i32 = 0i32

    // Temporary COO storage for columns before packing into row-major m x n (since n is unknown until COLUMNS finishes!)
    let max_nnz: usize = max_m * max_n
    let mut coo_r = alloc<u32>(max_nnz + 1usize) in pr
    let mut coo_c = alloc<u32>(max_nnz + 1usize) in pr
    let mut coo_v = alloc<f64>(max_nnz + 1usize) in pr
    let mut nnz: usize = 0usize
    if obj_name.len() < NAME_STRIDE || rhs_name.len() < NAME_STRIDE || bnd_name.len() < NAME_STRIDE || coo_r.len() < max_nnz || coo_c.len() < max_nnz || coo_v.len() < max_nnz {
      return ERR_CAPACITY
    }

    for j in 0usize..max_n {
      c_vec[j] = 0.0f64
      has_lb[j] = 1u8
      lb[j] = 0.0f64
      has_ub[j] = 0u8
      ub[j] = 0.0f64
      is_int[j] = 0u8
      col_lo_explicit[j] = 0u8
    }
    for i in 0usize..max_m {
      b_vec[i] = 0.0f64
      row_type[i] = ROW_L
    }

    let mut pos: usize = 0usize
    while pos < len {
      let ls: usize = pos
      while pos < len && buf[pos] != 10u8 { pos = pos + 1usize }
      let mut le: usize = pos
      if pos < len && buf[pos] == 10u8 { pos = pos + 1usize }
      if le > ls && buf[le - 1usize] == 13u8 { le = le - 1usize }

      // Blank or '*' comment line
      if le == ls { continue }
      if buf[ls] == 42u8 { continue }
      let ntok: usize = split_line_tokens(buf, ls, le, tok_s, tok_e, 8usize)
      if ntok == 0usize { continue }

      // Section header starts at column 0 (non-whitespace)
      if !is_hspace(buf[ls]) {
        if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "NAME") {
          if seen_name || sec != 0i32 { return ERR_SYNTAX }
          seen_name = true
          sec = 0i32
          continue
        } else if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "OBJSENSE") {
          if !seen_name || seen_rows { return ERR_SYNTAX }
          sec = 1i32
          continue
        } else if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "ROWS") {
          if !seen_name || seen_rows { return ERR_SYNTAX }
          seen_rows = true
          sec = 2i32
          continue
        } else if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "COLUMNS") {
          if !seen_rows || seen_cols { return ERR_SYNTAX }
          if !has_obj { return ERR_NO_OBJ }
          seen_cols = true
          sec = 3i32
          continue
        } else if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "RHS") {
          if !seen_cols || seen_rhs { return ERR_SYNTAX }
          if in_int_marker { return ERR_SYNTAX }
          seen_rhs = true
          sec = 4i32
          continue
        } else if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "BOUNDS") {
          if !seen_cols || seen_bounds { return ERR_SYNTAX }
          if in_int_marker { return ERR_SYNTAX }
          seen_bounds = true
          sec = 5i32
          continue
        } else if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "ENDATA") {
          if !seen_rows || !seen_cols { return ERR_SYNTAX }
          if in_int_marker { return ERR_SYNTAX }
          seen_endata = true
          break
        } else {
          return ERR_SYNTAX
        }
      }

      // Data line inside a section
      if sec == 1i32 {
        if ntok != 1usize { return ERR_SYNTAX }
        if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "MIN") || tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "MINIMIZE") {
          sense = SENSE_MIN as usize
        } else if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "MAX") || tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "MAXIMIZE") {
          sense = SENSE_MAX as usize
        } else {
          return ERR_SYNTAX
        }
      } else if sec == 2i32 {
        // ROWS: <type> <name>
        if ntok != 2usize { return ERR_SYNTAX }
        let ts: usize = tok_s[0usize]
        let te: usize = tok_e[0usize]
        if te - ts != 1usize { return ERR_ROW_TYPE }
        let rc_ch: u8 = buf[ts]
        let ns: usize = tok_s[1usize]
        let ne: usize = tok_e[1usize]
        if ne - ns == 0usize || ne - ns >= NAME_STRIDE { return ERR_CAPACITY }

        // Check duplicate across obj, constraint rows, and free rows
        if ns + obj_nlen > len || ne > len || obj_nlen >= NAME_STRIDE { return ERR_SYNTAX }
        let mut dup: bool = false
        if has_obj && (ne - ns == obj_nlen) {
          let mut eq: bool = true
          for i in 0usize..obj_nlen { if obj_name[i] != buf[ns + i] { eq = false; break } }
          if eq { dup = true }
        }
        if !dup && find_name(row_names, row_nlens, m, buf, ns, ne) != NONE_USIZE { dup = true }
        if !dup && find_name(free_names, free_nlens, n_free, buf, ns, ne) != NONE_USIZE { dup = true }
        if dup { return ERR_DUP_ROW }

        if rc_ch == 78u8 {
          // 'N'
          if !has_obj {
            has_obj = true
            obj_nlen = ne - ns
            if obj_nlen >= NAME_STRIDE || ns + obj_nlen > len { return ERR_CAPACITY }
            for i in 0usize..obj_nlen { obj_name[i] = buf[ns + i] }
          } else {
            if n_free >= CLI_MAX_FREE_N { return ERR_CAPACITY }
            if !store_name(free_names, free_nlens, n_free, buf, ns, ne) { return ERR_CAPACITY }
            n_free = n_free + 1usize
          }
        } else if rc_ch == 76u8 || rc_ch == 71u8 || rc_ch == 69u8 {
          if m >= max_m { return ERR_CAPACITY }
          if rc_ch == 76u8 { row_type[m] = ROW_L }
          else if rc_ch == 71u8 { row_type[m] = ROW_G }
          else { row_type[m] = ROW_E }
          if !store_name(row_names, row_nlens, m, buf, ns, ne) { return ERR_CAPACITY }
          m = m + 1usize
        } else {
          return ERR_ROW_TYPE
        }
      } else if sec == 3i32 {
        // COLUMNS: <col> <row1> <val1> [<row2> <val2>] OR <name> 'MARKER' 'INTORG'/'INTEND'
        if ntok == 3usize && tok_eq_str(buf, tok_s[1usize], tok_e[1usize], "'MARKER'") {
          if tok_eq_str(buf, tok_s[2usize], tok_e[2usize], "'INTORG'") {
            in_int_marker = true
            continue
          } else if tok_eq_str(buf, tok_s[2usize], tok_e[2usize], "'INTEND'") {
            if !in_int_marker { return ERR_SYNTAX }
            in_int_marker = false
            continue
          } else {
            return ERR_SYNTAX
          }
        }
        if ntok != 3usize && ntok != 5usize { return ERR_SYNTAX }
        let cs: usize = tok_s[0usize]
        let ce: usize = tok_e[0usize]
        let mut cidx: usize = find_name(col_names, col_nlens, n, buf, cs, ce)
        if cidx == NONE_USIZE {
          if n >= max_n { return ERR_CAPACITY }
          if !store_name(col_names, col_nlens, n, buf, cs, ce) { return ERR_CAPACITY }
          cidx = n
          n = n + 1usize
        }
        if cidx >= max_n { return ERR_UNKNOWN_COL }
        if in_int_marker { is_int[cidx] = 1u8 }

        let pairs: usize = if ntok == 5usize { 2usize } else { 1usize }
        for pi in 0usize..pairs {
          let r_tok: usize = 1usize + pi * 2usize
          let v_tok: usize = 2usize + pi * 2usize
          let tv_e: usize = tok_e[v_tok]
          if tv_e > len || tv_e > buf.len() { return ERR_BAD_NUM }
          if !parse_f64_slice(buf, tok_s[v_tok], tv_e, val_tmp) { return ERR_BAD_NUM }
          let v: f64 = val_tmp[0usize]
          let rs: usize = tok_s[r_tok]
          let re: usize = tok_e[r_tok]
          if re > len || rs + obj_nlen > len { return ERR_SYNTAX }

          // Match obj row?
          let mut is_obj_row: bool = false
          if re - rs == obj_nlen {
            let mut eq: bool = true
            for i in 0usize..obj_nlen { if obj_name[i] != buf[rs + i] { eq = false; break } }
            if eq { is_obj_row = true }
          }
          if is_obj_row {
            c_vec[cidx] = c_vec[cidx] + v
          } else {
            let ridx: usize = find_name(row_names, row_nlens, m, buf, rs, re)
            if ridx != NONE_USIZE {
              if nnz >= max_nnz { return ERR_CAPACITY }
              coo_r[nnz] = ridx as u32
              coo_c[nnz] = cidx as u32
              coo_v[nnz] = v
              nnz = nnz + 1usize
            } else if find_name(free_names, free_nlens, n_free, buf, rs, re) != NONE_USIZE {
              // Extra non-objective N row: valid MPS, no constraint effect
            } else {
              return ERR_UNKNOWN_ROW
            }
          }
        }
      } else if sec == 4i32 {
        // RHS: <rhs_name> <row1> <val1> [<row2> <val2>]
        if ntok != 3usize && ntok != 5usize { return ERR_SYNTAX }
        let ns: usize = tok_s[0usize]
        let ne: usize = tok_e[0usize]
        if ne - ns >= NAME_STRIDE || ne > len { return ERR_CAPACITY }
        let mut use_rhs: bool = true
        if rhs_nlen == 0usize {
          rhs_nlen = ne - ns
          if rhs_nlen >= NAME_STRIDE || ns + rhs_nlen > len { return ERR_CAPACITY }
          for i in 0usize..rhs_nlen { rhs_name[i] = buf[ns + i] }
        } else {
          if ne - ns != rhs_nlen { use_rhs = false }
          else {
            if rhs_nlen >= NAME_STRIDE || ns + rhs_nlen > len { return ERR_CAPACITY }
            for i in 0usize..rhs_nlen { if rhs_name[i] != buf[ns + i] { use_rhs = false; break } }
          }
        }
        let pairs: usize = if ntok == 5usize { 2usize } else { 1usize }
        for pi in 0usize..pairs {
          let r_tok: usize = 1usize + pi * 2usize
          let v_tok: usize = 2usize + pi * 2usize
          let tv_e: usize = tok_e[v_tok]
          if tv_e > len || tv_e > buf.len() { return ERR_BAD_NUM }
          if !parse_f64_slice(buf, tok_s[v_tok], tv_e, val_tmp) { return ERR_BAD_NUM }
          let v: f64 = val_tmp[0usize]
          let rs: usize = tok_s[r_tok]
          let re: usize = tok_e[r_tok]
          if re > len || rs + obj_nlen > len { return ERR_SYNTAX }
          let mut is_obj_row: bool = false
          if re - rs == obj_nlen {
            let mut eq: bool = true
            for i in 0usize..obj_nlen { if obj_name[i] != buf[rs + i] { eq = false; break } }
            if eq { is_obj_row = true }
          }
          if is_obj_row {
            if use_rhs { obj_offset = obj_offset - v }
          } else {
            let ridx: usize = find_name(row_names, row_nlens, m, buf, rs, re)
            if ridx != NONE_USIZE {
              if ridx >= max_m { return ERR_UNKNOWN_ROW }
              if use_rhs { b_vec[ridx] = v }
            } else if find_name(free_names, free_nlens, n_free, buf, rs, re) != NONE_USIZE {
              // ignore non-obj N row RHS
            } else {
              return ERR_UNKNOWN_ROW
            }
          }
        }
      } else if sec == 5i32 {
        // BOUNDS: <type> <bnd_name> <col> [<val>]
        if ntok != 3usize && ntok != 4usize { return ERR_SYNTAX }
        let bts: usize = tok_s[0usize]
        let bte: usize = tok_e[0usize]
        let bns: usize = tok_s[1usize]
        let bne: usize = tok_e[1usize]
        if bne - bns >= NAME_STRIDE || bne > len { return ERR_CAPACITY }
        let mut use_bnd: bool = true
        if bnd_nlen == 0usize {
          bnd_nlen = bne - bns
          if bnd_nlen >= NAME_STRIDE || bns + bnd_nlen > len { return ERR_CAPACITY }
          for i in 0usize..bnd_nlen { bnd_name[i] = buf[bns + i] }
        } else {
          if bne - bns != bnd_nlen { use_bnd = false }
          else {
            if bnd_nlen >= NAME_STRIDE || bns + bnd_nlen > len { return ERR_CAPACITY }
            for i in 0usize..bnd_nlen { if bnd_name[i] != buf[bns + i] { use_bnd = false; break } }
          }
        }
        let cidx: usize = find_name(col_names, col_nlens, n, buf, tok_s[2usize], tok_e[2usize])
        if cidx == NONE_USIZE || cidx >= max_n { return ERR_UNKNOWN_COL }

        let is_up: bool = tok_eq_str(buf, bts, bte, "UP")
        let is_lo: bool = tok_eq_str(buf, bts, bte, "LO")
        let is_fx: bool = tok_eq_str(buf, bts, bte, "FX")
        let is_fr: bool = tok_eq_str(buf, bts, bte, "FR")
        let is_bv: bool = tok_eq_str(buf, bts, bte, "BV")
        let is_li: bool = tok_eq_str(buf, bts, bte, "LI")
        let is_ui: bool = tok_eq_str(buf, bts, bte, "UI")
        let is_mi: bool = tok_eq_str(buf, bts, bte, "MI")
        let is_pl: bool = tok_eq_str(buf, bts, bte, "PL")

        if !(is_up || is_lo || is_fx || is_fr || is_bv || is_li || is_ui || is_mi || is_pl) {
          return ERR_BOUND_TYPE
        }
        if is_fr || is_bv || is_mi || is_pl {
          if ntok != 3usize { return ERR_SYNTAX }
          if use_bnd {
            if is_fr {
              has_lb[cidx] = 0u8
              has_ub[cidx] = 0u8
              col_lo_explicit[cidx] = 1u8
            } else if is_bv {
              has_lb[cidx] = 1u8; lb[cidx] = 0.0f64
              has_ub[cidx] = 1u8; ub[cidx] = 1.0f64
              is_int[cidx] = 1u8
              col_lo_explicit[cidx] = 1u8
            } else if is_mi {
              has_lb[cidx] = 0u8
              col_lo_explicit[cidx] = 1u8
            } else if is_pl {
              has_ub[cidx] = 0u8
            }
          }
        } else {
          if ntok != 4usize { return ERR_SYNTAX }
          let t3_e: usize = tok_e[3usize]
          if t3_e > len || t3_e > buf.len() { return ERR_BAD_NUM }
          if !parse_f64_slice(buf, tok_s[3usize], t3_e, val_tmp) { return ERR_BAD_NUM }
          let v: f64 = val_tmp[0usize]
          if use_bnd {
            if is_up {
              has_ub[cidx] = 1u8
              ub[cidx] = v
              if v < 0.0f64 && col_lo_explicit[cidx] == 0u8 {
                has_lb[cidx] = 0u8
              }
            } else if is_lo {
              has_lb[cidx] = 1u8
              lb[cidx] = v
              col_lo_explicit[cidx] = 1u8
            } else if is_fx {
              has_lb[cidx] = 1u8; lb[cidx] = v
              has_ub[cidx] = 1u8; ub[cidx] = v
              col_lo_explicit[cidx] = 1u8
            } else if is_li {
              has_lb[cidx] = 1u8; lb[cidx] = v
              is_int[cidx] = 1u8
              col_lo_explicit[cidx] = 1u8
            } else if is_ui {
              has_ub[cidx] = 1u8; ub[cidx] = v
              is_int[cidx] = 1u8
              if v < 0.0f64 && col_lo_explicit[cidx] == 0u8 {
                has_lb[cidx] = 0u8
              }
            }
          }
        }
      } else {
        return ERR_SYNTAX
      }
    }

    if !seen_endata { return ERR_MISSING_ENDATA }
    if !has_obj { return ERR_NO_OBJ }
    if n == 0usize { return ERR_SYNTAX }

    // Pack COO into row-major m x n matrix
    if m > max_m || n > max_n || nnz > max_nnz { return ERR_CAPACITY }
    let mn: usize = m * n
    if mn > max_m * max_n { return ERR_CAPACITY }
    for idx in 0usize..mn { a_mat[idx] = 0.0f64 }
    for k in 0usize..nnz {
      let r: usize = coo_r[k] as usize
      let c: usize = coo_c[k] as usize
      if r >= m || c >= n { return ERR_CAPACITY }
      a_mat[r * n + c] = a_mat[r * n + c] + coo_v[k]
    }

    let mut any_int: usize = 0usize
    for j in 0usize..n {
      if is_int[j] == 1u8 { any_int = 1usize }
    }
    out_meta[0usize] = m
    out_meta[1usize] = n
    out_meta[2usize] = sense
    out_meta[3usize] = any_int
    out_obj_off[0usize] = obj_offset
    return OK
  }
}

fn serialize_mps(
  prob_name: str, sense: u8, m: usize, n: usize,
  a_mat: &[f64], b_vec: &[f64], row_type: &[u8],
  c_vec: &[f64], obj_offset: f64,
  has_lb: &[u8], lb: &[f64], has_ub: &[u8], ub: &[f64], is_int: &[u8],
  row_names: &[u8], row_nlens: &[u8],
  col_names: &[u8], col_nlens: &[u8],
  out_buf: &mut [u8], out_len: &mut [usize]
) -> i32
  requires a_mat.len() >= m * n
  requires b_vec.len() >= m
  requires row_type.len() >= m
  requires c_vec.len() >= n
  requires has_lb.len() >= n
  requires lb.len() >= n
  requires has_ub.len() >= n
  requires ub.len() >= n
  requires is_int.len() >= n
  requires row_nlens.len() >= m
  requires col_nlens.len() >= n
  requires out_len.len() >= 1usize
{
  let cap: usize = out_buf.len()
  let mut p: usize = 0usize

  p = p + copy_str_to_buf("NAME          ", out_buf, p)
  p = p + copy_str_to_buf(prob_name, out_buf, p)
  p = p + copy_str_to_buf("\nOBJSENSE\n ", out_buf, p)
  p = p + copy_str_to_buf(if sense == SENSE_MAX { "MAX\n" } else { "MIN\n" }, out_buf, p)
  p = p + copy_str_to_buf("ROWS\n N  OBJ\n", out_buf, p)

  for i in 0usize..m {
    if p + 64usize >= cap { return ERR_CAPACITY }
    if row_type[i] == ROW_L { p = p + copy_str_to_buf(" L  ", out_buf, p) }
    else if row_type[i] == ROW_G { p = p + copy_str_to_buf(" G  ", out_buf, p) }
    else { p = p + copy_str_to_buf(" E  ", out_buf, p) }
    p = p + copy_bytes_to_buf(row_names, i * NAME_STRIDE, row_nlens[i] as usize, out_buf, p)
    p = p + copy_str_to_buf("\n", out_buf, p)
  }

  p = p + copy_str_to_buf("COLUMNS\n", out_buf, p)
  let mut in_int: bool = false
  for j in 0usize..n {
    if p + 128usize >= cap { return ERR_CAPACITY }
    let want_int: bool = is_int[j] == 1u8
    if want_int && !in_int {
      p = p + copy_str_to_buf("    INT00001  'MARKER'  'INTORG'\n", out_buf, p)
      in_int = true
    } else if !want_int && in_int {
      p = p + copy_str_to_buf("    INT00002  'MARKER'  'INTEND'\n", out_buf, p)
      in_int = false
    }
    let mut emitted_col: bool = false
    if abs_f64(c_vec[j]) > 1.0e-13f64 {
      p = p + copy_str_to_buf("    ", out_buf, p)
      p = p + copy_bytes_to_buf(col_names, j * NAME_STRIDE, col_nlens[j] as usize, out_buf, p)
      p = p + copy_str_to_buf("  OBJ  ", out_buf, p)
      p = p + write_f64_fixed(out_buf, p, c_vec[j], 9usize, true)
      p = p + copy_str_to_buf("\n", out_buf, p)
      emitted_col = true
    }
    for i in 0usize..m {
      let v: f64 = a_mat[i * n + j]
      if abs_f64(v) > 1.0e-13f64 {
        if p + 96usize >= cap { return ERR_CAPACITY }
        p = p + copy_str_to_buf("    ", out_buf, p)
        p = p + copy_bytes_to_buf(col_names, j * NAME_STRIDE, col_nlens[j] as usize, out_buf, p)
        p = p + copy_str_to_buf("  ", out_buf, p)
        p = p + copy_bytes_to_buf(row_names, i * NAME_STRIDE, row_nlens[i] as usize, out_buf, p)
        p = p + copy_str_to_buf("  ", out_buf, p)
        p = p + write_f64_fixed(out_buf, p, v, 9usize, true)
        p = p + copy_str_to_buf("\n", out_buf, p)
        emitted_col = true
      }
    }
    if !emitted_col {
      p = p + copy_str_to_buf("    ", out_buf, p)
      p = p + copy_bytes_to_buf(col_names, j * NAME_STRIDE, col_nlens[j] as usize, out_buf, p)
      p = p + copy_str_to_buf("  OBJ  0\n", out_buf, p)
    }
  }
  if in_int {
    p = p + copy_str_to_buf("    INT00002  'MARKER'  'INTEND'\n", out_buf, p)
  }

  p = p + copy_str_to_buf("RHS\n", out_buf, p)
  if abs_f64(obj_offset) > 1.0e-13f64 {
    p = p + copy_str_to_buf("    RHS1  OBJ  ", out_buf, p)
    p = p + write_f64_fixed(out_buf, p, 0.0f64 - obj_offset, 9usize, true)
    p = p + copy_str_to_buf("\n", out_buf, p)
  }
  for i in 0usize..m {
    if abs_f64(b_vec[i]) > 1.0e-13f64 {
      if p + 96usize >= cap { return ERR_CAPACITY }
      p = p + copy_str_to_buf("    RHS1  ", out_buf, p)
      p = p + copy_bytes_to_buf(row_names, i * NAME_STRIDE, row_nlens[i] as usize, out_buf, p)
      p = p + copy_str_to_buf("  ", out_buf, p)
      p = p + write_f64_fixed(out_buf, p, b_vec[i], 9usize, true)
      p = p + copy_str_to_buf("\n", out_buf, p)
    }
  }

  let mut need_bounds: bool = false
  for j in 0usize..n {
    if has_lb[j] == 0u8 || abs_f64(lb[j]) > 1.0e-13f64 || has_ub[j] == 1u8 {
      need_bounds = true
    }
  }
  if need_bounds {
    p = p + copy_str_to_buf("BOUNDS\n", out_buf, p)
    for j in 0usize..n {
      if p + 128usize >= cap { return ERR_CAPACITY }
      let hl: bool = has_lb[j] == 1u8
      let hu: bool = has_ub[j] == 1u8
      if !hl && !hu {
        p = p + copy_str_to_buf(" FR BND1  ", out_buf, p)
        p = p + copy_bytes_to_buf(col_names, j * NAME_STRIDE, col_nlens[j] as usize, out_buf, p)
        p = p + copy_str_to_buf("\n", out_buf, p)
      } else if hl && hu && is_int[j] == 1u8 && abs_f64(lb[j]) <= 1.0e-12f64 && abs_f64(ub[j] - 1.0f64) <= 1.0e-12f64 {
        p = p + copy_str_to_buf(" BV BND1  ", out_buf, p)
        p = p + copy_bytes_to_buf(col_names, j * NAME_STRIDE, col_nlens[j] as usize, out_buf, p)
        p = p + copy_str_to_buf("\n", out_buf, p)
      } else if hl && hu && abs_f64(lb[j] - ub[j]) <= 1.0e-12f64 {
        p = p + copy_str_to_buf(" FX BND1  ", out_buf, p)
        p = p + copy_bytes_to_buf(col_names, j * NAME_STRIDE, col_nlens[j] as usize, out_buf, p)
        p = p + copy_str_to_buf("  ", out_buf, p)
        p = p + write_f64_fixed(out_buf, p, lb[j], 9usize, true)
        p = p + copy_str_to_buf("\n", out_buf, p)
      } else {
        if !hl {
          p = p + copy_str_to_buf(" MI BND1  ", out_buf, p)
          p = p + copy_bytes_to_buf(col_names, j * NAME_STRIDE, col_nlens[j] as usize, out_buf, p)
          p = p + copy_str_to_buf("\n", out_buf, p)
        } else if abs_f64(lb[j]) > 1.0e-13f64 {
          p = p + copy_str_to_buf(" LO BND1  ", out_buf, p)
          p = p + copy_bytes_to_buf(col_names, j * NAME_STRIDE, col_nlens[j] as usize, out_buf, p)
          p = p + copy_str_to_buf("  ", out_buf, p)
          p = p + write_f64_fixed(out_buf, p, lb[j], 9usize, true)
          p = p + copy_str_to_buf("\n", out_buf, p)
        }
        if hu {
          p = p + copy_str_to_buf(" UP BND1  ", out_buf, p)
          p = p + copy_bytes_to_buf(col_names, j * NAME_STRIDE, col_nlens[j] as usize, out_buf, p)
          p = p + copy_str_to_buf("  ", out_buf, p)
          p = p + write_f64_fixed(out_buf, p, ub[j], 9usize, true)
          p = p + copy_str_to_buf("\n", out_buf, p)
        }
      }
    }
  }

  p = p + copy_str_to_buf("ENDATA\n", out_buf, p)
  if p >= cap { return ERR_CAPACITY }
  out_len[0usize] = p
  return OK
}

// ============================================================================
// 4. Independent Primal-Dual KKT Verifier, MILP Verifier & Certificate I/O
// ============================================================================

// Verifies all KKT optimality conditions directly on the ORIGINAL unmodified LP.
// Dual sign convention:
//   - For MIN: y[i] <= 0 for L, y[i] >= 0 for G, y[i] free for E
//   - For MAX: y[i] >= 0 for L, y[i] <= 0 for G, y[i] free for E (y_min = -y)
// out_errs: [0]=primal_err, [1]=dual_err, [2]=duality_gap
fn verify_kkt(
  sense: u8, m: usize, n: usize,
  a_mat: &[f64], b_vec: &[f64], row_type: &[u8],
  c_vec: &[f64], obj_offset: f64,
  has_lb: &[u8], lb: &[f64], has_ub: &[u8], ub: &[f64],
  x: &[f64], y: &[f64],
  out_errs: &mut [f64]
) -> i32
  requires a_mat.len() >= m * n
  requires b_vec.len() >= m
  requires row_type.len() >= m
  requires c_vec.len() >= n
  requires has_lb.len() >= n
  requires lb.len() >= n
  requires has_ub.len() >= n
  requires ub.len() >= n
  requires x.len() >= n
  requires y.len() >= m
  requires out_errs.len() >= 3usize
{
  let mut max_p_err: f64 = 0.0f64
  let mut max_d_err: f64 = 0.0f64

  for j in 0usize..n {
    if !is_finite_f64(x[j]) { return ERR_KKT_NONFINITE }
  }
  for i in 0usize..m {
    if !is_finite_f64(y[i]) { return ERR_KKT_NONFINITE }
  }

  // 1. Primal variable bounds
  for j in 0usize..n {
    if has_lb[j] == 1u8 {
      let sc: f64 = max_f64(1.0f64, abs_f64(lb[j]))
      let viol: f64 = lb[j] - x[j]
      if viol > max_p_err { max_p_err = viol }
      if viol > EPS_KKT * sc { return ERR_KKT_PRIMAL_BND }
    }
    if has_ub[j] == 1u8 {
      let sc: f64 = max_f64(1.0f64, abs_f64(ub[j]))
      let viol: f64 = x[j] - ub[j]
      if viol > max_p_err { max_p_err = viol }
      if viol > EPS_KKT * sc { return ERR_KKT_PRIMAL_BND }
    }
  }

  // 2. Primal constraints & Dual signs & Row complementary slackness
  let sign_sense: f64 = if sense == SENSE_MAX { -1.0f64 } else { 1.0f64 }
  let mut dual_obj: f64 = 0.0f64

  if m <= b_vec.len() && m <= row_type.len() && m <= y.len() && n <= x.len() {
    for i in 0usize..m {
      let mut ax: f64 = 0.0f64
      let r_off: usize = i * n
      if r_off + n <= a_mat.len() {
        for j in 0usize..n {
          ax = ax + a_mat[r_off + j] * x[j]
        }
      }
      let sc: f64 = max_f64(1.0f64, max_f64(abs_f64(b_vec[i]), abs_f64(ax)))
      let ym: f64 = sign_sense * y[i]
      let rt: u8 = row_type[i]
      if rt == ROW_L {
        let viol: f64 = ax - b_vec[i]
        if viol > max_p_err { max_p_err = viol }
        if viol > EPS_KKT * sc { return ERR_KKT_PRIMAL_ROW }
        if ym > EPS_KKT * max_f64(1.0f64, abs_f64(ym)) { return ERR_KKT_DUAL_SIGN }
        if ym > max_d_err { max_d_err = ym }
      } else if rt == ROW_G {
        let viol: f64 = b_vec[i] - ax
        if viol > max_p_err { max_p_err = viol }
        if viol > EPS_KKT * sc { return ERR_KKT_PRIMAL_ROW }
        if ym < (0.0f64 - EPS_KKT * max_f64(1.0f64, abs_f64(ym))) { return ERR_KKT_DUAL_SIGN }
        if (0.0f64 - ym) > max_d_err { max_d_err = 0.0f64 - ym }
      } else {
        let viol: f64 = abs_f64(ax - b_vec[i])
        if viol > max_p_err { max_p_err = viol }
        if viol > EPS_KKT * sc { return ERR_KKT_PRIMAL_ROW }
      }

      // Row complementary slackness: |ym * (ax - b)| <= tol
      let cs_row: f64 = abs_f64(ym * (ax - b_vec[i]))
      let cs_sc: f64 = max_f64(1.0f64, max_f64(abs_f64(ym), abs_f64(b_vec[i]))) * sc
      if cs_row > 1.0e-5f64 * cs_sc { return ERR_KKT_COMP_SLACK }
      dual_obj = dual_obj + b_vec[i] * ym
    }
  }

  // 3. Dual reduced costs, bound multipliers (s_j, t_j), bound complementary slackness
  let mut primal_obj: f64 = 0.0f64
  let fast_m2: bool = m == 2usize && 2usize * n <= a_mat.len() && 2usize <= y.len()
  let ym0: f64 = if fast_m2 { sign_sense * y[0usize] } else { 0.0f64 }
  let ym1: f64 = if fast_m2 { sign_sense * y[1usize] } else { 0.0f64 }
  for j in 0usize..n {
    let cm: f64 = sign_sense * c_vec[j]
    primal_obj = primal_obj + cm * x[j]
    let mut aty: f64 = 0.0f64
    if fast_m2 && j < n {
      aty = a_mat[j] * ym0 + a_mat[n + j] * ym1
    } else {
      for i in 0usize..m {
        aty = aty + a_mat[i * n + j] * (sign_sense * y[i])
      }
    }
    let rc_j: f64 = cm - aty
    let sc_j: f64 = max_f64(1.0f64, max_f64(abs_f64(cm), abs_f64(aty)))
    let hl: bool = has_lb[j] == 1u8
    let hu: bool = has_ub[j] == 1u8

    let mut sj: f64 = 0.0f64
    let mut tj: f64 = 0.0f64
    if !hl && !hu {
      let viol: f64 = abs_f64(rc_j)
      if viol > max_d_err { max_d_err = viol }
      if viol > EPS_KKT * sc_j { return ERR_KKT_DUAL_RC }
    } else if hl && !hu {
      let viol: f64 = 0.0f64 - rc_j
      if viol > max_d_err { max_d_err = viol }
      if viol > EPS_KKT * sc_j { return ERR_KKT_DUAL_RC }
      sj = if rc_j > 0.0f64 { rc_j } else { 0.0f64 }
    } else if !hl && hu {
      let viol: f64 = rc_j
      if viol > max_d_err { max_d_err = viol }
      if viol > EPS_KKT * sc_j { return ERR_KKT_DUAL_RC }
      tj = if rc_j < 0.0f64 { 0.0f64 - rc_j } else { 0.0f64 }
    } else {
      if rc_j > 0.0f64 { sj = rc_j } else { tj = 0.0f64 - rc_j }
    }

    if hl {
      let cs_l: f64 = abs_f64(sj * (x[j] - lb[j]))
      let l_sc: f64 = max_f64(1.0f64, abs_f64(sj)) * max_f64(1.0f64, abs_f64(x[j] - lb[j]))
      if cs_l > 1.0e-5f64 * l_sc { return ERR_KKT_COMP_SLACK }
      dual_obj = dual_obj + lb[j] * sj
    }
    if hu {
      let cs_u: f64 = abs_f64(tj * (ub[j] - x[j]))
      let u_sc: f64 = max_f64(1.0f64, abs_f64(tj)) * max_f64(1.0f64, abs_f64(ub[j] - x[j]))
      if cs_u > 1.0e-5f64 * u_sc { return ERR_KKT_COMP_SLACK }
      dual_obj = dual_obj - ub[j] * tj
    }
  }

  // 4. Strong duality |P(x) - D(y, s, t)| <= eps * scale
  let p_tot: f64 = primal_obj + sign_sense * obj_offset
  let d_tot: f64 = dual_obj + sign_sense * obj_offset
  let gap: f64 = abs_f64(p_tot - d_tot)
  let g_sc: f64 = max_f64(1.0f64, max_f64(abs_f64(p_tot), abs_f64(d_tot)))
  out_errs[0usize] = max_p_err
  out_errs[1usize] = max_d_err
  out_errs[2usize] = gap
  if gap > EPS_KKT * g_sc { return ERR_KKT_DUALITY }
  return OK
}

fn verify_milp_solution(
  m: usize, n: usize,
  a_mat: &[f64], b_vec: &[f64], row_type: &[u8],
  has_lb: &[u8], lb: &[f64], has_ub: &[u8], ub: &[f64], is_int: &[u8],
  x: &[f64]
) -> i32
  requires a_mat.len() >= m * n
  requires b_vec.len() >= m
  requires row_type.len() >= m
  requires has_lb.len() >= n
  requires lb.len() >= n
  requires has_ub.len() >= n
  requires ub.len() >= n
  requires is_int.len() >= n
  requires x.len() >= n
{
  for j in 0usize..n {
    if !is_finite_f64(x[j]) { return ERR_KKT_NONFINITE }
    if has_lb[j] == 1u8 {
      let sc: f64 = max_f64(1.0f64, abs_f64(lb[j]))
      if lb[j] - x[j] > EPS_KKT * sc { return ERR_KKT_PRIMAL_BND }
    }
    if has_ub[j] == 1u8 {
      let sc: f64 = max_f64(1.0f64, abs_f64(ub[j]))
      if x[j] - ub[j] > EPS_KKT * sc { return ERR_KKT_PRIMAL_BND }
    }
    if is_int[j] == 1u8 {
      if abs_f64(x[j] - round_f64(x[j])) > EPS_INT { return ERR_MILP_INTEGRALITY }
    }
  }
  for i in 0usize..m {
    let mut ax: f64 = 0.0f64
    let r_off: usize = i * n
    for j in 0usize..n { ax = ax + a_mat[r_off + j] * x[j] }
    let sc: f64 = max_f64(1.0f64, max_f64(abs_f64(b_vec[i]), abs_f64(ax)))
    if row_type[i] == ROW_L {
      if ax - b_vec[i] > EPS_KKT * sc { return ERR_KKT_PRIMAL_ROW }
    } else if row_type[i] == ROW_G {
      if b_vec[i] - ax > EPS_KKT * sc { return ERR_KKT_PRIMAL_ROW }
    } else {
      if abs_f64(ax - b_vec[i]) > EPS_KKT * sc { return ERR_KKT_PRIMAL_ROW }
    }
  }
  return OK
}

fn serialize_cert(
  is_milp: bool, sense: u8, m: usize, n: usize, obj: f64,
  x: &[f64], y: &[f64],
  out_buf: &mut [u8], out_len: &mut [usize]
) -> i32 {
  let cap: usize = out_buf.len()
  let mut p: usize = 0usize
  p = p + copy_str_to_buf("STATUS OPTIMAL\nMODE ", out_buf, p)
  p = p + copy_str_to_buf(if is_milp { "MILP\nSENSE " } else { "LP\nSENSE " }, out_buf, p)
  p = p + copy_str_to_buf(if sense == SENSE_MAX { "MAX\nOBJ " } else { "MIN\nOBJ " }, out_buf, p)
  p = p + write_f64_fixed(out_buf, p, obj, 9usize, false)
  p = p + copy_str_to_buf("\nDIMS ", out_buf, p)
  p = p + write_u64_dec(out_buf, p, m as u64)
  p = p + copy_str_to_buf(" ", out_buf, p)
  p = p + write_u64_dec(out_buf, p, n as u64)
  p = p + copy_str_to_buf("\n", out_buf, p)
  for j in 0usize..n {
    if p + 64usize >= cap { return ERR_CAPACITY }
    p = p + copy_str_to_buf("X ", out_buf, p)
    p = p + write_u64_dec(out_buf, p, j as u64)
    p = p + copy_str_to_buf(" ", out_buf, p)
    p = p + write_f64_fixed(out_buf, p, x[j], 9usize, false)
    p = p + copy_str_to_buf("\n", out_buf, p)
  }
  if !is_milp {
    for i in 0usize..m {
      if p + 64usize >= cap { return ERR_CAPACITY }
      p = p + copy_str_to_buf("Y ", out_buf, p)
      p = p + write_u64_dec(out_buf, p, i as u64)
      p = p + copy_str_to_buf(" ", out_buf, p)
      p = p + write_f64_fixed(out_buf, p, y[i], 9usize, false)
      p = p + copy_str_to_buf("\n", out_buf, p)
    }
  }
  p = p + copy_str_to_buf("ENDCERT\n", out_buf, p)
  if p >= cap { return ERR_CAPACITY }
  out_len[0usize] = p
  return OK
}

fn parse_cert(
  buf: &[u8], len: usize, expect_m: usize, expect_n: usize, expect_milp: bool,
  out_obj: &mut [f64], out_x: &mut [f64], out_y: &mut [f64]
) -> i32
  requires len <= buf.len()
  requires out_obj.len() >= 1usize
  requires out_x.len() >= expect_n
  requires out_y.len() >= expect_m
{
  if len == 0usize { return ERR_CERT_SYNTAX }
  for i in 0usize..len { if buf[i] == 0u8 { return ERR_NUL_BYTE } }
  region cr {
    let mut tok_s = alloc<usize>(8usize) in cr
    let mut tok_e = alloc<usize>(8usize) in cr
    let mut vtmp = alloc<f64>(1usize) in cr
    let mut seen_x = alloc<u8>(if expect_n > 0usize { expect_n } else { 1usize }) in cr
    let mut seen_y = alloc<u8>(if expect_m > 0usize { expect_m } else { 1usize }) in cr
    if tok_s.len() < 8usize || tok_e.len() < 8usize || vtmp.len() < 1usize || seen_x.len() < expect_n || seen_y.len() < expect_m {
      return ERR_CAPACITY
    }
    for j in 0usize..expect_n { seen_x[j] = 0u8; out_x[j] = 0.0f64 }
    for i in 0usize..expect_m { seen_y[i] = 0u8; out_y[i] = 0.0f64 }

    let mut seen_status: bool = false
    let mut seen_obj: bool = false
    let mut seen_end: bool = false
    let mut pos: usize = 0usize
    while pos < len {
      let ls: usize = pos
      while pos < len && buf[pos] != 10u8 { pos = pos + 1usize }
      let mut le: usize = pos
      if pos < len && buf[pos] == 10u8 { pos = pos + 1usize }
      if le > ls && buf[le - 1usize] == 13u8 { le = le - 1usize }
      let ntok: usize = split_line_tokens(buf, ls, le, tok_s, tok_e, 8usize)
      if ntok == 0usize { continue }
      if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "STATUS") {
        if ntok != 2usize || !tok_eq_str(buf, tok_s[1usize], tok_e[1usize], "OPTIMAL") { return ERR_CERT_SYNTAX }
        seen_status = true
      } else if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "MODE") {
        if ntok != 2usize { return ERR_CERT_SYNTAX }
      } else if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "SENSE") {
        if ntok != 2usize { return ERR_CERT_SYNTAX }
      } else if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "DIMS") {
        if ntok != 3usize { return ERR_CERT_SYNTAX }
      } else if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "OBJ") {
        if ntok != 2usize { return ERR_BAD_NUM }
        let te1: usize = tok_e[1usize]
        if te1 > buf.len() { return ERR_BAD_NUM }
        if !parse_f64_slice(buf, tok_s[1usize], te1, vtmp) { return ERR_BAD_NUM }
        out_obj[0usize] = vtmp[0usize]
        seen_obj = true
      } else if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "X") {
        if ntok != 3usize { return ERR_CERT_SYNTAX }
        let idx_i: i64 = parse_u64_arg(&buf[tok_s[1usize]..tok_e[1usize]], tok_e[1usize] - tok_s[1usize])
        if idx_i < 0i64 || (idx_i as usize) >= expect_n { return ERR_CERT_SYNTAX }
        let te2: usize = tok_e[2usize]
        if te2 > buf.len() { return ERR_BAD_NUM }
        if !parse_f64_slice(buf, tok_s[2usize], te2, vtmp) { return ERR_BAD_NUM }
        out_x[idx_i as usize] = vtmp[0usize]
        seen_x[idx_i as usize] = 1u8
      } else if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "Y") {
        if ntok != 3usize { return ERR_CERT_SYNTAX }
        let idx_i: i64 = parse_u64_arg(&buf[tok_s[1usize]..tok_e[1usize]], tok_e[1usize] - tok_s[1usize])
        if idx_i < 0i64 || (idx_i as usize) >= expect_m { return ERR_CERT_SYNTAX }
        let te2: usize = tok_e[2usize]
        if te2 > buf.len() { return ERR_BAD_NUM }
        if !parse_f64_slice(buf, tok_s[2usize], te2, vtmp) { return ERR_BAD_NUM }
        out_y[idx_i as usize] = vtmp[0usize]
        seen_y[idx_i as usize] = 1u8
      } else if tok_eq_str(buf, tok_s[0usize], tok_e[0usize], "ENDCERT") {
        seen_end = true
        break
      } else {
        return ERR_CERT_SYNTAX
      }
    }
    if !seen_status || !seen_obj || !seen_end { return ERR_CERT_SYNTAX }
    for j in 0usize..expect_n { if seen_x[j] == 0u8 { return ERR_CERT_SYNTAX } }
    if !expect_milp {
      for i in 0usize..expect_m { if seen_y[i] == 0u8 { return ERR_CERT_SYNTAX } }
    }
    return OK
  }
}

// ============================================================================
// 5. Bounded-Variable Two-Phase Simplex Engine (Dantzig + Bland Anti-Cycling)
// ============================================================================

fn simplex_recompute_rc(
  m: usize, ncols: usize,
  tab: &[f64], basis: &[usize], row_dead: &[u8],
  cost_vec: &[f64], rc: &mut [f64]
) -> ()
  requires tab.len() >= m * ncols
  requires basis.len() >= m
  requires row_dead.len() >= m
  requires cost_vec.len() >= ncols
  requires rc.len() >= ncols
{
  if m == 2usize && ncols <= rc.len() && ncols <= cost_vec.len() && 2usize <= row_dead.len() && 2usize <= basis.len() && 2usize * ncols <= tab.len() {
    let b0: usize = basis[0usize]
    let b1: usize = basis[1usize]
    let cb0: f64 = if row_dead[0usize] == 0u8 && b0 < ncols { cost_vec[b0] } else { 0.0f64 }
    let cb1: f64 = if row_dead[1usize] == 0u8 && b1 < ncols { cost_vec[b1] } else { 0.0f64 }
    for j in 0usize..ncols {
      rc[j] = cost_vec[j] - cb0 * tab[j] - cb1 * tab[ncols + j]
    }
    if row_dead[0usize] == 0u8 && b0 < ncols { rc[b0] = 0.0f64 }
    if row_dead[1usize] == 0u8 && b1 < ncols { rc[b1] = 0.0f64 }
    return
  }
  if ncols <= rc.len() && ncols <= cost_vec.len() {
    for j in 0usize..ncols {
      rc[j] = cost_vec[j]
    }
    for i in 0usize..m {
      if row_dead[i] == 1u8 { continue }
      let cb: f64 = cost_vec[basis[i]]
      if cb > EPS_ZERO || cb < (0.0f64 - EPS_ZERO) {
        let r_off: usize = i * ncols
        if r_off + ncols <= tab.len() {
          for j in 0usize..ncols {
            rc[j] = rc[j] - cb * tab[r_off + j]
          }
        }
      }
    }
  }
  for i in 0usize..m {
    if row_dead[i] == 0u8 {
      rc[basis[i]] = 0.0f64
    }
  }
}

fn simplex_pivot_row_ops(
  m: usize, ncols: usize, p: usize, e: usize,
  tab: &mut [f64], rc: &mut [f64], piv_row: &mut [f64]
) -> ()
  requires p < m
  requires e < ncols
  requires tab.len() >= m * ncols
  requires rc.len() >= ncols
  requires piv_row.len() >= ncols
{
  if m == 2usize && e < ncols && ncols <= tab.len() && ncols + ncols <= tab.len() && ncols <= rc.len() {
    if p == 0usize {
      let inv_piv: f64 = 1.0f64 / tab[e]
      let f: f64 = tab[ncols + e]
      let rc_e: f64 = rc[e]
      for j in 0usize..ncols {
        let v: f64 = tab[j] * inv_piv
        tab[j] = v
        tab[ncols + j] = tab[ncols + j] - f * v
        rc[j] = rc[j] - rc_e * v
      }
      tab[e] = 1.0f64
      tab[ncols + e] = 0.0f64
      rc[e] = 0.0f64
    } else {
      let inv_piv: f64 = 1.0f64 / tab[ncols + e]
      let f: f64 = tab[e]
      let rc_e: f64 = rc[e]
      for j in 0usize..ncols {
        let v: f64 = tab[ncols + j] * inv_piv
        tab[ncols + j] = v
        tab[j] = tab[j] - f * v
        rc[j] = rc[j] - rc_e * v
      }
      tab[ncols + e] = 1.0f64
      tab[e] = 0.0f64
      rc[e] = 0.0f64
    }
    return
  }
  let p_off: usize = p * ncols
  if p_off + ncols <= tab.len() && ncols <= piv_row.len() && ncols <= rc.len() {
    let inv_piv: f64 = 1.0f64 / tab[p_off + e]
    for j in 0usize..ncols {
      let v: f64 = tab[p_off + j] * inv_piv
      tab[p_off + j] = v
      piv_row[j] = v
    }
    tab[p_off + e] = 1.0f64
    piv_row[e] = 1.0f64

    for i in 0usize..m {
      if i == p { continue }
      let i_off: usize = i * ncols
      if i_off + ncols <= tab.len() {
        let f: f64 = tab[i_off + e]
        if f > EPS_ZERO || f < (0.0f64 - EPS_ZERO) {
          for j in 0usize..ncols {
            tab[i_off + j] = tab[i_off + j] - f * piv_row[j]
          }
          tab[i_off + e] = 0.0f64
        }
      }
    }

    let rc_e: f64 = rc[e]
    if rc_e > EPS_ZERO || rc_e < (0.0f64 - EPS_ZERO) {
      for j in 0usize..ncols {
        rc[j] = rc[j] - rc_e * piv_row[j]
      }
      rc[e] = 0.0f64
    }
  }
}

// Run simplex iterations for either Phase I (forbid_art=false) or Phase II (forbid_art=true).
// stats: [0]=pivots, [1]=flips, [2]=bland_pivots
fn simplex_core_loop(
  m: usize, ncols: usize, forbid_art: bool, force_bland: bool,
  tab: &mut [f64], x_b: &mut [f64], basis: &mut [usize], row_dead: &[u8],
  col_state: &mut [u8], has_cap: &[u8], cap: &[f64], is_art: &[u8],
  cost_vec: &[f64], rc: &mut [f64], piv_row: &mut [f64],
  stats: &mut [u64]
) -> i32
  requires tab.len() >= m * ncols
  requires x_b.len() >= m
  requires basis.len() >= m
  requires row_dead.len() >= m
  requires col_state.len() >= ncols
  requires has_cap.len() >= ncols
  requires cap.len() >= ncols
  requires is_art.len() >= ncols
  requires cost_vec.len() >= ncols
  requires rc.len() >= ncols
  requires piv_row.len() >= ncols
  requires stats.len() >= 3usize
{
  let mut use_bland: bool = force_bland
  let mut degen_streak: usize = 0usize
  let mut polish_passes: usize = 0usize

  while (stats[0usize] as usize) < MAX_PIVOTS {
    // 1. Pricing: choose entering column e
    let mut enter_col: usize = NONE_USIZE
    let mut best_imp: f64 = EPS_RC

    if ncols <= col_state.len() && ncols <= is_art.len() && ncols <= rc.len() {
      if use_bland {
        for j in 0usize..ncols {
          let st: u8 = col_state[j]
          if st == STATE_BASIC { continue }
          if forbid_art && is_art[j] == 1u8 { continue }
          let imp: f64 = if st == STATE_LO { 0.0f64 - rc[j] } else { rc[j] }
          if imp > EPS_RC {
            enter_col = j
            break
          }
        }
      } else {
        for j in 0usize..ncols {
          let st: u8 = col_state[j]
          if st == STATE_BASIC { continue }
          if forbid_art && is_art[j] == 1u8 { continue }
          let imp: f64 = if st == STATE_LO { 0.0f64 - rc[j] } else { rc[j] }
          if imp > best_imp + 1.0e-15f64 {
            best_imp = imp
            enter_col = j
          }
        }
      }
    }

    if enter_col == NONE_USIZE {
      // Polish reduced costs cleanly to eliminate drift
      if polish_passes < 2usize {
        polish_passes = polish_passes + 1usize
        simplex_recompute_rc(m, ncols, tab, basis, row_dead, cost_vec, rc)
        let mut still_bad: bool = false
        for j in 0usize..ncols {
          let st: u8 = col_state[j]
          if st == STATE_BASIC { continue }
          if forbid_art && is_art[j] == 1u8 { continue }
          let imp: f64 = if st == STATE_LO { 0.0f64 - rc[j] } else { rc[j] }
          if imp > EPS_RC * 10.0f64 {
            still_bad = true
            break
          }
        }
        if still_bad { continue }
      }
      return STATUS_OPTIMAL
    }

    // 2. Ratio test
    let e: usize = enter_col
    let dir: f64 = if col_state[e] == STATE_LO { 1.0f64 } else { -1.0f64 }
    let mut has_bnd: bool = false
    let mut best_theta: f64 = 0.0f64
    let mut is_flip: bool = false
    let mut leave_row: usize = NONE_USIZE
    let mut leave_to_up: bool = false
    let mut best_piv_mag: f64 = 0.0f64
    let mut best_leave_var: usize = NONE_USIZE

    if has_cap[e] == 1u8 {
      has_bnd = true
      best_theta = cap[e]
      is_flip = true
      best_leave_var = e
    }

    for i in 0usize..m {
      if row_dead[i] == 1u8 { continue }
      let a_ie: f64 = tab[i * ncols + e]
      let d_i: f64 = dir * a_ie
      let bv: usize = basis[i]
      if d_i > EPS_PIV {
        let rem: f64 = if x_b[i] > 0.0f64 { x_b[i] } else { 0.0f64 }
        let theta: f64 = rem / d_i
        let mag: f64 = abs_f64(a_ie)
        let mut take: bool = false
        if !has_bnd || theta < best_theta - EPS_RATIO {
          take = true
        } else if abs_f64(theta - best_theta) <= EPS_RATIO {
          if use_bland {
            if bv < best_leave_var { take = true }
          } else {
            if !is_flip && mag > best_piv_mag + 1.0e-15f64 { take = true }
          }
        }
        if take {
          has_bnd = true
          best_theta = theta
          is_flip = false
          leave_row = i
          leave_to_up = false
          best_piv_mag = mag
          best_leave_var = bv
        }
      } else if d_i < (0.0f64 - EPS_PIV) && has_cap[bv] == 1u8 {
        let mut rem: f64 = cap[bv] - x_b[i]
        if rem < 0.0f64 { rem = 0.0f64 }
        let theta: f64 = rem / (0.0f64 - d_i)
        let mag: f64 = abs_f64(a_ie)
        let mut take: bool = false
        if !has_bnd || theta < best_theta - EPS_RATIO {
          take = true
        } else if abs_f64(theta - best_theta) <= EPS_RATIO {
          if use_bland {
            if bv < best_leave_var { take = true }
          } else {
            if !is_flip && mag > best_piv_mag + 1.0e-15f64 { take = true }
          }
        }
        if take {
          has_bnd = true
          best_theta = theta
          is_flip = false
          leave_row = i
          leave_to_up = true
          best_piv_mag = mag
          best_leave_var = bv
        }
      }
    }

    if !has_bnd {
      return STATUS_UNBOUNDED
    }

    // 3. Degeneracy & Bland's anti-cycling rule tracker
    if best_theta <= 1.0e-11f64 {
      degen_streak = degen_streak + 1usize
      if degen_streak >= DEGEN_SWITCH {
        use_bland = true
      }
    } else {
      degen_streak = 0usize
      if !force_bland {
        use_bland = false
      }
    }

    if use_bland {
      stats[2usize] = stats[2usize] + 1u64
    }

    // 4. Bound flip or full Gauss-Jordan pivot
    if is_flip {
      for i in 0usize..m {
        if row_dead[i] == 1u8 { continue }
        let d_i: f64 = dir * tab[i * ncols + e]
        if d_i != 0.0f64 {
          let mut nv: f64 = x_b[i] - d_i * best_theta
          if nv < 0.0f64 && nv > -1.0e-11f64 { nv = 0.0f64 }
          let bv: usize = basis[i]
          if has_cap[bv] == 1u8 && nv > cap[bv] && nv < cap[bv] + 1.0e-11f64 { nv = cap[bv] }
          x_b[i] = nv
        }
      }
      col_state[e] = if col_state[e] == STATE_LO { STATE_UP } else { STATE_LO }
      stats[1usize] = stats[1usize] + 1u64
    } else {
      let p: usize = leave_row
      if p >= m || e >= ncols { return ERR_ITER_LIMIT }
      let old_e: f64 = if col_state[e] == STATE_LO { 0.0f64 } else { cap[e] }
      let mut new_e: f64 = old_e + dir * best_theta
      if new_e < 0.0f64 && new_e > -1.0e-11f64 { new_e = 0.0f64 }
      if has_cap[e] == 1u8 && new_e > cap[e] && new_e < cap[e] + 1.0e-11f64 { new_e = cap[e] }

      for i in 0usize..m {
        if i == p || row_dead[i] == 1u8 { continue }
        let d_i: f64 = dir * tab[i * ncols + e]
        if d_i != 0.0f64 {
          let mut nv: f64 = x_b[i] - d_i * best_theta
          if nv < 0.0f64 && nv > -1.0e-11f64 { nv = 0.0f64 }
          let bv: usize = basis[i]
          if has_cap[bv] == 1u8 && nv > cap[bv] && nv < cap[bv] + 1.0e-11f64 { nv = cap[bv] }
          x_b[i] = nv
        }
      }
      x_b[p] = new_e

      let lv: usize = basis[p]
      col_state[lv] = if leave_to_up { STATE_UP } else { STATE_LO }
      col_state[e] = STATE_BASIC
      basis[p] = e

      simplex_pivot_row_ops(m, ncols, p, e, tab, rc, piv_row)
      stats[0usize] = stats[0usize] + 1u64
    }
  }
  return ERR_ITER_LIMIT
}

// Zero-allocation LP solver using caller-owned workspace slices (reused across B&B nodes!).
fn solve_lp_ws(
  sense: u8, m: usize, n: usize,
  a_mat: &[f64], b_vec: &[f64], row_type: &[u8],
  c_vec: &[f64], obj_offset: f64,
  has_lb: &[u8], lb: &[f64], has_ub: &[u8], ub: &[f64],
  force_bland: bool, do_kkt: bool,
  out_x: &mut [f64], out_y: &mut [f64], out_obj: &mut [f64], stats: &mut [u64],
  orig_kind: &mut [u8], orig_c1: &mut [usize], orig_c2: &mut [usize], orig_fix: &mut [f64],
  rhs: &mut [f64], dec_cost: &mut [f64], has_cap: &mut [u8], cap: &mut [f64],
  is_art: &mut [u8], col_state: &mut [u8], u_val: &mut [f64],
  row_sign: &mut [f64], basis: &mut [usize], init_col: &mut [usize], row_dead: &mut [u8],
  x_b: &mut [f64], slack_col: &mut [usize], slack_sign: &mut [f64], art_col: &mut [usize],
  tab: &mut [f64], cost_vec: &mut [f64], rc: &mut [f64], piv_row: &mut [f64], errs: &mut [f64]
) -> i32
  requires a_mat.len() >= m * n
  requires b_vec.len() >= m
  requires row_type.len() >= m
  requires c_vec.len() >= n
  requires has_lb.len() >= n
  requires lb.len() >= n
  requires has_ub.len() >= n
  requires ub.len() >= n
  requires out_x.len() >= n
  requires out_y.len() >= m
  requires out_obj.len() >= 1usize
  requires stats.len() >= 5usize
  requires orig_kind.len() >= n
  requires orig_c1.len() >= n
  requires orig_c2.len() >= n
  requires orig_fix.len() >= n
  requires rhs.len() >= m
  requires dec_cost.len() >= 2usize * n + 2usize * m + 1usize
  requires has_cap.len() >= 2usize * n + 2usize * m + 1usize
  requires cap.len() >= 2usize * n + 2usize * m + 1usize
  requires is_art.len() >= 2usize * n + 2usize * m + 1usize
  requires col_state.len() >= 2usize * n + 2usize * m + 1usize
  requires u_val.len() >= 2usize * n + 2usize * m + 1usize
  requires row_sign.len() >= m
  requires basis.len() >= m
  requires init_col.len() >= m
  requires row_dead.len() >= m
  requires x_b.len() >= m
  requires slack_col.len() >= m
  requires slack_sign.len() >= m
  requires art_col.len() >= m
  requires tab.len() >= m * (2usize * n + 2usize * m + 1usize)
  requires cost_vec.len() >= 2usize * n + 2usize * m + 1usize
  requires rc.len() >= 2usize * n + 2usize * m + 1usize
  requires piv_row.len() >= 2usize * n + 2usize * m + 1usize
  requires errs.len() >= 3usize
{
  stats[0usize] = 0u64
  stats[1usize] = 0u64
  stats[2usize] = 0u64
  stats[3usize] = 0u64
  stats[4usize] = 0u64
  out_obj[0usize] = 0.0f64
  for j in 0usize..n { out_x[j] = 0.0f64 }
  for i in 0usize..m { out_y[i] = 0.0f64 }

  for j in 0usize..n {
    if has_lb[j] == 1u8 && has_ub[j] == 1u8 && lb[j] > ub[j] + EPS_FEAS {
      return STATUS_INFEASIBLE
    }
  }

  let sign_sense: f64 = if sense == SENSE_MAX { -1.0f64 } else { 1.0f64 }
  for i in 0usize..m { rhs[i] = b_vec[i] }

  let max_nc: usize = 2usize * n + 2usize * m + 1usize
  let mut n_dec: usize = 0usize
  for j in 0usize..n {
    if n_dec + 2usize > max_nc { return ERR_CAPACITY }
    let cm: f64 = sign_sense * c_vec[j]
    let hl: bool = has_lb[j] == 1u8
    let hu: bool = has_ub[j] == 1u8
    if hl && hu && abs_f64(ub[j] - lb[j]) <= 1.0e-12f64 {
      let vf: f64 = 0.5f64 * (lb[j] + ub[j])
      orig_kind[j] = VAR_FIXED
      orig_fix[j] = vf
      orig_c1[j] = NONE_USIZE
      orig_c2[j] = NONE_USIZE
      for i in 0usize..m {
        rhs[i] = rhs[i] - a_mat[i * n + j] * vf
      }
    } else if hl {
      orig_kind[j] = VAR_SHIFT_LO
      orig_c1[j] = n_dec
      orig_c2[j] = NONE_USIZE
      dec_cost[n_dec] = cm
      if hu {
        has_cap[n_dec] = 1u8
        cap[n_dec] = max_f64(0.0f64, ub[j] - lb[j])
      } else {
        has_cap[n_dec] = 0u8
        cap[n_dec] = 0.0f64
      }
      is_art[n_dec] = 0u8
      col_state[n_dec] = STATE_LO
      if abs_f64(lb[j]) > 0.0f64 {
        for i in 0usize..m {
          rhs[i] = rhs[i] - a_mat[i * n + j] * lb[j]
        }
      }
      n_dec = n_dec + 1usize
    } else if hu {
      orig_kind[j] = VAR_SHIFT_UP
      orig_c1[j] = n_dec
      orig_c2[j] = NONE_USIZE
      dec_cost[n_dec] = 0.0f64 - cm
      has_cap[n_dec] = 0u8
      cap[n_dec] = 0.0f64
      is_art[n_dec] = 0u8
      col_state[n_dec] = STATE_LO
      if abs_f64(ub[j]) > 0.0f64 {
        for i in 0usize..m {
          rhs[i] = rhs[i] - a_mat[i * n + j] * ub[j]
        }
      }
      n_dec = n_dec + 1usize
    } else {
      orig_kind[j] = VAR_FREE
      orig_c1[j] = n_dec
      orig_c2[j] = n_dec + 1usize
      dec_cost[n_dec] = cm
      has_cap[n_dec] = 0u8; cap[n_dec] = 0.0f64; is_art[n_dec] = 0u8; col_state[n_dec] = STATE_LO
      dec_cost[n_dec + 1usize] = 0.0f64 - cm
      has_cap[n_dec + 1usize] = 0u8; cap[n_dec + 1usize] = 0.0f64; is_art[n_dec + 1usize] = 0u8; col_state[n_dec + 1usize] = STATE_LO
      n_dec = n_dec + 2usize
    }
  }

  if m == 0usize {
    for k in 0usize..n_dec {
      if dec_cost[k] < (0.0f64 - EPS_RC) {
        if has_cap[k] == 0u8 { return STATUS_UNBOUNDED }
        u_val[k] = cap[k]
      } else {
        u_val[k] = 0.0f64
      }
    }
    let mut pobj: f64 = obj_offset
    for j in 0usize..n {
      if orig_kind[j] == VAR_FIXED { out_x[j] = orig_fix[j] }
      else if orig_kind[j] == VAR_SHIFT_LO { out_x[j] = lb[j] + u_val[orig_c1[j]] }
      else if orig_kind[j] == VAR_SHIFT_UP { out_x[j] = ub[j] - u_val[orig_c1[j]] }
      else { out_x[j] = u_val[orig_c1[j]] - u_val[orig_c2[j]] }
      pobj = pobj + c_vec[j] * out_x[j]
    }
    out_obj[0usize] = pobj
    if do_kkt {
      let krc: i32 = verify_kkt(sense, m, n, a_mat, b_vec, row_type, c_vec, obj_offset, has_lb, lb, has_ub, ub, out_x, out_y, errs)
      if krc != OK { return krc }
      stats[4usize] = 1u64
    }
    return STATUS_OPTIMAL
  }

  let mut col_cur: usize = n_dec
  let mut n_art: usize = 0usize

  for i in 0usize..m {
    if col_cur + 2usize > max_nc { return ERR_CAPACITY }
    row_dead[i] = 0u8
    slack_col[i] = NONE_USIZE
    slack_sign[i] = 0.0f64
    art_col[i] = NONE_USIZE
    let rt: u8 = row_type[i]
    if rt == ROW_L {
      if rhs[i] >= -1.0e-12f64 {
        row_sign[i] = 1.0f64
        x_b[i] = if rhs[i] > 0.0f64 { rhs[i] } else { 0.0f64 }
        slack_col[i] = col_cur
        slack_sign[i] = 1.0f64
        has_cap[col_cur] = 0u8; cap[col_cur] = 0.0f64; is_art[col_cur] = 0u8; col_state[col_cur] = STATE_BASIC
        basis[i] = col_cur
        init_col[i] = col_cur
        col_cur = col_cur + 1usize
      } else {
        row_sign[i] = -1.0f64
        x_b[i] = 0.0f64 - rhs[i]
        slack_col[i] = col_cur
        slack_sign[i] = -1.0f64
        has_cap[col_cur] = 0u8; cap[col_cur] = 0.0f64; is_art[col_cur] = 0u8; col_state[col_cur] = STATE_LO
        col_cur = col_cur + 1usize
        art_col[i] = col_cur
        has_cap[col_cur] = 0u8; cap[col_cur] = 0.0f64; is_art[col_cur] = 1u8; col_state[col_cur] = STATE_BASIC
        basis[i] = col_cur
        init_col[i] = col_cur
        col_cur = col_cur + 1usize
        n_art = n_art + 1usize
      }
    } else if rt == ROW_G {
      if rhs[i] <= 1.0e-12f64 {
        row_sign[i] = -1.0f64
        x_b[i] = if rhs[i] < 0.0f64 { 0.0f64 - rhs[i] } else { 0.0f64 }
        slack_col[i] = col_cur
        slack_sign[i] = 1.0f64
        has_cap[col_cur] = 0u8; cap[col_cur] = 0.0f64; is_art[col_cur] = 0u8; col_state[col_cur] = STATE_BASIC
        basis[i] = col_cur
        init_col[i] = col_cur
        col_cur = col_cur + 1usize
      } else {
        row_sign[i] = 1.0f64
        x_b[i] = rhs[i]
        slack_col[i] = col_cur
        slack_sign[i] = -1.0f64
        has_cap[col_cur] = 0u8; cap[col_cur] = 0.0f64; is_art[col_cur] = 0u8; col_state[col_cur] = STATE_LO
        col_cur = col_cur + 1usize
        art_col[i] = col_cur
        has_cap[col_cur] = 0u8; cap[col_cur] = 0.0f64; is_art[col_cur] = 1u8; col_state[col_cur] = STATE_BASIC
        basis[i] = col_cur
        init_col[i] = col_cur
        col_cur = col_cur + 1usize
        n_art = n_art + 1usize
      }
    } else {
      if rhs[i] >= 0.0f64 {
        row_sign[i] = 1.0f64
        x_b[i] = rhs[i]
      } else {
        row_sign[i] = -1.0f64
        x_b[i] = 0.0f64 - rhs[i]
      }
      art_col[i] = col_cur
      has_cap[col_cur] = 0u8; cap[col_cur] = 0.0f64; is_art[col_cur] = 1u8; col_state[col_cur] = STATE_BASIC
      basis[i] = col_cur
      init_col[i] = col_cur
      col_cur = col_cur + 1usize
      n_art = n_art + 1usize
    }
  }

  let ncols: usize = col_cur
  if ncols > 2usize * n + 2usize * m + 1usize || m * ncols > tab.len() { return ERR_CAPACITY }
  for idx in 0usize..(m * ncols) { tab[idx] = 0.0f64 }
  for i in 0usize..m {
    let r_off: usize = i * ncols
    let rs: f64 = row_sign[i]
    for j in 0usize..n {
      let a_ij: f64 = a_mat[i * n + j]
      if a_ij == 0.0f64 { continue }
      let k: u8 = orig_kind[j]
      if k == VAR_SHIFT_LO {
        tab[r_off + orig_c1[j]] = rs * a_ij
      } else if k == VAR_SHIFT_UP {
        tab[r_off + orig_c1[j]] = (0.0f64 - rs) * a_ij
      } else if k == VAR_FREE {
        tab[r_off + orig_c1[j]] = rs * a_ij
        tab[r_off + orig_c2[j]] = (0.0f64 - rs) * a_ij
      }
    }
    if slack_col[i] != NONE_USIZE {
      tab[r_off + slack_col[i]] = slack_sign[i]
    }
    if art_col[i] != NONE_USIZE {
      tab[r_off + art_col[i]] = 1.0f64
    }
  }

  if n_art > 0usize {
    for j in 0usize..ncols {
      cost_vec[j] = if is_art[j] == 1u8 { 1.0f64 } else { 0.0f64 }
    }
    simplex_recompute_rc(m, ncols, tab, basis, row_dead, cost_vec, rc)
    let p1_rc: i32 = simplex_core_loop(
      m, ncols, false, force_bland,
      tab, x_b, basis, row_dead,
      col_state, has_cap, cap, is_art,
      cost_vec, rc, piv_row, stats
    )
    stats[3usize] = stats[0usize]
    if p1_rc != STATUS_OPTIMAL { return p1_rc }

    let mut w_obj: f64 = 0.0f64
    for i in 0usize..m {
      if is_art[basis[i]] == 1u8 {
        w_obj = w_obj + x_b[i]
      }
    }
    if w_obj > EPS_FEAS {
      return STATUS_INFEASIBLE
    }

    for i in 0usize..m {
      if is_art[basis[i]] == 1u8 {
        let r_off: usize = i * ncols
        let mut best_j: usize = NONE_USIZE
        let mut best_mag: f64 = 1.0e-10f64
        for j in 0usize..ncols {
          if is_art[j] == 1u8 || col_state[j] == STATE_BASIC { continue }
          let mag: f64 = abs_f64(tab[r_off + j])
          if mag > best_mag {
            best_mag = mag
            best_j = j
          }
        }
        if best_j != NONE_USIZE {
          if best_j >= ncols { return ERR_ITER_LIMIT }
          let lv: usize = basis[i]
          let new_val: f64 = if col_state[best_j] == STATE_LO { 0.0f64 } else { cap[best_j] }
          x_b[i] = new_val
          col_state[lv] = STATE_LO
          col_state[best_j] = STATE_BASIC
          basis[i] = best_j
          simplex_pivot_row_ops(m, ncols, i, best_j, tab, rc, piv_row)
          stats[0usize] = stats[0usize] + 1u64
        } else {
          row_dead[i] = 1u8
        }
      }
    }
  }

  for j in 0usize..ncols {
    cost_vec[j] = if j < n_dec { dec_cost[j] } else { 0.0f64 }
  }
  simplex_recompute_rc(m, ncols, tab, basis, row_dead, cost_vec, rc)
  let p2_rc: i32 = simplex_core_loop(
    m, ncols, n_art > 0usize, force_bland,
    tab, x_b, basis, row_dead,
    col_state, has_cap, cap, is_art,
    cost_vec, rc, piv_row, stats
  )
  if p2_rc != STATUS_OPTIMAL { return p2_rc }

  for k in 0usize..n_dec {
    if col_state[k] == STATE_UP { u_val[k] = cap[k] } else { u_val[k] = 0.0f64 }
  }
  for i in 0usize..m {
    if row_dead[i] == 1u8 { continue }
    let bv: usize = basis[i]
    if bv < n_dec { u_val[bv] = x_b[i] }
  }

  let mut pobj: f64 = obj_offset
  for j in 0usize..n {
    let k: u8 = orig_kind[j]
    if k == VAR_FIXED { out_x[j] = orig_fix[j] }
    else if k == VAR_SHIFT_LO { out_x[j] = lb[j] + u_val[orig_c1[j]] }
    else if k == VAR_SHIFT_UP { out_x[j] = ub[j] - u_val[orig_c1[j]] }
    else { out_x[j] = u_val[orig_c1[j]] - u_val[orig_c2[j]] }
    pobj = pobj + c_vec[j] * out_x[j]
  }
  out_obj[0usize] = pobj

  for i in 0usize..m {
    let y_min: f64 = (0.0f64 - row_sign[i]) * rc[init_col[i]]
    out_y[i] = sign_sense * y_min
  }

  if do_kkt {
    let krc: i32 = verify_kkt(sense, m, n, a_mat, b_vec, row_type, c_vec, obj_offset, has_lb, lb, has_ub, ub, out_x, out_y, errs)
    if krc != OK { return krc }
    stats[4usize] = 1u64
  }
  return STATUS_OPTIMAL
}

// Standalone LP solver wrapper (allocates workspace once in a local region).
fn solve_lp(
  sense: u8, m: usize, n: usize,
  a_mat: &[f64], b_vec: &[f64], row_type: &[u8],
  c_vec: &[f64], obj_offset: f64,
  has_lb: &[u8], lb: &[f64], has_ub: &[u8], ub: &[f64],
  force_bland: bool, do_kkt: bool,
  out_x: &mut [f64], out_y: &mut [f64], out_obj: &mut [f64], stats: &mut [u64]
) -> i32
  requires a_mat.len() >= m * n
  requires b_vec.len() >= m
  requires row_type.len() >= m
  requires c_vec.len() >= n
  requires has_lb.len() >= n
  requires lb.len() >= n
  requires has_ub.len() >= n
  requires ub.len() >= n
  requires out_x.len() >= n
  requires out_y.len() >= m
  requires out_obj.len() >= 1usize
  requires stats.len() >= 5usize
{
  let max_ncols: usize = 2usize * n + 2usize * m + 1usize
  let m1: usize = if m > 0usize { m } else { 1usize }
  let n1: usize = if n > 0usize { n } else { 1usize }
  region sr {
    let mut orig_kind = alloc<u8>(n1) in sr
    let mut orig_c1 = alloc<usize>(n1) in sr
    let mut orig_c2 = alloc<usize>(n1) in sr
    let mut orig_fix = alloc<f64>(n1) in sr
    let mut rhs = alloc<f64>(m1) in sr
    let mut dec_cost = alloc<f64>(max_ncols) in sr
    let mut has_cap = alloc<u8>(max_ncols) in sr
    let mut cap = alloc<f64>(max_ncols) in sr
    let mut is_art = alloc<u8>(max_ncols) in sr
    let mut col_state = alloc<u8>(max_ncols) in sr
    let mut u_val = alloc<f64>(max_ncols) in sr
    let mut row_sign = alloc<f64>(m1) in sr
    let mut basis = alloc<usize>(m1) in sr
    let mut init_col = alloc<usize>(m1) in sr
    let mut row_dead = alloc<u8>(m1) in sr
    let mut x_b = alloc<f64>(m1) in sr
    let mut slack_col = alloc<usize>(m1) in sr
    let mut slack_sign = alloc<f64>(m1) in sr
    let mut art_col = alloc<usize>(m1) in sr
    let mut tab = alloc<f64>(m1 * max_ncols) in sr
    let mut cost_vec = alloc<f64>(max_ncols) in sr
    let mut rc = alloc<f64>(max_ncols) in sr
    let mut piv_row = alloc<f64>(max_ncols) in sr
    let mut errs = alloc<f64>(3usize) in sr
    if orig_kind.len() < n || orig_c1.len() < n || orig_c2.len() < n || orig_fix.len() < n ||
       rhs.len() < m || dec_cost.len() < 2usize * n + 2usize * m + 1usize ||
       has_cap.len() < 2usize * n + 2usize * m + 1usize || cap.len() < 2usize * n + 2usize * m + 1usize ||
       is_art.len() < 2usize * n + 2usize * m + 1usize || col_state.len() < 2usize * n + 2usize * m + 1usize ||
       u_val.len() < 2usize * n + 2usize * m + 1usize || row_sign.len() < m || basis.len() < m ||
       init_col.len() < m || row_dead.len() < m || x_b.len() < m || slack_col.len() < m ||
       slack_sign.len() < m || art_col.len() < m || tab.len() < m * (2usize * n + 2usize * m + 1usize) ||
       cost_vec.len() < 2usize * n + 2usize * m + 1usize || rc.len() < 2usize * n + 2usize * m + 1usize ||
       piv_row.len() < 2usize * n + 2usize * m + 1usize || errs.len() < 3usize {
      return ERR_CAPACITY
    }
    return solve_lp_ws(
      sense, m, n, a_mat, b_vec, row_type, c_vec, obj_offset,
      has_lb, lb, has_ub, ub, force_bland, do_kkt,
      out_x, out_y, out_obj, stats,
      orig_kind, orig_c1, orig_c2, orig_fix,
      rhs, dec_cost, has_cap, cap, is_art, col_state, u_val,
      row_sign, basis, init_col, row_dead, x_b, slack_col, slack_sign, art_col,
      tab, cost_vec, rc, piv_row, errs
    )
  }
}

// ============================================================================
// 6. Branch-and-Bound MILP Solver (Best-Bound Min-Heap, Most-Fractional Rule)
// ============================================================================

fn heap_less(
  a_idx: usize, b_idx: usize,
  node_lb: &[f64]
) -> bool {
  let la: f64 = node_lb[a_idx]
  let lb_v: f64 = node_lb[b_idx]
  if la < lb_v - 1.0e-12f64 { return true }
  if lb_v < la - 1.0e-12f64 { return false }
  return a_idx < b_idx
}

fn heap_push(
  heap: &mut [usize], hlen: &mut [usize], nid: usize,
  node_lb: &[f64]
) -> ()
  requires hlen.len() >= 1usize
{
  let mut i: usize = hlen[0usize]
  heap[i] = nid
  hlen[0usize] = i + 1usize
  while i > 0usize {
    let p: usize = (i - 1usize) / 2usize
    if heap_less(heap[i], heap[p], node_lb) {
      let tmp: usize = heap[i]
      heap[i] = heap[p]
      heap[p] = tmp
      i = p
    } else {
      break
    }
  }
}

fn heap_pop(
  heap: &mut [usize], hlen: &mut [usize],
  node_lb: &[f64]
) -> usize
  requires hlen.len() >= 1usize
{
  let top: usize = heap[0usize]
  let n: usize = hlen[0usize] - 1usize
  hlen[0usize] = n
  if n > 0usize {
    heap[0usize] = heap[n]
    let mut i: usize = 0usize
    while true {
      let l: usize = 2usize * i + 1usize
      let r: usize = l + 1usize
      let mut best: usize = i
      if l < n && heap_less(heap[l], heap[best], node_lb) { best = l }
      if r < n && heap_less(heap[r], heap[best], node_lb) { best = r }
      if best != i {
        let tmp: usize = heap[i]
        heap[i] = heap[best]
        heap[best] = tmp
        i = best
      } else {
        break
      }
    }
  }
  return top
}

// Branch-and-Bound exact MILP solver.
// Solves in MIN orientation internally; verifies KKT on every optimal LP node
// and verifies primal + integrality feasibility on every integer incumbent.
// milp_stats: [0]=lp_nodes, [1]=total_pivots, [2]=kkt_verified_nodes, [3]=pruned_bound, [4]=pruned_infeas
fn solve_milp(
  sense: u8, m: usize, n: usize,
  a_mat: &[f64], b_vec: &[f64], row_type: &[u8],
  c_vec: &[f64], obj_offset: f64,
  has_lb: &[u8], lb: &[f64], has_ub: &[u8], ub: &[f64], is_int: &[u8],
  force_bland: bool, max_nodes: usize,
  out_x: &mut [f64], out_obj: &mut [f64], milp_stats: &mut [u64]
) -> i32
  requires a_mat.len() >= m * n
  requires b_vec.len() >= m
  requires row_type.len() >= m
  requires c_vec.len() >= n
  requires has_lb.len() >= n
  requires lb.len() >= n
  requires has_ub.len() >= n
  requires ub.len() >= n
  requires is_int.len() >= n
  requires out_x.len() >= n
  requires out_obj.len() >= 1usize
  requires milp_stats.len() >= 5usize
{
  for k in 0usize..5usize { milp_stats[k] = 0u64 }
  out_obj[0usize] = 0.0f64
  for j in 0usize..n { out_x[j] = 0.0f64 }

  let sign_sense: f64 = if sense == SENSE_MAX { -1.0f64 } else { 1.0f64 }
  let cap_nodes: usize = max_nodes * 2usize + 4usize

  region br {
    // Compact parent-chain node arena (zero O(n) copy on push!)
    let mut n_parent = alloc<i32>(cap_nodes) in br
    let mut n_var = alloc<u32>(cap_nodes) in br
    let mut n_dir = alloc<u8>(cap_nodes) in br
    let mut n_val = alloc<f64>(cap_nodes) in br
    let mut n_lb = alloc<f64>(cap_nodes) in br
    let mut heap = alloc<usize>(cap_nodes) in br
    let mut hlen = alloc<usize>(1usize) in br

    let mut cur_hl = alloc<u8>(if n > 0usize { n } else { 1usize }) in br
    let mut cur_lb = alloc<f64>(if n > 0usize { n } else { 1usize }) in br
    let mut cur_hu = alloc<u8>(if n > 0usize { n } else { 1usize }) in br
    let mut cur_ub = alloc<f64>(if n > 0usize { n } else { 1usize }) in br
    let mut node_x = alloc<f64>(if n > 0usize { n } else { 1usize }) in br
    let mut node_y = alloc<f64>(if m > 0usize { m } else { 1usize }) in br
    let mut node_obj = alloc<f64>(1usize) in br
    let mut lp_st = alloc<u64>(5usize) in br
    let mut cand_x = alloc<f64>(if n > 0usize { n } else { 1usize }) in br
    let mut c_min = alloc<f64>(if n > 0usize { n } else { 1usize }) in br
    for j in 0usize..n { c_min[j] = sign_sense * c_vec[j] }

    // Pre-allocated LP workspace reused across all B&B nodes (zero per-node alloc!)
    let ws_ncols: usize = 2usize * n + 2usize * m + 1usize
    let ws_m1: usize = if m > 0usize { m } else { 1usize }
    let ws_n1: usize = if n > 0usize { n } else { 1usize }
    let mut ws_okind = alloc<u8>(ws_n1) in br
    let mut ws_oc1 = alloc<usize>(ws_n1) in br
    let mut ws_oc2 = alloc<usize>(ws_n1) in br
    let mut ws_ofix = alloc<f64>(ws_n1) in br
    let mut ws_rhs = alloc<f64>(ws_m1) in br
    let mut ws_dcost = alloc<f64>(ws_ncols) in br
    let mut ws_hcap = alloc<u8>(ws_ncols) in br
    let mut ws_cap = alloc<f64>(ws_ncols) in br
    let mut ws_iart = alloc<u8>(ws_ncols) in br
    let mut ws_cst = alloc<u8>(ws_ncols) in br
    let mut ws_uval = alloc<f64>(ws_ncols) in br
    let mut ws_rsgn = alloc<f64>(ws_m1) in br
    let mut ws_bas = alloc<usize>(ws_m1) in br
    let mut ws_icol = alloc<usize>(ws_m1) in br
    let mut ws_rdead = alloc<u8>(ws_m1) in br
    let mut ws_xb = alloc<f64>(ws_m1) in br
    let mut ws_scol = alloc<usize>(ws_m1) in br
    let mut ws_ssgn = alloc<f64>(ws_m1) in br
    let mut ws_acol = alloc<usize>(ws_m1) in br
    let mut ws_tab = alloc<f64>(ws_m1 * ws_ncols) in br
    let mut ws_cvec = alloc<f64>(ws_ncols) in br
    let mut ws_rc = alloc<f64>(ws_ncols) in br
    let mut ws_prow = alloc<f64>(ws_ncols) in br
    let mut ws_errs = alloc<f64>(3usize) in br
    if hlen.len() < 1usize || c_min.len() < n || cur_hl.len() < n || cur_lb.len() < n ||
       cur_hu.len() < n || cur_ub.len() < n || node_x.len() < n || node_y.len() < m ||
       node_obj.len() < 1usize || lp_st.len() < 5usize || cand_x.len() < n ||
       ws_okind.len() < n || ws_oc1.len() < n || ws_oc2.len() < n || ws_ofix.len() < n ||
       ws_rhs.len() < m || ws_dcost.len() < 2usize * n + 2usize * m + 1usize ||
       ws_hcap.len() < 2usize * n + 2usize * m + 1usize || ws_cap.len() < 2usize * n + 2usize * m + 1usize ||
       ws_iart.len() < 2usize * n + 2usize * m + 1usize || ws_cst.len() < 2usize * n + 2usize * m + 1usize ||
       ws_uval.len() < 2usize * n + 2usize * m + 1usize || ws_rsgn.len() < m || ws_bas.len() < m ||
       ws_icol.len() < m || ws_rdead.len() < m || ws_xb.len() < m || ws_scol.len() < m ||
       ws_ssgn.len() < m || ws_acol.len() < m || ws_tab.len() < m * (2usize * n + 2usize * m + 1usize) ||
       ws_cvec.len() < 2usize * n + 2usize * m + 1usize || ws_rc.len() < 2usize * n + 2usize * m + 1usize ||
       ws_prow.len() < 2usize * n + 2usize * m + 1usize || ws_errs.len() < 3usize ||
       heap.len() < cap_nodes || n_parent.len() < cap_nodes || n_var.len() < cap_nodes ||
       n_dir.len() < cap_nodes || n_val.len() < cap_nodes || n_lb.len() < cap_nodes {
      return ERR_CAPACITY
    }

    // Push root node 0
    n_parent[0usize] = -1i32
    n_var[0usize] = 0u32
    n_dir[0usize] = 0u8
    n_val[0usize] = 0.0f64
    n_lb[0usize] = -1.0e290f64
    let mut next_nid: usize = 1usize
    hlen[0usize] = 0usize
    if hlen[0usize] >= cap_nodes { return ERR_NODE_LIMIT }
    heap_push(heap, hlen, 0usize, n_lb)

    let mut has_best: bool = false
    let mut best_min_obj: f64 = 1.0e290f64
    let mut nodes_solved: usize = 0usize

    while hlen[0usize] > 0usize {
      if hlen[0usize] > cap_nodes { return ERR_NODE_LIMIT }
      let nid: usize = heap_pop(heap, hlen, n_lb)
      if has_best && n_lb[nid] >= best_min_obj - 1.0e-7f64 {
        milp_stats[3usize] = milp_stats[3usize] + 1u64
        continue
      }
      if nodes_solved >= max_nodes {
        return ERR_NODE_LIMIT
      }

      // Materialize variable bounds by walking parent chain
      for j in 0usize..n {
        cur_hl[j] = has_lb[j]
        cur_lb[j] = lb[j]
        cur_hu[j] = has_ub[j]
        cur_ub[j] = ub[j]
      }
      let mut walk: i32 = nid as i32
      while walk > 0i32 {
        let wi: usize = walk as usize
        let v: usize = n_var[wi] as usize
        let bv: f64 = n_val[wi]
        if n_dir[wi] == 0u8 {
          // ub <= bv
          if cur_hu[v] == 0u8 || bv < cur_ub[v] {
            cur_hu[v] = 1u8
            cur_ub[v] = bv
          }
        } else {
          // lb >= bv
          if cur_hl[v] == 0u8 || bv > cur_lb[v] {
            cur_hl[v] = 1u8
            cur_lb[v] = bv
          }
        }
        walk = n_parent[wi]
      }

      // Solve LP relaxation in MIN sense (verifying KKT certificate, zero per-node alloc!)
      let lrc: i32 = solve_lp_ws(
        SENSE_MIN, m, n, a_mat, b_vec, row_type,
        c_min, sign_sense * obj_offset,
        cur_hl, cur_lb, cur_hu, cur_ub,
        force_bland, true,
        node_x, node_y, node_obj, lp_st,
        ws_okind, ws_oc1, ws_oc2, ws_ofix,
        ws_rhs, ws_dcost, ws_hcap, ws_cap, ws_iart, ws_cst, ws_uval,
        ws_rsgn, ws_bas, ws_icol, ws_rdead, ws_xb, ws_scol, ws_ssgn, ws_acol,
        ws_tab, ws_cvec, ws_rc, ws_prow, ws_errs
      )
      nodes_solved = nodes_solved + 1usize
      milp_stats[0usize] = nodes_solved as u64
      milp_stats[1usize] = milp_stats[1usize] + lp_st[0usize]

      if lrc == STATUS_INFEASIBLE {
        milp_stats[4usize] = milp_stats[4usize] + 1u64
        continue
      }
      if lrc == STATUS_UNBOUNDED {
        if nid == 0usize { return STATUS_UNBOUNDED }
        continue
      }
      if lrc != STATUS_OPTIMAL {
        return lrc
      }
      milp_stats[2usize] = milp_stats[2usize] + lp_st[4usize]

      let rel_obj: f64 = node_obj[0usize]
      if has_best && rel_obj >= best_min_obj - 1.0e-7f64 {
        milp_stats[3usize] = milp_stats[3usize] + 1u64
        continue
      }

      // Choose most-fractional integer variable (closest to 0.5)
      let mut branch_j: usize = NONE_USIZE
      let mut best_frac: f64 = EPS_INT
      for j in 0usize..n {
        if is_int[j] == 0u8 { continue }
        let xv: f64 = node_x[j]
        let fl: f64 = floor_f64(xv)
        let f1: f64 = xv - fl
        let f2: f64 = 1.0f64 - f1
        let dist: f64 = min_f64(f1, f2)
        if dist > best_frac + 1.0e-12f64 {
          best_frac = dist
          branch_j = j
        }
      }

      if branch_j == NONE_USIZE {
        // Integer feasible solution! Round integers and independently verify.
        let mut iobj: f64 = sign_sense * obj_offset
        for j in 0usize..n {
          let xv: f64 = if is_int[j] == 1u8 { round_f64(node_x[j]) } else { node_x[j] }
          cand_x[j] = xv
          iobj = iobj + c_min[j] * xv
        }
        let vrc: i32 = verify_milp_solution(m, n, a_mat, b_vec, row_type, has_lb, lb, has_ub, ub, is_int, cand_x)
        if vrc == OK {
          if !has_best || iobj < best_min_obj - 1.0e-9f64 {
            has_best = true
            best_min_obj = iobj
            for j in 0usize..n { out_x[j] = cand_x[j] }
          }
        }
        continue
      }

      // Branch on branch_j: left (x_j <= floor), right (x_j >= ceil)
      let fl_v: f64 = floor_f64(node_x[branch_j])
      let cl_v: f64 = fl_v + 1.0f64

      if next_nid + 2usize > cap_nodes { return ERR_NODE_LIMIT }

      // Left child: ub <= fl_v
      let l_ok: bool = (cur_hl[branch_j] == 0u8) || (cur_lb[branch_j] <= fl_v + 1.0e-9f64)
      if l_ok {
        if hlen[0usize] >= cap_nodes { return ERR_NODE_LIMIT }
        let lid: usize = next_nid
        next_nid = next_nid + 1usize
        n_parent[lid] = nid as i32
        n_var[lid] = branch_j as u32
        n_dir[lid] = 0u8
        n_val[lid] = fl_v
        n_lb[lid] = rel_obj
        heap_push(heap, hlen, lid, n_lb)
      }

      // Right child: lb >= cl_v
      let r_ok: bool = (cur_hu[branch_j] == 0u8) || (cur_ub[branch_j] >= cl_v - 1.0e-9f64)
      if r_ok {
        if hlen[0usize] >= cap_nodes { return ERR_NODE_LIMIT }
        let rid: usize = next_nid
        next_nid = next_nid + 1usize
        n_parent[rid] = nid as i32
        n_var[rid] = branch_j as u32
        n_dir[rid] = 1u8
        n_val[rid] = cl_v
        n_lb[rid] = rel_obj
        heap_push(heap, hlen, rid, n_lb)
      }
    }

    if !has_best {
      return STATUS_INFEASIBLE
    }
    let final_vrc: i32 = verify_milp_solution(m, n, a_mat, b_vec, row_type, has_lb, lb, has_ub, ub, is_int, out_x)
    if final_vrc != OK { return final_vrc }
    out_obj[0usize] = sign_sense * best_min_obj
    return STATUS_OPTIMAL
  }
}

// ============================================================================
// 7. Deterministic LP & MILP Problem Generators (Identical across 3 Engines)
// ============================================================================

fn zero_problem(
  m: usize, n: usize,
  a_mat: &mut [f64], b_vec: &mut [f64], row_type: &mut [u8],
  c_vec: &mut [f64], has_lb: &mut [u8], lb: &mut [f64],
  has_ub: &mut [u8], ub: &mut [f64], is_int: &mut [u8]
) -> () {
  for idx in 0usize..(m * n) { a_mat[idx] = 0.0f64 }
  for i in 0usize..m { b_vec[i] = 0.0f64; row_type[i] = ROW_L }
  for j in 0usize..n {
    c_vec[j] = 0.0f64
    has_lb[j] = 1u8; lb[j] = 0.0f64
    has_ub[j] = 0u8; ub[j] = 0.0f64
    is_int[j] = 0u8
  }
}

fn fill_default_names(
  m: usize, n: usize,
  row_names: &mut [u8], row_nlens: &mut [u8],
  col_names: &mut [u8], col_nlens: &mut [u8]
) -> () {
  for i in 0usize..m { store_name_prefix_idx(row_names, row_nlens, i, "R", i + 1usize) }
  for j in 0usize..n { store_name_prefix_idx(col_names, col_nlens, j, "X", j + 1usize) }
}

// Classic Beale (1955) cycling LP (plus optional scale/perturbation variant).
// Exact MIN optimum = -1.25 * scale at (1, 0, 1, 0).
fn gen_beale(
  variant: u64,
  out_meta: &mut [usize],
  a_mat: &mut [f64], b_vec: &mut [f64], row_type: &mut [u8],
  c_vec: &mut [f64], has_lb: &mut [u8], lb: &mut [f64],
  has_ub: &mut [u8], ub: &mut [f64], is_int: &mut [u8]
) -> ()
  requires out_meta.len() >= 4usize
  requires a_mat.len() >= 12usize
  requires b_vec.len() >= 3usize
  requires row_type.len() >= 3usize
  requires c_vec.len() >= 4usize
  requires has_lb.len() >= 4usize
  requires lb.len() >= 4usize
  requires has_ub.len() >= 4usize
  requires ub.len() >= 4usize
  requires is_int.len() >= 4usize
{
  let m: usize = 3usize
  let n: usize = 4usize
  zero_problem(m, n, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)
  let sc: f64 = 1.0f64 + ((variant % 7u64) as f64) * 0.25f64
  c_vec[0usize] = -0.75f64 * sc
  c_vec[1usize] = 20.0f64 * sc
  c_vec[2usize] = -0.5f64 * sc
  c_vec[3usize] = 6.0f64 * sc

  a_mat[0usize * n + 0usize] = 0.25f64; a_mat[0usize * n + 1usize] = -8.0f64
  a_mat[0usize * n + 2usize] = -1.0f64; a_mat[0usize * n + 3usize] = 9.0f64
  b_vec[0usize] = 0.0f64; row_type[0usize] = ROW_L

  a_mat[1usize * n + 0usize] = 0.5f64; a_mat[1usize * n + 1usize] = -12.0f64
  a_mat[1usize * n + 2usize] = -0.5f64; a_mat[1usize * n + 3usize] = 3.0f64
  b_vec[1usize] = 0.0f64; row_type[1usize] = ROW_L

  a_mat[2usize * n + 2usize] = 1.0f64
  b_vec[2usize] = 1.0f64; row_type[2usize] = ROW_L

  out_meta[0usize] = m
  out_meta[1usize] = n
  out_meta[2usize] = SENSE_MIN as usize
  out_meta[3usize] = 0usize
}

// Refinery Blending LP (MAX profit with resource caps L, quality specs G, volume balance E, upper bounds).
fn gen_blending(
  seed: u64, n_crudes: usize, n_specs: usize,
  out_meta: &mut [usize],
  a_mat: &mut [f64], b_vec: &mut [f64], row_type: &mut [u8],
  c_vec: &mut [f64], has_lb: &mut [u8], lb: &mut [f64],
  has_ub: &mut [u8], ub: &mut [f64], is_int: &mut [u8]
) -> ()
  requires out_meta.len() >= 4usize
  requires a_mat.len() >= (2usize * n_specs + 2usize) * (n_crudes + 2usize)
  requires b_vec.len() >= 2usize * n_specs + 2usize
  requires row_type.len() >= 2usize * n_specs + 2usize
  requires c_vec.len() >= n_crudes + 2usize
  requires has_lb.len() >= n_crudes + 2usize
  requires lb.len() >= n_crudes + 2usize
  requires has_ub.len() >= n_crudes + 2usize
  requires ub.len() >= n_crudes + 2usize
  requires is_int.len() >= n_crudes + 2usize
{
  region gr {
    let mut rng = alloc<u64>(1usize) in gr
    rng[0usize] = seed ^ 0xB1E4D001u64
    // n = n_crudes + 2 (two product output variables)
    // m = n_specs (L upper spec) + n_specs (G lower spec) + 2 (L capacity + E balance)
    let n: usize = n_crudes + 2usize
    let m: usize = 2usize * n_specs + 2usize
    zero_problem(m, n, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)

    // Construct a guaranteed-feasible interior target blend x_ref
    let mut x_ref = alloc<f64>(n) in gr
    let mut tot_vol: f64 = 0.0f64
    for j in 0usize..n_crudes {
      let rv: f64 = 2.0f64 + ((sm64_next(rng) % 6u64) as f64)
      x_ref[j] = rv
      tot_vol = tot_vol + rv
      c_vec[j] = 0.0f64 - (8.0f64 + ((sm64_next(rng) % 25u64) as f64))
      has_ub[j] = 1u8
      ub[j] = rv * 2.2f64 + 4.0f64
    }
    x_ref[n_crudes] = tot_vol * 0.55f64
    x_ref[n_crudes + 1usize] = tot_vol * 0.45f64
    c_vec[n_crudes] = 36.0f64 + ((sm64_next(rng) % 12u64) as f64)
    c_vec[n_crudes + 1usize] = 30.0f64 + ((sm64_next(rng) % 12u64) as f64)
    has_ub[n_crudes] = 1u8; ub[n_crudes] = tot_vol * 1.4f64
    has_ub[n_crudes + 1usize] = 1u8; ub[n_crudes + 1usize] = tot_vol * 1.4f64

    // Spec constraints (first n_specs: L, next n_specs: G)
    for s in 0usize..n_specs {
      let mut sum_v: f64 = 0.0f64
      for j in 0usize..n_crudes {
        let q: f64 = 1.0f64 + ((sm64_next(rng) % 19u64) as f64) * 0.5f64
        a_mat[s * n + j] = q
        a_mat[(n_specs + s) * n + j] = q
        sum_v = sum_v + q * x_ref[j]
      }
      let avg_q: f64 = sum_v / tot_vol
      // Upper quality bound: sum q_j x_j - (avg_q + 1.2) * (y1 + y2) <= 0
      a_mat[s * n + n_crudes] = 0.0f64 - (avg_q + 1.2f64)
      a_mat[s * n + n_crudes + 1usize] = 0.0f64 - (avg_q + 1.2f64)
      b_vec[s] = 0.0f64
      row_type[s] = ROW_L
      // Lower quality bound: sum q_j x_j - (avg_q - 1.2) * (y1 + y2) >= 0
      a_mat[(n_specs + s) * n + n_crudes] = 0.0f64 - (avg_q - 1.2f64)
      a_mat[(n_specs + s) * n + n_crudes + 1usize] = 0.0f64 - (avg_q - 1.2f64)
      b_vec[n_specs + s] = 0.0f64
      row_type[n_specs + s] = ROW_G
    }

    // Total refinery throughput cap (L)
    let r_cap: usize = 2usize * n_specs
    for j in 0usize..n_crudes { a_mat[r_cap * n + j] = 1.0f64 }
    b_vec[r_cap] = tot_vol * 1.25f64
    row_type[r_cap] = ROW_L

    // Exact material balance (E): sum x_j - y1 - y2 == 0
    let r_bal: usize = 2usize * n_specs + 1usize
    for j in 0usize..n_crudes { a_mat[r_bal * n + j] = 1.0f64 }
    a_mat[r_bal * n + n_crudes] = -1.0f64
    a_mat[r_bal * n + n_crudes + 1usize] = -1.0f64
    b_vec[r_bal] = 0.0f64
    row_type[r_bal] = ROW_E

    out_meta[0usize] = m
    out_meta[1usize] = n
    out_meta[2usize] = SENSE_MAX as usize
    out_meta[3usize] = 0usize
  }
}

// Diet / Nutrition LP (MIN cost s.t. G min-nutrients + L max-limits, bounded servings).
fn gen_diet(
  seed: u64, n_nutrients: usize, n_foods: usize,
  out_meta: &mut [usize],
  a_mat: &mut [f64], b_vec: &mut [f64], row_type: &mut [u8],
  c_vec: &mut [f64], has_lb: &mut [u8], lb: &mut [f64],
  has_ub: &mut [u8], ub: &mut [f64], is_int: &mut [u8]
) -> ()
  requires out_meta.len() >= 4usize
  requires a_mat.len() >= (n_nutrients + 4usize) * n_foods
  requires b_vec.len() >= n_nutrients + 4usize
  requires row_type.len() >= n_nutrients + 4usize
  requires c_vec.len() >= n_foods
  requires has_lb.len() >= n_foods
  requires lb.len() >= n_foods
  requires has_ub.len() >= n_foods
  requires ub.len() >= n_foods
  requires is_int.len() >= n_foods
{
  region gr {
    let mut rng = alloc<u64>(1usize) in gr
    rng[0usize] = seed ^ 0xD1E70002u64
    let m: usize = n_nutrients + 4usize
    let n: usize = n_foods
    zero_problem(m, n, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)

    let mut x_ref = alloc<f64>(n) in gr
    for j in 0usize..n {
      c_vec[j] = 1.5f64 + ((sm64_next(rng) % 40u64) as f64) * 0.25f64
      x_ref[j] = 0.5f64 + ((sm64_next(rng) % 5u64) as f64) * 0.5f64
      has_ub[j] = 1u8
      ub[j] = 6.0f64 + ((sm64_next(rng) % 6u64) as f64)
    }

    for i in 0usize..n_nutrients {
      let mut tot: f64 = 0.0f64
      for j in 0usize..n {
        let r: u64 = sm64_next(rng) % 10u64
        let v: f64 = if r < 3u64 { 0.0f64 } else { 1.0f64 + ((sm64_next(rng) % 15u64) as f64) }
        a_mat[i * n + j] = v
        tot = tot + v * x_ref[j]
      }
      b_vec[i] = tot * 0.75f64
      row_type[i] = ROW_G
    }
    for k in 0usize..4usize {
      let i: usize = n_nutrients + k
      let mut tot: f64 = 0.0f64
      for j in 0usize..n {
        let v: f64 = 1.0f64 + ((sm64_next(rng) % 12u64) as f64)
        a_mat[i * n + j] = v
        tot = tot + v * x_ref[j]
      }
      b_vec[i] = tot * 1.35f64
      row_type[i] = ROW_L
    }

    out_meta[0usize] = m
    out_meta[1usize] = n
    out_meta[2usize] = SENSE_MIN as usize
    out_meta[3usize] = 0usize
  }
}

// Transportation LP (MIN shipping cost from n_sup warehouses to n_dem stores).
fn gen_transport(
  seed: u64, n_sup: usize, n_dem: usize,
  out_meta: &mut [usize],
  a_mat: &mut [f64], b_vec: &mut [f64], row_type: &mut [u8],
  c_vec: &mut [f64], has_lb: &mut [u8], lb: &mut [f64],
  has_ub: &mut [u8], ub: &mut [f64], is_int: &mut [u8]
) -> ()
  requires out_meta.len() >= 4usize
  requires a_mat.len() >= (n_sup + n_dem) * (n_sup * n_dem)
  requires b_vec.len() >= n_sup + n_dem
  requires row_type.len() >= n_sup + n_dem
  requires c_vec.len() >= n_sup * n_dem
  requires has_lb.len() >= n_sup * n_dem
  requires lb.len() >= n_sup * n_dem
  requires has_ub.len() >= n_sup * n_dem
  requires ub.len() >= n_sup * n_dem
  requires is_int.len() >= n_sup * n_dem
{
  region gr {
    let mut rng = alloc<u64>(1usize) in gr
    rng[0usize] = seed ^ 0x7A450003u64
    let m: usize = n_sup + n_dem
    let n: usize = n_sup * n_dem
    zero_problem(m, n, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)

    let mut tot_dem: f64 = 0.0f64
    for d in 0usize..n_dem {
      let dem: f64 = 10.0f64 + ((sm64_next(rng) % 25u64) as f64)
      b_vec[n_sup + d] = dem
      row_type[n_sup + d] = ROW_G
      tot_dem = tot_dem + dem
    }
    let avg_sup: f64 = (tot_dem / (n_sup as f64)) * 1.25f64
    for s in 0usize..n_sup {
      b_vec[s] = avg_sup + ((sm64_next(rng) % 10u64) as f64)
      row_type[s] = ROW_L
    }

    for s in 0usize..n_sup {
      for d in 0usize..n_dem {
        let j: usize = s * n_dem + d
        c_vec[j] = 2.0f64 + ((sm64_next(rng) % 35u64) as f64)
        a_mat[s * n + j] = 1.0f64
        a_mat[(n_sup + d) * n + j] = 1.0f64
      }
    }

    out_meta[0usize] = m
    out_meta[1usize] = n
    out_meta[2usize] = SENSE_MIN as usize
    out_meta[3usize] = 0usize
  }
}

// Correlated Multi-Dimensional 0-1 Knapsack MILP (MAX value, n_dims capacity constraints, BV).
fn gen_knapsack(
  seed: u64, n_items: usize, n_dims: usize,
  out_meta: &mut [usize],
  a_mat: &mut [f64], b_vec: &mut [f64], row_type: &mut [u8],
  c_vec: &mut [f64], has_lb: &mut [u8], lb: &mut [f64],
  has_ub: &mut [u8], ub: &mut [f64], is_int: &mut [u8]
) -> ()
  requires out_meta.len() >= 4usize
  requires a_mat.len() >= n_dims * n_items
  requires b_vec.len() >= n_dims
  requires row_type.len() >= n_dims
  requires c_vec.len() >= n_items
  requires has_lb.len() >= n_items
  requires lb.len() >= n_items
  requires has_ub.len() >= n_items
  requires ub.len() >= n_items
  requires is_int.len() >= n_items
{
  region gr {
    let mut rng = alloc<u64>(1usize) in gr
    rng[0usize] = seed ^ 0x4A450004u64
    let m: usize = n_dims
    let n: usize = n_items
    zero_problem(m, n, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)

    for j in 0usize..n {
      has_ub[j] = 1u8; ub[j] = 1.0f64
      is_int[j] = 1u8
    }
    let mut w_sum = alloc<f64>(n) in gr
    for j in 0usize..n { w_sum[j] = 0.0f64 }

    for d in 0usize..n_dims {
      let mut tot_w: f64 = 0.0f64
      for j in 0usize..n {
        let w: f64 = 5.0f64 + ((sm64_next(rng) % 27u64) as f64)
        a_mat[d * n + j] = w
        w_sum[j] = w_sum[j] + w
        tot_w = tot_w + w
      }
      b_vec[d] = floor_f64(tot_w * 0.45f64)
      row_type[d] = ROW_L
    }
    // Strongly correlated profit -> nontrivial fractional LP relaxation requiring B&B!
    for j in 0usize..n {
      c_vec[j] = w_sum[j] + 4.0f64 + ((sm64_next(rng) % 9u64) as f64)
    }

    out_meta[0usize] = m
    out_meta[1usize] = n
    out_meta[2usize] = SENSE_MAX as usize
    out_meta[3usize] = 1usize
  }
}

// Generalized Job Assignment / Resource Scheduling MILP (MAX profit, machine caps + conflicts, BV).
fn gen_job_sched(
  seed: u64, n_jobs: usize, n_machines: usize,
  out_meta: &mut [usize],
  a_mat: &mut [f64], b_vec: &mut [f64], row_type: &mut [u8],
  c_vec: &mut [f64], has_lb: &mut [u8], lb: &mut [f64],
  has_ub: &mut [u8], ub: &mut [f64], is_int: &mut [u8]
) -> ()
  requires out_meta.len() >= 4usize
  requires a_mat.len() >= (n_machines + n_jobs / 3usize) * n_jobs
  requires b_vec.len() >= n_machines + n_jobs / 3usize
  requires row_type.len() >= n_machines + n_jobs / 3usize
  requires c_vec.len() >= n_jobs
  requires has_lb.len() >= n_jobs
  requires lb.len() >= n_jobs
  requires has_ub.len() >= n_jobs
  requires ub.len() >= n_jobs
  requires is_int.len() >= n_jobs
{
  region gr {
    let mut rng = alloc<u64>(1usize) in gr
    rng[0usize] = seed ^ 0x5C4ED005u64
    let n_conf: usize = n_jobs / 3usize
    let m: usize = n_machines + n_conf
    let n: usize = n_jobs
    zero_problem(m, n, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)

    for j in 0usize..n {
      has_ub[j] = 1u8; ub[j] = 1.0f64
      is_int[j] = 1u8
      c_vec[j] = 12.0f64 + ((sm64_next(rng) % 30u64) as f64)
    }
    for mc in 0usize..n_machines {
      let mut tot: f64 = 0.0f64
      for j in 0usize..n {
        let u: f64 = 3.0f64 + ((sm64_next(rng) % 15u64) as f64)
        a_mat[mc * n + j] = u
        tot = tot + u
      }
      b_vec[mc] = floor_f64(tot * 0.42f64)
      row_type[mc] = ROW_L
    }
    // Pairwise conflict / precedence constraints: x_a + x_b <= 1 or x_b - x_a <= 0
    for k in 0usize..n_conf {
      let r: usize = n_machines + k
      let a: usize = (k * 3usize) % n
      let b: usize = (k * 3usize + 1usize) % n
      if (k & 1usize) == 0usize {
        a_mat[r * n + a] = 1.0f64
        a_mat[r * n + b] = 1.0f64
        b_vec[r] = 1.0f64
      } else {
        a_mat[r * n + b] = 1.0f64
        a_mat[r * n + a] = -1.0f64
        b_vec[r] = 0.0f64
      }
      row_type[r] = ROW_L
    }

    out_meta[0usize] = m
    out_meta[1usize] = n
    out_meta[2usize] = SENSE_MAX as usize
    out_meta[3usize] = 1usize
  }
}

// Exact K x K Assignment MILP (MIN cost, each worker gets 1 job, each job gets 1 worker, BV).
fn gen_assign_square(
  seed: u64, k_dim: usize,
  out_meta: &mut [usize],
  a_mat: &mut [f64], b_vec: &mut [f64], row_type: &mut [u8],
  c_vec: &mut [f64], has_lb: &mut [u8], lb: &mut [f64],
  has_ub: &mut [u8], ub: &mut [f64], is_int: &mut [u8]
) -> ()
  requires out_meta.len() >= 4usize
  requires a_mat.len() >= (2usize * k_dim) * (k_dim * k_dim)
  requires b_vec.len() >= 2usize * k_dim
  requires row_type.len() >= 2usize * k_dim
  requires c_vec.len() >= k_dim * k_dim
  requires has_lb.len() >= k_dim * k_dim
  requires lb.len() >= k_dim * k_dim
  requires has_ub.len() >= k_dim * k_dim
  requires ub.len() >= k_dim * k_dim
  requires is_int.len() >= k_dim * k_dim
{
  region gr {
    let mut rng = alloc<u64>(1usize) in gr
    rng[0usize] = seed ^ 0xA5516006u64
    let m: usize = 2usize * k_dim
    let n: usize = k_dim * k_dim
    zero_problem(m, n, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)

    for w in 0usize..k_dim {
      b_vec[w] = 1.0f64; row_type[w] = ROW_E
      b_vec[k_dim + w] = 1.0f64; row_type[k_dim + w] = ROW_E
      for t in 0usize..k_dim {
        let j: usize = w * k_dim + t
        has_ub[j] = 1u8; ub[j] = 1.0f64
        is_int[j] = 1u8
        c_vec[j] = 5.0f64 + ((sm64_next(rng) % 45u64) as f64)
        a_mat[w * n + j] = 1.0f64
        a_mat[(k_dim + t) * n + j] = 1.0f64
      }
    }

    out_meta[0usize] = m
    out_meta[1usize] = n
    out_meta[2usize] = SENSE_MIN as usize
    out_meta[3usize] = 1usize
  }
}

// Constrained K x K Assignment MILP (MIN cost, each worker gets 1 job, each job gets 1 worker,
// plus a secondary time/resource budget L row that breaks total unimodularity so B&B branches!).
fn gen_constrained_assign(
  seed: u64, k_dim: usize,
  out_meta: &mut [usize],
  a_mat: &mut [f64], b_vec: &mut [f64], row_type: &mut [u8],
  c_vec: &mut [f64], has_lb: &mut [u8], lb: &mut [f64],
  has_ub: &mut [u8], ub: &mut [f64], is_int: &mut [u8]
) -> ()
  requires out_meta.len() >= 4usize
  requires a_mat.len() >= (2usize * k_dim + 1usize) * (k_dim * k_dim)
  requires b_vec.len() >= 2usize * k_dim + 1usize
  requires row_type.len() >= 2usize * k_dim + 1usize
  requires c_vec.len() >= k_dim * k_dim
  requires has_lb.len() >= k_dim * k_dim
  requires lb.len() >= k_dim * k_dim
  requires has_ub.len() >= k_dim * k_dim
  requires ub.len() >= k_dim * k_dim
  requires is_int.len() >= k_dim * k_dim
{
  region gr {
    let mut rng = alloc<u64>(1usize) in gr
    rng[0usize] = seed ^ 0xA5516B07u64
    let m: usize = 2usize * k_dim + 1usize
    let n: usize = k_dim * k_dim
    zero_problem(m, n, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)

    let r_bud: usize = 2usize * k_dim
    let mut diag_time: f64 = 0.0f64
    for w in 0usize..k_dim {
      b_vec[w] = 1.0f64; row_type[w] = ROW_E
      b_vec[k_dim + w] = 1.0f64; row_type[k_dim + w] = ROW_E
      for t in 0usize..k_dim {
        let j: usize = w * k_dim + t
        has_ub[j] = 1u8; ub[j] = 1.0f64
        is_int[j] = 1u8
        let cost: f64 = 5.0f64 + ((sm64_next(rng) % 45u64) as f64)
        let dur: f64 = 3.0f64 + ((sm64_next(rng) % 19u64) as f64)
        c_vec[j] = cost
        a_mat[w * n + j] = 1.0f64
        a_mat[(k_dim + t) * n + j] = 1.0f64
        a_mat[r_bud * n + j] = dur
        if w == t { diag_time = diag_time + dur }
      }
    }
    // Budget tight enough to cut off cheapest unconstrained assignment, always feasible (identity perm works!)
    b_vec[r_bud] = diag_time
    row_type[r_bud] = ROW_L

    out_meta[0usize] = m
    out_meta[1usize] = n
    out_meta[2usize] = SENSE_MIN as usize
    out_meta[3usize] = 1usize
  }
}

// Capacitated Facility Location MILP (MIN fixed open + shipping cost).
// Vars: open[0..nf-1] (binary BV), flow[f*nc + cu] in [0, 1] (continuous fraction served).
// Constraints:
//   - Customer demand: sum_f flow[f,cu] == 1  (nc rows, E)
//   - Facility capacity: sum_cu dem[cu] * flow[f,cu] - cap[f] * open[f] <= 0  (nf rows, L)
fn gen_facility(
  seed: u64, n_fac: usize, n_cust: usize,
  out_meta: &mut [usize],
  a_mat: &mut [f64], b_vec: &mut [f64], row_type: &mut [u8],
  c_vec: &mut [f64], has_lb: &mut [u8], lb: &mut [f64],
  has_ub: &mut [u8], ub: &mut [f64], is_int: &mut [u8]
) -> ()
  requires out_meta.len() >= 4usize
  requires a_mat.len() >= (n_cust + n_fac) * (n_fac + n_fac * n_cust)
  requires b_vec.len() >= n_cust + n_fac
  requires row_type.len() >= n_cust + n_fac
  requires c_vec.len() >= n_fac + n_fac * n_cust
  requires has_lb.len() >= n_fac + n_fac * n_cust
  requires lb.len() >= n_fac + n_fac * n_cust
  requires has_ub.len() >= n_fac + n_fac * n_cust
  requires ub.len() >= n_fac + n_fac * n_cust
  requires is_int.len() >= n_fac + n_fac * n_cust
{
  region gr {
    let mut rng = alloc<u64>(1usize) in gr
    rng[0usize] = seed ^ 0xFAC11007u64
    let m: usize = n_cust + n_fac
    let n: usize = n_fac + n_fac * n_cust
    zero_problem(m, n, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)

    let mut dem = alloc<f64>(n_cust) in gr
    let mut tot_dem: f64 = 0.0f64
    for cu in 0usize..n_cust {
      dem[cu] = 6.0f64 + ((sm64_next(rng) % 10u64) as f64)
      tot_dem = tot_dem + dem[cu]
      b_vec[cu] = 1.0f64
      row_type[cu] = ROW_E
    }

    let avg_cap: f64 = ceil_f64(tot_dem * 0.55f64)
    for f in 0usize..n_fac {
      c_vec[f] = 28.0f64 + ((sm64_next(rng) % 35u64) as f64)
      has_ub[f] = 1u8; ub[f] = 1.0f64
      is_int[f] = 1u8
      let f_cap: f64 = avg_cap + ((sm64_next(rng) % 12u64) as f64)
      let r_cap: usize = n_cust + f
      a_mat[r_cap * n + f] = 0.0f64 - f_cap
      b_vec[r_cap] = 0.0f64
      row_type[r_cap] = ROW_L

      for cu in 0usize..n_cust {
        let j: usize = n_fac + f * n_cust + cu
        c_vec[j] = 4.0f64 + ((sm64_next(rng) % 28u64) as f64)
        has_ub[j] = 1u8; ub[j] = 1.0f64
        is_int[j] = 0u8
        a_mat[cu * n + j] = 1.0f64
        a_mat[r_cap * n + j] = dem[cu]
      }
    }

    out_meta[0usize] = m
    out_meta[1usize] = n
    out_meta[2usize] = SENSE_MIN as usize
    out_meta[3usize] = 1usize
  }
}

// ============================================================================
// 8. Independent Brute-Force MILP Oracles (for Selftest Exactness Proofs)
// ============================================================================

fn bruteforce_binary_milp(
  sense: u8, m: usize, n: usize,
  a_mat: &[f64], b_vec: &[f64], row_type: &[u8], c_vec: &[f64],
  out_opt: &mut [f64]
) -> bool
  requires a_mat.len() >= m * n
  requires b_vec.len() >= m
  requires row_type.len() >= m
  requires c_vec.len() >= n
  requires out_opt.len() >= 1usize
{
  let total: u64 = 1u64 << (n as u64)
  let mut found: bool = false
  let mut best: f64 = 0.0f64
  for mask in 0u64..total {
    let mut feas: bool = true
    for i in 0usize..m {
      let mut ax: f64 = 0.0f64
      let r_off: usize = i * n
      for j in 0usize..n {
        if ((mask >> (j as u64)) & 1u64) != 0u64 {
          ax = ax + a_mat[r_off + j]
        }
      }
      if row_type[i] == ROW_L {
        if ax > b_vec[i] + 1.0e-9f64 { feas = false; break }
      } else if row_type[i] == ROW_G {
        if ax < b_vec[i] - 1.0e-9f64 { feas = false; break }
      } else {
        if abs_f64(ax - b_vec[i]) > 1.0e-9f64 { feas = false; break }
      }
    }
    if !feas { continue }
    let mut obj: f64 = 0.0f64
    for j in 0usize..n {
      if ((mask >> (j as u64)) & 1u64) != 0u64 { obj = obj + c_vec[j] }
    }
    if !found {
      found = true; best = obj
    } else if sense == SENSE_MAX {
      if obj > best { best = obj }
    } else {
      if obj < best { best = obj }
    }
  }
  out_opt[0usize] = best
  return found
}

fn bruteforce_assign_4x4(c_vec: &[f64]) -> f64 {
  let mut best: f64 = 1.0e200f64
  for p0 in 0usize..4usize {
    for p1 in 0usize..4usize {
      if p1 == p0 { continue }
      for p2 in 0usize..4usize {
        if p2 == p0 || p2 == p1 { continue }
        for p3 in 0usize..4usize {
          if p3 == p0 || p3 == p1 || p3 == p2 { continue }
          let cost: f64 = c_vec[0usize * 4usize + p0] + c_vec[1usize * 4usize + p1] + c_vec[2usize * 4usize + p2] + c_vec[3usize * 4usize + p3]
          if cost < best { best = cost }
        }
      }
    }
  }
  return best
}

// ============================================================================
// 9. Matched-Core 256-Instance LP + MILP Benchmark Harness (1c & 15c par for)
// ============================================================================

// Pure Phase (zero extern "C"), safe for 15-core `par for`.
fn bench_run_one(
  idx: usize,
  out_status: &mut [i32],
  out_obj: &mut [f64],
  out_pivots: &mut [u64],
  out_nodes: &mut [u64],
  out_kkt: &mut [u64],
  out_rc: &mut [i32],
  slot: usize
) -> ()
  requires slot < out_status.len()
  requires slot < out_obj.len()
  requires slot < out_pivots.len()
  requires slot < out_nodes.len()
  requires slot < out_kkt.len()
  requires slot < out_rc.len()
{
  region lr {
    let max_m: usize = 40usize
    let max_n: usize = 128usize
    let mut meta = alloc<usize>(4usize) in lr
    let mut a_mat = alloc<f64>(max_m * max_n) in lr
    let mut b_vec = alloc<f64>(max_m) in lr
    let mut row_type = alloc<u8>(max_m) in lr
    let mut c_vec = alloc<f64>(max_n) in lr
    let mut has_lb = alloc<u8>(max_n) in lr
    let mut lb = alloc<f64>(max_n) in lr
    let mut has_ub = alloc<u8>(max_n) in lr
    let mut ub = alloc<f64>(max_n) in lr
    let mut is_int = alloc<u8>(max_n) in lr
    let mut x = alloc<f64>(max_n) in lr
    let mut y = alloc<f64>(max_m) in lr
    let mut obj = alloc<f64>(1usize) in lr
    let mut st = alloc<u64>(5usize) in lr

    let fam: usize = idx % 16usize
    let seed: u64 = 20261225u64 + ((idx as u64) * 1000003u64)

    // Mix per 16-instance block (256 instances = 16 blocks: 112 LPs + 144 MILPs):
    //   0,1:   Blending LP m=34, n=54 (32 of 256)
    //   2,3:   Diet LP m=34, n=60 (32 of 256)
    //   4,5:   Transportation LP 10x11 m=21, n=110 (32 of 256)
    //   6:     Degenerate Beale-family LP (16 of 256)
    //   7,8,9: 2D 0-1 Knapsack MILP n=25, m=2 (48 of 256)
    //   10,11: Job-Shop / Resource Scheduling MILP n=26, mc=3 (32 of 256)
    //   12,13: Constrained 6x6 Assignment MILP m=13, n=36 (32 of 256)
    //   14,15: Capacitated Facility Location MILP 5x8 m=13, n=45 (32 of 256)
    if fam < 2usize {
      gen_blending(seed, 52usize, 16usize, meta, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)
    } else if fam < 4usize {
      gen_diet(seed, 30usize, 60usize, meta, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)
    } else if fam < 6usize {
      gen_transport(seed, 10usize, 11usize, meta, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)
    } else if fam == 6usize {
      gen_beale(idx as u64, meta, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)
    } else if fam < 10usize {
      gen_knapsack(seed, 25usize, 2usize, meta, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)
    } else if fam < 12usize {
      gen_job_sched(seed, 26usize, 3usize, meta, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)
    } else if fam < 14usize {
      gen_constrained_assign(seed, 6usize, meta, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)
    } else {
      gen_facility(seed, 5usize, 8usize, meta, a_mat, b_vec, row_type, c_vec, has_lb, lb, has_ub, ub, is_int)
    }

    let m: usize = meta[0usize]
    let n: usize = meta[1usize]
    let sense: u8 = meta[2usize] as u8
    let is_milp: bool = meta[3usize] == 1usize

    if a_mat.len() < m * n || b_vec.len() < m || row_type.len() < m ||
       c_vec.len() < n || has_lb.len() < n || lb.len() < n ||
       has_ub.len() < n || ub.len() < n || is_int.len() < n ||
       x.len() < n || y.len() < m || obj.len() < 1usize || st.len() < 5usize {
      out_rc[slot] = ERR_CAPACITY
      return
    }

    if !is_milp {
      let rc: i32 = solve_lp(sense, m, n, a_mat, b_vec, row_type, c_vec, 0.0f64, has_lb, lb, has_ub, ub, false, true, x, y, obj, st)
      out_status[slot] = rc
      out_obj[slot] = obj[0usize]
      out_pivots[slot] = st[0usize]
      out_nodes[slot] = 1u64
      out_kkt[slot] = st[4usize]
      out_rc[slot] = if rc == STATUS_OPTIMAL && st[4usize] == 1u64 { OK } else { ERR_KKT_DUALITY }
    } else {
      let rc: i32 = solve_milp(sense, m, n, a_mat, b_vec, row_type, c_vec, 0.0f64, has_lb, lb, has_ub, ub, is_int, false, 8192usize, x, obj, st)
      out_status[slot] = rc
      out_obj[slot] = obj[0usize]
      out_pivots[slot] = st[1usize]
      out_nodes[slot] = st[0usize]
      out_kkt[slot] = st[2usize]
      out_rc[slot] = if rc == STATUS_OPTIMAL { OK } else { rc }
    }
  }
}

fn cmd_bench(n_inst: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut b_status = alloc<i32>(n_inst) in br
    let mut b_obj = alloc<f64>(n_inst) in br
    let mut b_piv = alloc<u64>(n_inst) in br
    let mut b_nodes = alloc<u64>(n_inst) in br
    let mut b_kkt = alloc<u64>(n_inst) in br
    let mut b_rc = alloc<i32>(n_inst) in br
    if b_status.len() < n_inst || b_obj.len() < n_inst || b_piv.len() < n_inst ||
       b_nodes.len() < n_inst || b_kkt.len() < n_inst || b_rc.len() < n_inst {
      stderr_str("phase_simplex error: ERR_CAPACITY\n")
      return 1i32
    }

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      if n_inst > b_status.len() { return 1i32 }
      if n_inst > b_obj.len() { return 1i32 }
      if n_inst > b_piv.len() { return 1i32 }
      if n_inst > b_nodes.len() { return 1i32 }
      if n_inst > b_kkt.len() { return 1i32 }
      if n_inst > b_rc.len() { return 1i32 }
      for i in 0usize..n_inst {
        if i >= b_status.len() || i >= b_obj.len() || i >= b_piv.len() || i >= b_nodes.len() || i >= b_kkt.len() || i >= b_rc.len() { return 1i32 }
        bench_run_one(i, b_status, b_obj, b_piv, b_nodes, b_kkt, b_rc, i)
      }
    } else {
      #tile(256)
      par for i in 0usize..n_inst {
        region loc {
          let mut ls = alloc<i32>(1usize) in loc
          let mut lo = alloc<f64>(1usize) in loc
          let mut lp = alloc<u64>(1usize) in loc
          let mut ln = alloc<u64>(1usize) in loc
          let mut lk = alloc<u64>(1usize) in loc
          let mut lr = alloc<i32>(1usize) in loc
          bench_run_one(i, ls, lo, lp, ln, lk, lr, 0usize)
          b_status[i] = ls[0usize]
          b_obj[i] = lo[0usize]
          b_piv[i] = lp[0usize]
          b_nodes[i] = ln[0usize]
          b_kkt[i] = lk[0usize]
          b_rc[i] = lr[0usize]
        }
      }
    }
    let t1: u64 = now_ns()

    let mut tot_piv: u64 = 0u64
    let mut tot_nodes: u64 = 0u64
    let mut tot_kkt: u64 = 0u64
    let mut lp_cnt: u64 = 0u64
    let mut milp_cnt: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET

    for i in 0usize..n_inst {
      if b_rc[i] != OK {
        stderr_str("phase_simplex bench failure at instance ")
        let mut eb = alloc<u8>(24usize) in br
        let en: usize = write_u64_dec(eb, 0usize, i as u64)
        let _w: i64 = write_stderr_bytes(&eb[0usize..en])
        stderr_str("\n")
        return 1i32
      }
      tot_piv = tot_piv + b_piv[i]
      tot_nodes = tot_nodes + b_nodes[i]
      tot_kkt = tot_kkt + b_kkt[i]
      if (i % 16usize) < 7usize { lp_cnt = lp_cnt + 1u64 } else { milp_cnt = milp_cnt + 1u64 }
      digest = fnv1a_u64(digest, b_status[i] as u64)
      digest = fnv1a_obj(digest, b_obj[i])
    }

    let ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
    let piv_s: u64 = if ms > 0.001f64 { ((tot_piv as f64) * 1000.0f64 / ms) as u64 } else { 0u64 }

    stdout_esc(color, "[38;2;80;220;140m")
    stdout_str("BENCH")
    stdout_esc(color, "[0m")
    stdout_str(" instances="); stdout_u64(n_inst as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" lp="); stdout_u64(lp_cnt)
    stdout_str(" milp="); stdout_u64(milp_cnt)
    stdout_str(" pivots="); stdout_u64(tot_piv)
    stdout_str(" bnb_nodes="); stdout_u64(tot_nodes)
    stdout_str(" kkt_verified="); stdout_u64(tot_kkt)
    stdout_str(" piv_per_s="); stdout_u64(piv_s)
    stdout_str(" time_ms="); stdout_f64_2(ms)
    stdout_str(" digest="); stdout_hex64(digest)
    stdout_str("\n")
    return 0i32
  }
}

// ============================================================================
// 10. 26-Case Spec Selftest Suite
// ============================================================================

fn record_case(
  cid: u64, name: str, ok: bool, extra_h: u64,
  pass_cnt: &mut [u64], digest: &mut [u64], color: bool
) -> bool {
  if ok {
    pass_cnt[0usize] = pass_cnt[0usize] + 1u64
    digest[0usize] = fnv1a_u64(digest[0usize], cid)
    digest[0usize] = fnv1a_u64(digest[0usize], extra_h)
    return true
  }
  stdout_esc(color, "[38;2;255;90;90m")
  stdout_str("FAIL ")
  stdout_esc(color, "[0m")
  stdout_str(name)
  stdout_str("\n")
  return false
}

fn check_mps_err(mps_str: str, want_rc: i32) -> bool {
  region tr {
    let nlen: usize = mps_str.len()
    let mut buf = alloc<u8>(nlen + 4usize) in tr
    let _c: usize = copy_str_to_buf(mps_str, buf, 0usize)
    let mut meta = alloc<usize>(4usize) in tr
    let mut ooff = alloc<f64>(1usize) in tr
    let mut a = alloc<f64>(32usize * 32usize) in tr
    let mut b = alloc<f64>(32usize) in tr
    let mut rt = alloc<u8>(32usize) in tr
    let mut c = alloc<f64>(32usize) in tr
    let mut hl = alloc<u8>(32usize) in tr
    let mut lb = alloc<f64>(32usize) in tr
    let mut hu = alloc<u8>(32usize) in tr
    let mut ub = alloc<f64>(32usize) in tr
    let mut ii = alloc<u8>(32usize) in tr
    let mut rn = alloc<u8>(32usize * NAME_STRIDE) in tr
    let mut rl = alloc<u8>(32usize) in tr
    let mut cn = alloc<u8>(32usize * NAME_STRIDE) in tr
    let mut cl = alloc<u8>(32usize) in tr
    if nlen > buf.len() { return false }
    let rc: i32 = parse_mps(buf, nlen, 32usize, 32usize, meta, ooff, a, b, rt, c, hl, lb, hu, ub, ii, rn, rl, cn, cl)
    return rc == want_rc
  }
}

fn cmd_selftest(color: bool) -> i32 {
  region sr {
    let max_m: usize = 64usize
    let max_n: usize = 64usize
    let mut pass_cnt = alloc<u64>(1usize) in sr
    let mut digest = alloc<u64>(1usize) in sr
    pass_cnt[0usize] = 0u64
    digest[0usize] = FNV_OFFSET
    let mut all_ok: bool = true
    let mut kkt_ok_tot: u64 = 0u64

    let mut a = alloc<f64>(max_m * max_n) in sr
    let mut b = alloc<f64>(max_m) in sr
    let mut rt = alloc<u8>(max_m) in sr
    let mut c = alloc<f64>(max_n) in sr
    let mut hl = alloc<u8>(max_n) in sr
    let mut lb = alloc<f64>(max_n) in sr
    let mut hu = alloc<u8>(max_n) in sr
    let mut ub = alloc<f64>(max_n) in sr
    let mut ii = alloc<u8>(max_n) in sr
    let mut x = alloc<f64>(max_n) in sr
    let mut y = alloc<f64>(max_m) in sr
    let mut obj = alloc<f64>(1usize) in sr
    let mut st = alloc<u64>(5usize) in sr
    let mut meta = alloc<usize>(4usize) in sr
    let mut errs = alloc<f64>(3usize) in sr
    let mut rn = alloc<u8>(max_m * NAME_STRIDE) in sr
    let mut rl = alloc<u8>(max_m) in sr
    let mut cn = alloc<u8>(max_n * NAME_STRIDE) in sr
    let mut cl = alloc<u8>(max_n) in sr

    // 1. Classic 2D MAX LP: max 3x1 + 5x2 s.t. x1<=4, 2x2<=12, 3x1+2x2<=18 -> opt 36 at (2, 6)
    zero_problem(3usize, 2usize, a, b, rt, c, hl, lb, hu, ub, ii)
    c[0usize] = 3.0f64; c[1usize] = 5.0f64
    a[0usize] = 1.0f64; b[0usize] = 4.0f64; rt[0usize] = ROW_L
    a[3usize] = 2.0f64; b[1usize] = 12.0f64; rt[1usize] = ROW_L
    a[4usize] = 3.0f64; a[5usize] = 2.0f64; b[2usize] = 18.0f64; rt[2usize] = ROW_L
    let r1: i32 = solve_lp(SENSE_MAX, 3usize, 2usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, false, true, x, y, obj, st)
    let ok1: bool = (r1 == STATUS_OPTIMAL) && (st[4usize] == 1u64) && (abs_f64(obj[0usize] - 36.0f64) <= 1.0e-7f64) && (abs_f64(x[0usize] - 2.0f64) <= 1.0e-7f64) && (abs_f64(x[1usize] - 6.0f64) <= 1.0e-7f64)
    if ok1 { kkt_ok_tot = kkt_ok_tot + 1u64 }
    if !record_case(1u64, "classic_2d_max_lp", ok1, fnv1a_obj(1u64, obj[0usize]), pass_cnt, digest, color) { all_ok = false }

    // 2. Classic 3D MIN LP with >= constraints: min 4x1+5x2+6x3 s.t. x1+x2>=11, x1-x2<=5, x1+2x2+3x3>=20 -> opt 56
    zero_problem(3usize, 3usize, a, b, rt, c, hl, lb, hu, ub, ii)
    c[0usize] = 4.0f64; c[1usize] = 5.0f64; c[2usize] = 6.0f64
    a[0usize] = 1.0f64; a[1usize] = 1.0f64; b[0usize] = 11.0f64; rt[0usize] = ROW_G
    a[3usize] = 1.0f64; a[4usize] = -1.0f64; b[1usize] = 5.0f64; rt[1usize] = ROW_L
    a[6usize] = 1.0f64; a[7usize] = 2.0f64; a[8usize] = 3.0f64; b[2usize] = 20.0f64; rt[2usize] = ROW_G
    let r2: i32 = solve_lp(SENSE_MIN, 3usize, 3usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, false, true, x, y, obj, st)
    let ok2: bool = (r2 == STATUS_OPTIMAL) && (st[4usize] == 1u64) && (abs_f64(obj[0usize] - 53.0f64) <= 1.0e-7f64)
    if ok2 { kkt_ok_tot = kkt_ok_tot + 1u64 }
    if !record_case(2u64, "classic_3d_min_lp", ok2, fnv1a_obj(2u64, obj[0usize]), pass_cnt, digest, color) { all_ok = false }

    // 3. Mixed =, >=, <= constraints with negative RHS (exercises Phase I row negation + artificials)
    zero_problem(3usize, 3usize, a, b, rt, c, hl, lb, hu, ub, ii)
    c[0usize] = 2.0f64; c[1usize] = 3.0f64; c[2usize] = 1.0f64
    a[0usize] = -1.0f64; a[1usize] = -1.0f64; a[2usize] = -1.0f64; b[0usize] = -10.0f64; rt[0usize] = ROW_L
    a[3usize] = 1.0f64; a[4usize] = 2.0f64; a[5usize] = 0.0f64; b[1usize] = 8.0f64; rt[1usize] = ROW_E
    a[6usize] = 2.0f64; a[7usize] = 1.0f64; a[8usize] = 1.0f64; b[2usize] = 14.0f64; rt[2usize] = ROW_G
    let r3: i32 = solve_lp(SENSE_MIN, 3usize, 3usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, false, true, x, y, obj, st)
    let ok3: bool = (r3 == STATUS_OPTIMAL) && (st[4usize] == 1u64) && (abs_f64(obj[0usize] - 18.0f64) <= 1.0e-7f64)
    if ok3 { kkt_ok_tot = kkt_ok_tot + 1u64 }
    if !record_case(3u64, "mixed_eq_ge_le_neg_rhs_lp", ok3, fnv1a_obj(3u64, obj[0usize]), pass_cnt, digest, color) { all_ok = false }

    // 4. General bounds: LO, UP, FX, FR (free negative variable)
    zero_problem(2usize, 4usize, a, b, rt, c, hl, lb, hu, ub, ii)
    // min x0 - 2*x1 + 3*x2 + 2*x3
    // x0 in [2, 5], x1 in [1, 4], x2 == 3 (FX), x3 free (FR)
    // s.t. x0 + x1 + x3 >= 4, x1 - x3 <= 10 -> x3 = -6? wait: x1<=4, x3>=4-x0-x1, x3>=x1-10 -> min 2*x3 wants x3 as small as possible!
    // Smallest x3 = max(4 - x0 - x1, x1 - 10). With x0=5, x1=4 -> x3 = max(-5, -6) = -5!
    // Check: x0=5, x1=4, x2=3, x3=-5 -> obj = 5 - 8 + 9 - 10 = -4!
    c[0usize] = 1.0f64; c[1usize] = -2.0f64; c[2usize] = 3.0f64; c[3usize] = 2.0f64
    hl[0usize] = 1u8; lb[0usize] = 2.0f64; hu[0usize] = 1u8; ub[0usize] = 5.0f64
    hl[1usize] = 1u8; lb[1usize] = 1.0f64; hu[1usize] = 1u8; ub[1usize] = 4.0f64
    hl[2usize] = 1u8; lb[2usize] = 3.0f64; hu[2usize] = 1u8; ub[2usize] = 3.0f64
    hl[3usize] = 0u8; hu[3usize] = 0u8
    a[0usize] = 1.0f64; a[1usize] = 1.0f64; a[3usize] = 1.0f64; b[0usize] = 4.0f64; rt[0usize] = ROW_G
    a[5usize] = 1.0f64; a[7usize] = -1.0f64; b[1usize] = 10.0f64; rt[1usize] = ROW_L
    let r4: i32 = solve_lp(SENSE_MIN, 2usize, 4usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, false, true, x, y, obj, st)
    let ok4: bool = (r4 == STATUS_OPTIMAL) && (st[4usize] == 1u64) && (abs_f64(obj[0usize] - (-4.0f64)) <= 1.0e-7f64) && (abs_f64(x[3usize] - (-5.0f64)) <= 1.0e-7f64)
    if ok4 { kkt_ok_tot = kkt_ok_tot + 1u64 }
    if !record_case(4u64, "bounded_lo_up_fx_fr_lp", ok4, fnv1a_obj(4u64, obj[0usize]), pass_cnt, digest, color) { all_ok = false }

    // 5. Classic Beale (1955) Cycling LP -- automatic degeneracy -> Bland fallback!
    gen_beale(0u64, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    let r5: i32 = solve_lp(SENSE_MIN, 3usize, 4usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, false, true, x, y, obj, st)
    let ok5: bool = (r5 == STATUS_OPTIMAL) && (st[4usize] == 1u64) && (abs_f64(obj[0usize] - (-1.25f64)) <= 1.0e-7f64)
    if ok5 { kkt_ok_tot = kkt_ok_tot + 1u64 }
    if !record_case(5u64, "beale_cycling_auto_bland", ok5, fnv1a_obj(5u64, obj[0usize]), pass_cnt, digest, color) { all_ok = false }

    // 6. Classic Beale (1955) Cycling LP -- pure Bland mode!
    let r6: i32 = solve_lp(SENSE_MIN, 3usize, 4usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, true, true, x, y, obj, st)
    let ok6: bool = (r6 == STATUS_OPTIMAL) && (st[4usize] == 1u64) && (st[2usize] > 0u64) && (abs_f64(obj[0usize] - (-1.25f64)) <= 1.0e-7f64)
    if ok6 { kkt_ok_tot = kkt_ok_tot + 1u64 }
    if !record_case(6u64, "beale_cycling_pure_bland", ok6, fnv1a_obj(6u64, obj[0usize]), pass_cnt, digest, color) { all_ok = false }

    // 7. Highly degenerate LP with redundant equality row (x1+x2=4, 2x1+2x2=8, x1<=4, x2<=4)
    zero_problem(4usize, 2usize, a, b, rt, c, hl, lb, hu, ub, ii)
    c[0usize] = 3.0f64; c[1usize] = 1.0f64
    a[0usize] = 1.0f64; a[1usize] = 1.0f64; b[0usize] = 4.0f64; rt[0usize] = ROW_E
    a[2usize] = 2.0f64; a[3usize] = 2.0f64; b[1usize] = 8.0f64; rt[1usize] = ROW_E
    a[4usize] = 1.0f64; b[2usize] = 4.0f64; rt[2usize] = ROW_L
    a[7usize] = 1.0f64; b[3usize] = 4.0f64; rt[3usize] = ROW_L
    let r7: i32 = solve_lp(SENSE_MIN, 4usize, 2usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, false, true, x, y, obj, st)
    let ok7: bool = (r7 == STATUS_OPTIMAL) && (st[4usize] == 1u64) && (abs_f64(obj[0usize] - 4.0f64) <= 1.0e-7f64)
    if ok7 { kkt_ok_tot = kkt_ok_tot + 1u64 }
    if !record_case(7u64, "degenerate_redundant_eq_lp", ok7, fnv1a_obj(7u64, obj[0usize]), pass_cnt, digest, color) { all_ok = false }

    // 8. Infeasible LP (Phase I exact detection)
    zero_problem(2usize, 2usize, a, b, rt, c, hl, lb, hu, ub, ii)
    c[0usize] = 1.0f64; c[1usize] = 1.0f64
    a[0usize] = 1.0f64; a[1usize] = 1.0f64; b[0usize] = 2.0f64; rt[0usize] = ROW_L
    a[2usize] = 1.0f64; a[3usize] = 1.0f64; b[1usize] = 5.0f64; rt[1usize] = ROW_G
    let r8: i32 = solve_lp(SENSE_MIN, 2usize, 2usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, false, true, x, y, obj, st)
    let ok8: bool = r8 == STATUS_INFEASIBLE
    if !record_case(8u64, "infeasible_lp_phase1", ok8, 801u64, pass_cnt, digest, color) { all_ok = false }

    // 9. Infeasible variable bounds (LO > UP)
    zero_problem(1usize, 2usize, a, b, rt, c, hl, lb, hu, ub, ii)
    hl[0usize] = 1u8; lb[0usize] = 5.0f64; hu[0usize] = 1u8; ub[0usize] = 3.0f64
    a[0usize] = 1.0f64; b[0usize] = 10.0f64; rt[0usize] = ROW_L
    let r9: i32 = solve_lp(SENSE_MIN, 1usize, 2usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, false, true, x, y, obj, st)
    let ok9: bool = r9 == STATUS_INFEASIBLE
    if !record_case(9u64, "infeasible_bounds_lp", ok9, 901u64, pass_cnt, digest, color) { all_ok = false }

    // 10. Unbounded LP (exact detection)
    zero_problem(1usize, 2usize, a, b, rt, c, hl, lb, hu, ub, ii)
    c[0usize] = 1.0f64; c[1usize] = 2.0f64
    a[0usize] = -1.0f64; a[1usize] = 1.0f64; b[0usize] = 1.0f64; rt[0usize] = ROW_L
    let r10: i32 = solve_lp(SENSE_MAX, 1usize, 2usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, false, true, x, y, obj, st)
    let ok10: bool = r10 == STATUS_UNBOUNDED
    if !record_case(10u64, "unbounded_lp_exact", ok10, 1001u64, pass_cnt, digest, color) { all_ok = false }

    // 11. Unbounded LP after non-trivial Phase I
    zero_problem(1usize, 2usize, a, b, rt, c, hl, lb, hu, ub, ii)
    c[0usize] = 1.0f64; c[1usize] = 1.0f64
    a[0usize] = 1.0f64; a[1usize] = 1.0f64; b[0usize] = 3.0f64; rt[0usize] = ROW_G
    let r11: i32 = solve_lp(SENSE_MAX, 1usize, 2usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, false, true, x, y, obj, st)
    let ok11: bool = r11 == STATUS_UNBOUNDED
    if !record_case(11u64, "unbounded_after_phase1", ok11, 1101u64, pass_cnt, digest, color) { all_ok = false }

    // 12. Zero-objective feasibility LP
    zero_problem(2usize, 2usize, a, b, rt, c, hl, lb, hu, ub, ii)
    a[0usize] = 1.0f64; a[1usize] = 1.0f64; b[0usize] = 4.0f64; rt[0usize] = ROW_G
    a[2usize] = 1.0f64; a[3usize] = 1.0f64; b[1usize] = 6.0f64; rt[1usize] = ROW_L
    let r12: i32 = solve_lp(SENSE_MIN, 2usize, 2usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, false, true, x, y, obj, st)
    let ok12: bool = (r12 == STATUS_OPTIMAL) && (st[4usize] == 1u64) && (abs_f64(obj[0usize]) <= 1.0e-7f64)
    if ok12 { kkt_ok_tot = kkt_ok_tot + 1u64 }
    if !record_case(12u64, "zero_obj_feasible_lp", ok12, 1201u64, pass_cnt, digest, color) { all_ok = false }

    // 13. Full MPS Parse + Solve + KKT Verify (N/L/G/E + BOUNDS UP/LO/FX/FR)
    let mps13: str = "* Test MPS with all sections\nNAME          TEST13\nOBJSENSE\n MIN\nROWS\n N  COST\n L  LIM1\n G  REQ1\n E  BAL1\nCOLUMNS\n    X1        COST      2.0       LIM1      1.0\n    X1        BAL1      1.0\n    X2        COST      3.0       REQ1      1.0\n    X2        BAL1      1.0\n    X3        COST      1.5       LIM1      1.0\n    X3        REQ1      1.0\nRHS\n    RHS1      LIM1      10.0      REQ1      6.0\n    RHS1      BAL1      8.0\nBOUNDS\n LO BND1      X1        1.0\n UP BND1      X1        6.0\n FX BND1      X3        2.0\nENDATA\n"
    let mut mbuf = alloc<u8>(65536usize) in sr
    let mlen13: usize = copy_str_to_buf(mps13, mbuf, 0usize)
    let mut ooff = alloc<f64>(1usize) in sr
    if mlen13 > mbuf.len() || ooff.len() < 1usize || meta.len() < 4usize ||
       a.len() < max_m * max_n || b.len() < max_m || rt.len() < max_m ||
       c.len() < max_n || hl.len() < max_n || lb.len() < max_n ||
       hu.len() < max_n || ub.len() < max_n || ii.len() < max_n ||
       rl.len() < max_m || cl.len() < max_n || x.len() < max_n || y.len() < max_m {
      return 1i32
    }
    let pr13: i32 = parse_mps(mbuf, mlen13, max_m, max_n, meta, ooff, a, b, rt, c, hl, lb, hu, ub, ii, rn, rl, cn, cl)
    let mut ok13: bool = false
    if pr13 == OK {
      let m13: usize = meta[0usize]
      let n13: usize = meta[1usize]
      if m13 > max_m || n13 > max_n || a.len() < m13 * n13 { return 1i32 }
      let r13: i32 = solve_lp(meta[2usize] as u8, m13, n13, a, b, rt, c, ooff[0usize], hl, lb, hu, ub, false, true, x, y, obj, st)
      // X3=2, X1+X2=8, X2>=4 (since X2+X3>=6), X1 in [1,6], X1<=8 -> min 2*X1+3*X2+3 = 2*(4)+3*(4)+3 = 23!
      ok13 = (r13 == STATUS_OPTIMAL) && (st[4usize] == 1u64) && (abs_f64(obj[0usize] - 23.0f64) <= 1.0e-7f64)
    }
    if ok13 { kkt_ok_tot = kkt_ok_tot + 1u64 }
    if !record_case(13u64, "mps_parse_solve_bounds", ok13, fnv1a_obj(13u64, obj[0usize]), pass_cnt, digest, color) { all_ok = false }

    // 14. MPS Serialize -> Re-Parse Round-Trip Parity (Bounded Blending LP)
    gen_blending(777u64, 10usize, 4usize, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    let m14a: usize = meta[0usize]
    let n14a: usize = meta[1usize]
    if m14a > max_m || n14a > max_n || a.len() < m14a * n14a { return 1i32 }
    fill_default_names(m14a, n14a, rn, rl, cn, cl)
    let r14a: i32 = solve_lp(meta[2usize] as u8, m14a, n14a, a, b, rt, c, 0.0f64, hl, lb, hu, ub, false, true, x, y, obj, st)
    let obj14a: f64 = obj[0usize]
    let mut mlen14 = alloc<usize>(1usize) in sr
    if mlen14.len() < 1usize { return 1i32 }
    let s14: i32 = serialize_mps("RT14", meta[2usize] as u8, m14a, n14a, a, b, rt, c, 0.0f64, hl, lb, hu, ub, ii, rn, rl, cn, cl, mbuf, mlen14)
    let mut ok14: bool = false
    if r14a == STATUS_OPTIMAL && s14 == OK {
      let ml14: usize = mlen14[0usize]
      if ml14 > mbuf.len() { return 1i32 }
      let p14: i32 = parse_mps(mbuf, ml14, max_m, max_n, meta, ooff, a, b, rt, c, hl, lb, hu, ub, ii, rn, rl, cn, cl)
      if p14 == OK {
        let m14b: usize = meta[0usize]
        let n14b: usize = meta[1usize]
        if m14b > max_m || n14b > max_n || a.len() < m14b * n14b { return 1i32 }
        let r14b: i32 = solve_lp(meta[2usize] as u8, m14b, n14b, a, b, rt, c, ooff[0usize], hl, lb, hu, ub, false, true, x, y, obj, st)
        ok14 = (r14b == STATUS_OPTIMAL) && (st[4usize] == 1u64) && (abs_f64(obj[0usize] - obj14a) <= 1.0e-6f64)
      }
    }
    if ok14 { kkt_ok_tot = kkt_ok_tot + 2u64 }
    if !record_case(14u64, "mps_roundtrip_exact", ok14, fnv1a_obj(14u64, obj14a), pass_cnt, digest, color) { all_ok = false }

    // 15. KKT Certificate Negative Controls (5 attacks MUST fail closed!)
    zero_problem(3usize, 2usize, a, b, rt, c, hl, lb, hu, ub, ii)
    c[0usize] = 3.0f64; c[1usize] = 5.0f64
    a[0usize] = 1.0f64; b[0usize] = 4.0f64; rt[0usize] = ROW_L
    a[3usize] = 2.0f64; b[1usize] = 12.0f64; rt[1usize] = ROW_L
    a[4usize] = 3.0f64; a[5usize] = 2.0f64; b[2usize] = 18.0f64; rt[2usize] = ROW_L
    let _r15: i32 = solve_lp(SENSE_MAX, 3usize, 2usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, false, true, x, y, obj, st)
    // Attack A: perturb x to violate row constraint (x1=4, x2=6 -> 3*4+2*6=24 > 18)
    let orig_x0: f64 = x[0usize]
    x[0usize] = 4.0f64
    let k15_a: bool = verify_kkt(SENSE_MAX, 3usize, 2usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, x, y, errs) == ERR_KKT_PRIMAL_ROW
    // Attack B: perturb x to negative bound violation
    x[0usize] = -0.1f64
    let k15_b: bool = verify_kkt(SENSE_MAX, 3usize, 2usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, x, y, errs) == ERR_KKT_PRIMAL_BND
    // Attack C: suboptimal feasible point (x1=0, x2=0) -> breaks CS / strong duality
    x[0usize] = 0.0f64; let orig_x1: f64 = x[1usize]; x[1usize] = 0.0f64
    let k15_c: i32 = verify_kkt(SENSE_MAX, 3usize, 2usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, x, y, errs)
    let k15_c_ok: bool = k15_c == ERR_KKT_COMP_SLACK || k15_c == ERR_KKT_DUALITY
    x[0usize] = orig_x0; x[1usize] = orig_x1
    // Attack D: wrong dual sign (y1 < 0 for MAX L row)
    let orig_y1: f64 = y[1usize]
    y[1usize] = -1.0f64
    let k15_d: bool = verify_kkt(SENSE_MAX, 3usize, 2usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, x, y, errs) == ERR_KKT_DUAL_SIGN
    // Attack E: dual infeasible A^T y < c (set y = 0)
    y[1usize] = 0.0f64; let orig_y2: f64 = y[2usize]; y[2usize] = 0.0f64
    let k15_e: bool = verify_kkt(SENSE_MAX, 3usize, 2usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, x, y, errs) == ERR_KKT_DUAL_RC
    y[1usize] = orig_y1; y[2usize] = orig_y2
    let ok15: bool = k15_a && k15_b && k15_c_ok && k15_d && k15_e
    if !record_case(15u64, "kkt_negative_controls", ok15, 1505u64, pass_cnt, digest, color) { all_ok = false }

    // 16. 0-1 Knapsack MILP (n=10) exact vs 2^10 brute-force oracle!
    gen_knapsack(16001u64, 10usize, 1usize, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    let m16: usize = meta[0usize]; let n16: usize = meta[1usize]
    let mut bf_opt = alloc<f64>(1usize) in sr
    if m16 > max_m || n16 > max_n || a.len() < m16 * n16 || bf_opt.len() < 1usize { return 1i32 }
    let bf16_ok: bool = bruteforce_binary_milp(SENSE_MAX, m16, n16, a, b, rt, c, bf_opt)
    let r16: i32 = solve_milp(SENSE_MAX, m16, n16, a, b, rt, c, 0.0f64, hl, lb, hu, ub, ii, false, 4096usize, x, obj, st)
    let ok16: bool = bf16_ok && (r16 == STATUS_OPTIMAL) && (abs_f64(obj[0usize] - bf_opt[0usize]) <= 1.0e-6f64)
    if ok16 { kkt_ok_tot = kkt_ok_tot + st[2usize] }
    if !record_case(16u64, "knapsack_01_vs_bruteforce", ok16, fnv1a_obj(16u64, obj[0usize]), pass_cnt, digest, color) { all_ok = false }

    // 17. 2D 0-1 Knapsack MILP (n=12, m=2) exact vs 2^12 brute-force oracle!
    gen_knapsack(17002u64, 12usize, 2usize, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    let m17: usize = meta[0usize]; let n17: usize = meta[1usize]
    if m17 > max_m || n17 > max_n || a.len() < m17 * n17 { return 1i32 }
    let bf17_ok: bool = bruteforce_binary_milp(SENSE_MAX, m17, n17, a, b, rt, c, bf_opt)
    let r17: i32 = solve_milp(SENSE_MAX, m17, n17, a, b, rt, c, 0.0f64, hl, lb, hu, ub, ii, false, 4096usize, x, obj, st)
    let ok17: bool = bf17_ok && (r17 == STATUS_OPTIMAL) && (abs_f64(obj[0usize] - bf_opt[0usize]) <= 1.0e-6f64)
    if ok17 { kkt_ok_tot = kkt_ok_tot + st[2usize] }
    if !record_case(17u64, "knapsack_2d_vs_bruteforce", ok17, fnv1a_obj(17u64, obj[0usize]), pass_cnt, digest, color) { all_ok = false }

    // 18. 4x4 Task Assignment MILP (16 BV, 8 E rows) exact vs 4! permutation brute-force oracle!
    gen_assign_square(18003u64, 4usize, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    let m18: usize = meta[0usize]; let n18: usize = meta[1usize]
    if m18 > max_m || n18 > max_n || a.len() < m18 * n18 { return 1i32 }
    let bf18_opt: f64 = bruteforce_assign_4x4(c)
    let r18: i32 = solve_milp(SENSE_MIN, m18, n18, a, b, rt, c, 0.0f64, hl, lb, hu, ub, ii, false, 4096usize, x, obj, st)
    let ok18: bool = (r18 == STATUS_OPTIMAL) && (abs_f64(obj[0usize] - bf18_opt) <= 1.0e-6f64)
    if ok18 { kkt_ok_tot = kkt_ok_tot + st[2usize] }
    if !record_case(18u64, "assignment_4x4_vs_bruteforce", ok18, fnv1a_obj(18u64, obj[0usize]), pass_cnt, digest, color) { all_ok = false }

    // 19. Resource-Constrained Job Scheduling MILP (n=11, 2 machines + conflicts) exact vs 2^11 brute-force oracle!
    gen_job_sched(19004u64, 11usize, 2usize, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    let m19: usize = meta[0usize]; let n19: usize = meta[1usize]
    if m19 > max_m || n19 > max_n || a.len() < m19 * n19 { return 1i32 }
    let bf19_ok: bool = bruteforce_binary_milp(SENSE_MAX, m19, n19, a, b, rt, c, bf_opt)
    let r19: i32 = solve_milp(SENSE_MAX, m19, n19, a, b, rt, c, 0.0f64, hl, lb, hu, ub, ii, false, 4096usize, x, obj, st)
    let ok19: bool = bf19_ok && (r19 == STATUS_OPTIMAL) && (abs_f64(obj[0usize] - bf_opt[0usize]) <= 1.0e-6f64)
    if ok19 { kkt_ok_tot = kkt_ok_tot + st[2usize] }
    if !record_case(19u64, "job_sched_vs_bruteforce", ok19, fnv1a_obj(19u64, obj[0usize]), pass_cnt, digest, color) { all_ok = false }

    // 20. Capacitated Facility Location MILP (3 facilities x 4 customers) exact vs 2^3 open-subset LP oracle!
    gen_facility(20005u64, 3usize, 4usize, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    let m20: usize = meta[0usize]; let n20: usize = meta[1usize]
    if m20 > max_m || n20 > max_n || a.len() < m20 * n20 { return 1i32 }
    let r20: i32 = solve_milp(SENSE_MIN, m20, n20, a, b, rt, c, 0.0f64, hl, lb, hu, ub, ii, false, 4096usize, x, obj, st)
    let milp20_obj: f64 = obj[0usize]
    let mut bf20_best: f64 = 1.0e200f64
    let mut o_hl = alloc<u8>(max_n) in sr
    let mut o_lb = alloc<f64>(max_n) in sr
    let mut o_hu = alloc<u8>(max_n) in sr
    let mut o_ub = alloc<f64>(max_n) in sr
    let mut st20 = alloc<u64>(5usize) in sr
    if o_hl.len() < max_n || o_lb.len() < max_n || o_hu.len() < max_n || o_ub.len() < max_n || st20.len() < 5usize { return 1i32 }
    for mask in 1u64..8u64 {
      for j in 0usize..n20 { o_hl[j] = hl[j]; o_lb[j] = lb[j]; o_hu[j] = hu[j]; o_ub[j] = ub[j] }
      for f in 0usize..3usize {
        let bv: f64 = if ((mask >> (f as u64)) & 1u64) != 0u64 { 1.0f64 } else { 0.0f64 }
        o_hl[f] = 1u8; o_lb[f] = bv; o_hu[f] = 1u8; o_ub[f] = bv
      }
      let rsub: i32 = solve_lp(SENSE_MIN, m20, n20, a, b, rt, c, 0.0f64, o_hl, o_lb, o_hu, o_ub, false, true, x, y, obj, st20)
      if rsub == STATUS_OPTIMAL && obj[0usize] < bf20_best { bf20_best = obj[0usize] }
    }
    let ok20: bool = (r20 == STATUS_OPTIMAL) && (abs_f64(milp20_obj - bf20_best) <= 1.0e-6f64)
    if ok20 { kkt_ok_tot = kkt_ok_tot + st[2usize] }
    if !record_case(20u64, "facility_loc_vs_bruteforce", ok20, fnv1a_obj(20u64, milp20_obj), pass_cnt, digest, color) { all_ok = false }

    // 21. General Integer MILP (0 <= x_j <= 5, non-binary!) exact vs 6^3 grid brute-force oracle!
    zero_problem(2usize, 3usize, a, b, rt, c, hl, lb, hu, ub, ii)
    c[0usize] = 7.0f64; c[1usize] = 9.0f64; c[2usize] = 6.0f64
    a[0usize] = 2.0f64; a[1usize] = 3.0f64; a[2usize] = 2.0f64; b[0usize] = 13.0f64; rt[0usize] = ROW_L
    a[3usize] = 3.0f64; a[4usize] = 2.0f64; a[5usize] = 1.0f64; b[1usize] = 11.0f64; rt[1usize] = ROW_L
    for j in 0usize..3usize { hu[j] = 1u8; ub[j] = 5.0f64; ii[j] = 1u8 }
    let mut bf21: f64 = -1.0e200f64
    for x0 in 0usize..6usize {
      for x1 in 0usize..6usize {
        for x2 in 0usize..6usize {
          let f0: f64 = x0 as f64; let f1: f64 = x1 as f64; let f2: f64 = x2 as f64
          if 2.0f64 * f0 + 3.0f64 * f1 + 2.0f64 * f2 <= 13.000001f64 && 3.0f64 * f0 + 2.0f64 * f1 + f2 <= 11.000001f64 {
            let v: f64 = 7.0f64 * f0 + 9.0f64 * f1 + 6.0f64 * f2
            if v > bf21 { bf21 = v }
          }
        }
      }
    }
    let r21: i32 = solve_milp(SENSE_MAX, 2usize, 3usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, ii, false, 4096usize, x, obj, st)
    let ok21: bool = (r21 == STATUS_OPTIMAL) && (abs_f64(obj[0usize] - bf21) <= 1.0e-6f64)
    if ok21 { kkt_ok_tot = kkt_ok_tot + st[2usize] }
    if !record_case(21u64, "general_integer_milp_vs_grid", ok21, fnv1a_obj(21u64, obj[0usize]), pass_cnt, digest, color) { all_ok = false }

    // 22. Integer-Infeasible MILP with Feasible Fractional LP Relaxation (2x1 + 2x2 == 1, x in {0,1})
    zero_problem(1usize, 2usize, a, b, rt, c, hl, lb, hu, ub, ii)
    c[0usize] = 1.0f64; c[1usize] = 1.0f64
    a[0usize] = 2.0f64; a[1usize] = 2.0f64; b[0usize] = 1.0f64; rt[0usize] = ROW_E
    hu[0usize] = 1u8; ub[0usize] = 1.0f64; ii[0usize] = 1u8
    hu[1usize] = 1u8; ub[1usize] = 1.0f64; ii[1usize] = 1u8
    let r22_lp: i32 = solve_lp(SENSE_MIN, 1usize, 2usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, false, true, x, y, obj, st)
    let r22_mip: i32 = solve_milp(SENSE_MIN, 1usize, 2usize, a, b, rt, c, 0.0f64, hl, lb, hu, ub, ii, false, 4096usize, x, obj, st)
    let ok22: bool = (r22_lp == STATUS_OPTIMAL) && (r22_mip == STATUS_INFEASIBLE)
    if ok22 { kkt_ok_tot = kkt_ok_tot + 1u64 }
    if !record_case(22u64, "infeasible_milp_feasible_lp", ok22, 2201u64, pass_cnt, digest, color) { all_ok = false }

    // 23. Transportation LP 5x6 + KKT verify
    gen_transport(23008u64, 5usize, 6usize, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    let m23: usize = meta[0usize]; let n23: usize = meta[1usize]
    if m23 > max_m || n23 > max_n || a.len() < m23 * n23 { return 1i32 }
    let r23: i32 = solve_lp(SENSE_MIN, m23, n23, a, b, rt, c, 0.0f64, hl, lb, hu, ub, false, true, x, y, obj, st)
    let ok23: bool = (r23 == STATUS_OPTIMAL) && (st[4usize] == 1u64)
    if ok23 { kkt_ok_tot = kkt_ok_tot + 1u64 }
    if !record_case(23u64, "transportation_5x6_lp_kkt", ok23, fnv1a_obj(23u64, obj[0usize]), pass_cnt, digest, color) { all_ok = false }

    // 24. Blending LP + KKT verify
    gen_blending(24009u64, 16usize, 6usize, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    let m24: usize = meta[0usize]; let n24: usize = meta[1usize]
    if m24 > max_m || n24 > max_n || a.len() < m24 * n24 { return 1i32 }
    let r24: i32 = solve_lp(SENSE_MAX, m24, n24, a, b, rt, c, 0.0f64, hl, lb, hu, ub, false, true, x, y, obj, st)
    let ok24: bool = (r24 == STATUS_OPTIMAL) && (st[4usize] == 1u64)
    if ok24 { kkt_ok_tot = kkt_ok_tot + 1u64 }
    if !record_case(24u64, "blending_refinery_lp_kkt", ok24, fnv1a_obj(24u64, obj[0usize]), pass_cnt, digest, color) { all_ok = false }

    // 25. Negative Controls: 11 Corrupt MPS Attacks MUST fail closed!
    let m25_1: bool = check_mps_err("ROWS\n N OBJ\nCOLUMNS\n X1 OBJ 1\nENDATA\n", ERR_SYNTAX)
    let m25_2: bool = check_mps_err("NAME P\nROWS\n N OBJ\nCOLUMNS\n X1 OBJ 1\n", ERR_MISSING_ENDATA)
    let m25_3: bool = check_mps_err("NAME P\nROWS\n L R1\nCOLUMNS\n X1 R1 1\nENDATA\n", ERR_NO_OBJ)
    let m25_4: bool = check_mps_err("NAME P\nROWS\n N OBJ\n X R1\nCOLUMNS\n X1 OBJ 1\nENDATA\n", ERR_ROW_TYPE)
    let m25_5: bool = check_mps_err("NAME P\nROWS\n N OBJ\n L R1\n L R1\nCOLUMNS\n X1 OBJ 1\nENDATA\n", ERR_DUP_ROW)
    let m25_6: bool = check_mps_err("NAME P\nROWS\n N OBJ\nCOLUMNS\n X1 NOPE 1\nENDATA\n", ERR_UNKNOWN_ROW)
    let m25_7: bool = check_mps_err("NAME P\nROWS\n N OBJ\nCOLUMNS\n X1 OBJ 1\nBOUNDS\n UP B1 NOPE 5\nENDATA\n", ERR_UNKNOWN_COL)
    let m25_8: bool = check_mps_err("NAME P\nROWS\n N OBJ\nCOLUMNS\n X1 OBJ 1.2.3\nENDATA\n", ERR_BAD_NUM)
    let m25_9: bool = check_mps_err("NAME P\nROWS\n N OBJ\nCOLUMNS\n X1 OBJ NaN\nENDATA\n", ERR_BAD_NUM)
    let m25_10: bool = check_mps_err("NAME P\nROWS\n N OBJ\nCOLUMNS\n X1 OBJ 1\nBOUNDS\n ZZ B1 X1 5\nENDATA\n", ERR_BOUND_TYPE)
    // Embedded NUL byte
    let mut nbuf = alloc<u8>(64usize) in sr
    let nlen: usize = copy_str_to_buf("NAME P\nROWS\n N OBJ\nCOLUMNS\n X1 OBJ 1\nENDATA\n", nbuf, 0usize)
    nbuf[10usize] = 0u8
    if nlen > nbuf.len() { return 1i32 }
    let m25_11: bool = parse_mps(nbuf, nlen, 32usize, 32usize, meta, ooff, a, b, rt, c, hl, lb, hu, ub, ii, rn, rl, cn, cl) == ERR_NUL_BYTE
    let ok25: bool = m25_1 && m25_2 && m25_3 && m25_4 && m25_5 && m25_6 && m25_7 && m25_8 && m25_9 && m25_10 && m25_11
    if !record_case(25u64, "corrupt_mps_fail_closed", ok25, 2511u64, pass_cnt, digest, color) { all_ok = false }

    // 26. 1c vs 15c par for Determinism on 16-instance mixed LP + MILP block
    let mut ok26: bool = true
    let mut h26_1c: u64 = FNV_OFFSET
    let mut h26_par: u64 = FNV_OFFSET
    region pr26 {
      let mut s1 = alloc<i32>(16usize) in pr26
      let mut o1 = alloc<f64>(16usize) in pr26
      let mut p1 = alloc<u64>(16usize) in pr26
      let mut n1 = alloc<u64>(16usize) in pr26
      let mut k1 = alloc<u64>(16usize) in pr26
      let mut r1 = alloc<i32>(16usize) in pr26
      let mut s2 = alloc<i32>(16usize) in pr26
      let mut o2 = alloc<f64>(16usize) in pr26
      let mut p2 = alloc<u64>(16usize) in pr26
      let mut n2 = alloc<u64>(16usize) in pr26
      let mut k2 = alloc<u64>(16usize) in pr26
      let mut r2 = alloc<i32>(16usize) in pr26
      for i in 0usize..16usize {
        bench_run_one(i, s1, o1, p1, n1, k1, r1, i)
      }
      par for i in 0usize..16usize {
        region loc {
          let mut ls = alloc<i32>(1usize) in loc
          let mut lo = alloc<f64>(1usize) in loc
          let mut lp = alloc<u64>(1usize) in loc
          let mut ln = alloc<u64>(1usize) in loc
          let mut lk = alloc<u64>(1usize) in loc
          let mut lr = alloc<i32>(1usize) in loc
          bench_run_one(i, ls, lo, lp, ln, lk, lr, 0usize)
          s2[i] = ls[0usize]; o2[i] = lo[0usize]; p2[i] = lp[0usize]
          n2[i] = ln[0usize]; k2[i] = lk[0usize]; r2[i] = lr[0usize]
        }
      }
      for i in 0usize..16usize {
        if r1[i] != OK || r2[i] != OK || s1[i] != s2[i] || abs_f64(o1[i] - o2[i]) > 1.0e-9f64 {
          ok26 = false
        }
        kkt_ok_tot = kkt_ok_tot + k1[i]
        h26_1c = fnv1a_u64(h26_1c, s1[i] as u64)
        h26_1c = fnv1a_obj(h26_1c, o1[i])
        h26_par = fnv1a_u64(h26_par, s2[i] as u64)
        h26_par = fnv1a_obj(h26_par, o2[i])
      }
      if h26_1c != h26_par { ok26 = false }
    }
    if !record_case(26u64, "par_1c_vs_15c_determinism", ok26, h26_1c, pass_cnt, digest, color) { all_ok = false }

    stdout_esc(color, if all_ok { "[38;2;80;220;140m" } else { "[38;2;255;90;90m" })
    stdout_str(if all_ok { "PASS" } else { "FAIL" })
    stdout_esc(color, "[0m")
    stdout_str(" "); stdout_u64(pass_cnt[0usize]); stdout_str("/26")
    stdout_str(" kkt_verified="); stdout_u64(kkt_ok_tot)
    stdout_str(" digest="); stdout_hex64(digest[0usize])
    stdout_str("\n")
    return if all_ok { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 11. CLI Entrypoint (solve, verify, gen, selftest, bench)
// ============================================================================

fn print_usage(color: bool) -> () {
  stdout_esc(color, "[1m")
  stdout_str("phase_simplex - Pure-Phase Two-Phase Simplex LP & Branch-and-Bound MILP Solver\n")
  stdout_esc(color, "[0m")
  stdout_str("Usage:\n")
  stdout_str("  phase_simplex solve <file.mps> [--cert <sol.txt>] [--bland] [--stats] [--no-color]\n")
  stdout_str("  phase_simplex verify <file.mps> <sol.txt> [--no-color]\n")
  stdout_str("  phase_simplex gen <beale|blend|diet|transport|knapsack|sched|assign|facility> <n> [--seed <u64>] [-o <file.mps>] [--no-color]\n")
  stdout_str("  phase_simplex selftest [--no-color]\n")
  stdout_str("  phase_simplex bench [--instances 256] [--jobs 1|15] [--no-color]\n")
}

fn cmd_solve_file(
  mps_path: &[u8], mps_plen: usize,
  cert_path: &[u8], cert_plen: usize,
  force_bland: bool, show_stats: bool, color: bool
) -> i32 {
  region cr {
    let mut fbuf = alloc<u8>(MAX_FILE_BYTES) in cr
    let mut flen = alloc<usize>(1usize) in cr
    let frc: i32 = read_file_bytes(mps_path, mps_plen, fbuf, flen)
    if frc != OK {
      stderr_str("phase_simplex error: "); stderr_str(err_name(frc)); stderr_str("\n")
      return 1i32
    }

    let mut meta = alloc<usize>(4usize) in cr
    let mut ooff = alloc<f64>(1usize) in cr
    let mut a = alloc<f64>(CLI_MAX_M * CLI_MAX_N) in cr
    let mut b = alloc<f64>(CLI_MAX_M) in cr
    let mut rt = alloc<u8>(CLI_MAX_M) in cr
    let mut c = alloc<f64>(CLI_MAX_N) in cr
    let mut hl = alloc<u8>(CLI_MAX_N) in cr
    let mut lb = alloc<f64>(CLI_MAX_N) in cr
    let mut hu = alloc<u8>(CLI_MAX_N) in cr
    let mut ub = alloc<f64>(CLI_MAX_N) in cr
    let mut ii = alloc<u8>(CLI_MAX_N) in cr
    let mut rn = alloc<u8>(CLI_MAX_M * NAME_STRIDE) in cr
    let mut rl = alloc<u8>(CLI_MAX_M) in cr
    let mut cn = alloc<u8>(CLI_MAX_N * NAME_STRIDE) in cr
    let mut cl = alloc<u8>(CLI_MAX_N) in cr
    let fl: usize = flen[0usize]
    if fl > fbuf.len() || meta.len() < 4usize || ooff.len() < 1usize ||
       a.len() < CLI_MAX_M * CLI_MAX_N || b.len() < CLI_MAX_M || rt.len() < CLI_MAX_M ||
       c.len() < CLI_MAX_N || hl.len() < CLI_MAX_N || lb.len() < CLI_MAX_N ||
       hu.len() < CLI_MAX_N || ub.len() < CLI_MAX_N || ii.len() < CLI_MAX_N ||
       rl.len() < CLI_MAX_M || cl.len() < CLI_MAX_N {
      stderr_str("phase_simplex error: ERR_CAPACITY\n")
      return 1i32
    }

    let prc: i32 = parse_mps(fbuf, fl, CLI_MAX_M, CLI_MAX_N, meta, ooff, a, b, rt, c, hl, lb, hu, ub, ii, rn, rl, cn, cl)
    if prc != OK {
      stderr_str("phase_simplex error: "); stderr_str(err_name(prc)); stderr_str("\n")
      return 1i32
    }

    let m: usize = meta[0usize]
    let n: usize = meta[1usize]
    let sense: u8 = meta[2usize] as u8
    let is_milp: bool = meta[3usize] == 1usize
    if m > CLI_MAX_M || n > CLI_MAX_N {
      stderr_str("phase_simplex error: ERR_CAPACITY\n")
      return 1i32
    }

    let mut x = alloc<f64>(n) in cr
    let mut y = alloc<f64>(if m > 0usize { m } else { 1usize }) in cr
    let mut obj = alloc<f64>(1usize) in cr
    let mut st = alloc<u64>(5usize) in cr
    if x.len() < n || y.len() < m || obj.len() < 1usize || st.len() < 5usize ||
       a.len() < m * n || b.len() < m || rt.len() < m ||
       c.len() < n || hl.len() < n || lb.len() < n || hu.len() < n || ub.len() < n || ii.len() < n {
      stderr_str("phase_simplex error: ERR_CAPACITY\n")
      return 1i32
    }

    let t0: u64 = now_ns()
    let rc: i32 = if is_milp {
      solve_milp(sense, m, n, a, b, rt, c, ooff[0usize], hl, lb, hu, ub, ii, force_bland, 16384usize, x, obj, st)
    } else {
      solve_lp(sense, m, n, a, b, rt, c, ooff[0usize], hl, lb, hu, ub, force_bland, true, x, y, obj, st)
    }
    let t1: u64 = now_ns()

    if rc != STATUS_OPTIMAL && rc != STATUS_INFEASIBLE && rc != STATUS_UNBOUNDED {
      stderr_str("phase_simplex error: "); stderr_str(err_name(rc)); stderr_str("\n")
      return 1i32
    }

    if rc == STATUS_OPTIMAL {
      if cert_plen > 0usize {
        let mut cbuf = alloc<u8>(MAX_FILE_BYTES) in cr
        let mut clen = alloc<usize>(1usize) in cr
        let s_rc: i32 = serialize_cert(is_milp, sense, m, n, obj[0usize], x, y, cbuf, clen)
        if s_rc != OK {
          stderr_str("phase_simplex error: "); stderr_str(err_name(s_rc)); stderr_str("\n")
          return 1i32
        }
        let w_rc: i32 = write_file_bytes(cert_path, cert_plen, cbuf, clen[0usize])
        if w_rc != OK {
          stderr_str("phase_simplex error: "); stderr_str(err_name(w_rc)); stderr_str("\n")
          return 1i32
        }
      }
      stdout_esc(color, "[38;2;80;220;140m")
      stdout_str("STATUS OPTIMAL")
      stdout_esc(color, "[0m")
      stdout_str(" mode="); stdout_str(if is_milp { "MILP" } else { "LP" })
      stdout_str(" sense="); stdout_str(if sense == SENSE_MAX { "MAX" } else { "MIN" })
      stdout_str(" obj="); stdout_f64_6(obj[0usize])
      if is_milp {
        stdout_str(" milp=VERIFIED kkt_nodes="); stdout_u64(st[2usize])
      } else {
        stdout_str(" kkt=VERIFIED")
      }
      stdout_str("\n")
    } else {
      stdout_esc(color, "[38;2;255;180;80m")
      stdout_str("STATUS "); stdout_str(status_name(rc))
      stdout_esc(color, "[0m")
      stdout_str(" mode="); stdout_str(if is_milp { "MILP" } else { "LP" })
      stdout_str("\n")
    }

    if show_stats {
      let ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
      stdout_str("stats m="); stdout_u64(m as u64)
      stdout_str(" n="); stdout_u64(n as u64)
      if is_milp {
        stdout_str(" bnb_nodes="); stdout_u64(st[0usize])
        stdout_str(" pivots="); stdout_u64(st[1usize])
        stdout_str(" pruned_bnd="); stdout_u64(st[3usize])
        stdout_str(" pruned_inf="); stdout_u64(st[4usize])
      } else {
        stdout_str(" pivots="); stdout_u64(st[0usize])
        stdout_str(" flips="); stdout_u64(st[1usize])
        stdout_str(" bland="); stdout_u64(st[2usize])
      }
      stdout_str(" solve_ms="); stdout_f64_2(ms)
      stdout_str("\n")
    }
    return 0i32
  }
}

fn cmd_verify_files(
  mps_path: &[u8], mps_plen: usize,
  cert_path: &[u8], cert_plen: usize,
  color: bool
) -> i32 {
  region vr {
    let mut mbuf = alloc<u8>(MAX_FILE_BYTES) in vr
    let mut mlen = alloc<usize>(1usize) in vr
    let rc1: i32 = read_file_bytes(mps_path, mps_plen, mbuf, mlen)
    if rc1 != OK {
      stderr_str("phase_simplex error: "); stderr_str(err_name(rc1)); stderr_str("\n")
      return 1i32
    }
    let mut cbuf = alloc<u8>(MAX_FILE_BYTES) in vr
    let mut clen = alloc<usize>(1usize) in vr
    let rc2: i32 = read_file_bytes(cert_path, cert_plen, cbuf, clen)
    if rc2 != OK {
      stderr_str("phase_simplex error: "); stderr_str(err_name(rc2)); stderr_str("\n")
      return 1i32
    }

    let mut meta = alloc<usize>(4usize) in vr
    let mut ooff = alloc<f64>(1usize) in vr
    let mut a = alloc<f64>(CLI_MAX_M * CLI_MAX_N) in vr
    let mut b = alloc<f64>(CLI_MAX_M) in vr
    let mut rt = alloc<u8>(CLI_MAX_M) in vr
    let mut c = alloc<f64>(CLI_MAX_N) in vr
    let mut hl = alloc<u8>(CLI_MAX_N) in vr
    let mut lb = alloc<f64>(CLI_MAX_N) in vr
    let mut hu = alloc<u8>(CLI_MAX_N) in vr
    let mut ub = alloc<f64>(CLI_MAX_N) in vr
    let mut ii = alloc<u8>(CLI_MAX_N) in vr
    let mut rn = alloc<u8>(CLI_MAX_M * NAME_STRIDE) in vr
    let mut rl = alloc<u8>(CLI_MAX_M) in vr
    let mut cn = alloc<u8>(CLI_MAX_N * NAME_STRIDE) in vr
    let mut cl = alloc<u8>(CLI_MAX_N) in vr
    let ml: usize = mlen[0usize]
    if ml > mbuf.len() || meta.len() < 4usize || ooff.len() < 1usize ||
       a.len() < CLI_MAX_M * CLI_MAX_N || b.len() < CLI_MAX_M || rt.len() < CLI_MAX_M ||
       c.len() < CLI_MAX_N || hl.len() < CLI_MAX_N || lb.len() < CLI_MAX_N ||
       hu.len() < CLI_MAX_N || ub.len() < CLI_MAX_N || ii.len() < CLI_MAX_N ||
       rl.len() < CLI_MAX_M || cl.len() < CLI_MAX_N {
      stderr_str("phase_simplex error: ERR_CAPACITY\n")
      return 1i32
    }

    let prc: i32 = parse_mps(mbuf, ml, CLI_MAX_M, CLI_MAX_N, meta, ooff, a, b, rt, c, hl, lb, hu, ub, ii, rn, rl, cn, cl)
    if prc != OK {
      stderr_str("phase_simplex error: "); stderr_str(err_name(prc)); stderr_str("\n")
      return 1i32
    }

    let m: usize = meta[0usize]
    let n: usize = meta[1usize]
    let sense: u8 = meta[2usize] as u8
    let is_milp: bool = meta[3usize] == 1usize
    if m > CLI_MAX_M || n > CLI_MAX_N {
      stderr_str("phase_simplex error: ERR_CAPACITY\n")
      return 1i32
    }

    let mut x = alloc<f64>(n) in vr
    let mut y = alloc<f64>(if m > 0usize { m } else { 1usize }) in vr
    let mut cert_obj = alloc<f64>(1usize) in vr
    let cl_len: usize = clen[0usize]
    if x.len() < n || y.len() < m || cert_obj.len() < 1usize || cl_len > cbuf.len() ||
       a.len() < m * n || b.len() < m || rt.len() < m ||
       c.len() < n || hl.len() < n || lb.len() < n || hu.len() < n || ub.len() < n || ii.len() < n {
      stderr_str("phase_simplex error: ERR_CAPACITY\n")
      return 1i32
    }
    let crc: i32 = parse_cert(cbuf, cl_len, m, n, is_milp, cert_obj, x, y)
    if crc != OK {
      stderr_str("phase_simplex cert error: "); stderr_str(err_name(crc)); stderr_str("\n")
      return 1i32
    }

    let mut calc_obj: f64 = ooff[0usize]
    for j in 0usize..n { calc_obj = calc_obj + c[j] * x[j] }
    let obj_sc: f64 = max_f64(1.0f64, abs_f64(calc_obj))
    if abs_f64(calc_obj - cert_obj[0usize]) > EPS_KKT * obj_sc {
      stderr_str("phase_simplex verify error: ERR_KKT_DUALITY\n")
      return 1i32
    }

    if is_milp {
      let vrc: i32 = verify_milp_solution(m, n, a, b, rt, hl, lb, hu, ub, ii, x)
      if vrc != OK {
        stderr_str("phase_simplex verify error: "); stderr_str(err_name(vrc)); stderr_str("\n")
        return 1i32
      }
      stdout_esc(color, "[38;2;80;220;140m")
      stdout_str("VERIFIED")
      stdout_esc(color, "[0m")
      stdout_str(" mode=MILP obj="); stdout_f64_6(calc_obj)
      stdout_str("\n")
    } else {
      let mut errs = alloc<f64>(3usize) in vr
      let krc: i32 = verify_kkt(sense, m, n, a, b, rt, c, ooff[0usize], hl, lb, hu, ub, x, y, errs)
      if krc != OK {
        stderr_str("phase_simplex verify error: "); stderr_str(err_name(krc)); stderr_str("\n")
        return 1i32
      }
      stdout_esc(color, "[38;2;80;220;140m")
      stdout_str("VERIFIED")
      stdout_esc(color, "[0m")
      stdout_str(" mode=LP obj="); stdout_f64_6(calc_obj)
      stdout_str(" duality_gap="); stdout_f64_6(errs[2usize])
      stdout_str("\n")
    }
    return 0i32
  }
}

fn cmd_gen(
  fam: &[u8], flen: usize, param: usize, seed: u64,
  out_path: &[u8], out_plen: usize
) -> i32 {
  region gr {
    let mut meta = alloc<usize>(4usize) in gr
    let mut a = alloc<f64>(CLI_MAX_M * CLI_MAX_N) in gr
    let mut b = alloc<f64>(CLI_MAX_M) in gr
    let mut rt = alloc<u8>(CLI_MAX_M) in gr
    let mut c = alloc<f64>(CLI_MAX_N) in gr
    let mut hl = alloc<u8>(CLI_MAX_N) in gr
    let mut lb = alloc<f64>(CLI_MAX_N) in gr
    let mut hu = alloc<u8>(CLI_MAX_N) in gr
    let mut ub = alloc<f64>(CLI_MAX_N) in gr
    let mut ii = alloc<u8>(CLI_MAX_N) in gr
    let mut rn = alloc<u8>(CLI_MAX_M * NAME_STRIDE) in gr
    let mut rl = alloc<u8>(CLI_MAX_M) in gr
    let mut cn = alloc<u8>(CLI_MAX_N * NAME_STRIDE) in gr
    let mut cl = alloc<u8>(CLI_MAX_N) in gr

    let mut pname: str = "GEN"
    if a.len() < CLI_MAX_M * CLI_MAX_N || b.len() < CLI_MAX_M || rt.len() < CLI_MAX_M ||
       c.len() < CLI_MAX_N || hl.len() < CLI_MAX_N || lb.len() < CLI_MAX_N ||
       hu.len() < CLI_MAX_N || ub.len() < CLI_MAX_N || ii.len() < CLI_MAX_N ||
       rl.len() < CLI_MAX_M || cl.len() < CLI_MAX_N || meta.len() < 4usize {
      stderr_str("phase_simplex error: ERR_CAPACITY\n")
      return 1i32
    }
    if arg_eq(fam, flen, "beale") {
      pname = "BEALE"
      gen_beale(seed, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    } else if arg_eq(fam, flen, "blend") {
      if param > 120usize { stderr_str("phase_simplex: blend n too large\n"); return 1i32 }
      pname = "BLENDING"
      let ns: usize = if param >= 6usize { param / 3usize } else { 2usize }
      if a.len() < (2usize * ns + 2usize) * (param + 2usize) || b.len() < 2usize * ns + 2usize || rt.len() < 2usize * ns + 2usize {
        stderr_str("phase_simplex error: ERR_CAPACITY\n"); return 1i32
      }
      gen_blending(seed, param, ns, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    } else if arg_eq(fam, flen, "diet") {
      if param > 120usize { stderr_str("phase_simplex: diet n too large\n"); return 1i32 }
      pname = "DIET"
      let nn: usize = if param >= 4usize { param / 2usize } else { 2usize }
      if a.len() < (nn + 4usize) * param || b.len() < nn + 4usize || rt.len() < nn + 4usize {
        stderr_str("phase_simplex error: ERR_CAPACITY\n"); return 1i32
      }
      gen_diet(seed, nn, param, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    } else if arg_eq(fam, flen, "transport") {
      if param > 18usize { stderr_str("phase_simplex: transport n too large\n"); return 1i32 }
      pname = "TRANSPORT"
      gen_transport(seed, param, param + 1usize, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    } else if arg_eq(fam, flen, "knapsack") {
      if param > 120usize { stderr_str("phase_simplex: knapsack n too large\n"); return 1i32 }
      pname = "KNAPSACK"
      gen_knapsack(seed, param, 2usize, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    } else if arg_eq(fam, flen, "sched") {
      if param > 120usize { stderr_str("phase_simplex: sched n too large\n"); return 1i32 }
      pname = "JOBSCHED"
      gen_job_sched(seed, param, 3usize, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    } else if arg_eq(fam, flen, "assign") {
      if param > 16usize { stderr_str("phase_simplex: assign n too large\n"); return 1i32 }
      pname = "ASSIGN"
      gen_assign_square(seed, param, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    } else if arg_eq(fam, flen, "facility") {
      if param > 12usize { stderr_str("phase_simplex: facility n too large\n"); return 1i32 }
      pname = "FACILITY"
      gen_facility(seed, param, param + 2usize, meta, a, b, rt, c, hl, lb, hu, ub, ii)
    } else {
      stderr_str("phase_simplex: unknown generator family\n")
      return 2i32
    }

    let gm: usize = meta[0usize]
    let gn: usize = meta[1usize]
    fill_default_names(gm, gn, rn, rl, cn, cl)
    let mut obuf = alloc<u8>(MAX_FILE_BYTES) in gr
    let mut olen = alloc<usize>(1usize) in gr
    if a.len() < gm * gn || b.len() < gm || rt.len() < gm ||
       c.len() < gn || hl.len() < gn || lb.len() < gn ||
       hu.len() < gn || ub.len() < gn || ii.len() < gn ||
       rl.len() < gm || cl.len() < gn || olen.len() < 1usize {
      stderr_str("phase_simplex error: ERR_CAPACITY\n")
      return 1i32
    }
    let s_rc: i32 = serialize_mps(
      pname, meta[2usize] as u8, gm, gn,
      a, b, rt, c, 0.0f64, hl, lb, hu, ub, ii,
      rn, rl, cn, cl, obuf, olen
    )
    if s_rc != OK {
      stderr_str("phase_simplex error: "); stderr_str(err_name(s_rc)); stderr_str("\n")
      return 1i32
    }
    if out_plen > 0usize {
      let w_rc: i32 = write_file_bytes(out_path, out_plen, obuf, olen[0usize])
      if w_rc != OK {
        stderr_str("phase_simplex error: "); stderr_str(err_name(w_rc)); stderr_str("\n")
        return 1i32
      }
    } else {
      let _w: i64 = write_stdout_bytes(&obuf[0usize..olen[0usize]])
    }
    return 0i32
  }
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos1_len: usize = 0usize
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut pos2_len: usize = 0usize
    let mut cert_p = alloc<u8>(4096usize) in mr
    let mut cert_plen: usize = 0usize
    let mut out_p = alloc<u8>(4096usize) in mr
    let mut out_plen: usize = 0usize

    let mut force_bland: bool = false
    let mut show_stats: bool = false
    let mut want_help: bool = false
    let mut n_inst: usize = 256usize
    let mut jobs: usize = 1usize
    let mut seed: u64 = 42u64

    let mut ai: usize = 1usize
    while ai < argc {
      let ni: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if ni < 0i64 { 0usize } else { ni as usize }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--bland") {
        force_bland = true
      } else if arg_eq(tmp, n, "--stats") {
        show_stats = true
      } else if arg_eq(tmp, n, "--cert") {
        if ai + 1usize >= argc { stderr_str("phase_simplex: --cert requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if vn == 0usize || vn > 4096usize { stderr_str("phase_simplex: invalid --cert path\n"); return 2i32 }
        for i in 0usize..vn { cert_p[i] = tmp[i] }
        cert_plen = vn
      } else if arg_eq(tmp, n, "-o") {
        if ai + 1usize >= argc { stderr_str("phase_simplex: -o requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if vn == 0usize || vn > 4096usize { stderr_str("phase_simplex: invalid -o path\n"); return 2i32 }
        for i in 0usize..vn { out_p[i] = tmp[i] }
        out_plen = vn
      } else if arg_eq(tmp, n, "--instances") {
        if ai + 1usize >= argc { stderr_str("phase_simplex: --instances requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 || pv > 4096i64 { stderr_str("phase_simplex: invalid --instances\n"); return 2i32 }
        n_inst = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_simplex: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 || pv > 64i64 { stderr_str("phase_simplex: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if arg_eq(tmp, n, "--seed") {
        if ai + 1usize >= argc { stderr_str("phase_simplex: --seed requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv < 0i64 { stderr_str("phase_simplex: invalid --seed\n"); return 2i32 }
        seed = pv as u64
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_simplex: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 64usize { stderr_str("phase_simplex: unknown command\n"); return 2i32 }
        for i in 0usize..n { cmd[i] = tmp[i] }
        cmd_len = n
      } else if pos1_len == 0usize {
        if n > 4096usize { stderr_str("phase_simplex: argument too long\n"); return 2i32 }
        for i in 0usize..n { pos1[i] = tmp[i] }
        pos1_len = n
      } else if pos2_len == 0usize {
        if n > 4096usize { stderr_str("phase_simplex: argument too long\n"); return 2i32 }
        for i in 0usize..n { pos2[i] = tmp[i] }
        pos2_len = n
      } else {
        stderr_str("phase_simplex: unexpected argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_usage(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len > 0usize { stderr_str("phase_simplex: selftest takes no positional args\n"); return 2i32 }
      return cmd_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len > 0usize { stderr_str("phase_simplex: bench takes no positional args\n"); return 2i32 }
      return cmd_bench(n_inst, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "solve") {
      if pos1_len == 0usize || pos2_len > 0usize { stderr_str("phase_simplex: solve requires <file.mps>\n"); return 2i32 }
      return cmd_solve_file(pos1, pos1_len, cert_p, cert_plen, force_bland, show_stats, color)
    }
    if arg_eq(cmd, cmd_len, "verify") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_simplex: verify requires <file.mps> <sol.txt>\n"); return 2i32 }
      return cmd_verify_files(pos1, pos1_len, pos2, pos2_len, color)
    }
    if arg_eq(cmd, cmd_len, "gen") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_simplex: gen requires <family> <n>\n"); return 2i32 }
      let pv: i64 = parse_u64_arg(pos2, pos2_len)
      if pv <= 0i64 || pv > 1000i64 { stderr_str("phase_simplex: invalid generator parameter\n"); return 2i32 }
      return cmd_gen(pos1, pos1_len, pv as usize, seed, out_p, out_plen)
    }

    stderr_str("phase_simplex: unknown command\n")
    return 2i32
  }
}
