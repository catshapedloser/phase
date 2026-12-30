// phase_sparse.ph
// Pure-Phase zero-unsafe CSR/CSC Sparse Linear Algebra Engine:
//   - Fail-closed Matrix Market (.mtx coordinate real general/symmetric) parser & writer
//     (comments %, 1-based->0-based, symmetric lower-triangle mirroring, duplicate summation,
//      strict rejection of malformed headers, OOB indices, wrong nnz count, NaN/Inf, NUL)
//   - Core CSR/CSC operations: O(n+nnz) CSR<->CSC transpose, symmetry verification,
//     row-parallel SpMV (#tile(15) par for), fused SpMV+dot & vector kernels,
//     exact Gustavson symbolic+numeric SpGEMM (C = A * B, 1c & 15c par for),
//     independent residual check ||b - A*x||_2 / ||b||_2
//   - Iterative solvers (all fail closed on non-convergence, breakdown, non-SPD, dim mismatch):
//       * Unpreconditioned Conjugate Gradient (CG)
//       * Jacobi-Preconditioned CG (fused 3-pass parallel PCG)
//       * IC(0) Incomplete Cholesky PCG (exact sparse L*L^T zero-fill factorization,
//         U = L^T CSR transpose, forward/back triangular solves, 3x-5x fewer iters)
//       * BiCGSTAB (van der Vorst 1992, optional Jacobi preconditioning) for non-symmetric
//         advection-diffusion sparse systems
//   - 24-case comprehensive selftest & 250k-unknown 3D Poisson matched-core benchmark.
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// getenv, strlen) and GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd}

// ============================================================================
// 1. Constants, Status & Error Codes
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_NUL_BYTE: i32 = -2i32
const ERR_MTX_HEADER: i32 = -3i32
const ERR_MTX_UNSUPPORTED: i32 = -4i32
const ERR_MTX_DIM: i32 = -5i32
const ERR_MTX_ENTRY: i32 = -6i32
const ERR_MTX_OOB: i32 = -7i32
const ERR_MTX_NNZ_COUNT: i32 = -8i32
const ERR_MTX_BAD_FLOAT: i32 = -9i32
const ERR_MTX_UPPER_SYMM: i32 = -10i32
const ERR_CAPACITY: i32 = -11i32
const ERR_DIM_MISMATCH: i32 = -12i32
const ERR_NON_SPD: i32 = -13i32
const ERR_ZERO_PIVOT: i32 = -14i32
const ERR_BREAKDOWN: i32 = -15i32
const ERR_MAX_ITER: i32 = -16i32
const ERR_RESIDUAL_FAIL: i32 = -17i32
const ERR_RHS_SYNTAX: i32 = -18i32

const SOLVER_CG: i32 = 0i32
const SOLVER_PCG_JACOBI: i32 = 1i32
const SOLVER_PCG_IC0: i32 = 2i32
const SOLVER_BICGSTAB: i32 = 3i32
const SOLVER_BICGSTAB_JACOBI: i32 = 4i32

const NONE_U32: u32 = 4294967295u32
const MAX_MTX_FILE_BYTES: usize = 268435456usize
const MAX_MTX_DIM: usize = 20000000usize
const MAX_MTX_NNZ: usize = 100000000usize
const PAR_BLOCKS: usize = 15usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const EPS_DIAG: f64 = 1.0e-15f64
const EPS_BREAK: f64 = 1.0e-30f64
const EPS_SYMM: f64 = 1.0e-11f64

// ============================================================================
// 2. Math, I/O, ANSI (NO_COLOR), Hashing, Formatting & Parsing
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_MTX_HEADER { return "ERR_MTX_HEADER" }
  if rc == ERR_MTX_UNSUPPORTED { return "ERR_MTX_UNSUPPORTED" }
  if rc == ERR_MTX_DIM { return "ERR_MTX_DIM" }
  if rc == ERR_MTX_ENTRY { return "ERR_MTX_ENTRY" }
  if rc == ERR_MTX_OOB { return "ERR_MTX_OOB" }
  if rc == ERR_MTX_NNZ_COUNT { return "ERR_MTX_NNZ_COUNT" }
  if rc == ERR_MTX_BAD_FLOAT { return "ERR_MTX_BAD_FLOAT" }
  if rc == ERR_MTX_UPPER_SYMM { return "ERR_MTX_UPPER_SYMM" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_DIM_MISMATCH { return "ERR_DIM_MISMATCH" }
  if rc == ERR_NON_SPD { return "ERR_NON_SPD" }
  if rc == ERR_ZERO_PIVOT { return "ERR_ZERO_PIVOT" }
  if rc == ERR_BREAKDOWN { return "ERR_BREAKDOWN" }
  if rc == ERR_MAX_ITER { return "ERR_MAX_ITER" }
  if rc == ERR_RESIDUAL_FAIL { return "ERR_RESIDUAL_FAIL" }
  if rc == ERR_RHS_SYNTAX { return "ERR_RHS_SYNTAX" }
  "ERR_UNKNOWN"
}

fn solver_name(sid: i32) -> str {
  if sid == SOLVER_CG { return "cg" }
  if sid == SOLVER_PCG_JACOBI { return "pcg-jacobi" }
  if sid == SOLVER_PCG_IC0 { return "pcg-ic0" }
  if sid == SOLVER_BICGSTAB { return "bicgstab" }
  if sid == SOLVER_BICGSTAB_JACOBI { return "bicgstab-jacobi" }
  "unknown"
}

fn abs_f64(x: f64) -> f64 {
  if x < 0.0f64 { return 0.0f64 - x }
  return x
}

fn max_f64(a: f64, b: f64) -> f64 {
  if a > b { return a }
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

fn round_i64_f64(x: f64) -> i64 {
  if x >= 0.0f64 { return floor_f64(x + 0.5f64) as i64 }
  return 0i64 - (floor_f64(0.5f64 - x) as i64)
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
  if abs_f64(x) < 1.0e-15f64 { x = 0.0f64 }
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
    let mut fbuf = alloc<u8>(20usize) in r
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

fn write_f64_sci(buf: &mut [u8], off: usize, v_in: f64, sig_decs: usize) -> usize {
  let mut p: usize = off
  let mut x: f64 = v_in
  if !is_finite_f64(x) {
    return copy_str_to_buf("0.00e+00", buf, off)
  }
  if x == 0.0f64 {
    p = p + copy_str_to_buf("0", buf, p)
    if sig_decs > 0usize {
      if p < buf.len() { buf[p] = 46u8 }
      p = p + 1usize
      for _i in 0usize..sig_decs {
        if p < buf.len() { buf[p] = 48u8 }
        p = p + 1usize
      }
    }
    p = p + copy_str_to_buf("e+00", buf, p)
    return p - off
  }
  if x < 0.0f64 {
    if p < buf.len() { buf[p] = 45u8 }
    p = p + 1usize
    x = 0.0f64 - x
  }
  let mut exp: i32 = 0i32
  while x >= 10.0f64 && exp < 308i32 {
    x = x * 0.1f64
    exp = exp + 1i32
  }
  while x < 1.0f64 && exp > -308i32 {
    x = x * 10.0f64
    exp = exp - 1i32
  }
  let mut scale_u: u64 = 1u64
  for _i in 0usize..sig_decs { scale_u = scale_u * 10u64 }
  let scaled: u64 = floor_f64(x * (scale_u as f64) + 0.5f64) as u64
  let mut mant_u: u64 = scaled
  if mant_u >= 10u64 * scale_u {
    mant_u = mant_u / 10u64
    exp = exp + 1i32
  }
  let lead: u64 = mant_u / scale_u
  let frac: u64 = mant_u % scale_u
  if p < buf.len() { buf[p] = (48u64 + lead) as u8 }
  p = p + 1usize
  if sig_decs > 0usize {
    if p < buf.len() { buf[p] = 46u8 }
    p = p + 1usize
    region r {
      let mut fbuf = alloc<u8>(20usize) in r
      let mut fv: u64 = frac
      for i in 0usize..sig_decs {
        fbuf[sig_decs - 1usize - i] = (48u64 + (fv % 10u64)) as u8
        fv = fv / 10u64
      }
      for i in 0usize..sig_decs {
        if p < buf.len() { buf[p] = fbuf[i] }
        p = p + 1usize
      }
    }
  }
  if p < buf.len() { buf[p] = 101u8 }
  p = p + 1usize
  let mut aexp: u64 = 0u64
  if exp < 0i32 {
    if p < buf.len() { buf[p] = 45u8 }
    p = p + 1usize
    aexp = (0i32 - exp) as u64
  } else {
    if p < buf.len() { buf[p] = 43u8 }
    p = p + 1usize
    aexp = exp as u64
  }
  if aexp < 10u64 {
    if p < buf.len() { buf[p] = 48u8 }
    p = p + 1usize
  }
  p = p + write_u64_dec(buf, p, aexp)
  return p - off
}

fn write_f64_canonical(buf: &mut [u8], off: usize, v_in: f64) -> usize {
  if !is_finite_f64(v_in) {
    return copy_str_to_buf("0", buf, off)
  }
  let ax: f64 = abs_f64(v_in)
  if ax == 0.0f64 {
    return copy_str_to_buf("0", buf, off)
  }
  if ax >= 1.0e-4f64 && ax < 1.0e12f64 {
    return write_f64_fixed(buf, off, v_in, 12usize, true)
  }
  return write_f64_sci(buf, off, v_in, 12usize)
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_u64_dec(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_f64_2(v: f64) -> () {
  region r {
    let mut b = alloc<u8>(48usize) in r
    let n: usize = write_f64_fixed(b, 0usize, v, 2usize, false)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_f64_sci3(v: f64) -> () {
  region r {
    let mut b = alloc<u8>(48usize) in r
    let n: usize = write_f64_sci(b, 0usize, v, 3usize)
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

fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  let mut x: u64 = v
  for _i in 0usize..8usize {
    h = wrapping_mul(h ^ (x & 255u64), FNV_PRIME)
    x = x >> 8u64
  }
  return h
}

fn fnv1a_f64_q6(h_in: u64, v: f64) -> u64 {
  let q: i64 = round_i64_f64(v * 1.0e6f64)
  return fnv1a_u64(h_in, q as u64)
}

fn hash_vec_q8(h_in: u64, v: &[f64], n: usize) -> u64 {
  let mut h: u64 = fnv1a_u64(h_in, n as u64)
  if n <= v.len() {
    for i in 0usize..n {
      h = fnv1a_f64_q6(h, v[i])
    }
  }
  return h
}

fn hash_csr_q8(h_in: u64, nrows: usize, ncols: usize, rp: &[u32], ci: &[u32], va: &[f64]) -> u64 {
  let nnz: usize = rp[nrows] as usize
  let mut h: u64 = fnv1a_u64(h_in, nrows as u64)
  h = fnv1a_u64(h, ncols as u64)
  h = fnv1a_u64(h, nnz as u64)
  if nrows + 1usize <= rp.len() && nnz <= ci.len() && nnz <= va.len() {
    for r in 0usize..nrows {
      let s: usize = rp[r] as usize
      let e: usize = rp[r + 1usize] as usize
      h = fnv1a_u64(h, (e - s) as u64)
      if e <= ci.len() && e <= va.len() {
        for k in s..e {
          h = fnv1a_u64(h, ci[k] as u64)
          h = fnv1a_f64_q6(h, va[k])
        }
      }
    }
  }
  return h
}

fn to_lower_ascii(c: u8) -> u8 {
  if c >= 65u8 && c <= 90u8 { return c + 32u8 }
  return c
}

fn arg_eq(buf: &[u8], len: usize, s: str) -> bool {
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(s, i) { return false }
  }
  return true
}

fn tok_eq_exact(buf: &[u8], st: usize, en: usize, s: str) -> bool {
  let len: usize = en - st
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[st + i] != str_byte(s, i) { return false }
  }
  return true
}

fn tok_eq_ci(buf: &[u8], st: usize, en: usize, s: str) -> bool {
  let len: usize = en - st
  if len != s.len() { return false }
  for i in 0usize..len {
    if to_lower_ascii(buf[st + i]) != to_lower_ascii(str_byte(s, i)) { return false }
  }
  return true
}

fn parse_u64_slice(buf: &[u8], st: usize, en: usize) -> i64 {
  let len: usize = en - st
  if len == 0usize || len > 18usize { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[st + i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    v = v * 10u64 + ((c - 48u8) as u64)
  }
  return v as i64
}

fn parse_u64_arg(buf: &[u8], len: usize) -> i64 {
  return parse_u64_slice(buf, 0usize, len)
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

fn parse_f64_slice(buf: &[u8], st: usize, en: usize, out_v: &mut [f64]) -> bool {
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
  let mut seen_exp: bool = false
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
      seen_exp = true
      p = p + 1usize
      break
    } else {
      return false
    }
  }

  if digits == 0usize { return false }

  if seen_exp {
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

fn get_file_size(path: &[u8], plen: usize) -> i64 {
  if plen == 0usize { return -1i64 }
  if plen == 0usize || plen >= 4096usize || plen > path.len() { return -1i64 }
  for i in 0usize..plen {
    if path[i] == 0u8 { return -1i64 }
  }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
    let _c: i32 = close_fd(fd)
    return -1i64
  }
  let _c: i32 = close_fd(fd)
  return st_f[4usize] as i64
}

fn read_file_exact(path: &[u8], plen: usize, out_buf: &mut [u8], want: usize) -> i32 {
  if plen == 0usize || plen >= 4096usize || plen > path.len() || want > out_buf.len() { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_IO }
  }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return ERR_IO }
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
  return OK
}

fn write_file_bytes(path: &[u8], plen: usize, data: &[u8], dlen: usize) -> i32 {
  if plen == 0usize || plen >= 4096usize || plen > path.len() || dlen > data.len() { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_IO }
  }
  if write_bytes(bytes_to_str(path, plen), &data[0usize..dlen]) != (dlen as i64) { return ERR_IO }
  return OK
}

// ============================================================================
// 3. Matrix Market (.mtx) Fail-Closed Parser, Canonical CSR Builder & Writer
// ============================================================================

fn is_ws(c: u8) -> bool {
  return c == 32u8 || c == 9u8 || c == 13u8
}

fn next_line_span(buf: &[u8], blen: usize, pos: usize, out_span: &mut [usize]) -> bool {
  if pos >= blen { return false }
  let mut e: usize = pos
  while e < blen && buf[e] != 10u8 {
    e = e + 1usize
  }
  out_span[0usize] = pos
  out_span[1usize] = e
  out_span[2usize] = if e < blen { e + 1usize } else { blen }
  return true
}

fn split_line_tokens(
  buf: &[u8], st: usize, en: usize, max_tok: usize,
  tok_s: &mut [usize], tok_e: &mut [usize]
) -> usize {
  let mut p: usize = st
  let mut cnt: usize = 0usize
  while p < en {
    while p < en && is_ws(buf[p]) { p = p + 1usize }
    if p >= en { break }
    let ts: usize = p
    while p < en && !is_ws(buf[p]) { p = p + 1usize }
    if cnt < max_tok {
      tok_s[cnt] = ts
      tok_e[cnt] = p
    }
    cnt = cnt + 1usize
  }
  return cnt
}

// First pass: validate header, dimensions, and exact entry count; returns metadata in meta:
//   meta[0] = nrows, meta[1] = ncols, meta[2] = is_sym (0/1),
//   meta[3] = file_nnz, meta[4] = expanded_nnz_max, meta[5] = data_start_pos
fn mtx_scan_header(buf: &[u8], blen: usize, meta: &mut [usize]) -> i32 {
  if blen == 0usize { return ERR_MTX_HEADER }
  for i in 0usize..blen {
    if buf[i] == 0u8 { return ERR_NUL_BYTE }
  }
  region sr {
    let mut span = alloc<usize>(3usize) in sr
    let mut ts = alloc<usize>(8usize) in sr
    let mut te = alloc<usize>(8usize) in sr

    if !next_line_span(buf, blen, 0usize, span) { return ERR_MTX_HEADER }
    let ntok: usize = split_line_tokens(buf, span[0usize], span[1usize], 8usize, ts, te)
    if ntok != 5usize { return ERR_MTX_HEADER }
    if !tok_eq_exact(buf, ts[0usize], te[0usize], "%%MatrixMarket") { return ERR_MTX_HEADER }
    if !tok_eq_ci(buf, ts[1usize], te[1usize], "matrix") { return ERR_MTX_UNSUPPORTED }
    if !tok_eq_ci(buf, ts[2usize], te[2usize], "coordinate") { return ERR_MTX_UNSUPPORTED }
    if !tok_eq_ci(buf, ts[3usize], te[3usize], "real") { return ERR_MTX_UNSUPPORTED }
    let mut is_sym: usize = 0usize
    if tok_eq_ci(buf, ts[4usize], te[4usize], "general") {
      is_sym = 0usize
    } else if tok_eq_ci(buf, ts[4usize], te[4usize], "symmetric") {
      is_sym = 1usize
    } else {
      return ERR_MTX_UNSUPPORTED
    }

    let mut pos: usize = span[2usize]
    let mut found_dim: bool = false
    let mut nrows: usize = 0usize
    let mut ncols: usize = 0usize
    let mut file_nnz: usize = 0usize

    while next_line_span(buf, blen, pos, span) {
      pos = span[2usize]
      let mut p: usize = span[0usize]
      while p < span[1usize] && is_ws(buf[p]) { p = p + 1usize }
      if p >= span[1usize] { continue }
      if buf[p] == 37u8 { continue }
      let dtok: usize = split_line_tokens(buf, span[0usize], span[1usize], 8usize, ts, te)
      if dtok != 3usize { return ERR_MTX_DIM }
      let r_i: i64 = parse_u64_slice(buf, ts[0usize], te[0usize])
      let c_i: i64 = parse_u64_slice(buf, ts[1usize], te[1usize])
      let z_i: i64 = parse_u64_slice(buf, ts[2usize], te[2usize])
      if r_i <= 0i64 || c_i <= 0i64 || z_i < 0i64 { return ERR_MTX_DIM }
      if (r_i as usize) > MAX_MTX_DIM || (c_i as usize) > MAX_MTX_DIM || (z_i as usize) > MAX_MTX_NNZ {
        return ERR_CAPACITY
      }
      nrows = r_i as usize
      ncols = c_i as usize
      file_nnz = z_i as usize
      if is_sym == 1usize && nrows != ncols { return ERR_MTX_DIM }
      found_dim = true
      break
    }

    if !found_dim { return ERR_MTX_DIM }
    let exp_max: usize = if is_sym == 1usize { file_nnz * 2usize } else { file_nnz }
    if exp_max > MAX_MTX_NNZ { return ERR_CAPACITY }

    meta[0usize] = nrows
    meta[1usize] = ncols
    meta[2usize] = is_sym
    meta[3usize] = file_nnz
    meta[4usize] = exp_max
    meta[5usize] = pos
    return OK
  }
}

fn sort_row_pairs(ci: &mut [u32], va: &mut [f64], s: usize, e: usize) -> () {
  if e <= s + 1usize { return }
  let len: usize = e - s
  if len <= 32usize {
    for i in (s + 1usize)..e {
      let kc: u32 = ci[i]
      let kv: f64 = va[i]
      let mut j: usize = i
      while j > s && ci[j - 1usize] > kc {
        ci[j] = ci[j - 1usize]
        va[j] = va[j - 1usize]
        j = j - 1usize
      }
      ci[j] = kc
      va[j] = kv
    }
    return
  }
  // Shell sort with Ciura-extended gaps for larger rows (non-recursive, O(n log n))
  let mut gap: usize = 1usize
  while gap < len / 3usize { gap = gap * 3usize + 1usize }
  while gap > 0usize {
    for i in (s + gap)..e {
      let kc: u32 = ci[i]
      let kv: f64 = va[i]
      let mut j: usize = i
      while j >= s + gap && ci[j - gap] > kc {
        ci[j] = ci[j - gap]
        va[j] = va[j - gap]
        j = j - gap
      }
      ci[j] = kc
      va[j] = kv
    }
    gap = gap / 3usize
  }
}

// Parse Matrix Market entries into canonical sorted, duplicate-summed CSR.
// out_nnz[0] receives final deduplicated nnz.
fn mtx_parse_to_csr(
  buf: &[u8], blen: usize, meta: &[usize],
  rp: &mut [u32], ci: &mut [u32], va: &mut [f64], out_nnz: &mut [usize]
) -> i32 {
  let nrows: usize = meta[0usize]
  let ncols: usize = meta[1usize]
  let is_sym: usize = meta[2usize]
  let file_nnz: usize = meta[3usize]
  let exp_max: usize = meta[4usize]
  let data_pos: usize = meta[5usize]

  if rp.len() < nrows + 1usize || ci.len() < exp_max || va.len() < exp_max {
    return ERR_CAPACITY
  }

  region pr {
    let mut coo_r = alloc<u32>(if exp_max > 0usize { exp_max } else { 1usize }) in pr
    let mut coo_c = alloc<u32>(if exp_max > 0usize { exp_max } else { 1usize }) in pr
    let mut coo_v = alloc<f64>(if exp_max > 0usize { exp_max } else { 1usize }) in pr
    let mut span = alloc<usize>(3usize) in pr
    let mut ts = alloc<usize>(8usize) in pr
    let mut te = alloc<usize>(8usize) in pr
    let mut fv = alloc<f64>(1usize) in pr

    for i in 0usize..(nrows + 1usize) { rp[i] = 0u32 }

    let mut pos: usize = data_pos
    let mut seen_entries: usize = 0usize
    let mut coo_len: usize = 0usize

    while next_line_span(buf, blen, pos, span) {
      pos = span[2usize]
      let mut p: usize = span[0usize]
      while p < span[1usize] && is_ws(buf[p]) { p = p + 1usize }
      if p >= span[1usize] { continue }
      if buf[p] == 37u8 { continue }
      if seen_entries >= file_nnz { return ERR_MTX_NNZ_COUNT }

      let ntok: usize = split_line_tokens(buf, span[0usize], span[1usize], 8usize, ts, te)
      if ntok != 3usize { return ERR_MTX_ENTRY }

      let r1: i64 = parse_u64_slice(buf, ts[0usize], te[0usize])
      let c1: i64 = parse_u64_slice(buf, ts[1usize], te[1usize])
      if r1 <= 0i64 || c1 <= 0i64 { return ERR_MTX_OOB }
      let r: usize = (r1 as usize) - 1usize
      let c: usize = (c1 as usize) - 1usize
      if r >= nrows || c >= ncols { return ERR_MTX_OOB }
      if is_sym == 1usize && r < c { return ERR_MTX_UPPER_SYMM }
      if !parse_f64_slice(buf, ts[2usize], te[2usize], fv) { return ERR_MTX_BAD_FLOAT }
      let v: f64 = fv[0usize]

      coo_r[coo_len] = r as u32
      coo_c[coo_len] = c as u32
      coo_v[coo_len] = v
      coo_len = coo_len + 1usize
      rp[r + 1usize] = rp[r + 1usize] + 1u32

      if is_sym == 1usize && r != c {
        coo_r[coo_len] = c as u32
        coo_c[coo_len] = r as u32
        coo_v[coo_len] = v
        coo_len = coo_len + 1usize
        rp[c + 1usize] = rp[c + 1usize] + 1u32
      }
      seen_entries = seen_entries + 1usize
    }

    if seen_entries != file_nnz { return ERR_MTX_NNZ_COUNT }

    // Prefix sum row pointers
    for r in 0usize..nrows {
      rp[r + 1usize] = rp[r + 1usize] + rp[r]
    }
    let mut cur = alloc<u32>(nrows) in pr
    for r in 0usize..nrows { cur[r] = rp[r] }

    // Scatter COO -> CSR
    for k in 0usize..coo_len {
      let r: usize = coo_r[k] as usize
      let dst: usize = cur[r] as usize
      cur[r] = cur[r] + 1u32
      ci[dst] = coo_c[k]
      va[dst] = coo_v[k]
    }

    // Sort each row and sum duplicate coordinates in-place
    let mut write_pos: usize = 0usize
    let mut old_start: usize = 0usize
    for r in 0usize..nrows {
      let old_end: usize = rp[r + 1usize] as usize
      sort_row_pairs(ci, va, old_start, old_end)
      rp[r] = write_pos as u32
      let mut k: usize = old_start
      while k < old_end {
        let col: u32 = ci[k]
        let mut sum_v: f64 = va[k]
        k = k + 1usize
        while k < old_end && ci[k] == col {
          sum_v = sum_v + va[k]
          k = k + 1usize
        }
        ci[write_pos] = col
        va[write_pos] = sum_v
        write_pos = write_pos + 1usize
      }
      old_start = old_end
    }
    rp[nrows] = write_pos as u32
    out_nnz[0usize] = write_pos
    return OK
  }
}

fn serialize_csr_mtx(
  nrows: usize, ncols: usize,
  rp: &[u32], ci: &[u32], va: &[f64],
  as_sym: bool,
  out_buf: &mut [u8], out_len: &mut [usize]
) -> i32 {
  if as_sym && nrows != ncols { return ERR_DIM_MISMATCH }
  let mut nnz_emit: usize = 0usize
  if as_sym {
    for r in 0usize..nrows {
      let s: usize = rp[r] as usize
      let e: usize = rp[r + 1usize] as usize
      for k in s..e {
        if (ci[k] as usize) <= r { nnz_emit = nnz_emit + 1usize }
      }
    }
  } else {
    nnz_emit = rp[nrows] as usize
  }

  let mut p: usize = 0usize
  if as_sym {
    p = p + copy_str_to_buf("%%MatrixMarket matrix coordinate real symmetric\n", out_buf, p)
  } else {
    p = p + copy_str_to_buf("%%MatrixMarket matrix coordinate real general\n", out_buf, p)
  }
  p = p + write_u64_dec(out_buf, p, nrows as u64)
  if p < out_buf.len() { out_buf[p] = 32u8; p = p + 1usize }
  p = p + write_u64_dec(out_buf, p, ncols as u64)
  if p < out_buf.len() { out_buf[p] = 32u8; p = p + 1usize }
  p = p + write_u64_dec(out_buf, p, nnz_emit as u64)
  if p < out_buf.len() { out_buf[p] = 10u8; p = p + 1usize }

  for r in 0usize..nrows {
    let s: usize = rp[r] as usize
    let e: usize = rp[r + 1usize] as usize
    for k in s..e {
      let c: usize = ci[k] as usize
      if as_sym && c > r { continue }
      if p + 96usize > out_buf.len() { return ERR_CAPACITY }
      p = p + write_u64_dec(out_buf, p, (r + 1usize) as u64)
      out_buf[p] = 32u8; p = p + 1usize
      p = p + write_u64_dec(out_buf, p, (c + 1usize) as u64)
      out_buf[p] = 32u8; p = p + 1usize
      p = p + write_f64_canonical(out_buf, p, va[k])
      out_buf[p] = 10u8; p = p + 1usize
    }
  }
  out_len[0usize] = p
  return OK
}

fn parse_rhs_file(buf: &[u8], blen: usize, n: usize, out_b: &mut [f64]) -> i32 {
  for i in 0usize..blen {
    if buf[i] == 0u8 { return ERR_NUL_BYTE }
  }
  region rr {
    let mut span = alloc<usize>(3usize) in rr
    let mut ts = alloc<usize>(4usize) in rr
    let mut te = alloc<usize>(4usize) in rr
    let mut fv = alloc<f64>(1usize) in rr
    let mut pos: usize = 0usize
    let mut idx: usize = 0usize
    while next_line_span(buf, blen, pos, span) {
      pos = span[2usize]
      let mut p: usize = span[0usize]
      while p < span[1usize] && is_ws(buf[p]) { p = p + 1usize }
      if p >= span[1usize] || buf[p] == 37u8 { continue }
      let ntok: usize = split_line_tokens(buf, span[0usize], span[1usize], 4usize, ts, te)
      if ntok != 1usize { return ERR_RHS_SYNTAX }
      if idx >= n { return ERR_DIM_MISMATCH }
      if !parse_f64_slice(buf, ts[0usize], te[0usize], fv) { return ERR_RHS_SYNTAX }
      out_b[idx] = fv[0usize]
      idx = idx + 1usize
    }
    if idx != n { return ERR_DIM_MISMATCH }
    return OK
  }
}

// ============================================================================
// 4. Core Sparse Ops: CSR<->CSC, Symmetry Check, SpMV, Fused PCG Kernels
// ============================================================================

// Exact O(nrows + ncols + nnz) CSR -> CSC (and CSC -> CSR by swapping dims).
fn csr_to_csc(
  nrows: usize, ncols: usize,
  rp: &[u32], ci: &[u32], va: &[f64],
  cp: &mut [u32], ri: &mut [u32], cva: &mut [f64]
) -> () {
  if ncols + 1usize > cp.len() || nrows + 1usize > rp.len() { return }
  for c in 0usize..(ncols + 1usize) { cp[c] = 0u32 }
  let nnz: usize = rp[nrows] as usize
  if nnz <= ci.len() {
    for k in 0usize..nnz {
      let c: usize = ci[k] as usize
      if c < ncols {
        cp[c + 1usize] = cp[c + 1usize] + 1u32
      }
    }
  }
  for c in 0usize..ncols {
    cp[c + 1usize] = cp[c + 1usize] + cp[c]
  }
  region tr {
    let mut cur = alloc<u32>(if ncols > 0usize { ncols } else { 1usize }) in tr
    for c in 0usize..ncols { cur[c] = cp[c] }
    for r in 0usize..nrows {
      let s: usize = rp[r] as usize
      let e: usize = rp[r + 1usize] as usize
      if e <= ci.len() && e <= va.len() {
        for k in s..e {
          let c: usize = ci[k] as usize
          if c < ncols {
            let dst: usize = cur[c] as usize
            cur[c] = cur[c] + 1u32
            if dst < ri.len() && dst < cva.len() {
              ri[dst] = r as u32
              cva[dst] = va[k]
            }
          }
        }
      }
    }
  }
}

fn csr_is_symmetric(
  nrows: usize, ncols: usize,
  rp: &[u32], ci: &[u32], va: &[f64]
) -> bool {
  if nrows != ncols { return false }
  let nnz: usize = rp[nrows] as usize
  region sr {
    let mut cp = alloc<u32>(nrows + 1usize) in sr
    let mut ri = alloc<u32>(if nnz > 0usize { nnz } else { 1usize }) in sr
    let mut cva = alloc<f64>(if nnz > 0usize { nnz } else { 1usize }) in sr
    csr_to_csc(nrows, ncols, rp, ci, va, cp, ri, cva)
    for i in 0usize..(nrows + 1usize) {
      if rp[i] != cp[i] { return false }
    }
    if nnz <= ci.len() && nnz <= va.len() {
      for k in 0usize..nnz {
        if ci[k] != ri[k] { return false }
        let diff: f64 = abs_f64(va[k] - cva[k])
        let sc: f64 = max_f64(1.0f64, abs_f64(va[k]))
        if diff > EPS_SYMM * sc { return false }
      }
    }
    return true
  }
}

// Serial 1-core CSR SpMV: y = A * x
fn spmv_csr_1c(
  nrows: usize,
  rp: &[u32], ci: &[u32], va: &[f64],
  x: &[f64], y: &mut [f64]
) -> () {
  if nrows == 0usize { return }
  if nrows + 1usize <= rp.len() && nrows <= y.len() {
    let mut s: usize = rp[0usize] as usize
    for r in 0usize..nrows {
      let e: usize = rp[r + 1usize] as usize
      let mut acc: f64 = 0.0f64
      if e <= ci.len() && e <= va.len() {
        for k in s..e {
          let c: usize = ci[k] as usize
          if c < x.len() {
            acc = acc + va[k] * x[c]
          }
        }
      }
      y[r] = acc
      s = e
    }
  }
}

// Row-parallel CSR SpMV (#tile(15) par for): y = A * x
#tile(15)
fn spmv_csr_par(
  nrows: usize,
  rp: &[u32], ci: &[u32], va: &[f64],
  x: &[f64], y: &mut [f64]
) -> () {
  if nrows == 0usize { return }
  if nrows + 1usize <= rp.len() && nrows <= y.len() {
    par for r in 0usize..nrows {
      let s: usize = rp[r] as usize
      let e: usize = rp[r + 1usize] as usize
      let mut acc: f64 = 0.0f64
      if e <= ci.len() && e <= va.len() {
        for k in s..e {
          let c: usize = ci[k] as usize
          if c < x.len() {
            acc = acc + va[k] * x[c]
          }
        }
      }
      y[r] = acc
    }
  }
}

fn spmv_csr(
  nrows: usize, jobs: usize,
  rp: &[u32], ci: &[u32], va: &[f64],
  x: &[f64], y: &mut [f64]
) -> () {
  if jobs <= 1usize {
    spmv_csr_1c(nrows, rp, ci, va, x, y)
  } else {
    spmv_csr_par(nrows, rp, ci, va, x, y)
  }
}

// Deterministic 15-block L2 norm squared: identical FP addition tree on 1c and 15c!
#tile(15, 15)
fn norm2_blocks(
  n: usize, jobs: usize,
  a: &[f64], partial: &mut [f64]
) -> f64 {
  if n == 0usize { return 0.0f64 }
  let block: usize = (n + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  if n <= a.len() && PAR_BLOCKS <= partial.len() {
    if jobs <= 1usize {
      for bl in 0usize..PAR_BLOCKS {
        let base: usize = bl * block
        let mut s: f64 = 0.0f64
        for i in 0usize..block {
          let idx: usize = base + i
          if idx < n {
            let v: f64 = a[idx]
            s = s + v * v
          }
        }
        partial[bl] = s
      }
    } else {
      par for bl in 0usize..PAR_BLOCKS {
        let base: usize = bl * block
        let mut s: f64 = 0.0f64
        for i in 0usize..block {
          let idx: usize = base + i
          if idx < n {
            let v: f64 = a[idx]
            s = s + v * v
          }
        }
        partial[bl] = s
      }
    }
  }
  let mut tot: f64 = 0.0f64
  for bl in 0usize..PAR_BLOCKS { tot = tot + partial[bl] }
  return tot
}

// Deterministic 15-block reduction: identical FP addition tree on 1c and 15c!
#tile(15, 15)
fn dot_blocks(
  n: usize, jobs: usize,
  a: &[f64], b: &[f64], partial: &mut [f64]
) -> f64 {
  if n == 0usize { return 0.0f64 }
  let block: usize = (n + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  if n <= a.len() && n <= b.len() && PAR_BLOCKS <= partial.len() {
    if jobs <= 1usize {
      for bl in 0usize..PAR_BLOCKS {
        let base: usize = bl * block
        let mut s: f64 = 0.0f64
        for i in 0usize..block {
          let idx: usize = base + i
          if idx < n {
            s = s + a[idx] * b[idx]
          }
        }
        partial[bl] = s
      }
    } else {
      par for bl in 0usize..PAR_BLOCKS {
        let base: usize = bl * block
        let mut s: f64 = 0.0f64
        for i in 0usize..block {
          let idx: usize = base + i
          if idx < n {
            s = s + a[idx] * b[idx]
          }
        }
        partial[bl] = s
      }
    }
  }
  let mut tot: f64 = 0.0f64
  for bl in 0usize..PAR_BLOCKS { tot = tot + partial[bl] }
  return tot
}

// Fused SpMV + dot(p, Ap) + dot(p, p) in ONE memory pass (1c & 15c identical reduction!)
#tile(15, 15)
fn spmv_dot_fused(
  nrows: usize, jobs: usize,
  rp: &[u32], ci: &[u32], va: &[f64],
  p: &[f64], ap: &mut [f64],
  part_pap: &mut [f64], part_pp: &mut [f64]
) -> () {
  if nrows == 0usize { return }
  let block: usize = (nrows + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  if nrows + 1usize <= rp.len() && nrows <= p.len() && nrows <= ap.len() &&
     PAR_BLOCKS <= part_pap.len() && PAR_BLOCKS <= part_pp.len() {
    if jobs <= 1usize {
      for bl in 0usize..PAR_BLOCKS {
        let r0: usize = bl * block
        let mut r1: usize = r0 + block
        if r1 > nrows { r1 = nrows }
        let mut pap: f64 = 0.0f64
        let mut pp: f64 = 0.0f64
        if r0 < r1 {
          let mut s: usize = rp[r0] as usize
          for r in r0..r1 {
            let e: usize = rp[r + 1usize] as usize
            let mut acc: f64 = 0.0f64
            if e <= ci.len() && e <= va.len() {
              let mut k: usize = s
              while k + 3usize < e {
                let c0: usize = ci[k] as usize
                let c1: usize = ci[k + 1usize] as usize
                let c2: usize = ci[k + 2usize] as usize
                let c3: usize = ci[k + 3usize] as usize
                if c0 < p.len() && c1 < p.len() && c2 < p.len() && c3 < p.len() {
                  let p0: f64 = va[k] * p[c0]
                  let p1: f64 = va[k + 1usize] * p[c1]
                  let p2: f64 = va[k + 2usize] * p[c2]
                  let p3: f64 = va[k + 3usize] * p[c3]
                  acc = acc + ((p0 + p1) + (p2 + p3))
                } else {
                  if c0 < p.len() { acc = acc + va[k] * p[c0] }
                  if c1 < p.len() { acc = acc + va[k + 1usize] * p[c1] }
                  if c2 < p.len() { acc = acc + va[k + 2usize] * p[c2] }
                  if c3 < p.len() { acc = acc + va[k + 3usize] * p[c3] }
                }
                k = k + 4usize
              }
              while k < e {
                let c: usize = ci[k] as usize
                if c < p.len() {
                  acc = acc + va[k] * p[c]
                }
                k = k + 1usize
              }
            }
            ap[r] = acc
            let pv: f64 = p[r]
            pap = pap + pv * acc
            pp = pp + pv * pv
            s = e
          }
        }
        part_pap[bl] = pap
        part_pp[bl] = pp
      }
    } else {
      par for bl in 0usize..PAR_BLOCKS {
        let base: usize = bl * block
        let mut pap: f64 = 0.0f64
        let mut pp: f64 = 0.0f64
        if base < nrows {
          let mut s: usize = rp[base] as usize
          for i in 0usize..block {
            let r: usize = base + i
            if r < nrows {
              let e: usize = rp[r + 1usize] as usize
              let mut acc: f64 = 0.0f64
              if e <= ci.len() && e <= va.len() {
                let mut k: usize = s
                while k + 3usize < e {
                  let c0: usize = ci[k] as usize
                  let c1: usize = ci[k + 1usize] as usize
                  let c2: usize = ci[k + 2usize] as usize
                  let c3: usize = ci[k + 3usize] as usize
                  if c0 < p.len() && c1 < p.len() && c2 < p.len() && c3 < p.len() {
                    let p0: f64 = va[k] * p[c0]
                    let p1: f64 = va[k + 1usize] * p[c1]
                    let p2: f64 = va[k + 2usize] * p[c2]
                    let p3: f64 = va[k + 3usize] * p[c3]
                    acc = acc + ((p0 + p1) + (p2 + p3))
                  } else {
                    if c0 < p.len() { acc = acc + va[k] * p[c0] }
                    if c1 < p.len() { acc = acc + va[k + 1usize] * p[c1] }
                    if c2 < p.len() { acc = acc + va[k + 2usize] * p[c2] }
                    if c3 < p.len() { acc = acc + va[k + 3usize] * p[c3] }
                  }
                  k = k + 4usize
                }
                while k < e {
                  let c: usize = ci[k] as usize
                  if c < p.len() {
                    acc = acc + va[k] * p[c]
                  }
                  k = k + 1usize
                }
              }
              ap[base + i] = acc
              let pv: f64 = p[r]
              pap = pap + pv * acc
              pp = pp + pv * pv
              s = e
            }
          }
        }
        part_pap[bl] = pap
        part_pp[bl] = pp
      }
    }
  }
}

// Fused CG update: x += alpha*p; r -= alpha*Ap; rr = dot(r, r)
#tile(15, 15)
fn cg_update_xr_fused(
  n: usize, jobs: usize, alpha: f64,
  p: &[f64], ap: &[f64],
  x: &mut [f64], r: &mut [f64], part_rr: &mut [f64]
) -> f64 {
  let block: usize = (n + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  if n <= p.len() && n <= ap.len() && n <= x.len() && n <= r.len() && PAR_BLOCKS <= part_rr.len() {
    if jobs <= 1usize {
      for bl in 0usize..PAR_BLOCKS {
        let i0: usize = bl * block
        let mut i1: usize = i0 + block
        if i1 > n { i1 = n }
        let mut rr: f64 = 0.0f64
        if i0 < i1 {
          for idx in i0..i1 {
            x[idx] = x[idx] + alpha * p[idx]
            let nr: f64 = r[idx] - alpha * ap[idx]
            r[idx] = nr
            rr = rr + nr * nr
          }
        }
        part_rr[bl] = rr
      }
    } else {
      par for bl in 0usize..PAR_BLOCKS {
        let base: usize = bl * block
        let mut rr: f64 = 0.0f64
        if base + block <= n {
          for i in 0usize..block {
            let idx: usize = base + i
            x[base + i] = x[idx] + alpha * p[idx]
            let nr: f64 = r[idx] - alpha * ap[idx]
            r[base + i] = nr
            rr = rr + nr * nr
          }
        } else {
          for i in 0usize..block {
            let idx: usize = base + i
            if idx < n {
              x[base + i] = x[idx] + alpha * p[idx]
              let nr: f64 = r[idx] - alpha * ap[idx]
              r[base + i] = nr
              rr = rr + nr * nr
            }
          }
        }
        part_rr[bl] = rr
      }
    }
  }
  let mut tot: f64 = 0.0f64
  for bl in 0usize..PAR_BLOCKS { tot = tot + part_rr[bl] }
  return tot
}

// Fused Jacobi-PCG update: x += alpha*p; r -= alpha*Ap; z = inv_d * r; rz = dot(r, z); rr = dot(r, r)
#tile(15, 15)
fn jacobi_update_xrz_fused(
  n: usize, jobs: usize, alpha: f64,
  p: &[f64], ap: &[f64], inv_d: &[f64],
  x: &mut [f64], r: &mut [f64], z: &mut [f64],
  part_rz: &mut [f64], part_rr: &mut [f64]
) -> () {
  let block: usize = (n + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  if n <= p.len() && n <= ap.len() && n <= inv_d.len() && n <= x.len() &&
     n <= r.len() && n <= z.len() && PAR_BLOCKS <= part_rz.len() && PAR_BLOCKS <= part_rr.len() {
    if jobs <= 1usize {
      for bl in 0usize..PAR_BLOCKS {
        let i0: usize = bl * block
        let mut i1: usize = i0 + block
        if i1 > n { i1 = n }
        let mut rz: f64 = 0.0f64
        let mut rr: f64 = 0.0f64
        if i0 < i1 {
          for idx in i0..i1 {
            x[idx] = x[idx] + alpha * p[idx]
            let nr: f64 = r[idx] - alpha * ap[idx]
            r[idx] = nr
            let nz: f64 = inv_d[idx] * nr
            z[idx] = nz
            rz = rz + nr * nz
            rr = rr + nr * nr
          }
        }
        part_rz[bl] = rz
        part_rr[bl] = rr
      }
    } else {
      par for bl in 0usize..PAR_BLOCKS {
        let base: usize = bl * block
        let mut rz: f64 = 0.0f64
        let mut rr: f64 = 0.0f64
        if base + block <= n {
          for i in 0usize..block {
            let idx: usize = base + i
            x[base + i] = x[idx] + alpha * p[idx]
            let nr: f64 = r[idx] - alpha * ap[idx]
            r[base + i] = nr
            let nz: f64 = inv_d[idx] * nr
            z[base + i] = nz
            rz = rz + nr * nz
            rr = rr + nr * nr
          }
        } else {
          for i in 0usize..block {
            let idx: usize = base + i
            if idx < n {
              x[base + i] = x[idx] + alpha * p[idx]
              let nr: f64 = r[idx] - alpha * ap[idx]
              r[base + i] = nr
              let nz: f64 = inv_d[idx] * nr
              z[base + i] = nz
              rz = rz + nr * nz
              rr = rr + nr * nr
            }
          }
        }
        part_rz[bl] = rz
        part_rr[bl] = rr
      }
    }
  }
}

// Parallel xpby: p = z + beta * p
#tile(15, 15)
fn vec_xpby(n: usize, jobs: usize, beta: f64, z: &[f64], p: &mut [f64]) -> () {
  let block: usize = (n + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  if n <= z.len() && n <= p.len() {
    if jobs <= 1usize {
      for idx in 0usize..n {
        p[idx] = z[idx] + beta * p[idx]
      }
    } else {
      par for bl in 0usize..PAR_BLOCKS {
        let base: usize = bl * block
        if base + block <= n {
          for i in 0usize..block {
            let idx: usize = base + i
            p[base + i] = z[idx] + beta * p[idx]
          }
        } else {
          for i in 0usize..block {
            let idx: usize = base + i
            if idx < n {
              p[base + i] = z[idx] + beta * p[idx]
            }
          }
        }
      }
    }
  }
}

// Independent residual check: ||b - A*x||_2 / ||b||_2
fn compute_rel_residual(
  n: usize, jobs: usize,
  rp: &[u32], ci: &[u32], va: &[f64],
  x: &[f64], b: &[f64]
) -> f64 {
  region rr {
    let mut ax = alloc<f64>(if n > 0usize { n } else { 1usize }) in rr
    spmv_csr(n, jobs, rp, ci, va, x, ax)
    let mut r2: f64 = 0.0f64
    let mut b2: f64 = 0.0f64
    for i in 0usize..n {
      let d: f64 = b[i] - ax[i]
      r2 = r2 + d * d
      b2 = b2 + b[i] * b[i]
    }
    let rn: f64 = sqrt(r2)
    let bn: f64 = sqrt(b2)
    if bn <= 1.0e-30f64 { return rn }
    return rn / bn
  }
}

// ============================================================================
// 5. Gustavson Exact SpGEMM (C = A * B, Symbolic + Numeric, 1c & 15c)
// ============================================================================

#tile(15, 15)
fn spgemm_symbolic(
  a_nrows: usize, b_ncols: usize, jobs: usize,
  a_rp: &[u32], a_ci: &[u32],
  b_rp: &[u32], b_ci: &[u32],
  row_nnz: &mut [u32], part_flops: &mut [u64]
) -> () {
  if a_nrows == 0usize { return }
  let block: usize = (a_nrows + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  let mlen: usize = if b_ncols > 0usize { b_ncols } else { 1usize }
  if jobs <= 1usize {
    region sr {
      let mut mark = alloc<u32>(mlen) in sr
      for j in 0usize..mlen { mark[j] = NONE_U32 }
      let mut flops: u64 = 0u64
      for i in 0usize..a_nrows {
        let iu: u32 = i as u32
        let sa: usize = a_rp[i] as usize
        let ea: usize = a_rp[i + 1usize] as usize
        let mut cnt: u32 = 0u32
        for ka in sa..ea {
          let k: usize = a_ci[ka] as usize
          let sb: usize = b_rp[k] as usize
          let eb: usize = b_rp[k + 1usize] as usize
          flops = flops + ((eb - sb) as u64)
          for kb in sb..eb {
            let j: usize = b_ci[kb] as usize
            if mark[j] != iu {
              mark[j] = iu
              cnt = cnt + 1u32
            }
          }
        }
        row_nnz[i] = cnt
      }
      part_flops[0usize] = flops
      for bl in 1usize..PAR_BLOCKS { part_flops[bl] = 0u64 }
    }
  } else {
    par for bl in 0usize..PAR_BLOCKS {
      let base: usize = bl * block
      region wr {
        let mut mark = alloc<u32>(mlen) in wr
        for j in 0usize..mlen { mark[j] = NONE_U32 }
        let mut flops: u64 = 0u64
        for ii in 0usize..block {
          let i: usize = base + ii
          if i < a_nrows {
            let iu: u32 = i as u32
            let sa: usize = a_rp[i] as usize
            let ea: usize = a_rp[i + 1usize] as usize
            let mut cnt: u32 = 0u32
            for ka in sa..ea {
              let k: usize = a_ci[ka] as usize
              let sb: usize = b_rp[k] as usize
              let eb: usize = b_rp[k + 1usize] as usize
              flops = flops + ((eb - sb) as u64)
              for kb in sb..eb {
                let j: usize = b_ci[kb] as usize
                if mark[j] != iu {
                  mark[j] = iu
                  cnt = cnt + 1u32
                }
              }
            }
            row_nnz[base + ii] = cnt
          }
        }
        part_flops[bl] = flops
      }
    }
  }
}

#tile(15, 15)
fn spgemm_numeric_sharded(
  a_nrows: usize, b_ncols: usize, stride: usize, max_row_nnz: usize,
  a_rp: &[u32], a_ci: &[u32], a_va: &[f64],
  b_rp: &[u32], b_ci: &[u32], b_va: &[f64],
  sh_ci: &mut [u32], sh_va: &mut [f64], sh_cnt: &mut [usize]
) -> () {
  let block: usize = (a_nrows + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  let mlen: usize = if b_ncols > 0usize { b_ncols } else { 1usize }
  let clen: usize = if max_row_nnz > 0usize { max_row_nnz } else { 1usize }
  par for bl in 0usize..PAR_BLOCKS {
    let base: usize = bl * block
    let s_off: usize = bl * stride
    region wr {
      let mut mark = alloc<u32>(mlen) in wr
      let mut acc = alloc<f64>(mlen) in wr
      let mut cols = alloc<u32>(clen) in wr
      let mut l_ci = alloc<u32>(stride) in wr
      let mut l_va = alloc<f64>(stride) in wr
      for j in 0usize..mlen { mark[j] = NONE_U32 }
      let mut pos: usize = 0usize
      for ii in 0usize..block {
        let i: usize = base + ii
        if i < a_nrows {
          let iu: u32 = i as u32
          let sa: usize = a_rp[i] as usize
          let ea: usize = a_rp[i + 1usize] as usize
          let mut cnt: usize = 0usize
          for ka in sa..ea {
            let av: f64 = a_va[ka]
            let k: usize = a_ci[ka] as usize
            let sb: usize = b_rp[k] as usize
            let eb: usize = b_rp[k + 1usize] as usize
            for kb in sb..eb {
              let j: usize = b_ci[kb] as usize
              let prod: f64 = av * b_va[kb]
              if mark[j] != iu {
                mark[j] = iu
                acc[j] = prod
                cols[cnt] = j as u32
                cnt = cnt + 1usize
              } else {
                acc[j] = acc[j] + prod
              }
            }
          }
          // Sort cols[0..cnt] ascending
          if cnt <= 32usize {
            for si in 1usize..cnt {
              let kc: u32 = cols[si]
              let mut sj: usize = si
              while sj > 0usize && cols[sj - 1usize] > kc {
                cols[sj] = cols[sj - 1usize]
                sj = sj - 1usize
              }
              cols[sj] = kc
            }
          } else {
            let mut gap: usize = 1usize
            while gap < cnt / 3usize { gap = gap * 3usize + 1usize }
            while gap > 0usize {
              for si in gap..cnt {
                let kc: u32 = cols[si]
                let mut sj: usize = si
                while sj >= gap && cols[sj - gap] > kc {
                  cols[sj] = cols[sj - gap]
                  sj = sj - gap
                }
                cols[sj] = kc
              }
              gap = gap / 3usize
            }
          }
          for m in 0usize..cnt {
            let c_u: u32 = cols[m]
            let w: usize = pos + m
            if w < stride {
              l_ci[w] = c_u
              l_va[w] = acc[c_u as usize]
            }
          }
          pos = pos + cnt
        }
      }
      for z in 0usize..stride {
        if z < pos {
          sh_ci[s_off + z] = l_ci[z]
          sh_va[s_off + z] = l_va[z]
        } else {
          break
        }
      }
      sh_cnt[bl] = pos
    }
  }
}

fn spgemm_numeric_1c(
  a_nrows: usize, b_ncols: usize,
  a_rp: &[u32], a_ci: &[u32], a_va: &[f64],
  b_rp: &[u32], b_ci: &[u32], b_va: &[f64],
  c_rp: &[u32], c_ci: &mut [u32], c_va: &mut [f64]
) -> () {
  let mlen: usize = if b_ncols > 0usize { b_ncols } else { 1usize }
  region wr {
    let mut mark = alloc<u32>(mlen) in wr
    let mut acc = alloc<f64>(mlen) in wr
    for j in 0usize..mlen { mark[j] = NONE_U32 }
    for i in 0usize..a_nrows {
      let iu: u32 = i as u32
      let sa: usize = a_rp[i] as usize
      let ea: usize = a_rp[i + 1usize] as usize
      let dst0: usize = c_rp[i] as usize
      let mut cnt: usize = 0usize
      for ka in sa..ea {
        let av: f64 = a_va[ka]
        let k: usize = a_ci[ka] as usize
        let sb: usize = b_rp[k] as usize
        let eb: usize = b_rp[k + 1usize] as usize
        for kb in sb..eb {
          let j: usize = b_ci[kb] as usize
          let prod: f64 = av * b_va[kb]
          if mark[j] != iu {
            mark[j] = iu
            acc[j] = prod
            c_ci[dst0 + cnt] = j as u32
            cnt = cnt + 1usize
          } else {
            acc[j] = acc[j] + prod
          }
        }
      }
      // Sort column indices in-place
      let dst_end: usize = dst0 + cnt
      if cnt <= 32usize {
        for si in (dst0 + 1usize)..dst_end {
          let kc: u32 = c_ci[si]
          let mut sj: usize = si
          while sj > dst0 && c_ci[sj - 1usize] > kc {
            c_ci[sj] = c_ci[sj - 1usize]
            sj = sj - 1usize
          }
          c_ci[sj] = kc
        }
      } else {
        let mut gap: usize = 1usize
        while gap < cnt / 3usize { gap = gap * 3usize + 1usize }
        while gap > 0usize {
          for si in (dst0 + gap)..dst_end {
            let kc: u32 = c_ci[si]
            let mut sj: usize = si
            while sj >= dst0 + gap && c_ci[sj - gap] > kc {
              c_ci[sj] = c_ci[sj - gap]
              sj = sj - gap
            }
            c_ci[sj] = kc
          }
          gap = gap / 3usize
        }
      }
      for m in dst0..dst_end {
        c_va[m] = acc[c_ci[m] as usize]
      }
    }
  }
}

// Compute exact symbolic prefix-sum c_rp and return total mul-add count in out_meta[0]=c_nnz, out_meta[1]=mul_adds
fn spgemm_plan(
  a_nrows: usize, a_ncols: usize, b_nrows: usize, b_ncols: usize, jobs: usize,
  a_rp: &[u32], a_ci: &[u32], b_rp: &[u32], b_ci: &[u32],
  c_rp: &mut [u32], out_meta: &mut [u64]
) -> i32 {
  if a_ncols != b_nrows { return ERR_DIM_MISMATCH }
  if c_rp.len() < a_nrows + 1usize { return ERR_CAPACITY }
  region pr {
    let mut row_nnz = alloc<u32>(if a_nrows > 0usize { a_nrows } else { 1usize }) in pr
    let mut part_flops = alloc<u64>(PAR_BLOCKS) in pr
    spgemm_symbolic(a_nrows, b_ncols, jobs, a_rp, a_ci, b_rp, b_ci, row_nnz, part_flops)
    c_rp[0usize] = 0u32
    let mut total_nnz: u64 = 0u64
    for i in 0usize..a_nrows {
      total_nnz = total_nnz + (row_nnz[i] as u64)
      c_rp[i + 1usize] = total_nnz as u32
    }
    let mut mul_adds: u64 = 0u64
    for bl in 0usize..PAR_BLOCKS { mul_adds = mul_adds + part_flops[bl] }
    out_meta[0usize] = total_nnz
    out_meta[1usize] = mul_adds
    return OK
  }
}

fn spgemm_execute(
  a_nrows: usize, b_ncols: usize, jobs: usize,
  a_rp: &[u32], a_ci: &[u32], a_va: &[f64],
  b_rp: &[u32], b_ci: &[u32], b_va: &[f64],
  c_rp: &[u32], c_ci: &mut [u32], c_va: &mut [f64]
) -> () {
  if a_nrows == 0usize { return }
  if jobs <= 1usize {
    spgemm_numeric_1c(a_nrows, b_ncols, a_rp, a_ci, a_va, b_rp, b_ci, b_va, c_rp, c_ci, c_va)
    return
  }
  let block: usize = (a_nrows + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  let mut max_shard: usize = 1usize
  for bl in 0usize..PAR_BLOCKS {
    let r0: usize = bl * block
    let mut r1: usize = r0 + block
    if r1 > a_nrows { r1 = a_nrows }
    if r0 < r1 {
      let sn: usize = (c_rp[r1] - c_rp[r0]) as usize
      if sn > max_shard { max_shard = sn }
    }
  }
  let mut max_row: usize = 1usize
  for i in 0usize..a_nrows {
    let rn: usize = (c_rp[i + 1usize] - c_rp[i]) as usize
    if rn > max_row { max_row = rn }
  }
  region sr {
    let mut sh_ci = alloc<u32>(PAR_BLOCKS * max_shard) in sr
    let mut sh_va = alloc<f64>(PAR_BLOCKS * max_shard) in sr
    let mut sh_cnt = alloc<usize>(PAR_BLOCKS) in sr
    spgemm_numeric_sharded(a_nrows, b_ncols, max_shard, max_row, a_rp, a_ci, a_va, b_rp, b_ci, b_va, sh_ci, sh_va, sh_cnt)
    let mut w: usize = 0usize
    for bl in 0usize..PAR_BLOCKS {
      let off: usize = bl * max_shard
      let cnt: usize = sh_cnt[bl]
      for k in 0usize..cnt {
        c_ci[w + k] = sh_ci[off + k]
        c_va[w + k] = sh_va[off + k]
      }
      w = w + cnt
    }
  }
}

// ============================================================================
// 6. Iterative Solvers: CG, Jacobi-PCG, IC(0)-PCG, BiCGSTAB
// ============================================================================

fn extract_inv_diag(
  n: usize, require_pos: bool,
  rp: &[u32], ci: &[u32], va: &[f64],
  inv_d: &mut [f64]
) -> i32 {
  for r in 0usize..n {
    let s: usize = rp[r] as usize
    let e: usize = rp[r + 1usize] as usize
    let mut found: bool = false
    let mut dv: f64 = 0.0f64
    for k in s..e {
      if (ci[k] as usize) == r {
        dv = va[k]
        found = true
        break
      }
    }
    if !found { return ERR_ZERO_PIVOT }
    if require_pos {
      if dv <= EPS_DIAG || !is_finite_f64(dv) { return ERR_ZERO_PIVOT }
    } else {
      if abs_f64(dv) <= EPS_DIAG || !is_finite_f64(dv) { return ERR_ZERO_PIVOT }
    }
    inv_d[r] = 1.0f64 / dv
  }
  return OK
}

// Count lower-triangular entries (col <= row) for IC(0)
fn ic0_count_lower(n: usize, rp: &[u32], ci: &[u32], l_rp: &mut [u32]) -> i32 {
  l_rp[0usize] = 0u32
  let mut tot: usize = 0usize
  for r in 0usize..n {
    let s: usize = rp[r] as usize
    let e: usize = rp[r + 1usize] as usize
    let mut has_diag: bool = false
    for k in s..e {
      let c: usize = ci[k] as usize
      if c <= r {
        tot = tot + 1usize
        if c == r { has_diag = true }
      } else {
        break
      }
    }
    if !has_diag { return ERR_NON_SPD }
    l_rp[r + 1usize] = tot as u32
  }
  return OK
}

// Exact IC(0) Incomplete Cholesky factorization (A ~= L * L^T, zero fill-in).
// Fails closed with ERR_NON_SPD on any non-positive diagonal pivot.
fn ic0_factorize(
  n: usize,
  rp: &[u32], ci: &[u32], va: &[f64],
  l_rp: &[u32], l_ci: &mut [u32], l_va: &mut [f64], l_inv_d: &mut [f64]
) -> i32 {
  // Copy lower triangle of A into L
  for r in 0usize..n {
    let s: usize = rp[r] as usize
    let e: usize = rp[r + 1usize] as usize
    let mut dst: usize = l_rp[r] as usize
    for k in s..e {
      let c: usize = ci[k] as usize
      if c <= r {
        l_ci[dst] = c as u32
        l_va[dst] = va[k]
        dst = dst + 1usize
      } else {
        break
      }
    }
  }

  // Row-by-row IC(0) using sorted two-pointer inner product (zero O(N) scatter needed!)
  if n + 1usize <= l_rp.len() && n <= l_inv_d.len() {
    for i in 0usize..n {
      let si: usize = l_rp[i] as usize
      let ei: usize = l_rp[i + 1usize] as usize
      if ei <= si { return ERR_NON_SPD }
      let diag_pos: usize = ei - 1usize
      let mut sum_sq: f64 = 0.0f64

      for p in si..diag_pos {
        let k: usize = l_ci[p] as usize
        let sk: usize = l_rp[k] as usize
        let ek: usize = l_rp[k + 1usize] as usize
        if ek <= sk { return ERR_NON_SPD }
        let k_diag: usize = ek - 1usize
        let mut dot: f64 = 0.0f64
        let mut pa: usize = si
        let mut pb: usize = sk
        while pa < p && pb < k_diag {
          let ca: u32 = l_ci[pa]
          let cb: u32 = l_ci[pb]
          if ca == cb {
            dot = dot + l_va[pa] * l_va[pb]
            pa = pa + 1usize
            pb = pb + 1usize
          } else if ca < cb {
            pa = pa + 1usize
          } else {
            pb = pb + 1usize
          }
        }
        let lik: f64 = (l_va[p] - dot) * l_inv_d[k]
        if !is_finite_f64(lik) { return ERR_NON_SPD }
        l_va[p] = lik
        sum_sq = sum_sq + lik * lik
      }

      let d: f64 = l_va[diag_pos] - sum_sq
      if d <= EPS_DIAG || !is_finite_f64(d) { return ERR_NON_SPD }
      let sd: f64 = sqrt(d)
      l_va[diag_pos] = sd
      l_inv_d[i] = 1.0f64 / sd
    }
  }
  return OK
}

// IC(0) forward + backward triangular solve fused with dot(r, z):
//   L y = r, U z = y (where U = L^T in CSR), returns dot(r, z) in one pass!
fn ic0_tri_solve_dot(
  n: usize,
  l_rp: &[u32], l_ci: &[u32], l_va: &[f64],
  u_rp: &[u32], u_ci: &[u32], u_va: &[f64],
  l_inv_d: &[f64],
  r: &[f64], y: &mut [f64], z: &mut [f64]
) -> f64 {
  if n == 0usize { return 0.0f64 }
  let mut rz: f64 = 0.0f64
  if n + 1usize <= l_rp.len() && n + 1usize <= u_rp.len() &&
     n <= l_inv_d.len() && n <= r.len() && n <= y.len() && n <= z.len() {
    // Forward solve: L y = r
    let mut s: usize = l_rp[0usize] as usize
    for i in 0usize..n {
      let row_end: usize = l_rp[i + 1usize] as usize
      let mut acc: f64 = r[i]
      if row_end > s {
        let e: usize = row_end - 1usize
        if e <= l_ci.len() && e <= l_va.len() {
          let mut k: usize = s
          while k + 2usize < e {
            let c0: usize = l_ci[k] as usize
            let c1: usize = l_ci[k + 1usize] as usize
            let c2: usize = l_ci[k + 2usize] as usize
            if c0 < n && c1 < n && c2 < n {
              let p0: f64 = l_va[k] * y[c0]
              let p1: f64 = l_va[k + 1usize] * y[c1]
              let p2: f64 = l_va[k + 2usize] * y[c2]
              acc = acc - ((p0 + p1) + p2)
            } else {
              if c0 < n { acc = acc - l_va[k] * y[c0] }
              if c1 < n { acc = acc - l_va[k + 1usize] * y[c1] }
              if c2 < n { acc = acc - l_va[k + 2usize] * y[c2] }
            }
            k = k + 3usize
          }
          while k < e {
            let c: usize = l_ci[k] as usize
            if c < n {
              acc = acc - l_va[k] * y[c]
            }
            k = k + 1usize
          }
        }
      }
      y[i] = acc * l_inv_d[i]
      s = row_end
    }
    // Backward solve: U z = y (diagonal is at u_rp[i]), fused with rz = dot(r, z)
    let mut row_end_u: usize = u_rp[n] as usize
    let mut i: usize = n
    while i > 0usize {
      i = i - 1usize
      let row_start_u: usize = u_rp[i] as usize
      let s_u: usize = row_start_u + 1usize
      let mut acc: f64 = y[i]
      if s_u < row_end_u && row_end_u <= u_ci.len() && row_end_u <= u_va.len() {
        let mut k: usize = s_u
        while k + 2usize < row_end_u {
          let c0: usize = u_ci[k] as usize
          let c1: usize = u_ci[k + 1usize] as usize
          let c2: usize = u_ci[k + 2usize] as usize
          if c0 < n && c1 < n && c2 < n {
            let p0: f64 = u_va[k] * z[c0]
            let p1: f64 = u_va[k + 1usize] * z[c1]
            let p2: f64 = u_va[k + 2usize] * z[c2]
            acc = acc - ((p0 + p1) + p2)
          } else {
            if c0 < n { acc = acc - u_va[k] * z[c0] }
            if c1 < n { acc = acc - u_va[k + 1usize] * z[c1] }
            if c2 < n { acc = acc - u_va[k + 2usize] * z[c2] }
          }
          k = k + 3usize
        }
        while k < row_end_u {
          let c: usize = u_ci[k] as usize
          if c < n {
            acc = acc - u_va[k] * z[c]
          }
          k = k + 1usize
        }
      }
      let zi: f64 = acc * l_inv_d[i]
      z[i] = zi
      rz = rz + r[i] * zi
      row_end_u = row_start_u
    }
  }
  return rz
}

// Unpreconditioned CG (out_iters[0], out_res[0])
fn solve_cg(
  nrows: usize, ncols: usize, check_sym: bool, jobs: usize,
  rp: &[u32], ci: &[u32], va: &[f64],
  b: &[f64], tol: f64, max_iter: usize,
  x: &mut [f64], out_iters: &mut [usize], out_res: &mut [f64]
) -> i32 {
  if nrows != ncols || nrows == 0usize { return ERR_DIM_MISMATCH }
  if check_sym {
    if !csr_is_symmetric(nrows, ncols, rp, ci, va) { return ERR_NON_SPD }
  }
  let n: usize = nrows
  region sr {
    let mut r = alloc<f64>(n) in sr
    let mut p = alloc<f64>(n) in sr
    let mut ap = alloc<f64>(n) in sr
    let mut p1 = alloc<f64>(PAR_BLOCKS) in sr
    let mut p2 = alloc<f64>(PAR_BLOCKS) in sr

    for i in 0usize..n {
      x[i] = 0.0f64
      r[i] = b[i]
      p[i] = b[i]
    }
    let mut rr: f64 = norm2_blocks(n, jobs, r, p1)
    let b_norm: f64 = sqrt(rr)
    if b_norm <= 1.0e-30f64 {
      out_iters[0usize] = 0usize
      out_res[0usize] = 0.0f64
      return OK
    }

    let stop_r2: f64 = (tol * 0.85f64 * b_norm) * (tol * 0.85f64 * b_norm)
    let mut iters: usize = 0usize
    let mut converged: bool = false

    while iters < max_iter {
      spmv_dot_fused(n, jobs, rp, ci, va, p, ap, p1, p2)
      let mut pap: f64 = 0.0f64
      let mut pp: f64 = 0.0f64
      for bl in 0usize..PAR_BLOCKS {
        pap = pap + p1[bl]
        pp = pp + p2[bl]
      }
      if pap <= EPS_BREAK * max_f64(1.0f64, pp) || !is_finite_f64(pap) {
        return ERR_NON_SPD
      }
      let alpha: f64 = rr / pap
      let rr_new: f64 = cg_update_xr_fused(n, jobs, alpha, p, ap, x, r, p1)
      iters = iters + 1usize
      if !is_finite_f64(rr_new) { return ERR_BREAKDOWN }
      if rr_new <= stop_r2 {
        converged = true
        break
      }
      let beta: f64 = rr_new / rr
      vec_xpby(n, jobs, beta, r, p)
      rr = rr_new
    }

    if !converged { return ERR_MAX_ITER }
    let rel: f64 = compute_rel_residual(n, jobs, rp, ci, va, x, b)
    out_iters[0usize] = iters
    out_res[0usize] = rel
    if !is_finite_f64(rel) || rel > tol { return ERR_RESIDUAL_FAIL }
    return OK
  }
}

// Jacobi-Preconditioned CG (fused 3-pass parallel PCG)
fn solve_pcg_jacobi(
  nrows: usize, ncols: usize, check_sym: bool, jobs: usize,
  rp: &[u32], ci: &[u32], va: &[f64],
  b: &[f64], tol: f64, max_iter: usize,
  x: &mut [f64], out_iters: &mut [usize], out_res: &mut [f64]
) -> i32 {
  if nrows != ncols || nrows == 0usize { return ERR_DIM_MISMATCH }
  if check_sym {
    if !csr_is_symmetric(nrows, ncols, rp, ci, va) { return ERR_NON_SPD }
  }
  let n: usize = nrows
  region sr {
    let mut inv_d = alloc<f64>(n) in sr
    let drc: i32 = extract_inv_diag(n, true, rp, ci, va, inv_d)
    if drc != OK { return drc }

    let mut r = alloc<f64>(n) in sr
    let mut z = alloc<f64>(n) in sr
    let mut p = alloc<f64>(n) in sr
    let mut ap = alloc<f64>(n) in sr
    let mut p1 = alloc<f64>(PAR_BLOCKS) in sr
    let mut p2 = alloc<f64>(PAR_BLOCKS) in sr

    for i in 0usize..n {
      x[i] = 0.0f64
      r[i] = b[i]
      let zi: f64 = inv_d[i] * b[i]
      z[i] = zi
      p[i] = zi
    }
    let b2: f64 = norm2_blocks(n, jobs, b, p1)
    let b_norm: f64 = sqrt(b2)
    if b_norm <= 1.0e-30f64 {
      out_iters[0usize] = 0usize
      out_res[0usize] = 0.0f64
      return OK
    }
    let mut rz: f64 = dot_blocks(n, jobs, r, z, p1)
    if rz <= 0.0f64 || !is_finite_f64(rz) { return ERR_NON_SPD }

    let stop_r2: f64 = (tol * 0.85f64 * b_norm) * (tol * 0.85f64 * b_norm)
    let mut iters: usize = 0usize
    let mut converged: bool = false

    while iters < max_iter {
      spmv_dot_fused(n, jobs, rp, ci, va, p, ap, p1, p2)
      let mut pap: f64 = 0.0f64
      let mut pp: f64 = 0.0f64
      for bl in 0usize..PAR_BLOCKS {
        pap = pap + p1[bl]
        pp = pp + p2[bl]
      }
      if pap <= EPS_BREAK * max_f64(1.0f64, pp) || !is_finite_f64(pap) {
        return ERR_NON_SPD
      }
      let alpha: f64 = rz / pap
      jacobi_update_xrz_fused(n, jobs, alpha, p, ap, inv_d, x, r, z, p1, p2)
      let mut rz_new: f64 = 0.0f64
      let mut rr_new: f64 = 0.0f64
      for bl in 0usize..PAR_BLOCKS {
        rz_new = rz_new + p1[bl]
        rr_new = rr_new + p2[bl]
      }
      iters = iters + 1usize
      if !is_finite_f64(rr_new) || !is_finite_f64(rz_new) { return ERR_BREAKDOWN }
      if rr_new <= stop_r2 {
        converged = true
        break
      }
      if rz_new <= 0.0f64 { return ERR_NON_SPD }
      let beta: f64 = rz_new / rz
      vec_xpby(n, jobs, beta, z, p)
      rz = rz_new
    }

    if !converged { return ERR_MAX_ITER }
    let rel: f64 = compute_rel_residual(n, jobs, rp, ci, va, x, b)
    out_iters[0usize] = iters
    out_res[0usize] = rel
    if !is_finite_f64(rel) || rel > tol { return ERR_RESIDUAL_FAIL }
    return OK
  }
}

// IC(0) Incomplete Cholesky PCG (returns factor_ns in out_timings[0], solve_ns in out_timings[1], l_nnz in out_iters[1])
fn solve_pcg_ic0(
  nrows: usize, ncols: usize, check_sym: bool, jobs: usize,
  rp: &[u32], ci: &[u32], va: &[f64],
  b: &[f64], tol: f64, max_iter: usize,
  x: &mut [f64], out_iters: &mut [usize], out_res: &mut [f64], out_timings: &mut [u64]
) -> i32 {
  if nrows != ncols || nrows == 0usize { return ERR_DIM_MISMATCH }
  if check_sym {
    if !csr_is_symmetric(nrows, ncols, rp, ci, va) { return ERR_NON_SPD }
  }
  let n: usize = nrows
  region sr {
    let tf0: u64 = now_ns()
    let mut l_rp = alloc<u32>(n + 1usize) in sr
    let crc: i32 = ic0_count_lower(n, rp, ci, l_rp)
    if crc != OK { return crc }
    let l_nnz: usize = l_rp[n] as usize
    let mut l_ci = alloc<u32>(l_nnz) in sr
    let mut l_va = alloc<f64>(l_nnz) in sr
    let mut l_inv_d = alloc<f64>(n) in sr
    let frc: i32 = ic0_factorize(n, rp, ci, va, l_rp, l_ci, l_va, l_inv_d)
    if frc != OK { return frc }

    // Precompute U = L^T in CSR for cache-friendly dot-product backward solve
    let mut u_rp = alloc<u32>(n + 1usize) in sr
    let mut u_ci = alloc<u32>(l_nnz) in sr
    let mut u_va = alloc<f64>(l_nnz) in sr
    csr_to_csc(n, n, l_rp, l_ci, l_va, u_rp, u_ci, u_va)
    let tf1: u64 = now_ns()

    let mut r = alloc<f64>(n) in sr
    let mut y = alloc<f64>(n) in sr
    let mut z = alloc<f64>(n) in sr
    let mut p = alloc<f64>(n) in sr
    let mut ap = alloc<f64>(n) in sr
    let mut p1 = alloc<f64>(PAR_BLOCKS) in sr
    let mut p2 = alloc<f64>(PAR_BLOCKS) in sr

    for i in 0usize..n {
      x[i] = 0.0f64
      r[i] = b[i]
    }
    let b2: f64 = norm2_blocks(n, jobs, b, p1)
    let b_norm: f64 = sqrt(b2)
    if b_norm <= 1.0e-30f64 {
      out_iters[0usize] = 0usize
      out_iters[1usize] = l_nnz
      out_res[0usize] = 0.0f64
      out_timings[0usize] = tf1 - tf0
      out_timings[1usize] = 0u64
      return OK
    }

    let ts0: u64 = now_ns()
    let mut rz: f64 = ic0_tri_solve_dot(n, l_rp, l_ci, l_va, u_rp, u_ci, u_va, l_inv_d, r, y, z)
    for i in 0usize..n { p[i] = z[i] }
    if rz <= 0.0f64 || !is_finite_f64(rz) { return ERR_NON_SPD }

    let stop_r2: f64 = (tol * 0.85f64 * b_norm) * (tol * 0.85f64 * b_norm)
    let mut iters: usize = 0usize
    let mut converged: bool = false

    while iters < max_iter {
      spmv_dot_fused(n, jobs, rp, ci, va, p, ap, p1, p2)
      let mut pap: f64 = 0.0f64
      let mut pp: f64 = 0.0f64
      for bl in 0usize..PAR_BLOCKS {
        pap = pap + p1[bl]
        pp = pp + p2[bl]
      }
      if pap <= EPS_BREAK * max_f64(1.0f64, pp) || !is_finite_f64(pap) {
        return ERR_NON_SPD
      }
      let alpha: f64 = rz / pap
      let rr_new: f64 = cg_update_xr_fused(n, jobs, alpha, p, ap, x, r, p1)
      iters = iters + 1usize
      if !is_finite_f64(rr_new) { return ERR_BREAKDOWN }
      if rr_new <= stop_r2 {
        converged = true
        break
      }
      let rz_new: f64 = ic0_tri_solve_dot(n, l_rp, l_ci, l_va, u_rp, u_ci, u_va, l_inv_d, r, y, z)
      if rz_new <= 0.0f64 || !is_finite_f64(rz_new) { return ERR_NON_SPD }
      let beta: f64 = rz_new / rz
      vec_xpby(n, jobs, beta, z, p)
      rz = rz_new
    }
    let ts1: u64 = now_ns()

    if !converged { return ERR_MAX_ITER }
    let rel: f64 = compute_rel_residual(n, jobs, rp, ci, va, x, b)
    out_iters[0usize] = iters
    out_iters[1usize] = l_nnz
    out_res[0usize] = rel
    out_timings[0usize] = tf1 - tf0
    out_timings[1usize] = ts1 - ts0
    if !is_finite_f64(rel) || rel > tol { return ERR_RESIDUAL_FAIL }
    return OK
  }
}

// BiCGSTAB (van der Vorst 1992) with optional Jacobi preconditioning for non-symmetric sparse systems
#tile(15, 15)
fn bicgstab_update_p(
  n: usize, jobs: usize, beta: f64, omega: f64,
  r: &[f64], v: &[f64], p: &mut [f64]
) -> () {
  let block: usize = (n + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  if n <= r.len() && n <= v.len() && n <= p.len() {
    if jobs <= 1usize {
      for bl in 0usize..PAR_BLOCKS {
        let base: usize = bl * block
        for i in 0usize..block {
          let idx: usize = base + i
          if idx < n {
            p[base + i] = r[idx] + beta * (p[base + i] - omega * v[idx])
          }
        }
      }
    } else {
      par for bl in 0usize..PAR_BLOCKS {
        let base: usize = bl * block
        for i in 0usize..block {
          let idx: usize = base + i
          if idx < n {
            p[base + i] = r[idx] + beta * (p[base + i] - omega * v[idx])
          }
        }
      }
    }
  }
}

#tile(15, 15)
fn bicgstab_apply_diag(
  n: usize, jobs: usize, use_jacobi: bool,
  inv_d: &[f64], src: &[f64], dst: &mut [f64]
) -> () {
  let block: usize = (n + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  if n <= inv_d.len() && n <= src.len() && n <= dst.len() {
    if jobs <= 1usize {
      for bl in 0usize..PAR_BLOCKS {
        let base: usize = bl * block
        for i in 0usize..block {
          let idx: usize = base + i
          if idx < n {
            dst[base + i] = if use_jacobi { inv_d[idx] * src[idx] } else { src[idx] }
          }
        }
      }
    } else {
      par for bl in 0usize..PAR_BLOCKS {
        let base: usize = bl * block
        for i in 0usize..block {
          let idx: usize = base + i
          if idx < n {
            dst[base + i] = if use_jacobi { inv_d[idx] * src[idx] } else { src[idx] }
          }
        }
      }
    }
  }
}

#tile(15, 15)
fn bicgstab_form_s(
  n: usize, jobs: usize, alpha: f64,
  r: &[f64], v: &[f64], s: &mut [f64], part_ss: &mut [f64]
) -> f64 {
  let block: usize = (n + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  if n <= r.len() && n <= v.len() && n <= s.len() && PAR_BLOCKS <= part_ss.len() {
    if jobs <= 1usize {
      for bl in 0usize..PAR_BLOCKS {
        let base: usize = bl * block
        let mut ss: f64 = 0.0f64
        for i in 0usize..block {
          let idx: usize = base + i
          if idx < n {
            let sv: f64 = r[idx] - alpha * v[idx]
            s[base + i] = sv
            ss = ss + sv * sv
          }
        }
        part_ss[bl] = ss
      }
    } else {
      par for bl in 0usize..PAR_BLOCKS {
        let base: usize = bl * block
        let mut ss: f64 = 0.0f64
        for i in 0usize..block {
          let idx: usize = base + i
          if idx < n {
            let sv: f64 = r[idx] - alpha * v[idx]
            s[base + i] = sv
            ss = ss + sv * sv
          }
        }
        part_ss[bl] = ss
      }
    }
  }
  let mut tot: f64 = 0.0f64
  for bl in 0usize..PAR_BLOCKS { tot = tot + part_ss[bl] }
  return tot
}

#tile(15, 15)
fn bicgstab_update_xr(
  n: usize, jobs: usize, alpha: f64, omega: f64,
  phat: &[f64], shat: &[f64], s: &[f64], t: &[f64],
  x: &mut [f64], r: &mut [f64], part_rr: &mut [f64]
) -> f64 {
  let block: usize = (n + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  if n <= phat.len() && n <= shat.len() && n <= s.len() && n <= t.len() &&
     n <= x.len() && n <= r.len() && PAR_BLOCKS <= part_rr.len() {
    if jobs <= 1usize {
      for bl in 0usize..PAR_BLOCKS {
        let base: usize = bl * block
        let mut rr: f64 = 0.0f64
        for i in 0usize..block {
          let idx: usize = base + i
          if idx < n {
            x[base + i] = x[base + i] + alpha * phat[idx] + omega * shat[idx]
            let nr: f64 = s[idx] - omega * t[idx]
            r[base + i] = nr
            rr = rr + nr * nr
          }
        }
        part_rr[bl] = rr
      }
    } else {
      par for bl in 0usize..PAR_BLOCKS {
        let base: usize = bl * block
        let mut rr: f64 = 0.0f64
        for i in 0usize..block {
          let idx: usize = base + i
          if idx < n {
            x[base + i] = x[base + i] + alpha * phat[idx] + omega * shat[idx]
            let nr: f64 = s[idx] - omega * t[idx]
            r[base + i] = nr
            rr = rr + nr * nr
          }
        }
        part_rr[bl] = rr
      }
    }
  }
  let mut tot: f64 = 0.0f64
  for bl in 0usize..PAR_BLOCKS { tot = tot + part_rr[bl] }
  return tot
}

fn solve_bicgstab(
  nrows: usize, ncols: usize, use_jacobi: bool, jobs: usize,
  rp: &[u32], ci: &[u32], va: &[f64],
  b: &[f64], tol: f64, max_iter: usize,
  x: &mut [f64], out_iters: &mut [usize], out_res: &mut [f64]
) -> i32 {
  if nrows != ncols || nrows == 0usize { return ERR_DIM_MISMATCH }
  let n: usize = nrows
  region sr {
    let mut inv_d = alloc<f64>(n) in sr
    if use_jacobi {
      let drc: i32 = extract_inv_diag(n, false, rp, ci, va, inv_d)
      if drc != OK { return drc }
    } else {
      for i in 0usize..n { inv_d[i] = 1.0f64 }
    }

    let mut r = alloc<f64>(n) in sr
    let mut rhat = alloc<f64>(n) in sr
    let mut p = alloc<f64>(n) in sr
    let mut phat = alloc<f64>(n) in sr
    let mut v = alloc<f64>(n) in sr
    let mut s = alloc<f64>(n) in sr
    let mut shat = alloc<f64>(n) in sr
    let mut t = alloc<f64>(n) in sr
    let mut p1 = alloc<f64>(PAR_BLOCKS) in sr

    for i in 0usize..n {
      x[i] = 0.0f64
      r[i] = b[i]
      rhat[i] = b[i]
      p[i] = 0.0f64
      v[i] = 0.0f64
    }

    let b2: f64 = norm2_blocks(n, jobs, b, p1)
    let b_norm: f64 = sqrt(b2)
    if b_norm <= 1.0e-30f64 {
      out_iters[0usize] = 0usize
      out_res[0usize] = 0.0f64
      return OK
    }

    let stop_r2: f64 = (tol * 0.85f64 * b_norm) * (tol * 0.85f64 * b_norm)
    let mut rho_old: f64 = 1.0f64
    let mut alpha: f64 = 1.0f64
    let mut omega: f64 = 1.0f64
    let mut iters: usize = 0usize
    let mut converged: bool = false

    while iters < max_iter {
      let rho: f64 = dot_blocks(n, jobs, rhat, r, p1)
      if abs_f64(rho) <= EPS_BREAK || !is_finite_f64(rho) { return ERR_BREAKDOWN }

      if iters == 0usize {
        for i in 0usize..n { p[i] = r[i] }
      } else {
        if abs_f64(omega) <= EPS_BREAK || abs_f64(rho_old) <= EPS_BREAK { return ERR_BREAKDOWN }
        let beta: f64 = (rho / rho_old) * (alpha / omega)
        if !is_finite_f64(beta) { return ERR_BREAKDOWN }
        bicgstab_update_p(n, jobs, beta, omega, r, v, p)
      }

      bicgstab_apply_diag(n, jobs, use_jacobi, inv_d, p, phat)
      spmv_csr(n, jobs, rp, ci, va, phat, v)
      let rv: f64 = dot_blocks(n, jobs, rhat, v, p1)
      if abs_f64(rv) <= EPS_BREAK || !is_finite_f64(rv) { return ERR_BREAKDOWN }
      alpha = rho / rv
      if !is_finite_f64(alpha) { return ERR_BREAKDOWN }

      let ss: f64 = bicgstab_form_s(n, jobs, alpha, r, v, s, p1)
      if !is_finite_f64(ss) { return ERR_BREAKDOWN }
      if ss <= stop_r2 {
        for i in 0usize..n { x[i] = x[i] + alpha * phat[i] }
        iters = iters + 1usize
        converged = true
        break
      }

      bicgstab_apply_diag(n, jobs, use_jacobi, inv_d, s, shat)
      spmv_csr(n, jobs, rp, ci, va, shat, t)
      let tt: f64 = norm2_blocks(n, jobs, t, p1)
      let ts: f64 = dot_blocks(n, jobs, t, s, p1)
      if tt <= EPS_BREAK || !is_finite_f64(tt) || !is_finite_f64(ts) { return ERR_BREAKDOWN }
      omega = ts / tt
      if !is_finite_f64(omega) { return ERR_BREAKDOWN }

      let rr_new: f64 = bicgstab_update_xr(n, jobs, alpha, omega, phat, shat, s, t, x, r, p1)
      iters = iters + 1usize
      if !is_finite_f64(rr_new) { return ERR_BREAKDOWN }
      if rr_new <= stop_r2 {
        converged = true
        break
      }
      if abs_f64(omega) <= EPS_BREAK { return ERR_BREAKDOWN }
      rho_old = rho
    }

    if !converged { return ERR_MAX_ITER }
    let rel: f64 = compute_rel_residual(n, jobs, rp, ci, va, x, b)
    out_iters[0usize] = iters
    out_res[0usize] = rel
    if !is_finite_f64(rel) || rel > tol { return ERR_RESIDUAL_FAIL }
    return OK
  }
}

// ============================================================================
// 7. Deterministic Sparse Matrix Generators (2D/3D Poisson, Aniso, AdvDiff)
// ============================================================================

fn build_poisson2d(
  nx: usize, kx: f64, ky: f64,
  rp: &mut [u32], ci: &mut [u32], va: &mut [f64]
) -> usize {
  let diag: f64 = 2.0f64 * (kx + ky)
  let mut pos: usize = 0usize
  rp[0usize] = 0u32
  for gy in 0usize..nx {
    for gx in 0usize..nx {
      let row: usize = gy * nx + gx
      if gy > 0usize {
        ci[pos] = (row - nx) as u32; va[pos] = 0.0f64 - ky; pos = pos + 1usize
      }
      if gx > 0usize {
        ci[pos] = (row - 1usize) as u32; va[pos] = 0.0f64 - kx; pos = pos + 1usize
      }
      ci[pos] = row as u32; va[pos] = diag; pos = pos + 1usize
      if gx + 1usize < nx {
        ci[pos] = (row + 1usize) as u32; va[pos] = 0.0f64 - kx; pos = pos + 1usize
      }
      if gy + 1usize < nx {
        ci[pos] = (row + nx) as u32; va[pos] = 0.0f64 - ky; pos = pos + 1usize
      }
      rp[row + 1usize] = pos as u32
    }
  }
  return pos
}

fn build_poisson3d(
  nx: usize,
  rp: &mut [u32], ci: &mut [u32], va: &mut [f64]
) -> usize {
  let plane: usize = nx * nx
  let mut pos: usize = 0usize
  rp[0usize] = 0u32
  for gz in 0usize..nx {
    for gy in 0usize..nx {
      for gx in 0usize..nx {
        let row: usize = gz * plane + gy * nx + gx
        if gz > 0usize {
          ci[pos] = (row - plane) as u32; va[pos] = -1.0f64; pos = pos + 1usize
        }
        if gy > 0usize {
          ci[pos] = (row - nx) as u32; va[pos] = -1.0f64; pos = pos + 1usize
        }
        if gx > 0usize {
          ci[pos] = (row - 1usize) as u32; va[pos] = -1.0f64; pos = pos + 1usize
        }
        ci[pos] = row as u32; va[pos] = 6.0f64; pos = pos + 1usize
        if gx + 1usize < nx {
          ci[pos] = (row + 1usize) as u32; va[pos] = -1.0f64; pos = pos + 1usize
        }
        if gy + 1usize < nx {
          ci[pos] = (row + nx) as u32; va[pos] = -1.0f64; pos = pos + 1usize
        }
        if gz + 1usize < nx {
          ci[pos] = (row + plane) as u32; va[pos] = -1.0f64; pos = pos + 1usize
        }
        rp[row + 1usize] = pos as u32
      }
    }
  }
  return pos
}

// Non-symmetric 2D upwind advection-diffusion: -laplacian(u) + bx*du/dx + by*du/dy
fn build_advdiff2d(
  nx: usize, bx: f64, by: f64,
  rp: &mut [u32], ci: &mut [u32], va: &mut [f64]
) -> usize {
  let h: f64 = 1.0f64 / ((nx + 1usize) as f64)
  let ax: f64 = bx * h
  let ay: f64 = by * h
  let diag: f64 = 4.0f64 + ax + ay
  let mut pos: usize = 0usize
  rp[0usize] = 0u32
  for gy in 0usize..nx {
    for gx in 0usize..nx {
      let row: usize = gy * nx + gx
      if gy > 0usize {
        ci[pos] = (row - nx) as u32; va[pos] = -1.0f64 - ay; pos = pos + 1usize
      }
      if gx > 0usize {
        ci[pos] = (row - 1usize) as u32; va[pos] = -1.0f64 - ax; pos = pos + 1usize
      }
      ci[pos] = row as u32; va[pos] = diag; pos = pos + 1usize
      if gx + 1usize < nx {
        ci[pos] = (row + 1usize) as u32; va[pos] = -1.0f64; pos = pos + 1usize
      }
      if gy + 1usize < nx {
        ci[pos] = (row + nx) as u32; va[pos] = -1.0f64; pos = pos + 1usize
      }
      rp[row + 1usize] = pos as u32
    }
  }
  return pos
}

fn fill_manufactured_x(n: usize, x: &mut [f64]) -> () {
  for i in 0usize..n {
    let a: f64 = (((i * 17usize + 3usize) % 97usize) as f64) / 97.0f64
    let b: f64 = ((i as f64) + 1.0f64) / ((n as f64) + 1.0f64)
    x[i] = 1.0f64 + 0.5f64 * b * (1.0f64 - b) * 4.0f64 + 0.25f64 * a
  }
}

// ============================================================================
// 8. 24-Case Comprehensive Selftest Suite
// ============================================================================

fn copy_str_slice(s: str, buf: &mut [u8]) -> usize {
  let n: usize = s.len()
  for i in 0usize..n { buf[i] = str_byte(s, i) }
  return n
}

fn cmd_selftest(color: bool) -> i32 {
  let mut passed: usize = 0usize
  let mut failed: usize = 0usize
  let mut digest: u64 = FNV_OFFSET
  let mut ic0_2d_ratio_num: usize = 0usize
  let mut ic0_2d_ratio_den: usize = 1usize
  let mut ic0_aniso_num: usize = 0usize
  let mut ic0_aniso_den: usize = 1usize
  let mut ic0_3d_ratio_num: usize = 0usize
  let mut ic0_3d_ratio_den: usize = 1usize

  region tr {
    let mut meta = alloc<usize>(6usize) in tr
    let mut out_nnz = alloc<usize>(1usize) in tr
    let mut out_len = alloc<usize>(1usize) in tr
    let mut out_it = alloc<usize>(2usize) in tr
    let mut out_res = alloc<f64>(1usize) in tr
    let mut out_tim = alloc<u64>(2usize) in tr
    let mut txt = alloc<u8>(65536usize) in tr
    let mut txt2 = alloc<u8>(65536usize) in tr

    // Case 1: .mtx general parse & serialize exact roundtrip
    if true {
      let s1: str = "%%MatrixMarket matrix coordinate real general\n% comment line\n\n3 4 5\n1 1 2.5\n1 4 -1.25e+00\n2 2 4\n3 1 0.5\n3 3 7.125\n"
      let n1: usize = copy_str_slice(s1, txt)
      let rc1: i32 = mtx_scan_header(txt, n1, meta)
      let mut ok1: bool = rc1 == OK && meta[0usize] == 3usize && meta[1usize] == 4usize && meta[3usize] == 5usize
      if ok1 {
        let mut rp = alloc<u32>(4usize) in tr
        let mut ci = alloc<u32>(5usize) in tr
        let mut va = alloc<f64>(5usize) in tr
        let prc: i32 = mtx_parse_to_csr(txt, n1, meta, rp, ci, va, out_nnz)
        let src: i32 = serialize_csr_mtx(3usize, 4usize, rp, ci, va, false, txt2, out_len)
        let mut meta2 = alloc<usize>(6usize) in tr
        let rc2: i32 = mtx_scan_header(txt2, out_len[0usize], meta2)
        let mut rp2 = alloc<u32>(4usize) in tr
        let mut ci2 = alloc<u32>(5usize) in tr
        let mut va2 = alloc<f64>(5usize) in tr
        let prc2: i32 = if rc2 == OK { mtx_parse_to_csr(txt2, out_len[0usize], meta2, rp2, ci2, va2, out_nnz) } else { rc2 }
        if prc != OK || src != OK || rc2 != OK || prc2 != OK { ok1 = false }
        if ok1 {
          for i in 0usize..4usize { if rp[i] != rp2[i] { ok1 = false } }
          for k in 0usize..5usize {
            if ci[k] != ci2[k] || abs_f64(va[k] - va2[k]) > 1.0e-12f64 { ok1 = false }
          }
          digest = hash_csr_q8(digest, 3usize, 4usize, rp2, ci2, va2)
        }
      }
      if ok1 { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Case 2: .mtx symmetric parse (lower-tri mirroring) & symmetric roundtrip
    if true {
      let s2: str = "%%MatrixMarket matrix coordinate real symmetric\n% SPD 3x3\n3 3 5\n1 1 4.0\n2 1 -1.0\n2 2 4.0\n3 2 -1.0\n3 3 4.0\n"
      let n2: usize = copy_str_slice(s2, txt)
      let rc1: i32 = mtx_scan_header(txt, n2, meta)
      let mut ok2: bool = rc1 == OK && meta[2usize] == 1usize
      if ok2 {
        let mut rp = alloc<u32>(4usize) in tr
        let mut ci = alloc<u32>(10usize) in tr
        let mut va = alloc<f64>(10usize) in tr
        let prc: i32 = mtx_parse_to_csr(txt, n2, meta, rp, ci, va, out_nnz)
        if prc != OK || out_nnz[0usize] != 7usize || !csr_is_symmetric(3usize, 3usize, rp, ci, va) { ok2 = false }
        let src: i32 = serialize_csr_mtx(3usize, 3usize, rp, ci, va, true, txt2, out_len)
        let mut meta2 = alloc<usize>(6usize) in tr
        let rc2: i32 = mtx_scan_header(txt2, out_len[0usize], meta2)
        let mut rp2 = alloc<u32>(4usize) in tr
        let mut ci2 = alloc<u32>(10usize) in tr
        let mut va2 = alloc<f64>(10usize) in tr
        let prc2: i32 = if rc2 == OK { mtx_parse_to_csr(txt2, out_len[0usize], meta2, rp2, ci2, va2, out_nnz) } else { rc2 }
        if src != OK || rc2 != OK || prc2 != OK || out_nnz[0usize] != 7usize { ok2 = false }
        if ok2 {
          for k in 0usize..7usize {
            if ci[k] != ci2[k] || abs_f64(va[k] - va2[k]) > 1.0e-12f64 { ok2 = false }
          }
          digest = hash_csr_q8(digest, 3usize, 3usize, rp2, ci2, va2)
        }
      }
      if ok2 { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Case 3: .mtx duplicate summation & unsorted COO canonicalization
    if true {
      let s3: str = "%%MatrixMarket matrix coordinate real general\n2 3 5\n2 3 1.5\n1 2 3.25\n1 1 2.0\n1 2 1.75\n2 3 2.5\n"
      let n3: usize = copy_str_slice(s3, txt)
      let rc: i32 = mtx_scan_header(txt, n3, meta)
      let mut ok3: bool = rc == OK
      if ok3 {
        let mut rp = alloc<u32>(3usize) in tr
        let mut ci = alloc<u32>(5usize) in tr
        let mut va = alloc<f64>(5usize) in tr
        let prc: i32 = mtx_parse_to_csr(txt, n3, meta, rp, ci, va, out_nnz)
        if prc != OK || out_nnz[0usize] != 3usize { ok3 = false }
        if ok3 {
          if ci[0usize] != 0u32 || abs_f64(va[0usize] - 2.0f64) > 1.0e-12f64 { ok3 = false }
          if ci[1usize] != 1u32 || abs_f64(va[1usize] - 5.0f64) > 1.0e-12f64 { ok3 = false }
          if ci[2usize] != 2u32 || abs_f64(va[2usize] - 4.0f64) > 1.0e-12f64 { ok3 = false }
          digest = hash_csr_q8(digest, 2usize, 3usize, rp, ci, va)
        }
      }
      if ok3 { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Case 4: CSR <-> CSC exact double-transpose (A^T)^T == A on rectangular 7x5
    if true {
      let m: usize = 7usize
      let n: usize = 5usize
      let mut rp = alloc<u32>(m + 1usize) in tr
      let mut ci = alloc<u32>(35usize) in tr
      let mut va = alloc<f64>(35usize) in tr
      let mut pos: usize = 0usize
      rp[0usize] = 0u32
      for r in 0usize..m {
        for c in 0usize..n {
          if ((r * 3usize + c * 5usize) % 4usize) != 0usize {
            ci[pos] = c as u32
            va[pos] = ((r as f64) * 1.25f64) - ((c as f64) * 0.5f64) + 0.125f64
            pos = pos + 1usize
          }
        }
        rp[r + 1usize] = pos as u32
      }
      let mut cp = alloc<u32>(n + 1usize) in tr
      let mut ri = alloc<u32>(pos) in tr
      let mut cva = alloc<f64>(pos) in tr
      csr_to_csc(m, n, rp, ci, va, cp, ri, cva)
      let mut rp2 = alloc<u32>(m + 1usize) in tr
      let mut ci2 = alloc<u32>(pos) in tr
      let mut va2 = alloc<f64>(pos) in tr
      csr_to_csc(n, m, cp, ri, cva, rp2, ci2, va2)
      let mut ok4: bool = true
      for i in 0usize..(m + 1usize) { if rp[i] != rp2[i] { ok4 = false } }
      for k in 0usize..pos { if ci[k] != ci2[k] || va[k] != va2[k] { ok4 = false } }
      digest = hash_csr_q8(digest, n, m, cp, ri, cva)
      if ok4 { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Case 5: SpMV exact vs independent dense oracle on rectangular 11x9
    if true {
      let m: usize = 11usize
      let n: usize = 9usize
      let mut dense = alloc<f64>(m * n) in tr
      let mut rp = alloc<u32>(m + 1usize) in tr
      let mut ci = alloc<u32>(m * n) in tr
      let mut va = alloc<f64>(m * n) in tr
      let mut x = alloc<f64>(n) in tr
      let mut y_sp = alloc<f64>(m) in tr
      let mut y_dn = alloc<f64>(m) in tr
      for c in 0usize..n { x[c] = 1.0f64 + ((c as f64) * 0.375f64) }
      let mut pos: usize = 0usize
      rp[0usize] = 0u32
      for r in 0usize..m {
        for c in 0usize..n {
          if ((r + c * 2usize) % 3usize) == 0usize {
            let v: f64 = (((r * 7usize + c * 3usize) % 13usize) as f64) - 5.5f64
            dense[r * n + c] = v
            ci[pos] = c as u32
            va[pos] = v
            pos = pos + 1usize
          } else {
            dense[r * n + c] = 0.0f64
          }
        }
        rp[r + 1usize] = pos as u32
      }
      spmv_csr(m, 1usize, rp, ci, va, x, y_sp)
      for r in 0usize..m {
        let mut s: f64 = 0.0f64
        for c in 0usize..n { s = s + dense[r * n + c] * x[c] }
        y_dn[r] = s
      }
      let mut ok5: bool = true
      for r in 0usize..m { if abs_f64(y_sp[r] - y_dn[r]) > 1.0e-12f64 { ok5 = false } }
      digest = hash_vec_q8(digest, y_sp, m)
      if ok5 { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Case 6: SpMV 1c vs 15c #tile(15) par for bit-exact parity on 50x50 2D Poisson
    if true {
      let nx: usize = 50usize
      let n: usize = nx * nx
      let mut rp = alloc<u32>(n + 1usize) in tr
      let mut ci = alloc<u32>(5usize * n) in tr
      let mut va = alloc<f64>(5usize * n) in tr
      let _nnz: usize = build_poisson2d(nx, 1.0f64, 1.0f64, rp, ci, va)
      let mut x = alloc<f64>(n) in tr
      let mut y1 = alloc<f64>(n) in tr
      let mut y15 = alloc<f64>(n) in tr
      fill_manufactured_x(n, x)
      spmv_csr(n, 1usize, rp, ci, va, x, y1)
      spmv_csr(n, 15usize, rp, ci, va, x, y15)
      let mut ok6: bool = true
      for i in 0usize..n { if y1[i] != y15[i] { ok6 = false } }
      digest = hash_vec_q8(digest, y15, n)
      if ok6 { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Case 7: SpGEMM (Gustavson) exact vs independent dense O(m*k*n) oracle on 8x10 * 10x7
    if true {
      let m: usize = 8usize
      let kdim: usize = 10usize
      let n: usize = 7usize
      let mut da = alloc<f64>(m * kdim) in tr
      let mut db = alloc<f64>(kdim * n) in tr
      let mut dc = alloc<f64>(m * n) in tr
      let mut a_rp = alloc<u32>(m + 1usize) in tr
      let mut a_ci = alloc<u32>(m * kdim) in tr
      let mut a_va = alloc<f64>(m * kdim) in tr
      let mut b_rp = alloc<u32>(kdim + 1usize) in tr
      let mut b_ci = alloc<u32>(kdim * n) in tr
      let mut b_va = alloc<f64>(kdim * n) in tr
      let mut pa: usize = 0usize
      a_rp[0usize] = 0u32
      for r in 0usize..m {
        for c in 0usize..kdim {
          if ((r * 3usize + c) % 3usize) == 0usize {
            let v: f64 = (((r + 2usize * c) % 7usize) as f64) - 2.5f64
            da[r * kdim + c] = v
            a_ci[pa] = c as u32; a_va[pa] = v; pa = pa + 1usize
          } else { da[r * kdim + c] = 0.0f64 }
        }
        a_rp[r + 1usize] = pa as u32
      }
      let mut pb: usize = 0usize
      b_rp[0usize] = 0u32
      for r in 0usize..kdim {
        for c in 0usize..n {
          if ((r + c * 2usize) % 3usize) == 1usize {
            let v: f64 = (((r * 5usize + c) % 9usize) as f64) - 3.25f64
            db[r * n + c] = v
            b_ci[pb] = c as u32; b_va[pb] = v; pb = pb + 1usize
          } else { db[r * n + c] = 0.0f64 }
        }
        b_rp[r + 1usize] = pb as u32
      }
      for r in 0usize..m {
        for c in 0usize..n {
          let mut s: f64 = 0.0f64
          for kk in 0usize..kdim { s = s + da[r * kdim + kk] * db[kk * n + c] }
          dc[r * n + c] = s
        }
      }
      let mut c_rp = alloc<u32>(m + 1usize) in tr
      let mut gm = alloc<u64>(2usize) in tr
      let prc: i32 = spgemm_plan(m, kdim, kdim, n, 1usize, a_rp, a_ci, b_rp, b_ci, c_rp, gm)
      let cnnz: usize = gm[0usize] as usize
      let mut c_ci = alloc<u32>(if cnnz > 0usize { cnnz } else { 1usize }) in tr
      let mut c_va = alloc<f64>(if cnnz > 0usize { cnnz } else { 1usize }) in tr
      spgemm_execute(m, n, 1usize, a_rp, a_ci, a_va, b_rp, b_ci, b_va, c_rp, c_ci, c_va)
      let mut ok7: bool = prc == OK
      let mut c_dn = alloc<f64>(m * n) in tr
      for i in 0usize..(m * n) { c_dn[i] = 0.0f64 }
      for r in 0usize..m {
        let s: usize = c_rp[r] as usize
        let e: usize = c_rp[r + 1usize] as usize
        for kk in s..e { c_dn[r * n + (c_ci[kk] as usize)] = c_va[kk] }
      }
      for i in 0usize..(m * n) {
        if abs_f64(c_dn[i] - dc[i]) > 1.0e-12f64 { ok7 = false }
      }
      digest = hash_csr_q8(digest, m, n, c_rp, c_ci, c_va)
      if ok7 { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Case 8: SpGEMM (C = A*A) 1c vs 15c bit-exact parity on 20x20 2D Poisson
    if true {
      let nx: usize = 20usize
      let n: usize = nx * nx
      let mut rp = alloc<u32>(n + 1usize) in tr
      let mut ci = alloc<u32>(5usize * n) in tr
      let mut va = alloc<f64>(5usize * n) in tr
      let _nnz: usize = build_poisson2d(nx, 1.0f64, 1.0f64, rp, ci, va)
      let mut rp2 = alloc<u32>(n + 1usize) in tr
      let mut ci2 = alloc<u32>(5usize * n) in tr
      let mut va2 = alloc<f64>(5usize * n) in tr
      let _nnz2: usize = build_poisson2d(nx, 1.0f64, 1.0f64, rp2, ci2, va2)
      let mut crp1 = alloc<u32>(n + 1usize) in tr
      let mut crp15 = alloc<u32>(n + 1usize) in tr
      let mut gm1 = alloc<u64>(2usize) in tr
      let mut gm15 = alloc<u64>(2usize) in tr
      let _r1: i32 = spgemm_plan(n, n, n, n, 1usize, rp, ci, rp2, ci2, crp1, gm1)
      let _r15: i32 = spgemm_plan(n, n, n, n, 15usize, rp, ci, rp2, ci2, crp15, gm15)
      let cnnz: usize = gm1[0usize] as usize
      let mut cci1 = alloc<u32>(cnnz) in tr
      let mut cva1 = alloc<f64>(cnnz) in tr
      let mut cci15 = alloc<u32>(cnnz) in tr
      let mut cva15 = alloc<f64>(cnnz) in tr
      spgemm_execute(n, n, 1usize, rp, ci, va, rp2, ci2, va2, crp1, cci1, cva1)
      spgemm_execute(n, n, 15usize, rp, ci, va, rp2, ci2, va2, crp15, cci15, cva15)
      let mut ok8: bool = gm1[0usize] == gm15[0usize] && gm1[1usize] == gm15[1usize]
      for i in 0usize..(n + 1usize) { if crp1[i] != crp15[i] { ok8 = false } }
      for k in 0usize..cnnz { if cci1[k] != cci15[k] || abs_f64(cva1[k] - cva15[k]) > 1.0e-12f64 { ok8 = false } }
      digest = hash_csr_q8(digest, n, n, crp15, cci15, cva15)
      if ok8 { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Cases 9, 10, 11: 2D Poisson SPD (32x32, N=1024) CG vs Jacobi-PCG vs IC(0)-PCG + iter reduction proof
    if true {
      let nx: usize = 32usize
      let n: usize = nx * nx
      let mut rp = alloc<u32>(n + 1usize) in tr
      let mut ci = alloc<u32>(5usize * n) in tr
      let mut va = alloc<f64>(5usize * n) in tr
      let _nnz: usize = build_poisson2d(nx, 1.0f64, 1.0f64, rp, ci, va)
      let mut x_true = alloc<f64>(n) in tr
      let mut b = alloc<f64>(n) in tr
      fill_manufactured_x(n, x_true)
      spmv_csr(n, 1usize, rp, ci, va, x_true, b)

      let mut x_cg = alloc<f64>(n) in tr
      let rc_cg: i32 = solve_cg(n, n, true, 1usize, rp, ci, va, b, 1.0e-10f64, 2000usize, x_cg, out_it, out_res)
      let it_cg: usize = out_it[0usize]
      let mut ok9: bool = rc_cg == OK && out_res[0usize] <= 1.0e-10f64
      for i in 0usize..n { if abs_f64(x_cg[i] - x_true[i]) > 1.0e-7f64 { ok9 = false } }
      digest = hash_vec_q8(digest, x_cg, n)
      if ok9 { passed = passed + 1usize } else { failed = failed + 1usize }

      let mut x_jac = alloc<f64>(n) in tr
      let rc_jac: i32 = solve_pcg_jacobi(n, n, true, 1usize, rp, ci, va, b, 1.0e-10f64, 2000usize, x_jac, out_it, out_res)
      let mut ok10: bool = rc_jac == OK && out_res[0usize] <= 1.0e-10f64
      for i in 0usize..n { if abs_f64(x_jac[i] - x_true[i]) > 1.0e-7f64 { ok10 = false } }
      digest = hash_vec_q8(digest, x_jac, n)
      if ok10 { passed = passed + 1usize } else { failed = failed + 1usize }

      let mut x_ic0 = alloc<f64>(n) in tr
      let rc_ic0: i32 = solve_pcg_ic0(n, n, true, 1usize, rp, ci, va, b, 1.0e-10f64, 2000usize, x_ic0, out_it, out_res, out_tim)
      let it_ic0: usize = out_it[0usize]
      ic0_2d_ratio_num = it_cg
      ic0_2d_ratio_den = if it_ic0 > 0usize { it_ic0 } else { 1usize }
      let mut ok11: bool = rc_ic0 == OK && out_res[0usize] <= 1.0e-10f64 && it_ic0 * 2usize < it_cg
      for i in 0usize..n { if abs_f64(x_ic0[i] - x_true[i]) > 1.0e-7f64 { ok11 = false } }
      digest = hash_vec_q8(digest, x_ic0, n)
      if ok11 { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Case 12: 2D Anisotropic Poisson (40x40, kx=100, ky=1) dramatic IC(0) reduction (>3.5x)
    if true {
      let nx: usize = 40usize
      let n: usize = nx * nx
      let mut rp = alloc<u32>(n + 1usize) in tr
      let mut ci = alloc<u32>(5usize * n) in tr
      let mut va = alloc<f64>(5usize * n) in tr
      let _nnz: usize = build_poisson2d(nx, 100.0f64, 1.0f64, rp, ci, va)
      let mut x_true = alloc<f64>(n) in tr
      let mut b = alloc<f64>(n) in tr
      fill_manufactured_x(n, x_true)
      spmv_csr(n, 1usize, rp, ci, va, x_true, b)
      let mut x_cg = alloc<f64>(n) in tr
      let rc_cg: i32 = solve_cg(n, n, false, 1usize, rp, ci, va, b, 1.0e-10f64, 4000usize, x_cg, out_it, out_res)
      let it_cg: usize = out_it[0usize]
      let mut x_ic0 = alloc<f64>(n) in tr
      let rc_ic0: i32 = solve_pcg_ic0(n, n, false, 1usize, rp, ci, va, b, 1.0e-10f64, 4000usize, x_ic0, out_it, out_res, out_tim)
      let it_ic0: usize = out_it[0usize]
      ic0_aniso_num = it_cg
      ic0_aniso_den = if it_ic0 > 0usize { it_ic0 } else { 1usize }
      let ok12: bool = rc_cg == OK && rc_ic0 == OK && out_res[0usize] <= 1.0e-10f64 && it_ic0 * 3usize < it_cg
      digest = hash_vec_q8(digest, x_ic0, n)
      if ok12 { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Cases 13 & 14: 3D Poisson SPD (16x16x16, N=4096) CG vs Jacobi vs IC(0) + 1c vs 15c bit-exact parity
    if true {
      let nx: usize = 16usize
      let n: usize = nx * nx * nx
      let mut rp = alloc<u32>(n + 1usize) in tr
      let mut ci = alloc<u32>(7usize * n) in tr
      let mut va = alloc<f64>(7usize * n) in tr
      let _nnz: usize = build_poisson3d(nx, rp, ci, va)
      let mut x_true = alloc<f64>(n) in tr
      let mut b = alloc<f64>(n) in tr
      fill_manufactured_x(n, x_true)
      spmv_csr(n, 1usize, rp, ci, va, x_true, b)

      let mut x_cg = alloc<f64>(n) in tr
      let rc_cg: i32 = solve_cg(n, n, true, 1usize, rp, ci, va, b, 1.0e-10f64, 2000usize, x_cg, out_it, out_res)
      let it_cg: usize = out_it[0usize]
      let mut x_ic0_1 = alloc<f64>(n) in tr
      let rc_ic0_1: i32 = solve_pcg_ic0(n, n, true, 1usize, rp, ci, va, b, 1.0e-10f64, 2000usize, x_ic0_1, out_it, out_res, out_tim)
      let it_ic0_1: usize = out_it[0usize]
      ic0_3d_ratio_num = it_cg
      ic0_3d_ratio_den = if it_ic0_1 > 0usize { it_ic0_1 } else { 1usize }
      let ok13: bool = rc_cg == OK && rc_ic0_1 == OK && out_res[0usize] <= 1.0e-10f64 && it_ic0_1 * 2usize < it_cg
      digest = hash_vec_q8(digest, x_ic0_1, n)
      if ok13 { passed = passed + 1usize } else { failed = failed + 1usize }

      let mut x_jac_1 = alloc<f64>(n) in tr
      let mut x_jac_15 = alloc<f64>(n) in tr
      let mut x_ic0_15 = alloc<f64>(n) in tr
      let rj1: i32 = solve_pcg_jacobi(n, n, false, 1usize, rp, ci, va, b, 1.0e-10f64, 2000usize, x_jac_1, out_it, out_res)
      let it_j1: usize = out_it[0usize]
      let rj15: i32 = solve_pcg_jacobi(n, n, false, 15usize, rp, ci, va, b, 1.0e-10f64, 2000usize, x_jac_15, out_it, out_res)
      let it_j15: usize = out_it[0usize]
      let ri15: i32 = solve_pcg_ic0(n, n, false, 15usize, rp, ci, va, b, 1.0e-10f64, 2000usize, x_ic0_15, out_it, out_res, out_tim)
      let it_i15: usize = out_it[0usize]
      let mut ok14: bool = rj1 == OK && rj15 == OK && ri15 == OK && it_j1 == it_j15 && it_ic0_1 == it_i15
      for i in 0usize..n {
        if x_jac_1[i] != x_jac_15[i] || x_ic0_1[i] != x_ic0_15[i] { ok14 = false }
      }
      if ok14 { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Cases 15 & 16: Non-symmetric 2D Advection-Diffusion (32x32) BiCGSTAB + 1c vs 15c parity
    if true {
      let nx: usize = 32usize
      let n: usize = nx * nx
      let mut rp = alloc<u32>(n + 1usize) in tr
      let mut ci = alloc<u32>(5usize * n) in tr
      let mut va = alloc<f64>(5usize * n) in tr
      let _nnz: usize = build_advdiff2d(nx, 2.0f64, 1.5f64, rp, ci, va)
      let mut x_true = alloc<f64>(n) in tr
      let mut b = alloc<f64>(n) in tr
      fill_manufactured_x(n, x_true)
      spmv_csr(n, 1usize, rp, ci, va, x_true, b)

      let mut x_b1 = alloc<f64>(n) in tr
      let mut x_bj1 = alloc<f64>(n) in tr
      let rb1: i32 = solve_bicgstab(n, n, false, 1usize, rp, ci, va, b, 1.0e-10f64, 2000usize, x_b1, out_it, out_res)
      let it_b1: usize = out_it[0usize]
      let res_b1: f64 = out_res[0usize]
      let rbj1: i32 = solve_bicgstab(n, n, true, 1usize, rp, ci, va, b, 1.0e-10f64, 2000usize, x_bj1, out_it, out_res)
      let mut ok15: bool = !csr_is_symmetric(n, n, rp, ci, va) && rb1 == OK && rbj1 == OK && res_b1 <= 1.0e-10f64 && out_res[0usize] <= 1.0e-10f64
      for i in 0usize..n { if abs_f64(x_b1[i] - x_true[i]) > 1.0e-7f64 { ok15 = false } }
      digest = hash_vec_q8(digest, x_b1, n)
      if ok15 { passed = passed + 1usize } else { failed = failed + 1usize }

      let mut x_b15 = alloc<f64>(n) in tr
      let rb15: i32 = solve_bicgstab(n, n, false, 15usize, rp, ci, va, b, 1.0e-10f64, 2000usize, x_b15, out_it, out_res)
      let mut ok16: bool = rb15 == OK && out_it[0usize] == it_b1
      for i in 0usize..n { if x_b1[i] != x_b15[i] { ok16 = false } }
      if ok16 { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Cases 17 & 18: Fail-closed Non-SPD indefinite symmetric matrix in IC(0)-PCG & CG
    if true {
      let mut rp = alloc<u32>(3usize) in tr
      let mut ci = alloc<u32>(4usize) in tr
      let mut va = alloc<f64>(4usize) in tr
      let mut b = alloc<f64>(2usize) in tr
      let mut x = alloc<f64>(2usize) in tr
      // [[1, 2], [2, 1]] has eigenvalues 3 and -1 (symmetric indefinite!)
      rp[0usize] = 0u32; rp[1usize] = 2u32; rp[2usize] = 4u32
      ci[0usize] = 0u32; va[0usize] = 1.0f64
      ci[1usize] = 1u32; va[1usize] = 2.0f64
      ci[2usize] = 0u32; va[2usize] = 2.0f64
      ci[3usize] = 1u32; va[3usize] = 1.0f64
      b[0usize] = 1.0f64; b[1usize] = -1.0f64
      let rc17: i32 = solve_pcg_ic0(2usize, 2usize, true, 1usize, rp, ci, va, b, 1.0e-10f64, 100usize, x, out_it, out_res, out_tim)
      if rc17 == ERR_NON_SPD { passed = passed + 1usize } else { failed = failed + 1usize }
      let rc18: i32 = solve_cg(2usize, 2usize, true, 1usize, rp, ci, va, b, 1.0e-10f64, 100usize, x, out_it, out_res)
      if rc18 == ERR_NON_SPD { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Case 19: Fail-closed Non-symmetric matrix fed to CG / Jacobi-PCG / IC(0)-PCG
    if true {
      let mut rp = alloc<u32>(3usize) in tr
      let mut ci = alloc<u32>(3usize) in tr
      let mut va = alloc<f64>(3usize) in tr
      let mut b = alloc<f64>(2usize) in tr
      let mut x = alloc<f64>(2usize) in tr
      rp[0usize] = 0u32; rp[1usize] = 2u32; rp[2usize] = 3u32
      ci[0usize] = 0u32; va[0usize] = 3.0f64
      ci[1usize] = 1u32; va[1usize] = 1.0f64
      ci[2usize] = 1u32; va[2usize] = 3.0f64
      b[0usize] = 1.0f64; b[1usize] = 1.0f64
      let r1: i32 = solve_cg(2usize, 2usize, true, 1usize, rp, ci, va, b, 1.0e-10f64, 50usize, x, out_it, out_res)
      let r2: i32 = solve_pcg_jacobi(2usize, 2usize, true, 1usize, rp, ci, va, b, 1.0e-10f64, 50usize, x, out_it, out_res)
      let r3: i32 = solve_pcg_ic0(2usize, 2usize, true, 1usize, rp, ci, va, b, 1.0e-10f64, 50usize, x, out_it, out_res, out_tim)
      if r1 == ERR_NON_SPD && r2 == ERR_NON_SPD && r3 == ERR_NON_SPD { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Case 20: Fail-closed Zero-diagonal matrix fed to Jacobi-PCG
    if true {
      let mut rp = alloc<u32>(3usize) in tr
      let mut ci = alloc<u32>(2usize) in tr
      let mut va = alloc<f64>(2usize) in tr
      let mut b = alloc<f64>(2usize) in tr
      let mut x = alloc<f64>(2usize) in tr
      rp[0usize] = 0u32; rp[1usize] = 1u32; rp[2usize] = 2u32
      ci[0usize] = 1u32; va[0usize] = 1.0f64
      ci[1usize] = 0u32; va[1usize] = 1.0f64
      b[0usize] = 1.0f64; b[1usize] = 2.0f64
      let r20: i32 = solve_pcg_jacobi(2usize, 2usize, true, 1usize, rp, ci, va, b, 1.0e-10f64, 50usize, x, out_it, out_res)
      if r20 == ERR_ZERO_PIVOT { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Case 21: Fail-closed Singular breakdown matrix in BiCGSTAB
    if true {
      let mut rp = alloc<u32>(3usize) in tr
      let mut ci = alloc<u32>(2usize) in tr
      let mut va = alloc<f64>(2usize) in tr
      let mut b = alloc<f64>(2usize) in tr
      let mut x = alloc<f64>(2usize) in tr
      // [[0, 0], [0, 0]] -> v = 0 -> rv = 0 -> ERR_BREAKDOWN
      rp[0usize] = 0u32; rp[1usize] = 0u32; rp[2usize] = 0u32
      b[0usize] = 1.0f64; b[1usize] = 2.0f64
      let r21: i32 = solve_bicgstab(2usize, 2usize, false, 1usize, rp, ci, va, b, 1.0e-10f64, 50usize, x, out_it, out_res)
      if r21 == ERR_BREAKDOWN { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Case 22: Fail-closed max_iter exceeded
    if true {
      let nx: usize = 20usize
      let n: usize = nx * nx
      let mut rp = alloc<u32>(n + 1usize) in tr
      let mut ci = alloc<u32>(5usize * n) in tr
      let mut va = alloc<f64>(5usize * n) in tr
      let _nnz: usize = build_poisson2d(nx, 1.0f64, 1.0f64, rp, ci, va)
      let mut b = alloc<f64>(n) in tr
      let mut x = alloc<f64>(n) in tr
      for i in 0usize..n { b[i] = 1.0f64 }
      let r22: i32 = solve_pcg_ic0(n, n, false, 1usize, rp, ci, va, b, 1.0e-10f64, 3usize, x, out_it, out_res, out_tim)
      if r22 == ERR_MAX_ITER { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Case 23: Fail-closed dimension mismatch in SpGEMM & Solver
    if true {
      let mut rp = alloc<u32>(5usize) in tr
      let mut ci = alloc<u32>(4usize) in tr
      let mut va = alloc<f64>(4usize) in tr
      let mut b = alloc<f64>(4usize) in tr
      let mut x = alloc<f64>(4usize) in tr
      let mut crp = alloc<u32>(5usize) in tr
      let mut gm = alloc<u64>(2usize) in tr
      let mut rp_b = alloc<u32>(7usize) in tr
      let mut ci_b = alloc<u32>(4usize) in tr
      for i in 0usize..5usize { rp[i] = 0u32 }
      for i in 0usize..7usize { rp_b[i] = 0u32 }
      let r_sp: i32 = spgemm_plan(4usize, 5usize, 6usize, 4usize, 1usize, rp, ci, rp_b, ci_b, crp, gm)
      let r_so: i32 = solve_cg(4usize, 5usize, false, 1usize, rp, ci, va, b, 1.0e-10f64, 50usize, x, out_it, out_res)
      if r_sp == ERR_DIM_MISMATCH && r_so == ERR_DIM_MISMATCH { passed = passed + 1usize } else { failed = failed + 1usize }
    }

    // Case 24: Fail-closed Corrupt .mtx attack battery (11 attacks)
    if true {
      let mut ok24: bool = true
      let mut rp = alloc<u32>(16usize) in tr
      let mut ci = alloc<u32>(32usize) in tr
      let mut va = alloc<f64>(32usize) in tr

      // 24a: bad header
      let l1: usize = copy_str_slice("NOT_A_HEADER\n2 2 1\n1 1 1.0\n", txt)
      if mtx_scan_header(txt, l1, meta) != ERR_MTX_HEADER { ok24 = false }
      // 24b: unsupported complex
      let l2: usize = copy_str_slice("%%MatrixMarket matrix coordinate complex general\n2 2 1\n1 1 1.0 0.0\n", txt)
      if mtx_scan_header(txt, l2, meta) != ERR_MTX_UNSUPPORTED { ok24 = false }
      // 24c: unsupported array
      let l3: usize = copy_str_slice("%%MatrixMarket matrix array real general\n2 2\n1.0\n", txt)
      if mtx_scan_header(txt, l3, meta) != ERR_MTX_UNSUPPORTED { ok24 = false }
      // 24d: bad dim line (non-square symmetric)
      let l4: usize = copy_str_slice("%%MatrixMarket matrix coordinate real symmetric\n2 3 1\n1 1 1.0\n", txt)
      if mtx_scan_header(txt, l4, meta) != ERR_MTX_DIM { ok24 = false }
      // 24e: OOB row
      let l5: usize = copy_str_slice("%%MatrixMarket matrix coordinate real general\n2 2 1\n3 1 1.0\n", txt)
      if mtx_scan_header(txt, l5, meta) != OK || mtx_parse_to_csr(txt, l5, meta, rp, ci, va, out_nnz) != ERR_MTX_OOB { ok24 = false }
      // 24f: OOB col 0
      let l6: usize = copy_str_slice("%%MatrixMarket matrix coordinate real general\n2 2 1\n1 0 1.0\n", txt)
      if mtx_scan_header(txt, l6, meta) != OK || mtx_parse_to_csr(txt, l6, meta, rp, ci, va, out_nnz) != ERR_MTX_OOB { ok24 = false }
      // 24g: too few nnz
      let l7: usize = copy_str_slice("%%MatrixMarket matrix coordinate real general\n2 2 2\n1 1 1.0\n", txt)
      if mtx_scan_header(txt, l7, meta) != OK || mtx_parse_to_csr(txt, l7, meta, rp, ci, va, out_nnz) != ERR_MTX_NNZ_COUNT { ok24 = false }
      // 24h: extra trailing entry
      let l8: usize = copy_str_slice("%%MatrixMarket matrix coordinate real general\n2 2 1\n1 1 1.0\n2 2 2.0\n", txt)
      if mtx_scan_header(txt, l8, meta) != OK || mtx_parse_to_csr(txt, l8, meta, rp, ci, va, out_nnz) != ERR_MTX_NNZ_COUNT { ok24 = false }
      // 24i: NaN value
      let l9: usize = copy_str_slice("%%MatrixMarket matrix coordinate real general\n2 2 1\n1 1 NaN\n", txt)
      if mtx_scan_header(txt, l9, meta) != OK || mtx_parse_to_csr(txt, l9, meta, rp, ci, va, out_nnz) != ERR_MTX_BAD_FLOAT { ok24 = false }
      // 24j: upper-triangle entry in symmetric
      let l10: usize = copy_str_slice("%%MatrixMarket matrix coordinate real symmetric\n2 2 1\n1 2 1.0\n", txt)
      if mtx_scan_header(txt, l10, meta) != OK || mtx_parse_to_csr(txt, l10, meta, rp, ci, va, out_nnz) != ERR_MTX_UPPER_SYMM { ok24 = false }
      // 24k: embedded NUL byte
      let l11: usize = copy_str_slice("%%MatrixMarket matrix coordinate real general\n2 2 1\n1 1 1.0\n", txt)
      txt[l11 - 2usize] = 0u8
      if mtx_scan_header(txt, l11, meta) != ERR_NUL_BYTE { ok24 = false }

      if ok24 { passed = passed + 1usize } else { failed = failed + 1usize }
    }
  }

  if failed == 0usize {
    stdout_esc(color, "[38;2;80;220;140m")
    stdout_str("SELFTEST PASS")
    stdout_esc(color, "[0m")
  } else {
    stdout_esc(color, "[38;2;240;90;90m")
    stdout_str("SELFTEST FAIL")
    stdout_esc(color, "[0m")
  }
  stdout_str(" passed="); stdout_u64(passed as u64)
  stdout_str("/"); stdout_u64((passed + failed) as u64)
  stdout_str(" ic0_2d_cg_vs_ic0="); stdout_u64(ic0_2d_ratio_num as u64); stdout_str("->"); stdout_u64(ic0_2d_ratio_den as u64)
  stdout_str(" ic0_aniso="); stdout_u64(ic0_aniso_num as u64); stdout_str("->"); stdout_u64(ic0_aniso_den as u64)
  stdout_str(" ic0_3d_cg_vs_ic0="); stdout_u64(ic0_3d_ratio_num as u64); stdout_str("->"); stdout_u64(ic0_3d_ratio_den as u64)
  stdout_str(" digest="); stdout_hex64(digest)
  stdout_str("\n")
  if failed == 0usize { return 0i32 }
  return 1i32
}

// ============================================================================
// 9. Large-Scale Matched-Core Benchmark Harness (250k Unknowns, 1.72M nnz)
// ============================================================================

fn cmd_bench(nx: usize, gemm_nx: usize, spmv_reps: usize, jobs: usize, color: bool) -> i32 {
  let n: usize = nx * nx * nx
  let max_nnz: usize = 7usize * n
  let gn: usize = gemm_nx * gemm_nx * gemm_nx
  let g_max_nnz: usize = 7usize * gn

  region br {
    let mut rp = alloc<u32>(n + 1usize) in br
    let mut ci = alloc<u32>(max_nnz) in br
    let mut va = alloc<f64>(max_nnz) in br
    let nnz: usize = build_poisson3d(nx, rp, ci, va)

    let mut x_true = alloc<f64>(n) in br
    let mut b = alloc<f64>(n) in br
    let mut y = alloc<f64>(n) in br
    let mut x_jac = alloc<f64>(n) in br
    let mut x_ic0 = alloc<f64>(n) in br
    fill_manufactured_x(n, x_true)
    spmv_csr(n, 1usize, rp, ci, va, x_true, b)

    // 1. SpMV sweep
    let t_sp0: u64 = now_ns()
    for rep in 0usize..spmv_reps {
      if (rep & 1usize) == 0usize {
        spmv_csr(n, jobs, rp, ci, va, x_true, y)
      } else {
        spmv_csr(n, jobs, rp, ci, va, b, y)
      }
    }
    let t_sp1: u64 = now_ns()
    let spmv_ns: u64 = t_sp1 - t_sp0
    let spmv_ms: f64 = (spmv_ns as f64) * 1.0e-6f64
    let spmv_s: f64 = max_f64((spmv_ns as f64) * 1.0e-9f64, 1.0e-9f64)
    let spmv_flops: f64 = (spmv_reps as f64) * 2.0f64 * (nnz as f64)
    let spmv_bytes: f64 = (spmv_reps as f64) * ((nnz as f64) * 12.0f64 + ((n + 1usize) as f64) * 4.0f64 + (n as f64) * 16.0f64)
    let spmv_gflops: f64 = spmv_flops / (spmv_s * 1.0e9f64)
    let spmv_gbs: f64 = spmv_bytes / (spmv_s * 1.0e9f64)

    // 2. Jacobi-PCG to rel_res <= 1e-10
    let mut out_it = alloc<usize>(2usize) in br
    let mut out_res = alloc<f64>(1usize) in br
    let mut out_tim = alloc<u64>(2usize) in br
    let t_j0: u64 = now_ns()
    let rc_j: i32 = solve_pcg_jacobi(n, n, false, jobs, rp, ci, va, b, 1.0e-10f64, 4000usize, x_jac, out_it, out_res)
    let t_j1: u64 = now_ns()
    if rc_j != OK {
      stderr_str("phase_sparse bench error: jacobi "); stderr_str(err_name(rc_j)); stderr_str("\n")
      return 1i32
    }
    let it_jac: usize = out_it[0usize]
    let res_jac: f64 = out_res[0usize]
    let jac_ns: u64 = t_j1 - t_j0
    let jac_ms: f64 = (jac_ns as f64) * 1.0e-6f64
    let jac_s: f64 = max_f64((jac_ns as f64) * 1.0e-9f64, 1.0e-9f64)
    let jac_flops: f64 = (it_jac as f64) * (2.0f64 * (nnz as f64) + 11.0f64 * (n as f64))
    let jac_bytes: f64 = (it_jac as f64) * ((nnz as f64) * 12.0f64 + ((n + 1usize) as f64) * 4.0f64 + 12.0f64 * (n as f64) * 8.0f64)
    let jac_gflops: f64 = jac_flops / (jac_s * 1.0e9f64)
    let jac_gbs: f64 = jac_bytes / (jac_s * 1.0e9f64)

    // 3. IC(0)-PCG to rel_res <= 1e-10
    let t_i0: u64 = now_ns()
    let rc_i: i32 = solve_pcg_ic0(n, n, false, jobs, rp, ci, va, b, 1.0e-10f64, 4000usize, x_ic0, out_it, out_res, out_tim)
    let t_i1: u64 = now_ns()
    if rc_i != OK {
      stderr_str("phase_sparse bench error: ic0 "); stderr_str(err_name(rc_i)); stderr_str("\n")
      return 1i32
    }
    let it_ic0: usize = out_it[0usize]
    let l_nnz: usize = out_it[1usize]
    let res_ic0: f64 = out_res[0usize]
    let ic0_ns: u64 = t_i1 - t_i0
    let ic0_ms: f64 = (ic0_ns as f64) * 1.0e-6f64
    let ic0_fac_ms: f64 = (out_tim[0usize] as f64) * 1.0e-6f64
    let ic0_sol_ms: f64 = (out_tim[1usize] as f64) * 1.0e-6f64
    let ic0_s: f64 = max_f64((out_tim[1usize] as f64) * 1.0e-9f64, 1.0e-9f64)
    let ic0_flops: f64 = (it_ic0 as f64) * (2.0f64 * (nnz as f64) + 4.0f64 * (l_nnz as f64) + 10.0f64 * (n as f64))
    let ic0_gflops: f64 = ic0_flops / (ic0_s * 1.0e9f64)

    // 4. Gustavson SpGEMM (C = A_sub * A_sub)
    let mut g_rp = alloc<u32>(gn + 1usize) in br
    let mut g_ci = alloc<u32>(g_max_nnz) in br
    let mut g_va = alloc<f64>(g_max_nnz) in br
    let _g_nnz: usize = build_poisson3d(gemm_nx, g_rp, g_ci, g_va)
    let mut g2_rp = alloc<u32>(gn + 1usize) in br
    let mut g2_ci = alloc<u32>(g_max_nnz) in br
    let mut g2_va = alloc<f64>(g_max_nnz) in br
    let _g2_nnz: usize = build_poisson3d(gemm_nx, g2_rp, g2_ci, g2_va)
    let mut c_rp = alloc<u32>(gn + 1usize) in br
    let mut gm = alloc<u64>(2usize) in br
    let t_g0: u64 = now_ns()
    let _grc: i32 = spgemm_plan(gn, gn, gn, gn, jobs, g_rp, g_ci, g2_rp, g2_ci, c_rp, gm)
    let cnnz: usize = gm[0usize] as usize
    let g_muladds: u64 = gm[1usize]
    let mut c_ci = alloc<u32>(if cnnz > 0usize { cnnz } else { 1usize }) in br
    let mut c_va = alloc<f64>(if cnnz > 0usize { cnnz } else { 1usize }) in br
    spgemm_execute(gn, gn, jobs, g_rp, g_ci, g_va, g2_rp, g2_ci, g2_va, c_rp, c_ci, c_va)
    let t_g1: u64 = now_ns()
    let gemm_ns: u64 = t_g1 - t_g0
    let gemm_ms: f64 = (gemm_ns as f64) * 1.0e-6f64
    let gemm_s: f64 = max_f64((gemm_ns as f64) * 1.0e-9f64, 1.0e-9f64)
    let gemm_gflops: f64 = (2.0f64 * (g_muladds as f64)) / (gemm_s * 1.0e9f64)

    let total_ms: f64 = spmv_ms + jac_ms + ic0_ms + gemm_ms
    let mut dig: u64 = FNV_OFFSET
    dig = hash_vec_q8(dig, y, n)
    dig = hash_vec_q8(dig, x_jac, n)
    dig = hash_vec_q8(dig, x_ic0, n)
    dig = hash_csr_q8(dig, gn, gn, c_rp, c_ci, c_va)

    stdout_esc(color, "[38;2;90;200;255m")
    stdout_str("BENCH")
    stdout_esc(color, "[0m")
    stdout_str(" poisson3d="); stdout_u64(nx as u64); stdout_str("^3")
    stdout_str(" n="); stdout_u64(n as u64)
    stdout_str(" nnz="); stdout_u64(nnz as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str("\n")

    stdout_str("  spmv("); stdout_u64(spmv_reps as u64); stdout_str("x): ")
    stdout_f64_2(spmv_ms); stdout_str(" ms  ")
    stdout_f64_2(spmv_gflops); stdout_str(" GFLOP/s  ")
    stdout_f64_2(spmv_gbs); stdout_str(" GB/s\n")

    stdout_str("  pcg-jacobi: iters="); stdout_u64(it_jac as u64)
    stdout_str(" rel_res="); stdout_f64_sci3(res_jac)
    stdout_str(" time="); stdout_f64_2(jac_ms); stdout_str(" ms  ")
    stdout_f64_2(jac_gflops); stdout_str(" GFLOP/s  ")
    stdout_f64_2(jac_gbs); stdout_str(" GB/s\n")

    stdout_str("  pcg-ic0:    iters="); stdout_u64(it_ic0 as u64)
    stdout_str(" ("); stdout_f64_2((it_jac as f64) / (it_ic0 as f64)); stdout_str("x fewer)")
    stdout_str(" rel_res="); stdout_f64_sci3(res_ic0)
    stdout_str(" factor="); stdout_f64_2(ic0_fac_ms); stdout_str(" ms")
    stdout_str(" solve="); stdout_f64_2(ic0_sol_ms); stdout_str(" ms")
    stdout_str(" total="); stdout_f64_2(ic0_ms); stdout_str(" ms  ")
    stdout_f64_2(ic0_gflops); stdout_str(" GFLOP/s\n")

    stdout_str("  spgemm("); stdout_u64(gemm_nx as u64); stdout_str("^3): n="); stdout_u64(gn as u64)
    stdout_str(" c_nnz="); stdout_u64(cnnz as u64)
    stdout_str(" time="); stdout_f64_2(gemm_ms); stdout_str(" ms  ")
    stdout_f64_2(gemm_gflops); stdout_str(" GFLOP/s\n")

    stdout_str("  inner_total_ms="); stdout_f64_2(total_ms)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    return 0i32
  }
}

// ============================================================================
// 10. CLI Commands (solve, info, convert, spgemm, gen) & main()
// ============================================================================

fn cmd_info(path: &[u8], plen: usize, color: bool) -> i32 {
  let sz: i64 = get_file_size(path, plen)
  if sz <= 0i64 || (sz as usize) > MAX_MTX_FILE_BYTES {
    stderr_str("phase_sparse error: "); stderr_str(err_name(if sz <= 0i64 { ERR_IO } else { ERR_CAPACITY })); stderr_str("\n")
    return 1i32
  }
  let blen: usize = sz as usize
  region ir {
    let mut buf = alloc<u8>(blen) in ir
    let rrc: i32 = read_file_exact(path, plen, buf, blen)
    if rrc != OK { stderr_str("phase_sparse error: ERR_IO\n"); return 1i32 }
    let mut meta = alloc<usize>(6usize) in ir
    let hrc: i32 = mtx_scan_header(buf, blen, meta)
    if hrc != OK { stderr_str("phase_sparse error: "); stderr_str(err_name(hrc)); stderr_str("\n"); return 1i32 }
    let nrows: usize = meta[0usize]
    let ncols: usize = meta[1usize]
    let exp_max: usize = meta[4usize]
    let mut rp = alloc<u32>(nrows + 1usize) in ir
    let mut ci = alloc<u32>(if exp_max > 0usize { exp_max } else { 1usize }) in ir
    let mut va = alloc<f64>(if exp_max > 0usize { exp_max } else { 1usize }) in ir
    let mut out_nnz = alloc<usize>(1usize) in ir
    let prc: i32 = mtx_parse_to_csr(buf, blen, meta, rp, ci, va, out_nnz)
    if prc != OK { stderr_str("phase_sparse error: "); stderr_str(err_name(prc)); stderr_str("\n"); return 1i32 }
    let nnz: usize = out_nnz[0usize]
    let sym: bool = csr_is_symmetric(nrows, ncols, rp, ci, va)
    let dig: u64 = hash_csr_q8(FNV_OFFSET, nrows, ncols, rp, ci, va)
    stdout_esc(color, "[38;2;90;200;255m")
    stdout_str("INFO")
    stdout_esc(color, "[0m")
    stdout_str(" nrows="); stdout_u64(nrows as u64)
    stdout_str(" ncols="); stdout_u64(ncols as u64)
    stdout_str(" nnz="); stdout_u64(nnz as u64)
    stdout_str(" symmetric="); stdout_str(if sym { "true" } else { "false" })
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    return 0i32
  }
}

fn cmd_convert(in_p: &[u8], in_l: usize, out_p: &[u8], out_l: usize, as_sym: bool, color: bool) -> i32 {
  let sz: i64 = get_file_size(in_p, in_l)
  if sz <= 0i64 || (sz as usize) > MAX_MTX_FILE_BYTES {
    stderr_str("phase_sparse error: ERR_IO\n"); return 1i32
  }
  let blen: usize = sz as usize
  region cr {
    let mut buf = alloc<u8>(blen) in cr
    if read_file_exact(in_p, in_l, buf, blen) != OK { stderr_str("phase_sparse error: ERR_IO\n"); return 1i32 }
    let mut meta = alloc<usize>(6usize) in cr
    let hrc: i32 = mtx_scan_header(buf, blen, meta)
    if hrc != OK { stderr_str("phase_sparse error: "); stderr_str(err_name(hrc)); stderr_str("\n"); return 1i32 }
    let nrows: usize = meta[0usize]
    let ncols: usize = meta[1usize]
    let exp_max: usize = meta[4usize]
    let mut rp = alloc<u32>(nrows + 1usize) in cr
    let mut ci = alloc<u32>(if exp_max > 0usize { exp_max } else { 1usize }) in cr
    let mut va = alloc<f64>(if exp_max > 0usize { exp_max } else { 1usize }) in cr
    let mut out_nnz = alloc<usize>(1usize) in cr
    let prc: i32 = mtx_parse_to_csr(buf, blen, meta, rp, ci, va, out_nnz)
    if prc != OK { stderr_str("phase_sparse error: "); stderr_str(err_name(prc)); stderr_str("\n"); return 1i32 }
    if as_sym && !csr_is_symmetric(nrows, ncols, rp, ci, va) {
      stderr_str("phase_sparse error: ERR_NON_SPD\n"); return 1i32
    }
    let out_cap: usize = 256usize + out_nnz[0usize] * 64usize
    let mut obuf = alloc<u8>(out_cap) in cr
    let mut olen = alloc<usize>(1usize) in cr
    let src: i32 = serialize_csr_mtx(nrows, ncols, rp, ci, va, as_sym, obuf, olen)
    if src != OK { stderr_str("phase_sparse error: "); stderr_str(err_name(src)); stderr_str("\n"); return 1i32 }
    let wrc: i32 = write_file_bytes(out_p, out_l, obuf, olen[0usize])
    if wrc != OK { stderr_str("phase_sparse error: ERR_IO\n"); return 1i32 }
    let dig: u64 = hash_csr_q8(FNV_OFFSET, nrows, ncols, rp, ci, va)
    stdout_esc(color, "[38;2;80;220;140m")
    stdout_str("CONVERTED")
    stdout_esc(color, "[0m")
    stdout_str(" nrows="); stdout_u64(nrows as u64)
    stdout_str(" ncols="); stdout_u64(ncols as u64)
    stdout_str(" nnz="); stdout_u64(out_nnz[0usize] as u64)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    return 0i32
  }
}

fn cmd_spgemm(
  a_p: &[u8], a_l: usize, b_p: &[u8], b_l: usize,
  out_p: &[u8], out_l: usize, jobs: usize, color: bool
) -> i32 {
  let sza: i64 = get_file_size(a_p, a_l)
  let szb: i64 = get_file_size(b_p, b_l)
  if sza <= 0i64 || szb <= 0i64 || (sza as usize) > MAX_MTX_FILE_BYTES || (szb as usize) > MAX_MTX_FILE_BYTES {
    stderr_str("phase_sparse error: ERR_IO\n"); return 1i32
  }
  region gr {
    let mut bufa = alloc<u8>(sza as usize) in gr
    let mut bufb = alloc<u8>(szb as usize) in gr
    if read_file_exact(a_p, a_l, bufa, sza as usize) != OK { stderr_str("phase_sparse error: ERR_IO\n"); return 1i32 }
    if read_file_exact(b_p, b_l, bufb, szb as usize) != OK { stderr_str("phase_sparse error: ERR_IO\n"); return 1i32 }
    let mut ma = alloc<usize>(6usize) in gr
    let mut mb = alloc<usize>(6usize) in gr
    let ha: i32 = mtx_scan_header(bufa, sza as usize, ma)
    if ha != OK { stderr_str("phase_sparse error: "); stderr_str(err_name(ha)); stderr_str("\n"); return 1i32 }
    let hb: i32 = mtx_scan_header(bufb, szb as usize, mb)
    if hb != OK { stderr_str("phase_sparse error: "); stderr_str(err_name(hb)); stderr_str("\n"); return 1i32 }
    if ma[1usize] != mb[0usize] { stderr_str("phase_sparse error: ERR_DIM_MISMATCH\n"); return 1i32 }

    let mut a_rp = alloc<u32>(ma[0usize] + 1usize) in gr
    let mut a_ci = alloc<u32>(if ma[4usize] > 0usize { ma[4usize] } else { 1usize }) in gr
    let mut a_va = alloc<f64>(if ma[4usize] > 0usize { ma[4usize] } else { 1usize }) in gr
    let mut b_rp = alloc<u32>(mb[0usize] + 1usize) in gr
    let mut b_ci = alloc<u32>(if mb[4usize] > 0usize { mb[4usize] } else { 1usize }) in gr
    let mut b_va = alloc<f64>(if mb[4usize] > 0usize { mb[4usize] } else { 1usize }) in gr
    let mut onnz = alloc<usize>(1usize) in gr
    let pa: i32 = mtx_parse_to_csr(bufa, sza as usize, ma, a_rp, a_ci, a_va, onnz)
    if pa != OK { stderr_str("phase_sparse error: "); stderr_str(err_name(pa)); stderr_str("\n"); return 1i32 }
    let pb: i32 = mtx_parse_to_csr(bufb, szb as usize, mb, b_rp, b_ci, b_va, onnz)
    if pb != OK { stderr_str("phase_sparse error: "); stderr_str(err_name(pb)); stderr_str("\n"); return 1i32 }

    let mut c_rp = alloc<u32>(ma[0usize] + 1usize) in gr
    let mut gm = alloc<u64>(2usize) in gr
    let prc: i32 = spgemm_plan(ma[0usize], ma[1usize], mb[0usize], mb[1usize], jobs, a_rp, a_ci, b_rp, b_ci, c_rp, gm)
    if prc != OK { stderr_str("phase_sparse error: "); stderr_str(err_name(prc)); stderr_str("\n"); return 1i32 }
    let cnnz: usize = gm[0usize] as usize
    let mut c_ci = alloc<u32>(if cnnz > 0usize { cnnz } else { 1usize }) in gr
    let mut c_va = alloc<f64>(if cnnz > 0usize { cnnz } else { 1usize }) in gr
    spgemm_execute(ma[0usize], mb[1usize], jobs, a_rp, a_ci, a_va, b_rp, b_ci, b_va, c_rp, c_ci, c_va)

    if out_l > 0usize {
      let mut obuf = alloc<u8>(256usize + cnnz * 64usize) in gr
      let mut olen = alloc<usize>(1usize) in gr
      let src: i32 = serialize_csr_mtx(ma[0usize], mb[1usize], c_rp, c_ci, c_va, false, obuf, olen)
      if src != OK { stderr_str("phase_sparse error: "); stderr_str(err_name(src)); stderr_str("\n"); return 1i32 }
      if write_file_bytes(out_p, out_l, obuf, olen[0usize]) != OK { stderr_str("phase_sparse error: ERR_IO\n"); return 1i32 }
    }
    let dig: u64 = hash_csr_q8(FNV_OFFSET, ma[0usize], mb[1usize], c_rp, c_ci, c_va)
    stdout_esc(color, "[38;2;80;220;140m")
    stdout_str("SPGEMM")
    stdout_esc(color, "[0m")
    stdout_str(" nrows="); stdout_u64(ma[0usize] as u64)
    stdout_str(" ncols="); stdout_u64(mb[1usize] as u64)
    stdout_str(" nnz="); stdout_u64(cnnz as u64)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    return 0i32
  }
}

fn cmd_solve(
  mtx_p: &[u8], mtx_l: usize,
  rhs_p: &[u8], rhs_l: usize,
  out_p: &[u8], out_l: usize,
  solver: i32, tol: f64, max_iter: usize, jobs: usize, color: bool
) -> i32 {
  let sz: i64 = get_file_size(mtx_p, mtx_l)
  if sz <= 0i64 || (sz as usize) > MAX_MTX_FILE_BYTES {
    stderr_str("phase_sparse error: ERR_IO\n"); return 1i32
  }
  region sr {
    let mut buf = alloc<u8>(sz as usize) in sr
    if read_file_exact(mtx_p, mtx_l, buf, sz as usize) != OK { stderr_str("phase_sparse error: ERR_IO\n"); return 1i32 }
    let mut meta = alloc<usize>(6usize) in sr
    let hrc: i32 = mtx_scan_header(buf, sz as usize, meta)
    if hrc != OK { stderr_str("phase_sparse error: "); stderr_str(err_name(hrc)); stderr_str("\n"); return 1i32 }
    let nrows: usize = meta[0usize]
    let ncols: usize = meta[1usize]
    if nrows != ncols { stderr_str("phase_sparse error: ERR_DIM_MISMATCH\n"); return 1i32 }
    let exp_max: usize = meta[4usize]
    let mut rp = alloc<u32>(nrows + 1usize) in sr
    let mut ci = alloc<u32>(if exp_max > 0usize { exp_max } else { 1usize }) in sr
    let mut va = alloc<f64>(if exp_max > 0usize { exp_max } else { 1usize }) in sr
    let mut onnz = alloc<usize>(1usize) in sr
    let prc: i32 = mtx_parse_to_csr(buf, sz as usize, meta, rp, ci, va, onnz)
    if prc != OK { stderr_str("phase_sparse error: "); stderr_str(err_name(prc)); stderr_str("\n"); return 1i32 }
    let nnz: usize = onnz[0usize]

    let mut b = alloc<f64>(nrows) in sr
    if rhs_l > 0usize {
      let rsz: i64 = get_file_size(rhs_p, rhs_l)
      if rsz <= 0i64 || (rsz as usize) > MAX_MTX_FILE_BYTES { stderr_str("phase_sparse error: ERR_IO\n"); return 1i32 }
      let mut rbuf = alloc<u8>(rsz as usize) in sr
      if read_file_exact(rhs_p, rhs_l, rbuf, rsz as usize) != OK { stderr_str("phase_sparse error: ERR_IO\n"); return 1i32 }
      let rrc: i32 = parse_rhs_file(rbuf, rsz as usize, nrows, b)
      if rrc != OK { stderr_str("phase_sparse error: "); stderr_str(err_name(rrc)); stderr_str("\n"); return 1i32 }
    } else {
      for i in 0usize..nrows { b[i] = 1.0f64 }
    }

    let mut x = alloc<f64>(nrows) in sr
    let mut out_it = alloc<usize>(2usize) in sr
    let mut out_res = alloc<f64>(1usize) in sr
    let mut out_tim = alloc<u64>(2usize) in sr
    let mut rc: i32 = OK
    if solver == SOLVER_CG {
      rc = solve_cg(nrows, ncols, true, jobs, rp, ci, va, b, tol, max_iter, x, out_it, out_res)
    } else if solver == SOLVER_PCG_JACOBI {
      rc = solve_pcg_jacobi(nrows, ncols, true, jobs, rp, ci, va, b, tol, max_iter, x, out_it, out_res)
    } else if solver == SOLVER_PCG_IC0 {
      rc = solve_pcg_ic0(nrows, ncols, true, jobs, rp, ci, va, b, tol, max_iter, x, out_it, out_res, out_tim)
    } else if solver == SOLVER_BICGSTAB {
      rc = solve_bicgstab(nrows, ncols, false, jobs, rp, ci, va, b, tol, max_iter, x, out_it, out_res)
    } else {
      rc = solve_bicgstab(nrows, ncols, true, jobs, rp, ci, va, b, tol, max_iter, x, out_it, out_res)
    }
    if rc != OK {
      stderr_str("phase_sparse solve error: "); stderr_str(err_name(rc)); stderr_str("\n")
      return 1i32
    }

    if out_l > 0usize {
      let mut obuf = alloc<u8>(nrows * 36usize + 64usize) in sr
      let mut p: usize = 0usize
      for i in 0usize..nrows {
        p = p + write_f64_canonical(obuf, p, x[i])
        obuf[p] = 10u8; p = p + 1usize
      }
      if write_file_bytes(out_p, out_l, obuf, p) != OK { stderr_str("phase_sparse error: ERR_IO\n"); return 1i32 }
    }

    let dig: u64 = hash_vec_q8(FNV_OFFSET, x, nrows)
    stdout_esc(color, "[38;2;80;220;140m")
    stdout_str("CONVERGED")
    stdout_esc(color, "[0m")
    stdout_str(" solver="); stdout_str(solver_name(solver))
    stdout_str(" n="); stdout_u64(nrows as u64)
    stdout_str(" nnz="); stdout_u64(nnz as u64)
    stdout_str(" iters="); stdout_u64(out_it[0usize] as u64)
    stdout_str(" rel_res="); stdout_f64_sci3(out_res[0usize])
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    return 0i32
  }
}

fn cmd_gen(
  fam: &[u8], flen: usize, nx: usize, as_sym: bool,
  out_p: &[u8], out_l: usize
) -> i32 {
  let is_3d: bool = arg_eq(fam, flen, "poisson3d")
  let is_2d: bool = arg_eq(fam, flen, "poisson2d")
  let is_aniso: bool = arg_eq(fam, flen, "aniso2d")
  let is_adv: bool = arg_eq(fam, flen, "advdiff2d")
  if !is_3d && !is_2d && !is_aniso && !is_adv {
    stderr_str("phase_sparse: unknown generator family\n")
    return 2i32
  }
  if is_adv && as_sym {
    stderr_str("phase_sparse error: ERR_NON_SPD\n")
    return 1i32
  }
  if is_3d && nx > 80usize { stderr_str("phase_sparse: poisson3d nx > 80\n"); return 1i32 }
  if !is_3d && nx > 600usize { stderr_str("phase_sparse: 2d nx > 600\n"); return 1i32 }

  let n: usize = if is_3d { nx * nx * nx } else { nx * nx }
  let max_nnz: usize = if is_3d { 7usize * n } else { 5usize * n }

  region gr {
    let mut rp = alloc<u32>(n + 1usize) in gr
    let mut ci = alloc<u32>(max_nnz) in gr
    let mut va = alloc<f64>(max_nnz) in gr
    let mut nnz: usize = 0usize
    if is_3d {
      nnz = build_poisson3d(nx, rp, ci, va)
    } else if is_2d {
      nnz = build_poisson2d(nx, 1.0f64, 1.0f64, rp, ci, va)
    } else if is_aniso {
      nnz = build_poisson2d(nx, 100.0f64, 1.0f64, rp, ci, va)
    } else {
      nnz = build_advdiff2d(nx, 2.0f64, 1.5f64, rp, ci, va)
    }
    let mut obuf = alloc<u8>(256usize + nnz * 48usize) in gr
    let mut olen = alloc<usize>(1usize) in gr
    let src: i32 = serialize_csr_mtx(n, n, rp, ci, va, as_sym, obuf, olen)
    if src != OK { stderr_str("phase_sparse error: "); stderr_str(err_name(src)); stderr_str("\n"); return 1i32 }
    if out_l > 0usize {
      if write_file_bytes(out_p, out_l, obuf, olen[0usize]) != OK { stderr_str("phase_sparse error: ERR_IO\n"); return 1i32 }
    } else {
      let _w: i64 = write_stdout_bytes(&obuf[0usize..olen[0usize]])
    }
    return 0i32
  }
}

fn print_usage(color: bool) -> () {
  stdout_esc(color, "[38;2;90;200;255m")
  stdout_str("phase_sparse")
  stdout_esc(color, "[0m")
  stdout_str(" -- Pure-Phase CSR/CSC Sparse Linear Algebra Engine\n")
  stdout_str("Commands:\n")
  stdout_str("  selftest                                      Run 24-case spec & parity selftest\n")
  stdout_str("  bench [--nx 63] [--gemm-nx 36] [--spmv-reps 50] [--jobs 1|15]\n")
  stdout_str("  solve <file.mtx> [--rhs <vec>] [--solver cg|pcg-jacobi|pcg-ic0|bicgstab|bicgstab-jacobi]\n")
  stdout_str("                   [--tol 1e-10] [--max-iter 5000] [--jobs 1|15] [-o <sol.txt>]\n")
  stdout_str("  info <file.mtx>                               Parse .mtx, verify CSR/CSC & print stats\n")
  stdout_str("  convert <in.mtx> <out.mtx> [--symmetric]      Canonicalize & write .mtx\n")
  stdout_str("  spgemm <a.mtx> <b.mtx> [-o <c.mtx>] [--jobs 1|15]\n")
  stdout_str("  gen <poisson2d|poisson3d|aniso2d|advdiff2d> <nx> [--symmetric] [-o <out.mtx>]\n")
  stdout_str("Flags:\n")
  stdout_str("  --no-color    Disable ANSI color (also honored via NO_COLOR=1)\n")
  stdout_str("  -h, --help    Show this help\n")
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
    let mut rhs_p = alloc<u8>(4096usize) in mr
    let mut rhs_plen: usize = 0usize
    let mut out_p = alloc<u8>(4096usize) in mr
    let mut out_plen: usize = 0usize
    let mut fv = alloc<f64>(1usize) in mr

    let mut want_help: bool = false
    let mut as_sym: bool = false
    let mut solver: i32 = SOLVER_PCG_IC0
    let mut tol: f64 = 1.0e-10f64
    let mut max_iter: usize = 5000usize
    let mut jobs: usize = 1usize
    let mut nx: usize = 63usize
    let mut gemm_nx: usize = 36usize
    let mut spmv_reps: usize = 50usize

    let mut ai: usize = 1usize
    while ai < argc {
      let ni: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if ni < 0i64 { 0usize } else { ni as usize }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--symmetric") {
        as_sym = true
      } else if arg_eq(tmp, n, "--rhs") {
        if ai + 1usize >= argc { stderr_str("phase_sparse: --rhs requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if vn == 0usize || vn > 4096usize { stderr_str("phase_sparse: invalid --rhs\n"); return 2i32 }
        for i in 0usize..vn { rhs_p[i] = tmp[i] }
        rhs_plen = vn
      } else if arg_eq(tmp, n, "-o") || arg_eq(tmp, n, "--out") {
        if ai + 1usize >= argc { stderr_str("phase_sparse: -o requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if vn == 0usize || vn > 4096usize { stderr_str("phase_sparse: invalid -o\n"); return 2i32 }
        for i in 0usize..vn { out_p[i] = tmp[i] }
        out_plen = vn
      } else if arg_eq(tmp, n, "--solver") {
        if ai + 1usize >= argc { stderr_str("phase_sparse: --solver requires a name\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if arg_eq(tmp, vn, "cg") { solver = SOLVER_CG }
        else if arg_eq(tmp, vn, "pcg-jacobi") { solver = SOLVER_PCG_JACOBI }
        else if arg_eq(tmp, vn, "pcg-ic0") { solver = SOLVER_PCG_IC0 }
        else if arg_eq(tmp, vn, "bicgstab") { solver = SOLVER_BICGSTAB }
        else if arg_eq(tmp, vn, "bicgstab-jacobi") { solver = SOLVER_BICGSTAB_JACOBI }
        else { stderr_str("phase_sparse: unknown solver\n"); return 2i32 }
      } else if arg_eq(tmp, n, "--tol") {
        if ai + 1usize >= argc { stderr_str("phase_sparse: --tol requires a float\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_f64_slice(tmp, 0usize, vn, fv) || fv[0usize] <= 0.0f64 {
          stderr_str("phase_sparse: invalid --tol\n"); return 2i32
        }
        tol = fv[0usize]
      } else if arg_eq(tmp, n, "--max-iter") {
        if ai + 1usize >= argc { stderr_str("phase_sparse: --max-iter requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 || pv > 1000000i64 { stderr_str("phase_sparse: invalid --max-iter\n"); return 2i32 }
        max_iter = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_sparse: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 || pv > 64i64 { stderr_str("phase_sparse: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if arg_eq(tmp, n, "--nx") {
        if ai + 1usize >= argc { stderr_str("phase_sparse: --nx requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv < 4i64 || pv > 90i64 { stderr_str("phase_sparse: invalid --nx (4..90)\n"); return 2i32 }
        nx = pv as usize
      } else if arg_eq(tmp, n, "--gemm-nx") {
        if ai + 1usize >= argc { stderr_str("phase_sparse: --gemm-nx requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv < 4i64 || pv > 64i64 { stderr_str("phase_sparse: invalid --gemm-nx (4..64)\n"); return 2i32 }
        gemm_nx = pv as usize
      } else if arg_eq(tmp, n, "--spmv-reps") {
        if ai + 1usize >= argc { stderr_str("phase_sparse: --spmv-reps requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 || pv > 10000i64 { stderr_str("phase_sparse: invalid --spmv-reps\n"); return 2i32 }
        spmv_reps = pv as usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_sparse: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 64usize { stderr_str("phase_sparse: unknown command\n"); return 2i32 }
        for i in 0usize..n { cmd[i] = tmp[i] }
        cmd_len = n
      } else if pos1_len == 0usize {
        if n > 4096usize { stderr_str("phase_sparse: argument too long\n"); return 2i32 }
        for i in 0usize..n { pos1[i] = tmp[i] }
        pos1_len = n
      } else if pos2_len == 0usize {
        if n > 4096usize { stderr_str("phase_sparse: argument too long\n"); return 2i32 }
        for i in 0usize..n { pos2[i] = tmp[i] }
        pos2_len = n
      } else {
        stderr_str("phase_sparse: unexpected argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_usage(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len > 0usize { stderr_str("phase_sparse: selftest takes no positional args\n"); return 2i32 }
      return cmd_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len > 0usize { stderr_str("phase_sparse: bench takes no positional args\n"); return 2i32 }
      return cmd_bench(nx, gemm_nx, spmv_reps, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "info") {
      if pos1_len == 0usize || pos2_len > 0usize { stderr_str("phase_sparse: info requires <file.mtx>\n"); return 2i32 }
      return cmd_info(pos1, pos1_len, color)
    }
    if arg_eq(cmd, cmd_len, "convert") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_sparse: convert requires <in.mtx> <out.mtx>\n"); return 2i32 }
      return cmd_convert(pos1, pos1_len, pos2, pos2_len, as_sym, color)
    }
    if arg_eq(cmd, cmd_len, "spgemm") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_sparse: spgemm requires <a.mtx> <b.mtx>\n"); return 2i32 }
      return cmd_spgemm(pos1, pos1_len, pos2, pos2_len, out_p, out_plen, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "solve") {
      if pos1_len == 0usize || pos2_len > 0usize { stderr_str("phase_sparse: solve requires <file.mtx>\n"); return 2i32 }
      return cmd_solve(pos1, pos1_len, rhs_p, rhs_plen, out_p, out_plen, solver, tol, max_iter, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "gen") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_sparse: gen requires <family> <nx>\n"); return 2i32 }
      let pv: i64 = parse_u64_arg(pos2, pos2_len)
      if pv < 2i64 || pv > 600i64 { stderr_str("phase_sparse: invalid generator nx\n"); return 2i32 }
      return cmd_gen(pos1, pos1_len, pv as usize, as_sym, out_p, out_plen)
    }

    stderr_str("phase_sparse: unknown command\n")
    return 2i32
  }
}
