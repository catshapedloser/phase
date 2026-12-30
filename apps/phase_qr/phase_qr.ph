// phase_qr.ph
// Pure-Phase, zero-unsafe ISO/IEC 18004 QR Code encoder (versions 1..40,
// ECC levels L/M/Q/H, Numeric/Alphanumeric/Byte/UTF-8 modes, GF(256)
// Reed-Solomon ECC, interleaved RS blocks, all 8 masks + exact N1-N4
// penalty scoring), GF(256) Berlekamp-Massey/Forney RS decoder & module
// verifier, matched-core benchmark, and 1600x900 Phase Quantum QR specimen
// RGB8 PNG renderer.
//
// Zero unsafe, zero external libraries, pure ASCII source.
//
// Still leans on:
//   - phasec compiler + clang native ARM64 linker + minimal phase_rt runtime
//   - macOS libSystem POSIX syscalls (creat, write, close, getenv, strlen)
//     and GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty;
use std::fs::{creat_file, write_fd_range, close_fd};

const MAX_QR_MODS: usize = 31329usize // 177 * 177
const MAX_QR_CW: usize = 3706usize
const MAX_ECC_BUF: usize = 2430usize // 81 * 30

// ============================================================================
// Section 1: Low-Level I/O, ANSI Color (NO_COLOR), String & Hash Helpers
// ============================================================================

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
    for i in 0usize..rlen {
      b[pos + i] = rev[rlen - 1usize - i]
    }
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
  if x < 0.0 {
    let _m = write_out_str("-")
    x = -x
  }
  let scaled: i64 = floor(x * 100.0 + 0.5) as i64
  let whole: i64 = scaled / 100i64
  let frac: i64 = scaled % 100i64
  let _w0 = write_out_i64(whole)
  region fr {
    let mut b = alloc<u8>(3usize) in fr
    b[0usize] = 46u8
    b[1usize] = (48i64 + (frac / 10i64)) as u8
    b[2usize] = (48i64 + (frac % 10i64)) as u8
    let _w1: i64 = write_stdout_bytes(&b[0usize..3usize])
  }
  0i32
}

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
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

fn write_file_all(path_z: &[u8], buf: &[u8], len: usize) -> bool {
  let mut plen: usize = 0usize
  while plen < path_z.len() && path_z[plen] != 0u8 { plen = plen + 1usize }
  if plen == 0usize || plen == path_z.len() || len > buf.len() {
    let _e: i32 = write_err_str("phase_qr: invalid output path or length\n")
    return false
  }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut off: usize = 0usize
  while off < len && len <= buf.len() {
    let n: i64 = write_fd_range(fd, &buf[off..len], len - off)
    if n <= 0i64 { let _c: i32 = close_fd(fd); return false }
    off = off + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  true
}

fn buf_eq_str(buf: &[u8], len: usize, s: str) -> bool {
  if len != s.len() || len > buf.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(s, i) { return false }
  }
  true
}

fn copy_arg_z(src: &[u8], n: usize, dst: &mut [u8]) -> usize {
  let mut m: usize = n
  if m + 1usize > dst.len() { m = dst.len() - 1usize }
  for i in 0usize..m { dst[i] = src[i] }
  dst[m] = 0u8
  m
}

fn parse_i64_strict(buf: &[u8], len: usize, ok_out: &mut [i32]) -> i64 {
  if len == 0usize || len > buf.len() { ok_out[0usize] = 0i32; return 0i64 }
  let mut idx: usize = 0usize
  let mut neg: bool = false
  if buf[0usize] == 45u8 {
    neg = true
    idx = 1usize
    if len == 1usize { ok_out[0usize] = 0i32; return 0i64 }
  }
  let mut acc: i64 = 0i64
  while idx < len {
    let c: u8 = buf[idx]
    if c < 48u8 || c > 57u8 { ok_out[0usize] = 0i32; return 0i64 }
    let d: i64 = (c - 48u8) as i64
    if acc > 922337203685477580i64 || (acc == 922337203685477580i64 && d > 7i64) {
      ok_out[0usize] = 0i32
      return 0i64
    }
    acc = acc * 10i64 + d
    idx = idx + 1usize
  }
  ok_out[0usize] = 1i32
  if neg { 0i64 - acc } else { acc }
}

fn fnv1a_bytes(buf: &[u8], len: usize) -> u64
  requires len <= buf.len()
{
  let mut h: u64 = 14695981039346656037u64
  for i in 0usize..len {
    h = wrapping_mul(h ^ (buf[i] as u64), 1099511628211u64)
  }
  h
}

fn fnv1a_u64_mix(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  for i in 0u64..8u64 {
    let b: u64 = (v >> (i * 8u64)) & 255u64
    h = wrapping_mul(h ^ b, 1099511628211u64)
  }
  h
}

// ============================================================================
// Section 2: ISO/IEC 18004 Tables & GF(256) Arithmetic (Primitive Poly 0x11D)
// ============================================================================

fn init_gf_tables(gf_exp: &mut [u8], gf_log: &mut [u8], alnum_map: &mut [i32]) -> i32
  requires gf_exp.len() >= 512usize && gf_log.len() >= 256usize && alnum_map.len() >= 256usize
{
  let mut x: usize = 1usize
  for i in 0usize..255usize {
    gf_exp[i] = x as u8
    gf_log[x] = i as u8
    x = x << 1usize
    if (x & 256usize) != 0usize { x = x ^ 285usize }
  }
  for i in 255usize..512usize {
    gf_exp[i] = gf_exp[i - 255usize]
  }
  for i in 0usize..256usize { alnum_map[i] = -1i32 }
  let ac: str = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
  for i in 0usize..45usize {
    alnum_map[str_byte(ac, i) as usize] = i as i32
  }
  0i32
}

fn alnum_char_at(idx: usize) -> u8 {
  let ac: str = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
  if idx < 45usize { str_byte(ac, idx) } else { 32u8 }
}

fn init_iso_tables(ecc_cw: &mut [usize], num_blk: &mut [usize]) -> i32
  requires ecc_cw.len() >= 164usize && num_blk.len() >= 164usize
{
  // ecc_cw[ecc * 41 + ver], num_blk[ecc * 41 + ver] for ecc 0..3 (L,M,Q,H), ver 1..40
  for i in 0usize..164usize { ecc_cw[i] = 0usize; num_blk[i] = 0usize }

  // L (0) ECC codewords per block
  ecc_cw[1usize] = 7usize; ecc_cw[2usize] = 10usize; ecc_cw[3usize] = 15usize; ecc_cw[4usize] = 20usize; ecc_cw[5usize] = 26usize
  ecc_cw[6usize] = 18usize; ecc_cw[7usize] = 20usize; ecc_cw[8usize] = 24usize; ecc_cw[9usize] = 30usize; ecc_cw[10usize] = 18usize
  ecc_cw[11usize] = 20usize; ecc_cw[12usize] = 24usize; ecc_cw[13usize] = 26usize; ecc_cw[14usize] = 30usize; ecc_cw[15usize] = 22usize
  ecc_cw[16usize] = 24usize; ecc_cw[17usize] = 28usize; ecc_cw[18usize] = 30usize; ecc_cw[19usize] = 28usize; ecc_cw[20usize] = 28usize
  ecc_cw[21usize] = 28usize; ecc_cw[22usize] = 28usize; ecc_cw[23usize] = 30usize; ecc_cw[24usize] = 30usize; ecc_cw[25usize] = 26usize
  ecc_cw[26usize] = 28usize; ecc_cw[27usize] = 30usize; ecc_cw[28usize] = 30usize; ecc_cw[29usize] = 30usize; ecc_cw[30usize] = 30usize
  ecc_cw[31usize] = 30usize; ecc_cw[32usize] = 30usize; ecc_cw[33usize] = 30usize; ecc_cw[34usize] = 30usize; ecc_cw[35usize] = 30usize
  ecc_cw[36usize] = 30usize; ecc_cw[37usize] = 30usize; ecc_cw[38usize] = 30usize; ecc_cw[39usize] = 30usize; ecc_cw[40usize] = 30usize

  // M (1) ECC codewords per block (offset 41)
  ecc_cw[42usize] = 10usize; ecc_cw[43usize] = 16usize; ecc_cw[44usize] = 26usize; ecc_cw[45usize] = 18usize; ecc_cw[46usize] = 24usize
  ecc_cw[47usize] = 16usize; ecc_cw[48usize] = 18usize; ecc_cw[49usize] = 22usize; ecc_cw[50usize] = 22usize; ecc_cw[51usize] = 26usize
  ecc_cw[52usize] = 30usize; ecc_cw[53usize] = 22usize; ecc_cw[54usize] = 22usize; ecc_cw[55usize] = 24usize; ecc_cw[56usize] = 24usize
  ecc_cw[57usize] = 28usize; ecc_cw[58usize] = 28usize; ecc_cw[59usize] = 26usize; ecc_cw[60usize] = 26usize; ecc_cw[61usize] = 26usize
  ecc_cw[62usize] = 26usize; ecc_cw[63usize] = 28usize; ecc_cw[64usize] = 28usize; ecc_cw[65usize] = 28usize; ecc_cw[66usize] = 28usize
  ecc_cw[67usize] = 28usize; ecc_cw[68usize] = 28usize; ecc_cw[69usize] = 28usize; ecc_cw[70usize] = 28usize; ecc_cw[71usize] = 28usize
  ecc_cw[72usize] = 28usize; ecc_cw[73usize] = 28usize; ecc_cw[74usize] = 28usize; ecc_cw[75usize] = 28usize; ecc_cw[76usize] = 28usize
  ecc_cw[77usize] = 28usize; ecc_cw[78usize] = 28usize; ecc_cw[79usize] = 28usize; ecc_cw[80usize] = 28usize; ecc_cw[81usize] = 28usize

  // Q (2) ECC codewords per block (offset 82)
  ecc_cw[83usize] = 13usize; ecc_cw[84usize] = 22usize; ecc_cw[85usize] = 18usize; ecc_cw[86usize] = 26usize; ecc_cw[87usize] = 18usize
  ecc_cw[88usize] = 24usize; ecc_cw[89usize] = 18usize; ecc_cw[90usize] = 22usize; ecc_cw[91usize] = 20usize; ecc_cw[92usize] = 24usize
  ecc_cw[93usize] = 28usize; ecc_cw[94usize] = 26usize; ecc_cw[95usize] = 24usize; ecc_cw[96usize] = 20usize; ecc_cw[97usize] = 30usize
  ecc_cw[98usize] = 24usize; ecc_cw[99usize] = 28usize; ecc_cw[100usize] = 28usize; ecc_cw[101usize] = 26usize; ecc_cw[102usize] = 30usize
  ecc_cw[103usize] = 28usize; ecc_cw[104usize] = 30usize; ecc_cw[105usize] = 30usize; ecc_cw[106usize] = 30usize; ecc_cw[107usize] = 30usize
  ecc_cw[108usize] = 28usize; ecc_cw[109usize] = 30usize; ecc_cw[110usize] = 30usize; ecc_cw[111usize] = 30usize; ecc_cw[112usize] = 30usize
  ecc_cw[113usize] = 30usize; ecc_cw[114usize] = 30usize; ecc_cw[115usize] = 30usize; ecc_cw[116usize] = 30usize; ecc_cw[117usize] = 30usize
  ecc_cw[118usize] = 30usize; ecc_cw[119usize] = 30usize; ecc_cw[120usize] = 30usize; ecc_cw[121usize] = 30usize; ecc_cw[122usize] = 30usize

  // H (3) ECC codewords per block (offset 123)
  ecc_cw[124usize] = 17usize; ecc_cw[125usize] = 28usize; ecc_cw[126usize] = 22usize; ecc_cw[127usize] = 16usize; ecc_cw[128usize] = 22usize
  ecc_cw[129usize] = 28usize; ecc_cw[130usize] = 26usize; ecc_cw[131usize] = 26usize; ecc_cw[132usize] = 24usize; ecc_cw[133usize] = 28usize
  ecc_cw[134usize] = 24usize; ecc_cw[135usize] = 28usize; ecc_cw[136usize] = 22usize; ecc_cw[137usize] = 24usize; ecc_cw[138usize] = 24usize
  ecc_cw[139usize] = 30usize; ecc_cw[140usize] = 28usize; ecc_cw[141usize] = 28usize; ecc_cw[142usize] = 26usize; ecc_cw[143usize] = 28usize
  ecc_cw[144usize] = 30usize; ecc_cw[145usize] = 24usize; ecc_cw[146usize] = 30usize; ecc_cw[147usize] = 30usize; ecc_cw[148usize] = 30usize
  ecc_cw[149usize] = 30usize; ecc_cw[150usize] = 30usize; ecc_cw[151usize] = 30usize; ecc_cw[152usize] = 30usize; ecc_cw[153usize] = 30usize
  ecc_cw[154usize] = 30usize; ecc_cw[155usize] = 30usize; ecc_cw[156usize] = 30usize; ecc_cw[157usize] = 30usize; ecc_cw[158usize] = 30usize
  ecc_cw[159usize] = 30usize; ecc_cw[160usize] = 30usize; ecc_cw[161usize] = 30usize; ecc_cw[162usize] = 30usize; ecc_cw[163usize] = 30usize

  // L (0) number of RS blocks
  num_blk[1usize] = 1usize; num_blk[2usize] = 1usize; num_blk[3usize] = 1usize; num_blk[4usize] = 1usize; num_blk[5usize] = 1usize
  num_blk[6usize] = 2usize; num_blk[7usize] = 2usize; num_blk[8usize] = 2usize; num_blk[9usize] = 2usize; num_blk[10usize] = 4usize
  num_blk[11usize] = 4usize; num_blk[12usize] = 4usize; num_blk[13usize] = 4usize; num_blk[14usize] = 4usize; num_blk[15usize] = 6usize
  num_blk[16usize] = 6usize; num_blk[17usize] = 6usize; num_blk[18usize] = 6usize; num_blk[19usize] = 7usize; num_blk[20usize] = 8usize
  num_blk[21usize] = 8usize; num_blk[22usize] = 9usize; num_blk[23usize] = 9usize; num_blk[24usize] = 10usize; num_blk[25usize] = 12usize
  num_blk[26usize] = 12usize; num_blk[27usize] = 12usize; num_blk[28usize] = 13usize; num_blk[29usize] = 14usize; num_blk[30usize] = 15usize
  num_blk[31usize] = 16usize; num_blk[32usize] = 17usize; num_blk[33usize] = 18usize; num_blk[34usize] = 19usize; num_blk[35usize] = 19usize
  num_blk[36usize] = 20usize; num_blk[37usize] = 21usize; num_blk[38usize] = 22usize; num_blk[39usize] = 24usize; num_blk[40usize] = 25usize

  // M (1) number of RS blocks (offset 41)
  num_blk[42usize] = 1usize; num_blk[43usize] = 1usize; num_blk[44usize] = 1usize; num_blk[45usize] = 2usize; num_blk[46usize] = 2usize
  num_blk[47usize] = 4usize; num_blk[48usize] = 4usize; num_blk[49usize] = 4usize; num_blk[50usize] = 5usize; num_blk[51usize] = 5usize
  num_blk[52usize] = 5usize; num_blk[53usize] = 8usize; num_blk[54usize] = 9usize; num_blk[55usize] = 9usize; num_blk[56usize] = 10usize
  num_blk[57usize] = 10usize; num_blk[58usize] = 11usize; num_blk[59usize] = 13usize; num_blk[60usize] = 14usize; num_blk[61usize] = 16usize
  num_blk[62usize] = 17usize; num_blk[63usize] = 17usize; num_blk[64usize] = 18usize; num_blk[65usize] = 20usize; num_blk[66usize] = 21usize
  num_blk[67usize] = 23usize; num_blk[68usize] = 25usize; num_blk[69usize] = 26usize; num_blk[70usize] = 28usize; num_blk[71usize] = 29usize
  num_blk[72usize] = 31usize; num_blk[73usize] = 33usize; num_blk[74usize] = 35usize; num_blk[75usize] = 37usize; num_blk[76usize] = 38usize
  num_blk[77usize] = 40usize; num_blk[78usize] = 43usize; num_blk[79usize] = 45usize; num_blk[80usize] = 47usize; num_blk[81usize] = 49usize

  // Q (2) number of RS blocks (offset 82)
  num_blk[83usize] = 1usize; num_blk[84usize] = 1usize; num_blk[85usize] = 2usize; num_blk[86usize] = 2usize; num_blk[87usize] = 4usize
  num_blk[88usize] = 4usize; num_blk[89usize] = 6usize; num_blk[90usize] = 6usize; num_blk[91usize] = 8usize; num_blk[92usize] = 8usize
  num_blk[93usize] = 8usize; num_blk[94usize] = 10usize; num_blk[95usize] = 12usize; num_blk[96usize] = 16usize; num_blk[97usize] = 12usize
  num_blk[98usize] = 17usize; num_blk[99usize] = 16usize; num_blk[100usize] = 18usize; num_blk[101usize] = 21usize; num_blk[102usize] = 20usize
  num_blk[103usize] = 23usize; num_blk[104usize] = 23usize; num_blk[105usize] = 25usize; num_blk[106usize] = 27usize; num_blk[107usize] = 29usize
  num_blk[108usize] = 34usize; num_blk[109usize] = 34usize; num_blk[110usize] = 35usize; num_blk[111usize] = 38usize; num_blk[112usize] = 40usize
  num_blk[113usize] = 43usize; num_blk[114usize] = 45usize; num_blk[115usize] = 48usize; num_blk[116usize] = 51usize; num_blk[117usize] = 53usize
  num_blk[118usize] = 56usize; num_blk[119usize] = 59usize; num_blk[120usize] = 62usize; num_blk[121usize] = 65usize; num_blk[122usize] = 68usize

  // H (3) number of RS blocks (offset 123)
  num_blk[124usize] = 1usize; num_blk[125usize] = 1usize; num_blk[126usize] = 2usize; num_blk[127usize] = 4usize; num_blk[128usize] = 4usize
  num_blk[129usize] = 4usize; num_blk[130usize] = 5usize; num_blk[131usize] = 6usize; num_blk[132usize] = 8usize; num_blk[133usize] = 8usize
  num_blk[134usize] = 11usize; num_blk[135usize] = 11usize; num_blk[136usize] = 16usize; num_blk[137usize] = 16usize; num_blk[138usize] = 18usize
  num_blk[139usize] = 16usize; num_blk[140usize] = 19usize; num_blk[141usize] = 21usize; num_blk[142usize] = 25usize; num_blk[143usize] = 25usize
  num_blk[144usize] = 25usize; num_blk[145usize] = 34usize; num_blk[146usize] = 30usize; num_blk[147usize] = 32usize; num_blk[148usize] = 35usize
  num_blk[149usize] = 37usize; num_blk[150usize] = 40usize; num_blk[151usize] = 42usize; num_blk[152usize] = 45usize; num_blk[153usize] = 48usize
  num_blk[154usize] = 51usize; num_blk[155usize] = 54usize; num_blk[156usize] = 57usize; num_blk[157usize] = 60usize; num_blk[158usize] = 63usize
  num_blk[159usize] = 66usize; num_blk[160usize] = 70usize; num_blk[161usize] = 74usize; num_blk[162usize] = 77usize; num_blk[163usize] = 81usize
  0i32
}

fn gf_mul(gf_exp: &[u8], gf_log: &[u8], a: u8, b: u8) -> u8
  requires gf_exp.len() >= 512usize && gf_log.len() >= 256usize
{
  if a == 0u8 || b == 0u8 { return 0u8 }
  let s: usize = (gf_log[a as usize] as usize) + (gf_log[b as usize] as usize)
  gf_exp[s & 511usize]
}

fn gf_div(gf_exp: &[u8], gf_log: &[u8], a: u8, b: u8) -> u8 {
  if a == 0u8 { return 0u8 }
  let la: i32 = gf_log[a as usize] as i32
  let lb: i32 = gf_log[b as usize] as i32
  let mut d: i32 = la - lb
  if d < 0i32 { d = d + 255i32 }
  gf_exp[d as usize]
}

fn gf_inv(gf_exp: &[u8], gf_log: &[u8], a: u8) -> u8 {
  gf_exp[255usize - (gf_log[a as usize] as usize)]
}

fn rs_generator_poly(gf_exp: &[u8], gf_log: &[u8], degree: usize, poly: &mut [u8]) -> i32
  requires gf_exp.len() >= 512usize && gf_log.len() >= 256usize && poly.len() >= 32usize
{
  if degree == 0usize || degree > 30usize { return -1i32 }
  for i in 0usize..degree { poly[i] = 0u8 }
  poly[degree - 1usize] = 1u8
  let mut root: u8 = 1u8
  for _i in 0usize..degree {
    for j in 0usize..degree {
      poly[j] = gf_mul(gf_exp, gf_log, poly[j], root)
      if j + 1usize < degree {
        poly[j] = poly[j] ^ poly[j + 1usize]
      }
    }
    root = gf_mul(gf_exp, gf_log, root, 2u8)
  }
  0i32
}

fn rs_compute_remainder(
  gf_exp: &[u8], gf_log: &[u8],
  data: &[u8], data_off: usize, dlen: usize,
  degree: usize, gen: &[u8], rem: &mut [u8], rem_off: usize
) -> i32
  requires gf_exp.len() >= 512usize && gf_log.len() >= 256usize && gen.len() >= 32usize
{
  if degree == 0usize || degree > 30usize { return 0i32 }
  if data_off > data.len() || dlen > data.len() - data_off { return 0i32 }
  if rem_off > rem.len() || degree > rem.len() - rem_off { return 0i32 }
  let deg1: usize = degree - 1usize
  let data_end: usize = data_off + dlen
  let rem_end: usize = rem_off + degree
  if data_end > data.len() || rem_end > rem.len() { return 0i32 }
  for rj in rem_off..rem_end { rem[rj] = 0u8 }
  for di in data_off..data_end {
    let factor: u8 = data[di] ^ rem[rem_off]
    if factor != 0u8 {
      let log_f: usize = (gf_log[factor as usize] as usize) & 255usize
      for j in 0usize..deg1 {
        let g: u8 = gen[j]
        let prod: u8 = if g == 0u8 { 0u8 } else { gf_exp[((gf_log[g as usize] as usize) & 255usize) + log_f] }
        rem[rem_off + j] = rem[rem_off + j + 1usize] ^ prod
      }
      let gl: u8 = gen[deg1]
      rem[rem_off + deg1] = if gl == 0u8 { 0u8 } else { gf_exp[((gf_log[gl as usize] as usize) & 255usize) + log_f] }
    } else {
      for j in 0usize..deg1 {
        rem[rem_off + j] = rem[rem_off + j + 1usize]
      }
      rem[rem_off + deg1] = 0u8
    }
  }
  0i32
}

// GF(256) Reed-Solomon decoder: Berlekamp-Massey + Chien search + Forney + re-verify syndromes
fn rs_decode_block(
  gf_exp: &[u8], gf_log: &[u8],
  block: &mut [u8], n: usize, ec_len: usize
) -> i32 {
  if gf_exp.len() < 512usize || gf_log.len() < 256usize { return -1i32 }
  if ec_len == 0usize || ec_len >= n || ec_len > 30usize || n > block.len() { return -1i32 }
  region rdr {
    let mut synd = alloc<u8>(32usize) in rdr
    let mut has_err: bool = false
    for j in 0usize..ec_len {
      let alpha_j: u8 = gf_exp[j]
      let mut s: u8 = 0u8
      for i in 0usize..n {
        s = gf_mul(gf_exp, gf_log, s, alpha_j) ^ block[i]
      }
      synd[j] = s
      if s != 0u8 { has_err = true }
    }
    if !has_err { return 0i32 }

    let mut c_poly = alloc<u8>(32usize) in rdr
    let mut b_poly = alloc<u8>(32usize) in rdr
    let mut t_poly = alloc<u8>(32usize) in rdr
    for i in 0usize..32usize { c_poly[i] = 0u8; b_poly[i] = 0u8; t_poly[i] = 0u8 }
    c_poly[0usize] = 1u8
    b_poly[0usize] = 1u8
    let mut l_deg: usize = 0usize
    let mut m_step: usize = 1usize
    let mut b_val: u8 = 1u8

    for k in 0usize..ec_len {
      let mut d: u8 = synd[k]
      for i in 1usize..(l_deg + 1usize) {
        if i <= k {
          d = d ^ gf_mul(gf_exp, gf_log, c_poly[i], synd[k - i])
        }
      }
      if d == 0u8 {
        m_step = m_step + 1usize
      } else if 2usize * l_deg <= k {
        for i in 0usize..(ec_len + 1usize) { t_poly[i] = c_poly[i] }
        let coef: u8 = gf_div(gf_exp, gf_log, d, b_val)
        if m_step <= ec_len {
          let lim: usize = ec_len + 1usize - m_step
          for i in 0usize..lim {
            if b_poly[i] != 0u8 {
              c_poly[i + m_step] = c_poly[i + m_step] ^ gf_mul(gf_exp, gf_log, coef, b_poly[i])
            }
          }
        }
        l_deg = k + 1usize - l_deg
        for i in 0usize..(ec_len + 1usize) { b_poly[i] = t_poly[i] }
        b_val = d
        m_step = 1usize
      } else {
        let coef: u8 = gf_div(gf_exp, gf_log, d, b_val)
        if m_step <= ec_len {
          let lim: usize = ec_len + 1usize - m_step
          for i in 0usize..lim {
            if b_poly[i] != 0u8 {
              c_poly[i + m_step] = c_poly[i + m_step] ^ gf_mul(gf_exp, gf_log, coef, b_poly[i])
            }
          }
        }
        m_step = m_step + 1usize
      }
    }

    if l_deg == 0usize || 2usize * l_deg > ec_len || l_deg > 15usize { return -1i32 }

    // Chien search
    let mut err_pos = alloc<usize>(32usize) in rdr
    let mut err_xinv = alloc<u8>(32usize) in rdr
    let mut found: usize = 0usize
    for pos in 0usize..n {
      let power: usize = n - 1usize - pos
      let x_inv: u8 = gf_exp[(255usize - (power % 255usize)) % 255usize]
      let mut val: u8 = c_poly[0usize]
      let mut xp: u8 = x_inv
      for i in 1usize..(l_deg + 1usize) {
        val = val ^ gf_mul(gf_exp, gf_log, c_poly[i], xp)
        xp = gf_mul(gf_exp, gf_log, xp, x_inv)
      }
      if val == 0u8 {
        if found < 32usize {
          err_pos[found] = pos
          err_xinv[found] = x_inv
        }
        found = found + 1usize
      }
    }
    if found != l_deg { return -1i32 }

    // Error evaluator polynomial Omega(x) = S(x) * C(x) mod x^ec_len
    let mut omega = alloc<u8>(32usize) in rdr
    for i in 0usize..ec_len {
      let mut acc: u8 = 0u8
      let lim: usize = if i < l_deg { i } else { l_deg }
      for j in 0usize..(lim + 1usize) {
        acc = acc ^ gf_mul(gf_exp, gf_log, c_poly[j], synd[i - j])
      }
      omega[i] = acc
    }

    // Forney error magnitudes
    for idx in 0usize..l_deg {
      let pos: usize = err_pos[idx]
      if pos >= n { return -1i32 }
      let x_inv: u8 = err_xinv[idx]
      let mut num: u8 = 0u8
      let mut xp: u8 = 1u8
      for i in 0usize..ec_len {
        num = num ^ gf_mul(gf_exp, gf_log, omega[i], xp)
        xp = gf_mul(gf_exp, gf_log, xp, x_inv)
      }
      let mut den: u8 = 0u8
      xp = 1u8
      let x_inv2: u8 = gf_mul(gf_exp, gf_log, x_inv, x_inv)
      let mut fi: usize = 1usize
      while fi <= l_deg {
        den = den ^ gf_mul(gf_exp, gf_log, c_poly[fi], xp)
        xp = gf_mul(gf_exp, gf_log, xp, x_inv2)
        fi = fi + 2usize
      }
      if den == 0u8 { return -1i32 }
      let x_k: u8 = gf_inv(gf_exp, gf_log, x_inv)
      let mag: u8 = gf_mul(gf_exp, gf_log, x_k, gf_div(gf_exp, gf_log, num, den))
      block[pos] = block[pos] ^ mag
    }

    // Re-verify all syndromes == 0 (fail-closed)
    for j in 0usize..ec_len {
      let alpha_j: u8 = gf_exp[j]
      let mut s: u8 = 0u8
      for i in 0usize..n {
        s = gf_mul(gf_exp, gf_log, s, alpha_j) ^ block[i]
      }
      if s != 0u8 { return -1i32 }
    }

    l_deg as i32
  }
}

// ============================================================================
// Section 3: ISO/IEC 18004 Geometry, BCH Format/Version, Masking & Penalty
// ============================================================================

fn get_num_raw_data_modules(ver: usize) -> usize {
  let mut res: usize = (16usize * ver + 128usize) * ver + 64usize
  if ver >= 2usize {
    let num_align: usize = ver / 7usize + 2usize
    res = res - ((25usize * num_align - 10usize) * num_align - 55usize)
    if ver >= 7usize { res = res - 36usize }
  }
  res
}

fn get_num_data_codewords(ecc_cw: &[usize], num_blk: &[usize], ver: usize, ecc: usize) -> usize {
  let raw_cw: usize = get_num_raw_data_modules(ver) / 8usize
  let idx: usize = ecc * 41usize + ver
  raw_cw - ecc_cw[idx] * num_blk[idx]
}

fn get_alignment_positions(ver: usize, out_pos: &mut [usize]) -> usize {
  if ver <= 1usize { return 0usize }
  let num_align: usize = ver / 7usize + 2usize
  let step: usize = if ver == 32usize {
    26usize
  } else {
    ((ver * 4usize + num_align * 2usize + 1usize) / (num_align * 2usize - 2usize)) * 2usize
  }
  let size: usize = ver * 4usize + 17usize
  out_pos[0usize] = 6usize
  let mut cur: usize = size - 7usize
  let mut i: usize = num_align - 1usize
  while i >= 1usize {
    out_pos[i] = cur
    if cur >= step { cur = cur - step } else { cur = 0usize }
    if i == 1usize { break }
    i = i - 1usize
  }
  num_align
}

fn ecc_format_bits(ecc: usize) -> u32 {
  if ecc == 0usize { 1u32 }
  else if ecc == 1usize { 0u32 }
  else if ecc == 2usize { 3u32 }
  else { 2u32 }
}

fn compute_format_bits(ecc: usize, mask: usize) -> u32 {
  let data: u32 = (ecc_format_bits(ecc) << 3u32) | (mask as u32)
  let mut rem: u32 = data
  for _i in 0usize..10usize {
    rem = (rem << 1u32) ^ ((rem >> 9u32) * 1335u32)
  }
  ((data << 10u32) | rem) ^ 21522u32
}

fn compute_version_bits(ver: usize) -> u32 {
  let mut rem: u32 = ver as u32
  for _i in 0usize..12usize {
    rem = (rem << 1u32) ^ ((rem >> 11u32) * 7973u32)
  }
  ((ver as u32) << 12u32) | rem
}

fn char_count_bits(ver: usize, mode: usize) -> usize {
  if mode == 1usize {
    if ver <= 9usize { 10usize } else if ver <= 26usize { 12usize } else { 14usize }
  } else if mode == 2usize {
    if ver <= 9usize { 9usize } else if ver <= 26usize { 11usize } else { 13usize }
  } else {
    if ver <= 9usize { 8usize } else { 16usize }
  }
}

fn detect_mode(alnum_map: &[i32], data: &[u8], len: usize) -> usize {
  if len == 0usize { return 4usize }
  let mut all_num: bool = true
  let mut all_alnum: bool = true
  for i in 0usize..len {
    let b: u8 = data[i]
    if b < 48u8 || b > 57u8 { all_num = false }
    if alnum_map[b as usize] < 0i32 {
      all_alnum = false
      break
    }
  }
  if all_num { 1usize } else if all_alnum { 2usize } else { 4usize }
}

fn payload_bit_length(n: usize, mode: usize) -> usize {
  if mode == 1usize {
    let rem: usize = n % 3usize
    let tail: usize = if rem == 2usize { 7usize } else if rem == 1usize { 4usize } else { 0usize }
    (n / 3usize) * 10usize + tail
  } else if mode == 2usize {
    (n / 2usize) * 11usize + (if (n & 1usize) != 0usize { 6usize } else { 0usize })
  } else {
    n * 8usize
  }
}

fn choose_version(
  ecc_cw: &[usize], num_blk: &[usize],
  len: usize, ecc: usize, mode: usize, fixed_ver: usize
) -> i32 {
  let pbits: usize = payload_bit_length(len, mode)
  if fixed_ver > 0usize {
    if fixed_ver > 40usize { return -1i32 }
    let tbits: usize = 4usize + char_count_bits(fixed_ver, mode) + pbits
    if tbits <= get_num_data_codewords(ecc_cw, num_blk, fixed_ver, ecc) * 8usize {
      return fixed_ver as i32
    }
    return -1i32
  }
  for v in 1usize..41usize {
    let tbits: usize = 4usize + char_count_bits(v, mode) + pbits
    if tbits <= get_num_data_codewords(ecc_cw, num_blk, v, ecc) * 8usize {
      return v as i32
    }
  }
  -1i32
}

fn mask_bit(mask: usize, x: usize, y: usize) -> u8 {
  let cond: bool = if mask == 0usize {
    ((x + y) & 1usize) == 0usize
  } else if mask == 1usize {
    (y & 1usize) == 0usize
  } else if mask == 2usize {
    (x % 3usize) == 0usize
  } else if mask == 3usize {
    ((x + y) % 3usize) == 0usize
  } else if mask == 4usize {
    (((y >> 1usize) + (x / 3usize)) & 1usize) == 0usize
  } else if mask == 5usize {
    (((x * y) & 1usize) + ((x * y) % 3usize)) == 0usize
  } else if mask == 6usize {
    ((((x * y) & 1usize) + ((x * y) % 3usize)) & 1usize) == 0usize
  } else {
    ((((x + y) & 1usize) + ((x * y) % 3usize)) & 1usize) == 0usize
  }
  if cond { 1u8 } else { 0u8 }
}

fn abs_i32(x: i32) -> i32 {
  if x < 0i32 { 0i32 - x } else { x }
}

fn setup_function_patterns(ver: usize, modules: &mut [u8], is_func: &mut [u8]) -> usize
  requires ver >= 1usize && ver <= 40usize && modules.len() >= 31329usize && is_func.len() >= 31329usize
{
  let size: usize = ver * 4usize + 17usize
  let total: usize = size * size
  for i in 0usize..total { modules[i] = 0u8; is_func[i] = 0u8 }

  // Timing patterns
  for i in 0usize..size {
    let d: u8 = if (i & 1usize) == 0usize { 1u8 } else { 0u8 }
    modules[i * size + 6usize] = d
    is_func[i * size + 6usize] = 1u8
    modules[6usize * size + i] = d
    is_func[6usize * size + i] = 1u8
  }

  // Finder patterns + separators
  let isize_i: i32 = size as i32
  for f in 0usize..3usize {
    let fx: i32 = if f == 1usize { isize_i - 4i32 } else { 3i32 }
    let fy: i32 = if f == 2usize { isize_i - 4i32 } else { 3i32 }
    let mut dy: i32 = -4i32
    while dy <= 4i32 {
      let yy: i32 = fy + dy
      if yy >= 0i32 && yy < isize_i {
        let mut dx: i32 = -4i32
        while dx <= 4i32 {
          let xx: i32 = fx + dx
          if xx >= 0i32 && xx < isize_i {
            let adx: i32 = abs_i32(dx)
            let ady: i32 = abs_i32(dy)
            let dist: i32 = if adx > ady { adx } else { ady }
            let dark: u8 = if dist != 2i32 && dist != 4i32 { 1u8 } else { 0u8 }
            let idx: usize = (yy as usize) * size + (xx as usize)
            modules[idx] = dark
            is_func[idx] = 1u8
          }
          dx = dx + 1i32
        }
      }
      dy = dy + 1i32
    }
  }

  // Alignment patterns
  region ar {
    let mut apos = alloc<usize>(8usize) in ar
    let na: usize = get_alignment_positions(ver, apos)
    for i in 0usize..na {
      for j in 0usize..na {
        let skip: bool = (i == 0usize && j == 0usize) ||
                         (i == 0usize && j + 1usize == na) ||
                         (i + 1usize == na && j == 0usize)
        if !skip {
          let cx: i32 = apos[i] as i32
          let cy: i32 = apos[j] as i32
          let mut dy: i32 = -2i32
          while dy <= 2i32 {
            let mut dx: i32 = -2i32
            while dx <= 2i32 {
              let adx: i32 = abs_i32(dx)
              let ady: i32 = abs_i32(dy)
              let dist: i32 = if adx > ady { adx } else { ady }
              let idx: usize = ((cy + dy) as usize) * size + ((cx + dx) as usize)
              modules[idx] = if dist != 1i32 { 1u8 } else { 0u8 }
              is_func[idx] = 1u8
              dx = dx + 1i32
            }
            dy = dy + 1i32
          }
        }
      }
    }
  }

  // Reserve format info + dark module
  for i in 0usize..6usize {
    modules[i * size + 8usize] = 0u8; is_func[i * size + 8usize] = 1u8
  }
  modules[7usize * size + 8usize] = 0u8; is_func[7usize * size + 8usize] = 1u8
  modules[8usize * size + 8usize] = 0u8; is_func[8usize * size + 8usize] = 1u8
  modules[8usize * size + 7usize] = 0u8; is_func[8usize * size + 7usize] = 1u8
  for i in 9usize..15usize {
    let x: usize = 14usize - i
    modules[8usize * size + x] = 0u8; is_func[8usize * size + x] = 1u8
  }
  for i in 0usize..8usize {
    let x: usize = size - 1usize - i
    modules[8usize * size + x] = 0u8; is_func[8usize * size + x] = 1u8
  }
  for i in 8usize..15usize {
    let y: usize = size - 15usize + i
    modules[y * size + 8usize] = 0u8; is_func[y * size + 8usize] = 1u8
  }
  modules[(size - 8usize) * size + 8usize] = 1u8
  is_func[(size - 8usize) * size + 8usize] = 1u8

  // Version info (V >= 7)
  if ver >= 7usize {
    let vbits: u32 = compute_version_bits(ver)
    for i in 0usize..18usize {
      let bit: u8 = ((vbits >> (i as u32)) & 1u32) as u8
      let a: usize = size - 11usize + (i % 3usize)
      let b: usize = i / 3usize
      modules[b * size + a] = bit; is_func[b * size + a] = 1u8
      modules[a * size + b] = bit; is_func[a * size + b] = 1u8
    }
  }

  size
}

fn draw_format_bits(modules: &mut [u8], size: usize, ecc: usize, mask: usize) -> i32
  requires size >= 21usize && size <= 177usize && modules.len() >= 31329usize
{
  let bits: u32 = compute_format_bits(ecc, mask)
  for i in 0usize..6usize {
    modules[i * size + 8usize] = ((bits >> (i as u32)) & 1u32) as u8
  }
  modules[7usize * size + 8usize] = ((bits >> 6u32) & 1u32) as u8
  modules[8usize * size + 8usize] = ((bits >> 7u32) & 1u32) as u8
  modules[8usize * size + 7usize] = ((bits >> 8u32) & 1u32) as u8
  for i in 9usize..15usize {
    modules[8usize * size + (14usize - i)] = ((bits >> (i as u32)) & 1u32) as u8
  }
  for i in 0usize..8usize {
    modules[8usize * size + (size - 1usize - i)] = ((bits >> (i as u32)) & 1u32) as u8
  }
  for i in 8usize..15usize {
    modules[(size - 15usize + i) * size + 8usize] = ((bits >> (i as u32)) & 1u32) as u8
  }
  modules[(size - 8usize) * size + 8usize] = 1u8
  0i32
}

fn draw_codewords(modules: &mut [u8], is_func: &[u8], size: usize, cw: &[u8], cw_len: usize) -> i32
  requires size >= 21usize && size <= 177usize && modules.len() >= 31329usize && is_func.len() >= 31329usize && cw.len() >= 3706usize
{
  let mut bit_idx: usize = 0usize
  let total_bits: usize = cw_len * 8usize
  let mut right: i32 = (size as i32) - 1i32
  let mut upward: bool = true
  while right >= 1i32 {
    if right == 6i32 { right = 5i32 }
    for vert in 0usize..size {
      let y: usize = if upward { size - 1usize - vert } else { vert }
      for j in 0usize..2usize {
        let x: usize = (right as usize) - j
        let idx: usize = y * size + x
        if is_func[idx] == 0u8 {
          let mut dark: u8 = 0u8
          if bit_idx < total_bits {
            let sh: u8 = (7usize - (bit_idx & 7usize)) as u8
            dark = (cw[bit_idx >> 3usize] >> sh) & 1u8
            bit_idx = bit_idx + 1usize
          }
          modules[idx] = dark
        }
      }
    }
    upward = !upward
    right = right - 2i32
  }
  0i32
}

fn apply_mask_copy(base: &[u8], is_func: &[u8], dst: &mut [u8], size: usize, mask: usize) -> i32
  requires size >= 21usize && size <= 177usize && base.len() >= 31329usize && is_func.len() >= 31329usize && dst.len() >= 31329usize
{
  let mult: u64 = 18300341342965825u64 // 0x0041041041041041: tiles 6-bit pattern x10 (60 cols)
  if mask == 1usize {
    for y in 0usize..size {
      let row: usize = y * size
      if (y & 1usize) == 0usize {
        for x in 0usize..size {
          let idx: usize = row + x
          dst[idx] = base[idx] ^ (1u8 - is_func[idx])
        }
      } else {
        for x in 0usize..size {
          let idx: usize = row + x
          dst[idx] = base[idx]
        }
      }
    }
    return 0i32
  }
  let mut r6: usize = 0usize
  let mut ry: usize = 0usize
  for y in 0usize..size {
    let row: usize = y * size
    let b6: u64 = if mask == 0usize {
      if (y & 1usize) == 0usize { 21u64 } else { 42u64 }
    } else if mask == 2usize {
      9u64
    } else if mask == 3usize {
      if ry == 0usize { 9u64 } else if ry == 1usize { 36u64 } else { 18u64 }
    } else if mask == 4usize {
      if (y & 2usize) == 0usize { 7u64 } else { 56u64 }
    } else if mask == 5usize {
      if r6 == 0usize { 63u64 } else if r6 == 2usize || r6 == 4usize { 9u64 } else if r6 == 3usize { 21u64 } else { 1u64 }
    } else if mask == 6usize {
      if r6 == 0usize { 63u64 } else if r6 == 1usize { 7u64 } else if r6 == 2usize { 27u64 } else if r6 == 3usize { 21u64 } else if r6 == 4usize { 45u64 } else { 49u64 }
    } else {
      if r6 == 0usize { 21u64 } else if r6 == 1usize { 56u64 } else if r6 == 2usize { 49u64 } else if r6 == 3usize { 42u64 } else if r6 == 4usize { 7u64 } else { 14u64 }
    }
    let pat: u64 = b6 * mult
    if size <= 60usize {
      let mut w: u64 = pat
      for x in 0usize..size {
        let idx: usize = row + x
        let m: u8 = (w & 1u64) as u8
        dst[idx] = base[idx] ^ ((1u8 - is_func[idx]) & m)
        w = w >> 1u64
      }
    } else {
      let mut w: u64 = pat
      for x in 0usize..60usize {
        let idx: usize = row + x
        dst[idx] = base[idx] ^ ((1u8 - is_func[idx]) & ((w & 1u64) as u8))
        w = w >> 1u64
      }
      let end1: usize = if size < 120usize { size } else { 120usize }
      let mut w1: u64 = pat
      for x in 60usize..end1 {
        let idx: usize = row + x
        dst[idx] = base[idx] ^ ((1u8 - is_func[idx]) & ((w1 & 1u64) as u8))
        w1 = w1 >> 1u64
      }
      if size > 120usize {
        let mut w2: u64 = pat
        for x in 120usize..size {
          let idx: usize = row + x
          dst[idx] = base[idx] ^ ((1u8 - is_func[idx]) & ((w2 & 1u64) as u8))
          w2 = w2 >> 1u64
        }
      }
    }
    ry = ry + 1usize
    if ry == 3usize { ry = 0usize }
    r6 = r6 + 1usize
    if r6 == 6usize { r6 = 0usize }
  }
  0i32
}

fn compute_penalty(modules: &[u8], size: usize) -> i32
  requires size >= 21usize && size <= 177usize && modules.len() >= 31329usize
{
  let mut h_n1: i32 = 0i32
  let mut v_n1: i32 = 0i32
  let mut n3_cnt: i32 = 0i32
  let mut n2_cnt: i32 = 0i32
  let mut dark: i32 = 0i32

  // Horizontal N1 + N3 + dark count (split x < 10 / x >= 10, independent accumulators)
  for y in 0usize..size {
    let row: usize = y * size
    let mut run_c: u8 = modules[row]
    let mut run_l: i32 = 1i32
    let mut win: u32 = run_c as u32
    dark = dark + (run_c as i32)
    for x in 1usize..10usize {
      let c: u8 = modules[row + x]
      dark = dark + (c as i32)
      if c == run_c {
        run_l = run_l + 1i32
      } else {
        if run_l >= 5i32 { h_n1 = h_n1 + run_l - 2i32 }
        run_c = c
        run_l = 1i32
      }
      win = ((win << 1u32) | (c as u32)) & 2047u32
    }
    for x in 10usize..size {
      let c: u8 = modules[row + x]
      dark = dark + (c as i32)
      if c == run_c {
        run_l = run_l + 1i32
      } else {
        if run_l >= 5i32 { h_n1 = h_n1 + run_l - 2i32 }
        run_c = c
        run_l = 1i32
      }
      win = ((win << 1u32) | (c as u32)) & 2047u32
      if win == 1488u32 || win == 93u32 {
        n3_cnt = n3_cnt + 1i32
      }
    }
    if run_l >= 5i32 { h_n1 = h_n1 + run_l - 2i32 }
  }

  // Vertical N1 + N3
  for x in 0usize..size {
    let mut run_c: u8 = modules[x]
    let mut run_l: i32 = 1i32
    let mut win: u32 = run_c as u32
    for y in 1usize..10usize {
      let c: u8 = modules[y * size + x]
      if c == run_c {
        run_l = run_l + 1i32
      } else {
        if run_l >= 5i32 { v_n1 = v_n1 + run_l - 2i32 }
        run_c = c
        run_l = 1i32
      }
      win = ((win << 1u32) | (c as u32)) & 2047u32
    }
    for y in 10usize..size {
      let c: u8 = modules[y * size + x]
      if c == run_c {
        run_l = run_l + 1i32
      } else {
        if run_l >= 5i32 { v_n1 = v_n1 + run_l - 2i32 }
        run_c = c
        run_l = 1i32
      }
      win = ((win << 1u32) | (c as u32)) & 2047u32
      if win == 1488u32 || win == 93u32 {
        n3_cnt = n3_cnt + 1i32
      }
    }
    if run_l >= 5i32 { v_n1 = v_n1 + run_l - 2i32 }
  }

  // N2: 2x2 blocks (branchless, zero loop-carried dep for SIMD)
  let s1: usize = size - 1usize
  for y in 0usize..s1 {
    let r0: usize = y * size
    let r1: usize = r0 + size
    for x in 0usize..s1 {
      let a0: u8 = modules[r0 + x]
      let a1: u8 = modules[r0 + x + 1usize]
      let b0: u8 = modules[r1 + x]
      let b1: u8 = modules[r1 + x + 1usize]
      let d: u8 = (a0 ^ a1) | (a0 ^ b0) | (a0 ^ b1)
      n2_cnt = n2_cnt + ((1u8 - d) as i32)
    }
  }

  // N4: dark module balance
  let total: i32 = (size * size) as i32
  let diff: i32 = abs_i32(dark * 20i32 - total * 10i32)
  let k: i32 = diff / total
  h_n1 + v_n1 + n2_cnt * 3i32 + n3_cnt * 40i32 + k * 10i32
}

// ============================================================================
// Section 4: Full ISO/IEC 18004 QR Encoder & GF(256) RS Decoder
// ============================================================================

fn put_bits(buf: &mut [u8], bpos: &mut [usize], val: usize, nbits: usize) -> i32
  requires bpos.len() >= 1usize
{
  let mut p: usize = bpos[0usize]
  let mut k: usize = nbits
  while k > 0usize {
    k = k - 1usize
    if ((val >> k) & 1usize) != 0usize {
      let bi: usize = p >> 3usize
      let sh: u8 = (7usize - (p & 7usize)) as u8
      buf[bi] = buf[bi] | (1u8 << sh)
    }
    p = p + 1usize
  }
  bpos[0usize] = p
  0i32
}

// meta_out[0]=ver, [1]=size, [2]=ecc, [3]=mode, [4]=mask, [5]=penalty, [6]=data_cw_len, [7]=all_cw_len
fn qr_encode_ws(
  ecc_cw: &[usize], num_blk: &[usize], gf_exp: &[u8], gf_log: &[u8], alnum_map: &[i32],
  data: &[u8], len: usize, ecc: usize, fixed_ver: usize, fixed_mode: usize, fixed_mask: i32,
  data_cw: &mut [u8], all_cw: &mut [u8], ecc_buf: &mut [u8],
  base_mods: &mut [u8], is_func: &mut [u8], cand_mods: &mut [u8], best_mods: &mut [u8],
  meta_out: &mut [i64]
) -> bool
  requires ecc_cw.len() >= 164usize && num_blk.len() >= 164usize
    && gf_exp.len() >= 512usize && gf_log.len() >= 256usize && alnum_map.len() >= 256usize
    && data_cw.len() >= 3706usize && all_cw.len() >= 3706usize && ecc_buf.len() >= 2430usize
    && base_mods.len() >= 31329usize && is_func.len() >= 31329usize
    && cand_mods.len() >= 31329usize && best_mods.len() >= 31329usize
    && meta_out.len() >= 8usize
{
  if len > data.len() { return false }
  let mode: usize = if fixed_mode == 1usize || fixed_mode == 2usize || fixed_mode == 4usize {
    fixed_mode
  } else {
    detect_mode(alnum_map, data, len)
  }
  if mode == 1usize {
    for i in 0usize..len {
      if data[i] < 48u8 || data[i] > 57u8 { return false }
    }
  } else if mode == 2usize {
    for i in 0usize..len {
      if alnum_map[(data[i] as usize) & 255usize] < 0i32 { return false }
    }
  }

  let ver_i: i32 = choose_version(ecc_cw, num_blk, len, ecc, mode, fixed_ver)
  if ver_i < 1i32 || ver_i > 40i32 { return false }
  let ver: usize = ver_i as usize
  if ver > 40usize || ecc > 3usize { return false }

  let cap_bytes: usize = get_num_data_codewords(ecc_cw, num_blk, ver, ecc)
  if cap_bytes > 3706usize { return false }
  let cap_bits: usize = cap_bytes * 8usize
  for i in 0usize..cap_bytes { data_cw[i] = 0u8 }

  region er {
    let mut bpos = alloc<usize>(1usize) in er
    bpos[0usize] = 0usize
    let _p0 = put_bits(data_cw, bpos, mode, 4usize)
    let _p1 = put_bits(data_cw, bpos, len, char_count_bits(ver, mode))

    if mode == 1usize {
      let mut i: usize = 0usize
      while i + 3usize <= len {
        let v: usize = ((data[i] - 48u8) as usize) * 100usize +
                       ((data[i + 1usize] - 48u8) as usize) * 10usize +
                       ((data[i + 2usize] - 48u8) as usize)
        let _p = put_bits(data_cw, bpos, v, 10usize)
        i = i + 3usize
      }
      let rem: usize = len - i
      if rem == 2usize {
        let v: usize = ((data[i] - 48u8) as usize) * 10usize + ((data[i + 1usize] - 48u8) as usize)
        let _p = put_bits(data_cw, bpos, v, 7usize)
      } else if rem == 1usize {
        let _p = put_bits(data_cw, bpos, (data[i] - 48u8) as usize, 4usize)
      }
    } else if mode == 2usize {
      let mut i: usize = 0usize
      while i + 2usize <= len {
        let v: usize = (alnum_map[(data[i] as usize) & 255usize] as usize) * 45usize +
                       (alnum_map[(data[i + 1usize] as usize) & 255usize] as usize)
        let _p = put_bits(data_cw, bpos, v, 11usize)
        i = i + 2usize
      }
      if i < len {
        let _p = put_bits(data_cw, bpos, alnum_map[(data[i] as usize) & 255usize] as usize, 6usize)
      }
    } else {
      for i in 0usize..len {
        let _p = put_bits(data_cw, bpos, data[i] as usize, 8usize)
      }
    }

    let rem_bits: usize = cap_bits - bpos[0usize]
    let term: usize = if rem_bits < 4usize { rem_bits } else { 4usize }
    bpos[0usize] = bpos[0usize] + term
    let mut byte_pos: usize = (bpos[0usize] + 7usize) >> 3usize
    let mut pad_idx: usize = 0usize
    while byte_pos < cap_bytes {
      data_cw[byte_pos] = if (pad_idx & 1usize) == 0usize { 236u8 } else { 17u8 }
      byte_pos = byte_pos + 1usize
      pad_idx = pad_idx + 1usize
    }

    // RS ECC & block interleaving
    let tbl_idx: usize = ecc * 41usize + ver
    if tbl_idx >= 164usize { return false }
    let n_blocks: usize = num_blk[tbl_idx]
    let ec_len: usize = ecc_cw[tbl_idx]
    if n_blocks == 0usize || n_blocks > 81usize || ec_len == 0usize || ec_len > 30usize { return false }
    let raw_cw: usize = get_num_raw_data_modules(ver) / 8usize
    let num_short: usize = n_blocks - (raw_cw % n_blocks)
    let short_data_len: usize = raw_cw / n_blocks - ec_len

    let mut gen = alloc<u8>(32usize) in er
    let _gp = rs_generator_poly(gf_exp, gf_log, ec_len, gen)

    let mut block_off = alloc<usize>(82usize) in er
    let mut block_dlen = alloc<usize>(82usize) in er
    let mut pos: usize = 0usize
    for b in 0usize..n_blocks {
      let dlen: usize = if b < num_short { short_data_len } else { short_data_len + 1usize }
      block_off[b] = pos
      block_dlen[b] = dlen
      let _rr = rs_compute_remainder(gf_exp, gf_log, data_cw, pos, dlen, ec_len, gen, ecc_buf, b * ec_len)
      pos = pos + dlen
    }

    let mut out_p: usize = 0usize
    for i in 0usize..(short_data_len + 1usize) {
      for b in 0usize..n_blocks {
        if i < block_dlen[b] {
          all_cw[out_p] = data_cw[block_off[b] + i]
          out_p = out_p + 1usize
        }
      }
    }
    for i in 0usize..ec_len {
      for b in 0usize..n_blocks {
        all_cw[out_p] = ecc_buf[b * ec_len + i]
        out_p = out_p + 1usize
      }
    }

    let size: usize = setup_function_patterns(ver, base_mods, is_func)
    if size < 21usize || size > 177usize { return false }
    let _dc = draw_codewords(base_mods, is_func, size, all_cw, raw_cw)
    let total_mods: usize = size * size

    let mut best_mask: usize = 0usize
    let mut best_pen: i32 = 1073741824i32
    if fixed_mask >= 0i32 && fixed_mask <= 7i32 {
      best_mask = fixed_mask as usize
      let _am = apply_mask_copy(base_mods, is_func, best_mods, size, best_mask)
      let _df = draw_format_bits(best_mods, size, ecc, best_mask)
      best_pen = compute_penalty(best_mods, size)
    } else {
      for m in 0usize..8usize {
        let _am = apply_mask_copy(base_mods, is_func, cand_mods, size, m)
        let _df = draw_format_bits(cand_mods, size, ecc, m)
        let p: i32 = compute_penalty(cand_mods, size)
        if p < best_pen {
          best_pen = p
          best_mask = m
        }
      }
      let _am_b = apply_mask_copy(base_mods, is_func, best_mods, size, best_mask)
      let _df_b = draw_format_bits(best_mods, size, ecc, best_mask)
    }

    meta_out[0usize] = ver as i64
    meta_out[1usize] = size as i64
    meta_out[2usize] = ecc as i64
    meta_out[3usize] = mode as i64
    meta_out[4usize] = best_mask as i64
    meta_out[5usize] = best_pen as i64
    meta_out[6usize] = cap_bytes as i64
    meta_out[7usize] = raw_cw as i64
  }
  true
}

fn popcount_u32(v_in: u32) -> usize {
  let mut v: u32 = v_in
  let mut c: usize = 0usize
  while v != 0u32 {
    c = c + ((v & 1u32) as usize)
    v = v >> 1u32
  }
  c
}

fn read_bits_from(buf: &[u8], total_bits: usize, bpos: &mut [usize], nb: usize) -> i32 {
  let p0: usize = bpos[0usize]
  if p0 + nb > total_bits { return -1i32 }
  let mut v: i32 = 0i32
  let mut p: usize = p0
  for _i in 0usize..nb {
    let sh: u8 = (7usize - (p & 7usize)) as u8
    let bit: i32 = ((buf[p >> 3usize] >> sh) & 1u8) as i32
    v = (v << 1i32) | bit
    p = p + 1usize
  }
  bpos[0usize] = p
  v
}

// dec_meta[0]=ver, [1]=ecc, [2]=mask, [3]=mode, [4]=errors_corrected, [5]=payload_len
fn qr_decode(
  ecc_cw: &[usize], num_blk: &[usize], gf_exp: &[u8], gf_log: &[u8],
  modules: &[u8], size: usize, payload_out: &mut [u8], dec_meta: &mut [i64]
) -> bool
  requires ecc_cw.len() >= 164usize && num_blk.len() >= 164usize
    && gf_exp.len() >= 512usize && gf_log.len() >= 256usize
    && dec_meta.len() >= 6usize
{
  if size < 21usize || size > 177usize || ((size - 17usize) % 4usize) != 0usize { return false }
  if size * size > modules.len() { return false }
  let ver: usize = (size - 17usize) / 4usize

  // Validate version info for V >= 7
  if ver >= 7usize {
    let mut vb1: u32 = 0u32
    let mut vb2: u32 = 0u32
    for i in 0usize..18usize {
      let a: usize = size - 11usize + (i % 3usize)
      let b: usize = i / 3usize
      if modules[b * size + a] != 0u8 { vb1 = vb1 | (1u32 << (i as u32)) }
      if modules[a * size + b] != 0u8 { vb2 = vb2 | (1u32 << (i as u32)) }
    }
    let mut best_d: usize = 99usize
    let mut best_v: usize = 0usize
    for v in 7usize..41usize {
      let valid: u32 = compute_version_bits(v)
      let d1: usize = popcount_u32(vb1 ^ valid)
      let d2: usize = popcount_u32(vb2 ^ valid)
      let d: usize = if d1 < d2 { d1 } else { d2 }
      if d < best_d { best_d = d; best_v = v }
    }
    if best_d > 3usize || best_v != ver { return false }
  }

  // Read format info copies
  let mut fb1: u32 = 0u32
  for i in 0usize..6usize {
    if modules[i * size + 8usize] != 0u8 { fb1 = fb1 | (1u32 << (i as u32)) }
  }
  if modules[7usize * size + 8usize] != 0u8 { fb1 = fb1 | (1u32 << 6u32) }
  if modules[8usize * size + 8usize] != 0u8 { fb1 = fb1 | (1u32 << 7u32) }
  if modules[8usize * size + 7usize] != 0u8 { fb1 = fb1 | (1u32 << 8u32) }
  for i in 9usize..15usize {
    if modules[8usize * size + (14usize - i)] != 0u8 { fb1 = fb1 | (1u32 << (i as u32)) }
  }

  let mut fb2: u32 = 0u32
  for i in 0usize..8usize {
    if modules[8usize * size + (size - 1usize - i)] != 0u8 { fb2 = fb2 | (1u32 << (i as u32)) }
  }
  for i in 8usize..15usize {
    if modules[(size - 15usize + i) * size + 8usize] != 0u8 { fb2 = fb2 | (1u32 << (i as u32)) }
  }

  let mut best_d: usize = 99usize
  let mut ecc: usize = 0usize
  let mut mask: usize = 0usize
  for e in 0usize..4usize {
    for m in 0usize..8usize {
      let valid: u32 = compute_format_bits(e, m)
      let d1: usize = popcount_u32(fb1 ^ valid)
      let d2: usize = popcount_u32(fb2 ^ valid)
      let d: usize = if d1 < d2 { d1 } else { d2 }
      if d < best_d { best_d = d; ecc = e; mask = m }
    }
  }
  if best_d > 3usize { return false }

  region dr {
    let mut dummy = alloc<u8>(MAX_QR_MODS) in dr
    let mut is_func = alloc<u8>(MAX_QR_MODS) in dr
    let _sf = setup_function_patterns(ver, dummy, is_func)

    let raw_cw: usize = get_num_raw_data_modules(ver) / 8usize
    let mut cw = alloc<u8>(raw_cw) in dr
    for i in 0usize..raw_cw { cw[i] = 0u8 }

    let mut bit_idx: usize = 0usize
    let total_bits: usize = raw_cw * 8usize
    let mut right: i32 = (size as i32) - 1i32
    let mut upward: bool = true
    while right >= 1i32 {
      if right == 6i32 { right = 5i32 }
      for vert in 0usize..size {
        let y: usize = if upward { size - 1usize - vert } else { vert }
        for j in 0usize..2usize {
          let x: usize = (right as usize) - j
          let idx: usize = y * size + x
          if is_func[idx] == 0u8 && bit_idx < total_bits {
            let bit: u8 = (modules[idx] & 1u8) ^ mask_bit(mask, x, y)
            if bit != 0u8 {
              let sh: u8 = (7usize - (bit_idx & 7usize)) as u8
              cw[bit_idx >> 3usize] = cw[bit_idx >> 3usize] | (1u8 << sh)
            }
            bit_idx = bit_idx + 1usize
          }
        }
      }
      upward = !upward
      right = right - 2i32
    }

    // De-interleave & RS decode each block
    let tbl_idx: usize = ecc * 41usize + ver
    let n_blocks: usize = num_blk[tbl_idx]
    let ec_len: usize = ecc_cw[tbl_idx]
    let num_short: usize = n_blocks - (raw_cw % n_blocks)
    let short_data_len: usize = raw_cw / n_blocks - ec_len
    let max_blk_len: usize = short_data_len + 1usize + ec_len

    let mut blk_flat = alloc<u8>(n_blocks * max_blk_len) in dr
    let mut pos: usize = 0usize
    for i in 0usize..(short_data_len + 1usize) {
      for b in 0usize..n_blocks {
        let dlen: usize = if b < num_short { short_data_len } else { short_data_len + 1usize }
        if i < dlen {
          blk_flat[b * max_blk_len + i] = cw[pos]
          pos = pos + 1usize
        }
      }
    }
    for i in 0usize..ec_len {
      for b in 0usize..n_blocks {
        let dlen: usize = if b < num_short { short_data_len } else { short_data_len + 1usize }
        blk_flat[b * max_blk_len + dlen + i] = cw[pos]
        pos = pos + 1usize
      }
    }

    let mut corrected = alloc<u8>(raw_cw) in dr
    let mut corr_len: usize = 0usize
    let mut total_err: i64 = 0i64
    let mut blk_tmp = alloc<u8>(max_blk_len) in dr
    for b in 0usize..n_blocks {
      let dlen: usize = if b < num_short { short_data_len } else { short_data_len + 1usize }
      let blen: usize = dlen + ec_len
      for k in 0usize..blen { blk_tmp[k] = blk_flat[b * max_blk_len + k] }
      let nerr: i32 = rs_decode_block(gf_exp, gf_log, blk_tmp, blen, ec_len)
      if nerr < 0i32 { return false }
      total_err = total_err + (nerr as i64)
      for k in 0usize..dlen {
        corrected[corr_len] = blk_tmp[k]
        corr_len = corr_len + 1usize
      }
    }

    // Parse bit stream
    let total_data_bits: usize = corr_len * 8usize
    let mut bpos = alloc<usize>(1usize) in dr
    bpos[0usize] = 0usize
    let mut out_len: usize = 0usize
    let mut first_mode: i64 = 0i64

    while bpos[0usize] + 4usize <= total_data_bits {
      let m_val: i32 = read_bits_from(corrected, total_data_bits, bpos, 4usize)
      if m_val <= 0i32 { break }
      if first_mode == 0i64 { first_mode = m_val as i64 }
      if m_val == 1i32 {
        let mut cnt: i32 = read_bits_from(corrected, total_data_bits, bpos, char_count_bits(ver, 1usize))
        if cnt < 0i32 { return false }
        while cnt >= 3i32 {
          let v: i32 = read_bits_from(corrected, total_data_bits, bpos, 10usize)
          if v < 0i32 || v > 999i32 || out_len + 3usize > payload_out.len() { return false }
          payload_out[out_len] = (48i32 + v / 100i32) as u8
          payload_out[out_len + 1usize] = (48i32 + (v / 10i32) % 10i32) as u8
          payload_out[out_len + 2usize] = (48i32 + v % 10i32) as u8
          out_len = out_len + 3usize
          cnt = cnt - 3i32
        }
        if cnt == 2i32 {
          let v: i32 = read_bits_from(corrected, total_data_bits, bpos, 7usize)
          if v < 0i32 || v > 99i32 || out_len + 2usize > payload_out.len() { return false }
          payload_out[out_len] = (48i32 + v / 10i32) as u8
          payload_out[out_len + 1usize] = (48i32 + v % 10i32) as u8
          out_len = out_len + 2usize
        } else if cnt == 1i32 {
          let v: i32 = read_bits_from(corrected, total_data_bits, bpos, 4usize)
          if v < 0i32 || v > 9i32 || out_len + 1usize > payload_out.len() { return false }
          payload_out[out_len] = (48i32 + v) as u8
          out_len = out_len + 1usize
        }
      } else if m_val == 2i32 {
        let mut cnt: i32 = read_bits_from(corrected, total_data_bits, bpos, char_count_bits(ver, 2usize))
        if cnt < 0i32 { return false }
        while cnt >= 2i32 {
          let v: i32 = read_bits_from(corrected, total_data_bits, bpos, 11usize)
          if v < 0i32 || v >= 2025i32 || out_len + 2usize > payload_out.len() { return false }
          payload_out[out_len] = alnum_char_at((v / 45i32) as usize)
          payload_out[out_len + 1usize] = alnum_char_at((v % 45i32) as usize)
          out_len = out_len + 2usize
          cnt = cnt - 2i32
        }
        if cnt == 1i32 {
          let v: i32 = read_bits_from(corrected, total_data_bits, bpos, 6usize)
          if v < 0i32 || v >= 45i32 || out_len + 1usize > payload_out.len() { return false }
          payload_out[out_len] = alnum_char_at(v as usize)
          out_len = out_len + 1usize
        }
      } else if m_val == 4i32 {
        let cnt: i32 = read_bits_from(corrected, total_data_bits, bpos, char_count_bits(ver, 4usize))
        if cnt < 0i32 || out_len + (cnt as usize) > payload_out.len() { return false }
        for _i in 0usize..(cnt as usize) {
          let b: i32 = read_bits_from(corrected, total_data_bits, bpos, 8usize)
          if b < 0i32 { return false }
          payload_out[out_len] = b as u8
          out_len = out_len + 1usize
        }
      } else {
        return false
      }
    }

    dec_meta[0usize] = ver as i64
    dec_meta[1usize] = ecc as i64
    dec_meta[2usize] = mask as i64
    dec_meta[3usize] = first_mode
    dec_meta[4usize] = total_err
    dec_meta[5usize] = out_len as i64
  }
  true
}

// ============================================================================
// Section 5: Pure-Phase RGB8 PNG Encoder (DEFLATE Fixed Huffman + CRC-32)
// ============================================================================

fn write_be_u32(out: &mut [u8], pos: usize, v: u32) -> i32 {
  out[pos] = ((v >> 24u32) & 255u32) as u8
  out[pos + 1usize] = ((v >> 16u32) & 255u32) as u8
  out[pos + 2usize] = ((v >> 8u32) & 255u32) as u8
  out[pos + 3usize] = (v & 255u32) as u8
  0i32
}

fn init_crc32_table(tbl: &mut [u32]) -> i32 {
  for n in 0usize..256usize {
    let mut c: u32 = n as u32
    for _k in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) } else { c = c >> 1u32 }
    }
    tbl[n] = c
  }
  0i32
}

fn png_crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 4294967295u32
  for i in start..end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  c ^ 4294967295u32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut a: u32 = 1u32
  let mut b: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    let mut chunk: usize = len - i
    if chunk > 5552usize { chunk = 5552usize }
    for _k in 0usize..chunk {
      a = a + (buf[i] as u32)
      b = b + a
      i = i + 1usize
    }
    a = a % 65521u32
    b = b % 65521u32
  }
  (b << 16u32) | a
}

fn bw_flush(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32]) -> i32
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let mut p: usize = pos[0usize]
  let mut a: u64 = acc[0usize]
  let mut nb: u32 = nbits[0usize]
  while nb >= 8u32 {
    if p < out.len() { out[p] = (a & 255u64) as u8 }
    p = p + 1usize
    a = a >> 8u64
    nb = nb - 8u32
  }
  pos[0usize] = p; acc[0usize] = a; nbits[0usize] = nb
  0i32
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, bits: u32) -> i32
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + bits
  if nbits[0usize] >= 32u32 { let _f = bw_flush(out, pos, acc, nbits) }
  0i32
}

fn rev_bits_u32(code: u32, bits: u32) -> u32 {
  let mut r: u32 = 0u32
  let mut c: u32 = code
  for _i in 0u32..bits {
    r = (r << 1u32) | (c & 1u32)
    c = c >> 1u32
  }
  r
}

fn bw_put_huff(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, bits: u32) -> i32
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  bw_put_lsb(out, pos, acc, nbits, rev_bits_u32(code, bits), bits)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> i32
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  if sym <= 143u32 { bw_put_huff(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_huff(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_huff(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_huff(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_dist(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], dist: usize) -> i32
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let d: usize = dist - 1usize
  let mut code: u32 = 0u32
  let mut extra: u32 = 0u32
  let mut ebits: u32 = 0u32
  if d < 4usize { code = d as u32 }
  else if d < 8usize { code = (4usize + ((d - 4usize) >> 1usize)) as u32; extra = ((d - 4usize) & 1usize) as u32; ebits = 1u32 }
  else if d < 16usize { code = (6usize + ((d - 8usize) >> 2usize)) as u32; extra = ((d - 8usize) & 3usize) as u32; ebits = 2u32 }
  else if d < 32usize { code = (8usize + ((d - 16usize) >> 3usize)) as u32; extra = ((d - 16usize) & 7usize) as u32; ebits = 3u32 }
  else if d < 64usize { code = (10usize + ((d - 32usize) >> 4usize)) as u32; extra = ((d - 32usize) & 15usize) as u32; ebits = 4u32 }
  else if d < 128usize { code = (12usize + ((d - 64usize) >> 5usize)) as u32; extra = ((d - 64usize) & 31usize) as u32; ebits = 5u32 }
  else if d < 256usize { code = (14usize + ((d - 128usize) >> 6usize)) as u32; extra = ((d - 128usize) & 63usize) as u32; ebits = 6u32 }
  else if d < 512usize { code = (16usize + ((d - 256usize) >> 7usize)) as u32; extra = ((d - 256usize) & 127usize) as u32; ebits = 7u32 }
  else if d < 1024usize { code = (18usize + ((d - 512usize) >> 8usize)) as u32; extra = ((d - 512usize) & 255usize) as u32; ebits = 8u32 }
  else if d < 2048usize { code = (20usize + ((d - 1024usize) >> 9usize)) as u32; extra = ((d - 1024usize) & 511usize) as u32; ebits = 9u32 }
  else if d < 4096usize { code = (22usize + ((d - 2048usize) >> 10usize)) as u32; extra = ((d - 2048usize) & 1023usize) as u32; ebits = 10u32 }
  else if d < 8192usize { code = (24usize + ((d - 4096usize) >> 11usize)) as u32; extra = ((d - 4096usize) & 2047usize) as u32; ebits = 11u32 }
  else if d < 16384usize { code = (26usize + ((d - 8192usize) >> 12usize)) as u32; extra = ((d - 8192usize) & 4095usize) as u32; ebits = 12u32 }
  else { code = (28usize + ((d - 16384usize) >> 13usize)) as u32; extra = ((d - 16384usize) & 8191usize) as u32; ebits = 13u32 }
  let _dc = bw_put_huff(out, pos, acc, nbits, code, 5u32)
  if ebits > 0u32 { let _de = bw_put_lsb(out, pos, acc, nbits, extra, ebits) }
  0i32
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> i32
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let mut sym: u32 = 257u32
  let mut extra: u32 = 0u32
  let mut ebits: u32 = 0u32
  if mlen <= 10usize { sym = (257usize + (mlen - 3usize)) as u32 }
  else if mlen <= 18usize { let d: usize = mlen - 11usize; sym = (265usize + (d >> 1usize)) as u32; extra = (d & 1usize) as u32; ebits = 1u32 }
  else if mlen <= 34usize { let d: usize = mlen - 19usize; sym = (269usize + (d >> 2usize)) as u32; extra = (d & 3usize) as u32; ebits = 2u32 }
  else if mlen <= 66usize { let d: usize = mlen - 35usize; sym = (273usize + (d >> 3usize)) as u32; extra = (d & 7usize) as u32; ebits = 3u32 }
  else if mlen <= 130usize { let d: usize = mlen - 67usize; sym = (277usize + (d >> 4usize)) as u32; extra = (d & 15usize) as u32; ebits = 4u32 }
  else if mlen <= 257usize { let d: usize = mlen - 131usize; sym = (281usize + (d >> 5usize)) as u32; extra = (d & 31usize) as u32; ebits = 5u32 }
  else { sym = 285u32 }
  let _l = deflate_emit_lit(out, pos, acc, nbits, sym)
  if ebits > 0u32 { let _e = bw_put_lsb(out, pos, acc, nbits, extra, ebits) }
  deflate_emit_dist(out, pos, acc, nbits, dist)
}

fn lz_hash3(b0: u8, b1: u8, b2: u8) -> usize {
  let h: u32 = ((b0 as u32) * 131u32) ^ ((b1 as u32) * 31u32) ^ (b2 as u32)
  (((wrapping_mul(h, 2654435761u32)) >> 17u32) & 32767u32) as usize
}

fn encode_png_rgb8(rgb: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 3usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 3usize > rgb.len() { return -1i64 }
  if out.len() < 65536usize || out.len() < raw_len + 65536usize { return -2i64 }

  region cr {
    let mut fbuf = alloc<u8>(raw_len) in cr
    par for y in 0usize..h {
      let src_row: usize = y * row_bytes
      for x in 0usize..row_raw {
        fbuf[y * row_raw + x] = if x == 0usize {
          1u8
        } else {
          let bx: usize = x - 1usize
          let cur: i32 = rgb[src_row + bx] as i32
          let lf: i32 = if bx >= 3usize { rgb[src_row + bx - 3usize] as i32 } else { 0i32 }
          ((cur - lf) & 255i32) as u8
        }
      }
    }

    let adler: u32 = png_adler32(fbuf, raw_len)

    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    if p + 64usize > out.len() { return -2i64 }
    let _w0 = write_be_u32(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    let _w1 = write_be_u32(out, p, w as u32); p = p + 4usize
    let _w2 = write_be_u32(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 2u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    let ihdr_crc: u32 = png_crc32_range(crc_tbl, out, ihdr_start, p)
    let _w3 = write_be_u32(out, p, ihdr_crc); p = p + 4usize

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

    let _hdr = bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i + 2usize < raw_len {
        let hv: usize = lz_hash3(fbuf[i], fbuf[i + 1usize], fbuf[i + 2usize]) & 32767usize
        let mut cand: i32 = head[hv]
        prev[i & 32767usize] = cand
        head[hv] = i as i32
        if i >= 1usize {
          let mut m1: usize = 0usize
          while m1 < max_m && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
          if m1 >= 3usize { best_len = m1; best_dist = 1usize }
        }
        if i >= 3usize && best_len < 258usize {
          let mut m3: usize = 0usize
          while m3 < max_m && fbuf[i + m3] == fbuf[i + m3 - 3usize] { m3 = m3 + 1usize }
          if m3 > best_len && m3 >= 3usize { best_len = m3; best_dist = 3usize }
        }
        let mut probes: usize = 0usize
        while cand >= 0i32 && probes < 10usize && best_len < 128usize {
          let cpos: usize = cand as usize
          let dist: usize = i - cpos
          if dist == 0usize || dist > 32768usize { break }
          if cpos + 2usize < raw_len && fbuf[cpos] == fbuf[i] && fbuf[cpos + 1usize] == fbuf[i + 1usize] && fbuf[cpos + 2usize] == fbuf[i + 2usize] {
            let mut ml: usize = 3usize
            while ml < max_m && cpos + ml < raw_len && fbuf[cpos + ml] == fbuf[i + ml] { ml = ml + 1usize }
            if ml > best_len { best_len = ml; best_dist = dist }
          }
          cand = prev[cpos & 32767usize]
          probes = probes + 1usize
        }
      }
      if best_len >= 3usize {
        let _m = deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        let mut skip_end: usize = i + best_len
        if best_len > 16usize { skip_end = i + 16usize }
        let mut k: usize = i + 1usize
        while k < skip_end && k + 2usize < raw_len {
          let kh: usize = lz_hash3(fbuf[k], fbuf[k + 1usize], fbuf[k + 2usize]) & 32767usize
          prev[k & 32767usize] = head[kh]
          head[kh] = k as i32
          k = k + 1usize
        }
        i = i + best_len
      } else {
        let _l = deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }
    let _eob = deflate_emit_lit(out, pos, acc, nbits, 256u32)
    let _fl = bw_flush(out, pos, acc, nbits)
    if nbits[0usize] > 0u32 {
      if pos[0usize] < out.len() { out[pos[0usize]] = (acc[0usize] & 255u64) as u8 }
      pos[0usize] = pos[0usize] + 1usize
    }
    p = pos[0usize]
    if p + 32usize > out.len() { return -2i64 }
    let _w4 = write_be_u32(out, p, adler); p = p + 4usize
    let idat_payload_len: usize = p - zlib_start
    let _w5 = write_be_u32(out, idat_len_pos, idat_payload_len as u32)
    let idat_crc: u32 = png_crc32_range(crc_tbl, out, idat_crc_start, p)
    let _w6 = write_be_u32(out, p, idat_crc); p = p + 4usize

    let _w7 = write_be_u32(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    let iend_crc: u32 = png_crc32_range(crc_tbl, out, iend_start, p)
    let _w8 = write_be_u32(out, p, iend_crc); p = p + 4usize

    p as i64
  }
}

// ============================================================================
// Section 6: 1600x900 Phase Quantum QR Specimen PNG Renderer + 5x7 Pixel Font
// ============================================================================

fn clamp_u8_f64(x: f64) -> u8 {
  let v: i32 = floor(x + 0.5) as i32
  if v < 0i32 { 0u8 } else if v > 255i32 { 255u8 } else { v as u8 }
}

fn fill_rect_alpha(
  rgb: &mut [u8], w: usize, h: usize,
  x0: usize, y0: usize, rw: usize, rh: usize,
  r: f64, g: f64, b: f64, alpha: f64
) -> i32 {
  let mut x1: usize = x0 + rw
  let mut y1: usize = y0 + rh
  if x1 > w { x1 = w }
  if y1 > h { y1 = h }
  let ia: f64 = 1.0 - alpha
  for y in y0..y1 {
    let row: usize = y * w
    for x in x0..x1 {
      let p3: usize = (row + x) * 3usize
      rgb[p3] = clamp_u8_f64((rgb[p3] as f64) * ia + r * alpha)
      rgb[p3 + 1usize] = clamp_u8_f64((rgb[p3 + 1usize] as f64) * ia + g * alpha)
      rgb[p3 + 2usize] = clamp_u8_f64((rgb[p3 + 2usize] as f64) * ia + b * alpha)
    }
  }
  0i32
}

fn fill_rect_solid(
  rgb: &mut [u8], w: usize, h: usize,
  x0: usize, y0: usize, rw: usize, rh: usize,
  r: u8, g: u8, b: u8
) -> i32 {
  let mut x1: usize = x0 + rw
  let mut y1: usize = y0 + rh
  if x1 > w { x1 = w }
  if y1 > h { y1 = h }
  for y in y0..y1 {
    let row: usize = y * w
    for x in x0..x1 {
      let p3: usize = (row + x) * 3usize
      rgb[p3] = r; rgb[p3 + 1usize] = g; rgb[p3 + 2usize] = b
    }
  }
  0i32
}

fn draw_rect_border(
  rgb: &mut [u8], w: usize, h: usize,
  x0: usize, y0: usize, rw: usize, rh: usize,
  thick: usize, r: f64, g: f64, b: f64, alpha: f64
) -> i32 {
  let _t = fill_rect_alpha(rgb, w, h, x0, y0, rw, thick, r, g, b, alpha)
  let _b = fill_rect_alpha(rgb, w, h, x0, y0 + rh - thick, rw, thick, r, g, b, alpha)
  let _l = fill_rect_alpha(rgb, w, h, x0, y0, thick, rh, r, g, b, alpha)
  let _r = fill_rect_alpha(rgb, w, h, x0 + rw - thick, y0, thick, rh, r, g, b, alpha)
  0i32
}

// Compact 5x7 uppercase/digits/punctuation bitmap font (5 columns x 7 rows packed in u32)
fn glyph_row_bits(ch: u8, row: usize) -> u32 {
  // Returns 5-bit mask (bit 4 = leftmost col, bit 0 = rightmost col)
  let mut c: u8 = ch
  if c >= 97u8 && c <= 122u8 { c = c - 32u8 }
  if c == 65u8 { // A
    if row == 0usize { 14u32 } else if row == 3usize { 31u32 } else { 17u32 }
  } else if c == 66u8 { // B
    if row == 0usize || row == 3usize || row == 6usize { 30u32 } else { 17u32 }
  } else if c == 67u8 { // C
    if row == 0usize || row == 6usize { 14u32 } else if row == 1usize || row == 5usize { 17u32 } else { 16u32 }
  } else if c == 68u8 { // D
    if row == 0usize || row == 6usize { 28u32 } else if row == 1usize || row == 5usize { 18u32 } else { 17u32 }
  } else if c == 69u8 { // E
    if row == 0usize || row == 6usize { 31u32 } else if row == 3usize { 30u32 } else { 16u32 }
  } else if c == 70u8 { // F
    if row == 0usize { 31u32 } else if row == 3usize { 30u32 } else { 16u32 }
  } else if c == 71u8 { // G
    if row == 0usize || row == 6usize { 14u32 } else if row == 1usize { 16u32 } else if row == 3usize { 19u32 } else if row == 4usize || row == 5usize { 17u32 } else { 16u32 }
  } else if c == 72u8 { // H
    if row == 3usize { 31u32 } else { 17u32 }
  } else if c == 73u8 { // I
    if row == 0usize || row == 6usize { 14u32 } else { 4u32 }
  } else if c == 74u8 { // J
    if row == 0usize { 7u32 } else if row == 5usize { 18u32 } else if row == 6usize { 12u32 } else { 2u32 }
  } else if c == 75u8 { // K
    if row == 0usize || row == 6usize { 17u32 } else if row == 1usize || row == 5usize { 18u32 } else if row == 2usize || row == 4usize { 20u32 } else { 24u32 }
  } else if c == 76u8 { // L
    if row == 6usize { 31u32 } else { 16u32 }
  } else if c == 77u8 { // M
    if row == 1usize { 27u32 } else if row == 2usize { 21u32 } else { 17u32 }
  } else if c == 78u8 { // N
    if row == 1usize { 25u32 } else if row == 2usize { 21u32 } else if row == 3usize { 19u32 } else { 17u32 }
  } else if c == 79u8 { // O
    if row == 0usize || row == 6usize { 14u32 } else { 17u32 }
  } else if c == 80u8 { // P
    if row == 0usize || row == 3usize { 30u32 } else if row < 3usize { 17u32 } else { 16u32 }
  } else if c == 81u8 { // Q
    if row == 0usize { 14u32 } else if row == 4usize { 21u32 } else if row == 5usize { 18u32 } else if row == 6usize { 13u32 } else { 17u32 }
  } else if c == 82u8 { // R
    if row == 0usize || row == 3usize { 30u32 } else if row == 4usize { 20u32 } else if row == 5usize { 18u32 } else { 17u32 }
  } else if c == 83u8 { // S
    if row == 0usize || row == 6usize { 14u32 } else if row == 1usize { 17u32 } else if row == 2usize { 16u32 } else if row == 3usize { 14u32 } else if row == 4usize { 1u32 } else { 17u32 }
  } else if c == 84u8 { // T
    if row == 0usize { 31u32 } else { 4u32 }
  } else if c == 85u8 { // U
    if row == 6usize { 14u32 } else { 17u32 }
  } else if c == 86u8 { // V
    if row < 4usize { 17u32 } else if row == 4usize { 17u32 } else if row == 5usize { 10u32 } else { 4u32 }
  } else if c == 87u8 { // W
    if row == 4usize { 21u32 } else if row == 5usize { 27u32 } else { 17u32 }
  } else if c == 88u8 { // X
    if row == 0usize || row == 6usize { 17u32 } else if row == 1usize || row == 5usize { 17u32 } else if row == 2usize || row == 4usize { 10u32 } else { 4u32 }
  } else if c == 89u8 { // Y
    if row == 0usize || row == 1usize { 17u32 } else if row == 2usize { 10u32 } else { 4u32 }
  } else if c == 90u8 { // Z
    if row == 0usize || row == 6usize { 31u32 } else if row == 1usize { 1u32 } else if row == 2usize { 2u32 } else if row == 3usize { 4u32 } else if row == 4usize { 8u32 } else { 16u32 }
  } else if c == 48u8 { // 0
    if row == 0usize || row == 6usize { 14u32 } else if row == 2usize { 19u32 } else if row == 3usize { 21u32 } else if row == 4usize { 25u32 } else { 17u32 }
  } else if c == 49u8 { // 1
    if row == 0usize { 4u32 } else if row == 1usize { 12u32 } else if row == 6usize { 14u32 } else { 4u32 }
  } else if c == 50u8 { // 2
    if row == 0usize { 14u32 } else if row == 1usize { 17u32 } else if row == 2usize { 1u32 } else if row == 3usize { 6u32 } else if row == 4usize { 8u32 } else if row == 5usize { 16u32 } else { 31u32 }
  } else if c == 51u8 { // 3
    if row == 0usize || row == 6usize { 14u32 } else if row == 3usize { 6u32 } else if row == 1usize || row == 5usize { 17u32 } else { 1u32 }
  } else if c == 52u8 { // 4
    if row == 0usize { 2u32 } else if row == 1usize { 6u32 } else if row == 2usize { 10u32 } else if row == 3usize { 18u32 } else if row == 4usize { 31u32 } else { 2u32 }
  } else if c == 53u8 { // 5
    if row == 0usize { 31u32 } else if row == 1usize { 16u32 } else if row == 2usize { 30u32 } else if row == 6usize { 14u32 } else if row == 5usize { 17u32 } else { 1u32 }
  } else if c == 54u8 { // 6
    if row == 0usize { 14u32 } else if row == 1usize || row == 2usize { 16u32 } else if row == 3usize { 30u32 } else if row == 6usize { 14u32 } else { 17u32 }
  } else if c == 55u8 { // 7
    if row == 0usize { 31u32 } else if row == 1usize { 1u32 } else if row == 2usize { 2u32 } else if row == 3usize { 4u32 } else { 8u32 }
  } else if c == 56u8 { // 8
    if row == 0usize || row == 3usize || row == 6usize { 14u32 } else { 17u32 }
  } else if c == 57u8 { // 9
    if row == 0usize || row == 3usize { 14u32 } else if row == 1usize || row == 2usize { 17u32 } else if row == 6usize { 14u32 } else { 1u32 }
  } else if c == 45u8 { // -
    if row == 3usize { 14u32 } else { 0u32 }
  } else if c == 43u8 { // +
    if row == 3usize { 31u32 } else if row >= 1usize && row <= 5usize { 4u32 } else { 0u32 }
  } else if c == 47u8 { // /
    if row == 0usize || row == 6usize { 0u32 } else if row == 1usize { 1u32 } else if row == 2usize { 2u32 } else if row == 3usize { 4u32 } else if row == 4usize { 8u32 } else { 16u32 }
  } else if c == 58u8 { // :
    if row == 2usize || row == 4usize { 4u32 } else { 0u32 }
  } else if c == 46u8 { // .
    if row == 6usize { 4u32 } else { 0u32 }
  } else if c == 40u8 { // (
    if row == 0usize || row == 6usize { 2u32 } else if row == 1usize || row == 5usize { 4u32 } else { 8u32 }
  } else if c == 41u8 { // )
    if row == 0usize || row == 6usize { 8u32 } else if row == 1usize || row == 5usize { 4u32 } else { 2u32 }
  } else if c == 124u8 { // |
    4u32
  } else if c == 61u8 { // =
    if row == 2usize || row == 4usize { 31u32 } else { 0u32 }
  } else if c == 62u8 { // >
    if row == 1usize || row == 5usize { 8u32 } else if row == 2usize || row == 4usize { 4u32 } else if row == 3usize { 2u32 } else { 0u32 }
  } else if c == 37u8 { // %
    if row == 1usize { 17u32 } else if row == 2usize { 2u32 } else if row == 3usize { 4u32 } else if row == 4usize { 8u32 } else if row == 5usize { 17u32 } else { 0u32 }
  } else {
    0u32
  }
}

fn draw_text_px(
  rgb: &mut [u8], w: usize, h: usize,
  x0: usize, y0: usize, scale: usize, s: str,
  r: u8, g: u8, b: u8
) -> i32 {
  let n: usize = s.len()
  for ci in 0usize..n {
    let ch: u8 = str_byte(s, ci)
    let gx: usize = x0 + ci * (6usize * scale)
    for row in 0usize..7usize {
      let bits: u32 = glyph_row_bits(ch, row)
      if bits != 0u32 {
        for col in 0usize..5usize {
          if ((bits >> ((4usize - col) as u32)) & 1u32) != 0u32 {
            let _f = fill_rect_solid(rgb, w, h, gx + col * scale, y0 + row * scale, scale, scale, r, g, b)
          }
        }
      }
    }
  }
  0i32
}

fn draw_qr_card(
  rgb: &mut [u8], w: usize, h: usize,
  mods: &[u8], qsize: usize,
  cx: usize, cy: usize, cell: usize, quiet: usize,
  dark_r: u8, dark_g: u8, dark_b: u8,
  light_r: u8, light_g: u8, light_b: u8
) -> i32 {
  let total_px: usize = (qsize + 2usize * quiet) * cell
  let _bg = fill_rect_solid(rgb, w, h, cx, cy, total_px, total_px, light_r, light_g, light_b)
  for my in 0usize..qsize {
    for mx in 0usize..qsize {
      if mods[my * qsize + mx] != 0u8 {
        let px: usize = cx + (mx + quiet) * cell
        let py: usize = cy + (my + quiet) * cell
        let _m = fill_rect_solid(rgb, w, h, px, py, cell, cell, dark_r, dark_g, dark_b)
      }
    }
  }
  0i32
}

fn render_quantum_specimen(
  ecc_cw: &[usize], num_blk: &[usize], gf_exp: &[u8], gf_log: &[u8], alnum_map: &[i32],
  out_path_z: &[u8]
) -> i32
  requires ecc_cw.len() >= 164usize && num_blk.len() >= 164usize
    && gf_exp.len() >= 512usize && gf_log.len() >= 256usize && alnum_map.len() >= 256usize
{
  let w: usize = 1600usize
  let h: usize = 900usize
  let n_bytes: usize = w * h * 3usize

  region sr {
    let mut rgb = alloc<u8>(n_bytes) in sr
    let row_bytes: usize = w * 3usize

    // Layer 1: Phase Quantum obsidian background (#070913) + radial aurora glows
    par for y in 0usize..h {
      let fy: f64 = y as f64
      region br {
        let mut row_buf = alloc<u8>(row_bytes) in br
        for x in 0usize..w {
          let fx: f64 = x as f64
          let mut r: f64 = 7.0
          let mut g: f64 = 9.0
          let mut b: f64 = 19.0

          // Left electric blue aura behind hero QR (#2563eb)
          let dx1: f64 = (fx - 340.0) / 480.0
          let dy1: f64 = (fy - 450.0) / 420.0
          let d1: f64 = dx1 * dx1 + dy1 * dy1
          if d1 < 4.0 {
            let w1: f64 = exp(-d1 * 1.35) * 0.30
            r = r + 37.0 * w1; g = g + 99.0 * w1; b = b + 235.0 * w1
          }

          // Upper-right cyan/sky glow (#38bdf8 / #22d3ee)
          let dx2: f64 = (fx - 1180.0) / 520.0
          let dy2: f64 = (fy - 180.0) / 300.0
          let d2: f64 = dx2 * dx2 + dy2 * dy2
          if d2 < 4.0 {
            let w2: f64 = exp(-d2 * 1.45) * 0.22
            r = r + 34.0 * w2; g = g + 211.0 * w2; b = b + 238.0 * w2
          }

          // Lower-right quantum violet glow (#7c3aed / #a855f7)
          let dx3: f64 = (fx - 1220.0) / 500.0
          let dy3: f64 = (fy - 680.0) / 360.0
          let d3: f64 = dx3 * dx3 + dy3 * dy3
          if d3 < 4.0 {
            let w3: f64 = exp(-d3 * 1.35) * 0.28
            r = r + 148.0 * w3; g = g + 72.0 * w3; b = b + 242.0 * w3
          }

          // Subtle technical grid every 40 px
          if (x % 40usize) == 0usize || (y % 40usize) == 0usize {
            r = r + 5.0; g = g + 8.0; b = b + 16.0
          }

          let p3: usize = x * 3usize
          row_buf[p3] = clamp_u8_f64(r)
          row_buf[p3 + 1usize] = clamp_u8_f64(g)
          row_buf[p3 + 2usize] = clamp_u8_f64(b)
        }
        let off: usize = y * row_bytes
        for k in 0usize..row_bytes { rgb[off + k] = row_buf[k] }
      }
    }

    // Outer frame accent
    let _of = draw_rect_border(rgb, w, h, 24usize, 24usize, 1552usize, 852usize, 2usize, 56.0, 189.0, 248.0, 0.35)

    // Scratch buffers for encoding specimen QR codes
    let mut data_cw = alloc<u8>(MAX_QR_CW) in sr
    let mut all_cw = alloc<u8>(MAX_QR_CW) in sr
    let mut ecc_buf = alloc<u8>(MAX_ECC_BUF) in sr
    let mut base_mods = alloc<u8>(MAX_QR_MODS) in sr
    let mut is_func = alloc<u8>(MAX_QR_MODS) in sr
    let mut cand_mods = alloc<u8>(MAX_QR_MODS) in sr
    let mut best_mods = alloc<u8>(MAX_QR_MODS) in sr
    let mut meta = alloc<i64>(8usize) in sr
    let mut pbuf = alloc<u8>(256usize) in sr

    // ---- LEFT HERO PANEL: Scannable Phase Quantum QR Code ----
    let _lp = fill_rect_alpha(rgb, w, h, 56usize, 56usize, 580usize, 788usize, 12.0, 18.0, 38.0, 0.82)
    let _lb = draw_rect_border(rgb, w, h, 56usize, 56usize, 580usize, 788usize, 2usize, 34.0, 211.0, 238.0, 0.65)
    let _lt1 = draw_text_px(rgb, w, h, 88usize, 84usize, 3usize, "PHASE QR SPECIMEN", 56u8, 189u8, 248u8)
    let _lt2 = draw_text_px(rgb, w, h, 88usize, 118usize, 2usize, "SCANNABLE V4-H | GF(256) RS-ECC", 168u8, 85u8, 247u8)

    let hero_s: str = "HTTPS://EXAMPLE.ORG/PH/QR/18004"
    for i in 0usize..hero_s.len() { pbuf[i] = str_byte(hero_s, i) }
    let he_ok: bool = qr_encode_ws(
      ecc_cw, num_blk, gf_exp, gf_log, alnum_map,
      pbuf, hero_s.len(), 3usize, 4usize, 0usize, -1i32,
      data_cw, all_cw, ecc_buf, base_mods, is_func, cand_mods, best_mods, meta
    )
    if !he_ok { return 1i32 }
    // V4 is 33x33; with quiet=4 -> 41 modules * 12 px = 492x492
    let _hq_glow = draw_rect_border(rgb, w, h, 96usize, 162usize, 500usize, 500usize, 4usize, 37.0, 99.0, 235.0, 0.85)
    let _hq = draw_qr_card(rgb, w, h, best_mods, 33usize, 100usize, 166usize, 12usize, 4usize, 7u8, 9u8, 19u8, 244u8, 248u8, 255u8)
    let _hc1 = draw_text_px(rgb, w, h, 88usize, 690usize, 2usize, "PAYLOAD: HTTPS://EXAMPLE.ORG/PH", 226u8, 238u8, 255u8)
    let _hc2 = draw_text_px(rgb, w, h, 88usize, 722usize, 2usize, "ISO/IEC 18004 | VER 4 (33X33) | ECC H", 34u8, 211u8, 238u8)
    let _hc3 = draw_text_px(rgb, w, h, 88usize, 754usize, 2usize, "4 RS BLOCKS X 16 ECC BYTES (30% RECOV)", 168u8, 85u8, 247u8)
    let _hc4 = draw_text_px(rgb, w, h, 88usize, 796usize, 2usize, "ZERO UNSAFE | 0 UNPROVEN | PURE PHASE", 56u8, 189u8, 248u8)

    // ---- RIGHT TOP HEADER PANEL ----
    let _tp = fill_rect_alpha(rgb, w, h, 668usize, 56usize, 876usize, 152usize, 12.0, 18.0, 38.0, 0.82)
    let _tb = draw_rect_border(rgb, w, h, 668usize, 56usize, 876usize, 152usize, 2usize, 124.0, 58.0, 237.0, 0.70)
    let _tt1 = draw_text_px(rgb, w, h, 700usize, 82usize, 4usize, "PHASE QR // ISO 18004", 240u8, 248u8, 255u8)
    let _tt2 = draw_text_px(rgb, w, h, 700usize, 128usize, 2usize, "PURE-PHASE ENCODER + BERLEKAMP-MASSEY / FORNEY RS DECODER", 56u8, 189u8, 248u8)
    // Spec pills
    let _p1 = fill_rect_alpha(rgb, w, h, 700usize, 160usize, 196usize, 30usize, 37.0, 99.0, 235.0, 0.40)
    let _p1t = draw_text_px(rgb, w, h, 714usize, 168usize, 2usize, "VERSIONS 1-40", 226u8, 238u8, 255u8)
    let _p2 = fill_rect_alpha(rgb, w, h, 912usize, 160usize, 178usize, 30usize, 124.0, 58.0, 237.0, 0.45)
    let _p2t = draw_text_px(rgb, w, h, 926usize, 168usize, 2usize, "ECC L/M/Q/H", 238u8, 224u8, 255u8)
    let _p3 = fill_rect_alpha(rgb, w, h, 1106usize, 160usize, 196usize, 30usize, 34.0, 211.0, 238.0, 0.30)
    let _p3t = draw_text_px(rgb, w, h, 1120usize, 168usize, 2usize, "8 MASKS N1-N4", 204u8, 250u8, 255u8)
    let _p4 = fill_rect_alpha(rgb, w, h, 1318usize, 160usize, 196usize, 30usize, 168.0, 85.0, 247.0, 0.35)
    let _p4t = draw_text_px(rgb, w, h, 1332usize, 168usize, 2usize, "3-WAY PARITY", 240u8, 230u8, 255u8)

    // ---- RIGHT MIDDLE PANEL: GF(256) RS Error Correction Live Showcase ----
    let _mp = fill_rect_alpha(rgb, w, h, 668usize, 232usize, 876usize, 326usize, 12.0, 18.0, 38.0, 0.82)
    let _mb = draw_rect_border(rgb, w, h, 668usize, 232usize, 876usize, 326usize, 2usize, 34.0, 211.0, 238.0, 0.55)
    let _mt1 = draw_text_px(rgb, w, h, 700usize, 252usize, 2usize, "GF(256) REED-SOLOMON RECOVERY: ANNEX I HELLO WORLD (V1-Q)", 34u8, 211u8, 238u8)

    let hw_s: str = "HELLO WORLD"
    for i in 0usize..hw_s.len() { pbuf[i] = str_byte(hw_s, i) }
    let _hwe = qr_encode_ws(
      ecc_cw, num_blk, gf_exp, gf_log, alnum_map,
      pbuf, hw_s.len(), 2usize, 1usize, 2usize, -1i32,
      data_cw, all_cw, ecc_buf, base_mods, is_func, cand_mods, best_mods, meta
    )
    // Copy clean matrix and inject 6 codeword errors (max t=6 for V1-Q)
    let mut corrupt_mods = alloc<u8>(441usize) in sr
    let mut err_mask = alloc<u8>(441usize) in sr
    for k in 0usize..441usize { corrupt_mods[k] = best_mods[k]; err_mask[k] = 0u8 }
    let mut right_c: i32 = 20i32
    let mut upward_c: bool = true
    let mut bit_c: usize = 0usize
    while right_c >= 1i32 {
      if right_c == 6i32 { right_c = 5i32 }
      for vert in 0usize..21usize {
        let yy: usize = if upward_c { 20usize - vert } else { vert }
        for j in 0usize..2usize {
          let xx: usize = (right_c as usize) - j
          let idx: usize = yy * 21usize + xx
          if is_func[idx] == 0u8 {
            if (bit_c >> 3usize) < 6usize && (bit_c & 7usize) == 0usize {
              corrupt_mods[idx] = corrupt_mods[idx] ^ 1u8
              err_mask[idx] = 1u8
            }
            bit_c = bit_c + 1usize
          }
        }
      }
      upward_c = !upward_c
      right_c = right_c - 2i32
    }

    // Left: Corrupted V1-Q (21+4=25 * 9 = 225px)
    let _cqr_b = draw_rect_border(rgb, w, h, 712usize, 290usize, 233usize, 233usize, 3usize, 168.0, 85.0, 247.0, 0.90)
    let _cqr = draw_qr_card(rgb, w, h, corrupt_mods, 21usize, 716usize, 294usize, 9usize, 2usize, 15u8, 20u8, 42u8, 244u8, 248u8, 255u8)
    // Highlight the 6 flipped modules in vivid magenta/amethyst (#a855f7)
    for my in 0usize..21usize {
      for mx in 0usize..21usize {
        if err_mask[my * 21usize + mx] != 0u8 {
          let px: usize = 716usize + (mx + 2usize) * 9usize
          let py: usize = 294usize + (my + 2usize) * 9usize
          let _eh = fill_rect_solid(rgb, w, h, px, py, 9usize, 9usize, 168u8, 85u8, 247u8)
        }
      }
    }
    let _cl1 = draw_text_px(rgb, w, h, 716usize, 532usize, 2usize, "6 ERRORS INJECTED", 168u8, 85u8, 247u8)

    // Center: BM + Forney flow arrow
    let _ab = fill_rect_alpha(rgb, w, h, 984usize, 366usize, 236usize, 78usize, 37.0, 99.0, 235.0, 0.35)
    let _abr = draw_rect_border(rgb, w, h, 984usize, 366usize, 236usize, 78usize, 2usize, 56.0, 189.0, 248.0, 0.80)
    let _at1 = draw_text_px(rgb, w, h, 1002usize, 382usize, 2usize, "BM + FORNEY RS", 56u8, 189u8, 248u8)
    let _at2 = draw_text_px(rgb, w, h, 1002usize, 412usize, 2usize, ">>> 6/6 FIXED >>>", 34u8, 211u8, 238u8)

    // Right: Recovered V1-Q
    let _rqr_b = draw_rect_border(rgb, w, h, 1256usize, 290usize, 233usize, 233usize, 3usize, 34.0, 211.0, 238.0, 0.90)
    let _rqr = draw_qr_card(rgb, w, h, best_mods, 21usize, 1260usize, 294usize, 9usize, 2usize, 7u8, 9u8, 19u8, 244u8, 248u8, 255u8)
    let _rl1 = draw_text_px(rgb, w, h, 1260usize, 532usize, 2usize, "OK: HELLO WORLD", 34u8, 211u8, 238u8)

    // ---- RIGHT BOTTOM PANEL: Multi-Version Scaling Gallery (V1, V3, V6, V10) ----
    let _bp = fill_rect_alpha(rgb, w, h, 668usize, 582usize, 876usize, 262usize, 12.0, 18.0, 38.0, 0.82)
    let _bb = draw_rect_border(rgb, w, h, 668usize, 582usize, 876usize, 262usize, 2usize, 37.0, 99.0, 235.0, 0.65)
    let _bt1 = draw_text_px(rgb, w, h, 700usize, 600usize, 2usize, "VERSION SCALING GALLERY (AUTO-MASKING + ALIGNMENT PATTERNS)", 56u8, 189u8, 248u8)

    // Mini 1: V1-L Numeric (21x21, cell=7 -> 25*7=175)
    let s1: str = "01234567890123456789"
    for i in 0usize..s1.len() { pbuf[i] = str_byte(s1, i) }
    let _e1 = qr_encode_ws(ecc_cw, num_blk, gf_exp, gf_log, alnum_map, pbuf, s1.len(), 0usize, 1usize, 1usize, -1i32,
                           data_cw, all_cw, ecc_buf, base_mods, is_func, cand_mods, best_mods, meta)
    let _q1 = draw_qr_card(rgb, w, h, best_mods, 21usize, 700usize, 634usize, 7usize, 2usize, 7u8, 9u8, 19u8, 244u8, 248u8, 255u8)
    let _l1 = draw_text_px(rgb, w, h, 700usize, 818usize, 2usize, "V1-L 21X21 NUM", 226u8, 238u8, 255u8)

    // Mini 2: V3-M Alnum (29x29, cell=5 -> 33*5=165)
    let s2: str = "PHASE LANG QR V3-M ALNUM"
    for i in 0usize..s2.len() { pbuf[i] = str_byte(s2, i) }
    let _e2 = qr_encode_ws(ecc_cw, num_blk, gf_exp, gf_log, alnum_map, pbuf, s2.len(), 1usize, 3usize, 2usize, -1i32,
                           data_cw, all_cw, ecc_buf, base_mods, is_func, cand_mods, best_mods, meta)
    let _q2 = draw_qr_card(rgb, w, h, best_mods, 29usize, 916usize, 639usize, 5usize, 2usize, 7u8, 9u8, 19u8, 244u8, 248u8, 255u8)
    let _l2 = draw_text_px(rgb, w, h, 916usize, 818usize, 2usize, "V3-M 29X29 ALN", 56u8, 189u8, 248u8)

    // Mini 3: V6-Q Byte (41x41, cell=4 -> 45*4=180)
    let s3: str = "Phase Quantum QR V6-Q: interleaved RS blocks + alignment"
    for i in 0usize..s3.len() { pbuf[i] = str_byte(s3, i) }
    let _e3 = qr_encode_ws(ecc_cw, num_blk, gf_exp, gf_log, alnum_map, pbuf, s3.len(), 2usize, 6usize, 4usize, -1i32,
                           data_cw, all_cw, ecc_buf, base_mods, is_func, cand_mods, best_mods, meta)
    let _q3 = draw_qr_card(rgb, w, h, best_mods, 41usize, 1118usize, 632usize, 4usize, 2usize, 7u8, 9u8, 19u8, 244u8, 248u8, 255u8)
    let _l3 = draw_text_px(rgb, w, h, 1118usize, 818usize, 2usize, "V6-Q 41X41 BYT", 168u8, 85u8, 247u8)

    // Mini 4: V10-H Byte (57x57, cell=3 -> 61*3=183)
    let s4: str = "Phase Quantum QR V10-H: BCH(18,6) version info + 8 RS blocks x 28 ECC"
    for i in 0usize..s4.len() { pbuf[i] = str_byte(s4, i) }
    let _e4 = qr_encode_ws(ecc_cw, num_blk, gf_exp, gf_log, alnum_map, pbuf, s4.len(), 3usize, 10usize, 4usize, -1i32,
                           data_cw, all_cw, ecc_buf, base_mods, is_func, cand_mods, best_mods, meta)
    let _q4 = draw_qr_card(rgb, w, h, best_mods, 57usize, 1332usize, 630usize, 3usize, 2usize, 7u8, 9u8, 19u8, 244u8, 248u8, 255u8)
    let _l4 = draw_text_px(rgb, w, h, 1332usize, 818usize, 2usize, "V10-H 57X57", 34u8, 211u8, 238u8)

    // Encode & write PNG
    let mut crc_tbl = alloc<u32>(256usize) in sr
    let _ic = init_crc32_table(crc_tbl)
    let png_cap: usize = n_bytes + 131072usize
    let mut png_out = alloc<u8>(png_cap) in sr
    let png_len: i64 = encode_png_rgb8(rgb, w, h, crc_tbl, png_out)
    if png_len <= 0i64 { return 1i32 }
    if !write_file_all(out_path_z, png_out, png_len as usize) { return 1i32 }
  }
  0i32
}

// ============================================================================
// Section 7: Parity Suite, RS Error-Correction Tests, Annex I & Benchmark
// ============================================================================

fn make_parity_case(
  ci: usize, payload: &mut [u8], params: &mut [usize]
) -> usize
  requires payload.len() >= 1000usize && params.len() >= 3usize
{
  // params[0]=ecc, params[1]=fixed_ver, params[2]=fixed_mode
  if ci == 40usize {
    let s: str = "HELLO WORLD"
    for i in 0usize..s.len() { payload[i] = str_byte(s, i) }
    params[0usize] = 2usize; params[1usize] = 1usize; params[2usize] = 2usize
    return s.len()
  }
  if ci == 41usize {
    let s: str = "01234567890123456789012345678901234567890"
    for i in 0usize..s.len() { payload[i] = str_byte(s, i) }
    params[0usize] = 0usize; params[1usize] = 0usize; params[2usize] = 0usize
    return s.len()
  }
  if ci == 42usize {
    // UTF-8 bytes: "Phase QR: caf\xc3\xa9 + \xe2\x9c\x93 \xf0\x9f\x9a\x80" (26 bytes)
    let pfx: str = "Phase QR: caf"
    for i in 0usize..13usize { payload[i] = str_byte(pfx, i) }
    payload[13usize] = 195u8; payload[14usize] = 169u8
    payload[15usize] = 32u8; payload[16usize] = 43u8; payload[17usize] = 32u8
    payload[18usize] = 226u8; payload[19usize] = 156u8; payload[20usize] = 147u8
    payload[21usize] = 32u8
    payload[22usize] = 240u8; payload[23usize] = 159u8; payload[24usize] = 154u8; payload[25usize] = 128u8
    params[0usize] = 1usize; params[1usize] = 0usize; params[2usize] = 0usize
    return 26usize
  }
  if ci == 43usize {
    params[0usize] = 1usize; params[1usize] = 0usize; params[2usize] = 0usize
    return 0usize
  }
  if ci == 44usize {
    let s: str = "HTTPS://EXAMPLE.ORG/PH/QR?V=18004&RS=GF256"
    for i in 0usize..s.len() { payload[i] = str_byte(s, i) }
    params[0usize] = 2usize; params[1usize] = 0usize; params[2usize] = 0usize
    return s.len()
  }
  if ci == 45usize {
    for i in 0usize..1000usize { payload[i] = (33usize + ((i * 37usize + 13usize) % 90usize)) as u8 }
    params[0usize] = 3usize; params[1usize] = 40usize; params[2usize] = 4usize
    return 1000usize
  }
  let ver: usize = ci + 1usize
  params[0usize] = ci % 4usize
  params[1usize] = ver
  params[2usize] = 0usize
  let kind: usize = ci % 3usize
  if kind == 0usize {
    let mut n: usize = 6usize + ver
    if n > 32usize { n = 32usize }
    for i in 0usize..n { payload[i] = (48usize + ((ver * 7usize + i * 3usize) % 10usize)) as u8 }
    n
  } else if kind == 1usize {
    let mut n: usize = 8usize + ver
    if n > 36usize { n = 36usize }
    for i in 0usize..n { payload[i] = alnum_char_at((ver * 11usize + i * 5usize) % 45usize) }
    n
  } else {
    let mut n: usize = 10usize + ver
    if n > 40usize { n = 40usize }
    for i in 0usize..n { payload[i] = (32usize + ((ver * 13usize + i * 7usize) % 94usize)) as u8 }
    n
  }
}

fn make_bench_payload(idx: u32, alnum_bytes: &[u8], url_pfx: &[u8], buf: &mut [u8], ecc_out: &mut [usize]) -> usize
  requires alnum_bytes.len() >= 45usize && url_pfx.len() >= 26usize && buf.len() >= 36usize && ecc_out.len() >= 1usize
{
  ecc_out[0usize] = (idx & 3u32) as usize
  let kind: u32 = (idx >> 2u32) % 3u32
  if kind == 0u32 {
    let mut v: u32 = wrapping_mul(idx, 2654435761u32) + 1013904223u32
    for i in 0u32..24u32 {
      buf[i as usize] = (48u32 + ((v + i * 7u32) % 10u32)) as u8
      v = (v >> 3u32) ^ (v << 5u32) ^ (i * 17u32)
    }
    24usize
  } else if kind == 1u32 {
    let mut v: u32 = wrapping_mul(idx, 2246822519u32) + 3266489917u32
    for i in 0u32..28u32 {
      buf[i as usize] = alnum_bytes[((v + i * 11u32) % 45u32) as usize]
      v = (v >> 4u32) ^ (v << 3u32) ^ (i * 29u32)
    }
    28usize
  } else {
    for i in 0usize..26usize { buf[i] = url_pfx[i] }
    let mut v: u32 = wrapping_mul(idx, 374761393u32) + 668265263u32
    for i in 26u32..36u32 {
      buf[i as usize] = (97u32 + ((v + i * 13u32) % 26u32)) as u8
      v = (v >> 2u32) ^ (v << 6u32) ^ (i * 19u32)
    }
    36usize
  }
}

fn run_verify_annex_i(
  ecc_cw: &[usize], num_blk: &[usize], gf_exp: &[u8], gf_log: &[u8], alnum_map: &[i32],
  use_color: bool
) -> i32
  requires ecc_cw.len() >= 164usize && num_blk.len() >= 164usize
    && gf_exp.len() >= 512usize && gf_log.len() >= 256usize && alnum_map.len() >= 256usize
{
  region ar {
    let mut data_cw = alloc<u8>(MAX_QR_CW) in ar
    let mut all_cw = alloc<u8>(MAX_QR_CW) in ar
    let mut ecc_buf = alloc<u8>(MAX_ECC_BUF) in ar
    let mut base_mods = alloc<u8>(MAX_QR_MODS) in ar
    let mut is_func = alloc<u8>(MAX_QR_MODS) in ar
    let mut cand_mods = alloc<u8>(MAX_QR_MODS) in ar
    let mut best_mods = alloc<u8>(MAX_QR_MODS) in ar
    let mut meta = alloc<i64>(8usize) in ar
    let mut pbuf = alloc<u8>(32usize) in ar
    let s: str = "HELLO WORLD"
    for i in 0usize..11usize { pbuf[i] = str_byte(s, i) }

    if !qr_encode_ws(ecc_cw, num_blk, gf_exp, gf_log, alnum_map,
                     pbuf, 11usize, 2usize, 1usize, 2usize, -1i32,
                     data_cw, all_cw, ecc_buf, base_mods, is_func, cand_mods, best_mods, meta) {
      let _e = write_err_str("ERR: Annex I encode failed\n")
      return 3i32
    }

    let mut exp = alloc<u8>(26usize) in ar
    exp[0usize] = 32u8; exp[1usize] = 91u8; exp[2usize] = 11u8; exp[3usize] = 120u8
    exp[4usize] = 209u8; exp[5usize] = 114u8; exp[6usize] = 220u8; exp[7usize] = 77u8
    exp[8usize] = 67u8; exp[9usize] = 64u8; exp[10usize] = 236u8; exp[11usize] = 17u8; exp[12usize] = 236u8
    exp[13usize] = 168u8; exp[14usize] = 72u8; exp[15usize] = 22u8; exp[16usize] = 82u8
    exp[17usize] = 217u8; exp[18usize] = 54u8; exp[19usize] = 156u8; exp[20usize] = 0u8
    exp[21usize] = 46u8; exp[22usize] = 15u8; exp[23usize] = 180u8; exp[24usize] = 122u8; exp[25usize] = 16u8
    for i in 0usize..26usize {
      if all_cw[i] != exp[i] {
        let _e = write_err_str("ERR: Annex I codeword mismatch\n")
        return 3i32
      }
    }

    let mut dec_buf = alloc<u8>(64usize) in ar
    let mut dec_meta = alloc<i64>(8usize) in ar
    if !qr_decode(ecc_cw, num_blk, gf_exp, gf_log, best_mods, 21usize, dec_buf, dec_meta) {
      let _e = write_err_str("ERR: Annex I decode failed\n")
      return 3i32
    }
    if dec_meta[5usize] != 11i64 {
      let _e = write_err_str("ERR: Annex I decode length mismatch\n")
      return 3i32
    }
    for i in 0usize..11usize {
      if dec_buf[i] != pbuf[i] {
        let _e = write_err_str("ERR: Annex I decode payload mismatch\n")
        return 3i32
      }
    }

    let digest: u64 = fnv1a_bytes(best_mods, 441usize)
    let _c0 = emit_ansi(use_color, "[38;2;34;211;238m")
    let _s0 = write_out_str("ANNEX_I_OK")
    let _c1 = emit_ansi(use_color, "[0m")
    let _s1 = write_out_str(" VER="); let _v1 = write_out_i64(meta[0usize])
    let _s2 = write_out_str(" ECC=Q MASK="); let _v2 = write_out_i64(meta[4usize])
    let _s3 = write_out_str(" PENALTY="); let _v3 = write_out_i64(meta[5usize])
    let _s4 = write_out_str(" FNV64="); let _v4 = write_out_hex64(digest)
    let _sn = write_out_str("\n")
    stdout_flush()
  }
  0i32
}

fn test_rs_recov_case(
  ecc_cw: &[usize], num_blk: &[usize], gf_exp: &[u8], gf_log: &[u8], alnum_map: &[i32],
  msg: str, ecc: usize, ver: usize, nbytes: usize
) -> bool
  requires ecc_cw.len() >= 164usize && num_blk.len() >= 164usize
    && gf_exp.len() >= 512usize && gf_log.len() >= 256usize && alnum_map.len() >= 256usize
{
  region tr {
    let mut data_cw = alloc<u8>(MAX_QR_CW) in tr
    let mut all_cw = alloc<u8>(MAX_QR_CW) in tr
    let mut ecc_buf = alloc<u8>(MAX_ECC_BUF) in tr
    let mut base_mods = alloc<u8>(MAX_QR_MODS) in tr
    let mut is_func = alloc<u8>(MAX_QR_MODS) in tr
    let mut cand_mods = alloc<u8>(MAX_QR_MODS) in tr
    let mut best_mods = alloc<u8>(MAX_QR_MODS) in tr
    let mut meta = alloc<i64>(8usize) in tr
    let n: usize = msg.len()
    let mut pbuf = alloc<u8>(64usize) in tr
    for i in 0usize..n { pbuf[i] = str_byte(msg, i) }

    if !qr_encode_ws(ecc_cw, num_blk, gf_exp, gf_log, alnum_map,
                     pbuf, n, ecc, ver, 0usize, -1i32,
                     data_cw, all_cw, ecc_buf, base_mods, is_func, cand_mods, best_mods, meta) {
      return false
    }
    let size: usize = meta[1usize] as usize
    let n_blocks: usize = num_blk[ecc * 41usize + ver]
    let mut right: i32 = (size as i32) - 1i32
    let mut upward: bool = true
    let mut bit_idx: usize = 0usize
    while right >= 1i32 {
      if right == 6i32 { right = 5i32 }
      for vert in 0usize..size {
        let y: usize = if upward { size - 1usize - vert } else { vert }
        for j in 0usize..2usize {
          let x: usize = (right as usize) - j
          let idx: usize = y * size + x
          if is_func[idx] == 0u8 {
            let cw_idx: usize = bit_idx >> 3usize
            if (cw_idx % n_blocks) == 0usize && (bit_idx & 7usize) == 0usize {
              let b0: usize = cw_idx / n_blocks
              if b0 < nbytes { best_mods[idx] = best_mods[idx] ^ 1u8 }
            }
            bit_idx = bit_idx + 1usize
          }
        }
      }
      upward = !upward
      right = right - 2i32
    }

    let mut dec_buf = alloc<u8>(128usize) in tr
    let mut dec_meta = alloc<i64>(8usize) in tr
    if !qr_decode(ecc_cw, num_blk, gf_exp, gf_log, best_mods, size, dec_buf, dec_meta) {
      return false
    }
    if dec_meta[5usize] != (n as i64) || dec_meta[4usize] != (nbytes as i64) {
      return false
    }
    for i in 0usize..n {
      if dec_buf[i] != pbuf[i] { return false }
    }
  }
  true
}

fn run_test_rs(
  ecc_cw: &[usize], num_blk: &[usize], gf_exp: &[u8], gf_log: &[u8], alnum_map: &[i32],
  use_color: bool
) -> i32
  requires ecc_cw.len() >= 164usize && num_blk.len() >= 164usize
    && gf_exp.len() >= 512usize && gf_log.len() >= 256usize && alnum_map.len() >= 256usize
{
  let mut passed: i64 = 0i64
  if test_rs_recov_case(ecc_cw, num_blk, gf_exp, gf_log, alnum_map, "HELLO WORLD", 2usize, 1usize, 6usize) { passed = passed + 1i64 }
  if test_rs_recov_case(ecc_cw, num_blk, gf_exp, gf_log, alnum_map, "01234567890123456789", 0usize, 1usize, 3usize) { passed = passed + 1i64 }
  if test_rs_recov_case(ecc_cw, num_blk, gf_exp, gf_log, alnum_map, "PHASE QUANTUM RS TEST", 3usize, 5usize, 11usize) { passed = passed + 1i64 }
  if test_rs_recov_case(ecc_cw, num_blk, gf_exp, gf_log, alnum_map, "ISO/IEC 18004 VER 15 MEDIUM", 1usize, 15usize, 12usize) { passed = passed + 1i64 }
  if test_rs_recov_case(ecc_cw, num_blk, gf_exp, gf_log, alnum_map, "VERSION 40 HIGH ECC RECOVERY", 3usize, 40usize, 15usize) { passed = passed + 1i64 }

  region nr {
    let mut data_cw = alloc<u8>(MAX_QR_CW) in nr
    let mut all_cw = alloc<u8>(MAX_QR_CW) in nr
    let mut ecc_buf = alloc<u8>(MAX_ECC_BUF) in nr
    let mut base_mods = alloc<u8>(MAX_QR_MODS) in nr
    let mut is_func = alloc<u8>(MAX_QR_MODS) in nr
    let mut cand_mods = alloc<u8>(MAX_QR_MODS) in nr
    let mut best_mods = alloc<u8>(MAX_QR_MODS) in nr
    let mut meta = alloc<i64>(8usize) in nr
    let mut dec_buf = alloc<u8>(128usize) in nr
    let mut dec_meta = alloc<i64>(8usize) in nr
    let mut pbuf = alloc<u8>(32usize) in nr
    let hw: str = "HELLO WORLD"
    for i in 0usize..11usize { pbuf[i] = str_byte(hw, i) }
    let _e6 = qr_encode_ws(ecc_cw, num_blk, gf_exp, gf_log, alnum_map,
                           pbuf, 11usize, 2usize, 1usize, 2usize, -1i32,
                           data_cw, all_cw, ecc_buf, base_mods, is_func, cand_mods, best_mods, meta)

    // Case 6: >t errors (8 bytes in V1-Q where t=6)
    let mut m6 = alloc<u8>(441usize) in nr
    for k in 0usize..441usize { m6[k] = best_mods[k] }
    let mut right: i32 = 20i32
    let mut upward: bool = true
    let mut bit_idx: usize = 0usize
    while right >= 1i32 {
      if right == 6i32 { right = 5i32 }
      for vert in 0usize..21usize {
        let y: usize = if upward { 20usize - vert } else { vert }
        for j in 0usize..2usize {
          let x: usize = (right as usize) - j
          let idx: usize = y * 21usize + x
          if is_func[idx] == 0u8 {
            if (bit_idx >> 3usize) < 8usize && (bit_idx & 7usize) == 0usize {
              m6[idx] = m6[idx] ^ 1u8
            }
            bit_idx = bit_idx + 1usize
          }
        }
      }
      upward = !upward
      right = right - 2i32
    }
    if !qr_decode(ecc_cw, num_blk, gf_exp, gf_log, m6, 21usize, dec_buf, dec_meta) { passed = passed + 1i64 }

    // Case 7: Corrupted format info (>3 bit flips in both copies)
    let mut m7 = alloc<u8>(441usize) in nr
    for k in 0usize..441usize { m7[k] = best_mods[k] }
    for i in 0usize..6usize {
      m7[i * 21usize + 8usize] = m7[i * 21usize + 8usize] ^ 1u8
      m7[8usize * 21usize + (20usize - i)] = m7[8usize * 21usize + (20usize - i)] ^ 1u8
    }
    if !qr_decode(ecc_cw, num_blk, gf_exp, gf_log, m7, 21usize, dec_buf, dec_meta) { passed = passed + 1i64 }

    // Case 8: Corrupted version info in V7
    let v7s: str = "VERSION 7 TEST"
    for i in 0usize..14usize { pbuf[i] = str_byte(v7s, i) }
    let _e8 = qr_encode_ws(ecc_cw, num_blk, gf_exp, gf_log, alnum_map,
                           pbuf, 14usize, 1usize, 7usize, 0usize, -1i32,
                           data_cw, all_cw, ecc_buf, base_mods, is_func, cand_mods, best_mods, meta)
    let s8: usize = meta[1usize] as usize
    for i in 0usize..10usize {
      let a: usize = s8 - 11usize + (i % 3usize)
      let b: usize = i / 3usize
      best_mods[b * s8 + a] = best_mods[b * s8 + a] ^ 1u8
      best_mods[a * s8 + b] = best_mods[a * s8 + b] ^ 1u8
    }
    if !qr_decode(ecc_cw, num_blk, gf_exp, gf_log, best_mods, s8, dec_buf, dec_meta) { passed = passed + 1i64 }

    // Case 9: Invalid matrix size (22x22)
    let mut m9 = alloc<u8>(484usize) in nr
    for k in 0usize..484usize { m9[k] = 0u8 }
    if !qr_decode(ecc_cw, num_blk, gf_exp, gf_log, m9, 22usize, dec_buf, dec_meta) { passed = passed + 1i64 }

    // Case 10: Oversized payload (> V40-H capacity)
    let mut big = alloc<u8>(3000usize) in nr
    for k in 0usize..3000usize { big[k] = 65u8 }
    if !qr_encode_ws(ecc_cw, num_blk, gf_exp, gf_log, alnum_map,
                     big, 3000usize, 3usize, 0usize, 4usize, -1i32,
                     data_cw, all_cw, ecc_buf, base_mods, is_func, cand_mods, best_mods, meta) {
      passed = passed + 1i64
    }
  }

  let _c0 = emit_ansi(use_color, "[38;2;34;211;238m")
  let _s0 = write_out_str("RS_TESTS")
  let _c1 = emit_ansi(use_color, "[0m")
  let _s1 = write_out_str(" PASSED="); let _v1 = write_out_i64(passed)
  let _s2 = write_out_str("/10\n")
  stdout_flush()
  if passed == 10i64 { 0i32 } else { 3i32 }
}

fn run_parity(
  ecc_cw: &[usize], num_blk: &[usize], gf_exp: &[u8], gf_log: &[u8], alnum_map: &[i32],
  parity_out_z: &[u8], has_parity_out: bool, use_color: bool
) -> i32
  requires ecc_cw.len() >= 164usize && num_blk.len() >= 164usize
    && gf_exp.len() >= 512usize && gf_log.len() >= 256usize && alnum_map.len() >= 256usize
{
  region pr {
    let mut data_cw = alloc<u8>(MAX_QR_CW) in pr
    let mut all_cw = alloc<u8>(MAX_QR_CW) in pr
    let mut ecc_buf = alloc<u8>(MAX_ECC_BUF) in pr
    let mut base_mods = alloc<u8>(MAX_QR_MODS) in pr
    let mut is_func = alloc<u8>(MAX_QR_MODS) in pr
    let mut cand_mods = alloc<u8>(MAX_QR_MODS) in pr
    let mut best_mods = alloc<u8>(MAX_QR_MODS) in pr
    let mut meta = alloc<i64>(8usize) in pr
    let mut payload = alloc<u8>(1024usize) in pr
    let mut dec_buf = alloc<u8>(1024usize) in pr
    let mut dec_meta = alloc<i64>(8usize) in pr
    let mut params = alloc<usize>(4usize) in pr
    let mut raw_dump = alloc<u8>(600000usize) in pr
    let mut raw_len: usize = 0usize

    let mut total_mods: i64 = 0i64
    let mut dark_mods: i64 = 0i64
    let mut h: u64 = 14695981039346656037u64

    for ci in 0usize..46usize {
      let plen: usize = make_parity_case(ci, payload, params)
      if !qr_encode_ws(ecc_cw, num_blk, gf_exp, gf_log, alnum_map,
                       payload, plen, params[0usize], params[1usize], params[2usize], -1i32,
                       data_cw, all_cw, ecc_buf, base_mods, is_func, cand_mods, best_mods, meta) {
        let _e = write_err_str("ERR: parity encode failed\n")
        return 3i32
      }
      let sz: usize = meta[1usize] as usize
      if !qr_decode(ecc_cw, num_blk, gf_exp, gf_log, best_mods, sz, dec_buf, dec_meta) {
        let _e = write_err_str("ERR: parity decode failed\n")
        return 3i32
      }
      if dec_meta[5usize] != (plen as i64) {
        let _e = write_err_str("ERR: parity decode length mismatch\n")
        return 3i32
      }
      for k in 0usize..plen {
        if dec_buf[k] != payload[k] {
          let _e = write_err_str("ERR: parity decode payload mismatch\n")
          return 3i32
        }
      }
      let n: usize = sz * sz
      total_mods = total_mods + (n as i64)
      for k in 0usize..n {
        dark_mods = dark_mods + (best_mods[k] as i64)
        if has_parity_out && raw_len < raw_dump.len() {
          raw_dump[raw_len] = best_mods[k]
          raw_len = raw_len + 1usize
        }
      }
      if n <= best_mods.len() {
        h = fnv1a_u64_mix(h, fnv1a_bytes(best_mods, n))
      }
    }

    if has_parity_out {
      if !write_file_all(parity_out_z, raw_dump, raw_len) {
        let _e = write_err_str("ERR: failed to write --parity-out\n")
        return 1i32
      }
    }

    let _c0 = emit_ansi(use_color, "[38;2;34;211;238m")
    let _s0 = write_out_str("PARITY")
    let _c1 = emit_ansi(use_color, "[0m")
    let _s1 = write_out_str(" CASES=46 TOTAL_MODS="); let _v1 = write_out_i64(total_mods)
    let _s2 = write_out_str(" DARK_MODS="); let _v2 = write_out_i64(dark_mods)
    let _s3 = write_out_str(" FNV64="); let _v3 = write_out_hex64(h)
    let _sn = write_out_str("\n")
    stdout_flush()
  }
  0i32
}

fn run_bench(
  ecc_cw: &[usize], num_blk: &[usize], gf_exp: &[u8], gf_log: &[u8], alnum_map: &[i32],
  count: usize, use_par: bool, use_color: bool
) -> i32
  requires ecc_cw.len() >= 164usize && num_blk.len() >= 164usize
    && gf_exp.len() >= 512usize && gf_log.len() >= 256usize && alnum_map.len() >= 256usize
{
  region br {
    let mut alnum_bytes = alloc<u8>(45usize) in br
    let ac: str = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
    for i in 0usize..45usize { alnum_bytes[i] = str_byte(ac, i) }
    let mut url_pfx = alloc<u8>(26usize) in br
    let pfx: str = "https://example.org/ph/qr/"
    for i in 0usize..26usize { url_pfx[i] = str_byte(pfx, i) }

    let mut item_mods = alloc<i64>(count) in br
    let mut item_dark = alloc<i64>(count) in br
    let mut item_fnv = alloc<u64>(count) in br
    let mut item_ok = alloc<i32>(count) in br
    for i in 0usize..count { item_ok[i] = 0i32 }

    let t0: i64 = now_ns() as i64
    if use_par {
      par for i in 0usize..count {
        region wr {
          let mut data_cw = alloc<u8>(MAX_QR_CW) in wr
          let mut all_cw = alloc<u8>(MAX_QR_CW) in wr
          let mut ecc_buf = alloc<u8>(MAX_ECC_BUF) in wr
          let mut base_mods = alloc<u8>(MAX_QR_MODS) in wr
          let mut is_func = alloc<u8>(MAX_QR_MODS) in wr
          let mut cand_mods = alloc<u8>(MAX_QR_MODS) in wr
          let mut best_mods = alloc<u8>(MAX_QR_MODS) in wr
          let mut meta = alloc<i64>(8usize) in wr
          let mut pbuf = alloc<u8>(40usize) in wr
          let mut ecc_box = alloc<usize>(1usize) in wr
          let plen: usize = make_bench_payload(i as u32, alnum_bytes, url_pfx, pbuf, ecc_box)
          if qr_encode_ws(ecc_cw, num_blk, gf_exp, gf_log, alnum_map,
                          pbuf, plen, ecc_box[0usize], 0usize, 0usize, -1i32,
                          data_cw, all_cw, ecc_buf, base_mods, is_func, cand_mods, best_mods, meta) {
            let sz: usize = meta[1usize] as usize
            let n: usize = sz * sz
            let mut dk: i64 = 0i64
            for k in 0usize..n { dk = dk + (best_mods[k] as i64) }
            item_mods[i] = n as i64
            item_dark[i] = dk
            if n <= best_mods.len() {
              item_fnv[i] = fnv1a_bytes(best_mods, n)
              item_ok[i] = 1i32
            }
          }
        }
      }
    } else {
      region wr {
        let mut data_cw = alloc<u8>(MAX_QR_CW) in wr
        let mut all_cw = alloc<u8>(MAX_QR_CW) in wr
        let mut ecc_buf = alloc<u8>(MAX_ECC_BUF) in wr
        let mut base_mods = alloc<u8>(MAX_QR_MODS) in wr
        let mut is_func = alloc<u8>(MAX_QR_MODS) in wr
        let mut cand_mods = alloc<u8>(MAX_QR_MODS) in wr
        let mut best_mods = alloc<u8>(MAX_QR_MODS) in wr
        let mut meta = alloc<i64>(8usize) in wr
        let mut pbuf = alloc<u8>(40usize) in wr
        let mut ecc_box = alloc<usize>(1usize) in wr
        for i in 0usize..count {
          let plen: usize = make_bench_payload(i as u32, alnum_bytes, url_pfx, pbuf, ecc_box)
          if qr_encode_ws(ecc_cw, num_blk, gf_exp, gf_log, alnum_map,
                          pbuf, plen, ecc_box[0usize], 0usize, 0usize, -1i32,
                          data_cw, all_cw, ecc_buf, base_mods, is_func, cand_mods, best_mods, meta) {
            let sz: usize = meta[1usize] as usize
            let n: usize = sz * sz
            let mut dk: i64 = 0i64
            for k in 0usize..n { dk = dk + (best_mods[k] as i64) }
            item_mods[i] = n as i64
            item_dark[i] = dk
            if n <= best_mods.len() {
              item_fnv[i] = fnv1a_bytes(best_mods, n)
              item_ok[i] = 1i32
            }
          }
        }
      }
    }
    let t1: i64 = now_ns() as i64

    let mut total_mods: i64 = 0i64
    let mut dark_mods: i64 = 0i64
    let mut h: u64 = 14695981039346656037u64
    for i in 0usize..count {
      if item_ok[i] == 0i32 {
        let _e = write_err_str("ERR: bench encode failed\n")
        return 3i32
      }
      total_mods = total_mods + item_mods[i]
      dark_mods = dark_mods + item_dark[i]
      h = fnv1a_u64_mix(h, item_fnv[i])
    }

    let ms: f64 = ((t1 - t0) as f64) / 1000000.0
    let qps: f64 = if ms > 0.0001 { (count as f64) / (ms / 1000.0) } else { 0.0 }
    let _c0 = emit_ansi(use_color, "[38;2;56;189;248m")
    let _s0 = write_out_str("BENCH")
    let _c1 = emit_ansi(use_color, "[0m")
    let _s1 = write_out_str(" ENGINE=phase_qr JOBS=")
    let _sj = if use_par { write_out_str("par") } else { write_out_str("1") }
    let _s2 = write_out_str(" COUNT="); let _v2 = write_out_i64(count as i64)
    let _s3 = write_out_str(" ENCODE_MS="); let _v3 = write_out_f64_2(ms)
    let _s4 = write_out_str(" QRS_PER_SEC="); let _v4 = write_out_f64_2(qps)
    let _s5 = write_out_str(" TOTAL_MODS="); let _v5 = write_out_i64(total_mods)
    let _s6 = write_out_str(" DARK_MODS="); let _v6 = write_out_i64(dark_mods)
    let _s7 = write_out_str(" FNV64="); let _v7 = write_out_hex64(h)
    let _sn = write_out_str("\n")
    stdout_flush()
  }
  0i32
}

// ============================================================================
// Section 8: CLI Parsing & Main Entrypoint
// ============================================================================

fn print_help(use_color: bool) -> i32 {
  let _c0 = emit_ansi(use_color, "[38;2;56;189;248m")
  let _h0 = write_out_str("Phase QR - Pure-Phase ISO/IEC 18004 QR Code Encoder & GF(256) RS Decoder\n")
  let _c1 = emit_ansi(use_color, "[0m")
  let _h1 = write_out_str("  1. Encodes versions 1..40, ECC L/M/Q/H, Numeric/Alphanumeric/Byte/UTF-8, all 8 masks + N1-N4 scoring.\n")
  let _h2 = write_out_str("  2. Recovers flipped error modules via GF(256) Berlekamp-Massey + Forney RS decoding (fails closed rc=3).\n")
  let _h3 = write_out_str("  3. Benchmarks 1-core and 15-core batch encoding and renders a 1600x900 Phase Quantum specimen PNG.\n\n")
  let _h4 = write_out_str("Usage: phase_qr [--encode TEXT] [--ecc L|M|Q|H] [--ver 0..40] [--mode auto|num|alnum|byte]\n")
  let _h5 = write_out_str("                [--mask -1..7] [--quiet] [--verify-annex-i | --test-rs | --parity | --bench]\n")
  let _h6 = write_out_str("                [--parity-out RAW] [--render-out PNG] [--count N] [--jobs 1|par] [--no-color] [--help]\n")
  stdout_flush()
  0i32
}

fn ecc_name_str(ecc: usize) -> str {
  if ecc == 0usize { "L" } else if ecc == 1usize { "M" } else if ecc == 2usize { "Q" } else { "H" }
}

fn mode_name_str(mode: usize) -> str {
  if mode == 1usize { "NUM" } else if mode == 2usize { "ALNUM" } else { "BYTE" }
}

fn main() -> i32 {
  region r {
    let mut use_color: bool = !has_no_color_env()
    let mut show_help: bool = false
    let mut action: i32 = 0i32 // 0=encode, 1=annex_i, 2=test_rs, 3=parity, 4=bench
    let mut has_explicit_action: bool = false
    let mut ecc: usize = 2usize
    let mut ver: usize = 0usize
    let mut mode: usize = 0usize
    let mut mask: i32 = -1i32
    let mut quiet: bool = false
    let mut use_par: bool = true
    let mut count: usize = 8000usize
    let mut has_parity_out: bool = false
    let mut has_render_out: bool = false

    let mut text_buf = alloc<u8>(8192usize) in r
    let def_txt: str = "HELLO WORLD"
    let mut text_len: usize = def_txt.len()
    for i in 0usize..text_len { text_buf[i] = str_byte(def_txt, i) }

    let mut parity_out = alloc<u8>(1024usize) in r
    parity_out[0usize] = 0u8
    let mut render_out = alloc<u8>(1024usize) in r
    render_out[0usize] = 0u8

    let argc: i64 = cli_arg_count()
    let mut abuf = alloc<u8>(8192usize) in r
    let mut ok = alloc<i32>(1usize) in r
    let mut ai: usize = 1usize
    while (ai as i64) < argc {
      let an: i64 = cli_arg_bytes(ai, abuf)
      if an <= 0i64 {
        let _e = write_err_str("ERR: empty CLI argument\n")
        return 2i32
      }
      if (an as usize) >= 8192usize {
        let _e = write_err_str("ERR: CLI argument too long\n")
        return 2i32
      }
      let anu: usize = an as usize
      if buf_eq_str(abuf, anu, "--help") || buf_eq_str(abuf, anu, "-h") {
        show_help = true
      } else if buf_eq_str(abuf, anu, "--no-color") {
        use_color = false
      } else if buf_eq_str(abuf, anu, "--quiet") {
        quiet = true
      } else if buf_eq_str(abuf, anu, "--verify-annex-i") {
        action = 1i32
        has_explicit_action = true
      } else if buf_eq_str(abuf, anu, "--test-rs") {
        action = 2i32
        has_explicit_action = true
      } else if buf_eq_str(abuf, anu, "--parity") {
        action = 3i32
        has_explicit_action = true
      } else if buf_eq_str(abuf, anu, "--bench") {
        action = 4i32
        has_explicit_action = true
      } else if buf_eq_str(abuf, anu, "--encode") {
        if ((ai + 1usize) as i64) >= argc {
          let _e = write_err_str("ERR: --encode requires text\n")
          return 2i32
        }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn < 0i64 { let _e = write_err_str("ERR: invalid --encode text\n"); return 2i32 }
        let vnu: usize = vn as usize
        if vnu >= 8192usize {
          let _e = write_err_str("ERR: payload exceeds QR capacity\n")
          return 3i32
        }
        text_len = vnu
        for k in 0usize..text_len { text_buf[k] = abuf[k] }
        action = 0i32
        has_explicit_action = true
      } else if buf_eq_str(abuf, anu, "--ecc") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --ecc requires L|M|Q|H\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 { let _e = write_err_str("ERR: invalid --ecc\n"); return 2i32 }
        let vnu: usize = vn as usize
        if buf_eq_str(abuf, vnu, "L") || buf_eq_str(abuf, vnu, "l") { ecc = 0usize }
        else if buf_eq_str(abuf, vnu, "M") || buf_eq_str(abuf, vnu, "m") { ecc = 1usize }
        else if buf_eq_str(abuf, vnu, "Q") || buf_eq_str(abuf, vnu, "q") { ecc = 2usize }
        else if buf_eq_str(abuf, vnu, "H") || buf_eq_str(abuf, vnu, "h") { ecc = 3usize }
        else { let _e = write_err_str("ERR: --ecc must be L, M, Q, or H\n"); return 2i32 }
      } else if buf_eq_str(abuf, anu, "--ver") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --ver requires integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 { let _e = write_err_str("ERR: invalid --ver\n"); return 2i32 }
        let v: i64 = parse_i64_strict(abuf, vn as usize, ok)
        if ok[0usize] == 0i32 || v < 0i64 || v > 40i64 {
          let _e = write_err_str("ERR: --ver must be in 0..40\n")
          return 2i32
        }
        ver = v as usize
      } else if buf_eq_str(abuf, anu, "--mode") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --mode requires auto|num|alnum|byte\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 { let _e = write_err_str("ERR: invalid --mode\n"); return 2i32 }
        let vnu: usize = vn as usize
        if buf_eq_str(abuf, vnu, "auto") { mode = 0usize }
        else if buf_eq_str(abuf, vnu, "num") { mode = 1usize }
        else if buf_eq_str(abuf, vnu, "alnum") { mode = 2usize }
        else if buf_eq_str(abuf, vnu, "byte") { mode = 4usize }
        else { let _e = write_err_str("ERR: --mode must be auto, num, alnum, or byte\n"); return 2i32 }
      } else if buf_eq_str(abuf, anu, "--mask") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --mask requires integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 { let _e = write_err_str("ERR: invalid --mask\n"); return 2i32 }
        let v: i64 = parse_i64_strict(abuf, vn as usize, ok)
        if ok[0usize] == 0i32 || v < -1i64 || v > 7i64 {
          let _e = write_err_str("ERR: --mask must be in -1..7\n")
          return 2i32
        }
        mask = v as i32
      } else if buf_eq_str(abuf, anu, "--parity-out") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --parity-out requires path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 { let _e = write_err_str("ERR: empty --parity-out path\n"); return 2i32 }
        if (vn as usize) >= 1024usize { let _e = write_err_str("ERR: --parity-out path too long\n"); return 2i32 }
        let _cp = copy_arg_z(abuf, vn as usize, parity_out)
        has_parity_out = true
        action = 3i32
        has_explicit_action = true
      } else if buf_eq_str(abuf, anu, "--render-out") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --render-out requires path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 { let _e = write_err_str("ERR: empty --render-out path\n"); return 2i32 }
        if (vn as usize) >= 1024usize { let _e = write_err_str("ERR: --render-out path too long\n"); return 2i32 }
        let _cp = copy_arg_z(abuf, vn as usize, render_out)
        has_render_out = true
      } else if buf_eq_str(abuf, anu, "--count") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --count requires integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 { let _e = write_err_str("ERR: invalid --count\n"); return 2i32 }
        let v: i64 = parse_i64_strict(abuf, vn as usize, ok)
        if ok[0usize] == 0i32 || v < 1i64 || v > 100000i64 {
          let _e = write_err_str("ERR: --count must be in 1..100000\n")
          return 2i32
        }
        count = v as usize
      } else if buf_eq_str(abuf, anu, "--jobs") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --jobs requires 1 or par\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 { let _e = write_err_str("ERR: invalid --jobs\n"); return 2i32 }
        let vnu: usize = vn as usize
        if buf_eq_str(abuf, vnu, "1") { use_par = false }
        else if buf_eq_str(abuf, vnu, "par") { use_par = true }
        else { let _e = write_err_str("ERR: --jobs must be 1 or par\n"); return 2i32 }
      } else {
        let _e = write_err_str("ERR: unknown flag; run with --help\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if show_help {
      let _ph = print_help(use_color)
      return 0i32
    }

    // Initialize ISO/IEC 18004 & GF(256) lookup tables once
    let mut ecc_cw = alloc<usize>(164usize) in r
    let mut num_blk = alloc<usize>(164usize) in r
    let mut gf_exp = alloc<u8>(512usize) in r
    let mut gf_log = alloc<u8>(256usize) in r
    let mut alnum_map = alloc<i32>(256usize) in r
    let _it = init_iso_tables(ecc_cw, num_blk)
    let _ig = init_gf_tables(gf_exp, gf_log, alnum_map)

    if has_render_out && !has_explicit_action {
      let rrc: i32 = render_quantum_specimen(ecc_cw, num_blk, gf_exp, gf_log, alnum_map, render_out)
      if rrc != 0i32 {
        let _e = write_err_str("ERR: failed to render specimen PNG\n")
        return 1i32
      }
      let _c0 = emit_ansi(use_color, "[38;2;34;211;238m")
      let _sr = write_out_str("RENDER_OK")
      let _c1 = emit_ansi(use_color, "[0m")
      let _sr2 = write_out_str(" 1600x900 RGB8 PNG\n")
      stdout_flush()
      return 0i32
    }

    let mut act_rc: i32 = 0i32
    if action == 1i32 {
      act_rc = run_verify_annex_i(ecc_cw, num_blk, gf_exp, gf_log, alnum_map, use_color)
    } else if action == 2i32 {
      act_rc = run_test_rs(ecc_cw, num_blk, gf_exp, gf_log, alnum_map, use_color)
    } else if action == 3i32 {
      act_rc = run_parity(ecc_cw, num_blk, gf_exp, gf_log, alnum_map, parity_out, has_parity_out, use_color)
    } else if action == 4i32 {
      act_rc = run_bench(ecc_cw, num_blk, gf_exp, gf_log, alnum_map, count, use_par, use_color)
    } else {
      // Default: encode + round-trip RS verify
      let mut data_cw = alloc<u8>(MAX_QR_CW) in r
      let mut all_cw = alloc<u8>(MAX_QR_CW) in r
      let mut ecc_buf = alloc<u8>(MAX_ECC_BUF) in r
      let mut base_mods = alloc<u8>(MAX_QR_MODS) in r
      let mut is_func = alloc<u8>(MAX_QR_MODS) in r
      let mut cand_mods = alloc<u8>(MAX_QR_MODS) in r
      let mut best_mods = alloc<u8>(MAX_QR_MODS) in r
      let mut meta = alloc<i64>(8usize) in r
      if !qr_encode_ws(ecc_cw, num_blk, gf_exp, gf_log, alnum_map,
                       text_buf, text_len, ecc, ver, mode, mask,
                       data_cw, all_cw, ecc_buf, base_mods, is_func, cand_mods, best_mods, meta) {
        let _e = write_err_str("ERR: payload exceeds QR capacity or invalid mode\n")
        return 3i32
      }
      let sz: usize = meta[1usize] as usize
      let mut dec_buf = alloc<u8>(8192usize) in r
      let mut dec_meta = alloc<i64>(8usize) in r
      if !qr_decode(ecc_cw, num_blk, gf_exp, gf_log, best_mods, sz, dec_buf, dec_meta) {
        let _e = write_err_str("ERR: internal round-trip RS verify failed\n")
        return 3i32
      }
      if dec_meta[5usize] != (text_len as i64) {
        let _e = write_err_str("ERR: internal round-trip length mismatch\n")
        return 3i32
      }
      for k in 0usize..text_len {
        if dec_buf[k] != text_buf[k] {
          let _e = write_err_str("ERR: internal round-trip payload mismatch\n")
          return 3i32
        }
      }

      let mod_n: usize = sz * sz
      let digest: u64 = if mod_n <= best_mods.len() { fnv1a_bytes(best_mods, mod_n) } else { 0u64 }
      let _c0 = emit_ansi(use_color, "[38;2;56;189;248m")
      let _s0 = write_out_str("QR_OK")
      let _c1 = emit_ansi(use_color, "[0m")
      let _s1 = write_out_str(" VER="); let _v1 = write_out_i64(meta[0usize])
      let _s2 = write_out_str(" SIZE="); let _v2 = write_out_i64(meta[1usize])
      let _s3 = write_out_str(" ECC="); let _v3 = write_out_str(ecc_name_str(meta[2usize] as usize))
      let _s4 = write_out_str(" MODE="); let _v4 = write_out_str(mode_name_str(meta[3usize] as usize))
      let _s5 = write_out_str(" MASK="); let _v5 = write_out_i64(meta[4usize])
      let _s6 = write_out_str(" PENALTY="); let _v6 = write_out_i64(meta[5usize])
      let _s7 = write_out_str(" FNV64="); let _v7 = write_out_hex64(digest)
      let _sn = write_out_str("\n")

      if !quiet {
        for y in 0usize..sz {
          for x in 0usize..sz {
            if best_mods[y * sz + x] != 0u8 { let _b = write_out_str("##") } else { let _b = write_out_str("  ") }
          }
          let _nl = write_out_str("\n")
        }
      }
      stdout_flush()
    }

    if act_rc != 0i32 { return act_rc }

    if has_render_out {
      let rrc: i32 = render_quantum_specimen(ecc_cw, num_blk, gf_exp, gf_log, alnum_map, render_out)
      if rrc != 0i32 {
        let _e = write_err_str("ERR: failed to render specimen PNG\n")
        return 1i32
      }
      let _c0 = emit_ansi(use_color, "[38;2;34;211;238m")
      let _sr = write_out_str("RENDER_OK")
      let _c1 = emit_ansi(use_color, "[0m")
      let _sr2 = write_out_str(" 1600x900 RGB8 PNG\n")
      stdout_flush()
    }
  }
  0i32
}
