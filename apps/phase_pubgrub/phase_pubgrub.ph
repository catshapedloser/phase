// phase_pubgrub.ph
// Pure-Phase zero-unsafe PubGrub CDCL package dependency version solver &
// deterministic SHA-256 lockfile generator.
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang native ARM64 linker + phase_rt
// runtime + macOS libSystem POSIX syscalls (open, lseek, read, write, close,
// getenv, strlen) and GCD dispatch_apply_f for `par for`.

use std::env::{env_get_bytes};
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd};
// Zero extern "C", zero unsafe: pure safe Phase runtime builtins + std::env.

const OK: i32 = 0i32
const ERR_MANIFEST: i32 = -1i32
const ERR_SEMVER: i32 = -2i32
const ERR_RANGE: i32 = -3i32
const ERR_CYCLE: i32 = -4i32
const ERR_UNSAT: i32 = -5i32
const ERR_CAPACITY: i32 = -6i32

const BND_UNBOUNDED: u8 = 0u8
const BND_INCLUDED: u8 = 1u8
const BND_EXCLUDED: u8 = 2u8

const REL_SUBSET: i32 = 0i32
const REL_DISJOINT: i32 = 1i32
const REL_OVERLAPPING: i32 = 2i32

const CAUSE_ROOT: u8 = 0u8
const CAUSE_NO_VERSIONS: u8 = 1u8
const CAUSE_DEP: u8 = 2u8
const CAUSE_CONFLICT: u8 = 3u8

const NONE_IDX: usize = 4294967295usize
const VS_EMPTY_ID: usize = 0usize
const VS_ANY_ID: usize = 1usize

// State indices in st[0..16]
const ST_SPOOL: usize = 0usize
const ST_SV: usize = 1usize
const ST_IV: usize = 2usize
const ST_VS: usize = 3usize
const ST_PKGS: usize = 4usize
const ST_VERS: usize = 5usize
const ST_DEPS: usize = 6usize
const ST_INC: usize = 7usize
const ST_IT: usize = 8usize
const ST_PINC: usize = 9usize
const ST_ASGN: usize = 10usize
const ST_LVL: usize = 11usize
const ST_AUX: usize = 12usize
const ST_ERR_LINE: usize = 13usize

// ============================================================================
// 1. Low-Level I/O, ANSI Color (NO_COLOR), Hashing, and SHA-256 (FIPS 180-4)
// ============================================================================

fn has_no_color_env() -> bool {
  region er {
    let mut v = alloc<u8>(64usize) in er
    return env_get_bytes("NO_COLOR", v) > 0i64
  }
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

fn stdout_bytes(buf: &[u8], len: usize) -> () {
  if len > 0usize && len <= buf.len() {
    let _w: i64 = write_stdout_bytes(&buf[0usize..len])
  }
}

fn stderr_bytes(buf: &[u8], len: usize) -> () {
  if len > 0usize && len <= buf.len() {
    let _w: i64 = write_stderr_bytes(&buf[0usize..len])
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

fn buf_push_byte(buf: &mut [u8], pos: usize, ch: u8) -> usize {
  if pos < buf.len() {
    buf[pos] = ch
    return pos + 1usize
  }
  pos
}

fn buf_push_str(buf: &mut [u8], pos: usize, s: str) -> usize
  requires pos <= buf.len()
{
  let n: usize = s.len()
  let mut p: usize = pos
  let blen: usize = buf.len()
  for i in 0usize..n {
    if p < blen {
      buf[p] = str_byte(s, i)
      p = p + 1usize
    }
  }
  p
}

const D_NONE: usize = 0usize
const D_ANY: usize = 1usize
const D_OR: usize = 2usize
const D_LE: usize = 3usize
const D_LT: usize = 4usize
const D_GE: usize = 5usize
const D_GT: usize = 6usize
const D_COMMA: usize = 7usize
const D_ANY_VER: usize = 8usize
const D_PACKAGE: usize = 9usize
const D_NO_EXIST: usize = 10usize
const D_NO_VERS: usize = 11usize
const D_MATCH: usize = 12usize
const D_DEPENDS: usize = 13usize
const D_FAILED: usize = 14usize
const D_FORBID: usize = 15usize
const D_REQD: usize = 16usize
const D_REQS: usize = 17usize
const D_INCOMP_WITH: usize = 18usize
const D_AND: usize = 19usize
const D_NOT: usize = 20usize
const D_ARE_INCOMP: usize = 21usize
const D_RPAREN_SP: usize = 22usize
const D_BECAUSE: usize = 23usize
const D_AND_BECAUSE: usize = 24usize
const D_SP_LPAREN: usize = 25usize
const D_DOT_NL: usize = 26usize
const D_FAIL_NL: usize = 27usize
const D_LOCK_HDR: usize = 28usize
const D_RESOLVED: usize = 29usize
const D_PKG_SP: usize = 30usize
const D_SHA256_SP: usize = 31usize
const D_ROOT: usize = 32usize
const D_APP: usize = 33usize
const D_C1: usize = 34usize
const D_C2: usize = 35usize
const D_C3: usize = 36usize
const D_CORE: usize = 37usize
const D_MID: usize = 38usize
const D_P: usize = 39usize
const D_ALPHA: usize = 40usize
const D_BETA: usize = 41usize
const D_GAMMA: usize = 42usize
const D_PRE_A1: usize = 43usize
const D_PRE_A2: usize = 44usize
const D_PRE_A10: usize = 45usize
const D_PRE_B1: usize = 46usize
const D_PRE_RC1: usize = 47usize
const D_M: usize = 48usize
const D_AUTH: usize = 49usize
const D_CRYPTO: usize = 50usize
const D_NET: usize = 51usize
const D_TLS: usize = 52usize
const D_A: usize = 53usize
const D_B: usize = 54usize
const D_C: usize = 55usize
const D_D: usize = 56usize
const D_PKG: usize = 57usize
const D_S: usize = 58usize

fn init_str_dict(dict: &mut [u8], doff: &mut [usize], dlen: &mut [usize]) -> ()
  requires dict.len() >= 512usize
  requires doff.len() >= 64usize
  requires dlen.len() >= 64usize
{
  // '^'-delimited table matching D_NONE..D_S (59 entries, IDs 0..58)
  let tbl: str = "none^any^ || ^<=^<^>=^>^, ^any version of ^package ^ does not exist^no versions of ^ match ^ depends on ^version solving failed^ is forbidden^ is required^ requires ^ is incompatible with ^ and ^not ^ are incompatible^) ^Because ^And because ^ (^.\n^, version solving failed.\n^# phase_pubgrub.lock v1\nroot ^\nresolved ^pkg ^sha256 ^root^app^c1^c2^c3^core^mid^p^alpha^beta^gamma^alpha.1^alpha.2^alpha.10^beta.1^rc.1^m^auth^crypto^net^tls^a^b^c^d^pkg^s"
  let tlen: usize = tbl.len()
  let mut id: usize = 0usize
  let mut o: usize = 0usize
  let mut cur_start: usize = 0usize
  for i in 0usize..tlen {
    let ch: u8 = str_byte(tbl, i)
    if ch == 94u8 {
      if id < doff.len() && id < dlen.len() {
        doff[id] = cur_start
        dlen[id] = o - cur_start
      }
      id = id + 1usize
      cur_start = o
    } else if o < dict.len() {
      dict[o] = ch
      o = o + 1usize
    }
  }
  if id < doff.len() && id < dlen.len() {
    doff[id] = cur_start
    dlen[id] = o - cur_start
  }
}

fn buf_push_dict(buf: &mut [u8], pos: usize, dict: &[u8], doff: &[usize], dlen: &[usize], id: usize) -> usize {
  buf_push_slice(buf, pos, dict, doff[id], dlen[id])
}

fn buf_push_slice(buf: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize) -> usize {
  if pos + len <= buf.len() && off + len <= src.len() {
    for i in 0usize..len {
      buf[pos + i] = src[off + i]
    }
    return pos + len
  }
  let mut p: usize = pos
  for i in 0usize..len {
    if p < buf.len() && off + i < src.len() {
      buf[p] = src[off + i]
      p = p + 1usize
    }
  }
  p
}

fn buf_push_u64(buf: &mut [u8], pos: usize, val: u64) -> usize {
  if val < 10u64 {
    if pos < buf.len() {
      buf[pos] = (48u64 + val) as u8
      return pos + 1usize
    }
    return buf.len()
  }
  if val < 100u64 {
    if pos + 1usize < buf.len() {
      let t: u64 = val / 10u64
      buf[pos] = (48u64 + t) as u8
      buf[pos + 1usize] = (48u64 + (val - t * 10u64)) as u8
      return pos + 2usize
    }
    return buf_push_byte(buf, pos, (48u64 + (val / 10u64)) as u8)
  }
  let mut tmp: u64 = val
  let mut n: usize = 0usize
  while tmp > 0u64 {
    n = n + 1usize
    tmp = tmp / 10u64
  }
  let mut v: u64 = val
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    let d: u8 = (48u64 + (v % 10u64)) as u8
    if pos + i < buf.len() { buf[pos + i] = d }
    v = v / 10u64
  }
  if pos + n <= buf.len() { pos + n } else { buf.len() }
}

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = buf_push_u64(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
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

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if i >= buf.len() || buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn slice_eq(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> bool {
  if alen != blen { return false }
  for i in 0usize..alen {
    if aoff + i >= a.len() || boff + i >= b.len() { return false }
    if a[aoff + i] != b[boff + i] { return false }
  }
  true
}

fn pool_cmp(buf: &[u8], aoff: usize, alen: usize, boff: usize, blen: usize) -> i32 {
  let m: usize = if alen < blen { alen } else { blen }
  for i in 0usize..m {
    if aoff + i >= buf.len() || boff + i >= buf.len() { return 0i32 }
    let ca: u8 = buf[aoff + i]
    let cb: u8 = buf[boff + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
  }
  if alen < blen { return -1i32 }
  if alen > blen { return 1i32 }
  0i32
}

fn slice_cmp(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> i32 {
  let m: usize = if alen < blen { alen } else { blen }
  for i in 0usize..m {
    if aoff + i >= a.len() || boff + i >= b.len() { return 0i32 }
    let ca: u8 = a[aoff + i]
    let cb: u8 = b[boff + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
  }
  if alen < blen { return -1i32 }
  if alen > blen { return 1i32 }
  0i32
}

fn splitmix64(x0: u64) -> u64 {
  let mut x: u64 = x0 + 0x9E3779B97F4A7C15u64
  x = wrapping_mul(x ^ (x >> 30u64), 0xBF58476D1CE4E5B9u64)
  x = wrapping_mul(x ^ (x >> 27u64), 0x94D049BB133111EBu64)
  x ^ (x >> 31u64)
}

fn fnv1a_bytes(buf: &[u8], len: usize) -> u64
  requires len <= buf.len()
{
  let mut h: u64 = 14695981039346656037u64
  for i in 0usize..len {
    h = h ^ (buf[i] as u64)
    h = wrapping_mul(h, 1099511628211u64)
  }
  h
}

fn rotr32(x: u32, n: u32) -> u32 {
  (x >> n) | (x << (32u32 - n))
}

fn read_u32_be(buf: &[u8], off: usize) -> u32 {
  if off + 3usize >= buf.len() { return 0u32 }
  let b0: u32 = buf[off] as u32
  let b1: u32 = buf[off + 1usize] as u32
  let b2: u32 = buf[off + 2usize] as u32
  let b3: u32 = buf[off + 3usize] as u32
  (b0 << 24u32) | (b1 << 16u32) | (b2 << 8u32) | b3
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 3usize >= buf.len() { return }
  buf[off] = ((v >> 24u32) & 255u32) as u8
  buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 3usize] = (v & 255u32) as u8
}

fn fill_sha256_k(k: &mut [u32]) -> ()
  requires k.len() >= 64usize
{
  k[0usize] = 0x428a2f98u32;  k[1usize] = 0x71374491u32;  k[2usize] = 0xb5c0fbcfu32;  k[3usize] = 0xe9b5dba5u32
  k[4usize] = 0x3956c25bu32;  k[5usize] = 0x59f111f1u32;  k[6usize] = 0x923f82a4u32;  k[7usize] = 0xab1c5ed5u32
  k[8usize] = 0xd807aa98u32;  k[9usize] = 0x12835b01u32;  k[10usize] = 0x243185beu32; k[11usize] = 0x550c7dc3u32
  k[12usize] = 0x72be5d74u32; k[13usize] = 0x80deb1feu32; k[14usize] = 0x9bdc06a7u32; k[15usize] = 0xc19bf174u32
  k[16usize] = 0xe49b69c1u32; k[17usize] = 0xefbe4786u32; k[18usize] = 0x0fc19dc6u32; k[19usize] = 0x240ca1ccu32
  k[20usize] = 0x2de92c6fu32; k[21usize] = 0x4a7484aau32; k[22usize] = 0x5cb0a9dcu32; k[23usize] = 0x76f988dau32
  k[24usize] = 0x983e5152u32; k[25usize] = 0xa831c66du32; k[26usize] = 0xb00327c8u32; k[27usize] = 0xbf597fc7u32
  k[28usize] = 0xc6e00bf3u32; k[29usize] = 0xd5a79147u32; k[30usize] = 0x06ca6351u32; k[31usize] = 0x14292967u32
  k[32usize] = 0x27b70a85u32; k[33usize] = 0x2e1b2138u32; k[34usize] = 0x4d2c6dfcu32; k[35usize] = 0x53380d13u32
  k[36usize] = 0x650a7354u32; k[37usize] = 0x766a0abbu32; k[38usize] = 0x81c2c92eu32; k[39usize] = 0x92722c85u32
  k[40usize] = 0xa2bfe8a1u32; k[41usize] = 0xa81a664bu32; k[42usize] = 0xc24b8b70u32; k[43usize] = 0xc76c51a3u32
  k[44usize] = 0xd192e819u32; k[45usize] = 0xd6990624u32; k[46usize] = 0xf40e3585u32; k[47usize] = 0x106aa070u32
  k[48usize] = 0x19a4c116u32; k[49usize] = 0x1e376c08u32; k[50usize] = 0x2748774cu32; k[51usize] = 0x34b0bcb5u32
  k[52usize] = 0x391c0cb3u32; k[53usize] = 0x4ed8aa4au32; k[54usize] = 0x5b9cca4fu32; k[55usize] = 0x682e6ff3u32
  k[56usize] = 0x748f82eeu32; k[57usize] = 0x78a5636fu32; k[58usize] = 0x84c87814u32; k[59usize] = 0x8cc70208u32
  k[60usize] = 0x90befffau32; k[61usize] = 0xa4506cebu32; k[62usize] = 0xbef9a3f7u32; k[63usize] = 0xc67178f2u32
}

fn sha256_compress(state: &mut [u32], block: &[u8], boff: usize, k: &[u32], w: &mut [u32]) -> ()
  requires state.len() >= 8usize
  requires k.len() >= 64usize
  requires w.len() >= 64usize
  requires boff + 64usize <= block.len()
{
  for i in 0usize..16usize {
    let o: usize = boff + i * 4usize
    w[i] = ((block[o] as u32) << 24u32) | ((block[o + 1usize] as u32) << 16u32) | ((block[o + 2usize] as u32) << 8u32) | (block[o + 3usize] as u32)
  }
  for i in 16usize..64usize {
    let x: u32 = w[i - 15usize]
    let y: u32 = w[i - 2usize]
    let s0: u32 = rotr32(x, 7u32) ^ rotr32(x, 18u32) ^ (x >> 3u32)
    let s1: u32 = rotr32(y, 17u32) ^ rotr32(y, 19u32) ^ (y >> 10u32)
    w[i] = wrapping_add(wrapping_add(wrapping_add(w[i - 16usize], s0), w[i - 7usize]), s1)
  }
  let mut a: u32 = state[0usize]
  let mut b: u32 = state[1usize]
  let mut c: u32 = state[2usize]
  let mut d: u32 = state[3usize]
  let mut e: u32 = state[4usize]
  let mut f: u32 = state[5usize]
  let mut g: u32 = state[6usize]
  let mut h: u32 = state[7usize]
  for i in 0usize..64usize {
    let S1: u32 = rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)
    let ch: u32 = (e & f) ^ ((e ^ 0xffffffffu32) & g)
    let temp1: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, S1), ch), k[i]), w[i])
    let S0: u32 = rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32)
    let maj: u32 = (a & b) ^ (a & c) ^ (b & c)
    let temp2: u32 = wrapping_add(S0, maj)
    h = g; g = f; f = e; e = wrapping_add(d, temp1)
    d = c; c = b; b = a; a = wrapping_add(temp1, temp2)
  }
  state[0usize] = wrapping_add(state[0usize], a)
  state[1usize] = wrapping_add(state[1usize], b)
  state[2usize] = wrapping_add(state[2usize], c)
  state[3usize] = wrapping_add(state[3usize], d)
  state[4usize] = wrapping_add(state[4usize], e)
  state[5usize] = wrapping_add(state[5usize], f)
  state[6usize] = wrapping_add(state[6usize], g)
  state[7usize] = wrapping_add(state[7usize], h)
}

fn sha256_hex_scratch(
  msg: &[u8], msg_len: usize, hex_out: &mut [u8],
  k: &[u32], w: &mut [u32], state: &mut [u32], tail: &mut [u8]
) -> ()
  requires hex_out.len() >= 64usize
  requires k.len() >= 64usize
  requires w.len() >= 64usize
  requires state.len() >= 8usize
  requires tail.len() >= 128usize
{
  if msg_len > msg.len() { return }
  state[0usize] = 0x6a09e667u32; state[1usize] = 0xbb67ae85u32
  state[2usize] = 0x3c6ef372u32; state[3usize] = 0xa54ff53au32
  state[4usize] = 0x510e527fu32; state[5usize] = 0x9b05688cu32
  state[6usize] = 0x1f83d9abu32; state[7usize] = 0x5be0cd19u32

  let mut off: usize = 0usize
  while off + 64usize <= msg_len {
    if off + 64usize <= msg.len() {
      sha256_compress(state, msg, off, k, w)
    }
    off = off + 64usize
  }
  let rem: usize = msg_len - off
  let pad_blocks: usize = if rem + 9usize <= 64usize { 64usize } else { 128usize }
  for i in 0usize..pad_blocks { tail[i] = 0u8 }
  if rem <= 128usize && off + rem <= msg.len() {
    for i in 0usize..rem { tail[i] = msg[off + i] }
  }
  if rem < 128usize { tail[rem] = 0x80u8 }
  let bit_len: u64 = (msg_len as u64) * 8u64
  let lo: u32 = (bit_len & 0xffffffffu64) as u32
  let hi: u32 = ((bit_len >> 32u64) & 0xffffffffu64) as u32
  write_u32_be(tail, pad_blocks - 8usize, hi)
  write_u32_be(tail, pad_blocks - 4usize, lo)
  sha256_compress(state, tail, 0usize, k, w)
  if pad_blocks == 128usize {
    sha256_compress(state, tail, 64usize, k, w)
  }

  for i in 0usize..8usize {
    let v: u32 = state[i]
    let o: usize = i * 8usize
    let n0: u32 = (v >> 28u32) & 15u32
    let n1: u32 = (v >> 24u32) & 15u32
    let n2: u32 = (v >> 20u32) & 15u32
    let n3: u32 = (v >> 16u32) & 15u32
    let n4: u32 = (v >> 12u32) & 15u32
    let n5: u32 = (v >> 8u32) & 15u32
    let n6: u32 = (v >> 4u32) & 15u32
    let n7: u32 = v & 15u32
    hex_out[o] = (if n0 < 10u32 { 48u32 + n0 } else { 87u32 + n0 }) as u8
    hex_out[o + 1usize] = (if n1 < 10u32 { 48u32 + n1 } else { 87u32 + n1 }) as u8
    hex_out[o + 2usize] = (if n2 < 10u32 { 48u32 + n2 } else { 87u32 + n2 }) as u8
    hex_out[o + 3usize] = (if n3 < 10u32 { 48u32 + n3 } else { 87u32 + n3 }) as u8
    hex_out[o + 4usize] = (if n4 < 10u32 { 48u32 + n4 } else { 87u32 + n4 }) as u8
    hex_out[o + 5usize] = (if n5 < 10u32 { 48u32 + n5 } else { 87u32 + n5 }) as u8
    hex_out[o + 6usize] = (if n6 < 10u32 { 48u32 + n6 } else { 87u32 + n6 }) as u8
    hex_out[o + 7usize] = (if n7 < 10u32 { 48u32 + n7 } else { 87u32 + n7 }) as u8
  }
}

fn read_file_all(path: &[u8], out: &mut [u8], cap: usize) -> i64 {
  let mut plen: usize = 0usize
  while plen < path.len() && path[plen] != 0u8 { plen = plen + 1usize }
  if plen == 0usize { return -1i64 }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 || (st_f[4usize] as usize) > cap || (st_f[4usize] as usize) > out.len() {
    let _c: i32 = close_fd(fd)
    return -1i64
  }
  let mut got: usize = 0usize
  let target: usize = st_f[4usize] as usize
  while got < target {
    let r: i64 = read_fd_range(fd, &mut out[got..target], target - got)
    if r <= 0i64 {
      let _c: i32 = close_fd(fd)
      return -1i64
    }
    got = got + (r as usize)
  }
  let _c: i32 = close_fd(fd)
  got as i64
}

// ============================================================================
// 2. SemVer 2.0 Parsing, Storage & Precedence
// ============================================================================

fn is_digit(c: u8) -> bool { c >= 48u8 && c <= 57u8 }

fn is_ident_ch(c: u8) -> bool {
  (c >= 48u8 && c <= 57u8) || (c >= 65u8 && c <= 90u8) || (c >= 97u8 && c <= 122u8) || c == 45u8
}

fn parse_u64_strict(buf: &[u8], off: usize, len: usize) -> i64 {
  if len == 0usize || len > 18usize { return -1i64 }
  if len > 1usize && off < buf.len() && buf[off] == 48u8 { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    if off + i >= buf.len() { return -1i64 }
    let c: u8 = buf[off + i]
    if !is_digit(c) { return -1i64 }
    v = v * 10u64 + ((c - 48u8) as u64)
  }
  v as i64
}

fn validate_pre_or_build(buf: &[u8], off: usize, len: usize, forbid_lz: bool) -> bool {
  if len == 0usize { return false }
  let mut i: usize = 0usize
  while true {
    let start: usize = i
    let mut all_digits: bool = true
    while i < len && off + i < buf.len() && buf[off + i] != 46u8 {
      let c: u8 = buf[off + i]
      if !is_ident_ch(c) { return false }
      if !is_digit(c) { all_digits = false }
      i = i + 1usize
    }
    let plen: usize = i - start
    if plen == 0usize { return false }
    if forbid_lz && all_digits && plen > 1usize && off + start < buf.len() && buf[off + start] == 48u8 {
      return false
    }
    if i == len { break }
    i = i + 1usize
  }
  true
}

fn spool_add(spool: &mut [u8], st: &mut [usize], src: &[u8], off: usize, len: usize) -> usize {
  let cur: usize = st[0usize]
  if cur + len > spool.len() { return NONE_IDX }
  for i in 0usize..len {
    if off + i < src.len() { spool[cur + i] = src[off + i] }
  }
  st[0usize] = cur + len
  cur
}

fn spool_add_str(spool: &mut [u8], st: &mut [usize], s: str) -> usize {
  let len: usize = s.len()
  let cur: usize = st[0usize]
  if cur + len > spool.len() { return NONE_IDX }
  for i in 0usize..len { spool[cur + i] = str_byte(s, i) }
  st[0usize] = cur + len
  cur
}

const SV_TAG_PACKED: u64 = 0x8000000000000000u64

fn sv_unpack_maj(v: u64) -> u64 {
  if v >= SV_TAG_PACKED { (v >> 41u64) & 0xFFFFFu64 } else { v }
}

fn sv_new(
  maj: u64, mn: u64, pat: u64, poff: usize, plen: usize,
  sv_maj: &mut [u64], sv_min: &mut [u64], sv_pat: &mut [u64], sv_poff: &mut [usize], sv_plen: &mut [usize],
  st: &mut [usize]
) -> usize
  requires st.len() >= 14usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  let id: usize = st[1usize]
  if id < sv_maj.len() && id < sv_min.len() && id < sv_pat.len() && id < sv_poff.len() && id < sv_plen.len() {
    let no_pre: u64 = if plen == 0usize { 1u64 } else { 0u64 }
    let packed: u64 = if maj < 1048576u64 && mn < 1048576u64 && pat < 1048576u64 {
      SV_TAG_PACKED | (maj << 41u64) | (mn << 21u64) | (pat << 1u64) | no_pre
    } else {
      maj
    }
    sv_maj[id] = packed
    sv_min[id] = mn
    sv_pat[id] = pat
    sv_poff[id] = poff
    sv_plen[id] = plen
    st[1usize] = id + 1usize
    return id
  }
  NONE_IDX
}

fn parse_semver(
  buf: &[u8], off: usize, raw_len: usize,
  spool: &mut [u8], sv_maj: &mut [u64], sv_min: &mut [u64], sv_pat: &mut [u64],
  sv_poff: &mut [usize], sv_plen: &mut [usize], st: &mut [usize]
) -> usize
  requires st.len() >= 14usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  if raw_len == 0usize { return NONE_IDX }
  let mut len: usize = raw_len
  // Find '+'
  let mut plus: usize = NONE_IDX
  for i in 0usize..len {
    if off + i < buf.len() && buf[off + i] == 43u8 { plus = i; break }
  }
  if plus != NONE_IDX {
    if !validate_pre_or_build(buf, off + plus + 1usize, len - plus - 1usize, false) { return NONE_IDX }
    len = plus
  }
  // Find '-'
  let mut dash: usize = NONE_IDX
  for i in 0usize..len {
    if off + i < buf.len() && buf[off + i] == 45u8 { dash = i; break }
  }
  let mut poff: usize = 0usize
  let mut plen: usize = 0usize
  if dash != NONE_IDX {
    plen = len - dash - 1usize
    if !validate_pre_or_build(buf, off + dash + 1usize, plen, true) { return NONE_IDX }
    poff = spool_add(spool, st, buf, off + dash + 1usize, plen)
    if poff == NONE_IDX { return NONE_IDX }
    len = dash
  }
  // Find two dots
  let mut d1: usize = NONE_IDX
  let mut d2: usize = NONE_IDX
  for i in 0usize..len {
    if off + i < buf.len() && buf[off + i] == 46u8 {
      if d1 == NONE_IDX { d1 = i }
      else if d2 == NONE_IDX { d2 = i }
      else { return NONE_IDX }
    }
  }
  if d1 == NONE_IDX || d2 == NONE_IDX { return NONE_IDX }
  let maj: i64 = parse_u64_strict(buf, off, d1)
  let mn: i64 = parse_u64_strict(buf, off + d1 + 1usize, d2 - d1 - 1usize)
  let pat: i64 = parse_u64_strict(buf, off + d2 + 1usize, len - d2 - 1usize)
  if maj < 0i64 || mn < 0i64 || pat < 0i64 { return NONE_IDX }
  sv_new(maj as u64, mn as u64, pat as u64, poff, plen, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
}

fn semver_cmp(
  a: usize, b: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize]
) -> i32
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  if a == b { return 0i32 }
  if a >= sv_maj.len() || b >= sv_maj.len() || a >= sv_min.len() || b >= sv_min.len() ||
     a >= sv_pat.len() || b >= sv_pat.len() || a >= sv_plen.len() || b >= sv_plen.len() ||
     a >= sv_poff.len() || b >= sv_poff.len() { return 0i32 }
  let ma: u64 = sv_maj[a]; let mb: u64 = sv_maj[b]
  if (ma & mb) >= SV_TAG_PACKED {
    if ma != mb { return if ma < mb { -1i32 } else { 1i32 } }
    if (ma & 1u64) != 0u64 { return 0i32 }
  } else {
    let rma: u64 = sv_unpack_maj(ma); let rmb: u64 = sv_unpack_maj(mb)
    if rma != rmb { return if rma < rmb { -1i32 } else { 1i32 } }
    let mia: u64 = sv_min[a]; let mib: u64 = sv_min[b]
    if mia != mib { return if mia < mib { -1i32 } else { 1i32 } }
    let pa: u64 = sv_pat[a]; let pb: u64 = sv_pat[b]
    if pa != pb { return if pa < pb { -1i32 } else { 1i32 } }
  }
  let na: usize = sv_plen[a]
  let nb: usize = sv_plen[b]
  if na == 0usize && nb == 0usize { return 0i32 }
  if na == 0usize { return 1i32 }
  if nb == 0usize { return -1i32 }
  let oa: usize = sv_poff[a]
  let ob: usize = sv_poff[b]
  let mut ia: usize = 0usize
  let mut ib: usize = 0usize
  while ia < na && ib < nb {
    let mut ea: usize = ia
    let mut a_num: bool = true
    while ea < na && oa + ea < spool.len() && spool[oa + ea] != 46u8 {
      if !is_digit(spool[oa + ea]) { a_num = false }
      ea = ea + 1usize
    }
    let mut eb: usize = ib
    let mut b_num: bool = true
    while eb < nb && ob + eb < spool.len() && spool[ob + eb] != 46u8 {
      if !is_digit(spool[ob + eb]) { b_num = false }
      eb = eb + 1usize
    }
    let la: usize = ea - ia
    let lb: usize = eb - ib
    if a_num && b_num {
      if la != lb { return if la < lb { -1i32 } else { 1i32 } }
      let c: i32 = slice_cmp(spool, oa + ia, la, spool, ob + ib, lb)
      if c != 0i32 { return c }
    } else if a_num && !b_num {
      return -1i32
    } else if !a_num && b_num {
      return 1i32
    } else {
      let c: i32 = slice_cmp(spool, oa + ia, la, spool, ob + ib, lb)
      if c != 0i32 { return c }
    }
    if ea == na && eb == nb { return 0i32 }
    if ea == na { return -1i32 }
    if eb == nb { return 1i32 }
    ia = ea + 1usize
    ib = eb + 1usize
  }
  0i32
}

fn fmt_semver(
  sv: usize, spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  dst: &mut [u8], pos: usize
) -> usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  if sv >= sv_maj.len() || sv >= sv_min.len() || sv >= sv_pat.len() || sv >= sv_plen.len() || sv >= sv_poff.len() { return pos }
  let maj: u64 = sv_unpack_maj(sv_maj[sv])
  let mn: u64 = sv_min[sv]
  let pat: u64 = sv_pat[sv]
  let plen: usize = sv_plen[sv]
  if plen == 0usize && maj < 10u64 && mn < 10u64 && pat < 10u64 && pos + 5usize <= dst.len() {
    dst[pos] = (48u64 + maj) as u8
    dst[pos + 1usize] = 46u8
    dst[pos + 2usize] = (48u64 + mn) as u8
    dst[pos + 3usize] = 46u8
    dst[pos + 4usize] = (48u64 + pat) as u8
    return pos + 5usize
  }
  let mut p: usize = buf_push_u64(dst, pos, maj)
  p = buf_push_byte(dst, p, 46u8)
  p = buf_push_u64(dst, p, mn)
  p = buf_push_byte(dst, p, 46u8)
  p = buf_push_u64(dst, p, pat)
  if plen > 0usize {
    p = buf_push_byte(dst, p, 45u8)
    p = buf_push_slice(dst, p, spool, sv_poff[sv], plen)
  }
  p
}

// ============================================================================
// 3. VersionSet Interval Algebra
// ============================================================================

fn bnd_flip_kind(k: u8) -> u8 {
  if k == BND_INCLUDED { return BND_EXCLUDED }
  if k == BND_EXCLUDED { return BND_INCLUDED }
  BND_UNBOUNDED
}

fn cmp_lo(
  ak: u8, av: usize, bk: u8, bv: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize]
) -> i32
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  if ak == BND_UNBOUNDED && bk == BND_UNBOUNDED { return 0i32 }
  if ak == BND_UNBOUNDED { return -1i32 }
  if bk == BND_UNBOUNDED { return 1i32 }
  let c: i32 = semver_cmp(av, bv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen)
  if c != 0i32 { return c }
  if ak == bk { return 0i32 }
  if ak == BND_INCLUDED { -1i32 } else { 1i32 }
}

fn cmp_hi(
  ak: u8, av: usize, bk: u8, bv: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize]
) -> i32
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  if ak == BND_UNBOUNDED && bk == BND_UNBOUNDED { return 0i32 }
  if ak == BND_UNBOUNDED { return 1i32 }
  if bk == BND_UNBOUNDED { return -1i32 }
  let c: i32 = semver_cmp(av, bv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen)
  if c != 0i32 { return c }
  if ak == bk { return 0i32 }
  if ak == BND_EXCLUDED { -1i32 } else { 1i32 }
}

fn interval_non_empty(
  lk: u8, lv: usize, hk: u8, hv: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize]
) -> bool
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  if lk == BND_UNBOUNDED || hk == BND_UNBOUNDED { return true }
  let c: i32 = semver_cmp(lv, hv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen)
  if c < 0i32 { return true }
  if c == 0i32 { return lk == BND_INCLUDED && hk == BND_INCLUDED }
  false
}

fn intervals_touch(
  h1k: u8, h1v: usize, l2k: u8, l2v: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize]
) -> bool
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  if h1k == BND_UNBOUNDED || l2k == BND_UNBOUNDED { return true }
  let c: i32 = semver_cmp(h1v, l2v, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen)
  if c > 0i32 { return true }
  if c < 0i32 { return false }
  !(h1k == BND_EXCLUDED && l2k == BND_EXCLUDED)
}

fn vs_is_empty(vs: usize, vs_len: &[usize]) -> bool {
  vs >= vs_len.len() || vs_len[vs] == 0usize
}

fn vs_is_any(vs: usize, vs_off: &[usize], vs_len: &[usize], iv_lk: &[u8], iv_hk: &[u8]) -> bool {
  if vs >= vs_len.len() || vs_len[vs] != 1usize { return false }
  let o: usize = vs_off[vs]
  o < iv_lk.len() && iv_lk[o] == BND_UNBOUNDED && iv_hk[o] == BND_UNBOUNDED
}

fn vs_new_one(
  lk: u8, lv: usize, hk: u8, hv: usize,
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize], st: &mut [usize]
) -> usize
  requires st.len() >= 14usize
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_len.len() >= vs_off.len()
{
  let io: usize = st[2usize]
  let vid: usize = st[3usize]
  if io < iv_lk.len() && io < iv_lv.len() && io < iv_hk.len() && io < iv_hv.len() && vid < vs_off.len() && vid < vs_len.len() {
    iv_lk[io] = lk; iv_lv[io] = lv; iv_hk[io] = hk; iv_hv[io] = hv
    vs_off[vid] = io; vs_len[vid] = 1usize
    st[2usize] = io + 1usize
    st[3usize] = vid + 1usize
    return vid
  }
  NONE_IDX
}

fn vs_singleton(
  sv: usize,
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize], st: &mut [usize]
) -> usize
  requires st.len() >= 14usize
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_len.len() >= vs_off.len()
{
  vs_new_one(BND_INCLUDED, sv, BND_INCLUDED, sv, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
}

fn vs_contains(
  vs: usize, sv: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &[u8], iv_lv: &[usize], iv_hk: &[u8], iv_hv: &[usize], vs_off: &[usize], vs_len: &[usize]
) -> bool
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires vs_off.len() >= vs_len.len()
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
{
  if vs >= vs_len.len() { return false }
  let o: usize = vs_off[vs]
  let n: usize = vs_len[vs]
  for i in 0usize..n {
    if o + i >= iv_lk.len() { break }
    let lk: u8 = iv_lk[o + i]
    let hk: u8 = iv_hk[o + i]
    let mut ok: bool = true
    if lk != BND_UNBOUNDED {
      let c: i32 = semver_cmp(sv, iv_lv[o + i], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen)
      if c < 0i32 || (c == 0i32 && lk == BND_EXCLUDED) { ok = false }
    }
    if ok && hk != BND_UNBOUNDED {
      let c: i32 = semver_cmp(sv, iv_hv[o + i], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen)
      if c > 0i32 || (c == 0i32 && hk == BND_EXCLUDED) { ok = false }
    }
    if ok { return true }
  }
  false
}

fn vs_equals(
  a: usize, b: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &[u8], iv_lv: &[usize], iv_hk: &[u8], iv_hv: &[usize], vs_off: &[usize], vs_len: &[usize]
) -> bool
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires vs_off.len() >= vs_len.len()
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
{
  if a == b { return true }
  if a >= vs_len.len() || b >= vs_len.len() || a >= vs_off.len() || b >= vs_off.len() { return false }
  let na: usize = vs_len[a]
  if na != vs_len[b] { return false }
  let oa: usize = vs_off[a]
  let ob: usize = vs_off[b]
  if oa + na <= iv_lk.len() && ob + na <= iv_lk.len() &&
     oa + na <= iv_lv.len() && ob + na <= iv_lv.len() &&
     oa + na <= iv_hk.len() && ob + na <= iv_hk.len() &&
     oa + na <= iv_hv.len() && ob + na <= iv_hv.len() {
    for i in 0usize..na {
      if cmp_lo(iv_lk[oa + i], iv_lv[oa + i], iv_lk[ob + i], iv_lv[ob + i], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) != 0i32 { return false }
      if cmp_hi(iv_hk[oa + i], iv_hv[oa + i], iv_hk[ob + i], iv_hv[ob + i], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) != 0i32 { return false }
    }
    return true
  }
  false
}

fn vs_complement(
  s: usize,
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize], st: &mut [usize]
) -> usize
  requires st.len() >= 14usize
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_len.len() >= vs_off.len()
  requires vs_off.len() >= vs_len.len()
{
  if s >= vs_len.len() || s >= vs_off.len() { return VS_ANY_ID }
  if vs_len[s] == 0usize { return VS_ANY_ID }
  let so: usize = vs_off[s]
  let sn: usize = vs_len[s]
  let start_io: usize = st[2usize]
  let mut io: usize = start_io
  let vid: usize = st[3usize]
  if vid >= vs_off.len() || vid >= vs_len.len() { return NONE_IDX }
  if so < iv_lk.len() && so < iv_lv.len() {
    if iv_lk[so] != BND_UNBOUNDED {
    if io >= iv_lk.len() || io >= iv_lv.len() || io >= iv_hk.len() || io >= iv_hv.len() { return NONE_IDX }
    iv_lk[io] = BND_UNBOUNDED; iv_lv[io] = 0usize
    iv_hk[io] = bnd_flip_kind(iv_lk[so]); iv_hv[io] = iv_lv[so]
      io = io + 1usize
    }
  }
  let iv_cap: usize = iv_lk.len()
  let mut i: usize = 0usize
  while i + 1usize < sn {
    let idx0: usize = so + i
    let idx1: usize = idx0 + 1usize
    if io < iv_lk.len() && io < iv_lv.len() && io < iv_hk.len() && io < iv_hv.len() && idx0 < iv_hk.len() && idx0 < iv_hv.len() && idx1 < iv_lk.len() && idx1 < iv_lv.len() {
      iv_lk[io] = bnd_flip_kind(iv_hk[idx0]); iv_lv[io] = iv_hv[idx0]
      iv_hk[io] = bnd_flip_kind(iv_lk[idx1]); iv_hv[io] = iv_lv[idx1]
    } else { return NONE_IDX }
    io = io + 1usize
    i = i + 1usize
  }
  let last_idx: usize = so + sn - 1usize
  if last_idx < iv_hk.len() && last_idx < iv_hv.len() {
    if iv_hk[last_idx] != BND_UNBOUNDED {
    if io < iv_lk.len() && io < iv_lv.len() && io < iv_hk.len() && io < iv_hv.len() && last_idx < iv_hk.len() && last_idx < iv_hv.len() {
      iv_lk[io] = bnd_flip_kind(iv_hk[last_idx]); iv_lv[io] = iv_hv[last_idx]
      iv_hk[io] = BND_UNBOUNDED; iv_hv[io] = 0usize
      io = io + 1usize
      } else { return NONE_IDX }
    }
  }
  if io == start_io { return VS_EMPTY_ID }
  vs_off[vid] = start_io; vs_len[vid] = io - start_io
  st[2usize] = io
  st[3usize] = vid + 1usize
  vid
}

fn vs_union(
  a: usize, b: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize], st: &mut [usize]
) -> usize
  requires st.len() >= 14usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_len.len() >= vs_off.len()
  requires vs_off.len() >= vs_len.len()
{
  if vs_is_empty(a, vs_len) { return b }
  if vs_is_empty(b, vs_len) { return a }
  if a >= vs_len.len() || a >= vs_off.len() || b >= vs_len.len() || b >= vs_off.len() { return NONE_IDX }
  let oa: usize = vs_off[a]; let na: usize = vs_len[a]
  let ob: usize = vs_off[b]; let nb: usize = vs_len[b]
  let iv_cap: usize = iv_lk.len()
  if oa + na > iv_cap || ob + nb > iv_cap { return NONE_IDX }
  let start_io: usize = st[2usize]
  let mut io: usize = start_io
  let vid: usize = st[3usize]
  if vid >= vs_off.len() || vid >= vs_len.len() { return NONE_IDX }
  let mut i: usize = 0usize
  let mut j: usize = 0usize
  while i < na || j < nb {
    let mut clk: u8 = 0u8; let mut clv: usize = 0usize
    let mut chk: u8 = 0u8; let mut chv: usize = 0usize
    let ai: usize = oa + i
    let bj: usize = ob + j
    let take_a: bool = if j >= nb { true }
      else if i >= na { false }
      else if ai < iv_lk.len() && ai < iv_lv.len() && bj < iv_lk.len() && bj < iv_lv.len() {
        cmp_lo(iv_lk[ai], iv_lv[ai], iv_lk[bj], iv_lv[bj], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) <= 0i32
      } else { return NONE_IDX }
    if take_a {
      if ai < iv_lk.len() && ai < iv_lv.len() && ai < iv_hk.len() && ai < iv_hv.len() {
        clk = iv_lk[ai]; clv = iv_lv[ai]; chk = iv_hk[ai]; chv = iv_hv[ai]
        i = i + 1usize
      } else { return NONE_IDX }
    } else {
      if bj < iv_lk.len() && bj < iv_lv.len() && bj < iv_hk.len() && bj < iv_hv.len() {
        clk = iv_lk[bj]; clv = iv_lv[bj]; chk = iv_hk[bj]; chv = iv_hv[bj]
        j = j + 1usize
      } else { return NONE_IDX }
    }
    if io == start_io {
      if io < iv_lk.len() && io < iv_lv.len() && io < iv_hk.len() && io < iv_hv.len() {
        iv_lk[io] = clk; iv_lv[io] = clv; iv_hk[io] = chk; iv_hv[io] = chv
        io = io + 1usize
      } else { return NONE_IDX }
    } else {
      let prev: usize = io - 1usize
      if prev < iv_hk.len() && prev < iv_hv.len() {
        if intervals_touch(iv_hk[prev], iv_hv[prev], clk, clv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) {
          if cmp_hi(chk, chv, iv_hk[prev], iv_hv[prev], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) > 0i32 {
            iv_hk[prev] = chk; iv_hv[prev] = chv
          }
        } else if io < iv_lk.len() && io < iv_lv.len() && io < iv_hk.len() && io < iv_hv.len() {
          iv_lk[io] = clk; iv_lv[io] = clv; iv_hk[io] = chk; iv_hv[io] = chv
          io = io + 1usize
        } else { return NONE_IDX }
      } else { return NONE_IDX }
    }
  }
  vs_off[vid] = start_io; vs_len[vid] = io - start_io
  st[2usize] = io; st[3usize] = vid + 1usize
  vid
}

fn vs_intersect(
  a: usize, b: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize], st: &mut [usize]
) -> usize
  requires st.len() >= 14usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_len.len() >= vs_off.len()
  requires vs_off.len() >= vs_len.len()
{
  if vs_is_empty(a, vs_len) || vs_is_empty(b, vs_len) { return VS_EMPTY_ID }
  if a >= vs_len.len() || a >= vs_off.len() || b >= vs_len.len() || b >= vs_off.len() { return NONE_IDX }
  let oa: usize = vs_off[a]; let na: usize = vs_len[a]
  let ob: usize = vs_off[b]; let nb: usize = vs_len[b]
  let iv_cap: usize = iv_lk.len()
  if oa + na > iv_cap || ob + nb > iv_cap { return NONE_IDX }
  let start_io: usize = st[2usize]
  let mut io: usize = start_io
  let vid: usize = st[3usize]
  if vid >= vs_off.len() || vid >= vs_len.len() { return NONE_IDX }
  let mut i: usize = 0usize
  let mut j: usize = 0usize
  while i < na && j < nb {
    let ai: usize = oa + i
    let bj: usize = ob + j
    if ai >= iv_lk.len() || ai >= iv_lv.len() || ai >= iv_hk.len() || ai >= iv_hv.len() || bj >= iv_lk.len() || bj >= iv_lv.len() || bj >= iv_hk.len() || bj >= iv_hv.len() { return NONE_IDX }
    let alk: u8 = iv_lk[ai]; let alv: usize = iv_lv[ai]
    let ahk: u8 = iv_hk[ai]; let ahv: usize = iv_hv[ai]
    let blk: u8 = iv_lk[bj]; let blv: usize = iv_lv[bj]
    let bhk: u8 = iv_hk[bj]; let bhv: usize = iv_hv[bj]
    let mut lk: u8 = alk; let mut lv: usize = alv
    if cmp_lo(blk, blv, alk, alv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) > 0i32 {
      lk = blk; lv = blv
    }
    let mut hk: u8 = ahk; let mut hv: usize = ahv
    let ch: i32 = cmp_hi(ahk, ahv, bhk, bhv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen)
    if ch > 0i32 { hk = bhk; hv = bhv }
    if interval_non_empty(lk, lv, hk, hv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) {
      if io >= iv_lk.len() || io >= iv_lv.len() || io >= iv_hk.len() || io >= iv_hv.len() { return NONE_IDX }
      iv_lk[io] = lk; iv_lv[io] = lv; iv_hk[io] = hk; iv_hv[io] = hv
      io = io + 1usize
    }
    if ch <= 0i32 { i = i + 1usize } else { j = j + 1usize }
  }
  if io == start_io { return VS_EMPTY_ID }
  vs_off[vid] = start_io; vs_len[vid] = io - start_io
  st[2usize] = io; st[3usize] = vid + 1usize
  vid
}

fn vs_difference(
  a: usize, b: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize], st: &mut [usize]
) -> usize
  requires st.len() >= 14usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_len.len() >= vs_off.len()
  requires vs_off.len() >= vs_len.len()
{
  if vs_is_empty(a, vs_len) { return VS_EMPTY_ID }
  if vs_is_empty(b, vs_len) { return a }
  if a == b { return VS_EMPTY_ID }
  if a < vs_len.len() && b < vs_len.len() && a < vs_off.len() && b < vs_off.len() && vs_len[a] == 1usize && vs_len[b] == 1usize {
    let oa: usize = vs_off[a]
    let ob: usize = vs_off[b]
    if oa < iv_lk.len() && ob < iv_lk.len() && oa < iv_lv.len() && ob < iv_lv.len() &&
       oa < iv_hk.len() && ob < iv_hk.len() && oa < iv_hv.len() && ob < iv_hv.len() {
      let alk: u8 = iv_lk[oa]; let alv: usize = iv_lv[oa]
      let ahk: u8 = iv_hk[oa]; let ahv: usize = iv_hv[oa]
      let blk: u8 = iv_lk[ob]; let blv: usize = iv_lv[ob]
      let bhk: u8 = iv_hk[ob]; let bhv: usize = iv_hv[ob]
      if hi_before_lo(ahk, ahv, blk, blv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) ||
         hi_before_lo(bhk, bhv, alk, alv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) {
        return a
      }
      let start_io: usize = st[2usize]
      let mut io: usize = start_io
      let vid: usize = st[3usize]
      if vid >= vs_off.len() || vid >= vs_len.len() { return NONE_IDX }
      if cmp_lo(alk, alv, blk, blv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) < 0i32 {
        if io >= iv_lk.len() || io >= iv_lv.len() || io >= iv_hk.len() || io >= iv_hv.len() { return NONE_IDX }
        iv_lk[io] = alk; iv_lv[io] = alv
        iv_hk[io] = bnd_flip_kind(blk); iv_hv[io] = blv
        io = io + 1usize
      }
      if cmp_hi(ahk, ahv, bhk, bhv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) > 0i32 {
        if io >= iv_lk.len() || io >= iv_lv.len() || io >= iv_hk.len() || io >= iv_hv.len() { return NONE_IDX }
        iv_lk[io] = bnd_flip_kind(bhk); iv_lv[io] = bhv
        iv_hk[io] = ahk; iv_hv[io] = ahv
        io = io + 1usize
      }
      if io == start_io { return VS_EMPTY_ID }
      vs_off[vid] = start_io; vs_len[vid] = io - start_io
      st[2usize] = io; st[3usize] = vid + 1usize
      return vid
    }
  }
  let cb: usize = vs_complement(b, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
  if cb == NONE_IDX { return NONE_IDX }
  vs_intersect(a, cb, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
}

fn vs_is_disjoint(
  a: usize, b: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &[u8], iv_lv: &[usize], iv_hk: &[u8], iv_hv: &[usize], vs_off: &[usize], vs_len: &[usize]
) -> bool
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires vs_off.len() >= vs_len.len()
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
{
  if vs_is_empty(a, vs_len) || vs_is_empty(b, vs_len) { return true }
  if a >= vs_len.len() || a >= vs_off.len() || b >= vs_len.len() || b >= vs_off.len() { return false }
  let oa: usize = vs_off[a]; let na: usize = vs_len[a]
  let ob: usize = vs_off[b]; let nb: usize = vs_len[b]
  let iv_cap: usize = iv_lk.len()
  if oa + na > iv_cap || ob + nb > iv_cap { return false }
  let mut i: usize = 0usize
  let mut j: usize = 0usize
  while i < na && j < nb {
    let ai: usize = oa + i
    let bj: usize = ob + j
    if ai >= iv_lk.len() || ai >= iv_lv.len() || ai >= iv_hk.len() || ai >= iv_hv.len() || bj >= iv_lk.len() || bj >= iv_lv.len() || bj >= iv_hk.len() || bj >= iv_hv.len() { return false }
    let alk: u8 = iv_lk[ai]; let alv: usize = iv_lv[ai]
    let ahk: u8 = iv_hk[ai]; let ahv: usize = iv_hv[ai]
    let blk: u8 = iv_lk[bj]; let blv: usize = iv_lv[bj]
    let bhk: u8 = iv_hk[bj]; let bhv: usize = iv_hv[bj]
    let mut lk: u8 = alk; let mut lv: usize = alv
    if cmp_lo(blk, blv, alk, alv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) > 0i32 { lk = blk; lv = blv }
    let mut hk: u8 = ahk; let mut hv: usize = ahv
    let ch: i32 = cmp_hi(ahk, ahv, bhk, bhv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen)
    if ch > 0i32 { hk = bhk; hv = bhv }
    if interval_non_empty(lk, lv, hk, hv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) { return false }
    if ch <= 0i32 { i = i + 1usize } else { j = j + 1usize }
  }
  true
}

fn hi_before_lo(
  hk: u8, hv: usize, lk: u8, lv: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize]
) -> bool
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  if hk == BND_UNBOUNDED || lk == BND_UNBOUNDED { return false }
  let c: i32 = semver_cmp(hv, lv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen)
  if c < 0i32 { return true }
  if c > 0i32 { return false }
  !(hk == BND_INCLUDED && lk == BND_INCLUDED)
}

fn vs_is_subset(
  a: usize, b: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &[u8], iv_lv: &[usize], iv_hk: &[u8], iv_hv: &[usize], vs_off: &[usize], vs_len: &[usize]
) -> bool
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires vs_off.len() >= vs_len.len()
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
{
  // Zero-alloc subset check: every interval of `a` must be covered by a single interval of `b`
  // (valid because intervals of `b` are coalesced and non-touching!)
  if a == b { return true }
  if vs_is_empty(a, vs_len) { return true }
  if vs_is_empty(b, vs_len) { return false }
  if a >= vs_len.len() || a >= vs_off.len() || b >= vs_len.len() || b >= vs_off.len() { return false }
  let oa: usize = vs_off[a]; let na: usize = vs_len[a]
  let ob: usize = vs_off[b]; let nb: usize = vs_len[b]
  let iv_cap: usize = iv_lk.len()
  if oa + na > iv_cap || ob + nb > iv_cap { return false }
  let mut j: usize = 0usize
  for i in 0usize..na {
    let ai: usize = oa + i
    if ai >= iv_lk.len() || ai >= iv_lv.len() || ai >= iv_hk.len() || ai >= iv_hv.len() { return false }
    let alk: u8 = iv_lk[ai]; let alv: usize = iv_lv[ai]
    let ahk: u8 = iv_hk[ai]; let ahv: usize = iv_hv[ai]
    while j < nb {
      let bj: usize = ob + j
      if bj >= iv_hk.len() || bj >= iv_hv.len() { return false }
      if !hi_before_lo(iv_hk[bj], iv_hv[bj], alk, alv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) { break }
      j = j + 1usize
    }
    if j >= nb { return false }
    let bj2: usize = ob + j
    if bj2 >= iv_lk.len() || bj2 >= iv_lv.len() || bj2 >= iv_hk.len() || bj2 >= iv_hv.len() { return false }
    if cmp_lo(iv_lk[bj2], iv_lv[bj2], alk, alv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) > 0i32 { return false }
    if cmp_hi(iv_hk[bj2], iv_hv[bj2], ahk, ahv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) < 0i32 { return false }
  }
  true
}

fn fmt_vs(
  vs: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &[u8], iv_lv: &[usize], iv_hk: &[u8], iv_hv: &[usize], vs_off: &[usize], vs_len: &[usize],
  dict: &[u8], doff: &[usize], dlen: &[usize],
  dst: &mut [u8], pos: usize
) -> usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  if vs_is_empty(vs, vs_len) { return buf_push_dict(dst, pos, dict, doff, dlen, D_NONE) }
  if vs_is_any(vs, vs_off, vs_len, iv_lk, iv_hk) { return buf_push_dict(dst, pos, dict, doff, dlen, D_ANY) }
  let o: usize = vs_off[vs]
  let n: usize = vs_len[vs]
  let mut p: usize = pos
  for i in 0usize..n {
    if i > 0usize { p = buf_push_dict(dst, p, dict, doff, dlen, D_OR) }
    let lk: u8 = iv_lk[o + i]; let lv: usize = iv_lv[o + i]
    let hk: u8 = iv_hk[o + i]; let hv: usize = iv_hv[o + i]
    if lk == BND_UNBOUNDED {
      let mut dk: usize = D_LT
      if hk == BND_INCLUDED { dk = D_LE }
      p = buf_push_dict(dst, p, dict, doff, dlen, dk)
      p = fmt_semver(hv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, dst, p)
    } else if hk == BND_UNBOUNDED {
      let mut dk: usize = D_GT
      if lk == BND_INCLUDED { dk = D_GE }
      p = buf_push_dict(dst, p, dict, doff, dlen, dk)
      p = fmt_semver(lv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, dst, p)
    } else if lk == BND_INCLUDED && hk == BND_INCLUDED && semver_cmp(lv, hv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) == 0i32 {
      p = buf_push_byte(dst, p, 61u8)
      p = fmt_semver(lv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, dst, p)
    } else {
      let mut dlk: usize = D_GT
      if lk == BND_INCLUDED { dlk = D_GE }
      p = buf_push_dict(dst, p, dict, doff, dlen, dlk)
      p = fmt_semver(lv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, dst, p)
      p = buf_push_dict(dst, p, dict, doff, dlen, D_COMMA)
      let mut dhk: usize = D_LT
      if hk == BND_INCLUDED { dhk = D_LE }
      p = buf_push_dict(dst, p, dict, doff, dlen, dhk)
      p = fmt_semver(hv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, dst, p)
    }
  }
  p
}

fn parse_single_comparator(
  buf: &[u8], off: usize, len: usize,
  spool: &mut [u8], sv_maj: &mut [u64], sv_min: &mut [u64], sv_pat: &mut [u64],
  sv_poff: &mut [usize], sv_plen: &mut [usize],
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize], st: &mut [usize]
) -> usize
  requires st.len() >= 14usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_len.len() >= vs_off.len()
  requires vs_off.len() >= vs_len.len()
{
  if len == 0usize || off >= buf.len() { return NONE_IDX }
  let c0: u8 = buf[off]
  if len == 1usize && c0 == 42u8 { return VS_ANY_ID }
  if len >= 2usize && off + 1usize < buf.len() {
    let c1: u8 = buf[off + 1usize]
    if c0 == 33u8 && c1 == 61u8 {
      let sv: usize = parse_semver(buf, off + 2usize, len - 2usize, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
      if sv == NONE_IDX { return NONE_IDX }
      let s1: usize = vs_singleton(sv, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
      if s1 == NONE_IDX { return NONE_IDX }
      return vs_complement(s1, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    }
    if c0 == 62u8 && c1 == 61u8 {
      let sv: usize = parse_semver(buf, off + 2usize, len - 2usize, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
      if sv == NONE_IDX { return NONE_IDX }
      return vs_new_one(BND_INCLUDED, sv, BND_UNBOUNDED, 0usize, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    }
    if c0 == 60u8 && c1 == 61u8 {
      let sv: usize = parse_semver(buf, off + 2usize, len - 2usize, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
      if sv == NONE_IDX { return NONE_IDX }
      return vs_new_one(BND_UNBOUNDED, 0usize, BND_INCLUDED, sv, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    }
  }
  if c0 == 62u8 {
    let sv: usize = parse_semver(buf, off + 1usize, len - 1usize, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    if sv == NONE_IDX { return NONE_IDX }
    return vs_new_one(BND_EXCLUDED, sv, BND_UNBOUNDED, 0usize, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
  }
  if c0 == 60u8 {
    let sv: usize = parse_semver(buf, off + 1usize, len - 1usize, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    if sv == NONE_IDX { return NONE_IDX }
    return vs_new_one(BND_UNBOUNDED, 0usize, BND_EXCLUDED, sv, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
  }
  if c0 == 61u8 {
    let sv: usize = parse_semver(buf, off + 1usize, len - 1usize, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    if sv == NONE_IDX { return NONE_IDX }
    return vs_singleton(sv, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
  }
  if c0 == 94u8 {
    let sv: usize = parse_semver(buf, off + 1usize, len - 1usize, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    if sv == NONE_IDX { return NONE_IDX }
    let maj: u64 = sv_unpack_maj(sv_maj[sv]); let mn: u64 = sv_min[sv]; let pat: u64 = sv_pat[sv]
    let up: usize = if maj > 0u64 {
      sv_new(maj + 1u64, 0u64, 0u64, 0usize, 1usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    } else if mn > 0u64 {
      sv_new(0u64, mn + 1u64, 0u64, 0usize, 1usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    } else {
      sv_new(0u64, 0u64, pat + 1u64, 0usize, 1usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    }
    if up == NONE_IDX { return NONE_IDX }
    return vs_new_one(BND_INCLUDED, sv, BND_EXCLUDED, up, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
  }
  if c0 == 126u8 {
    let sv: usize = parse_semver(buf, off + 1usize, len - 1usize, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    if sv == NONE_IDX { return NONE_IDX }
    let up: usize = sv_new(sv_unpack_maj(sv_maj[sv]), sv_min[sv] + 1u64, 0u64, 0usize, 1usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    if up == NONE_IDX { return NONE_IDX }
    return vs_new_one(BND_INCLUDED, sv, BND_EXCLUDED, up, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
  }
  if is_digit(c0) {
    let sv: usize = parse_semver(buf, off, len, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    if sv == NONE_IDX { return NONE_IDX }
    return vs_singleton(sv, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
  }
  NONE_IDX
}

fn is_ws(c: u8) -> bool { c == 32u8 || c == 9u8 || c == 13u8 || c == 10u8 }

fn parse_range(
  buf: &[u8], off: usize, raw_len: usize,
  spool: &mut [u8], sv_maj: &mut [u64], sv_min: &mut [u64], sv_pat: &mut [u64],
  sv_poff: &mut [usize], sv_plen: &mut [usize],
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize], st: &mut [usize]
) -> usize
  requires st.len() >= 14usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_len.len() >= vs_off.len()
  requires vs_off.len() >= vs_len.len()
{
  let mut a: usize = off
  let mut b: usize = off + raw_len
  while a < b && a < buf.len() && is_ws(buf[a]) { a = a + 1usize }
  while b > a && b - 1usize < buf.len() && is_ws(buf[b - 1usize]) { b = b - 1usize }
  if a >= b { return NONE_IDX }

  let mut acc: usize = VS_EMPTY_ID
  let mut pos: usize = a
  while true {
    // Find "||"
    let mut bar: usize = b
    let mut k: usize = pos
    while k + 1usize < b {
      if buf[k] == 124u8 && buf[k + 1usize] == 124u8 { bar = k; break }
      k = k + 1usize
    }
    let mut ba: usize = pos
    let mut bb: usize = bar
    while ba < bb && is_ws(buf[ba]) { ba = ba + 1usize }
    while bb > ba && is_ws(buf[bb - 1usize]) { bb = bb - 1usize }
    if ba >= bb { return NONE_IDX }

    let mut br_set: usize = VS_ANY_ID
    let mut i: usize = ba
    let mut any_tok: bool = false
    while i < bb {
      while i < bb && (is_ws(buf[i]) || buf[i] == 44u8) { i = i + 1usize }
      if i >= bb { break }
      let ts: usize = i
      while i < bb && !is_ws(buf[i]) && buf[i] != 44u8 { i = i + 1usize }
      let mut toff: usize = ts
      let mut tlen: usize = i - ts
      any_tok = true
      let mut neg: bool = false
      if tlen >= 1usize && buf[toff] == 33u8 && !(tlen >= 2usize && buf[toff + 1usize] == 61u8) {
        neg = true
        toff = toff + 1usize
        tlen = tlen - 1usize
      }
      let mut cs: usize = parse_single_comparator(buf, toff, tlen, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
      if cs == NONE_IDX { return NONE_IDX }
      if neg {
        cs = vs_complement(cs, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
        if cs == NONE_IDX { return NONE_IDX }
      }
      br_set = vs_intersect(br_set, cs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
      if br_set == NONE_IDX { return NONE_IDX }
    }
    if !any_tok { return NONE_IDX }
    acc = vs_union(acc, br_set, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    if acc == NONE_IDX { return NONE_IDX }
    if bar == b { break }
    pos = bar + 2usize
  }
  acc
}

// ============================================================================
// 4. PubGrub Terms, Partial Solution, Conflict Resolution, Explanation DAG
// ============================================================================

fn term_relation(
  p_pos: u8, p_vs: usize, t_pos: u8, t_vs: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &[u8], iv_lv: &[usize], iv_hk: &[u8], iv_hv: &[usize], vs_off: &[usize], vs_len: &[usize]
) -> i32
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires vs_off.len() >= vs_len.len()
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
{
  if p_vs == t_vs {
    if p_pos == t_pos { return REL_SUBSET }
    return REL_DISJOINT
  }
  if p_vs < vs_len.len() && t_vs < vs_len.len() && p_vs < vs_off.len() && t_vs < vs_off.len() && vs_len[p_vs] == 1usize {
    let op: usize = vs_off[p_vs]
    if op < iv_lk.len() && op < iv_lv.len() && op < iv_hk.len() && op < iv_hv.len() {
      let plk: u8 = iv_lk[op]; let plv: usize = iv_lv[op]
      let phk: u8 = iv_hk[op]; let phv: usize = iv_hv[op]
      // Ultra-fast singleton positive partial solution term (every decided package!)
      if p_pos != 0u8 && plk == BND_INCLUDED && phk == BND_INCLUDED && plv == phv {
        if vs_len[t_vs] == 1usize {
          let ot: usize = vs_off[t_vs]
          if ot < iv_lk.len() && ot < iv_lv.len() && ot < iv_hk.len() && ot < iv_hv.len() {
            let tlk: u8 = iv_lk[ot]; let tlv: usize = iv_lv[ot]
            let thk: u8 = iv_hk[ot]; let thv: usize = iv_hv[ot]
            let mut inside: bool = true
            if plv < sv_maj.len() {
              let pm: u64 = sv_maj[plv]
              if tlk != BND_UNBOUNDED {
                if tlv < sv_maj.len() {
                  let tm: u64 = sv_maj[tlv]
                  if (pm & tm) >= SV_TAG_PACKED && pm != tm {
                    if pm < tm { inside = false }
                  } else if (pm & tm) >= SV_TAG_PACKED && (pm & 1u64) != 0u64 {
                    if tlk == BND_EXCLUDED { inside = false }
                  } else {
                    let c: i32 = semver_cmp(plv, tlv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen)
                    if c < 0i32 || (c == 0i32 && tlk == BND_EXCLUDED) { inside = false }
                  }
                }
              }
              if inside && thk != BND_UNBOUNDED {
                if thv < sv_maj.len() {
                  let tm: u64 = sv_maj[thv]
                  if (pm & tm) >= SV_TAG_PACKED && pm != tm {
                    if pm > tm { inside = false }
                  } else if (pm & tm) >= SV_TAG_PACKED && (pm & 1u64) != 0u64 {
                    if thk == BND_EXCLUDED { inside = false }
                  } else {
                    let c: i32 = semver_cmp(plv, thv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen)
                    if c > 0i32 || (c == 0i32 && thk == BND_EXCLUDED) { inside = false }
                  }
                }
              }
            } else {
              inside = vs_contains(t_vs, plv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len)
            }
            if t_pos != 0u8 { return if inside { REL_SUBSET } else { REL_DISJOINT } }
            return if inside { REL_DISJOINT } else { REL_SUBSET }
          }
        } else {
          let inside: bool = vs_contains(t_vs, plv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len)
          if t_pos != 0u8 { return if inside { REL_SUBSET } else { REL_DISJOINT } }
          return if inside { REL_DISJOINT } else { REL_SUBSET }
        }
      }
      if vs_len[t_vs] == 1usize {
        let ot: usize = vs_off[t_vs]
        if ot < iv_lk.len() && ot < iv_lv.len() && ot < iv_hk.len() && ot < iv_hv.len() {
          let tlk: u8 = iv_lk[ot]; let tlv: usize = iv_lv[ot]
          let thk: u8 = iv_hk[ot]; let thv: usize = iv_hv[ot]
          if p_pos != 0u8 && t_pos != 0u8 {
            if cmp_lo(tlk, tlv, plk, plv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) <= 0i32 &&
               cmp_hi(thk, thv, phk, phv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) >= 0i32 {
              return REL_SUBSET
            }
            if hi_before_lo(phk, phv, tlk, tlv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) ||
               hi_before_lo(thk, thv, plk, plv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) {
              return REL_DISJOINT
            }
            return REL_OVERLAPPING
          }
          if p_pos != 0u8 && t_pos == 0u8 {
            if hi_before_lo(phk, phv, tlk, tlv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) ||
               hi_before_lo(thk, thv, plk, plv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) {
              return REL_SUBSET
            }
            if cmp_lo(tlk, tlv, plk, plv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) <= 0i32 &&
               cmp_hi(thk, thv, phk, phv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) >= 0i32 {
              return REL_DISJOINT
            }
            return REL_OVERLAPPING
          }
          if p_pos == 0u8 && t_pos != 0u8 {
            if cmp_lo(plk, plv, tlk, tlv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) <= 0i32 &&
               cmp_hi(phk, phv, thk, thv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) >= 0i32 {
              return REL_DISJOINT
            }
            return REL_OVERLAPPING
          }
          if cmp_lo(plk, plv, tlk, tlv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) <= 0i32 &&
             cmp_hi(phk, phv, thk, thv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) >= 0i32 {
            return REL_SUBSET
          }
          return REL_OVERLAPPING
        }
      }
    }
  }
  if p_pos != 0u8 && t_pos != 0u8 {
    if vs_is_subset(p_vs, t_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len) { return REL_SUBSET }
    if vs_is_disjoint(p_vs, t_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len) { return REL_DISJOINT }
    return REL_OVERLAPPING
  }
  if p_pos != 0u8 && t_pos == 0u8 {
    if vs_is_disjoint(p_vs, t_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len) { return REL_SUBSET }
    if vs_is_subset(p_vs, t_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len) { return REL_DISJOINT }
    return REL_OVERLAPPING
  }
  if p_pos == 0u8 && t_pos != 0u8 {
    if vs_is_subset(t_vs, p_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len) { return REL_DISJOINT }
    return REL_OVERLAPPING
  }
  if vs_is_subset(t_vs, p_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len) { return REL_SUBSET }
  REL_OVERLAPPING
}

fn term_intersect(
  a_pos: u8, a_vs: usize, b_pos: u8, b_vs: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize], st: &mut [usize],
  out_pos: &mut [u8], out_vs: &mut [usize]
) -> bool
  requires st.len() >= 14usize
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_len.len() >= vs_off.len()
  requires vs_off.len() >= vs_len.len()
  requires out_pos.len() >= 1usize
  requires out_vs.len() >= 1usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  if a_pos == b_pos && a_vs == b_vs {
    out_pos[0usize] = a_pos; out_vs[0usize] = a_vs; return true
  }
  if a_pos != 0u8 && b_pos != 0u8 {
    let v: usize = vs_intersect(a_vs, b_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    if v == NONE_IDX { return false }
    out_pos[0usize] = 1u8; out_vs[0usize] = v; return true
  }
  if a_pos != 0u8 && b_pos == 0u8 {
    let v: usize = vs_difference(a_vs, b_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    if v == NONE_IDX { return false }
    out_pos[0usize] = 1u8; out_vs[0usize] = v; return true
  }
  if a_pos == 0u8 && b_pos != 0u8 {
    let v: usize = vs_difference(b_vs, a_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    if v == NONE_IDX { return false }
    out_pos[0usize] = 1u8; out_vs[0usize] = v; return true
  }
  let v: usize = vs_union(a_vs, b_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
  if v == NONE_IDX { return false }
  out_pos[0usize] = 0u8; out_vs[0usize] = v; true
}

fn add_incompat2(
  p0: usize, pos0: u8, vs0: usize, p1: usize, pos1: u8, vs1: usize,
  cause: u8,
  inc_toff: &mut [usize], inc_tlen: &mut [usize], inc_cause: &mut [u8], inc_ca: &mut [usize], inc_cb: &mut [usize],
  it_pkg: &mut [usize], it_pos: &mut [u8], it_vs: &mut [usize],
  pkg_inc_head: &mut [usize], pinc_inc: &mut [usize], pinc_next: &mut [usize],
  st: &mut [usize]
) -> usize
  requires st.len() >= 14usize
  requires inc_tlen.len() >= inc_toff.len()
  requires inc_cause.len() >= inc_toff.len()
  requires inc_ca.len() >= inc_toff.len()
  requires inc_cb.len() >= inc_toff.len()
  requires it_pos.len() >= it_pkg.len()
  requires it_vs.len() >= it_pkg.len()
  requires pinc_next.len() >= pinc_inc.len()
{
  let id: usize = st[7usize]
  let toff: usize = st[8usize]
  let pn: usize = st[9usize]
  let toff1: usize = toff + 1usize
  let pn1: usize = pn + 1usize
  if id < inc_toff.len() && id < inc_tlen.len() && id < inc_cause.len() && id < inc_ca.len() && id < inc_cb.len() &&
     toff < it_pkg.len() && toff1 < it_pkg.len() &&
     toff < it_pos.len() && toff1 < it_pos.len() &&
     toff < it_vs.len() && toff1 < it_vs.len() &&
     pn < pinc_inc.len() && pn1 < pinc_inc.len() &&
     pn < pinc_next.len() && pn1 < pinc_next.len() &&
     p0 < pkg_inc_head.len() && p1 < pkg_inc_head.len() {
    inc_toff[id] = toff; inc_tlen[id] = 2usize
    inc_cause[id] = cause; inc_ca[id] = NONE_IDX; inc_cb[id] = NONE_IDX
    it_pkg[toff] = p0; it_pos[toff] = pos0; it_vs[toff] = vs0
    pinc_inc[pn] = id; pinc_next[pn] = pkg_inc_head[p0]; pkg_inc_head[p0] = pn
    it_pkg[toff1] = p1; it_pos[toff1] = pos1; it_vs[toff1] = vs1
    pinc_inc[pn1] = id; pinc_next[pn1] = pkg_inc_head[p1]; pkg_inc_head[p1] = pn1
    st[9usize] = pn + 2usize
    st[7usize] = id + 1usize
    st[8usize] = toff + 2usize
    return id
  }
  NONE_IDX
}

fn add_incompat(
  t_pkg: &[usize], t_pos: &[u8], t_vs: &[usize], n_terms: usize,
  cause: u8, ca: usize, cb: usize,
  inc_toff: &mut [usize], inc_tlen: &mut [usize], inc_cause: &mut [u8], inc_ca: &mut [usize], inc_cb: &mut [usize],
  it_pkg: &mut [usize], it_pos: &mut [u8], it_vs: &mut [usize],
  pkg_inc_head: &mut [usize], pinc_inc: &mut [usize], pinc_next: &mut [usize],
  st: &mut [usize]
) -> usize
  requires st.len() >= 14usize
  requires inc_tlen.len() >= inc_toff.len()
  requires inc_cause.len() >= inc_toff.len()
  requires inc_ca.len() >= inc_toff.len()
  requires inc_cb.len() >= inc_toff.len()
  requires it_pos.len() >= it_pkg.len()
  requires it_vs.len() >= it_pkg.len()
  requires pinc_next.len() >= pinc_inc.len()
{
  let id: usize = st[7usize]
  let toff: usize = st[8usize]
  let mut pn: usize = st[9usize]
  if id >= inc_toff.len() || id >= inc_tlen.len() || id >= inc_cause.len() || id >= inc_ca.len() || id >= inc_cb.len() { return NONE_IDX }
  if toff + n_terms > it_pkg.len() || toff + n_terms > it_pos.len() || toff + n_terms > it_vs.len() { return NONE_IDX }
  if pn + n_terms > pinc_inc.len() || pn + n_terms > pinc_next.len() { return NONE_IDX }
  inc_toff[id] = toff; inc_tlen[id] = n_terms
  inc_cause[id] = cause; inc_ca[id] = ca; inc_cb[id] = cb
  let toff1: usize = toff + 1usize
  if n_terms == 2usize && t_pkg.len() >= 2usize && t_pos.len() >= 2usize && t_vs.len() >= 2usize &&
     toff < it_pkg.len() && toff1 < it_pkg.len() &&
     toff < it_pos.len() && toff1 < it_pos.len() &&
     toff < it_vs.len() && toff1 < it_vs.len() &&
     pn < pinc_inc.len() && pn + 1usize < pinc_inc.len() &&
     pn < pinc_next.len() && pn + 1usize < pinc_next.len() {
    let p0: usize = t_pkg[0usize]
    let p1: usize = t_pkg[1usize]
    if p0 >= pkg_inc_head.len() || p1 >= pkg_inc_head.len() { return NONE_IDX }
    it_pkg[toff] = p0; it_pos[toff] = t_pos[0usize]; it_vs[toff] = t_vs[0usize]
    pinc_inc[pn] = id; pinc_next[pn] = pkg_inc_head[p0]; pkg_inc_head[p0] = pn
    let pn1: usize = pn + 1usize
    it_pkg[toff1] = p1; it_pos[toff1] = t_pos[1usize]; it_vs[toff1] = t_vs[1usize]
    pinc_inc[pn1] = id; pinc_next[pn1] = pkg_inc_head[p1]; pkg_inc_head[p1] = pn1
    pn = pn + 2usize
  } else {
    if n_terms <= t_pkg.len() && n_terms <= t_pos.len() && n_terms <= t_vs.len() &&
       toff + n_terms <= it_pkg.len() && toff + n_terms <= it_pos.len() && toff + n_terms <= it_vs.len() &&
       pn + n_terms <= pinc_inc.len() && pn + n_terms <= pinc_next.len() {
      for i in 0usize..n_terms {
        let p: usize = t_pkg[i]
        it_pkg[toff + i] = p
        it_pos[toff + i] = t_pos[i]
        it_vs[toff + i] = t_vs[i]
        if p >= pkg_inc_head.len() { return NONE_IDX }
        pinc_inc[pn] = id
        pinc_next[pn] = pkg_inc_head[p]
        pkg_inc_head[p] = pn
        pn = pn + 1usize
      }
    } else {
      return NONE_IDX
    }
  }
  st[9usize] = pn
  st[7usize] = id + 1usize
  st[8usize] = toff + n_terms
  id
}

fn add_assignment(
  pkg: usize, pos: u8, vs: usize, lvl: usize, is_dec: u8, cause: usize, vidx: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize],
  asgn_pkg: &mut [usize], asgn_pos: &mut [u8], asgn_vs: &mut [usize],
  asgn_lvl: &mut [usize], asgn_dec: &mut [u8], asgn_cause: &mut [usize], asgn_vidx: &mut [usize],
  pt_has: &mut [u8], pt_pos: &mut [u8], pt_vs: &mut [usize], decided_vidx: &mut [usize],
  st: &mut [usize], tmp_pos: &mut [u8], tmp_vs: &mut [usize]
) -> bool
  requires st.len() >= 14usize
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_len.len() >= vs_off.len()
  requires vs_off.len() >= vs_len.len()
  requires asgn_pos.len() >= asgn_pkg.len()
  requires asgn_vs.len() >= asgn_pkg.len()
  requires asgn_lvl.len() >= asgn_pkg.len()
  requires asgn_dec.len() >= asgn_pkg.len()
  requires asgn_cause.len() >= asgn_pkg.len()
  requires asgn_vidx.len() >= asgn_pkg.len()
  requires pt_pos.len() >= pt_has.len()
  requires pt_vs.len() >= pt_has.len()
  requires decided_vidx.len() >= pt_has.len()
  requires tmp_pos.len() >= 1usize
  requires tmp_vs.len() >= 1usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  let ai: usize = st[10usize]
  if ai < asgn_pkg.len() && ai < asgn_pos.len() && ai < asgn_vs.len() && ai < asgn_lvl.len() &&
     ai < asgn_dec.len() && ai < asgn_cause.len() && ai < asgn_vidx.len() &&
     pkg < pt_has.len() && pkg < pt_pos.len() && pkg < pt_vs.len() && pkg < decided_vidx.len() {
    asgn_pkg[ai] = pkg; asgn_pos[ai] = pos; asgn_vs[ai] = vs
    asgn_lvl[ai] = lvl; asgn_dec[ai] = is_dec; asgn_cause[ai] = cause; asgn_vidx[ai] = vidx
    st[10usize] = ai + 1usize
    if pt_has[pkg] == 0u8 {
      pt_has[pkg] = 1u8; pt_pos[pkg] = pos; pt_vs[pkg] = vs
    } else if !(pt_pos[pkg] == pos && pt_vs[pkg] == vs) {
      if !term_intersect(pt_pos[pkg], pt_vs[pkg], pos, vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st, tmp_pos, tmp_vs) {
        return false
      }
      pt_pos[pkg] = tmp_pos[0usize]; pt_vs[pkg] = tmp_vs[0usize]
    }
    if is_dec != 0u8 { decided_vidx[pkg] = vidx }
    return true
  }
  false
}

fn backtrack(
  target_lvl: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize],
  asgn_pkg: &[usize], asgn_pos: &[u8], asgn_vs: &[usize], asgn_lvl: &[usize], asgn_dec: &[u8], asgn_vidx: &[usize],
  pt_has: &mut [u8], pt_pos: &mut [u8], pt_vs: &mut [usize], decided_vidx: &mut [usize],
  st: &mut [usize], tmp_pos: &mut [u8], tmp_vs: &mut [usize]
) -> bool
  requires st.len() >= 14usize
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_len.len() >= vs_off.len()
  requires vs_off.len() >= vs_len.len()
  requires asgn_pos.len() >= asgn_pkg.len()
  requires asgn_vs.len() >= asgn_pkg.len()
  requires asgn_lvl.len() >= asgn_pkg.len()
  requires asgn_dec.len() >= asgn_pkg.len()
  requires asgn_vidx.len() >= asgn_pkg.len()
  requires pt_pos.len() >= pt_has.len()
  requires pt_vs.len() >= pt_has.len()
  requires decided_vidx.len() >= pt_has.len()
  requires tmp_pos.len() >= 1usize
  requires tmp_vs.len() >= 1usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  st[11usize] = target_lvl
  let mut n: usize = st[10usize]
  while n > 0usize && asgn_lvl[n - 1usize] > target_lvl {
    n = n - 1usize
  }
  st[10usize] = n
  let np: usize = st[4usize]
  if np <= pt_has.len() && np <= decided_vidx.len() {
    for p in 0usize..np {
      pt_has[p] = 0u8
      decided_vidx[p] = NONE_IDX
    }
  } else {
    return false
  }
  if n <= asgn_pkg.len() && n <= asgn_pos.len() && n <= asgn_vs.len() && n <= asgn_dec.len() && n <= asgn_vidx.len() {
    for i in 0usize..n {
      let p: usize = asgn_pkg[i]
      if p < pt_has.len() && p < pt_pos.len() && p < pt_vs.len() && p < decided_vidx.len() {
        if pt_has[p] == 0u8 {
          pt_has[p] = 1u8; pt_pos[p] = asgn_pos[i]; pt_vs[p] = asgn_vs[i]
        } else {
          if !term_intersect(pt_pos[p], pt_vs[p], asgn_pos[i], asgn_vs[i], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st, tmp_pos, tmp_vs) {
            return false
          }
          pt_pos[p] = tmp_pos[0usize]; pt_vs[p] = tmp_vs[0usize]
        }
        if asgn_dec[i] != 0u8 { decided_vidx[p] = asgn_vidx[i] }
      } else {
        return false
      }
    }
  } else {
    return false
  }
  true
}

fn find_satisfier(
  t_pkg: usize, t_pos: u8, t_vs: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize],
  asgn_pkg: &[usize], asgn_pos: &[u8], asgn_vs: &[usize], st: &mut [usize],
  tmp_pos: &mut [u8], tmp_vs: &mut [usize]
) -> usize
  requires st.len() >= 14usize
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_len.len() >= vs_off.len()
  requires vs_off.len() >= vs_len.len()
  requires asgn_pos.len() >= asgn_pkg.len()
  requires asgn_vs.len() >= asgn_pkg.len()
  requires tmp_pos.len() >= 1usize
  requires tmp_vs.len() >= 1usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  let n: usize = st[10usize]
  if n > asgn_pkg.len() { return 0usize }
  let mut has: bool = false
  let mut acc_pos: u8 = 0u8
  let mut acc_vs: usize = 0usize
  for i in 0usize..n {
    if i >= asgn_pkg.len() || i >= asgn_pos.len() || i >= asgn_vs.len() { break }
    if asgn_pkg[i] != t_pkg { continue }
    let ap: u8 = asgn_pos[i]
    let av: usize = asgn_vs[i]
    if !has {
      has = true; acc_pos = ap; acc_vs = av
    } else if !(ap == acc_pos && av == acc_vs) {
      let _ok: bool = term_intersect(acc_pos, acc_vs, ap, av, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st, tmp_pos, tmp_vs)
      acc_pos = tmp_pos[0usize]; acc_vs = tmp_vs[0usize]
    }
    if term_relation(acc_pos, acc_vs, t_pos, t_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len) == REL_SUBSET {
      return i
    }
  }
  0usize
}

fn resolve_conflict(
  init_inc_id: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize],
  inc_toff: &mut [usize], inc_tlen: &mut [usize], inc_cause: &mut [u8], inc_ca: &mut [usize], inc_cb: &mut [usize],
  it_pkg: &mut [usize], it_pos: &mut [u8], it_vs: &mut [usize],
  pkg_inc_head: &mut [usize], pinc_inc: &mut [usize], pinc_next: &mut [usize],
  asgn_pkg: &mut [usize], asgn_pos: &mut [u8], asgn_vs: &mut [usize],
  asgn_lvl: &mut [usize], asgn_dec: &mut [u8], asgn_cause: &mut [usize], asgn_vidx: &mut [usize],
  pt_has: &mut [u8], pt_pos: &mut [u8], pt_vs: &mut [usize], decided_vidx: &mut [usize],
  st: &mut [usize], tmp_pos: &mut [u8], tmp_vs: &mut [usize],
  m_pkg: &mut [usize], m_pos: &mut [u8], m_vs: &mut [usize]
) -> i32
  requires st.len() >= 14usize
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_len.len() >= vs_off.len()
  requires vs_off.len() >= vs_len.len()
  requires inc_tlen.len() >= inc_toff.len()
  requires inc_cause.len() >= inc_toff.len()
  requires inc_ca.len() >= inc_toff.len()
  requires inc_cb.len() >= inc_toff.len()
  requires it_pos.len() >= it_pkg.len()
  requires it_vs.len() >= it_pkg.len()
  requires pinc_next.len() >= pinc_inc.len()
  requires asgn_pos.len() >= asgn_pkg.len()
  requires asgn_vs.len() >= asgn_pkg.len()
  requires asgn_lvl.len() >= asgn_pkg.len()
  requires asgn_dec.len() >= asgn_pkg.len()
  requires asgn_cause.len() >= asgn_pkg.len()
  requires asgn_vidx.len() >= asgn_pkg.len()
  requires pt_pos.len() >= pt_has.len()
  requires pt_vs.len() >= pt_has.len()
  requires decided_vidx.len() >= pt_has.len()
  requires tmp_pos.len() >= 1usize
  requires tmp_vs.len() >= 1usize
  requires m_pos.len() >= m_pkg.len()
  requires m_vs.len() >= m_pkg.len()
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  // Returns: 0 = resolved (changed pkg in st[12usize]), 1 = UNSAT (root inc_id in st[12usize]), -1 = capacity err
  let mut inc_id: usize = init_inc_id
  while true {
    if inc_id >= inc_toff.len() || inc_id >= inc_tlen.len() { return -1i32 }
    let toff: usize = inc_toff[inc_id]
    let tlen: usize = inc_tlen[inc_id]
    if toff + tlen > it_pkg.len() || toff + tlen > it_pos.len() || toff + tlen > it_vs.len() { return -1i32 }
    if tlen == 0usize { st[12usize] = inc_id; return 1i32 }
    if tlen == 1usize && toff < it_pkg.len() && it_pkg[toff] == 0usize && toff < it_pos.len() && it_pos[toff] != 0u8 {
      st[12usize] = inc_id
      return 1i32
    }

    let mut mr_sat: usize = NONE_IDX
    let mut mr_tidx: usize = 0usize
    let mut prev_lvl: usize = 0usize
    for ti in 0usize..tlen {
      let sat_idx: usize = find_satisfier(
        it_pkg[toff + ti], it_pos[toff + ti], it_vs[toff + ti],
        spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen,
        iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len,
        asgn_pkg, asgn_pos, asgn_vs, st, tmp_pos, tmp_vs
      )
      if sat_idx >= asgn_lvl.len() { return -1i32 }
      if mr_sat == NONE_IDX || sat_idx > mr_sat {
        if mr_sat != NONE_IDX && mr_sat < asgn_lvl.len() {
          let lv: usize = asgn_lvl[mr_sat]
          if lv > prev_lvl { prev_lvl = lv }
        }
        mr_sat = sat_idx
        mr_tidx = ti
      } else {
        let lv: usize = asgn_lvl[sat_idx]
        if lv > prev_lvl { prev_lvl = lv }
      }
    }

    if mr_tidx >= tlen || mr_sat >= asgn_pos.len() || mr_sat >= asgn_vs.len() || mr_sat >= asgn_lvl.len() || mr_sat >= asgn_dec.len() || mr_sat >= asgn_cause.len() { return -1i32 }
    let mr_pkg: usize = it_pkg[toff + mr_tidx]
    let mr_pos: u8 = it_pos[toff + mr_tidx]
    let mr_vs: usize = it_vs[toff + mr_tidx]
    let sat_pos: u8 = asgn_pos[mr_sat]
    let sat_vs: usize = asgn_vs[mr_sat]
    let sat_lvl: usize = asgn_lvl[mr_sat]
    let sat_dec: u8 = asgn_dec[mr_sat]
    let sat_cause: usize = asgn_cause[mr_sat]

    // diff = term_difference(sat, mr) = term_intersect(sat, negate(mr))
    let mr_neg_pos: u8 = if mr_pos != 0u8 { 0u8 } else { 1u8 }
    if !term_intersect(sat_pos, sat_vs, mr_neg_pos, mr_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st, tmp_pos, tmp_vs) {
      return -1i32
    }
    let diff_pos: u8 = tmp_pos[0usize]
    let diff_vs: usize = tmp_vs[0usize]
    let has_diff: bool = !(diff_pos != 0u8 && vs_is_empty(diff_vs, vs_len))
    let diff_neg_pos: u8 = if diff_pos != 0u8 { 0u8 } else { 1u8 }

    if has_diff {
      let ps: usize = find_satisfier(
        mr_pkg, diff_neg_pos, diff_vs,
        spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen,
        iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len,
        asgn_pkg, asgn_pos, asgn_vs, st, tmp_pos, tmp_vs
      )
      if ps < asgn_lvl.len() {
        let plv: usize = asgn_lvl[ps]
        if plv > prev_lvl { prev_lvl = plv }
      }
    }

    if sat_dec != 0u8 || prev_lvl < sat_lvl {
      if !backtrack(prev_lvl, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, asgn_pkg, asgn_pos, asgn_vs, asgn_lvl, asgn_dec, asgn_vidx, pt_has, pt_pos, pt_vs, decided_vidx, st, tmp_pos, tmp_vs) {
        return -1i32
      }
      if !add_assignment(mr_pkg, mr_neg_pos, mr_vs, prev_lvl, 0u8, inc_id, NONE_IDX, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, asgn_pkg, asgn_pos, asgn_vs, asgn_lvl, asgn_dec, asgn_cause, asgn_vidx, pt_has, pt_pos, pt_vs, decided_vidx, st, tmp_pos, tmp_vs) {
        return -1i32
      }
      st[12usize] = mr_pkg
      return 0i32
    }

    // Merge inc and sat_cause (excluding mr_pkg; add diff_neg if has_diff)
    let mut mn: usize = 0usize
    for ti in 0usize..tlen {
      let tp: usize = it_pkg[toff + ti]
      if tp == mr_pkg { continue }
      if mn >= m_pkg.len() || mn >= m_pos.len() || mn >= m_vs.len() { return -1i32 }
      m_pkg[mn] = tp; m_pos[mn] = it_pos[toff + ti]; m_vs[mn] = it_vs[toff + ti]
      mn = mn + 1usize
    }
    let c_toff: usize = inc_toff[sat_cause]
    let c_tlen: usize = inc_tlen[sat_cause]
    for ti in 0usize..c_tlen {
      let ci: usize = c_toff + ti
      if ci >= it_pkg.len() || ci >= it_pos.len() || ci >= it_vs.len() { return -1i32 }
      let tp: usize = it_pkg[ci]
      if tp == mr_pkg { continue }
      let mut found: usize = NONE_IDX
      for k in 0usize..mn {
        if k < m_pkg.len() && m_pkg[k] == tp { found = k; break }
      }
      if found != NONE_IDX && found < m_pos.len() && found < m_vs.len() {
        if !term_intersect(m_pos[found], m_vs[found], it_pos[ci], it_vs[ci], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st, tmp_pos, tmp_vs) {
          return -1i32
        }
        m_pos[found] = tmp_pos[0usize]; m_vs[found] = tmp_vs[0usize]
      } else {
        if mn >= m_pkg.len() || mn >= m_pos.len() || mn >= m_vs.len() { return -1i32 }
        m_pkg[mn] = tp; m_pos[mn] = it_pos[ci]; m_vs[mn] = it_vs[ci]
        mn = mn + 1usize
      }
    }
    if has_diff {
      if mn >= m_pkg.len() || mn >= m_pos.len() || mn >= m_vs.len() { return -1i32 }
      m_pkg[mn] = mr_pkg; m_pos[mn] = diff_neg_pos; m_vs[mn] = diff_vs
      mn = mn + 1usize
    }
    // Insertion sort m_* by pkg id
    for ii in 1usize..mn {
      if ii >= m_pkg.len() || ii >= m_pos.len() || ii >= m_vs.len() { return -1i32 }
      let kp: usize = m_pkg[ii]; let kpos: u8 = m_pos[ii]; let kvs: usize = m_vs[ii]
      let mut jj: usize = ii
      while jj > 0usize {
        let jjm1: usize = jj - 1usize
        if jjm1 >= m_pkg.len() || jjm1 >= m_pos.len() || jjm1 >= m_vs.len() { break }
        if m_pkg[jjm1] <= kp { break }
        if jj >= m_pkg.len() || jj >= m_pos.len() || jj >= m_vs.len() { break }
        m_pkg[jj] = m_pkg[jjm1]; m_pos[jj] = m_pos[jjm1]; m_vs[jj] = m_vs[jjm1]
        jj = jjm1
      }
      if jj < m_pkg.len() && jj < m_pos.len() && jj < m_vs.len() {
        m_pkg[jj] = kp; m_pos[jj] = kpos; m_vs[jj] = kvs
      }
    }
    let nid: usize = add_incompat(m_pkg, m_pos, m_vs, mn, CAUSE_CONFLICT, inc_id, sat_cause, inc_toff, inc_tlen, inc_cause, inc_ca, inc_cb, it_pkg, it_pos, it_vs, pkg_inc_head, pinc_inc, pinc_next, st)
    if nid == NONE_IDX { return -1i32 }
    inc_id = nid
  }
  -1i32
}

fn propagate(
  init_pkg: usize,
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize],
  inc_toff: &mut [usize], inc_tlen: &mut [usize], inc_cause: &mut [u8], inc_ca: &mut [usize], inc_cb: &mut [usize],
  it_pkg: &mut [usize], it_pos: &mut [u8], it_vs: &mut [usize],
  pkg_inc_head: &mut [usize], pinc_inc: &mut [usize], pinc_next: &mut [usize],
  asgn_pkg: &mut [usize], asgn_pos: &mut [u8], asgn_vs: &mut [usize],
  asgn_lvl: &mut [usize], asgn_dec: &mut [u8], asgn_cause: &mut [usize], asgn_vidx: &mut [usize],
  pt_has: &mut [u8], pt_pos: &mut [u8], pt_vs: &mut [usize], decided_vidx: &mut [usize],
  st: &mut [usize], tmp_pos: &mut [u8], tmp_vs: &mut [usize],
  m_pkg: &mut [usize], m_pos: &mut [u8], m_vs: &mut [usize],
  changed_q: &mut [usize]
) -> i32
  requires st.len() >= 14usize
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_len.len() >= vs_off.len()
  requires vs_off.len() >= vs_len.len()
  requires inc_tlen.len() >= inc_toff.len()
  requires inc_cause.len() >= inc_toff.len()
  requires inc_ca.len() >= inc_toff.len()
  requires inc_cb.len() >= inc_toff.len()
  requires it_pos.len() >= it_pkg.len()
  requires it_vs.len() >= it_pkg.len()
  requires pinc_next.len() >= pinc_inc.len()
  requires asgn_pos.len() >= asgn_pkg.len()
  requires asgn_vs.len() >= asgn_pkg.len()
  requires asgn_lvl.len() >= asgn_pkg.len()
  requires asgn_dec.len() >= asgn_pkg.len()
  requires asgn_cause.len() >= asgn_pkg.len()
  requires asgn_vidx.len() >= asgn_pkg.len()
  requires pt_pos.len() >= pt_has.len()
  requires pt_vs.len() >= pt_has.len()
  requires decided_vidx.len() >= pt_has.len()
  requires tmp_pos.len() >= 1usize
  requires tmp_vs.len() >= 1usize
  requires m_pos.len() >= m_pkg.len()
  requires m_vs.len() >= m_pkg.len()
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  // Returns: 0 = ok, 1 = UNSAT (root inc_id in st[12usize]), -1 = capacity err
  let mut qlen: usize = 1usize
  if changed_q.len() < 1usize { return -1i32 }
  changed_q[0usize] = init_pkg
  while qlen > 0usize {
    qlen = qlen - 1usize
    let pkg: usize = if qlen < changed_q.len() { changed_q[qlen] } else { 0usize }
    if pkg >= pkg_inc_head.len() || pkg >= pt_has.len() || pkg >= pt_pos.len() || pkg >= pt_vs.len() { continue }
    let pkg_has: u8 = if pkg < pt_has.len() { pt_has[pkg] } else { 0u8 }
    let pkg_pos: u8 = if pkg < pt_pos.len() { pt_pos[pkg] } else { 0u8 }
    let pkg_vs: usize = if pkg < pt_vs.len() { pt_vs[pkg] } else { 0usize }
    let mut pkg_sing: bool = false
    let mut pkg_sv: usize = 0usize
    let mut pkg_sma: u64 = 0u64
    if pkg_has != 0u8 && pkg_pos != 0u8 && pkg_vs < vs_len.len() && pkg_vs < vs_off.len() {
      if vs_len[pkg_vs] == 1usize {
      let pop: usize = vs_off[pkg_vs]
      if pop < iv_lk.len() && pop < iv_hk.len() && pop < iv_lv.len() && pop < iv_hv.len() {
        if iv_lk[pop] == BND_INCLUDED && iv_hk[pop] == BND_INCLUDED && iv_lv[pop] == iv_hv[pop] {
        let psv: usize = iv_lv[pop]
        if psv < sv_maj.len() {
          let pma: u64 = sv_maj[psv]
          if pma >= SV_TAG_PACKED {
            pkg_sing = true
            pkg_sv = psv
            pkg_sma = pma
          }
        }
        }
      }
      }
    }
    let mut node: usize = pkg_inc_head[pkg]
    while node != NONE_IDX {
      if node >= pinc_inc.len() || node >= pinc_next.len() { break }
      let inc_id: usize = pinc_inc[node]
      let next_node: usize = pinc_next[node]
      if inc_id >= inc_toff.len() || inc_id >= inc_tlen.len() { break }
      let toff: usize = inc_toff[inc_id]
      let tlen: usize = inc_tlen[inc_id]
      let mut unsat_ti: usize = NONE_IDX
      let mut status: i32 = 0i32
      let toff1: usize = toff + 1usize
      if tlen == 2usize && toff < it_pkg.len() && toff1 < it_pkg.len() &&
         toff < it_pos.len() && toff1 < it_pos.len() && toff < it_vs.len() && toff1 < it_vs.len() {
        let mut self_ti: usize = toff
        let mut oth_ti: usize = toff1
        if it_pkg[oth_ti] == pkg {
          self_ti = toff1
          oth_ti = toff
        }
        let oth_pkg: usize = it_pkg[oth_ti]
        if pkg_has != 0u8 {
          let s_pos: u8 = it_pos[self_ti]
          let s_vs: usize = it_vs[self_ti]
          let mut r0: i32 = 0i32
          if s_vs == pkg_vs {
            r0 = if s_pos == pkg_pos { REL_SUBSET } else { REL_DISJOINT }
          } else if pkg_sing && s_vs < vs_len.len() && s_vs < vs_off.len() && vs_len[s_vs] == 1usize {
            let sot: usize = vs_off[s_vs]
            if sot < iv_lk.len() && sot < iv_lv.len() && sot < iv_hk.len() && sot < iv_hv.len() {
              let tlk: u8 = iv_lk[sot]; let tlv: usize = iv_lv[sot]
              let thk: u8 = iv_hk[sot]; let thv: usize = iv_hv[sot]
              let mut inside: bool = true
              if tlk != BND_UNBOUNDED {
                if tlv < sv_maj.len() {
                  let tm: u64 = sv_maj[tlv]
                  if tm >= SV_TAG_PACKED && pkg_sma != tm {
                    if pkg_sma < tm { inside = false }
                  } else if tm >= SV_TAG_PACKED && (pkg_sma & 1u64) != 0u64 {
                    if tlk == BND_EXCLUDED { inside = false }
                  } else {
                    let c: i32 = semver_cmp(pkg_sv, tlv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen)
                    if c < 0i32 || (c == 0i32 && tlk == BND_EXCLUDED) { inside = false }
                  }
                }
              }
              if inside && thk != BND_UNBOUNDED {
                if thv < sv_maj.len() {
                  let tm: u64 = sv_maj[thv]
                  if tm >= SV_TAG_PACKED && pkg_sma != tm {
                    if pkg_sma > tm { inside = false }
                  } else if tm >= SV_TAG_PACKED && (pkg_sma & 1u64) != 0u64 {
                    if thk == BND_EXCLUDED { inside = false }
                  } else {
                    let c: i32 = semver_cmp(pkg_sv, thv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen)
                    if c > 0i32 || (c == 0i32 && thk == BND_EXCLUDED) { inside = false }
                  }
                }
              }
              r0 = if s_pos != 0u8 { if inside { REL_SUBSET } else { REL_DISJOINT } } else { if inside { REL_DISJOINT } else { REL_SUBSET } }
            } else {
              r0 = term_relation(pkg_pos, pkg_vs, s_pos, s_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len)
            }
          } else {
            r0 = term_relation(pkg_pos, pkg_vs, s_pos, s_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len)
          }
          if r0 == REL_DISJOINT {
            node = next_node
            continue
          }
          if oth_pkg < pt_has.len() && oth_pkg < pt_pos.len() && oth_pkg < pt_vs.len() {
            if pt_has[oth_pkg] == 0u8 {
              if r0 == REL_SUBSET { unsat_ti = oth_ti - toff; status = 1i32 }
              else { status = 2i32 }
            } else {
              let r1: i32 = term_relation(pt_pos[oth_pkg], pt_vs[oth_pkg], it_pos[oth_ti], it_vs[oth_ti], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len)
              if r1 == REL_DISJOINT { status = 2i32 }
              else if r0 == REL_SUBSET {
                if r1 == REL_SUBSET { status = 0i32 }
                else { unsat_ti = oth_ti - toff; status = 1i32 }
              } else if r1 == REL_SUBSET {
                unsat_ti = self_ti - toff; status = 1i32
              } else {
                status = 2i32
              }
            }
          }
        } else if oth_pkg < pt_has.len() {
          if pt_has[oth_pkg] == 0u8 {
            status = 2i32
          } else {
            let r1: i32 = term_relation(pt_pos[oth_pkg], pt_vs[oth_pkg], it_pos[oth_ti], it_vs[oth_ti], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len)
            if r1 == REL_SUBSET { unsat_ti = self_ti - toff; status = 1i32 }
            else { status = 2i32 }
          }
        }
      } else {
        for ti in 0usize..tlen {
          let ti_idx: usize = toff + ti
          if ti_idx >= it_pkg.len() || ti_idx >= it_pos.len() || ti_idx >= it_vs.len() { break }
          let tp: usize = it_pkg[ti_idx]
          if tp >= pt_has.len() || tp >= pt_pos.len() || tp >= pt_vs.len() { break }
          if pt_has[tp] == 0u8 {
            if unsat_ti == NONE_IDX { unsat_ti = ti; status = 1i32 }
            else { status = 2i32; break }
          } else {
            let rel: i32 = term_relation(pt_pos[tp], pt_vs[tp], it_pos[ti_idx], it_vs[ti_idx], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len)
            if rel == REL_DISJOINT { status = 2i32; break }
            else if rel == REL_OVERLAPPING {
              if unsat_ti == NONE_IDX { unsat_ti = ti; status = 1i32 }
              else { status = 2i32; break }
            }
          }
        }
      }
      if status == 0i32 {
        let rc: i32 = resolve_conflict(
          inc_id, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen,
          iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len,
          inc_toff, inc_tlen, inc_cause, inc_ca, inc_cb,
          it_pkg, it_pos, it_vs, pkg_inc_head, pinc_inc, pinc_next,
          asgn_pkg, asgn_pos, asgn_vs, asgn_lvl, asgn_dec, asgn_cause, asgn_vidx,
          pt_has, pt_pos, pt_vs, decided_vidx, st, tmp_pos, tmp_vs, m_pkg, m_pos, m_vs
        )
        if rc != 0i32 { return rc }
        changed_q[0usize] = st[12usize]
        qlen = 1usize
        break
      } else if status == 1i32 && unsat_ti != NONE_IDX {
        let ui: usize = toff + unsat_ti
        if ui < it_pkg.len() && ui < it_pos.len() && ui < it_vs.len() {
          let dpkg: usize = it_pkg[ui]
          let dpos: u8 = if it_pos[ui] != 0u8 { 0u8 } else { 1u8 }
          let dvs: usize = it_vs[ui]
          if dpkg < pt_has.len() && dpkg < pt_pos.len() && dpkg < pt_vs.len() && pt_has[dpkg] == 0u8 {
            let ai: usize = st[10usize]
            if ai < asgn_pkg.len() && ai < asgn_pos.len() && ai < asgn_vs.len() && ai < asgn_lvl.len() && ai < asgn_dec.len() && ai < asgn_cause.len() && ai < asgn_vidx.len() {
              asgn_pkg[ai] = dpkg; asgn_pos[ai] = dpos; asgn_vs[ai] = dvs
              asgn_lvl[ai] = st[11usize]; asgn_dec[ai] = 0u8; asgn_cause[ai] = inc_id; asgn_vidx[ai] = NONE_IDX
              st[10usize] = ai + 1usize
              pt_has[dpkg] = 1u8; pt_pos[dpkg] = dpos; pt_vs[dpkg] = dvs
            } else {
              return -1i32
            }
          } else if !add_assignment(dpkg, dpos, dvs, st[11usize], 0u8, inc_id, NONE_IDX, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, asgn_pkg, asgn_pos, asgn_vs, asgn_lvl, asgn_dec, asgn_cause, asgn_vidx, pt_has, pt_pos, pt_vs, decided_vidx, st, tmp_pos, tmp_vs) {
            return -1i32
          }
          if qlen < changed_q.len() {
            changed_q[qlen] = dpkg
            qlen = qlen + 1usize
          }
        }
      }
      node = next_node
    }
  }
  0i32
}

fn ver_has_dep(
  ver_id: usize, target_dep_pkg: usize, target_vs: usize,
  ver_doff: &[usize], ver_dlen: &[usize], dep_pkg: &[usize], dep_vs: &[usize],
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &[u8], iv_lv: &[usize], iv_hk: &[u8], iv_hv: &[usize], vs_off: &[usize], vs_len: &[usize]
) -> bool
  requires ver_dlen.len() >= ver_doff.len()
  requires dep_vs.len() >= dep_pkg.len()
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires vs_off.len() >= vs_len.len()
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
{
  if ver_id >= ver_doff.len() { return false }
  let o: usize = ver_doff[ver_id]
  let n: usize = ver_dlen[ver_id]
  if o + n > dep_pkg.len() { return false }
  for i in 0usize..n {
    if dep_pkg[o + i] == target_dep_pkg {
      let dvs: usize = dep_vs[o + i]
      if dvs == target_vs || vs_equals(dvs, target_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len) {
        return true
      }
    }
  }
  false
}

fn choose_package_version(
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize],
  pkg_voff: &[usize], pkg_vlen: &[usize], ver_sv: &[usize], ver_doff: &[usize], ver_dlen: &[usize],
  dep_pkg: &[usize], dep_vs: &[usize],
  inc_toff: &mut [usize], inc_tlen: &mut [usize], inc_cause: &mut [u8], inc_ca: &mut [usize], inc_cb: &mut [usize],
  it_pkg: &mut [usize], it_pos: &mut [u8], it_vs: &mut [usize],
  pkg_inc_head: &mut [usize], pinc_inc: &mut [usize], pinc_next: &mut [usize],
  asgn_pkg: &mut [usize], asgn_pos: &mut [u8], asgn_vs: &mut [usize],
  asgn_lvl: &mut [usize], asgn_dec: &mut [u8], asgn_cause: &mut [usize], asgn_vidx: &mut [usize],
  pt_has: &mut [u8], pt_pos: &mut [u8], pt_vs: &mut [usize], decided_vidx: &mut [usize],
  st: &mut [usize], tmp_pos: &mut [u8], tmp_vs: &mut [usize],
  m_pkg: &mut [usize], m_pos: &mut [u8], m_vs: &mut [usize]
) -> i32
  requires st.len() >= 14usize
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_len.len() >= vs_off.len()
  requires vs_off.len() >= vs_len.len()
  requires inc_tlen.len() >= inc_toff.len()
  requires inc_cause.len() >= inc_toff.len()
  requires inc_ca.len() >= inc_toff.len()
  requires inc_cb.len() >= inc_toff.len()
  requires it_pos.len() >= it_pkg.len()
  requires it_vs.len() >= it_pkg.len()
  requires pinc_next.len() >= pinc_inc.len()
  requires asgn_pos.len() >= asgn_pkg.len()
  requires asgn_vs.len() >= asgn_pkg.len()
  requires asgn_lvl.len() >= asgn_pkg.len()
  requires asgn_dec.len() >= asgn_pkg.len()
  requires asgn_cause.len() >= asgn_pkg.len()
  requires asgn_vidx.len() >= asgn_pkg.len()
  requires pt_pos.len() >= pt_has.len()
  requires pt_vs.len() >= pt_has.len()
  requires decided_vidx.len() >= pt_has.len()
  requires pkg_vlen.len() >= pkg_voff.len()
  requires ver_doff.len() >= ver_sv.len()
  requires ver_dlen.len() >= ver_sv.len()
  requires dep_vs.len() >= dep_pkg.len()
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires ver_dlen.len() >= ver_doff.len()
  requires tmp_pos.len() >= 1usize
  requires tmp_vs.len() >= 1usize
  requires m_pos.len() >= m_pkg.len()
  requires m_vs.len() >= m_pkg.len()
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  // Returns: 0 = done, 1 = continue (chosen pkg in st[12usize]), -1 = capacity err
  let np: usize = st[4usize]
  let mut best_pkg: usize = NONE_IDX
  let mut best_cnt: usize = NONE_IDX
  let mut best_vi: usize = NONE_IDX

  for p in 0usize..np {
    if p >= decided_vidx.len() || p >= pt_has.len() || p >= pt_pos.len() || p >= pt_vs.len() || p >= pkg_voff.len() || p >= pkg_vlen.len() { break }
    if decided_vidx[p] != NONE_IDX { continue }
    if pt_has[p] == 0u8 || pt_pos[p] == 0u8 { continue }
    let vo: usize = pkg_voff[p]
    let vn: usize = pkg_vlen[p]
    let pvs: usize = pt_vs[p]
    let mut cnt: usize = 0usize
    let mut hi_vi: usize = NONE_IDX
    let mut aborted: bool = false
    if pvs < vs_len.len() && pvs < vs_off.len() && vs_len[pvs] == 1usize && vo + vn <= ver_sv.len() {
      let o: usize = vs_off[pvs]
      if o < iv_lk.len() && o < iv_lv.len() && o < iv_hk.len() && o < iv_hv.len() {
        let lk: u8 = iv_lk[o]
        let lv: usize = iv_lv[o]
        let hk: u8 = iv_hk[o]
        let hv: usize = iv_hv[o]
        let lma: u64 = if lk != BND_UNBOUNDED && lv < sv_maj.len() { sv_maj[lv] } else { 0u64 }
        let hma: u64 = if hk != BND_UNBOUNDED && hv < sv_maj.len() { sv_maj[hv] } else { 0u64 }
        let lo_exact: bool = lk == BND_UNBOUNDED || (lma >= SV_TAG_PACKED && (lma & 1u64) != 0u64)
        let hi_zero_pre: bool = if hk == BND_EXCLUDED && hma >= SV_TAG_PACKED && (hma & 1u64) == 0u64 && hv < sv_plen.len() && hv < sv_poff.len() { if sv_plen[hv] == 1usize { let hpo: usize = sv_poff[hv]; hpo < spool.len() && spool[hpo] == 48u8 } else { false } } else { false }
        let hi_exact: bool = hk == BND_UNBOUNDED || (hma >= SV_TAG_PACKED && ((hma & 1u64) != 0u64 || hi_zero_pre))
        if lk == BND_UNBOUNDED && hk == BND_UNBOUNDED {
          if vn >= best_cnt { aborted = true }
          else if vn > 0usize { cnt = vn; hi_vi = vn - 1usize }
        } else if lo_exact && hi_exact {
          let mut lo_key: u64 = lma
          if lk == BND_UNBOUNDED { lo_key = SV_TAG_PACKED }
          else if lk == BND_EXCLUDED { lo_key = lma + 1u64 }
          let mut hi_key: u64 = hma
          if hk == BND_UNBOUNDED { hi_key = 0xffffffffffffffffu64 }
          else if hk == BND_EXCLUDED { hi_key = hma - 1u64 }
          for vi in 0usize..vn {
            let sv: usize = ver_sv[vo + vi]
            let mut ok: bool = false
            if sv < sv_maj.len() {
              let sma: u64 = sv_maj[sv]
              if sma >= SV_TAG_PACKED {
                if sma > hi_key { break }
                ok = sma >= lo_key
              } else {
                ok = vs_contains(pvs, sv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len)
              }
            } else {
              ok = vs_contains(pvs, sv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len)
            }
            if ok {
              cnt = cnt + 1usize
              if cnt >= best_cnt { aborted = true; break }
              hi_vi = vi
            }
          }
        } else {
          for vi in 0usize..vn {
            if vs_contains(pvs, ver_sv[vo + vi], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len) {
              cnt = cnt + 1usize
              if cnt >= best_cnt { aborted = true; break }
              hi_vi = vi
            }
          }
        }
      }
    } else {
      for vi in 0usize..vn {
        if vs_contains(pvs, ver_sv[vo + vi], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len) {
          cnt = cnt + 1usize
          if cnt >= best_cnt { aborted = true; break }
          hi_vi = vi
        }
      }
    }
    if !aborted && cnt < best_cnt {
      best_cnt = cnt
      best_pkg = p
      best_vi = hi_vi
      if cnt == 0usize { break }
    }
  }

  if best_pkg == NONE_IDX || best_pkg >= pkg_voff.len() || best_pkg >= pkg_vlen.len() || best_pkg >= pt_has.len() || best_pkg >= pt_pos.len() || best_pkg >= pt_vs.len() || best_pkg >= decided_vidx.len() { return 0i32 }
  if best_cnt == 0usize {
    m_pkg[0usize] = best_pkg; m_pos[0usize] = 1u8; m_vs[0usize] = pt_vs[best_pkg]
    if add_incompat(m_pkg, m_pos, m_vs, 1usize, CAUSE_NO_VERSIONS, NONE_IDX, NONE_IDX, inc_toff, inc_tlen, inc_cause, inc_ca, inc_cb, it_pkg, it_pos, it_vs, pkg_inc_head, pinc_inc, pinc_next, st) == NONE_IDX {
      return -1i32
    }
    st[12usize] = best_pkg
    return 1i32
  }

  let vo: usize = pkg_voff[best_pkg]
  let vn: usize = pkg_vlen[best_pkg]
  let ver_id: usize = vo + best_vi
  if ver_id >= ver_doff.len() || ver_id >= ver_dlen.len() || ver_id >= ver_sv.len() { return -1i32 }
  let doff: usize = ver_doff[ver_id]
  let dlen: usize = ver_dlen[ver_id]
  if doff + dlen > dep_pkg.len() { return -1i32 }
  let mut conflict_imm: bool = false

  for di in 0usize..dlen {
    let dp: usize = dep_pkg[doff + di]
    let dvs: usize = dep_vs[doff + di]
    let mut lo_i: usize = best_vi
    while lo_i > 0usize {
      if ver_has_dep(vo + lo_i - 1usize, dp, dvs, ver_doff, ver_dlen, dep_pkg, dep_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len) {
        lo_i = lo_i - 1usize
      } else { break }
    }
    let mut hi_i: usize = best_vi
    while hi_i + 1usize < vn {
      if ver_has_dep(vo + hi_i + 1usize, dp, dvs, ver_doff, ver_dlen, dep_pkg, dep_vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len) {
        hi_i = hi_i + 1usize
      } else { break }
    }
    let lk: u8 = if lo_i == 0usize { BND_UNBOUNDED } else { BND_INCLUDED }
    let lv: usize = if lo_i == 0usize { 0usize } else { ver_sv[vo + lo_i] }
    let hk: u8 = if hi_i + 1usize == vn { BND_UNBOUNDED } else { BND_EXCLUDED }
    let hv: usize = if hi_i + 1usize == vn { 0usize } else { ver_sv[vo + hi_i + 1usize] }
    let pvs: usize = vs_new_one(lk, lv, hk, hv, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    if pvs == NONE_IDX { return -1i32 }

    if pt_has[dp] != 0u8 && term_relation(pt_pos[dp], pt_vs[dp], 0u8, dvs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len) == REL_SUBSET {
      conflict_imm = true
    }
    let irc: usize = if best_pkg < dp {
      add_incompat2(best_pkg, 1u8, pvs, dp, 0u8, dvs, CAUSE_DEP, inc_toff, inc_tlen, inc_cause, inc_ca, inc_cb, it_pkg, it_pos, it_vs, pkg_inc_head, pinc_inc, pinc_next, st)
    } else {
      add_incompat2(dp, 0u8, dvs, best_pkg, 1u8, pvs, CAUSE_DEP, inc_toff, inc_tlen, inc_cause, inc_ca, inc_cb, it_pkg, it_pos, it_vs, pkg_inc_head, pinc_inc, pinc_next, st)
    }
    if irc == NONE_IDX { return -1i32 }
  }

  if !conflict_imm {
    st[11usize] = st[11usize] + 1usize
    let svs: usize = vs_singleton(ver_sv[ver_id], iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    if svs == NONE_IDX { return -1i32 }
    let ai: usize = st[10usize]
    if ai < asgn_pkg.len() && ai < asgn_pos.len() && ai < asgn_vs.len() && ai < asgn_lvl.len() &&
       ai < asgn_dec.len() && ai < asgn_cause.len() && ai < asgn_vidx.len() {
      asgn_pkg[ai] = best_pkg; asgn_pos[ai] = 1u8; asgn_vs[ai] = svs
      asgn_lvl[ai] = st[11usize]; asgn_dec[ai] = 1u8; asgn_cause[ai] = NONE_IDX; asgn_vidx[ai] = best_vi
      st[10usize] = ai + 1usize
      pt_has[best_pkg] = 1u8; pt_pos[best_pkg] = 1u8; pt_vs[best_pkg] = svs
      decided_vidx[best_pkg] = best_vi
    } else {
      return -1i32
    }
  }
  st[12usize] = best_pkg
  1i32
}

fn solve_pubgrub(
  spool: &[u8], sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize],
  pkg_voff: &[usize], pkg_vlen: &[usize], ver_sv: &[usize], ver_doff: &[usize], ver_dlen: &[usize],
  dep_pkg: &[usize], dep_vs: &[usize],
  inc_toff: &mut [usize], inc_tlen: &mut [usize], inc_cause: &mut [u8], inc_ca: &mut [usize], inc_cb: &mut [usize],
  it_pkg: &mut [usize], it_pos: &mut [u8], it_vs: &mut [usize],
  pkg_inc_head: &mut [usize], pinc_inc: &mut [usize], pinc_next: &mut [usize],
  asgn_pkg: &mut [usize], asgn_pos: &mut [u8], asgn_vs: &mut [usize],
  asgn_lvl: &mut [usize], asgn_dec: &mut [u8], asgn_cause: &mut [usize], asgn_vidx: &mut [usize],
  pt_has: &mut [u8], pt_pos: &mut [u8], pt_vs: &mut [usize], decided_vidx: &mut [usize],
  st: &mut [usize], tmp_pos: &mut [u8], tmp_vs: &mut [usize],
  m_pkg: &mut [usize], m_pos: &mut [u8], m_vs: &mut [usize],
  changed_q: &mut [usize], dfs_col: &mut [u8], dfs_u: &mut [usize], dfs_di: &mut [usize]
) -> i32
  requires st.len() >= 14usize
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_len.len() >= vs_off.len()
  requires vs_off.len() >= vs_len.len()
  requires inc_tlen.len() >= inc_toff.len()
  requires inc_cause.len() >= inc_toff.len()
  requires inc_ca.len() >= inc_toff.len()
  requires inc_cb.len() >= inc_toff.len()
  requires it_pos.len() >= it_pkg.len()
  requires it_vs.len() >= it_pkg.len()
  requires pinc_next.len() >= pinc_inc.len()
  requires asgn_pos.len() >= asgn_pkg.len()
  requires asgn_vs.len() >= asgn_pkg.len()
  requires asgn_lvl.len() >= asgn_pkg.len()
  requires asgn_dec.len() >= asgn_pkg.len()
  requires asgn_cause.len() >= asgn_pkg.len()
  requires asgn_vidx.len() >= asgn_pkg.len()
  requires pt_pos.len() >= pt_has.len()
  requires pt_vs.len() >= pt_has.len()
  requires decided_vidx.len() >= pt_has.len()
  requires pkg_vlen.len() >= pkg_voff.len()
  requires ver_doff.len() >= ver_sv.len()
  requires ver_dlen.len() >= ver_sv.len()
  requires dep_vs.len() >= dep_pkg.len()
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires ver_dlen.len() >= ver_doff.len()
  requires tmp_pos.len() >= 1usize
  requires tmp_vs.len() >= 1usize
  requires m_pos.len() >= m_pkg.len()
  requires m_vs.len() >= m_pkg.len()
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  let np: usize = st[4usize]
  st[7usize] = 0usize; st[8usize] = 0usize; st[9usize] = 0usize
  st[10usize] = 0usize; st[11usize] = 0usize; st[12usize] = NONE_IDX
  if np <= pkg_inc_head.len() && np <= pt_has.len() && np <= decided_vidx.len() && np <= dfs_col.len() {
    for p in 0usize..np {
      pkg_inc_head[p] = NONE_IDX
      pt_has[p] = 0u8
      decided_vidx[p] = NONE_IDX
    }
  } else {
    return ERR_CAPACITY
  }

  let root_p0: usize = if 0usize < pkg_voff.len() { pkg_voff[0usize] } else { 0usize }
  if root_p0 >= ver_sv.len() || root_p0 >= ver_doff.len() || root_p0 >= ver_dlen.len() { return ERR_CAPACITY }
  let root_sv: usize = ver_sv[root_p0]
  let root_vs: usize = vs_singleton(root_sv, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
  if root_vs == NONE_IDX { return ERR_CAPACITY }
  if !add_assignment(0usize, 1u8, root_vs, 0usize, 1u8, NONE_IDX, 0usize, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, asgn_pkg, asgn_pos, asgn_vs, asgn_lvl, asgn_dec, asgn_cause, asgn_vidx, pt_has, pt_pos, pt_vs, decided_vidx, st, tmp_pos, tmp_vs) {
    return ERR_CAPACITY
  }
  let rdoff: usize = ver_doff[root_p0]
  let rdlen: usize = ver_dlen[root_p0]
  if rdoff + rdlen > dep_pkg.len() || rdoff + rdlen > dep_vs.len() { return ERR_CAPACITY }
  for di in 0usize..rdlen {
    if add_incompat2(0usize, 1u8, root_vs, dep_pkg[rdoff + di], 0u8, dep_vs[rdoff + di], CAUSE_DEP, inc_toff, inc_tlen, inc_cause, inc_ca, inc_cb, it_pkg, it_pos, it_vs, pkg_inc_head, pinc_inc, pinc_next, st) == NONE_IDX {
      return ERR_CAPACITY
    }
  }

  let mut next_pkg: usize = 0usize
  while true {
    let prc: i32 = propagate(
      next_pkg, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen,
      iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len,
      inc_toff, inc_tlen, inc_cause, inc_ca, inc_cb,
      it_pkg, it_pos, it_vs, pkg_inc_head, pinc_inc, pinc_next,
      asgn_pkg, asgn_pos, asgn_vs, asgn_lvl, asgn_dec, asgn_cause, asgn_vidx,
      pt_has, pt_pos, pt_vs, decided_vidx, st, tmp_pos, tmp_vs, m_pkg, m_pos, m_vs, changed_q
    )
    if prc == 1i32 { return ERR_UNSAT }
    if prc < 0i32 { return ERR_CAPACITY }

    let crc: i32 = choose_package_version(
      spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen,
      iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len,
      pkg_voff, pkg_vlen, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs,
      inc_toff, inc_tlen, inc_cause, inc_ca, inc_cb,
      it_pkg, it_pos, it_vs, pkg_inc_head, pinc_inc, pinc_next,
      asgn_pkg, asgn_pos, asgn_vs, asgn_lvl, asgn_dec, asgn_cause, asgn_vidx,
      pt_has, pt_pos, pt_vs, decided_vidx, st, tmp_pos, tmp_vs, m_pkg, m_pos, m_vs
    )
    if crc < 0i32 { return ERR_CAPACITY }
    if crc == 0i32 { break }
    next_pkg = st[12usize]
  }

  // 3-color DFS cycle detection on resolved dependency graph
  if np <= dfs_col.len() {
    for p in 0usize..np { dfs_col[p] = 0u8 }
  }
  let mut sp: usize = 1usize
  if dfs_u.len() == 0usize || dfs_di.len() == 0usize || dfs_col.len() == 0usize { return ERR_CAPACITY }
  dfs_u[0usize] = 0usize; dfs_di[0usize] = 0usize; dfs_col[0usize] = 1u8
  while sp > 0usize {
    let top: usize = sp - 1usize
    if top >= dfs_u.len() || top >= dfs_di.len() { return ERR_CAPACITY }
    let u: usize = dfs_u[top]
    let di: usize = dfs_di[top]
    if u >= decided_vidx.len() || u >= dfs_col.len() || u >= pkg_voff.len() { return ERR_CAPACITY }
    let vi: usize = decided_vidx[u]
    if vi == NONE_IDX {
      dfs_col[u] = 2u8
      sp = top
      continue
    }
    let vid: usize = pkg_voff[u] + vi
    if vid >= ver_dlen.len() || vid >= ver_doff.len() { return ERR_CAPACITY }
    let dn: usize = ver_dlen[vid]
    if di < dn {
      dfs_di[top] = di + 1usize
      let didx: usize = ver_doff[vid] + di
      if didx >= dep_pkg.len() { return ERR_CAPACITY }
      let w: usize = dep_pkg[didx]
      if w >= dfs_col.len() { return ERR_CAPACITY }
      if dfs_col[w] == 1u8 {
        st[12usize] = w
        return ERR_CYCLE
      }
      if dfs_col[w] == 0u8 {
        dfs_col[w] = 1u8
        if sp < dfs_u.len() && sp < dfs_di.len() {
          dfs_u[sp] = w; dfs_di[sp] = 0usize
          sp = sp + 1usize
        }
      }
    } else {
      dfs_col[u] = 2u8
      sp = top
    }
  }
  OK
}

// ============================================================================
// 5. English Error Explanation (Derivation DAG) & Lockfile Formatter
// ============================================================================

fn fmt_term_pos(
  pkg: usize, vs: usize,
  spool: &[u8], pkg_noff: &[usize], pkg_nlen: &[usize],
  sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &[u8], iv_lv: &[usize], iv_hk: &[u8], iv_hv: &[usize], vs_off: &[usize], vs_len: &[usize],
  dict: &[u8], doff: &[usize], dlen: &[usize],
  dst: &mut [u8], pos: usize
) -> usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  if vs_is_any(vs, vs_off, vs_len, iv_lk, iv_hk) {
    let p: usize = buf_push_dict(dst, pos, dict, doff, dlen, D_ANY_VER)
    return buf_push_slice(dst, p, spool, pkg_noff[pkg], pkg_nlen[pkg])
  }
  let mut p: usize = buf_push_slice(dst, pos, spool, pkg_noff[pkg], pkg_nlen[pkg])
  p = buf_push_byte(dst, p, 32u8)
  fmt_vs(vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, dict, doff, dlen, dst, p)
}

fn fmt_incompat_simple(
  inc_id: usize,
  spool: &[u8], pkg_noff: &[usize], pkg_nlen: &[usize], pkg_vlen: &[usize],
  sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &[u8], iv_lv: &[usize], iv_hk: &[u8], iv_hv: &[usize], vs_off: &[usize], vs_len: &[usize],
  inc_toff: &[usize], inc_tlen: &[usize], inc_cause: &[u8],
  it_pkg: &[usize], it_pos: &[u8], it_vs: &[usize],
  dict: &[u8], doff: &[usize], dlen: &[usize],
  dst: &mut [u8], pos: usize
) -> usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  if inc_id >= inc_toff.len() || inc_id >= inc_tlen.len() || inc_id >= inc_cause.len() { return pos }
  let toff: usize = inc_toff[inc_id]
  let tlen: usize = inc_tlen[inc_id]
  let cause: u8 = inc_cause[inc_id]
  if cause == CAUSE_NO_VERSIONS {
    if toff >= it_pkg.len() || toff >= it_vs.len() { return pos }
    let p0: usize = it_pkg[toff]
    if p0 >= pkg_vlen.len() || p0 >= pkg_noff.len() || p0 >= pkg_nlen.len() { return pos }
    if pkg_vlen[p0] == 0usize {
      let mut p: usize = buf_push_dict(dst, pos, dict, doff, dlen, D_PACKAGE)
      p = buf_push_slice(dst, p, spool, pkg_noff[p0], pkg_nlen[p0])
      return buf_push_dict(dst, p, dict, doff, dlen, D_NO_EXIST)
    }
    let mut p: usize = buf_push_dict(dst, pos, dict, doff, dlen, D_NO_VERS)
    p = buf_push_slice(dst, p, spool, pkg_noff[p0], pkg_nlen[p0])
    p = buf_push_dict(dst, p, dict, doff, dlen, D_MATCH)
    return fmt_vs(it_vs[toff], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, dict, doff, dlen, dst, p)
  }
  if cause == CAUSE_DEP {
    let toff1: usize = toff + 1usize
    if toff >= it_pos.len() || toff1 >= it_pkg.len() || toff1 >= it_vs.len() { return pos }
    let pos0: bool = it_pos[toff] != 0u8
    let pi: usize = if pos0 { toff } else { toff1 }
    let di: usize = if pos0 { toff1 } else { toff }
    if pi >= it_pkg.len() || pi >= it_vs.len() || di >= it_pkg.len() || di >= it_vs.len() { return pos }
    let mut p: usize = fmt_term_pos(it_pkg[pi], it_vs[pi], spool, pkg_noff, pkg_nlen, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, dict, doff, dlen, dst, pos)
    p = buf_push_dict(dst, p, dict, doff, dlen, D_DEPENDS)
    return fmt_term_pos(it_pkg[di], it_vs[di], spool, pkg_noff, pkg_nlen, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, dict, doff, dlen, dst, p)
  }
  if tlen == 0usize { return buf_push_dict(dst, pos, dict, doff, dlen, D_FAILED) }
  if toff >= it_pkg.len() || toff >= it_pos.len() || toff >= it_vs.len() { return pos }
  if tlen == 1usize {
    if it_pkg[toff] == 0usize && it_pos[toff] != 0u8 {
      return buf_push_dict(dst, pos, dict, doff, dlen, D_FAILED)
    }
    let mut p: usize = fmt_term_pos(it_pkg[toff], it_vs[toff], spool, pkg_noff, pkg_nlen, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, dict, doff, dlen, dst, pos)
    return buf_push_dict(dst, p, dict, doff, dlen, if it_pos[toff] != 0u8 { D_FORBID } else { D_REQD })
  }
  if tlen == 2usize {
    let toff1: usize = toff + 1usize
    if toff1 >= it_pos.len() || toff1 >= it_pkg.len() || toff1 >= it_vs.len() { return pos }
    let p0: u8 = it_pos[toff]; let p1: u8 = it_pos[toff1]
    if p0 != 0u8 || p1 != 0u8 {
      let ai: usize = if p0 == 0u8 && p1 != 0u8 { toff1 } else { toff }
      let bi: usize = if p0 == 0u8 && p1 != 0u8 { toff } else { toff1 }
      let sep: usize = if p0 != 0u8 && p1 != 0u8 { D_INCOMP_WITH } else { D_REQS }
      if ai >= it_pkg.len() || ai >= it_vs.len() || bi >= it_pkg.len() || bi >= it_vs.len() { return pos }
      let mut p: usize = fmt_term_pos(it_pkg[ai], it_vs[ai], spool, pkg_noff, pkg_nlen, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, dict, doff, dlen, dst, pos)
      p = buf_push_dict(dst, p, dict, doff, dlen, sep)
      return fmt_term_pos(it_pkg[bi], it_vs[bi], spool, pkg_noff, pkg_nlen, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, dict, doff, dlen, dst, p)
    }
  }
  let mut p: usize = pos
  for i in 0usize..tlen {
    let idx: usize = toff + i
    if idx >= it_pos.len() || idx >= it_pkg.len() || idx >= it_vs.len() { return p }
    if i > 0usize { p = buf_push_dict(dst, p, dict, doff, dlen, D_AND) }
    if it_pos[idx] == 0u8 { p = buf_push_dict(dst, p, dict, doff, dlen, D_NOT) }
    p = fmt_term_pos(it_pkg[idx], it_vs[idx], spool, pkg_noff, pkg_nlen, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, dict, doff, dlen, dst, p)
  }
  buf_push_dict(dst, p, dict, doff, dlen, D_ARE_INCOMP)
}

fn count_refs_rec(nid: usize, inc_cause: &[u8], inc_ca: &[usize], inc_cb: &[usize], ref_cnt: &mut [usize], depth: usize) -> () {
  if nid >= ref_cnt.len() || depth > 256usize { return }
  ref_cnt[nid] = ref_cnt[nid] + 1usize
  if ref_cnt[nid] > 1usize { return }
  if inc_cause[nid] == CAUSE_CONFLICT {
    count_refs_rec(inc_ca[nid], inc_cause, inc_ca, inc_cb, ref_cnt, depth + 1usize)
    count_refs_rec(inc_cb[nid], inc_cause, inc_ca, inc_cb, ref_cnt, depth + 1usize)
  }
}

fn emit_explain_rec(
  nid: usize, root_inc_id: usize,
  spool: &[u8], pkg_noff: &[usize], pkg_nlen: &[usize], pkg_vlen: &[usize],
  sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &[u8], iv_lv: &[usize], iv_hk: &[u8], iv_hv: &[usize], vs_off: &[usize], vs_len: &[usize],
  inc_toff: &[usize], inc_tlen: &[usize], inc_cause: &[u8], inc_ca: &[usize], inc_cb: &[usize],
  it_pkg: &[usize], it_pos: &[u8], it_vs: &[usize],
  dict: &[u8], doff: &[usize], dlen: &[usize],
  ref_cnt: &[usize], line_nums: &mut [usize], line_cnt: &mut [usize],
  dst: &mut [u8], pos_arr: &mut [usize], depth: usize
) -> ()
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  if nid >= inc_cause.len() || nid >= inc_ca.len() || nid >= inc_cb.len() || nid >= ref_cnt.len() || nid >= line_nums.len() || depth > 256usize { return }
  if pos_arr.len() < 1usize || line_cnt.len() < 1usize { return }
  if inc_cause[nid] != CAUSE_CONFLICT { return }
  let a: usize = inc_ca[nid]
  let b: usize = inc_cb[nid]
  if a < inc_cause.len() && a < line_nums.len() {
    if inc_cause[a] == CAUSE_CONFLICT && line_nums[a] == 0usize {
      emit_explain_rec(a, root_inc_id, spool, pkg_noff, pkg_nlen, pkg_vlen, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, inc_toff, inc_tlen, inc_cause, inc_ca, inc_cb, it_pkg, it_pos, it_vs, dict, doff, dlen, ref_cnt, line_nums, line_cnt, dst, pos_arr, depth + 1usize)
    }
  }
  if b < inc_cause.len() && b < line_nums.len() {
    if inc_cause[b] == CAUSE_CONFLICT && line_nums[b] == 0usize {
      emit_explain_rec(b, root_inc_id, spool, pkg_noff, pkg_nlen, pkg_vlen, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, inc_toff, inc_tlen, inc_cause, inc_ca, inc_cb, it_pkg, it_pos, it_vs, dict, doff, dlen, ref_cnt, line_nums, line_cnt, dst, pos_arr, depth + 1usize)
    }
  }
  let mut p: usize = pos_arr[0usize]
  let numbered: bool = ref_cnt[nid] > 1usize || nid != root_inc_id
  let cur_lines: usize = line_cnt[0usize]
  if numbered {
    let num: usize = cur_lines + 1usize
    line_nums[nid] = num
    p = buf_push_byte(dst, p, 40u8)
    p = buf_push_u64(dst, p, num as u64)
    p = buf_push_dict(dst, p, dict, doff, dlen, D_RPAREN_SP)
  }
  p = buf_push_dict(dst, p, dict, doff, dlen, if cur_lines == 0usize { D_BECAUSE } else { D_AND_BECAUSE })
  for s in 0usize..3usize {
    let sid: usize = if s == 0usize { a } else if s == 1usize { b } else { nid }
    p = fmt_incompat_simple(sid, spool, pkg_noff, pkg_nlen, pkg_vlen, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, inc_toff, inc_tlen, inc_cause, it_pkg, it_pos, it_vs, dict, doff, dlen, dst, p)
    if s < 2usize {
      if sid < line_nums.len() {
        let ln: usize = line_nums[sid]
        if ln > 0usize {
          p = buf_push_dict(dst, p, dict, doff, dlen, D_SP_LPAREN)
          p = buf_push_u64(dst, p, ln as u64)
          p = buf_push_byte(dst, p, 41u8)
        }
      }
      p = buf_push_dict(dst, p, dict, doff, dlen, if s == 0usize { D_AND } else { D_COMMA })
    }
  }
  p = buf_push_dict(dst, p, dict, doff, dlen, D_DOT_NL)
  line_cnt[0usize] = cur_lines + 1usize
  pos_arr[0usize] = p
}

fn explain_unsat(
  root_inc_id: usize, n_inc: usize,
  spool: &[u8], pkg_noff: &[usize], pkg_nlen: &[usize], pkg_vlen: &[usize],
  sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  iv_lk: &[u8], iv_lv: &[usize], iv_hk: &[u8], iv_hv: &[usize], vs_off: &[usize], vs_len: &[usize],
  inc_toff: &[usize], inc_tlen: &[usize], inc_cause: &[u8], inc_ca: &[usize], inc_cb: &[usize],
  it_pkg: &[usize], it_pos: &[u8], it_vs: &[usize],
  dict: &[u8], doff: &[usize], dlen: &[usize],
  ref_cnt: &mut [usize], line_nums: &mut [usize], line_cnt: &mut [usize], pos_arr: &mut [usize],
  dst: &mut [u8]
) -> usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
{
  for i in 0usize..n_inc { ref_cnt[i] = 0usize; line_nums[i] = 0usize }
  count_refs_rec(root_inc_id, inc_cause, inc_ca, inc_cb, ref_cnt, 0usize)
  line_cnt[0usize] = 0usize; pos_arr[0usize] = 0usize
  emit_explain_rec(
    root_inc_id, root_inc_id, spool, pkg_noff, pkg_nlen, pkg_vlen,
    sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len,
    inc_toff, inc_tlen, inc_cause, inc_ca, inc_cb, it_pkg, it_pos, it_vs,
    dict, doff, dlen, ref_cnt, line_nums, line_cnt, dst, pos_arr, 0usize
  )
  if line_cnt[0usize] == 0usize {
    let mut p: usize = buf_push_dict(dst, 0usize, dict, doff, dlen, D_BECAUSE)
    p = fmt_incompat_simple(root_inc_id, spool, pkg_noff, pkg_nlen, pkg_vlen, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, inc_toff, inc_tlen, inc_cause, it_pkg, it_pos, it_vs, dict, doff, dlen, dst, p)
    p = buf_push_dict(dst, p, dict, doff, dlen, D_FAIL_NL)
    return p
  }
  pos_arr[0usize]
}

fn format_lockfile(
  n_pkgs: usize,
  spool: &[u8], pkg_noff: &[usize], pkg_nlen: &[usize], pkg_voff: &[usize],
  ver_sv: &[usize], decided_vidx: &[usize],
  sv_maj: &[u64], sv_min: &[u64], sv_pat: &[u64], sv_poff: &[usize], sv_plen: &[usize],
  dict: &[u8], doff: &[usize], dlen: &[usize],
  sha_k: &[u32], sha_w: &mut [u32], sha_st: &mut [u32], sha_tail: &mut [u8], hex_buf: &mut [u8],
  dst: &mut [u8]
) -> usize
  requires hex_buf.len() >= 64usize
  requires sha_k.len() >= 64usize
  requires sha_w.len() >= 64usize
  requires sha_st.len() >= 8usize
  requires sha_tail.len() >= 128usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires pkg_nlen.len() >= pkg_noff.len()
  requires decided_vidx.len() >= pkg_noff.len()
  requires pkg_voff.len() >= pkg_noff.len()
{
  if n_pkgs == 0usize || n_pkgs > pkg_noff.len() || n_pkgs > pkg_nlen.len() || n_pkgs > pkg_voff.len() || n_pkgs > decided_vidx.len() { return 0usize }
  let mut res_cnt: usize = 0usize
  for p in 1usize..n_pkgs {
    if decided_vidx[p] != NONE_IDX { res_cnt = res_cnt + 1usize }
  }
  let mut pos: usize = buf_push_dict(dst, 0usize, dict, doff, dlen, D_LOCK_HDR)
  pos = buf_push_slice(dst, pos, spool, pkg_noff[0usize], pkg_nlen[0usize])
  pos = buf_push_byte(dst, pos, 32u8)
  let rv: usize = pkg_voff[0usize]
  if rv < ver_sv.len() {
    pos = fmt_semver(ver_sv[rv], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, dst, pos)
  }
  pos = buf_push_dict(dst, pos, dict, doff, dlen, D_RESOLVED)
  pos = buf_push_u64(dst, pos, res_cnt as u64)
  pos = buf_push_byte(dst, pos, 10u8)
  for p in 1usize..n_pkgs {
    let vi: usize = decided_vidx[p]
    if vi != NONE_IDX {
      pos = buf_push_dict(dst, pos, dict, doff, dlen, D_PKG_SP)
      pos = buf_push_slice(dst, pos, spool, pkg_noff[p], pkg_nlen[p])
      pos = buf_push_byte(dst, pos, 32u8)
      let pv: usize = pkg_voff[p] + vi
      if pv < ver_sv.len() {
        pos = fmt_semver(ver_sv[pv], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, dst, pos)
      }
      pos = buf_push_byte(dst, pos, 10u8)
    }
  }
  let body_len: usize = pos
  sha256_hex_scratch(dst, body_len, hex_buf, sha_k, sha_w, sha_st, sha_tail)
  pos = buf_push_dict(dst, pos, dict, doff, dlen, D_SHA256_SP)
  pos = buf_push_slice(dst, pos, hex_buf, 0usize, 64usize)
  pos = buf_push_byte(dst, pos, 10u8)
  pos
}

// ============================================================================
// 6. Strict Manifest Parser (Fail-Closed)
// ============================================================================

fn init_arena_base(
  spool: &mut [u8], iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize], st: &mut [usize]
) -> ()
  requires spool.len() >= 1usize
  requires iv_lk.len() >= 1usize
  requires iv_lv.len() >= 1usize
  requires iv_hk.len() >= 1usize
  requires iv_hv.len() >= 1usize
  requires vs_off.len() >= 2usize
  requires vs_len.len() >= 2usize
  requires st.len() >= 14usize
{
  spool[0usize] = 48u8  // "0" at offset 0 for X.Y.Z-0 upper bounds
  st[0usize] = 1usize
  st[1usize] = 0usize
  iv_lk[0usize] = BND_UNBOUNDED; iv_lv[0usize] = 0usize
  iv_hk[0usize] = BND_UNBOUNDED; iv_hv[0usize] = 0usize
  vs_off[VS_EMPTY_ID] = 0usize; vs_len[VS_EMPTY_ID] = 0usize
  vs_off[VS_ANY_ID] = 0usize; vs_len[VS_ANY_ID] = 1usize
  st[2usize] = 1usize
  st[3usize] = 2usize
  st[4usize] = 0usize; st[5usize] = 0usize; st[6usize] = 0usize
}

fn find_or_add_raw_pkg(
  buf: &[u8], off: usize, len: usize,
  spool: &mut [u8], rp_noff: &mut [usize], rp_nlen: &mut [usize], rp_cnt: &mut [usize], st: &mut [usize]
) -> usize {
  let n: usize = rp_cnt[0usize]
  for i in 0usize..n {
    if slice_eq(spool, rp_noff[i], rp_nlen[i], buf, off, len) { return i }
  }
  if n >= rp_noff.len() { return NONE_IDX }
  let so: usize = spool_add(spool, st, buf, off, len)
  if so == NONE_IDX { return NONE_IDX }
  rp_noff[n] = so; rp_nlen[n] = len
  rp_cnt[0usize] = n + 1usize
  n
}

fn parse_manifest(
  text: &[u8], text_len: usize,
  spool: &mut [u8], sv_maj: &mut [u64], sv_min: &mut [u64], sv_pat: &mut [u64],
  sv_poff: &mut [usize], sv_plen: &mut [usize],
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize],
  pkg_noff: &mut [usize], pkg_nlen: &mut [usize], pkg_voff: &mut [usize], pkg_vlen: &mut [usize],
  ver_sv: &mut [usize], ver_doff: &mut [usize], ver_dlen: &mut [usize],
  dep_pkg: &mut [usize], dep_vs: &mut [usize],
  st: &mut [usize]
) -> i32
  requires st.len() >= 14usize
  requires spool.len() >= 1usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires iv_lk.len() >= 1usize
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_off.len() >= 2usize
  requires text_len <= text.len()
  requires vs_len.len() >= vs_off.len()
  requires vs_off.len() >= vs_len.len()
{
  init_arena_base(spool, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
  region pr {
    let max_rp: usize = 256usize
    let max_rv: usize = 2048usize
    let max_rd: usize = 4096usize
    let mut rp_noff = alloc<usize>(max_rp) in pr
    let mut rp_nlen = alloc<usize>(max_rp) in pr
    let mut rp_cnt = alloc<usize>(1usize) in pr
    rp_cnt[0usize] = 0usize

    let mut rv_pkg = alloc<usize>(max_rv) in pr
    let mut rv_sv = alloc<usize>(max_rv) in pr
    let mut rv_cnt: usize = 0usize

    let mut rd_rv = alloc<usize>(max_rd) in pr
    let mut rd_dpkg = alloc<usize>(max_rd) in pr
    let mut rd_vs = alloc<usize>(max_rd) in pr
    let mut rd_cnt: usize = 0usize

    let mut has_root: bool = false
    let mut root_rp: usize = NONE_IDX
    let mut cur_rv: usize = NONE_IDX
    let mut cur_rp: usize = NONE_IDX

    let mut pos: usize = 0usize
    let mut line_no: usize = 0usize
    while pos < text_len && pos < text.len() {
      line_no = line_no + 1usize
      let lstart: usize = pos
      while pos < text_len && pos < text.len() {
        if text[pos] == 10u8 { break }
        pos = pos + 1usize
      }
      let mut lend: usize = pos
      if pos < text_len && pos < text.len() {
        if text[pos] == 10u8 { pos = pos + 1usize }
      }

      // Strip '#' comment
      for k in lstart..lend {
        if k < text.len() {
          if text[k] == 35u8 { lend = k; break }
        }
      }
      let mut a: usize = lstart
      let mut b: usize = lend
      while a < b && a < text.len() {
        if !is_ws(text[a]) { break }
        a = a + 1usize
      }
      while b > a {
        let bm1: usize = b - 1usize
        if bm1 >= text.len() { break }
        if !is_ws(text[bm1]) { break }
        b = bm1
      }
      if a >= b { continue }

      // Split into kw, arg1, arg2
      let kw_s: usize = a
      let mut p1: usize = a
      while p1 < b && p1 < text.len() {
        let c: u8 = text[p1]
        if c == 32u8 || c == 9u8 { break }
        p1 = p1 + 1usize
      }
      let kw_len: usize = p1 - kw_s
      let mut s2: usize = p1
      while s2 < b && s2 < text.len() {
        let c: u8 = text[s2]
        if c != 32u8 && c != 9u8 { break }
        s2 = s2 + 1usize
      }
      let mut p2: usize = s2
      while p2 < b && p2 < text.len() {
        let c: u8 = text[p2]
        if c == 32u8 || c == 9u8 { break }
        p2 = p2 + 1usize
      }
      let a1_len: usize = p2 - s2
      let mut s3: usize = p2
      while s3 < b && s3 < text.len() {
        let c: u8 = text[s3]
        if c != 32u8 && c != 9u8 { break }
        s3 = s3 + 1usize
      }
      let a2_len: usize = b - s3

      let kw0: u8 = if kw_s < text.len() { text[kw_s] } else { 0u8 }
      let kw1: u8 = if kw_s + 1usize < text.len() { text[kw_s + 1usize] } else { 0u8 }
      let kw2: u8 = if kw_s + 2usize < text.len() { text[kw_s + 2usize] } else { 0u8 }
      let kw3: u8 = if kw_s + 3usize < text.len() { text[kw_s + 3usize] } else { 0u8 }
      let is_root_kw: bool = kw_len == 4usize && kw0 == 114u8 && kw1 == 111u8 && kw2 == 111u8 && kw3 == 116u8
      let is_pkg_kw: bool = kw_len == 3usize && kw0 == 112u8 && kw1 == 107u8 && kw2 == 103u8
      let is_dep_kw: bool = kw_len == 3usize && kw0 == 100u8 && kw1 == 101u8 && kw2 == 112u8

      if is_root_kw {
        if a1_len == 0usize || a2_len == 0usize || has_root { st[13usize] = line_no; return ERR_MANIFEST }
        for k in s3..b { if k < text.len() { let c: u8 = text[k]; if c == 32u8 || c == 9u8 { st[13usize] = line_no; return ERR_MANIFEST } } }
        let sv: usize = parse_semver(text, s3, a2_len, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
        if sv == NONE_IDX { st[13usize] = line_no; return ERR_SEMVER }
        let rp: usize = find_or_add_raw_pkg(text, s2, a1_len, spool, rp_noff, rp_nlen, rp_cnt, st)
        if rp == NONE_IDX || rv_cnt >= max_rv { return ERR_CAPACITY }
        // Check if root name already used by an earlier pkg
        for j in 0usize..rv_cnt { if rv_pkg[j] == rp { st[13usize] = line_no; return ERR_MANIFEST } }
        has_root = true
        root_rp = rp
        rv_pkg[rv_cnt] = rp; rv_sv[rv_cnt] = sv
        cur_rv = rv_cnt; cur_rp = rp
        rv_cnt = rv_cnt + 1usize
      } else if is_pkg_kw {
        if a1_len == 0usize || a2_len == 0usize { st[13usize] = line_no; return ERR_MANIFEST }
        for k in s3..b { if k < text.len() { let c: u8 = text[k]; if c == 32u8 || c == 9u8 { st[13usize] = line_no; return ERR_MANIFEST } } }
        let sv: usize = parse_semver(text, s3, a2_len, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
        if sv == NONE_IDX { st[13usize] = line_no; return ERR_SEMVER }
        let rp: usize = find_or_add_raw_pkg(text, s2, a1_len, spool, rp_noff, rp_nlen, rp_cnt, st)
        if rp == NONE_IDX || rv_cnt >= max_rv { return ERR_CAPACITY }
        if has_root && rp == root_rp { st[13usize] = line_no; return ERR_MANIFEST }
        rv_pkg[rv_cnt] = rp; rv_sv[rv_cnt] = sv
        cur_rv = rv_cnt; cur_rp = rp
        rv_cnt = rv_cnt + 1usize
      } else if is_dep_kw {
        if cur_rv == NONE_IDX || a1_len == 0usize || a2_len == 0usize { st[13usize] = line_no; return ERR_MANIFEST }
        let drp: usize = find_or_add_raw_pkg(text, s2, a1_len, spool, rp_noff, rp_nlen, rp_cnt, st)
        if drp == NONE_IDX || rd_cnt >= max_rd { return ERR_CAPACITY }
        if drp == cur_rp { st[13usize] = line_no; return ERR_CYCLE }
        let dvs: usize = parse_range(text, s3, a2_len, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
        if dvs == NONE_IDX { st[13usize] = line_no; return ERR_RANGE }
        rd_rv[rd_cnt] = cur_rv; rd_dpkg[rd_cnt] = drp; rd_vs[rd_cnt] = dvs
        rd_cnt = rd_cnt + 1usize
      } else {
        st[13usize] = line_no
        return ERR_MANIFEST
      }
    }

    if !has_root { st[13usize] = 0usize; return ERR_MANIFEST }
    // Check no dep targets root
    for d in 0usize..rd_cnt {
      if rd_dpkg[d] == root_rp { return ERR_CYCLE }
    }

    // Build sorted pkg_id table: 0 = root_rp, 1..n-1 = other rp sorted alphabetically
    let nrp: usize = rp_cnt[0usize]
    if nrp > pkg_noff.len() { return ERR_CAPACITY }
    if nrp == 0usize { return ERR_MANIFEST }
    let mut order = alloc<usize>(nrp) in pr
    let mut rp_to_pid = alloc<usize>(nrp) in pr
    order[0usize] = root_rp
    let mut on: usize = 1usize
    for i in 0usize..nrp {
      if i != root_rp && on < nrp { order[on] = i; on = on + 1usize }
    }
    // Sort order[1..nrp] by name
    for i in 2usize..nrp {
      let key: usize = order[i]
      let mut j: usize = i
      while j > 1usize {
        let jm1: usize = j - 1usize
        if jm1 >= nrp { break }
        let prev_rp: usize = order[jm1]
        if prev_rp >= max_rp || key >= max_rp { break }
        if pool_cmp(spool, rp_noff[prev_rp], rp_nlen[prev_rp], rp_noff[key], rp_nlen[key]) <= 0i32 { break }
        if j < nrp { order[j] = prev_rp }
        j = jm1
      }
      if j < nrp { order[j] = key }
    }
    for pid in 0usize..nrp {
      let rp: usize = order[pid]
      rp_to_pid[rp] = pid
      pkg_noff[pid] = rp_noff[rp]
      pkg_nlen[pid] = rp_nlen[rp]
    }
    st[4usize] = nrp

    // Populate versions & deps per pid (versions sorted ascending SemVer, deps sorted by dep_pkg with duplicate intersection)
    let mut tmp_rv = alloc<usize>(max_rv) in pr
    let mut tmp_dp = alloc<usize>(256usize) in pr
    let mut tmp_dvs = alloc<usize>(256usize) in pr
    let mut vc: usize = 0usize
    let mut dc: usize = 0usize

    for pid in 0usize..nrp {
      let rp: usize = order[pid]
      let mut vn: usize = 0usize
      for i in 0usize..rv_cnt {
        if rv_pkg[i] == rp && vn < max_rv { tmp_rv[vn] = i; vn = vn + 1usize }
      }
      // Sort tmp_rv[0..vn] ascending by semver_cmp
      for i in 1usize..vn {
        if i >= max_rv { break }
        let key: usize = tmp_rv[i]
        let mut j: usize = i
        while j > 0usize {
          let jm1: usize = j - 1usize
          if jm1 >= max_rv { break }
          let prev_rv: usize = tmp_rv[jm1]
          if prev_rv >= max_rv || key >= max_rv { break }
          if semver_cmp(rv_sv[prev_rv], rv_sv[key], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) <= 0i32 { break }
          if j < max_rv { tmp_rv[j] = prev_rv }
          j = jm1
        }
        if j < max_rv { tmp_rv[j] = key }
      }
      // Reject duplicate versions
      for i in 1usize..vn {
        if i >= max_rv { break }
        let a_rv: usize = tmp_rv[i - 1usize]
        let b_rv: usize = tmp_rv[i]
        if a_rv >= max_rv || b_rv >= max_rv { return ERR_CAPACITY }
        if semver_cmp(rv_sv[a_rv], rv_sv[b_rv], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) == 0i32 {
          return ERR_MANIFEST
        }
      }
      pkg_voff[pid] = vc
      pkg_vlen[pid] = vn
      for i in 0usize..vn {
        if i >= max_rv { break }
        let rvi: usize = tmp_rv[i]
        if vc >= ver_sv.len() || rvi >= max_rv { return ERR_CAPACITY }
        ver_sv[vc] = rv_sv[rvi]
        // Collect & merge deps for rvi
        let mut dn: usize = 0usize
        for d in 0usize..rd_cnt {
          if d >= max_rd { break }
          if rd_rv[d] != rvi { continue }
          let drp_idx: usize = rd_dpkg[d]
          if drp_idx >= nrp { return ERR_CAPACITY }
          let dpid: usize = rp_to_pid[drp_idx]
          let mut fnd: usize = NONE_IDX
          for k in 0usize..dn { if k < 256usize && tmp_dp[k] == dpid { fnd = k; break } }
          if fnd != NONE_IDX && fnd < 256usize {
            let iv: usize = vs_intersect(tmp_dvs[fnd], rd_vs[d], spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
            if iv == NONE_IDX { return ERR_CAPACITY }
            tmp_dvs[fnd] = iv
          } else {
            if dn >= 256usize { return ERR_CAPACITY }
            tmp_dp[dn] = dpid; tmp_dvs[dn] = rd_vs[d]
            dn = dn + 1usize
          }
        }
        // Sort deps by dep_pkg
        for ii in 1usize..dn {
          if ii >= 256usize { break }
          let kp: usize = tmp_dp[ii]; let kvs: usize = tmp_dvs[ii]
          let mut jj: usize = ii
          while jj > 0usize {
            let jjm1: usize = jj - 1usize
            if jjm1 >= 256usize { break }
            if tmp_dp[jjm1] <= kp { break }
            if jj < 256usize { tmp_dp[jj] = tmp_dp[jjm1]; tmp_dvs[jj] = tmp_dvs[jjm1] }
            jj = jjm1
          }
          if jj < 256usize { tmp_dp[jj] = kp; tmp_dvs[jj] = kvs }
        }
        ver_doff[vc] = dc; ver_dlen[vc] = dn
        for ii in 0usize..dn {
          if dc >= dep_pkg.len() || ii >= 256usize { return ERR_CAPACITY }
          dep_pkg[dc] = tmp_dp[ii]; dep_vs[dc] = tmp_dvs[ii]
          dc = dc + 1usize
        }
        vc = vc + 1usize
      }
    }
    st[5usize] = vc
    st[6usize] = dc
    OK
  }
}

// ============================================================================
// 7. Benchmark Registry Builder (Exact Match to pubgrub_ref.cpp & pubgrub_ref.py)
// ============================================================================

fn add_pkg_name_dict(
  pid: usize, did: usize, dict: &[u8], doff: &[usize], dlen: &[usize],
  spool: &mut [u8], pkg_noff: &mut [usize], pkg_nlen: &mut [usize], st: &mut [usize]
) -> ()
  requires st.len() >= 14usize
  requires pid < pkg_noff.len()
  requires pid < pkg_nlen.len()
  requires did < doff.len()
  requires did < dlen.len()
{
  pkg_noff[pid] = spool_add(spool, st, dict, doff[did], dlen[did])
  pkg_nlen[pid] = dlen[did]
}

fn push_ver(
  sv: usize, ver_sv: &mut [usize], ver_doff: &mut [usize], ver_dlen: &mut [usize], st: &mut [usize]
) -> usize
  requires st.len() >= 14usize
  requires ver_doff.len() >= ver_sv.len()
  requires ver_dlen.len() >= ver_sv.len()
{
  let vc: usize = st[5usize]
  if vc < ver_sv.len() && vc < ver_doff.len() && vc < ver_dlen.len() {
    ver_sv[vc] = sv
    ver_doff[vc] = st[6usize]
    ver_dlen[vc] = 0usize
    st[5usize] = vc + 1usize
    return vc
  }
  NONE_IDX
}

fn push_dep(
  vid: usize, dp: usize, dvs: usize, ver_dlen: &mut [usize], dep_pkg: &mut [usize], dep_vs: &mut [usize], st: &mut [usize]
) -> ()
  requires st.len() >= 14usize
  requires vid < ver_dlen.len()
  requires dep_vs.len() >= dep_pkg.len()
{
  let dc: usize = st[6usize]
  if dc < dep_pkg.len() && dc < dep_vs.len() {
    dep_pkg[dc] = dp; dep_vs[dc] = dvs
    ver_dlen[vid] = ver_dlen[vid] + 1usize
    st[6usize] = dc + 1usize
  }
}

fn add_pkg_name_num(
  pid: usize, did: usize, num: usize, digits: usize, dict: &[u8], doff: &[usize], dlen: &[usize],
  spool: &mut [u8], pkg_noff: &mut [usize], pkg_nlen: &mut [usize], st: &mut [usize]
) -> ()
  requires st.len() >= 14usize
  requires pid < pkg_noff.len()
  requires pid < pkg_nlen.len()
  requires did < doff.len()
  requires did < dlen.len()
{
  let off: usize = st[0usize]
  let po: usize = doff[did]
  let pn: usize = dlen[did]
  if off + pn + digits > spool.len() || po + pn > dict.len() { return }
  for i in 0usize..pn { spool[off + i] = dict[po + i] }
  if digits == 2usize {
    spool[off + pn] = (48usize + (num / 10usize)) as u8
    spool[off + pn + 1usize] = (48usize + (num % 10usize)) as u8
  } else {
    spool[off + pn] = (48usize + num) as u8
  }
  st[0usize] = off + pn + digits
  pkg_noff[pid] = off
  pkg_nlen[pid] = pn + digits
}

fn push_vd(
  sv: usize, dp: usize, dvs: usize,
  ver_sv: &mut [usize], ver_doff: &mut [usize], ver_dlen: &mut [usize],
  dep_pkg: &mut [usize], dep_vs: &mut [usize], st: &mut [usize]
) -> ()
  requires st.len() >= 14usize
  requires ver_doff.len() >= ver_sv.len()
  requires ver_dlen.len() >= ver_sv.len()
  requires dep_vs.len() >= dep_pkg.len()
{
  let vi: usize = push_ver(sv, ver_sv, ver_doff, ver_dlen, st)
  if vi != NONE_IDX && vi < ver_dlen.len() { push_dep(vi, dp, dvs, ver_dlen, dep_pkg, dep_vs, st) }
}

fn build_bench_registry(
  idx: u64,
  dict: &[u8], doff: &[usize], dlen: &[usize],
  spool: &mut [u8], sv_maj: &mut [u64], sv_min: &mut [u64], sv_pat: &mut [u64],
  sv_poff: &mut [usize], sv_plen: &mut [usize],
  iv_lk: &mut [u8], iv_lv: &mut [usize], iv_hk: &mut [u8], iv_hv: &mut [usize],
  vs_off: &mut [usize], vs_len: &mut [usize],
  pkg_noff: &mut [usize], pkg_nlen: &mut [usize], pkg_voff: &mut [usize], pkg_vlen: &mut [usize],
  ver_sv: &mut [usize], ver_doff: &mut [usize], ver_dlen: &mut [usize],
  dep_pkg: &mut [usize], dep_vs: &mut [usize],
  st: &mut [usize]
) -> ()
  requires doff.len() >= 64usize
  requires dlen.len() >= 64usize
  requires spool.len() >= 1usize
  requires sv_min.len() >= sv_maj.len()
  requires sv_pat.len() >= sv_maj.len()
  requires sv_poff.len() >= sv_maj.len()
  requires sv_plen.len() >= sv_maj.len()
  requires iv_lk.len() >= 1usize
  requires iv_lv.len() >= iv_lk.len()
  requires iv_hk.len() >= iv_lk.len()
  requires iv_hv.len() >= iv_lk.len()
  requires vs_off.len() >= 2usize
  requires vs_len.len() >= vs_off.len()
  requires vs_off.len() >= vs_len.len()
  requires pkg_noff.len() >= 64usize
  requires pkg_nlen.len() >= 64usize
  requires pkg_voff.len() >= 64usize
  requires pkg_vlen.len() >= 64usize
  requires ver_doff.len() >= ver_sv.len()
  requires ver_dlen.len() >= ver_sv.len()
  requires dep_vs.len() >= dep_pkg.len()
  requires st.len() >= 14usize
{
  init_arena_base(spool, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
  let arch: u64 = idx & 7u64
  let r: u64 = splitmix64(0x5055424752554200u64 + idx)
  add_pkg_name_dict(0usize, D_ROOT, dict, doff, dlen, spool, pkg_noff, pkg_nlen, st)
  let v100: usize = sv_new(1u64, 0u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
  let v200_0: usize = sv_new(2u64, 0u64, 0u64, 0usize, 1usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
  pkg_voff[0usize] = st[5usize]; pkg_vlen[0usize] = 1usize
  let vr: usize = push_ver(v100, ver_sv, ver_doff, ver_dlen, st)

  if arch == 0u64 {
    let k: u64 = 2u64 + (r & 3u64)
    st[4usize] = 7usize
    for i in 1usize..7usize { add_pkg_name_dict(i, D_APP + i - 1usize, dict, doff, dlen, spool, pkg_noff, pkg_nlen, st) }

    let v200: usize = sv_new(2u64, 0u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let v300_0: usize = sv_new(3u64, 0u64, 0u64, 0usize, 1usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let vs_c1: usize = vs_new_one(BND_INCLUDED, v100, BND_EXCLUDED, v200_0, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let vs_c2: usize = vs_new_one(BND_INCLUDED, v200, BND_EXCLUDED, v300_0, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)

    // root
    if vr < ver_dlen.len() { push_dep(vr, 1usize, vs_c1, ver_dlen, dep_pkg, dep_vs, st) }
    if vr < ver_dlen.len() { push_dep(vr, 5usize, vs_c1, ver_dlen, dep_pkg, dep_vs, st) }

    // app 1.1.0..1.12.0
    pkg_voff[1usize] = st[5usize]; pkg_vlen[1usize] = 12usize
    for m in 1usize..13usize {
      let vm: usize = sv_new(1u64, m as u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
      push_vd(vm, 6usize, if (m as u64) <= k { vs_c1 } else { vs_c2 }, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    }
    // c1, c2, c3
    for p in 2usize..5usize {
      pkg_voff[p] = st[5usize]; pkg_vlen[p] = 2usize
      push_vd(v100, p + 1usize, vs_c1, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
      push_vd(v200, p + 1usize, vs_c2, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    }
    // core
    pkg_voff[5usize] = st[5usize]; pkg_vlen[5usize] = 3usize
    let _c0: usize = push_ver(v100, ver_sv, ver_doff, ver_dlen, st)
    let v150: usize = sv_new(1u64, 5u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let _c1: usize = push_ver(v150, ver_sv, ver_doff, ver_dlen, st)
    let _c2: usize = push_ver(v200, ver_sv, ver_doff, ver_dlen, st)
    // mid
    pkg_voff[6usize] = st[5usize]; pkg_vlen[6usize] = 4usize
    let v120: usize = sv_new(1u64, 2u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let v210: usize = sv_new(2u64, 1u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    push_vd(v100, 2usize, vs_c1, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    push_vd(v120, 2usize, vs_c1, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    push_vd(v200, 2usize, vs_c2, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    push_vd(v210, 2usize, vs_c2, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    return
  }

  if arch == 1u64 {
    st[4usize] = 13usize
    for i in 1usize..13usize { add_pkg_name_num(i, D_P, i, 2usize, dict, doff, dlen, spool, pkg_noff, pkg_nlen, st) }
    let cap: u64 = 3u64 + (r % 3u64)
    let v110: usize = sv_new(1u64, 1u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let vcap: usize = sv_new(1u64, cap, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let vs_all: usize = vs_new_one(BND_INCLUDED, v100, BND_EXCLUDED, v200_0, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let vs_cap: usize = vs_new_one(BND_INCLUDED, v110, BND_INCLUDED, vcap, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)

    if vr < ver_dlen.len() { push_dep(vr, 1usize, vs_all, ver_dlen, dep_pkg, dep_vs, st) }
    if vr < ver_dlen.len() { push_dep(vr, 2usize, vs_all, ver_dlen, dep_pkg, dep_vs, st) }
    if vr < ver_dlen.len() { push_dep(vr, 3usize, vs_all, ver_dlen, dep_pkg, dep_vs, st) }

    for p in 1usize..13usize {
      pkg_voff[p] = st[5usize]; pkg_vlen[p] = 5usize
      for m in 1usize..6usize {
        let vm: usize = sv_new(1u64, m as u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
        let vi: usize = push_ver(vm, ver_sv, ver_doff, ver_dlen, st)
        if p <= 9usize {
          if vi < ver_dlen.len() { push_dep(vi, p + 1usize, vs_all, ver_dlen, dep_pkg, dep_vs, st) }
          if p + 3usize <= 12usize {
            if vi < ver_dlen.len() { push_dep(vi, p + 3usize, if m >= 4usize { vs_cap } else { vs_all }, ver_dlen, dep_pkg, dep_vs, st) }
          }
        }
      }
    }
    return
  }

  if arch == 2u64 {
    st[4usize] = 4usize
    for i in 1usize..4usize { add_pkg_name_dict(i, D_ALPHA + i - 1usize, dict, doff, dlen, spool, pkg_noff, pkg_nlen, st) }

    let po_a1: usize = spool_add(spool, st, dict, doff[43usize], dlen[43usize])
    let po_a2: usize = spool_add(spool, st, dict, doff[44usize], dlen[44usize])
    let po_a10: usize = spool_add(spool, st, dict, doff[45usize], dlen[45usize])
    let po_b1: usize = spool_add(spool, st, dict, doff[46usize], dlen[46usize])
    let po_rc1: usize = spool_add(spool, st, dict, doff[47usize], dlen[47usize])

    let v090: usize = sv_new(0u64, 9u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let va1: usize = sv_new(1u64, 0u64, 0u64, po_a1, 7usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let va2: usize = sv_new(1u64, 0u64, 0u64, po_a2, 7usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let va10: usize = sv_new(1u64, 0u64, 0u64, po_a10, 8usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let vb1: usize = sv_new(1u64, 0u64, 0u64, po_b1, 6usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let vrc1: usize = sv_new(1u64, 0u64, 0u64, po_rc1, 4usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let v2a1: usize = sv_new(2u64, 0u64, 0u64, po_a1, 7usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)

    let excl: usize = if (r & 1u64) != 0u64 {
      let s1: usize = vs_singleton(v100, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
      vs_complement(s1, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    } else { VS_ANY_ID }
    let vs_a0: usize = vs_new_one(BND_INCLUDED, va1, BND_INCLUDED, v100, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let vs_a: usize = vs_intersect(vs_a0, excl, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let vs_b: usize = vs_new_one(BND_INCLUDED, vrc1, BND_EXCLUDED, v200_0, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let vs_g: usize = vs_new_one(BND_INCLUDED, v090, BND_INCLUDED, v100, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)

    if vr < ver_dlen.len() { push_dep(vr, 1usize, vs_a, ver_dlen, dep_pkg, dep_vs, st) }
    if vr < ver_dlen.len() { push_dep(vr, 2usize, vs_b, ver_dlen, dep_pkg, dep_vs, st) }

    let mut a_svs: usize = 0usize
    let vs_a_v: usize = vs_a
    pkg_voff[1usize] = st[5usize]; pkg_vlen[1usize] = 5usize
    for i in 0usize..5usize {
      a_svs = if i == 0usize { va1 } else if i == 1usize { va2 } else if i == 2usize { va10 } else if i == 3usize { vb1 } else { v100 }
      push_vd(a_svs, 3usize, vs_g, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    }
    let _u_a: usize = vs_a_v

    pkg_voff[2usize] = st[5usize]; pkg_vlen[2usize] = 3usize
    for i in 0usize..2usize {
      push_vd(if i == 0usize { vrc1 } else { v100 }, 3usize, vs_g, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    }
    let _b2: usize = push_ver(v2a1, ver_sv, ver_doff, ver_dlen, st)

    pkg_voff[3usize] = st[5usize]; pkg_vlen[3usize] = 3usize
    for i in 0usize..3usize {
      let _g: usize = push_ver(if i == 0usize { v090 } else if i == 1usize { va1 } else { v100 }, ver_sv, ver_doff, ver_dlen, st)
    }
    return
  }

  if arch == 3u64 {
    st[4usize] = 10usize
    for i in 1usize..10usize { add_pkg_name_num(i, D_M, i, 1usize, dict, doff, dlen, spool, pkg_noff, pkg_nlen, st) }
    let v1: usize = v100
    let v2: usize = sv_new(2u64, 0u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let v3: usize = sv_new(3u64, 0u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let vs_any13: usize = vs_new_one(BND_INCLUDED, v1, BND_INCLUDED, v3, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let vs1: usize = vs_singleton(v1, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let vs2: usize = vs_singleton(v2, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let vs3: usize = vs_singleton(v3, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let vs_t: usize = if (r % 2u64) == 0u64 { vs1 } else { vs2 }

    if vr < ver_dlen.len() { push_dep(vr, 1usize, vs_any13, ver_dlen, dep_pkg, dep_vs, st) }
    if vr < ver_dlen.len() { push_dep(vr, 9usize, vs_t, ver_dlen, dep_pkg, dep_vs, st) }

    for p in 1usize..9usize {
      pkg_voff[p] = st[5usize]; pkg_vlen[p] = 3usize
      push_vd(v1, p + 1usize, vs1, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
      push_vd(v2, p + 1usize, vs2, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
      push_vd(v3, p + 1usize, vs3, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    }
    pkg_voff[9usize] = st[5usize]; pkg_vlen[9usize] = 3usize
    let _z0: usize = push_ver(v1, ver_sv, ver_doff, ver_dlen, st)
    let _z1: usize = push_ver(v2, ver_sv, ver_doff, ver_dlen, st)
    let _z2: usize = push_ver(v3, ver_sv, ver_doff, ver_dlen, st)
    return
  }

  if arch == 4u64 {
    st[4usize] = 5usize
    for i in 1usize..5usize { add_pkg_name_dict(i, D_AUTH + i - 1usize, dict, doff, dlen, spool, pkg_noff, pkg_nlen, st) }
    let v10: usize = v100
    let v11: usize = sv_new(1u64, 1u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let v12: usize = sv_new(1u64, 2u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let v20: usize = sv_new(2u64, 0u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let v30_0: usize = sv_new(3u64, 0u64, 0u64, 0usize, 1usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let vs1: usize = vs_new_one(BND_INCLUDED, v10, BND_EXCLUDED, v200_0, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let vs2: usize = vs_new_one(BND_INCLUDED, v20, BND_EXCLUDED, v30_0, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let swap: bool = (r & 1u64) == 1u64

    if vr < ver_dlen.len() { push_dep(vr, 1usize, vs1, ver_dlen, dep_pkg, dep_vs, st) }
    if vr < ver_dlen.len() { push_dep(vr, 3usize, vs1, ver_dlen, dep_pkg, dep_vs, st) }

    pkg_voff[1usize] = st[5usize]; pkg_vlen[1usize] = 3usize
    let avs: usize = if !swap { vs2 } else { vs1 }
    for i in 0usize..3usize {
      push_vd(if i == 0usize { v10 } else if i == 1usize { v11 } else { v12 }, 2usize, avs, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    }

    pkg_voff[2usize] = st[5usize]; pkg_vlen[2usize] = 2usize
    let _c0: usize = push_ver(v10, ver_sv, ver_doff, ver_dlen, st)
    let _c1: usize = push_ver(v20, ver_sv, ver_doff, ver_dlen, st)

    pkg_voff[3usize] = st[5usize]; pkg_vlen[3usize] = 2usize
    for i in 0usize..2usize {
      push_vd(if i == 0usize { v10 } else { v11 }, 4usize, vs1, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    }

    pkg_voff[4usize] = st[5usize]; pkg_vlen[4usize] = 2usize
    let tvs: usize = if !swap { vs1 } else { vs2 }
    for i in 0usize..2usize {
      push_vd(if i == 0usize { v10 } else { v20 }, 2usize, tvs, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    }
    return
  }

  if arch == 5u64 {
    st[4usize] = 5usize
    for i in 1usize..5usize { add_pkg_name_dict(i, D_A + i - 1usize, dict, doff, dlen, spool, pkg_noff, pkg_nlen, st) }
    let v1: usize = v100
    let v2: usize = sv_new(2u64, 0u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let v3: usize = sv_new(3u64, 0u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let s1: usize = vs_singleton(v1, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let s2: usize = vs_singleton(v2, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let s3: usize = vs_singleton(v3, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let u13: usize = vs_union(s1, s3, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let not3: usize = vs_complement(s3, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let not2: usize = vs_complement(s2, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let dver: usize = if (r & 1u64) == 0u64 { s1 } else { s2 }

    if vr < ver_dlen.len() { push_dep(vr, 1usize, u13, ver_dlen, dep_pkg, dep_vs, st) }
    if vr < ver_dlen.len() { push_dep(vr, 2usize, not3, ver_dlen, dep_pkg, dep_vs, st) }

    pkg_voff[1usize] = st[5usize]; pkg_vlen[1usize] = 3usize
    push_vd(v1, 3usize, not2, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    push_vd(v2, 3usize, u13, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    push_vd(v3, 4usize, s3, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)

    pkg_voff[2usize] = st[5usize]; pkg_vlen[2usize] = 3usize
    push_vd(v1, 4usize, not3, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    push_vd(v2, 4usize, not3, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    push_vd(v3, 4usize, VS_ANY_ID, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)

    pkg_voff[3usize] = st[5usize]; pkg_vlen[3usize] = 3usize
    for i in 0usize..3usize {
      push_vd(if i == 0usize { v1 } else if i == 1usize { v2 } else { v3 }, 4usize, dver, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    }

    pkg_voff[4usize] = st[5usize]; pkg_vlen[4usize] = 3usize
    for i in 0usize..3usize {
      let _d: usize = push_ver(if i == 0usize { v1 } else if i == 1usize { v2 } else { v3 }, ver_sv, ver_doff, ver_dlen, st)
    }
    return
  }

  if arch == 6u64 {
    let n: usize = 24usize
    st[4usize] = n + 1usize
    for i in 1usize..(n + 1usize) { add_pkg_name_num(i, D_PKG, i, 2usize, dict, doff, dlen, spool, pkg_noff, pkg_nlen, st) }
    let v10: usize = v100
    let v11: usize = sv_new(1u64, 1u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let vcap: usize = sv_new(1u64, 3u64 + (r & 1u64), 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let vs_ge1: usize = vs_new_one(BND_INCLUDED, v11, BND_EXCLUDED, v200_0, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let vs_le3: usize = vs_new_one(BND_INCLUDED, v11, BND_INCLUDED, vcap, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)

    for k in 1usize..5usize { if vr < ver_dlen.len() { push_dep(vr, k, vs_ge1, ver_dlen, dep_pkg, dep_vs, st) } }

    for p in 1usize..(n + 1usize) {
      pkg_voff[p] = st[5usize]; pkg_vlen[p] = 5usize
      for m in 1usize..6usize {
        let vm: usize = sv_new(1u64, m as u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
        let vi: usize = push_ver(vm, ver_sv, ver_doff, ver_dlen, st)
        if p + 4usize <= n {
          if vi < ver_dlen.len() { push_dep(vi, p + 4usize, if (p % 3usize == 0usize) && (m == 5usize) { vs_le3 } else { vs_ge1 }, ver_dlen, dep_pkg, dep_vs, st) }
        }
        if p + 7usize <= n {
          if vi < ver_dlen.len() { push_dep(vi, p + 7usize, vs_ge1, ver_dlen, dep_pkg, dep_vs, st) }
        }
      }
    }
    return
  }

  // arch == 7
  let n: usize = 16usize
  st[4usize] = n + 1usize
  for i in 1usize..(n + 1usize) { add_pkg_name_num(i, D_S, i, 2usize, dict, doff, dlen, spool, pkg_noff, pkg_nlen, st) }
  let v10: usize = v100
  let v11: usize = sv_new(1u64, 1u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
  let v20: usize = sv_new(2u64, 0u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
  let v21: usize = sv_new(2u64, 1u64, 0u64, 0usize, 0usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
  let v30_0: usize = sv_new(3u64, 0u64, 0u64, 0usize, 1usize, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
  let vs1: usize = vs_new_one(BND_INCLUDED, v10, BND_EXCLUDED, v200_0, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
  let vs2: usize = vs_new_one(BND_INCLUDED, v20, BND_EXCLUDED, v30_0, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
  let vs_any12: usize = vs_new_one(BND_INCLUDED, v10, BND_EXCLUDED, v30_0, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)

  if vr < ver_dlen.len() { push_dep(vr, 1usize, vs_any12, ver_dlen, dep_pkg, dep_vs, st) }
  if vr < ver_dlen.len() { push_dep(vr, n, if (r & 1u64) == 0u64 { vs1 } else { vs2 }, ver_dlen, dep_pkg, dep_vs, st) }

  for p in 1usize..n {
    pkg_voff[p] = st[5usize]; pkg_vlen[p] = 4usize
    for i in 0usize..4usize {
      let sv: usize = if i == 0usize { v10 } else if i == 1usize { v11 } else if i == 2usize { v20 } else { v21 }
      push_vd(sv, p + 1usize, if i < 2usize { vs1 } else { vs2 }, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st)
    }
  }
  pkg_voff[n] = st[5usize]; pkg_vlen[n] = 4usize
  for i in 0usize..4usize {
    let _z: usize = push_ver(if i == 0usize { v10 } else if i == 1usize { v11 } else if i == 2usize { v20 } else { v21 }, ver_sv, ver_doff, ver_dlen, st)
  }
}

fn bench_worker_range(start: usize, end: usize, dict: &[u8], doff: &[usize], dlen: &[usize], sha_k: &[u32], out_res: &mut [u64]) -> i32
  requires doff.len() >= 64usize
  requires dlen.len() >= 64usize
  requires sha_k.len() >= 64usize
{
  region wr {
    let mut spool = alloc<u8>(512usize) in wr
    let mut sv_maj = alloc<u64>(256usize) in wr
    let mut sv_min = alloc<u64>(256usize) in wr
    let mut sv_pat = alloc<u64>(256usize) in wr
    let mut sv_poff = alloc<usize>(256usize) in wr
    let mut sv_plen = alloc<usize>(256usize) in wr
    let mut iv_lk = alloc<u8>(512usize) in wr
    let mut iv_lv = alloc<usize>(512usize) in wr
    let mut iv_hk = alloc<u8>(512usize) in wr
    let mut iv_hv = alloc<usize>(512usize) in wr
    let mut vs_off = alloc<usize>(512usize) in wr
    let mut vs_len = alloc<usize>(512usize) in wr
    let mut pkg_noff = alloc<usize>(64usize) in wr
    let mut pkg_nlen = alloc<usize>(64usize) in wr
    let mut pkg_voff = alloc<usize>(64usize) in wr
    let mut pkg_vlen = alloc<usize>(64usize) in wr
    let mut ver_sv = alloc<usize>(256usize) in wr
    let mut ver_doff = alloc<usize>(256usize) in wr
    let mut ver_dlen = alloc<usize>(256usize) in wr
    let mut dep_pkg = alloc<usize>(512usize) in wr
    let mut dep_vs = alloc<usize>(512usize) in wr

    let mut inc_toff = alloc<usize>(256usize) in wr
    let mut inc_tlen = alloc<usize>(256usize) in wr
    let mut inc_cause = alloc<u8>(256usize) in wr
    let mut inc_ca = alloc<usize>(256usize) in wr
    let mut inc_cb = alloc<usize>(256usize) in wr
    let mut it_pkg = alloc<usize>(512usize) in wr
    let mut it_pos = alloc<u8>(512usize) in wr
    let mut it_vs = alloc<usize>(512usize) in wr
    let mut pkg_inc_head = alloc<usize>(64usize) in wr
    let mut pinc_inc = alloc<usize>(512usize) in wr
    let mut pinc_next = alloc<usize>(512usize) in wr
    let mut asgn_pkg = alloc<usize>(256usize) in wr
    let mut asgn_pos = alloc<u8>(256usize) in wr
    let mut asgn_vs = alloc<usize>(256usize) in wr
    let mut asgn_lvl = alloc<usize>(256usize) in wr
    let mut asgn_dec = alloc<u8>(256usize) in wr
    let mut asgn_cause = alloc<usize>(256usize) in wr
    let mut asgn_vidx = alloc<usize>(256usize) in wr
    let mut pt_has = alloc<u8>(64usize) in wr
    let mut pt_pos = alloc<u8>(64usize) in wr
    let mut pt_vs = alloc<usize>(64usize) in wr
    let mut decided_vidx = alloc<usize>(64usize) in wr
    let mut st = alloc<usize>(16usize) in wr
    let mut tmp_pos = alloc<u8>(2usize) in wr
    let mut tmp_vs = alloc<usize>(2usize) in wr
    let mut m_pkg = alloc<usize>(64usize) in wr
    let mut m_pos = alloc<u8>(64usize) in wr
    let mut m_vs = alloc<usize>(64usize) in wr
    let mut changed_q = alloc<usize>(256usize) in wr
    let mut dfs_col = alloc<u8>(64usize) in wr
    let mut dfs_u = alloc<usize>(64usize) in wr
    let mut dfs_di = alloc<usize>(64usize) in wr
    let mut ref_cnt = alloc<usize>(256usize) in wr
    let mut line_nums = alloc<usize>(256usize) in wr
    let mut line_cnt = alloc<usize>(1usize) in wr
    let mut pos_arr = alloc<usize>(1usize) in wr
    let mut sha_w = alloc<u32>(64usize) in wr
    let mut sha_st = alloc<u32>(8usize) in wr
    let mut sha_tail = alloc<u8>(128usize) in wr
    let mut hex_buf = alloc<u8>(64usize) in wr
    let mut obuf = alloc<u8>(2048usize) in wr

    let mut sum_h: u64 = 0u64
    let mut xor_h: u64 = 0u64
    let mut tot_b: u64 = 0u64
    let mut sat_c: u64 = 0u64
    let mut unsat_c: u64 = 0u64

    for idx in start..end {
      build_bench_registry(
        idx as u64, dict, doff, dlen, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen,
        iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len,
        pkg_noff, pkg_nlen, pkg_voff, pkg_vlen, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st
      )
      let rc: i32 = solve_pubgrub(
        spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen,
        iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len,
        pkg_voff, pkg_vlen, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs,
        inc_toff, inc_tlen, inc_cause, inc_ca, inc_cb, it_pkg, it_pos, it_vs,
        pkg_inc_head, pinc_inc, pinc_next,
        asgn_pkg, asgn_pos, asgn_vs, asgn_lvl, asgn_dec, asgn_cause, asgn_vidx,
        pt_has, pt_pos, pt_vs, decided_vidx, st, tmp_pos, tmp_vs,
        m_pkg, m_pos, m_vs, changed_q, dfs_col, dfs_u, dfs_di
      )
      let mut olen: usize = 0usize
      if rc == OK {
        olen = format_lockfile(st[4usize], spool, pkg_noff, pkg_nlen, pkg_voff, ver_sv, decided_vidx, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, dict, doff, dlen, sha_k, sha_w, sha_st, sha_tail, hex_buf, obuf)
        sat_c = sat_c + 1u64
      } else if rc == ERR_UNSAT {
        olen = explain_unsat(st[12usize], st[7usize], spool, pkg_noff, pkg_nlen, pkg_vlen, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, inc_toff, inc_tlen, inc_cause, inc_ca, inc_cb, it_pkg, it_pos, it_vs, dict, doff, dlen, ref_cnt, line_nums, line_cnt, pos_arr, obuf)
        unsat_c = unsat_c + 1u64
      } else {
        return rc
      }
      if olen > obuf.len() { return ERR_CAPACITY }
      let h: u64 = splitmix64(fnv1a_bytes(obuf, olen) ^ (wrapping_mul(idx as u64, 0x9E3779B97F4A7C15u64)))
      sum_h = sum_h + h
      xor_h = xor_h ^ h
      tot_b = tot_b + (olen as u64)
    }

    out_res[0usize] = sum_h
    out_res[1usize] = xor_h
    out_res[2usize] = tot_b
    out_res[3usize] = sat_c
    out_res[4usize] = unsat_c
    0i32
  }
}

fn run_bench(count: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut dict = alloc<u8>(1024usize) in br
    let mut doff = alloc<usize>(64usize) in br
    let mut dlen = alloc<usize>(64usize) in br
    init_str_dict(dict, doff, dlen)
    let mut sha_k = alloc<u32>(64usize) in br
    fill_sha256_k(sha_k)

    let n_chunks: usize = if jobs <= 1usize || count < 256usize { 1usize } else { 256usize }
    let mut c_sum = alloc<u64>(n_chunks) in br
    let mut c_xor = alloc<u64>(n_chunks) in br
    let mut c_bytes = alloc<u64>(n_chunks) in br
    let mut c_sat = alloc<u64>(n_chunks) in br
    let mut c_unsat = alloc<u64>(n_chunks) in br
    let mut c_err = alloc<i32>(n_chunks) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut res = alloc<u64>(5usize) in br
      let er: i32 = bench_worker_range(0usize, count, dict, doff, dlen, sha_k, res)
      c_sum[0usize] = res[0usize]; c_xor[0usize] = res[1usize]
      c_bytes[0usize] = res[2usize]; c_sat[0usize] = res[3usize]
      c_unsat[0usize] = res[4usize]; c_err[0usize] = er
    } else {
      par for c in 0usize..n_chunks {
        let s: usize = (c * count) / n_chunks
        let e: usize = ((c + 1usize) * count) / n_chunks
        region cr {
          let mut res = alloc<u64>(5usize) in cr
          let er: i32 = bench_worker_range(s, e, dict, doff, dlen, sha_k, res)
          c_sum[c] = res[0usize]; c_xor[c] = res[1usize]
          c_bytes[c] = res[2usize]; c_sat[c] = res[3usize]
          c_unsat[c] = res[4usize]; c_err[c] = er
        }
      }
    }
    let t1: u64 = now_ns()

    let mut tot_sum: u64 = 0u64
    let mut tot_xor: u64 = 0u64
    let mut tot_bytes: u64 = 0u64
    let mut tot_sat: u64 = 0u64
    let mut tot_unsat: u64 = 0u64
    for c in 0usize..n_chunks {
      if c_err[c] != 0i32 {
        stderr_str("phase_pubgrub bench: internal solver error rc=")
        let er_abs: u64 = if c_err[c] < 0i32 { (0i32 - c_err[c]) as u64 } else { c_err[c] as u64 }
        stdout_u64(er_abs); stdout_str("\n")
        return 1i32
      }
      tot_sum = tot_sum + c_sum[c]
      tot_xor = tot_xor ^ c_xor[c]
      tot_bytes = tot_bytes + c_bytes[c]
      tot_sat = tot_sat + c_sat[c]
      tot_unsat = tot_unsat + c_unsat[c]
    }
    let digest: u64 = splitmix64(tot_sum ^ (wrapping_mul(tot_xor, 13787848793156543929u64)))
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let sps: u64 = ((count as u64) * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PHASE_PUBGRUB BENCH"); stdout_esc(color, "[0m")
    stdout_str(" graphs="); stdout_u64(count as u64)
    stdout_str(" sat="); stdout_u64(tot_sat)
    stdout_str(" unsat="); stdout_u64(tot_unsat)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_fixed2(ms_100)
    stdout_str(" solves_per_sec="); stdout_u64(sps)
    stdout_str(" out_bytes="); stdout_u64(tot_bytes)
    stdout_str(" digest="); stdout_hex_u64(digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 8. Top-Level Solve & Selftest
// ============================================================================

fn solve_manifest_buf(raw: &[u8], raw_len: usize, out: &mut [u8], out_len: &mut [usize], err: &mut [u8], err_len: &mut [usize]) -> i32 {
  if raw_len > raw.len() { return ERR_MANIFEST }
  if err_len.len() < 1usize || out_len.len() < 1usize { return ERR_CAPACITY }
  region sr {
    let mut spool = alloc<u8>(65536usize) in sr
    let mut sv_maj = alloc<u64>(4096usize) in sr
    let mut sv_min = alloc<u64>(4096usize) in sr
    let mut sv_pat = alloc<u64>(4096usize) in sr
    let mut sv_poff = alloc<usize>(4096usize) in sr
    let mut sv_plen = alloc<usize>(4096usize) in sr
    let mut iv_lk = alloc<u8>(16384usize) in sr
    let mut iv_lv = alloc<usize>(16384usize) in sr
    let mut iv_hk = alloc<u8>(16384usize) in sr
    let mut iv_hv = alloc<usize>(16384usize) in sr
    let mut vs_off = alloc<usize>(8192usize) in sr
    let mut vs_len = alloc<usize>(8192usize) in sr
    let mut pkg_noff = alloc<usize>(256usize) in sr
    let mut pkg_nlen = alloc<usize>(256usize) in sr
    let mut pkg_voff = alloc<usize>(256usize) in sr
    let mut pkg_vlen = alloc<usize>(256usize) in sr
    let mut ver_sv = alloc<usize>(2048usize) in sr
    let mut ver_doff = alloc<usize>(2048usize) in sr
    let mut ver_dlen = alloc<usize>(2048usize) in sr
    let mut dep_pkg = alloc<usize>(4096usize) in sr
    let mut dep_vs = alloc<usize>(4096usize) in sr

    let mut inc_toff = alloc<usize>(4096usize) in sr
    let mut inc_tlen = alloc<usize>(4096usize) in sr
    let mut inc_cause = alloc<u8>(4096usize) in sr
    let mut inc_ca = alloc<usize>(4096usize) in sr
    let mut inc_cb = alloc<usize>(4096usize) in sr
    let mut it_pkg = alloc<usize>(16384usize) in sr
    let mut it_pos = alloc<u8>(16384usize) in sr
    let mut it_vs = alloc<usize>(16384usize) in sr
    let mut pkg_inc_head = alloc<usize>(256usize) in sr
    let mut pinc_inc = alloc<usize>(16384usize) in sr
    let mut pinc_next = alloc<usize>(16384usize) in sr
    let mut asgn_pkg = alloc<usize>(4096usize) in sr
    let mut asgn_pos = alloc<u8>(4096usize) in sr
    let mut asgn_vs = alloc<usize>(4096usize) in sr
    let mut asgn_lvl = alloc<usize>(4096usize) in sr
    let mut asgn_dec = alloc<u8>(4096usize) in sr
    let mut asgn_cause = alloc<usize>(4096usize) in sr
    let mut asgn_vidx = alloc<usize>(4096usize) in sr
    let mut pt_has = alloc<u8>(256usize) in sr
    let mut pt_pos = alloc<u8>(256usize) in sr
    let mut pt_vs = alloc<usize>(256usize) in sr
    let mut decided_vidx = alloc<usize>(256usize) in sr
    let mut st = alloc<usize>(16usize) in sr
    let mut tmp_pos = alloc<u8>(2usize) in sr
    let mut tmp_vs = alloc<usize>(2usize) in sr
    let mut m_pkg = alloc<usize>(256usize) in sr
    let mut m_pos = alloc<u8>(256usize) in sr
    let mut m_vs = alloc<usize>(256usize) in sr
    let mut changed_q = alloc<usize>(4096usize) in sr
    let mut dfs_col = alloc<u8>(256usize) in sr
    let mut dfs_u = alloc<usize>(256usize) in sr
    let mut dfs_di = alloc<usize>(256usize) in sr
    let mut ref_cnt = alloc<usize>(4096usize) in sr
    let mut line_nums = alloc<usize>(4096usize) in sr
    let mut line_cnt = alloc<usize>(1usize) in sr
    let mut pos_arr = alloc<usize>(1usize) in sr
    let mut sha_k = alloc<u32>(64usize) in sr
    fill_sha256_k(sha_k)
    let mut sha_w = alloc<u32>(64usize) in sr
    let mut sha_st = alloc<u32>(8usize) in sr
    let mut sha_tail = alloc<u8>(128usize) in sr
    let mut hex_buf = alloc<u8>(64usize) in sr
    let mut dict = alloc<u8>(1024usize) in sr
    let mut doff = alloc<usize>(64usize) in sr
    let mut dlen = alloc<usize>(64usize) in sr
    init_str_dict(dict, doff, dlen)

    out_len[0usize] = 0usize
    err_len[0usize] = 0usize

    let prc: i32 = parse_manifest(
      raw, raw_len, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen,
      iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len,
      pkg_noff, pkg_nlen, pkg_voff, pkg_vlen, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs, st
    )
    if prc != OK {
      let mut p: usize = buf_push_str(err, 0usize, "REJECTED: ")
      if p <= err.len() {
        if prc == ERR_SEMVER { p = buf_push_str(err, p, "invalid SemVer") }
        else if prc == ERR_RANGE { p = buf_push_str(err, p, "invalid range") }
        else if prc == ERR_CYCLE { p = buf_push_str(err, p, "dependency cycle") }
        else if prc == ERR_CAPACITY { p = buf_push_str(err, p, "capacity exceeded") }
        else { p = buf_push_str(err, p, "malformed manifest") }
      }
      p = buf_push_byte(err, p, 10u8)
      err_len[0usize] = p
      return prc
    }

    let src: i32 = solve_pubgrub(
      spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen,
      iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len,
      pkg_voff, pkg_vlen, ver_sv, ver_doff, ver_dlen, dep_pkg, dep_vs,
      inc_toff, inc_tlen, inc_cause, inc_ca, inc_cb, it_pkg, it_pos, it_vs,
      pkg_inc_head, pinc_inc, pinc_next,
      asgn_pkg, asgn_pos, asgn_vs, asgn_lvl, asgn_dec, asgn_cause, asgn_vidx,
      pt_has, pt_pos, pt_vs, decided_vidx, st, tmp_pos, tmp_vs,
      m_pkg, m_pos, m_vs, changed_q, dfs_col, dfs_u, dfs_di
    )
    if src == ERR_CYCLE {
      let mut p: usize = buf_push_str(err, 0usize, "REJECTED: dependency cycle involving '")
      let w: usize = st[12usize]
      if w < st[4usize] { p = buf_push_slice(err, p, spool, pkg_noff[w], pkg_nlen[w]) }
      if p <= err.len() { p = buf_push_str(err, p, "'\n") }
      err_len[0usize] = p
      return ERR_CYCLE
    }
    if src == ERR_UNSAT {
      err_len[0usize] = explain_unsat(
        st[12usize], st[7usize], spool, pkg_noff, pkg_nlen, pkg_vlen,
        sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len,
        inc_toff, inc_tlen, inc_cause, inc_ca, inc_cb, it_pkg, it_pos, it_vs, dict, doff, dlen, ref_cnt, line_nums, line_cnt, pos_arr, err
      )
      return ERR_UNSAT
    }
    if src != OK {
      err_len[0usize] = buf_push_str(err, 0usize, "REJECTED: solver capacity exceeded\n")
      return src
    }
    out_len[0usize] = format_lockfile(st[4usize], spool, pkg_noff, pkg_nlen, pkg_voff, ver_sv, decided_vidx, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, dict, doff, dlen, sha_k, sha_w, sha_st, sha_tail, hex_buf, out)
    OK
  }
}

fn buf_contains_str(buf: &[u8], len: usize, needle: str) -> bool {
  let nl: usize = needle.len()
  if nl == 0usize { return true }
  if nl > len { return false }
  let lim: usize = len - nl + 1usize
  for i in 0usize..lim {
    let mut ok: bool = true
    for j in 0usize..nl {
      if buf[i + j] != str_byte(needle, j) { ok = false; break }
    }
    if ok { return true }
  }
  false
}

fn test_solve_str(manifest: str, expect_rc: i32, expect_sub: str) -> bool {
  region tr {
    let n: usize = manifest.len()
    let mut raw = alloc<u8>(n + 1usize) in tr
    for i in 0usize..n { raw[i] = str_byte(manifest, i) }
    let mut out = alloc<u8>(16384usize) in tr
    let mut err = alloc<u8>(16384usize) in tr
    let mut olen = alloc<usize>(1usize) in tr
    let mut elen = alloc<usize>(1usize) in tr
    let rc: i32 = solve_manifest_buf(raw, n, out, olen, err, elen)
    if rc != expect_rc { return false }
    if expect_rc == OK {
      return elen[0usize] == 0usize && buf_contains_str(out, olen[0usize], expect_sub)
    }
    olen[0usize] == 0usize && buf_contains_str(err, elen[0usize], expect_sub)
  }
}

fn test_sv_order(a: str, b: str) -> bool {
  region tr {
    let mut spool = alloc<u8>(512usize) in tr
    let mut sv_maj = alloc<u64>(16usize) in tr
    let mut sv_min = alloc<u64>(16usize) in tr
    let mut sv_pat = alloc<u64>(16usize) in tr
    let mut sv_poff = alloc<usize>(16usize) in tr
    let mut sv_plen = alloc<usize>(16usize) in tr
    let mut iv_lk = alloc<u8>(16usize) in tr
    let mut iv_lv = alloc<usize>(16usize) in tr
    let mut iv_hk = alloc<u8>(16usize) in tr
    let mut iv_hv = alloc<usize>(16usize) in tr
    let mut vs_off = alloc<usize>(16usize) in tr
    let mut vs_len = alloc<usize>(16usize) in tr
    let mut st = alloc<usize>(16usize) in tr
    init_arena_base(spool, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let mut ba = alloc<u8>(a.len() + 1usize) in tr
    let mut bb = alloc<u8>(b.len() + 1usize) in tr
    for i in 0usize..a.len() { ba[i] = str_byte(a, i) }
    for i in 0usize..b.len() { bb[i] = str_byte(b, i) }
    let sa: usize = parse_semver(ba, 0usize, a.len(), spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let sb: usize = parse_semver(bb, 0usize, b.len(), spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    if sa == NONE_IDX || sb == NONE_IDX { return false }
    semver_cmp(sa, sb, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen) < 0i32
  }
}

fn test_sv_reject(s: str) -> bool {
  region tr {
    let mut spool = alloc<u8>(512usize) in tr
    let mut sv_maj = alloc<u64>(16usize) in tr
    let mut sv_min = alloc<u64>(16usize) in tr
    let mut sv_pat = alloc<u64>(16usize) in tr
    let mut sv_poff = alloc<usize>(16usize) in tr
    let mut sv_plen = alloc<usize>(16usize) in tr
    let mut iv_lk = alloc<u8>(16usize) in tr
    let mut iv_lv = alloc<usize>(16usize) in tr
    let mut iv_hk = alloc<u8>(16usize) in tr
    let mut iv_hv = alloc<usize>(16usize) in tr
    let mut vs_off = alloc<usize>(16usize) in tr
    let mut vs_len = alloc<usize>(16usize) in tr
    let mut st = alloc<usize>(16usize) in tr
    init_arena_base(spool, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let mut b = alloc<u8>(s.len() + 1usize) in tr
    for i in 0usize..s.len() { b[i] = str_byte(s, i) }
    parse_semver(b, 0usize, s.len(), spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st) == NONE_IDX
  }
}

fn test_range_match(ver: str, rng: str, expect: bool) -> bool {
  region tr {
    let mut spool = alloc<u8>(512usize) in tr
    let mut sv_maj = alloc<u64>(32usize) in tr
    let mut sv_min = alloc<u64>(32usize) in tr
    let mut sv_pat = alloc<u64>(32usize) in tr
    let mut sv_poff = alloc<usize>(32usize) in tr
    let mut sv_plen = alloc<usize>(32usize) in tr
    let mut iv_lk = alloc<u8>(128usize) in tr
    let mut iv_lv = alloc<usize>(128usize) in tr
    let mut iv_hk = alloc<u8>(128usize) in tr
    let mut iv_hv = alloc<usize>(128usize) in tr
    let mut vs_off = alloc<usize>(64usize) in tr
    let mut vs_len = alloc<usize>(64usize) in tr
    let mut st = alloc<usize>(16usize) in tr
    init_arena_base(spool, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    let mut bv = alloc<u8>(ver.len() + 1usize) in tr
    let mut br = alloc<u8>(rng.len() + 1usize) in tr
    for i in 0usize..ver.len() { bv[i] = str_byte(ver, i) }
    for i in 0usize..rng.len() { br[i] = str_byte(rng, i) }
    let sv: usize = parse_semver(bv, 0usize, ver.len(), spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
    let vs: usize = parse_range(br, 0usize, rng.len(), spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
    if sv == NONE_IDX || vs == NONE_IDX { return false }
    vs_contains(vs, sv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len) == expect
  }
}

fn run_selftest(color: bool) -> i32 {
  let mut passed: u64 = 0u64
  let mut failed: u64 = 0u64

  // SemVer 2.0 precedence chain (10 checks)
  if test_sv_order("1.0.0-alpha", "1.0.0-alpha.1") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_sv_order("1.0.0-alpha.1", "1.0.0-alpha.beta") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_sv_order("1.0.0-alpha.beta", "1.0.0-beta") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_sv_order("1.0.0-beta", "1.0.0-beta.2") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_sv_order("1.0.0-beta.2", "1.0.0-beta.11") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_sv_order("1.0.0-beta.11", "1.0.0-rc.1") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_sv_order("1.0.0-rc.1", "1.0.0") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_sv_order("1.0.0", "1.0.1") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_sv_order("1.0.1", "1.1.0") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_sv_order("1.1.0", "2.0.0") { passed = passed + 1u64 } else { failed = failed + 1u64 }

  // Invalid SemVer rejections (8 checks)
  if test_sv_reject("01.0.0") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_sv_reject("1.02.0") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_sv_reject("1.0") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_sv_reject("1.0.0-01") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_sv_reject("1.0.0-") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_sv_reject("1.0.0+") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_sv_reject("1.0.0-a..b") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_sv_reject("v1.0.0") { passed = passed + 1u64 } else { failed = failed + 1u64 }

  // Range algebra checks (8 checks)
  if test_range_match("1.2.3", "^1.2.3", true) { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_range_match("2.0.0-alpha.1", "^1.2.3", false) { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_range_match("0.2.9", "^0.2.3", true) { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_range_match("0.3.0-0", "^0.2.3", false) { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_range_match("1.2.9", "~1.2.3", true) { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_range_match("1.5.0", ">=1.0.0, <2.0.0, !=1.5.0", false) { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_range_match("3.1.0", "^1.0.0 || ^3.0.0", true) { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_range_match("2.0.0", "^1.0.0 || ^3.0.0", false) { passed = passed + 1u64 } else { failed = failed + 1u64 }

  // PubGrub CDCL graphs + fail-closed checks (6 checks)
  if test_solve_str("root app 1.0.0\ndep a ^1.0.0\ndep b ^1.0.0\npkg a 1.0.0\ndep c >=1.0.0, <2.0.0\npkg b 1.0.0\ndep c >=1.2.0, <1.5.0\npkg c 1.0.0\npkg c 1.3.0\npkg c 1.6.0\n", OK, "pkg c 1.3.0\n") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_solve_str("root app 1.0.0\ndep foo ^1.0.0\ndep bar ^1.0.0\npkg foo 1.2.0\ndep bar ^2.0.0\npkg foo 1.1.0\ndep bar ^1.0.0\npkg bar 1.0.0\npkg bar 2.0.0\n", OK, "pkg foo 1.1.0\n") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_solve_str("root app 1.0.0\ndep foo ^1.0.0\ndep bar ^1.0.0\npkg foo 1.0.0\ndep bar ^2.0.0\npkg bar 1.0.0\npkg bar 2.0.0\n", ERR_UNSAT, "version solving failed.") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_solve_str("root app 1.0.0\ndep a ^1.0.0\npkg a 1.0.0\ndep b ^1.0.0\npkg b 1.0.0\ndep a ^1.0.0\n", ERR_CYCLE, "cycle") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_solve_str("root app 1.0.0\ndep ghost ^1.0.0\n", ERR_UNSAT, "does not exist") { passed = passed + 1u64 } else { failed = failed + 1u64 }
  if test_solve_str("bogus line\n", ERR_MANIFEST, "REJECTED") { passed = passed + 1u64 } else { failed = failed + 1u64 }

  if failed > 0u64 {
    stderr_str("PHASE_PUBGRUB SELFTEST FAILED\n")
    return 1i32
  }
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;52;211;153m")
  stdout_str("PHASE_PUBGRUB SELFTEST PASS"); stdout_esc(color, "[0m")
  stdout_str(" passed="); stdout_u64(passed)
  stdout_str(" failed=0\n")
  0i32
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_pubgrub"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase verified PubGrub CDCL solver & SHA-256 lockfile generator\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_pubgrub solve <file> [--no-color]\n")
  stdout_str("  phase_pubgrub solve --inline <manifest> [--no-color]\n")
  stdout_str("  phase_pubgrub check-range <semver> <range> [--no-color]\n")
  stdout_str("  phase_pubgrub selftest [--no-color]\n")
  stdout_str("  phase_pubgrub bench --count <N> --jobs <J> [--no-color]\n")
}

fn unescape_newlines(src: &[u8], len: usize, dst: &mut [u8]) -> usize {
  let mut p: usize = 0usize
  let mut i: usize = 0usize
  while i < len {
    if src[i] == 92u8 && i + 1usize < len && src[i + 1usize] == 110u8 {
      p = buf_push_byte(dst, p, 10u8)
      i = i + 2usize
    } else {
      p = buf_push_byte(dst, p, src[i])
      i = i + 1usize
    }
  }
  p
}

fn main() -> i32 {
  region mr {
    let mut color: bool = !has_no_color_env()
    let mut want_help: bool = false
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos1_len: usize = 0usize
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut pos2_len: usize = 0usize
    let mut n_pos: usize = 0usize
    let mut has_inline: bool = false
    let mut inline_buf = alloc<u8>(65536usize) in mr
    let mut inline_len: usize = 0usize
    let mut count: usize = 2000usize
    let mut jobs: usize = 1usize
    let mut tmp = alloc<u8>(65536usize) in mr

    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut ai: usize = 1usize
    while ai < argc {
      let an: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if an < 0i64 { 0usize } else { an as usize }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--inline") {
        if ai + 1usize >= argc { stderr_str("phase_pubgrub: --inline requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        inline_len = unescape_newlines(tmp, vnu, inline_buf)
        has_inline = true
      } else if arg_eq(tmp, n, "--count") {
        if ai + 1usize >= argc { stderr_str("phase_pubgrub: --count requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
        if pv <= 0i64 { stderr_str("phase_pubgrub: invalid --count\n"); return 2i32 }
        count = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_pubgrub: --jobs requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "par") {
          jobs = 15usize
        } else {
          let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
          if pv <= 0i64 { stderr_str("phase_pubgrub: invalid --jobs\n"); return 2i32 }
          jobs = pv as usize
        }
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_pubgrub: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n >= 63usize { stderr_str("phase_pubgrub: unknown command\n"); return 2i32 }
        for k in 0usize..n { cmd[k] = tmp[k] }
        cmd_len = n
      } else if n_pos == 0usize {
        if n >= 4095usize { stderr_str("phase_pubgrub: argument too long\n"); return 2i32 }
        for k in 0usize..n { pos1[k] = tmp[k] }
        pos1[n] = 0u8
        pos1_len = n
        n_pos = 1usize
      } else if n_pos == 1usize {
        if n >= 4095usize { stderr_str("phase_pubgrub: argument too long\n"); return 2i32 }
        for k in 0usize..n { pos2[k] = tmp[k] }
        pos2[n] = 0u8
        pos2_len = n
        n_pos = 2usize
      } else {
        stderr_str("phase_pubgrub: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "selftest") {
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      return run_bench(count, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "check-range") {
      if n_pos != 2usize {
        stderr_str("phase_pubgrub: check-range requires <semver> <range>\n")
        return 2i32
      }
      let mut spool = alloc<u8>(4096usize) in mr
      let mut sv_maj = alloc<u64>(64usize) in mr
      let mut sv_min = alloc<u64>(64usize) in mr
      let mut sv_pat = alloc<u64>(64usize) in mr
      let mut sv_poff = alloc<usize>(64usize) in mr
      let mut sv_plen = alloc<usize>(64usize) in mr
      let mut iv_lk = alloc<u8>(256usize) in mr
      let mut iv_lv = alloc<usize>(256usize) in mr
      let mut iv_hk = alloc<u8>(256usize) in mr
      let mut iv_hv = alloc<usize>(256usize) in mr
      let mut vs_off = alloc<usize>(128usize) in mr
      let mut vs_len = alloc<usize>(128usize) in mr
      let mut st = alloc<usize>(16usize) in mr
      init_arena_base(spool, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
      let sv: usize = parse_semver(pos1, 0usize, pos1_len, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, st)
      if sv == NONE_IDX { stderr_str("phase_pubgrub: REJECTED invalid SemVer\n"); return 1i32 }
      let vs: usize = parse_range(pos2, 0usize, pos2_len, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, st)
      if vs == NONE_IDX { stderr_str("phase_pubgrub: REJECTED invalid range\n"); return 1i32 }
      let matched: bool = vs_contains(vs, sv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len)
      let mut dict = alloc<u8>(1024usize) in mr
      let mut doff = alloc<usize>(64usize) in mr
      let mut dlen = alloc<usize>(64usize) in mr
      init_str_dict(dict, doff, dlen)
      let mut ob = alloc<u8>(4096usize) in mr
      let mut p: usize = buf_push_str(ob, 0usize, if matched { "match " } else { "nomatch " })
      p = fmt_semver(sv, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, ob, p)
      p = buf_push_byte(ob, p, 32u8)
      p = fmt_vs(vs, spool, sv_maj, sv_min, sv_pat, sv_poff, sv_plen, iv_lk, iv_lv, iv_hk, iv_hv, vs_off, vs_len, dict, doff, dlen, ob, p)
      p = buf_push_byte(ob, p, 10u8)
      stdout_bytes(ob, p)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "solve") {
      let max_buf: usize = 262144usize
      let mut raw = alloc<u8>(max_buf) in mr
      let mut raw_len: usize = 0usize
      if has_inline {
        for k in 0usize..inline_len { raw[k] = inline_buf[k] }
        raw_len = inline_len
      } else if n_pos == 1usize {
        let rl: i64 = read_file_all(pos1, raw, max_buf)
        if rl < 0i64 { stderr_str("phase_pubgrub: failed to read input file\n"); return 1i32 }
        raw_len = rl as usize
      } else {
        stderr_str("phase_pubgrub: solve requires <file> or --inline <manifest>\n")
        return 2i32
      }
      let mut out = alloc<u8>(65536usize) in mr
      let mut err = alloc<u8>(65536usize) in mr
      let mut olen = alloc<usize>(1usize) in mr
      let mut elen = alloc<usize>(1usize) in mr
      let rc: i32 = solve_manifest_buf(raw, raw_len, out, olen, err, elen)
      if rc != OK {
        stderr_bytes(err, elen[0usize])
        return 1i32
      }
      stdout_bytes(out, olen[0usize])
      return 0i32
    }

    stderr_str("phase_pubgrub: unknown command (try --help)\n")
    2i32
  }
}
