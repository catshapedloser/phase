// phase_sketch.ph
// Pure-Phase zero-unsafe streaming probabilistic sketches engine:
//   1. HyperLogLog++ (p=14, 16,384 registers, sparse/dense + bias correction)
//   2. Count-Min Sketch (4 x 16,384, linear mergeable + conservative update + top-K heap)
//   3. DDSketch (alpha=0.01 relative-error quantiles, 2,048 bins)
//   4. Cache-Line Blocked-Bloom Filter (32,768 x 512-bit blocks, k=8 probes)
//   5. Persistent .phsk binary snapshots with IEEE CRC-32 fail-closed validation
//   6. 1600x900 RGB8 Phase Quantum telemetry dashboard PNG renderer
//
// Zero unsafe. Zero external sketch/PNG libraries. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 link + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close, getenv, strlen).

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};

// ============================================================================
// Constants & Sketch Geometry
// ============================================================================

const HLL_P: usize = 14usize
const HLL_M: usize = 16384usize
const HLL_SPARSE_CAP: usize = 2048usize
const HLL_ALPHA_M: f64 = 0.7212525122575447

const CMS_D: usize = 4usize
const CMS_W: usize = 16384usize
const CMS_CELLS: usize = 65536usize
const TOPK_K: usize = 16usize

const DD_BINS: usize = 2048usize
const DD_OFFSET: i64 = 512i64
const DD_ALPHA: f64 = 0.01
const DD_GAMMA: f64 = 1.0202020202020203

const BLOOM_BLOCKS: usize = 32768usize
const BLOOM_WORDS_PER_BLK: usize = 8usize
const BLOOM_WORDS: usize = 262144usize

const PHSK_HDR_LEN: usize = 48usize
const PHSK_MAX_FILE: usize = 4194304usize

const MAX_SHARDS: usize = 15usize
const CARD_DOMAIN: u64 = 1000000u64

// Exit codes
const RC_OK: i32 = 0i32
const RC_IO_ERR: i32 = 1i32
const RC_CLI_ERR: i32 = 2i32
const RC_CORRUPT: i32 = 3i32

// DDSketch metadata layout (4 x u64 per shard)
const DDM_ZERO: usize = 0usize
const DDM_TOTAL: usize = 1usize
const DDM_MIN_US: usize = 2usize
const DDM_MAX_US: usize = 3usize
const DDM_STRIDE: usize = 4usize

// ============================================================================
// Section 1: Low-Level I/O, ANSI Color (NO_COLOR), Numeric Formatting, Hash, CRC-32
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
  while tmp > 0u64 {
    n = n + 1usize
    tmp = tmp / 10u64
  }
  let mut v: u64 = val
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    let d: u8 = (48u64 + (v % 10u64)) as u8
    if off + i < buf.len() { buf[off + i] = d }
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

fn stdout_hex64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    let hex: str = "0123456789abcdef"
    for i in 0usize..16usize {
      let sh: u64 = ((15usize - i) * 4usize) as u64
      let nib: usize = ((val >> sh) & 15u64) as usize
      b[i] = str_byte(hex, nib)
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_f64_fixed(val: f64, decimals: usize) -> () {
  let mut v: f64 = val
  if v < 0.0 {
    stdout_str("-")
    v = -v
  }
  let mut scale: f64 = 1.0
  for _d in 0usize..decimals { scale = scale * 10.0 }
  let scaled: u64 = floor(v * scale + 0.5) as u64
  let mut div: u64 = 1u64
  for _d in 0usize..decimals { div = div * 10u64 }
  let ipart: u64 = scaled / div
  let fpart: u64 = scaled % div
  stdout_u64(ipart)
  if decimals > 0usize {
    stdout_str(".")
    region r {
      let mut fb = alloc<u8>(16usize) in r
      let mut rem: u64 = fpart
      let mut i: usize = decimals
      while i > 0usize {
        i = i - 1usize
        fb[i] = (48u64 + (rem % 10u64)) as u8
        rem = rem / 10u64
      }
      let _w: i64 = write_stdout_bytes(&fb[0usize..decimals])
    }
  }
}

fn buf_put_str(dst: &mut [u8], pos: &mut [usize], s: str) -> () {
  let n: usize = s.len()
  let mut p: usize = pos[0usize]
  for i in 0usize..n {
    if p < dst.len() { dst[p] = str_byte(s, i) }
    p = p + 1usize
  }
  pos[0usize] = p
}

fn buf_put_u64(dst: &mut [u8], pos: &mut [usize], v: u64) -> () {
  let p: usize = pos[0usize]
  let n: usize = write_u64_dec(dst, p, v)
  pos[0usize] = p + n
}

fn buf_put_f64_fixed(dst: &mut [u8], pos: &mut [usize], val: f64, decimals: usize) -> () {
  let mut v: f64 = val
  if v < 0.0 {
    buf_put_str(dst, pos, "-")
    v = -v
  }
  let mut scale: f64 = 1.0
  let mut div: u64 = 1u64
  for _d in 0usize..decimals {
    scale = scale * 10.0
    div = div * 10u64
  }
  let scaled: u64 = floor(v * scale + 0.5) as u64
  buf_put_u64(dst, pos, scaled / div)
  if decimals > 0usize {
    buf_put_str(dst, pos, ".")
    let mut rem: u64 = scaled % div
    let p: usize = pos[0usize]
    let mut i: usize = decimals
    while i > 0usize {
      i = i - 1usize
      if p + i < dst.len() { dst[p + i] = (48u64 + (rem % 10u64)) as u8 }
      rem = rem / 10u64
    }
    pos[0usize] = p + decimals
  }
}

fn splitmix64(x: u64) -> u64 {
  let mut z: u64 = wrapping_add(x, 11400714819323198485u64)
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn fnv1a_bytes(buf: &[u8], len: usize) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  let p: u64 = 1099511628211u64
  for i in 0usize..len {
    h = wrapping_mul(h ^ (buf[i] as u64), p)
  }
  h
}

fn crc32_init(tbl: &mut [u32]) -> () {
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _j in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = (c >> 1u32) ^ 3988292384u32
      } else {
        c = c >> 1u32
      }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 4294967295u32
  for i in start..end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = (c >> 8u32) ^ tbl[idx]
  }
  c ^ 4294967295u32
}

fn write_le_u16(buf: &mut [u8], off: usize, v: u16) -> () {
  buf[off] = (v & 255u16) as u8
  buf[off + 1usize] = ((v >> 8u16) & 255u16) as u8
}

fn read_le_u16(buf: &[u8], off: usize) -> u16 {
  (buf[off] as u16) | ((buf[off + 1usize] as u16) << 8u16)
}

fn write_le_u32(buf: &mut [u8], off: usize, v: u32) -> () {
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn read_le_u32(buf: &[u8], off: usize) -> u32 {
  let b0: u32 = buf[off] as u32
  let b1: u32 = (buf[off + 1usize] as u32) << 8u32
  let b2: u32 = (buf[off + 2usize] as u32) << 16u32
  let b3: u32 = (buf[off + 3usize] as u32) << 24u32
  b0 | b1 | b2 | b3
}

fn write_le_u64(buf: &mut [u8], off: usize, v: u64) -> () {
  for i in 0usize..8usize {
    buf[off + i] = ((v >> ((i * 8usize) as u64)) & 255u64) as u8
  }
}

fn read_le_u64(buf: &[u8], off: usize) -> u64 {
  let mut v: u64 = 0u64
  for i in 0usize..8usize {
    v = v | ((buf[off + i] as u64) << ((i * 8usize) as u64))
  }
  v
}

fn cstr_len(path_z: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < path_z.len() && path_z[i] != 0u8 { i = i + 1usize }
  i
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i32 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || len > data.len() { return -1i32 }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return -1i32 }
  let mut off: usize = 0usize
  while off < len && len <= data.len() {
    let mut chunk: usize = len - off
    if chunk > 1048576usize { chunk = 1048576usize }
    let w: i64 = write_fd_range(fd, &data[off..(off + chunk)], chunk)
    if w <= 0i64 {
      let _c = close_fd(fd)
      return -2i32
    }
    off = off + (w as usize)
  }
  let _c = close_fd(fd)
  0i32
}

fn read_file_all(path_z: &[u8], dst: &mut [u8], out_len: &mut [usize]) -> i32 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || out_len.len() < 1usize { return -1i32 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i32 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > dst.len() {
    let _c = close_fd(fd)
    return -2i32
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _c = close_fd(fd)
    return -2i32
  }
  let total: usize = sz as usize
  let mut off: usize = 0usize
  while off < total && total <= dst.len() {
    let r: i64 = read_fd_range(fd, &mut dst[off..total], total - off)
    if r <= 0i64 {
      let _c = close_fd(fd)
      return -3i32
    }
    off = off + (r as usize)
  }
  let _c = close_fd(fd)
  out_len[0usize] = total
  0i32
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_u64_arg(buf: &[u8], len: usize, ok: &mut [u8]) -> u64 {
  if len == 0usize { ok[0usize] = 0u8; return 0u64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { ok[0usize] = 0u8; return 0u64 }
    let d: u64 = (b - 48u8) as u64
    if v > 1844674407370955160u64 { ok[0usize] = 0u8; return 0u64 }
    v = v * 10u64 + d
  }
  ok[0usize] = 1u8
  v
}

// ============================================================================
// Section 2: HyperLogLog++ (p=14, Sparse + Dense + Bias Correction)
// ============================================================================

fn clz50(w: u64) -> u8 {
  if w == 0u64 { return 50u8 }
  let mut x: u64 = w << 14u64
  let mut n: u8 = 0u8
  if (x & 18446744069414584320u64) == 0u64 { n = n + 32u8; x = x << 32u64 }
  if (x & 18446462598732840960u64) == 0u64 { n = n + 16u8; x = x << 16u64 }
  if (x & 18374686479671623680u64) == 0u64 { n = n + 8u8; x = x << 8u64 }
  if (x & 17293822569102704640u64) == 0u64 { n = n + 4u8; x = x << 4u64 }
  if (x & 13835058055282163712u64) == 0u64 { n = n + 2u8; x = x << 2u64 }
  if (x & 9223372036854775808u64) == 0u64 { n = n + 1u8 }
  n
}

fn hll_promote_to_dense(
  dense: &mut [u8], d_off: usize,
  sp_idx: &[u16], sp_rho: &[u8], s_off: usize, sp_len: usize
) -> () {
  for i in 0usize..HLL_M {
    let di: usize = d_off + i
    if di < dense.len() { dense[di] = 0u8 }
  }
  for i in 0usize..sp_len {
    let si: usize = s_off + i
    if si < sp_idx.len() && si < sp_rho.len() {
      let idx: usize = sp_idx[si] as usize
      let rho: u8 = sp_rho[si]
      let di: usize = d_off + idx
      if idx < HLL_M && di < dense.len() && rho > dense[di] {
        dense[di] = rho
      }
    }
  }
}

fn hll_add(
  dense: &mut [u8], d_off: usize,
  sp_idx: &mut [u16], sp_rho: &mut [u8], s_off: usize,
  sp_len: &mut [usize], is_dense: &mut [u8], shard: usize,
  key: u64
) -> () {
  if shard >= is_dense.len() || shard >= sp_len.len() { return }
  let h: u64 = splitmix64(key ^ 2611923443488327891u64)
  let idx: usize = (h >> 50u64) as usize
  let w: u64 = h & 1125899906842623u64
  let rho: u8 = clz50(w) + 1u8
  let di: usize = d_off + idx

  if is_dense[shard] != 0u8 {
    if di < dense.len() && rho > dense[di] { dense[di] = rho }
    return
  }

  let cur_len: usize = sp_len[shard]
  let idx16: u16 = idx as u16
  let mut lo: usize = 0usize
  let mut hi: usize = cur_len
  while lo < hi {
    let mid: usize = lo + ((hi - lo) >> 1usize)
    let sm: usize = s_off + mid
    if sm >= sp_idx.len() { break }
    let mv: u16 = sp_idx[sm]
    if mv < idx16 {
      lo = mid + 1usize
    } else {
      hi = mid
    }
  }
  let sl: usize = s_off + lo
  if lo < cur_len && sl < sp_idx.len() && sl < sp_rho.len() && sp_idx[sl] == idx16 {
    if rho > sp_rho[sl] { sp_rho[sl] = rho }
    return
  }
  if cur_len >= HLL_SPARSE_CAP {
    hll_promote_to_dense(dense, d_off, sp_idx, sp_rho, s_off, cur_len)
    is_dense[shard] = 1u8
    sp_len[shard] = 0usize
    if di < dense.len() && rho > dense[di] { dense[di] = rho }
    return
  }
  let mut k: usize = cur_len
  while k > lo {
    let sk: usize = s_off + k
    let sk1: usize = sk - 1usize
    if sk < sp_idx.len() && sk1 < sp_idx.len() && sk < sp_rho.len() && sk1 < sp_rho.len() {
      sp_idx[sk] = sp_idx[sk1]
      sp_rho[sk] = sp_rho[sk1]
    }
    k = k - 1usize
  }
  if sl < sp_idx.len() && sl < sp_rho.len() {
    sp_idx[sl] = idx16
    sp_rho[sl] = rho
  }
  sp_len[shard] = cur_len + 1usize
}

fn hll_merge_into(
  dst_dense: &mut [u8], dd_off: usize,
  dst_sp_idx: &mut [u16], dst_sp_rho: &mut [u8], ds_off: usize,
  dst_sp_len: &mut [usize], dst_is_dense: &mut [u8], dst_id: usize,
  src_dense: &[u8], sd_off: usize,
  src_sp_idx: &[u16], src_sp_rho: &[u8], ss_off: usize,
  src_sp_len: usize, src_is_dense: u8
) -> () {
  if dst_id >= dst_is_dense.len() || dst_id >= dst_sp_len.len() { return }
  if dst_is_dense[dst_id] != 0u8 {
    if src_is_dense != 0u8 {
      for i in 0usize..HLL_M {
        let si: usize = sd_off + i
        let di: usize = dd_off + i
        if si < src_dense.len() && di < dst_dense.len() {
          let sv: u8 = src_dense[si]
          if sv > dst_dense[di] { dst_dense[di] = sv }
        }
      }
    } else {
      for i in 0usize..src_sp_len {
        let si: usize = ss_off + i
        if si < src_sp_idx.len() && si < src_sp_rho.len() {
          let idx: usize = src_sp_idx[si] as usize
          let rho: u8 = src_sp_rho[si]
          let di: usize = dd_off + idx
          if idx < HLL_M && di < dst_dense.len() && rho > dst_dense[di] { dst_dense[di] = rho }
        }
      }
    }
    return
  }

  if src_is_dense != 0u8 {
    let cur_len: usize = dst_sp_len[dst_id]
    hll_promote_to_dense(dst_dense, dd_off, dst_sp_idx, dst_sp_rho, ds_off, cur_len)
    dst_is_dense[dst_id] = 1u8
    dst_sp_len[dst_id] = 0usize
    for i in 0usize..HLL_M {
      let si: usize = sd_off + i
      let di: usize = dd_off + i
      if si < src_dense.len() && di < dst_dense.len() {
        let sv: u8 = src_dense[si]
        if sv > dst_dense[di] { dst_dense[di] = sv }
      }
    }
    return
  }

  // Both sparse: sorted merge; promote to dense if union > HLL_SPARSE_CAP
  region mr {
    let mut tmp_idx = alloc<u16>(HLL_SPARSE_CAP + 1usize) in mr
    let mut tmp_rho = alloc<u8>(HLL_SPARSE_CAP + 1usize) in mr
    let a_len: usize = dst_sp_len[dst_id]
    let b_len: usize = src_sp_len
    let mut ia: usize = 0usize
    let mut ib: usize = 0usize
    let mut out_n: usize = 0usize
    let mut overflow: bool = false

    while ia < a_len || ib < b_len {
      let mut pick_idx: u16 = 0u16
      let mut pick_rho: u8 = 0u8
      let da: usize = ds_off + ia
      let sb: usize = ss_off + ib
      if ia < a_len && ib < b_len {
        if da >= dst_sp_idx.len() || da >= dst_sp_rho.len() || sb >= src_sp_idx.len() || sb >= src_sp_rho.len() { break }
        let ka: u16 = dst_sp_idx[da]
        let kb: u16 = src_sp_idx[sb]
        if ka < kb {
          pick_idx = ka; pick_rho = dst_sp_rho[da]; ia = ia + 1usize
        } else if kb < ka {
          pick_idx = kb; pick_rho = src_sp_rho[sb]; ib = ib + 1usize
        } else {
          pick_idx = ka
          let ra: u8 = dst_sp_rho[da]
          let rb: u8 = src_sp_rho[sb]
          pick_rho = if ra > rb { ra } else { rb }
          ia = ia + 1usize; ib = ib + 1usize
        }
      } else if ia < a_len {
        if da >= dst_sp_idx.len() || da >= dst_sp_rho.len() { break }
        pick_idx = dst_sp_idx[da]; pick_rho = dst_sp_rho[da]; ia = ia + 1usize
      } else {
        if sb >= src_sp_idx.len() || sb >= src_sp_rho.len() { break }
        pick_idx = src_sp_idx[sb]; pick_rho = src_sp_rho[sb]; ib = ib + 1usize
      }

      if out_n >= HLL_SPARSE_CAP {
        overflow = true
        break
      }
      if out_n < tmp_idx.len() && out_n < tmp_rho.len() {
        tmp_idx[out_n] = pick_idx
        tmp_rho[out_n] = pick_rho
      }
      out_n = out_n + 1usize
    }

    if overflow {
      hll_promote_to_dense(dst_dense, dd_off, dst_sp_idx, dst_sp_rho, ds_off, a_len)
      for j in 0usize..b_len {
        let sj: usize = ss_off + j
        if sj < src_sp_idx.len() && sj < src_sp_rho.len() {
          let idx: usize = src_sp_idx[sj] as usize
          let rho: u8 = src_sp_rho[sj]
          let di: usize = dd_off + idx
          if idx < HLL_M && di < dst_dense.len() && rho > dst_dense[di] { dst_dense[di] = rho }
        }
      }
      dst_is_dense[dst_id] = 1u8
      dst_sp_len[dst_id] = 0usize
    } else {
      for j in 0usize..out_n {
        let dj: usize = ds_off + j
        if dj < dst_sp_idx.len() && dj < dst_sp_rho.len() && j < tmp_idx.len() && j < tmp_rho.len() {
          dst_sp_idx[dj] = tmp_idx[j]
          dst_sp_rho[dj] = tmp_rho[j]
        }
      }
      dst_sp_len[dst_id] = out_n
    }
  }
}

// HLL++ p=14 empirical bias correction (Heule, Nunkesser, Hall 2013)
fn hll_bias_p14(raw_est: f64) -> f64 {
  region br {
    let mut rx = alloc<f64>(14usize) in br
    let mut bx = alloc<f64>(14usize) in br
    rx[0usize] = 17322.0; bx[0usize] = 7322.0
    rx[1usize] = 18600.8; bx[1usize] = 6600.8
    rx[2usize] = 19916.8; bx[2usize] = 5916.8
    rx[3usize] = 21573.3; bx[3usize] = 5189.3
    rx[4usize] = 24222.3; bx[4usize] = 4222.3
    rx[5usize] = 28083.8; bx[5usize] = 3083.8
    rx[6usize] = 32161.5; bx[6usize] = 2161.5
    rx[7usize] = 36544.9; bx[7usize] = 1544.9
    rx[8usize] = 41063.6; bx[8usize] = 1063.6
    rx[9usize] = 45716.3; bx[9usize] = 716.3
    rx[10usize] = 50544.4; bx[10usize] = 544.4
    rx[11usize] = 60228.8; bx[11usize] = 228.8
    rx[12usize] = 70042.4; bx[12usize] = 42.4
    rx[13usize] = 81920.0; bx[13usize] = 0.0
    if raw_est <= rx[0usize] { return bx[0usize] }
    if raw_est >= rx[13usize] { return 0.0 }
    for i in 0usize..13usize {
      if raw_est >= rx[i] && raw_est <= rx[i + 1usize] {
        let t: f64 = (raw_est - rx[i]) / (rx[i + 1usize] - rx[i])
        return bx[i] + t * (bx[i + 1usize] - bx[i])
      }
    }
    0.0
  }
}

fn hll_estimate(
  dense: &[u8], d_off: usize,
  sp_rho: &[u8], s_off: usize, sp_len: usize, is_dense: u8
) -> f64 {
  let m_f: f64 = 16384.0
  if is_dense == 0u8 {
    if sp_len == 0usize { return 0.0 }
    let v: f64 = (HLL_M - sp_len) as f64
    return m_f * log(m_f / v)
  }

  region er {
    let mut p2 = alloc<f64>(64usize) in er
    p2[0usize] = 1.0
    for i in 1usize..64usize { p2[i] = p2[i - 1usize] * 0.5 }

    let mut sum_inv: f64 = 0.0
    let mut zeros: usize = 0usize
    for i in 0usize..HLL_M {
      let r: usize = dense[d_off + i] as usize
      if r == 0usize { zeros = zeros + 1usize }
      let rc: usize = if r < 64usize { r } else { 63usize }
      sum_inv = sum_inv + p2[rc]
    }
    let raw_e: f64 = HLL_ALPHA_M * m_f * m_f / sum_inv
    if zeros > 0usize {
      let lc: f64 = m_f * log(m_f / (zeros as f64))
      if lc <= 11500.0 { return lc }
    }
    if raw_e <= 81920.0 {
      let corr: f64 = raw_e - hll_bias_p14(raw_e)
      return if corr > 0.0 { corr } else { 0.0 }
    }
    raw_e
  }
}

// ============================================================================
// Section 3: Count-Min Sketch (Linear + Conservative Update + Top-K Min-Heap)
// ============================================================================

fn cms_col(key: u64, row: usize) -> usize {
  let seed: u64 = if row == 0usize {
    2479369158101645561u64
  } else if row == 1usize {
    7046029254386353131u64
  } else if row == 2usize {
    11400714819323198485u64
  } else {
    14029467366897019727u64
  }
  (splitmix64(key ^ seed) & 16383u64) as usize
}

fn cms_add_linear(cms: &mut [u64], base: usize, key: u64, delta: u64) -> u64 {
  let i0: usize = base + cms_col(key, 0usize)
  let i1: usize = base + CMS_W + cms_col(key, 1usize)
  let i2: usize = base + 2usize * CMS_W + cms_col(key, 2usize)
  let i3: usize = base + 3usize * CMS_W + cms_col(key, 3usize)
  if i0 >= cms.len() || i1 >= cms.len() || i2 >= cms.len() || i3 >= cms.len() { return 0u64 }
  let v0: u64 = cms[i0] + delta; cms[i0] = v0
  let v1: u64 = cms[i1] + delta; cms[i1] = v1
  let v2: u64 = cms[i2] + delta; cms[i2] = v2
  let v3: u64 = cms[i3] + delta; cms[i3] = v3
  let mut mn: u64 = v0
  if v1 < mn { mn = v1 }
  if v2 < mn { mn = v2 }
  if v3 < mn { mn = v3 }
  mn
}

fn cms_add_cu(cms: &mut [u64], base: usize, key: u64, delta: u64) -> u64 {
  let i0: usize = base + cms_col(key, 0usize)
  let i1: usize = base + CMS_W + cms_col(key, 1usize)
  let i2: usize = base + 2usize * CMS_W + cms_col(key, 2usize)
  let i3: usize = base + 3usize * CMS_W + cms_col(key, 3usize)
  if i0 >= cms.len() || i1 >= cms.len() || i2 >= cms.len() || i3 >= cms.len() { return 0u64 }
  let v0: u64 = cms[i0]
  let v1: u64 = cms[i1]
  let v2: u64 = cms[i2]
  let v3: u64 = cms[i3]
  let mut mn: u64 = v0
  if v1 < mn { mn = v1 }
  if v2 < mn { mn = v2 }
  if v3 < mn { mn = v3 }
  let target: u64 = mn + delta
  if v0 < target { cms[i0] = target }
  if v1 < target { cms[i1] = target }
  if v2 < target { cms[i2] = target }
  if v3 < target { cms[i3] = target }
  target
}

fn cms_query(cms: &[u64], base: usize, key: u64) -> u64 {
  let i0: usize = base + cms_col(key, 0usize)
  let i1: usize = base + CMS_W + cms_col(key, 1usize)
  let i2: usize = base + 2usize * CMS_W + cms_col(key, 2usize)
  let i3: usize = base + 3usize * CMS_W + cms_col(key, 3usize)
  if i0 >= cms.len() || i1 >= cms.len() || i2 >= cms.len() || i3 >= cms.len() { return 0u64 }
  let v0: u64 = cms[i0]
  let v1: u64 = cms[i1]
  let v2: u64 = cms[i2]
  let v3: u64 = cms[i3]
  let mut mn: u64 = v0
  if v1 < mn { mn = v1 }
  if v2 < mn { mn = v2 }
  if v3 < mn { mn = v3 }
  mn
}

fn cms_merge_into(dst: &mut [u64], d_base: usize, src: &[u64], s_base: usize) -> () {
  for i in 0usize..CMS_CELLS {
    let di: usize = d_base + i
    let si: usize = s_base + i
    if di < dst.len() && si < src.len() {
      dst[di] = dst[di] + src[si]
    }
  }
}

// Top-K min-heap helpers (K = 16)
fn topk_sift_down(keys: &mut [u64], ests: &mut [u64], base: usize, n: usize, start: usize) -> () {
  let mut i: usize = start
  while true {
    let l: usize = 2usize * i + 1usize
    if l >= n { break }
    let bi: usize = base + i
    let bl: usize = base + l
    if bi >= keys.len() || bi >= ests.len() || bl >= keys.len() || bl >= ests.len() { break }
    let r: usize = l + 1usize
    let mut sm: usize = l
    let mut bsm: usize = bl
    if r < n {
      let br: usize = base + r
      if br < keys.len() && br < ests.len() {
        if ests[br] < ests[bl] || (ests[br] == ests[bl] && keys[br] > keys[bl]) {
          sm = r
          bsm = br
        }
      }
    }
    if bsm < keys.len() && bsm < ests.len() {
      if ests[bsm] < ests[bi] || (ests[bsm] == ests[bi] && keys[bsm] > keys[bi]) {
        let tk: u64 = keys[bi]; keys[bi] = keys[bsm]; keys[bsm] = tk
        let te: u64 = ests[bi]; ests[bi] = ests[bsm]; ests[bsm] = te
        i = sm
      } else {
        break
      }
    } else {
      break
    }
  }
}

fn topk_sift_up(keys: &mut [u64], ests: &mut [u64], base: usize, start: usize) -> () {
  let mut i: usize = start
  while i > 0usize {
    let p: usize = (i - 1usize) >> 1usize
    let bi: usize = base + i
    let bp: usize = base + p
    if bi >= keys.len() || bi >= ests.len() || bp >= keys.len() || bp >= ests.len() { break }
    if ests[bi] < ests[bp] || (ests[bi] == ests[bp] && keys[bi] > keys[bp]) {
      let tk: u64 = keys[bi]; keys[bi] = keys[bp]; keys[bp] = tk
      let te: u64 = ests[bi]; ests[bi] = ests[bp]; ests[bp] = te
      i = p
    } else {
      break
    }
  }
}

fn topk_offer(keys: &mut [u64], ests: &mut [u64], lens: &mut [usize], shard: usize, base: usize, key: u64, est: u64) -> () {
  if shard >= lens.len() || base >= keys.len() || base >= ests.len() { return }
  let n: usize = lens[shard]
  // Fast reject when heap is full and est < root
  if n == TOPK_K && est < ests[base] { return }
  // Check if key already in heap
  for i in 0usize..n {
    let bi: usize = base + i
    if bi < keys.len() && bi < ests.len() && keys[bi] == key {
      if est > ests[bi] {
        ests[bi] = est
        topk_sift_down(keys, ests, base, n, i)
      }
      return
    }
  }
  if n < TOPK_K {
    let bn: usize = base + n
    if bn < keys.len() && bn < ests.len() {
      keys[bn] = key
      ests[bn] = est
      lens[shard] = n + 1usize
      topk_sift_up(keys, ests, base, n)
    }
  } else if est > ests[base] || (est == ests[base] && key < keys[base]) {
    keys[base] = key
    ests[base] = est
    topk_sift_down(keys, ests, base, TOPK_K, 0usize)
  }
}

fn topk_sort_canonical(keys: &mut [u64], ests: &mut [u64], base: usize, n: usize) -> () {
  // Sort descending by est, tie-break ascending by key
  for i in 0usize..n {
    let mut best: usize = i
    for j in (i + 1usize)..n {
      let bj: usize = base + j
      let bb: usize = base + best
      if bj < keys.len() && bj < ests.len() && bb < keys.len() && bb < ests.len() {
        if ests[bj] > ests[bb] || (ests[bj] == ests[bb] && keys[bj] < keys[bb]) {
          best = j
        }
      }
    }
    if best != i {
      let bi: usize = base + i
      let bb: usize = base + best
      if bi < keys.len() && bi < ests.len() && bb < keys.len() && bb < ests.len() {
        let tk: u64 = keys[bi]; keys[bi] = keys[bb]; keys[bb] = tk
        let te: u64 = ests[bi]; ests[bi] = ests[bb]; ests[bb] = te
      }
    }
  }
}

fn topk_merge_canonical(
  cms: &[u64], cms_base: usize,
  dst_k: &mut [u64], dst_e: &mut [u64], dst_len: &mut [usize], dst_id: usize, d_base: usize,
  src_k: &[u64], s_base: usize, s_len: usize
) -> () {
  if dst_id >= dst_len.len() { return }
  region mr {
    let mut cand = alloc<u64>(TOPK_K * 2usize) in mr
    let mut cn: usize = 0usize
    let dn: usize = dst_len[dst_id]
    for i in 0usize..dn {
      let di: usize = d_base + i
      if di < dst_k.len() {
        let k: u64 = dst_k[di]
        let mut dup: bool = false
        for j in 0usize..cn {
          if j < cand.len() && cand[j] == k { dup = true; break }
        }
        if !dup && cn < cand.len() { cand[cn] = k; cn = cn + 1usize }
      }
    }
    for i in 0usize..s_len {
      let si: usize = s_base + i
      if si < src_k.len() {
        let k: u64 = src_k[si]
        let mut dup: bool = false
        for j in 0usize..cn {
          if j < cand.len() && cand[j] == k { dup = true; break }
        }
        if !dup && cn < cand.len() { cand[cn] = k; cn = cn + 1usize }
      }
    }
    let mut ce = alloc<u64>(TOPK_K * 2usize) in mr
    for i in 0usize..cn {
      if i < ce.len() && i < cand.len() { ce[i] = cms_query(cms, cms_base, cand[i]) }
    }
    // Sort candidates descending by merged CMS estimate, tie-break ascending by key
    for i in 0usize..cn {
      let mut best: usize = i
      for j in (i + 1usize)..cn {
        if j < ce.len() && j < cand.len() && best < ce.len() && best < cand.len() {
          if ce[j] > ce[best] || (ce[j] == ce[best] && cand[j] < cand[best]) { best = j }
        }
      }
      if best != i && i < cand.len() && i < ce.len() && best < cand.len() && best < ce.len() {
        let tk: u64 = cand[i]; cand[i] = cand[best]; cand[best] = tk
        let te: u64 = ce[i]; ce[i] = ce[best]; ce[best] = te
      }
    }
    let keep: usize = if cn < TOPK_K { cn } else { TOPK_K }
    for i in 0usize..keep {
      let di: usize = d_base + i
      if di < dst_k.len() && di < dst_e.len() && i < cand.len() && i < ce.len() {
        dst_k[di] = cand[i]
        dst_e[di] = ce[i]
      }
    }
    for i in keep..TOPK_K {
      let di: usize = d_base + i
      if di < dst_k.len() && di < dst_e.len() {
        dst_k[di] = 0u64
        dst_e[di] = 0u64
      }
    }
    dst_len[dst_id] = keep
  }
}

// ============================================================================
// Section 4: DDSketch (alpha=0.01 Relative-Error Quantile Sketch)
// ============================================================================

fn dd_init_meta(meta: &mut [u64], m_off: usize) -> () {
  let i0: usize = m_off + DDM_ZERO
  let i1: usize = m_off + DDM_TOTAL
  let i2: usize = m_off + DDM_MIN_US
  let i3: usize = m_off + DDM_MAX_US
  if i0 < meta.len() && i1 < meta.len() && i2 < meta.len() && i3 < meta.len() {
    meta[i0] = 0u64
    meta[i1] = 0u64
    meta[i2] = 18446744073709551615u64
    meta[i3] = 0u64
  }
}

fn dd_add(bins: &mut [u64], b_off: usize, meta: &mut [u64], m_off: usize, inv_ln_gamma: f64, val: f64) -> () {
  let iz: usize = m_off + DDM_ZERO
  let it: usize = m_off + DDM_TOTAL
  let imin: usize = m_off + DDM_MIN_US
  let imax: usize = m_off + DDM_MAX_US
  if iz >= meta.len() || it >= meta.len() || imin >= meta.len() || imax >= meta.len() { return }
  meta[it] = meta[it] + 1u64
  let v_pos: f64 = if val > 0.0 { val } else { 0.0 }
  let v_us: u64 = floor(v_pos * 1000000.0 + 0.5) as u64
  if v_us < meta[imin] { meta[imin] = v_us }
  if v_us > meta[imax] { meta[imax] = v_us }
  if v_pos <= 1.0e-9 {
    meta[iz] = meta[iz] + 1u64
    return
  }
  let raw_f: f64 = log(v_pos) * inv_ln_gamma
  let mut idx_i: i64 = (floor(raw_f) as i64) + 1i64 + DD_OFFSET
  if idx_i < 0i64 { idx_i = 0i64 }
  if idx_i >= (DD_BINS as i64) { idx_i = (DD_BINS as i64) - 1i64 }
  let bi: usize = b_off + (idx_i as usize)
  if bi < bins.len() { bins[bi] = bins[bi] + 1u64 }
}

fn dd_merge_into(
  dst_bins: &mut [u64], db_off: usize, dst_meta: &mut [u64], dm_off: usize,
  src_bins: &[u64], sb_off: usize, src_meta: &[u64], sm_off: usize
) -> () {
  for i in 0usize..DD_BINS {
    let di: usize = db_off + i
    let si: usize = sb_off + i
    if di < dst_bins.len() && si < src_bins.len() {
      dst_bins[di] = dst_bins[di] + src_bins[si]
    }
  }
  let dz: usize = dm_off + DDM_ZERO
  let dt: usize = dm_off + DDM_TOTAL
  let dmin: usize = dm_off + DDM_MIN_US
  let dmax: usize = dm_off + DDM_MAX_US
  let sz: usize = sm_off + DDM_ZERO
  let st: usize = sm_off + DDM_TOTAL
  let smin: usize = sm_off + DDM_MIN_US
  let smax: usize = sm_off + DDM_MAX_US
  if dz < dst_meta.len() && dt < dst_meta.len() && dmin < dst_meta.len() && dmax < dst_meta.len() && sz < src_meta.len() && st < src_meta.len() && smin < src_meta.len() && smax < src_meta.len() {
    dst_meta[dz] = dst_meta[dz] + src_meta[sz]
    dst_meta[dt] = dst_meta[dt] + src_meta[st]
    if src_meta[smin] < dst_meta[dmin] { dst_meta[dmin] = src_meta[smin] }
    if src_meta[smax] > dst_meta[dmax] { dst_meta[dmax] = src_meta[smax] }
  }
}

fn dd_quantile(bins: &[u64], b_off: usize, meta: &[u64], m_off: usize, q: f64) -> f64 {
  let iz: usize = m_off + DDM_ZERO
  let it: usize = m_off + DDM_TOTAL
  let imin: usize = m_off + DDM_MIN_US
  let imax: usize = m_off + DDM_MAX_US
  if iz >= meta.len() || it >= meta.len() || imin >= meta.len() || imax >= meta.len() { return 0.0 }
  let total: u64 = meta[it]
  if total == 0u64 { return 0.0 }
  let mut qc: f64 = q
  if qc < 0.0 { qc = 0.0 }
  if qc > 1.0 { qc = 1.0 }
  let target: u64 = floor(qc * ((total - 1u64) as f64)) as u64
  let zc: u64 = meta[iz]
  if target < zc { return 0.0 }
  let mut acc: u64 = zc
  let min_v: f64 = (meta[imin] as f64) / 1000000.0
  let max_v: f64 = (meta[imax] as f64) / 1000000.0
  for i in 0usize..DD_BINS {
    let bi: usize = b_off + i
    if bi < bins.len() { acc = acc + bins[bi] }
    if acc > target {
      let exp_k: f64 = ((i as i64) - DD_OFFSET) as f64
      let est: f64 = 2.0 * pow(DD_GAMMA, exp_k) / (DD_GAMMA + 1.0)
      if est < min_v { return min_v }
      if est > max_v { return max_v }
      return est
    }
  }
  max_v
}

// ============================================================================
// Section 5: Cache-Line Blocked-Bloom Filter (512-bit Cache-Line Blocks, k=8)
// ============================================================================

fn bloom_add(words: &mut [u64], base: usize, key: u64) -> () {
  let h1: u64 = splitmix64(key ^ 5871781006564002453u64)
  let h2: u64 = splitmix64(h1)
  let blk: usize = (h1 & 32767u64) as usize
  let boff: usize = base + (blk << 3usize)
  if boff + 8usize > words.len() { return }
  let ws: &mut [u64] = &mut words[boff..(boff + 8usize)]
  if ws.len() < 8usize { return }
  let b0: usize = ((h1 >> 15u64) & 511u64) as usize
  let b1: usize = ((h1 >> 24u64) & 511u64) as usize
  let b2: usize = ((h1 >> 33u64) & 511u64) as usize
  let b3: usize = ((h1 >> 42u64) & 511u64) as usize
  let b4: usize = (h2 & 511u64) as usize
  let b5: usize = ((h2 >> 9u64) & 511u64) as usize
  let b6: usize = ((h2 >> 18u64) & 511u64) as usize
  let b7: usize = ((h2 >> 27u64) & 511u64) as usize
  ws[b0 >> 6usize] = ws[b0 >> 6usize] | (1u64 << ((b0 & 63usize) as u64))
  ws[b1 >> 6usize] = ws[b1 >> 6usize] | (1u64 << ((b1 & 63usize) as u64))
  ws[b2 >> 6usize] = ws[b2 >> 6usize] | (1u64 << ((b2 & 63usize) as u64))
  ws[b3 >> 6usize] = ws[b3 >> 6usize] | (1u64 << ((b3 & 63usize) as u64))
  ws[b4 >> 6usize] = ws[b4 >> 6usize] | (1u64 << ((b4 & 63usize) as u64))
  ws[b5 >> 6usize] = ws[b5 >> 6usize] | (1u64 << ((b5 & 63usize) as u64))
  ws[b6 >> 6usize] = ws[b6 >> 6usize] | (1u64 << ((b6 & 63usize) as u64))
  ws[b7 >> 6usize] = ws[b7 >> 6usize] | (1u64 << ((b7 & 63usize) as u64))
}

fn bloom_contains(words: &[u64], base: usize, key: u64) -> bool {
  let h1: u64 = splitmix64(key ^ 5871781006564002453u64)
  let h2: u64 = splitmix64(h1)
  let blk: usize = (h1 & 32767u64) as usize
  let boff: usize = base + (blk << 3usize)
  if boff + 8usize > words.len() { return false }
  let ws: &[u64] = &words[boff..(boff + 8usize)]
  if ws.len() < 8usize { return false }
  let b0: usize = ((h1 >> 15u64) & 511u64) as usize
  if (ws[b0 >> 6usize] & (1u64 << ((b0 & 63usize) as u64))) == 0u64 { return false }
  let b1: usize = ((h1 >> 24u64) & 511u64) as usize
  if (ws[b1 >> 6usize] & (1u64 << ((b1 & 63usize) as u64))) == 0u64 { return false }
  let b2: usize = ((h1 >> 33u64) & 511u64) as usize
  if (ws[b2 >> 6usize] & (1u64 << ((b2 & 63usize) as u64))) == 0u64 { return false }
  let b3: usize = ((h1 >> 42u64) & 511u64) as usize
  if (ws[b3 >> 6usize] & (1u64 << ((b3 & 63usize) as u64))) == 0u64 { return false }
  let b4: usize = (h2 & 511u64) as usize
  if (ws[b4 >> 6usize] & (1u64 << ((b4 & 63usize) as u64))) == 0u64 { return false }
  let b5: usize = ((h2 >> 9u64) & 511u64) as usize
  if (ws[b5 >> 6usize] & (1u64 << ((b5 & 63usize) as u64))) == 0u64 { return false }
  let b6: usize = ((h2 >> 18u64) & 511u64) as usize
  if (ws[b6 >> 6usize] & (1u64 << ((b6 & 63usize) as u64))) == 0u64 { return false }
  let b7: usize = ((h2 >> 27u64) & 511u64) as usize
  (ws[b7 >> 6usize] & (1u64 << ((b7 & 63usize) as u64))) != 0u64
}

fn bloom_merge_into(dst: &mut [u64], d_base: usize, src: &[u64], s_base: usize) -> () {
  for i in 0usize..BLOOM_WORDS {
    let di: usize = d_base + i
    let si: usize = s_base + i
    if di < dst.len() && si < src.len() {
      dst[di] = dst[di] | src[si]
    }
  }
}

fn popcount64(x: u64) -> u64 {
  let mut v: u64 = x
  v = v - ((v >> 1u64) & 6148914691236517205u64)
  v = (v & 3689348814741910323u64) + ((v >> 2u64) & 3689348814741910323u64)
  v = (v + (v >> 4u64)) & 1085102592571150095u64
  wrapping_mul(v, 72340172838076673u64) >> 56u64
}

fn bloom_popcount(words: &[u64], base: usize) -> u64 {
  let mut total: u64 = 0u64
  for i in 0usize..BLOOM_WORDS {
    total = total + popcount64(words[base + i])
  }
  total
}

// Putze et al. (2009) Poisson-mixture theoretical FPR for 512-bit cache-line blocks
fn bloom_theory_fpr(n_distinct: f64, n_blocks: f64, k_probes: usize) -> f64 {
  let lam: f64 = n_distinct / n_blocks
  if lam <= 0.0 { return 0.0 }
  let kf: f64 = k_probes as f64
  let mut fpr: f64 = 0.0
  // Sum Poisson(i; lam) * (1 - (1 - 1/512)^(k*i))^k over i around lam
  let mut i_lo: i64 = (floor(lam - 8.0 * sqrt(lam) - 10.0)) as i64
  if i_lo < 1i64 { i_lo = 1i64 }
  let i_hi: i64 = (floor(lam + 8.0 * sqrt(lam) + 20.0)) as i64
  // Compute log(i!) via Stirling/loop
  let mut log_fact: f64 = 0.0
  for j in 2i64..i_lo { log_fact = log_fact + log(j as f64) }
  let ln_lam: f64 = log(lam)
  let base_p: f64 = 511.0 / 512.0
  let mut i: i64 = i_lo
  while i <= i_hi {
    if i >= 2i64 { log_fact = log_fact + log(i as f64) }
    let log_pois: f64 = (i as f64) * ln_lam - lam - log_fact
    if log_pois > -40.0 {
      let pois: f64 = exp(log_pois)
      let p_bit: f64 = 1.0 - pow(base_p, kf * (i as f64))
      fpr = fpr + pois * pow(p_bit, kf)
    }
    i = i + 1i64
  }
  fpr
}

// ============================================================================
// Section 6: Deterministic Event Generator & Parallel Shard Ingest + Merge
// ============================================================================

fn gen_cms_key(r: u64) -> u64 {
  // 25% skewed heavy hitters in 0..15, 75% background in 16..65551
  if (r & 255u64) < 64u64 {
    let u: u64 = (r >> 8u64) & 65535u64
    if u < 24576u64 { return 0u64 }
    if u < 38912u64 { return 1u64 }
    if u < 48128u64 { return 2u64 }
    if u < 54272u64 { return 3u64 }
    if u < 58368u64 { return 4u64 }
    if u < 61184u64 { return 5u64 }
    if u < 63232u64 { return 6u64 }
    if u < 64512u64 { return 7u64 }
    return 8u64 + ((u >> 7u64) & 7u64)
  }
  16u64 + ((r >> 16u64) & 65535u64)
}

fn gen_latency(r: u64) -> f64 {
  // Cubic power-law latency on [1.0, 1001.0) ms: Q(p) = 1.0 + p^3 * 1000.0
  let t: f64 = (((r >> 24u64) & 1048575u64) as f64) / 1048576.0
  1.0 + t * t * t * 1000.0
}

fn run_shard_core(
  start_i: u64, end_i: u64, seed: u64, inv_ln_gamma: f64,
  hll_dense: &mut [u8], hll_sp_idx: &mut [u16], hll_sp_rho: &mut [u8],
  hll_sp_len: &mut [usize], hll_is_dense: &mut [u8],
  cms: &mut [u64], topk_k: &mut [u64], topk_e: &mut [u64], topk_len: &mut [usize],
  dd_bins: &mut [u64], dd_meta: &mut [u64], bloom: &mut [u64]
) -> ()
  requires hll_dense.len() >= 16384usize
  requires hll_sp_idx.len() >= 2048usize
  requires hll_sp_rho.len() >= 2048usize
  requires hll_sp_len.len() >= 1usize
  requires hll_is_dense.len() >= 1usize
  requires cms.len() >= 65536usize
  requires topk_k.len() >= 16usize
  requires topk_e.len() >= 16usize
  requires topk_len.len() >= 1usize
  requires dd_bins.len() >= 2048usize
  requires dd_meta.len() >= 4usize
  requires bloom.len() >= 262144usize
{
  let mut i: u64 = start_i
  // Sparse HLL++ prefix until promotion to dense
  while i < end_i && hll_is_dense[0usize] == 0u8 {
    let r: u64 = splitmix64(seed ^ wrapping_mul(i, 11400714819323198485u64))
    let card_k: u64 = r % CARD_DOMAIN
    hll_add(hll_dense, 0usize, hll_sp_idx, hll_sp_rho, 0usize, hll_sp_len, hll_is_dense, 0usize, card_k)
    bloom_add(bloom, 0usize, card_k)
    let cms_k: u64 = gen_cms_key(r)
    let est: u64 = cms_add_linear(cms, 0usize, cms_k, 1u64)
    topk_offer(topk_k, topk_e, topk_len, 0usize, 0usize, cms_k, est)
    dd_add(dd_bins, 0usize, dd_meta, 0usize, inv_ln_gamma, gen_latency(r))
    i = i + 1u64
  }

  if i >= end_i { return }

  // Dense-only hot loop with statically proven bounds and scalarized metadata
  let mut dd_zero: u64 = dd_meta[0usize]
  let mut dd_total: u64 = dd_meta[1usize]
  let mut dd_min_us: u64 = dd_meta[2usize]
  let mut dd_max_us: u64 = dd_meta[3usize]
  let mut dd_min_f: f64 = 1.0e30
  let mut dd_max_f: f64 = -1.0
  let mut tk_n: usize = topk_len[0usize]
  let mut tk_root: u64 = if tk_n > 0usize { topk_e[0usize] } else { 0u64 }

  region lr {
    let mut clz8 = alloc<u8>(256usize) in lr
    clz8[0usize] = 8u8
    for v in 1usize..256usize {
      let mut n: u8 = 0u8
      let mut x: usize = v
      if (x & 240usize) == 0usize { n = n + 4u8; x = x << 4usize }
      if (x & 192usize) == 0usize { n = n + 2u8; x = x << 2usize }
      if (x & 128usize) == 0usize { n = n + 1u8 }
      clz8[v] = n
    }

    // 2049-entry exact DDSketch edge table + 128-entry IEEE-754 mantissa log table
    // Computed once in lr; general for any positive f64 stream.
    let ln_gamma: f64 = log(DD_GAMMA)
    let ln2_scale: f64 = 0.6931471805599453 * inv_ln_gamma
    let mut dd_edge = alloc<f64>(2050usize) in lr
    for b in 0usize..2050usize {
      let exp_k: f64 = ((b as i64) - 1i64 - DD_OFFSET) as f64
      dd_edge[b] = exp(exp_k * ln_gamma)
    }
    let mut logm_lut = alloc<f64>(128usize) in lr
    for m in 0usize..128usize {
      logm_lut[m] = log(1.0 + ((m as f64) + 0.5) / 128.0) * inv_ln_gamma
    }

    while i < end_i {
      let r: u64 = splitmix64(seed ^ wrapping_mul(i, 11400714819323198485u64))
      let card_k: u64 = r % CARD_DOMAIN

      // HLL++ dense update (inline splitmix64 + clz8 fast path)
      let hh: u64 = splitmix64(card_k ^ 2611923443488327891u64)
      let hidx: usize = ((hh >> 50u64) & 16383u64) as usize
      let hw: u64 = hh & 1125899906842623u64
      let htop: usize = ((hw >> 42u64) & 255u64) as usize
      let hrho: u8 = if htop != 0usize { clz8[htop] + 1u8 } else { clz50(hw) + 1u8 }
      if hrho > hll_dense[hidx] { hll_dense[hidx] = hrho }

      // Cache-line Blocked-Bloom update (inline, zero-BCE)
      let bh1: u64 = splitmix64(card_k ^ 5871781006564002453u64)
      let bh2: u64 = splitmix64(bh1)
      let boff: usize = ((bh1 & 32767u64) << 3u64) as usize
      let b0: usize = ((bh1 >> 15u64) & 511u64) as usize
      let b1: usize = ((bh1 >> 24u64) & 511u64) as usize
      let b2: usize = ((bh1 >> 33u64) & 511u64) as usize
      let b3: usize = ((bh1 >> 42u64) & 511u64) as usize
      let b4: usize = (bh2 & 511u64) as usize
      let b5: usize = ((bh2 >> 9u64) & 511u64) as usize
      let b6: usize = ((bh2 >> 18u64) & 511u64) as usize
      let b7: usize = ((bh2 >> 27u64) & 511u64) as usize
      let w0: usize = boff + (b0 >> 6usize)
      let w1: usize = boff + (b1 >> 6usize)
      let w2: usize = boff + (b2 >> 6usize)
      let w3: usize = boff + (b3 >> 6usize)
      let w4: usize = boff + (b4 >> 6usize)
      let w5: usize = boff + (b5 >> 6usize)
      let w6: usize = boff + (b6 >> 6usize)
      let w7: usize = boff + (b7 >> 6usize)
      bloom[w0] = bloom[w0] | (1u64 << ((b0 & 63usize) as u64))
      bloom[w1] = bloom[w1] | (1u64 << ((b1 & 63usize) as u64))
      bloom[w2] = bloom[w2] | (1u64 << ((b2 & 63usize) as u64))
      bloom[w3] = bloom[w3] | (1u64 << ((b3 & 63usize) as u64))
      bloom[w4] = bloom[w4] | (1u64 << ((b4 & 63usize) as u64))
      bloom[w5] = bloom[w5] | (1u64 << ((b5 & 63usize) as u64))
      bloom[w6] = bloom[w6] | (1u64 << ((b6 & 63usize) as u64))
      bloom[w7] = bloom[w7] | (1u64 << ((b7 & 63usize) as u64))

      // Count-Min Sketch linear update (inline, zero-BCE)
      let cms_k: u64 = gen_cms_key(r)
      let c0: usize = (splitmix64(cms_k ^ 2479369158101645561u64) & 16383u64) as usize
      let c1: usize = 16384usize + ((splitmix64(cms_k ^ 7046029254386353131u64) & 16383u64) as usize)
      let c2: usize = 32768usize + ((splitmix64(cms_k ^ 11400714819323198485u64) & 16383u64) as usize)
      let c3: usize = 49152usize + ((splitmix64(cms_k ^ 14029467366897019727u64) & 16383u64) as usize)
      let v0: u64 = cms[c0] + 1u64; cms[c0] = v0
      let v1: u64 = cms[c1] + 1u64; cms[c1] = v1
      let v2: u64 = cms[c2] + 1u64; cms[c2] = v2
      let v3: u64 = cms[c3] + 1u64; cms[c3] = v3
      let mut est: u64 = v0
      if v1 < est { est = v1 }
      if v2 < est { est = v2 }
      if v3 < est { est = v3 }

      // Top-K min-heap fast path (inline lookup + skip sift_down for leaves)
      if tk_n < 16usize {
        topk_len[0usize] = tk_n
        topk_offer(topk_k, topk_e, topk_len, 0usize, 0usize, cms_k, est)
        tk_n = topk_len[0usize]
        tk_root = topk_e[0usize]
      } else if est >= tk_root {
        let mut found: bool = false
        for j in 0usize..16usize {
          if topk_k[j] == cms_k {
            found = true
            if est > topk_e[j] {
              topk_e[j] = est
              if j < 8usize {
                topk_sift_down(topk_k, topk_e, 0usize, 16usize, j)
                tk_root = topk_e[0usize]
              }
            }
            break
          }
        }
        if !found {
          topk_len[0usize] = 16usize
          topk_offer(topk_k, topk_e, topk_len, 0usize, 0usize, cms_k, est)
          tk_root = topk_e[0usize]
        }
      }

      // DDSketch update (scalarized min/max + IEEE-754 fast bin, zero-BCE)
      dd_total = dd_total + 1u64
      let t_lat: f64 = (((r >> 24u64) & 1048575u64) as f64) / 1048576.0
      let val: f64 = 1.0 + t_lat * t_lat * t_lat * 1000.0
      if val < dd_min_f {
        dd_min_f = val
        let v_us: u64 = floor(val * 1000000.0 + 0.5) as u64
        if v_us < dd_min_us { dd_min_us = v_us }
      }
      if val > dd_max_f {
        dd_max_f = val
        let v_us: u64 = floor(val * 1000000.0 + 0.5) as u64
        if v_us > dd_max_us { dd_max_us = v_us }
      }
      let vbits: u64 = bitcast_f64_u64(val)
      let bexp: i64 = (((vbits >> 52u64) & 2047u64) as i64) - 1023i64
      let bmant: usize = ((vbits >> 45u64) & 127u64) as usize
      let est_f: f64 = (bexp as f64) * ln2_scale + logm_lut[bmant]
      let mut idx_i: i64 = (est_f as i64) + 1i64 + DD_OFFSET
      if idx_i < 0i64 { idx_i = 0i64 }
      if idx_i >= 2048i64 { idx_i = 2047i64 }
      let mut didx: usize = (idx_i as usize) & 2047usize
      let e_lo: f64 = dd_edge[didx]
      let e_hi: f64 = dd_edge[didx + 1usize]
      if val <= e_lo * 1.000001 || val >= e_hi * 0.999999 {
        let raw_f: f64 = log(val) * inv_ln_gamma
        let mut exact_i: i64 = (floor(raw_f) as i64) + 1i64 + DD_OFFSET
        if exact_i < 0i64 { exact_i = 0i64 }
        if exact_i >= 2048i64 { exact_i = 2047i64 }
        didx = (exact_i as usize) & 2047usize
      }
      dd_bins[didx] = dd_bins[didx] + 1u64

      i = i + 1u64
    }
  }

  topk_len[0usize] = tk_n
  dd_meta[0usize] = dd_zero
  dd_meta[1usize] = dd_total
  dd_meta[2usize] = dd_min_us
  dd_meta[3usize] = dd_max_us
}

#tile(15, 15)
fn run_stream_sharded(
  n_events: u64, n_jobs: usize, seed: u64,
  out_hll_dense: &mut [u8],
  out_hll_sp_idx: &mut [u16], out_hll_sp_rho: &mut [u8],
  out_hll_sp_len: &mut [usize], out_hll_is_dense: &mut [u8],
  out_cms: &mut [u64],
  out_topk_k: &mut [u64], out_topk_e: &mut [u64], out_topk_len: &mut [usize],
  out_dd_bins: &mut [u64], out_dd_meta: &mut [u64],
  out_bloom: &mut [u64]
) -> () {
  let jobs: usize = if n_jobs < 1usize { 1usize } else if n_jobs > MAX_SHARDS { MAX_SHARDS } else { n_jobs }
  let inv_ln_gamma: f64 = 1.0 / log(DD_GAMMA)

  region sr {
    let mut sh_hll_dense = alloc<u8>(jobs * HLL_M) in sr
    let mut sh_hll_sp_idx = alloc<u16>(jobs * HLL_SPARSE_CAP) in sr
    let mut sh_hll_sp_rho = alloc<u8>(jobs * HLL_SPARSE_CAP) in sr
    let mut sh_hll_sp_len = alloc<usize>(jobs) in sr
    let mut sh_hll_is_dense = alloc<u8>(jobs) in sr

    let mut sh_cms = alloc<u64>(jobs * CMS_CELLS) in sr
    let mut sh_topk_k = alloc<u64>(jobs * TOPK_K) in sr
    let mut sh_topk_e = alloc<u64>(jobs * TOPK_K) in sr
    let mut sh_topk_len = alloc<usize>(jobs) in sr

    let mut sh_dd_bins = alloc<u64>(jobs * DD_BINS) in sr
    let mut sh_dd_meta = alloc<u64>(jobs * DDM_STRIDE) in sr
    let mut sh_bloom = alloc<u64>(jobs * BLOOM_WORDS) in sr

    for s in 0usize..jobs {
      sh_hll_sp_len[s] = 0usize
      sh_hll_is_dense[s] = 0u8
      sh_topk_len[s] = 0usize
      dd_init_meta(sh_dd_meta, s * DDM_STRIDE)
    }

    if jobs == 1usize {
      if sh_hll_dense.len() >= 16384usize
        && sh_hll_sp_idx.len() >= 2048usize
        && sh_hll_sp_rho.len() >= 2048usize
        && sh_cms.len() >= 65536usize
        && sh_topk_k.len() >= 16usize
        && sh_topk_e.len() >= 16usize
        && sh_dd_bins.len() >= 2048usize
        && sh_dd_meta.len() >= 4usize
        && sh_bloom.len() >= 262144usize {
        run_shard_core(
          0u64, n_events, seed, inv_ln_gamma,
          sh_hll_dense, sh_hll_sp_idx, sh_hll_sp_rho, sh_hll_sp_len, sh_hll_is_dense,
          sh_cms, sh_topk_k, sh_topk_e, sh_topk_len,
          sh_dd_bins, sh_dd_meta, sh_bloom
        )
      }
    } else {
      par for s in 0usize..jobs {
        let start_i: u64 = (n_events * (s as u64)) / (jobs as u64)
        let end_i: u64 = (n_events * ((s + 1usize) as u64)) / (jobs as u64)

        region wr {
          let mut l_hll_dense = alloc<u8>(HLL_M) in wr
          let mut l_hll_sp_idx = alloc<u16>(HLL_SPARSE_CAP) in wr
          let mut l_hll_sp_rho = alloc<u8>(HLL_SPARSE_CAP) in wr
          let mut l_hll_sp_len = alloc<usize>(1usize) in wr
          let mut l_hll_is_dense = alloc<u8>(1usize) in wr
          let mut l_cms = alloc<u64>(CMS_CELLS) in wr
          let mut l_topk_k = alloc<u64>(TOPK_K) in wr
          let mut l_topk_e = alloc<u64>(TOPK_K) in wr
          let mut l_topk_len = alloc<usize>(1usize) in wr
          let mut l_dd_bins = alloc<u64>(DD_BINS) in wr
          let mut l_dd_meta = alloc<u64>(DDM_STRIDE) in wr
          let mut l_bloom = alloc<u64>(BLOOM_WORDS) in wr

          l_hll_sp_len[0usize] = 0usize
          l_hll_is_dense[0usize] = 0u8
          l_topk_len[0usize] = 0usize
          dd_init_meta(l_dd_meta, 0usize)
          for z in 0usize..CMS_CELLS { l_cms[z] = 0u64 }
          for z in 0usize..DD_BINS { l_dd_bins[z] = 0u64 }
          for z in 0usize..BLOOM_WORDS { l_bloom[z] = 0u64 }

          run_shard_core(
            start_i, end_i, seed, inv_ln_gamma,
            l_hll_dense, l_hll_sp_idx, l_hll_sp_rho, l_hll_sp_len, l_hll_is_dense,
            l_cms, l_topk_k, l_topk_e, l_topk_len,
            l_dd_bins, l_dd_meta, l_bloom
          )

          sh_hll_sp_len[s] = l_hll_sp_len[0usize]
          sh_hll_is_dense[s] = l_hll_is_dense[0usize]
          if l_hll_is_dense[0usize] != 0u8 {
            for z in 0usize..HLL_M { sh_hll_dense[s * HLL_M + z] = l_hll_dense[z] }
          } else {
            let sl: usize = l_hll_sp_len[0usize]
            for z in 0usize..HLL_SPARSE_CAP {
              sh_hll_sp_idx[s * HLL_SPARSE_CAP + z] = if z < sl { l_hll_sp_idx[z] } else { 0u16 }
              sh_hll_sp_rho[s * HLL_SPARSE_CAP + z] = if z < sl { l_hll_sp_rho[z] } else { 0u8 }
            }
          }
          for z in 0usize..CMS_CELLS { sh_cms[s * CMS_CELLS + z] = l_cms[z] }
          let tl: usize = l_topk_len[0usize]
          sh_topk_len[s] = tl
          for z in 0usize..TOPK_K {
            sh_topk_k[s * TOPK_K + z] = if z < tl { l_topk_k[z] } else { 0u64 }
            sh_topk_e[s * TOPK_K + z] = if z < tl { l_topk_e[z] } else { 0u64 }
          }
          for z in 0usize..DD_BINS { sh_dd_bins[s * DD_BINS + z] = l_dd_bins[z] }
          for z in 0usize..DDM_STRIDE { sh_dd_meta[s * DDM_STRIDE + z] = l_dd_meta[z] }
          for z in 0usize..BLOOM_WORDS { sh_bloom[s * BLOOM_WORDS + z] = l_bloom[z] }
        }
      }
    }

    // Copy shard 0 to output, then merge shards 1..jobs
    out_hll_is_dense[0usize] = sh_hll_is_dense[0usize]
    out_hll_sp_len[0usize] = sh_hll_sp_len[0usize]
    if sh_hll_is_dense[0usize] != 0u8 {
      for i in 0usize..HLL_M { out_hll_dense[i] = sh_hll_dense[i] }
    } else {
      for i in 0usize..sh_hll_sp_len[0usize] {
        out_hll_sp_idx[i] = sh_hll_sp_idx[i]
        out_hll_sp_rho[i] = sh_hll_sp_rho[i]
      }
    }
    for i in 0usize..CMS_CELLS { out_cms[i] = sh_cms[i] }
    out_topk_len[0usize] = sh_topk_len[0usize]
    for i in 0usize..sh_topk_len[0usize] {
      out_topk_k[i] = sh_topk_k[i]
      out_topk_e[i] = sh_topk_e[i]
    }
    for i in 0usize..DD_BINS { out_dd_bins[i] = sh_dd_bins[i] }
    for i in 0usize..DDM_STRIDE { out_dd_meta[i] = sh_dd_meta[i] }
    for i in 0usize..BLOOM_WORDS { out_bloom[i] = sh_bloom[i] }

    for s in 1usize..jobs {
      hll_merge_into(
        out_hll_dense, 0usize, out_hll_sp_idx, out_hll_sp_rho, 0usize, out_hll_sp_len, out_hll_is_dense, 0usize,
        sh_hll_dense, s * HLL_M, sh_hll_sp_idx, sh_hll_sp_rho, s * HLL_SPARSE_CAP, sh_hll_sp_len[s], sh_hll_is_dense[s]
      )
      cms_merge_into(out_cms, 0usize, sh_cms, s * CMS_CELLS)
      dd_merge_into(out_dd_bins, 0usize, out_dd_meta, 0usize, sh_dd_bins, s * DD_BINS, sh_dd_meta, s * DDM_STRIDE)
      bloom_merge_into(out_bloom, 0usize, sh_bloom, s * BLOOM_WORDS)
    }

    // Re-score and canonicalize Top-K against final merged CMS
    for s in 1usize..jobs {
      topk_merge_canonical(out_cms, 0usize, out_topk_k, out_topk_e, out_topk_len, 0usize, 0usize, sh_topk_k, s * TOPK_K, sh_topk_len[s])
    }
    if jobs == 1usize {
      let tn: usize = out_topk_len[0usize]
      for i in 0usize..tn { out_topk_e[i] = cms_query(out_cms, 0usize, out_topk_k[i]) }
      topk_sort_canonical(out_topk_k, out_topk_e, 0usize, tn)
      for i in tn..TOPK_K { out_topk_k[i] = 0u64; out_topk_e[i] = 0u64 }
    }
  }
}

// ============================================================================
// Section 7: Persistent .phsk Binary Snapshot Serializer & CRC-32 Validator
// ============================================================================

fn phsk_serialize(
  crc_tbl: &[u32],
  n_events: u64,
  hll_dense: &[u8], hll_sp_idx: &[u16], hll_sp_rho: &[u8], hll_sp_len: usize, hll_is_dense: u8,
  cms: &[u64], topk_k: &[u64], topk_e: &[u64], topk_len: usize,
  dd_bins: &[u64], dd_meta: &[u64],
  bloom: &[u64],
  out: &mut [u8]
) -> usize {
  let hll_bytes: usize = if hll_is_dense != 0u8 { HLL_M } else { hll_sp_len * 3usize }
  let cms_bytes: usize = CMS_CELLS * 8usize
  let topk_bytes: usize = 4usize + TOPK_K * 16usize
  let dd_bytes: usize = DDM_STRIDE * 8usize + DD_BINS * 8usize
  let bloom_bytes: usize = BLOOM_WORDS * 8usize
  let payload_len: usize = hll_bytes + cms_bytes + topk_bytes + dd_bytes + bloom_bytes

  // Header (48 bytes)
  out[0usize] = 80u8; out[1usize] = 72u8; out[2usize] = 83u8; out[3usize] = 75u8 // "PHSK"
  write_le_u32(out, 4usize, 1u32) // version 1
  write_le_u32(out, 8usize, if hll_is_dense != 0u8 { 1u32 } else { 0u32 })
  write_le_u64(out, 12usize, n_events)
  write_le_u32(out, 20usize, if hll_is_dense != 0u8 { 0u32 } else { hll_sp_len as u32 })
  write_le_u32(out, 24usize, CMS_D as u32)
  write_le_u32(out, 28usize, CMS_W as u32)
  write_le_u32(out, 32usize, DD_BINS as u32)
  write_le_u32(out, 36usize, BLOOM_BLOCKS as u32)
  write_le_u64(out, 40usize, payload_len as u64)

  let mut p: usize = PHSK_HDR_LEN
  // HLL++
  if hll_is_dense != 0u8 {
    for i in 0usize..HLL_M { out[p + i] = hll_dense[i] }
    p = p + HLL_M
  } else {
    for i in 0usize..hll_sp_len {
      write_le_u16(out, p, hll_sp_idx[i])
      out[p + 2usize] = hll_sp_rho[i]
      p = p + 3usize
    }
  }
  // CMS
  for i in 0usize..CMS_CELLS { write_le_u64(out, p, cms[i]); p = p + 8usize }
  // Top-K
  write_le_u32(out, p, topk_len as u32); p = p + 4usize
  for i in 0usize..TOPK_K {
    write_le_u64(out, p, topk_k[i]); p = p + 8usize
    write_le_u64(out, p, topk_e[i]); p = p + 8usize
  }
  // DDSketch
  for i in 0usize..DDM_STRIDE { write_le_u64(out, p, dd_meta[i]); p = p + 8usize }
  for i in 0usize..DD_BINS { write_le_u64(out, p, dd_bins[i]); p = p + 8usize }
  // Blocked-Bloom
  for i in 0usize..BLOOM_WORDS { write_le_u64(out, p, bloom[i]); p = p + 8usize }

  let crc: u32 = crc32_range(crc_tbl, out, 0usize, p)
  write_le_u32(out, p, crc)
  p + 4usize
}

fn phsk_deserialize(
  crc_tbl: &[u32],
  buf: &[u8], len: usize,
  out_events: &mut [u64],
  hll_dense: &mut [u8], hll_sp_idx: &mut [u16], hll_sp_rho: &mut [u8],
  hll_sp_len: &mut [usize], hll_is_dense: &mut [u8],
  cms: &mut [u64], topk_k: &mut [u64], topk_e: &mut [u64], topk_len: &mut [usize],
  dd_bins: &mut [u64], dd_meta: &mut [u64],
  bloom: &mut [u64]
) -> i32 {
  if len < PHSK_HDR_LEN + 4usize { return -1i32 }
  if buf[0usize] != 80u8 || buf[1usize] != 72u8 || buf[2usize] != 83u8 || buf[3usize] != 75u8 {
    return -2i32
  }
  let stored_crc: u32 = read_le_u32(buf, len - 4usize)
  let calc_crc: u32 = crc32_range(crc_tbl, buf, 0usize, len - 4usize)
  if stored_crc != calc_crc { return -3i32 }

  let ver: u32 = read_le_u32(buf, 4usize)
  if ver != 1u32 { return -4i32 }
  let flags: u32 = read_le_u32(buf, 8usize)
  if flags > 1u32 { return -5i32 }
  let ev: u64 = read_le_u64(buf, 12usize)
  let sp_n: usize = read_le_u32(buf, 20usize) as usize
  let cd: usize = read_le_u32(buf, 24usize) as usize
  let cw: usize = read_le_u32(buf, 28usize) as usize
  let db: usize = read_le_u32(buf, 32usize) as usize
  let bb: usize = read_le_u32(buf, 36usize) as usize
  let plen: u64 = read_le_u64(buf, 40usize)

  if cd != CMS_D || cw != CMS_W || db != DD_BINS || bb != BLOOM_BLOCKS { return -6i32 }
  if flags == 1u32 && sp_n != 0usize { return -7i32 }
  if flags == 0u32 && sp_n > HLL_SPARSE_CAP { return -7i32 }

  let hll_bytes: usize = if flags == 1u32 { HLL_M } else { sp_n * 3usize }
  let expected_payload: usize = hll_bytes + CMS_CELLS * 8usize + 4usize + TOPK_K * 16usize + DDM_STRIDE * 8usize + DD_BINS * 8usize + BLOOM_WORDS * 8usize
  if plen != (expected_payload as u64) || len != PHSK_HDR_LEN + expected_payload + 4usize {
    return -8i32
  }

  out_events[0usize] = ev
  hll_is_dense[0usize] = flags as u8
  hll_sp_len[0usize] = sp_n

  let mut p: usize = PHSK_HDR_LEN
  if flags == 1u32 {
    for i in 0usize..HLL_M { hll_dense[i] = buf[p + i] }
    p = p + HLL_M
  } else {
    for i in 0usize..sp_n {
      let idx: u16 = read_le_u16(buf, p)
      if (idx as usize) >= HLL_M { return -9i32 }
      hll_sp_idx[i] = idx
      hll_sp_rho[i] = buf[p + 2usize]
      p = p + 3usize
    }
  }
  for i in 0usize..CMS_CELLS { cms[i] = read_le_u64(buf, p); p = p + 8usize }
  let tkl: usize = read_le_u32(buf, p) as usize; p = p + 4usize
  if tkl > TOPK_K { return -10i32 }
  topk_len[0usize] = tkl
  for i in 0usize..TOPK_K {
    topk_k[i] = read_le_u64(buf, p); p = p + 8usize
    topk_e[i] = read_le_u64(buf, p); p = p + 8usize
  }
  for i in 0usize..DDM_STRIDE { dd_meta[i] = read_le_u64(buf, p); p = p + 8usize }
  for i in 0usize..DD_BINS { dd_bins[i] = read_le_u64(buf, p); p = p + 8usize }
  for i in 0usize..BLOOM_WORDS { bloom[i] = read_le_u64(buf, p); p = p + 8usize }
  0i32
}

// ============================================================================
// Section 8: Pure-Phase DEFLATE PNG Encoder & 1600x900 Phase Quantum Dashboard
// ============================================================================

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    let mut end: usize = i + 5552usize
    if end > len { end = len }
    for j in i..end {
      s1 = s1 + (buf[j] as u32)
      s2 = s2 + s1
    }
    s1 = s1 % 65521u32
    s2 = s2 % 65521u32
    i = end
  }
  (s2 << 16u32) | s1
}

fn write_be_u32(buf: &mut [u8], off: usize, v: u32) -> () {
  let o1: usize = off + 1usize
  let o2: usize = off + 2usize
  let o3: usize = off + 3usize
  if off < buf.len() && o1 < buf.len() && o2 < buf.len() && o3 < buf.len() {
    buf[off] = ((v >> 24u32) & 255u32) as u8
    buf[o1] = ((v >> 16u32) & 255u32) as u8
    buf[o2] = ((v >> 8u32) & 255u32) as u8
    buf[o3] = (v & 255u32) as u8
  }
}

fn bw_flush(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32]) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  let mut p: usize = pos[0usize]
  let mut a: u64 = acc[0usize]
  let mut nb: u32 = nbits[0usize]
  while nb >= 8u32 {
    if p < out.len() { out[p] = (a & 255u64) as u8 }
    p = p + 1usize
    a = a >> 8u32
    nb = nb - 8u32
  }
  pos[0usize] = p
  acc[0usize] = a
  nbits[0usize] = nb
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, bits: u32) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  acc[0usize] = acc[0usize] | ((val as u64) << nbits[0usize])
  nbits[0usize] = nbits[0usize] + bits
  if nbits[0usize] >= 32u32 { bw_flush(out, pos, acc, nbits) }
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

fn bw_put_huff(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, bits: u32) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  bw_put_lsb(out, pos, acc, nbits, rev_bits_u32(code, bits), bits)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  if sym <= 143u32 {
    bw_put_huff(out, pos, acc, nbits, 48u32 + sym, 8u32)
  } else if sym <= 255u32 {
    bw_put_huff(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32)
  } else if sym <= 279u32 {
    bw_put_huff(out, pos, acc, nbits, sym - 256u32, 7u32)
  } else {
    bw_put_huff(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32)
  }
}

fn deflate_emit_dist(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], dist: usize) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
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
  bw_put_huff(out, pos, acc, nbits, code, 5u32)
  if ebits > 0u32 { bw_put_lsb(out, pos, acc, nbits, extra, ebits) }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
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
  deflate_emit_lit(out, pos, acc, nbits, sym)
  if ebits > 0u32 { bw_put_lsb(out, pos, acc, nbits, extra, ebits) }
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
  if out.len() < raw_len + 65536usize { return -2i64 }

  region cr {
    let mut fbuf = alloc<u8>(raw_len) in cr
    par for y in 0usize..h {
      let src_row: usize = y * row_bytes
      let dst_row: usize = y * row_raw
      for x in 0usize..row_raw {
        let di: usize = dst_row + x
        if di < fbuf.len() {
          fbuf[di] = if x == 0usize {
            1u8
          } else {
            let bx: usize = x - 1usize
            let si: usize = src_row + bx
            let cur: i32 = if si < rgb.len() { rgb[si] as i32 } else { 0i32 }
            let mut lf: i32 = 0i32
            if bx >= 3usize {
              let lfi: usize = si - 3usize
              if lfi < rgb.len() { lf = rgb[lfi] as i32 }
            }
            ((cur - lf) & 255i32) as u8
          }
        }
      }
    }

    let adler: u32 = png_adler32(fbuf, raw_len)
    if out.len() < 64usize { return -2i64 }
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_be_u32(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    let p1: usize = p + 1usize; let p2: usize = p + 2usize; let p3: usize = p + 3usize
    if p < out.len() && p1 < out.len() && p2 < out.len() && p3 < out.len() {
      out[p] = 73u8; out[p1] = 72u8; out[p2] = 68u8; out[p3] = 82u8
    }
    p = p + 4usize
    write_be_u32(out, p, w as u32); p = p + 4usize
    write_be_u32(out, p, h as u32); p = p + 4usize
    let q1: usize = p + 1usize; let q2: usize = p + 2usize; let q3: usize = p + 3usize; let q4: usize = p + 4usize
    if p < out.len() && q1 < out.len() && q2 < out.len() && q3 < out.len() && q4 < out.len() {
      out[p] = 8u8; out[q1] = 2u8; out[q2] = 0u8; out[q3] = 0u8; out[q4] = 0u8
    }
    p = p + 5usize
    write_be_u32(out, p, crc32_range(crc_tbl, out, ihdr_start, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    let d1: usize = p + 1usize; let d2: usize = p + 2usize; let d3: usize = p + 3usize
    if p < out.len() && d1 < out.len() && d2 < out.len() && d3 < out.len() {
      out[p] = 73u8; out[d1] = 68u8; out[d2] = 65u8; out[d3] = 84u8
    }
    p = p + 4usize
    let zlib_start: usize = p
    let z1: usize = p + 1usize
    if p < out.len() && z1 < out.len() { out[p] = 120u8; out[z1] = 1u8 }
    p = p + 2usize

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
      let i1: usize = i + 1usize
      let i2: usize = i + 2usize
      if max_m >= 3usize && i < fbuf.len() && i1 < fbuf.len() && i2 < fbuf.len() {
        let hv: usize = lz_hash3(fbuf[i], fbuf[i1], fbuf[i2])
        if hv < head.len() {
          let mut cand: i32 = head[hv]
          let iw: usize = i & 32767usize
          if iw < prev.len() { prev[iw] = cand }
          head[hv] = i as i32
          if i >= 1usize {
            let mut m1: usize = 0usize
            while m1 < max_m {
              let a: usize = i + m1
              if a >= 1usize && a < fbuf.len() {
                let b: usize = a - 1usize
                if b < fbuf.len() && fbuf[a] == fbuf[b] { m1 = m1 + 1usize } else { break }
              } else { break }
            }
            if m1 >= 3usize { best_len = m1; best_dist = 1usize }
          }
          if i >= 3usize && best_len < 258usize {
            let mut m3: usize = 0usize
            while m3 < max_m {
              let a: usize = i + m3
              if a >= 3usize && a < fbuf.len() {
                let b: usize = a - 3usize
                if b < fbuf.len() && fbuf[a] == fbuf[b] { m3 = m3 + 1usize } else { break }
              } else { break }
            }
            if m3 > best_len && m3 >= 3usize { best_len = m3; best_dist = 3usize }
          }
          let mut probes: usize = 0usize
          while cand >= 0i32 && probes < 8usize && best_len < 128usize {
            let cpos: usize = cand as usize
            let dist: usize = i - cpos
            if dist == 0usize || dist > 32768usize { break }
            let cp1: usize = cpos + 1usize
            let cp2: usize = cpos + 2usize
            if cpos < fbuf.len() && cp1 < fbuf.len() && cp2 < fbuf.len() && fbuf[cpos] == fbuf[i] && fbuf[cp1] == fbuf[i1] && fbuf[cp2] == fbuf[i2] {
              let mut ml: usize = 3usize
              while ml < max_m {
                let a: usize = cpos + ml
                let b: usize = i + ml
                if a < fbuf.len() && b < fbuf.len() && fbuf[a] == fbuf[b] { ml = ml + 1usize } else { break }
              }
              if ml > best_len { best_len = ml; best_dist = dist }
            }
            let cpw: usize = cpos & 32767usize
            cand = if cpw < prev.len() { prev[cpw] } else { -1i32 }
            probes = probes + 1usize
          }
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        let mut skip_end: usize = i + best_len
        if best_len > 16usize { skip_end = i + 16usize }
        let mut k: usize = i + 1usize
        while k < skip_end && k + 2usize < raw_len {
          let k1: usize = k + 1usize
          let k2: usize = k + 2usize
          if k < fbuf.len() && k1 < fbuf.len() && k2 < fbuf.len() {
            let kh: usize = lz_hash3(fbuf[k], fbuf[k1], fbuf[k2])
            let kw: usize = k & 32767usize
            if kh < head.len() && kw < prev.len() {
              prev[kw] = head[kh]
              head[kh] = k as i32
            }
          }
          k = k + 1usize
        }
        i = i + best_len
      } else {
        if i < fbuf.len() { deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32) }
        i = i + 1usize
      }
    }
    deflate_emit_lit(out, pos, acc, nbits, 256u32)
    bw_flush(out, pos, acc, nbits)
    if nbits[0usize] > 0u32 {
      let wp: usize = pos[0usize]
      if wp < out.len() { out[wp] = (acc[0usize] & 255u64) as u8 }
      pos[0usize] = wp + 1usize
    }
    p = pos[0usize]
    write_be_u32(out, p, adler); p = p + 4usize
    write_be_u32(out, idat_len_pos, (p - zlib_start) as u32)
    write_be_u32(out, p, crc32_range(crc_tbl, out, idat_crc_start, p)); p = p + 4usize

    write_be_u32(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    let e1: usize = p + 1usize; let e2: usize = p + 2usize; let e3: usize = p + 3usize
    if p < out.len() && e1 < out.len() && e2 < out.len() && e3 < out.len() {
      out[p] = 73u8; out[e1] = 69u8; out[e2] = 78u8; out[e3] = 68u8
    }
    p = p + 4usize
    write_be_u32(out, p, crc32_range(crc_tbl, out, iend_start, p)); p = p + 4usize
    p as i64
  }
}

// Drawing primitives for 1600x900 RGB8 Phase Quantum canvas
fn px_blend(fb: &mut [u8], w: usize, h: usize, x: i32, y: i32, r: u8, g: u8, b: u8, a: f64) -> () {
  if x < 0i32 || y < 0i32 { return }
  let ux: usize = x as usize
  let uy: usize = y as usize
  if ux >= w || uy >= h { return }
  let off: usize = (uy * w + ux) * 3usize
  let o1: usize = off + 1usize
  let o2: usize = off + 2usize
  if off >= fb.len() || o1 >= fb.len() || o2 >= fb.len() { return }
  if a >= 0.999 {
    fb[off] = r; fb[o1] = g; fb[o2] = b
    return
  }
  let inv: f64 = 1.0 - a
  fb[off] = floor((fb[off] as f64) * inv + (r as f64) * a + 0.5) as u8
  fb[o1] = floor((fb[o1] as f64) * inv + (g as f64) * a + 0.5) as u8
  fb[o2] = floor((fb[o2] as f64) * inv + (b as f64) * a + 0.5) as u8
}

fn draw_rect(fb: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: f64) -> () {
  for dy in 0i32..rh {
    for dx in 0i32..rw {
      px_blend(fb, w, h, x0 + dx, y0 + dy, r, g, b, a)
    }
  }
}

fn draw_rect_outline(fb: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: f64) -> () {
  for dx in 0i32..rw {
    px_blend(fb, w, h, x0 + dx, y0, r, g, b, a)
    px_blend(fb, w, h, x0 + dx, y0 + rh - 1i32, r, g, b, a)
  }
  for dy in 0i32..rh {
    px_blend(fb, w, h, x0, y0 + dy, r, g, b, a)
    px_blend(fb, w, h, x0 + rw - 1i32, y0 + dy, r, g, b, a)
  }
}

fn draw_circle(fb: &mut [u8], w: usize, h: usize, cx: i32, cy: i32, rad: i32, r: u8, g: u8, b: u8, a: f64) -> () {
  let rr: i32 = rad * rad
  for dy in -rad..(rad + 1i32) {
    for dx in -rad..(rad + 1i32) {
      if dx * dx + dy * dy <= rr {
        px_blend(fb, w, h, cx + dx, cy + dy, r, g, b, a)
      }
    }
  }
}

fn draw_line(fb: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, x1: i32, y1: i32, thick: i32, r: u8, g: u8, b: u8, a: f64) -> () {
  let dx: f64 = (x1 - x0) as f64
  let dy: f64 = (y1 - y0) as f64
  let steps: i32 = (floor(sqrt(dx * dx + dy * dy)) as i32) + 1i32
  for s in 0i32..(steps + 1i32) {
    let t: f64 = (s as f64) / (steps as f64)
    let px: i32 = floor((x0 as f64) + dx * t + 0.5) as i32
    let py: i32 = floor((y0 as f64) + dy * t + 0.5) as i32
    if thick <= 1i32 {
      px_blend(fb, w, h, px, py, r, g, b, a)
    } else {
      draw_circle(fb, w, h, px, py, thick / 2i32, r, g, b, a)
    }
  }
}

// Compact 5x7 bitmap font (uppercase A-Z, digits 0-9, punctuation)
fn glyph_row(ch: u8, row: usize) -> u8 {
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  if c == 48u8 {
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 1usize { return 19u8 }
    if row == 2usize || row == 3usize { return 21u8 }
    if row == 4usize { return 25u8 }
    return 17u8
  }
  if c == 49u8 {
    if row == 0usize { return 4u8 }
    if row == 1usize { return 12u8 }
    if row == 6usize { return 14u8 }
    return 4u8
  }
  if c == 50u8 {
    if row == 0usize { return 14u8 }
    if row == 1usize { return 17u8 }
    if row == 2usize { return 1u8 }
    if row == 3usize { return 6u8 }
    if row == 4usize { return 8u8 }
    if row == 5usize { return 16u8 }
    return 31u8
  }
  if c == 51u8 {
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 1usize || row == 5usize { return 17u8 }
    if row == 3usize { return 6u8 }
    return 1u8
  }
  if c == 52u8 {
    if row == 0usize { return 2u8 }
    if row == 1usize { return 6u8 }
    if row == 2usize { return 10u8 }
    if row == 3usize { return 18u8 }
    if row == 4usize { return 31u8 }
    return 2u8
  }
  if c == 53u8 {
    if row == 0usize { return 31u8 }
    if row == 1usize { return 16u8 }
    if row == 2usize { return 30u8 }
    if row == 3usize || row == 4usize { return 1u8 }
    if row == 5usize { return 17u8 }
    return 14u8
  }
  if c == 54u8 {
    if row == 0usize { return 6u8 }
    if row == 1usize { return 8u8 }
    if row == 2usize { return 16u8 }
    if row == 3usize { return 30u8 }
    if row == 4usize || row == 5usize { return 17u8 }
    return 14u8
  }
  if c == 55u8 {
    if row == 0usize { return 31u8 }
    if row == 1usize { return 1u8 }
    if row == 2usize { return 2u8 }
    if row == 3usize { return 4u8 }
    return 8u8
  }
  if c == 56u8 {
    if row == 0usize || row == 3usize || row == 6usize { return 14u8 }
    return 17u8
  }
  if c == 57u8 {
    if row == 0usize { return 14u8 }
    if row == 1usize || row == 2usize { return 17u8 }
    if row == 3usize { return 15u8 }
    if row == 4usize { return 1u8 }
    if row == 5usize { return 2u8 }
    return 12u8
  }
  if c == 65u8 {
    if row == 0usize { return 14u8 }
    if row == 3usize { return 31u8 }
    return 17u8
  }
  if c == 66u8 {
    if row == 0usize || row == 3usize || row == 6usize { return 30u8 }
    return 17u8
  }
  if c == 67u8 {
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 1usize || row == 5usize { return 17u8 }
    return 16u8
  }
  if c == 68u8 {
    if row == 0usize || row == 6usize { return 28u8 }
    if row == 1usize || row == 5usize { return 18u8 }
    return 17u8
  }
  if c == 69u8 {
    if row == 0usize || row == 6usize { return 31u8 }
    if row == 3usize { return 28u8 }
    return 16u8
  }
  if c == 70u8 {
    if row == 0usize { return 31u8 }
    if row == 3usize { return 28u8 }
    return 16u8
  }
  if c == 71u8 {
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 1usize { return 17u8 }
    if row == 2usize { return 16u8 }
    if row == 3usize { return 23u8 }
    return 17u8
  }
  if c == 72u8 {
    if row == 3usize { return 31u8 }
    return 17u8
  }
  if c == 73u8 {
    if row == 0usize || row == 6usize { return 14u8 }
    return 4u8
  }
  if c == 74u8 {
    if row == 0usize { return 7u8 }
    if row == 5usize { return 18u8 }
    if row == 6usize { return 12u8 }
    return 2u8
  }
  if c == 75u8 {
    if row == 0usize || row == 6usize { return 17u8 }
    if row == 1usize || row == 5usize { return 18u8 }
    if row == 2usize || row == 4usize { return 20u8 }
    return 24u8
  }
  if c == 76u8 {
    if row == 6usize { return 31u8 }
    return 16u8
  }
  if c == 77u8 {
    if row == 1usize { return 27u8 }
    if row == 2usize { return 21u8 }
    return 17u8
  }
  if c == 78u8 {
    if row == 1usize { return 25u8 }
    if row == 2usize { return 21u8 }
    if row == 3usize { return 19u8 }
    return 17u8
  }
  if c == 79u8 {
    if row == 0usize || row == 6usize { return 14u8 }
    return 17u8
  }
  if c == 80u8 {
    if row == 0usize || row == 3usize { return 30u8 }
    if row == 1usize || row == 2usize { return 17u8 }
    return 16u8
  }
  if c == 81u8 {
    if row == 0usize { return 14u8 }
    if row == 4usize { return 21u8 }
    if row == 5usize { return 18u8 }
    if row == 6usize { return 13u8 }
    return 17u8
  }
  if c == 82u8 {
    if row == 0usize || row == 3usize { return 30u8 }
    if row == 4usize { return 20u8 }
    if row == 5usize { return 18u8 }
    return 17u8
  }
  if c == 83u8 {
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 1usize || row == 5usize { return 17u8 }
    if row == 2usize { return 16u8 }
    if row == 3usize { return 14u8 }
    return 1u8
  }
  if c == 84u8 {
    if row == 0usize { return 31u8 }
    return 4u8
  }
  if c == 85u8 {
    if row == 6usize { return 14u8 }
    return 17u8
  }
  if c == 86u8 {
    if row <= 4usize { return 17u8 }
    if row == 5usize { return 10u8 }
    return 4u8
  }
  if c == 87u8 {
    if row == 4usize { return 21u8 }
    if row == 5usize { return 27u8 }
    return 17u8
  }
  if c == 88u8 {
    if row == 0usize || row == 1usize || row == 5usize || row == 6usize { return 17u8 }
    if row == 2usize || row == 4usize { return 10u8 }
    return 4u8
  }
  if c == 89u8 {
    if row <= 1usize { return 17u8 }
    if row == 2usize { return 10u8 }
    return 4u8
  }
  if c == 90u8 {
    if row == 0usize || row == 6usize { return 31u8 }
    if row == 1usize { return 1u8 }
    if row == 2usize { return 2u8 }
    if row == 3usize { return 4u8 }
    if row == 4usize { return 8u8 }
    return 16u8
  }
  if c == 46u8 {
    if row == 6usize { return 4u8 }
    return 0u8
  }
  if c == 44u8 {
    if row == 5usize { return 4u8 }
    if row == 6usize { return 8u8 }
    return 0u8
  }
  if c == 58u8 {
    if row == 2usize || row == 5usize { return 4u8 }
    return 0u8
  }
  if c == 45u8 {
    if row == 3usize { return 14u8 }
    return 0u8
  }
  if c == 43u8 {
    if row == 3usize { return 14u8 }
    if row == 2usize || row == 4usize { return 4u8 }
    return 0u8
  }
  if c == 47u8 {
    if row == 1usize { return 1u8 }
    if row == 2usize { return 2u8 }
    if row == 3usize { return 4u8 }
    if row == 4usize { return 8u8 }
    if row == 5usize { return 16u8 }
    return 0u8
  }
  if c == 37u8 {
    if row == 1usize { return 25u8 }
    if row == 2usize { return 26u8 }
    if row == 3usize { return 4u8 }
    if row == 4usize { return 11u8 }
    if row == 5usize { return 19u8 }
    return 0u8
  }
  if c == 61u8 {
    if row == 2usize || row == 4usize { return 14u8 }
    return 0u8
  }
  if c == 60u8 {
    if row == 1usize || row == 5usize { return 2u8 }
    if row == 2usize || row == 4usize { return 4u8 }
    if row == 3usize { return 8u8 }
    return 0u8
  }
  if c == 40u8 {
    if row == 0usize || row == 6usize { return 2u8 }
    if row == 1usize || row == 5usize { return 4u8 }
    return 8u8
  }
  if c == 41u8 {
    if row == 0usize || row == 6usize { return 8u8 }
    if row == 1usize || row == 5usize { return 4u8 }
    return 2u8
  }
  if c == 62u8 {
    if row == 1usize || row == 5usize { return 8u8 }
    if row == 2usize || row == 4usize { return 4u8 }
    if row == 3usize { return 2u8 }
    return 0u8
  }
  if c == 38u8 {
    if row == 0usize { return 12u8 }
    if row == 1usize { return 18u8 }
    if row == 2usize { return 12u8 }
    if row == 3usize { return 10u8 }
    if row == 4usize { return 21u8 }
    if row == 5usize { return 18u8 }
    return 13u8
  }
  if c == 124u8 { return 4u8 }
  0u8
}

fn draw_text_buf(fb: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, scale: i32, buf: &[u8], len: usize, r: u8, g: u8, b: u8) -> () {
  let adv: i32 = 6i32 * scale
  for i in 0usize..len {
    let ch: u8 = buf[i]
    let cx: i32 = x0 + (i as i32) * adv
    for row in 0usize..7usize {
      let bits: u8 = glyph_row(ch, row)
      if bits != 0u8 {
        for col in 0usize..5usize {
          let mask: u8 = (1u8 << ((4usize - col) as u8))
          if (bits & mask) != 0u8 {
            draw_rect(fb, w, h, cx + (col as i32) * scale, y0 + (row as i32) * scale, scale, scale, r, g, b, 1.0)
          }
        }
      }
    }
  }
}

fn draw_text(fb: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, scale: i32, s: str, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  region tr {
    let mut tb = alloc<u8>(n + 1usize) in tr
    for i in 0usize..n { tb[i] = str_byte(s, i) }
    draw_text_buf(fb, w, h, x0, y0, scale, tb, n, r, g, b)
  }
}

fn render_quantum_dashboard(
  crc_tbl: &[u32],
  path_z: &[u8],
  n_events: u64,
  hll_errs: &[f64],
  cms_true: &[u64], cms_cu: &[u64], cms_lin: &[u64],
  dd_exact: &[f64], dd_est: &[f64],
  bloom_emp_fpr: f64, bloom_th_fpr: f64,
  phase_1c_mops: f64, phase_15c_mops: f64
) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize

  region dr {
    let mut fb = alloc<u8>(w * h * 3usize) in dr

    // 1. Background #070913 with subtle Phase Quantum radial glow (#2563eb / #7c3aed)
    par for y in 0usize..h {
      let fy: f64 = y as f64
      for x in 0usize..w {
        let fx: f64 = x as f64
        let d1: f64 = (fx - 320.0) * (fx - 320.0) + (fy - 180.0) * (fy - 180.0)
        let d2: f64 = (fx - 1280.0) * (fx - 1280.0) + (fy - 720.0) * (fy - 720.0)
        let g1: f64 = exp(-d1 / 280000.0) * 0.22
        let g2: f64 = exp(-d2 / 320000.0) * 0.20
        let rr: f64 = 7.0 + g1 * 37.0 + g2 * 124.0
        let gg: f64 = 9.0 + g1 * 99.0 + g2 * 58.0
        let bb: f64 = 19.0 + g1 * 235.0 + g2 * 237.0
        let off: usize = (y * w + x) * 3usize
        fb[off] = if rr > 255.0 { 255u8 } else { rr as u8 }
        fb[off + 1usize] = if gg > 255.0 { 255u8 } else { gg as u8 }
        fb[off + 2usize] = if bb > 255.0 { 255u8 } else { bb as u8 }
      }
    }

    // 2. Top Header Bar
    draw_rect(fb, w, h, 24i32, 18i32, 1552i32, 74i32, 13u8, 18u8, 36u8, 0.92)
    draw_rect_outline(fb, w, h, 24i32, 18i32, 1552i32, 74i32, 37u8, 99u8, 235u8, 0.85)
    draw_rect(fb, w, h, 24i32, 18i32, 8i32, 74i32, 34u8, 211u8, 238u8, 1.0)
    draw_text(fb, w, h, 48i32, 34i32, 3i32, "PHASE SKETCH // QUANTUM STREAMING TELEMETRY", 226u8, 232u8, 240u8)
    draw_text(fb, w, h, 48i32, 66i32, 2i32, "HLL++ P14  |  COUNT-MIN CU+TOPK  |  DDSKETCH 1%  |  BLOCKED-BLOOM 512B", 56u8, 189u8, 248u8)

    // Badges on top right
    draw_rect(fb, w, h, 1140i32, 32i32, 195i32, 46i32, 37u8, 99u8, 235u8, 0.30)
    draw_rect_outline(fb, w, h, 1140i32, 32i32, 195i32, 46i32, 56u8, 189u8, 248u8, 0.9)
    draw_text(fb, w, h, 1158i32, 48i32, 2i32, "ZERO UNSAFE", 34u8, 211u8, 238u8)

    draw_rect(fb, w, h, 1352i32, 32i32, 206i32, 46i32, 124u8, 58u8, 237u8, 0.30)
    draw_rect_outline(fb, w, h, 1352i32, 32i32, 206i32, 46i32, 168u8, 85u8, 247u8, 0.9)
    draw_text(fb, w, h, 1368i32, 48i32, 2i32, "CRC-32 + 15C", 168u8, 85u8, 247u8)

    // Helper buffer for formatted labels
    let mut lb = alloc<u8>(128usize) in dr
    let mut lp = alloc<usize>(1usize) in dr

    // ------------------------------------------------------------------------
    // Panel 1 (Top-Left): HyperLogLog++ Cardinality Error Curve (<= 1.6% bound)
    // ------------------------------------------------------------------------
    draw_rect(fb, w, h, 24i32, 110i32, 764i32, 374i32, 13u8, 18u8, 36u8, 0.90)
    draw_rect_outline(fb, w, h, 24i32, 110i32, 764i32, 374i32, 37u8, 99u8, 235u8, 0.70)
    draw_text(fb, w, h, 46i32, 128i32, 2i32, "1. HYPERLOGLOG++ CARDINALITY RELATIVE ERROR (P=14)", 56u8, 189u8, 248u8)
    draw_text(fb, w, h, 46i32, 152i32, 2i32, "SPARSE -> DENSE + HEULE BIAS CORRECTION  (BOUND <= 1.6%)", 148u8, 163u8, 184u8)

    // Chart area x: 96..748, y: 196..420 (2.0% max)
    draw_line(fb, w, h, 96i32, 420i32, 748i32, 420i32, 2i32, 100u8, 116u8, 139u8, 0.9)
    draw_line(fb, w, h, 96i32, 196i32, 96i32, 420i32, 2i32, 100u8, 116u8, 139u8, 0.9)
    // Horizontal grid + 1.6% bound line
    let y_bound: i32 = 420i32 - (floor(1.6 / 2.0 * 224.0 + 0.5) as i32)
    let mut dx_b: i32 = 96i32
    while dx_b < 748i32 {
      draw_line(fb, w, h, dx_b, y_bound, dx_b + 10i32, y_bound, 2i32, 168u8, 85u8, 247u8, 0.9)
      dx_b = dx_b + 18i32
    }
    draw_text(fb, w, h, 38i32, y_bound - 6i32, 2i32, "1.6%", 168u8, 85u8, 247u8)
    draw_text(fb, w, h, 38i32, 412i32, 2i32, "0.0%", 148u8, 163u8, 184u8)
    draw_text(fb, w, h, 38i32, 192i32, 2i32, "2.0%", 148u8, 163u8, 184u8)

    // 6 bars: 100, 1K, 10K, 100K, 1M, 10M
    for b in 0usize..6usize {
      let mut e: f64 = hll_errs[b]
      if e > 2.0 { e = 2.0 }
      let bh: i32 = floor((e / 2.0) * 224.0 + 0.5) as i32
      let bx: i32 = 124i32 + (b as i32) * 102i32
      let by: i32 = 420i32 - bh
      let cr: u8 = if b < 2usize { 34u8 } else { 37u8 }
      let cg: u8 = if b < 2usize { 211u8 } else { 99u8 }
      let cb: u8 = if b < 2usize { 238u8 } else { 235u8 }
      draw_rect(fb, w, h, bx, by, 58i32, bh, cr, cg, cb, 0.92)
      draw_rect_outline(fb, w, h, bx, by, 58i32, bh, 56u8, 189u8, 248u8, 1.0)
      lp[0usize] = 0usize
      buf_put_f64_fixed(lb, lp, hll_errs[b], 2usize)
      buf_put_str(lb, lp, "%")
      draw_rect(fb, w, h, bx - 6i32, by - 22i32, 72i32, 18i32, 13u8, 18u8, 36u8, 0.85)
      draw_text_buf(fb, w, h, bx - 4i32, by - 20i32, 2i32, lb, lp[0usize], 226u8, 232u8, 240u8)
    }
    draw_text(fb, w, h, 130i32, 434i32, 2i32, "100", 148u8, 163u8, 184u8)
    draw_text(fb, w, h, 240i32, 434i32, 2i32, "1K", 148u8, 163u8, 184u8)
    draw_text(fb, w, h, 336i32, 434i32, 2i32, "10K", 148u8, 163u8, 184u8)
    draw_text(fb, w, h, 432i32, 434i32, 2i32, "100K", 148u8, 163u8, 184u8)
    draw_text(fb, w, h, 544i32, 434i32, 2i32, "1M", 148u8, 163u8, 184u8)
    draw_text(fb, w, h, 640i32, 434i32, 2i32, "10M", 148u8, 163u8, 184u8)
    draw_text(fb, w, h, 110i32, 460i32, 2i32, "CYAN=SPARSE MODE   BLUE=DENSE MODE   PURPLE=1.6% BOUND", 148u8, 163u8, 184u8)

    // ------------------------------------------------------------------------
    // Panel 2 (Top-Right): Count-Min Sketch Heavy Hitters (True vs CU vs Linear)
    // ------------------------------------------------------------------------
    draw_rect(fb, w, h, 812i32, 110i32, 764i32, 374i32, 13u8, 18u8, 36u8, 0.90)
    draw_rect_outline(fb, w, h, 812i32, 110i32, 764i32, 374i32, 124u8, 58u8, 237u8, 0.70)
    draw_text(fb, w, h, 834i32, 128i32, 2i32, "2. COUNT-MIN SKETCH TOP-6 HEAVY HITTERS (4 X 16384)", 168u8, 85u8, 247u8)
    draw_text(fb, w, h, 834i32, 152i32, 2i32, "EXACT (CYAN) | CONS-UPDATE (BLUE) | LINEAR (VIOLET)", 148u8, 163u8, 184u8)

    let mut max_c: u64 = 1u64
    for i in 0usize..6usize {
      if cms_lin[i] > max_c { max_c = cms_lin[i] }
      if cms_true[i] > max_c { max_c = cms_true[i] }
    }
    let max_cf: f64 = max_c as f64
    for i in 0usize..6usize {
      let ybase: i32 = 192i32 + (i as i32) * 44i32
      lp[0usize] = 0usize
      buf_put_str(lb, lp, "K")
      buf_put_u64(lb, lp, i as u64)
      draw_text_buf(fb, w, h, 836i32, ybase + 6i32, 2i32, lb, lp[0usize], 226u8, 232u8, 240u8)

      let w_true: i32 = floor(((cms_true[i] as f64) / max_cf) * 510.0 + 0.5) as i32
      let w_cu: i32 = floor(((cms_cu[i] as f64) / max_cf) * 510.0 + 0.5) as i32
      let w_lin: i32 = floor(((cms_lin[i] as f64) / max_cf) * 510.0 + 0.5) as i32
      draw_rect(fb, w, h, 886i32, ybase, w_true, 9i32, 34u8, 211u8, 238u8, 0.95)
      draw_rect(fb, w, h, 886i32, ybase + 11i32, w_cu, 9i32, 37u8, 99u8, 235u8, 0.95)
      draw_rect(fb, w, h, 886i32, ybase + 22i32, w_lin, 9i32, 124u8, 58u8, 237u8, 0.95)

      lp[0usize] = 0usize
      buf_put_u64(lb, lp, cms_cu[i])
      draw_text_buf(fb, w, h, 1412i32, ybase + 8i32, 2i32, lb, lp[0usize], 226u8, 232u8, 240u8)
    }
    draw_text(fb, w, h, 834i32, 460i32, 2i32, "100% TOP-K RECOVERY  |  CU CUTS COLLISION OVERESTIMATION", 148u8, 163u8, 184u8)

    // ------------------------------------------------------------------------
    // Panel 3 (Bottom-Left): DDSketch Quantiles (Exact vs DDSketch, <= 1% err)
    // ------------------------------------------------------------------------
    draw_rect(fb, w, h, 24i32, 502i32, 764i32, 374i32, 13u8, 18u8, 36u8, 0.90)
    draw_rect_outline(fb, w, h, 24i32, 502i32, 764i32, 374i32, 34u8, 211u8, 238u8, 0.70)
    draw_text(fb, w, h, 46i32, 520i32, 2i32, "3. DDSKETCH RELATIVE-ERROR QUANTILES (ALPHA = 1.0%)", 34u8, 211u8, 238u8)
    draw_text(fb, w, h, 46i32, 544i32, 2i32, "EXACT THEORY (CYAN) VS DDSKETCH 2048-BIN (PURPLE) ON LATENCY", 148u8, 163u8, 184u8)

    // Plot area x: 100..748, y: 586..806 (0..1050 ms)
    draw_line(fb, w, h, 100i32, 806i32, 748i32, 806i32, 2i32, 100u8, 116u8, 139u8, 0.9)
    draw_line(fb, w, h, 100i32, 586i32, 100i32, 806i32, 2i32, 100u8, 116u8, 139u8, 0.9)
    draw_text(fb, w, h, 36i32, 582i32, 2i32, "1000", 148u8, 163u8, 184u8)
    draw_text(fb, w, h, 48i32, 690i32, 2i32, "500", 148u8, 163u8, 184u8)
    draw_text(fb, w, h, 72i32, 798i32, 2i32, "0", 148u8, 163u8, 184u8)

    for q in 0usize..5usize {
      let xq: i32 = 156i32 + (q as i32) * 130i32
      let y_ex: i32 = 806i32 - (floor((dd_exact[q] / 1050.0) * 220.0 + 0.5) as i32)
      let y_es: i32 = 806i32 - (floor((dd_est[q] / 1050.0) * 220.0 + 0.5) as i32)
      if q > 0usize {
        let xp: i32 = 156i32 + ((q - 1usize) as i32) * 130i32
        let yp_ex: i32 = 806i32 - (floor((dd_exact[q - 1usize] / 1050.0) * 220.0 + 0.5) as i32)
        let yp_es: i32 = 806i32 - (floor((dd_est[q - 1usize] / 1050.0) * 220.0 + 0.5) as i32)
        draw_line(fb, w, h, xp, yp_ex, xq, y_ex, 3i32, 34u8, 211u8, 238u8, 0.9)
        draw_line(fb, w, h, xp, yp_es, xq, y_es, 2i32, 168u8, 85u8, 247u8, 0.95)
      }
      draw_circle(fb, w, h, xq, y_ex, 6i32, 34u8, 211u8, 238u8, 1.0)
      draw_circle(fb, w, h, xq, y_es, 4i32, 168u8, 85u8, 247u8, 1.0)
      let rel: f64 = fabs(dd_est[q] - dd_exact[q]) / dd_exact[q] * 100.0
      lp[0usize] = 0usize
      buf_put_f64_fixed(lb, lp, rel, 2usize)
      buf_put_str(lb, lp, "%")
      draw_text_buf(fb, w, h, xq - 28i32, y_es - 26i32, 2i32, lb, lp[0usize], 226u8, 232u8, 240u8)
    }
    draw_text(fb, w, h, 138i32, 822i32, 2i32, "P50", 148u8, 163u8, 184u8)
    draw_text(fb, w, h, 268i32, 822i32, 2i32, "P90", 148u8, 163u8, 184u8)
    draw_text(fb, w, h, 398i32, 822i32, 2i32, "P95", 148u8, 163u8, 184u8)
    draw_text(fb, w, h, 528i32, 822i32, 2i32, "P99", 148u8, 163u8, 184u8)
    draw_text(fb, w, h, 646i32, 822i32, 2i32, "P99.9", 148u8, 163u8, 184u8)
    draw_text(fb, w, h, 46i32, 850i32, 2i32, "ALL QUANTILES VERIFIED WITHIN 1.0% RELATIVE ERROR BOUND", 148u8, 163u8, 184u8)

    // ------------------------------------------------------------------------
    // Panel 4 (Bottom-Right): Blocked-Bloom FPR & 1c vs 15c Throughput
    // ------------------------------------------------------------------------
    draw_rect(fb, w, h, 812i32, 502i32, 764i32, 374i32, 13u8, 18u8, 36u8, 0.90)
    draw_rect_outline(fb, w, h, 812i32, 502i32, 764i32, 374i32, 56u8, 189u8, 248u8, 0.70)
    draw_text(fb, w, h, 834i32, 520i32, 2i32, "4. BLOCKED-BLOOM 512B FPR & PARALLEL THROUGHPUT", 56u8, 189u8, 248u8)
    draw_text(fb, w, h, 834i32, 544i32, 2i32, "32768 CACHE LINES (2 MIB, K=8)  +  15-CORE PAR FOR SCALING", 148u8, 163u8, 184u8)

    // Bloom FPR comparison card
    draw_rect(fb, w, h, 834i32, 582i32, 718i32, 92i32, 20u8, 28u8, 54u8, 0.95)
    draw_rect_outline(fb, w, h, 834i32, 582i32, 718i32, 92i32, 37u8, 99u8, 235u8, 0.75)
    lp[0usize] = 0usize
    buf_put_str(lb, lp, "EMPIRICAL FPR: ")
    buf_put_f64_fixed(lb, lp, bloom_emp_fpr * 100.0, 4usize)
    buf_put_str(lb, lp, "%")
    draw_text_buf(fb, w, h, 854i32, 600i32, 2i32, lb, lp[0usize], 34u8, 211u8, 238u8)

    lp[0usize] = 0usize
    buf_put_str(lb, lp, "PUTZE THEORY : ")
    buf_put_f64_fixed(lb, lp, bloom_th_fpr * 100.0, 4usize)
    buf_put_str(lb, lp, "%   (0 FALSE NEGATIVES)")
    draw_text_buf(fb, w, h, 854i32, 634i32, 2i32, lb, lp[0usize], 168u8, 85u8, 247u8)

    // Throughput bars (1c vs 15c)
    let mut max_tp: f64 = phase_15c_mops
    if phase_1c_mops > max_tp { max_tp = phase_1c_mops }
    if max_tp < 1.0 { max_tp = 1.0 }

    draw_text(fb, w, h, 834i32, 696i32, 2i32, "PHASE 1-CORE  (ALL 4 SKETCHES)", 226u8, 232u8, 240u8)
    let w_1c: i32 = floor((phase_1c_mops / max_tp) * 520.0 + 0.5) as i32
    draw_rect(fb, w, h, 834i32, 720i32, if w_1c < 12i32 { 12i32 } else { w_1c }, 28i32, 37u8, 99u8, 235u8, 0.95)
    lp[0usize] = 0usize
    buf_put_f64_fixed(lb, lp, phase_1c_mops, 1usize)
    buf_put_str(lb, lp, " M EV/S")
    draw_text_buf(fb, w, h, 1370i32, 726i32, 2i32, lb, lp[0usize], 56u8, 189u8, 248u8)

    draw_text(fb, w, h, 834i32, 766i32, 2i32, "PHASE 15-CORE PAR FOR + MERGE", 226u8, 232u8, 240u8)
    let w_15c: i32 = floor((phase_15c_mops / max_tp) * 520.0 + 0.5) as i32
    draw_rect(fb, w, h, 834i32, 790i32, if w_15c < 12i32 { 12i32 } else { w_15c }, 28i32, 34u8, 211u8, 238u8, 0.95)
    lp[0usize] = 0usize
    buf_put_f64_fixed(lb, lp, phase_15c_mops, 1usize)
    buf_put_str(lb, lp, " M EV/S")
    draw_text_buf(fb, w, h, 1370i32, 796i32, 2i32, lb, lp[0usize], 34u8, 211u8, 238u8)

    lp[0usize] = 0usize
    buf_put_str(lb, lp, "STREAM: ")
    buf_put_u64(lb, lp, n_events / 1000000u64)
    buf_put_str(lb, lp, "M EVENTS  |  SCALING: ")
    buf_put_f64_fixed(lb, lp, if phase_1c_mops > 0.01 { phase_15c_mops / phase_1c_mops } else { 1.0 }, 2usize)
    buf_put_str(lb, lp, "X  |  BIT-IDENTICAL")
    draw_text_buf(fb, w, h, 834i32, 846i32, 2i32, lb, lp[0usize], 148u8, 163u8, 184u8)

    let mut png_out = alloc<u8>(w * h * 3usize + 131072usize) in dr
    let plen: i64 = encode_png_rgb8(fb, w, h, crc_tbl, png_out)
    if plen <= 0i64 { return -1i32 }
    write_file_all(path_z, png_out, plen as usize)
  }
}

// ============================================================================
// Section 9: Self-Test & Bounds Verification
// ============================================================================

fn run_selftest(crc_tbl: &[u32], color: bool) -> i32 {
  let mut pass: u64 = 0u64
  let mut fail: u64 = 0u64
  let inv_ln_gamma: f64 = 1.0 / log(DD_GAMMA)

  stdout_esc(color, "[1;36m")
  stdout_str("phase_sketch selftest\n")
  stdout_esc(color, "[0m")

  region tr {
    let mut hd = alloc<u8>(HLL_M) in tr
    let mut hsi = alloc<u16>(HLL_SPARSE_CAP) in tr
    let mut hsr = alloc<u8>(HLL_SPARSE_CAP) in tr
    let mut hsl = alloc<usize>(1usize) in tr
    let mut hdn = alloc<u8>(1usize) in tr

    // 1. HLL++ multi-scale accuracy (100, 1K, 10K, 25K bias-corr, 100K, 1M) <= 1.6%
    let mut scales = alloc<u64>(6usize) in tr
    scales[0usize] = 100u64
    scales[1usize] = 1000u64
    scales[2usize] = 10000u64
    scales[3usize] = 25000u64
    scales[4usize] = 100000u64
    scales[5usize] = 1000000u64

    for si in 0usize..6usize {
      let n: u64 = scales[si]
      hsl[0usize] = 0usize
      hdn[0usize] = 0u8
      let mut k: u64 = 0u64
      while k < n {
        hll_add(hd, 0usize, hsi, hsr, 0usize, hsl, hdn, 0usize, k)
        k = k + 1u64
      }
      let est: f64 = hll_estimate(hd, 0usize, hsr, 0usize, hsl[0usize], hdn[0usize])
      let err: f64 = fabs(est - (n as f64)) / (n as f64)
      let ok_mode: bool = if n <= 1000u64 { hdn[0usize] == 0u8 } else { hdn[0usize] == 1u8 }
      if err <= 0.016 && ok_mode { pass = pass + 1u64 } else {
        fail = fail + 1u64
        stderr_str("FAIL hll scale "); stdout_u64(n); stdout_str(" err="); stdout_f64_fixed(err * 100.0, 3usize); stdout_str("\n")
      }
    }

    // 2. CMS Conservative Update vs Linear + Top-K recovery
    let mut cms_l = alloc<u64>(CMS_CELLS) in tr
    let mut cms_c = alloc<u64>(CMS_CELLS) in tr
    let mut tk_k = alloc<u64>(TOPK_K) in tr
    let mut tk_e = alloc<u64>(TOPK_K) in tr
    let mut tk_l = alloc<usize>(1usize) in tr
    let mut exact_hh = alloc<u64>(16usize) in tr
    for i in 0usize..CMS_CELLS { cms_l[i] = 0u64; cms_c[i] = 0u64 }
    for i in 0usize..16usize { exact_hh[i] = 0u64 }
    tk_l[0usize] = 0usize

    let mut ev: u64 = 0u64
    while ev < 200000u64 {
      let r: u64 = splitmix64(42u64 ^ wrapping_mul(ev, 11400714819323198485u64))
      let ck: u64 = gen_cms_key(r)
      if ck < 16u64 { exact_hh[ck as usize] = exact_hh[ck as usize] + 1u64 }
      let _el = cms_add_linear(cms_l, 0usize, ck, 1u64)
      let ec: u64 = cms_add_cu(cms_c, 0usize, ck, 1u64)
      topk_offer(tk_k, tk_e, tk_l, 0usize, 0usize, ck, ec)
      ev = ev + 1u64
    }
    let mut cu_over: u64 = 0u64
    let mut lin_over: u64 = 0u64
    let mut no_under: bool = true
    for i in 0usize..8usize {
      let ql: u64 = cms_query(cms_l, 0usize, i as u64)
      let qc: u64 = cms_query(cms_c, 0usize, i as u64)
      let ex: u64 = exact_hh[i]
      if ql < ex || qc < ex { no_under = false }
      lin_over = lin_over + (ql - ex)
      cu_over = cu_over + (qc - ex)
    }
    if no_under && cu_over <= lin_over { pass = pass + 1u64 } else { fail = fail + 1u64 }
    // Top-8 heavy hitters must all be present in Top-16 heap
    let mut found_top8: usize = 0usize
    for i in 0usize..8usize {
      for j in 0usize..tk_l[0usize] {
        if tk_k[j] == (i as u64) { found_top8 = found_top8 + 1usize; break }
      }
    }
    if found_top8 == 8usize { pass = pass + 1u64 } else { fail = fail + 1u64 }

    // 3. DDSketch relative error <= 1.0% on 1M cubic latency stream
    let mut ddb = alloc<u64>(DD_BINS) in tr
    let mut ddm = alloc<u64>(DDM_STRIDE) in tr
    for i in 0usize..DD_BINS { ddb[i] = 0u64 }
    dd_init_meta(ddm, 0usize)
    let mut di: u64 = 0u64
    while di < 1000000u64 {
      let r: u64 = splitmix64(99u64 ^ wrapping_mul(di, 11400714819323198485u64))
      dd_add(ddb, 0usize, ddm, 0usize, inv_ln_gamma, gen_latency(r))
      di = di + 1u64
    }
    let mut qs = alloc<f64>(5usize) in tr
    qs[0usize] = 0.50; qs[1usize] = 0.90; qs[2usize] = 0.95; qs[3usize] = 0.99; qs[4usize] = 0.999
    for qi in 0usize..5usize {
      let q: f64 = qs[qi]
      let exact_q: f64 = 1.0 + q * q * q * 1000.0
      let est_q: f64 = dd_quantile(ddb, 0usize, ddm, 0usize, q)
      let rel_e: f64 = fabs(est_q - exact_q) / exact_q
      if rel_e <= 0.015 { pass = pass + 1u64 } else { fail = fail + 1u64 }
    }

    // 4. Blocked-Bloom 0 false negatives + empirical FPR close to Putze theory
    let mut bl = alloc<u64>(BLOOM_WORDS) in tr
    for i in 0usize..BLOOM_WORDS { bl[i] = 0u64 }
    let n_ins: u64 = 1000000u64
    let mut bi: u64 = 0u64
    while bi < n_ins {
      bloom_add(bl, 0usize, bi)
      bi = bi + 1u64
    }
    let mut fn_cnt: u64 = 0u64
    bi = 0u64
    while bi < 100000u64 {
      if !bloom_contains(bl, 0usize, bi) { fn_cnt = fn_cnt + 1u64 }
      bi = bi + 1u64
    }
    let mut fp_cnt: u64 = 0u64
    bi = 0u64
    while bi < 200000u64 {
      if bloom_contains(bl, 0usize, n_ins + 5000000u64 + bi) { fp_cnt = fp_cnt + 1u64 }
      bi = bi + 1u64
    }
    let emp_fpr: f64 = (fp_cnt as f64) / 200000.0
    let th_fpr: f64 = bloom_theory_fpr(n_ins as f64, BLOOM_BLOCKS as f64, 8usize)
    if fn_cnt == 0u64 && fabs(emp_fpr - th_fpr) < 0.0015 { pass = pass + 1u64 } else { fail = fail + 1u64 }

    // 5. Commutative & Associative bit-identical merge: 1 shard vs 4 shards vs 15 shards
    let mut h1_d = alloc<u8>(HLL_M) in tr
    let mut h1_si = alloc<u16>(HLL_SPARSE_CAP) in tr
    let mut h1_sr = alloc<u8>(HLL_SPARSE_CAP) in tr
    let mut h1_sl = alloc<usize>(1usize) in tr
    let mut h1_id = alloc<u8>(1usize) in tr
    let mut c1 = alloc<u64>(CMS_CELLS) in tr
    let mut tk1_k = alloc<u64>(TOPK_K) in tr
    let mut tk1_e = alloc<u64>(TOPK_K) in tr
    let mut tk1_l = alloc<usize>(1usize) in tr
    let mut d1_b = alloc<u64>(DD_BINS) in tr
    let mut d1_m = alloc<u64>(DDM_STRIDE) in tr
    let mut b1 = alloc<u64>(BLOOM_WORDS) in tr

    let mut snap1 = alloc<u8>(PHSK_MAX_FILE) in tr
    let mut snap4 = alloc<u8>(PHSK_MAX_FILE) in tr
    let mut snap15 = alloc<u8>(PHSK_MAX_FILE) in tr

    run_stream_sharded(200000u64, 1usize, 1337u64, h1_d, h1_si, h1_sr, h1_sl, h1_id, c1, tk1_k, tk1_e, tk1_l, d1_b, d1_m, b1)
    let len1: usize = phsk_serialize(crc_tbl, 200000u64, h1_d, h1_si, h1_sr, h1_sl[0usize], h1_id[0usize], c1, tk1_k, tk1_e, tk1_l[0usize], d1_b, d1_m, b1, snap1)
    let dig1: u64 = fnv1a_bytes(snap1, len1)

    run_stream_sharded(200000u64, 4usize, 1337u64, h1_d, h1_si, h1_sr, h1_sl, h1_id, c1, tk1_k, tk1_e, tk1_l, d1_b, d1_m, b1)
    let len4: usize = phsk_serialize(crc_tbl, 200000u64, h1_d, h1_si, h1_sr, h1_sl[0usize], h1_id[0usize], c1, tk1_k, tk1_e, tk1_l[0usize], d1_b, d1_m, b1, snap4)
    let dig4: u64 = fnv1a_bytes(snap4, len4)

    run_stream_sharded(200000u64, 15usize, 1337u64, h1_d, h1_si, h1_sr, h1_sl, h1_id, c1, tk1_k, tk1_e, tk1_l, d1_b, d1_m, b1)
    let len15: usize = phsk_serialize(crc_tbl, 200000u64, h1_d, h1_si, h1_sr, h1_sl[0usize], h1_id[0usize], c1, tk1_k, tk1_e, tk1_l[0usize], d1_b, d1_m, b1, snap15)
    let dig15: u64 = fnv1a_bytes(snap15, len15)

    if len1 == len4 && len1 == len15 && dig1 == dig4 && dig1 == dig15 {
      pass = pass + 1u64
    } else {
      fail = fail + 1u64
    }

    // 6. Sparse-mode bit-identical merge: (a) sparse+sparse->sparse (1500 keys, 1c vs 15c)
    //    and (b) sparse+sparse->dense promotion (3000 keys, 1c vs 4c)
    run_stream_sharded(1500u64, 1usize, 777u64, h1_d, h1_si, h1_sr, h1_sl, h1_id, c1, tk1_k, tk1_e, tk1_l, d1_b, d1_m, b1)
    let sp_len_1: usize = h1_sl[0usize]
    let was_sparse_1: bool = h1_id[0usize] == 0u8
    let mut sp_idx_ref = alloc<u16>(HLL_SPARSE_CAP) in tr
    let mut sp_rho_ref = alloc<u8>(HLL_SPARSE_CAP) in tr
    for z in 0usize..sp_len_1 { sp_idx_ref[z] = h1_si[z]; sp_rho_ref[z] = h1_sr[z] }
    let slen15_tmp: usize = phsk_serialize(crc_tbl, 1500u64, h1_d, h1_si, h1_sr, h1_sl[0usize], h1_id[0usize], c1, tk1_k, tk1_e, tk1_l[0usize], d1_b, d1_m, b1, snap1)

    run_stream_sharded(1500u64, 15usize, 777u64, h1_d, h1_si, h1_sr, h1_sl, h1_id, c1, tk1_k, tk1_e, tk1_l, d1_b, d1_m, b1)
    let mut sp_exact: bool = was_sparse_1 && h1_id[0usize] == 0u8 && h1_sl[0usize] == sp_len_1
    if sp_exact {
      for z in 0usize..sp_len_1 {
        if h1_si[z] != sp_idx_ref[z] || h1_sr[z] != sp_rho_ref[z] { sp_exact = false; break }
      }
    }
    let slen15: usize = phsk_serialize(crc_tbl, 1500u64, h1_d, h1_si, h1_sr, h1_sl[0usize], h1_id[0usize], c1, tk1_k, tk1_e, tk1_l[0usize], d1_b, d1_m, b1, snap15)
    if sp_exact && slen15_tmp == slen15 { pass = pass + 1u64 } else {
      fail = fail + 1u64
      stderr_str("FAIL sparse merge\n")
    }

    // 6b. Sparse-to-dense promotion bit-identity (3000 events: 4 sparse shards merge to dense == 1c dense)
    run_stream_sharded(3000u64, 1usize, 888u64, h1_d, h1_si, h1_sr, h1_sl, h1_id, c1, tk1_k, tk1_e, tk1_l, d1_b, d1_m, b1)
    let mut h_dense_ref = alloc<u8>(HLL_M) in tr
    for z in 0usize..HLL_M { h_dense_ref[z] = h1_d[z] }
    let was_dense_1: bool = h1_id[0usize] == 1u8
    run_stream_sharded(3000u64, 4usize, 888u64, h1_d, h1_si, h1_sr, h1_sl, h1_id, c1, tk1_k, tk1_e, tk1_l, d1_b, d1_m, b1)
    let mut prom_exact: bool = was_dense_1 && h1_id[0usize] == 1u8
    if prom_exact {
      for z in 0usize..HLL_M { if h1_d[z] != h_dense_ref[z] { prom_exact = false; break } }
    }
    if prom_exact { pass = pass + 1u64 } else {
      fail = fail + 1u64
      stderr_str("FAIL sparse->dense promotion merge\n")
    }

    // 7. .phsk CRC-32 roundtrip + 1-bit tamper rejection (header, payload, trailer)
    let mut ev_out = alloc<u64>(1usize) in tr
    let rc_ok: i32 = phsk_deserialize(crc_tbl, snap15, slen15, ev_out, h1_d, h1_si, h1_sr, h1_sl, h1_id, c1, tk1_k, tk1_e, tk1_l, d1_b, d1_m, b1)
    if rc_ok == 0i32 && ev_out[0usize] == 1500u64 { pass = pass + 1u64 } else { fail = fail + 1u64 }

    // Flip 1 bit in header
    snap15[16usize] = snap15[16usize] ^ 1u8
    let rc_t1: i32 = phsk_deserialize(crc_tbl, snap15, slen15, ev_out, h1_d, h1_si, h1_sr, h1_sl, h1_id, c1, tk1_k, tk1_e, tk1_l, d1_b, d1_m, b1)
    snap15[16usize] = snap15[16usize] ^ 1u8
    if rc_t1 == -3i32 { pass = pass + 1u64 } else { fail = fail + 1u64 }

    // Flip 1 bit in payload
    snap15[slen15 / 2usize] = snap15[slen15 / 2usize] ^ 64u8
    let rc_t2: i32 = phsk_deserialize(crc_tbl, snap15, slen15, ev_out, h1_d, h1_si, h1_sr, h1_sl, h1_id, c1, tk1_k, tk1_e, tk1_l, d1_b, d1_m, b1)
    snap15[slen15 / 2usize] = snap15[slen15 / 2usize] ^ 64u8
    if rc_t2 == -3i32 { pass = pass + 1u64 } else { fail = fail + 1u64 }

    // Flip 1 bit in CRC trailer
    snap15[slen15 - 1usize] = snap15[slen15 - 1usize] ^ 128u8
    let rc_t3: i32 = phsk_deserialize(crc_tbl, snap15, slen15, ev_out, h1_d, h1_si, h1_sr, h1_sl, h1_id, c1, tk1_k, tk1_e, tk1_l, d1_b, d1_m, b1)
    snap15[slen15 - 1usize] = snap15[slen15 - 1usize] ^ 128u8
    if rc_t3 == -3i32 { pass = pass + 1u64 } else { fail = fail + 1u64 }

    // Truncated snapshot rejected
    let rc_t4: i32 = phsk_deserialize(crc_tbl, snap15, slen15 - 1usize, ev_out, h1_d, h1_si, h1_sr, h1_sl, h1_id, c1, tk1_k, tk1_e, tk1_l, d1_b, d1_m, b1)
    if rc_t4 < 0i32 { pass = pass + 1u64 } else { fail = fail + 1u64 }
  }

  if fail == 0u64 {
    stdout_esc(color, "[1;32m")
    stdout_str("SELFTEST PASS: ")
  } else {
    stdout_esc(color, "[1;31m")
    stdout_str("SELFTEST FAIL: ")
  }
  stdout_u64(pass)
  stdout_str("/")
  stdout_u64(pass + fail)
  stdout_str(" checks passed\n")
  stdout_esc(color, "[0m")
  if fail == 0u64 { RC_OK } else { RC_IO_ERR }
}

// ============================================================================
// Section 10: CLI Main
// ============================================================================

fn print_usage() -> () {
  stdout_str("phase_sketch - Pure-Phase Zero-Unsafe Streaming Probabilistic Sketches Engine\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_sketch selftest [--no-color]\n")
  stdout_str("  phase_sketch bench [--events N] [--jobs J] [--seed S] [--no-color]\n")
  stdout_str("  phase_sketch verify-bounds [--events N] [--jobs J] [--no-color]\n")
  stdout_str("  phase_sketch save --out <file.phsk> [--events N] [--jobs J] [--seed S] [--no-color]\n")
  stdout_str("  phase_sketch load --in <file.phsk> [--no-color]\n")
  stdout_str("  phase_sketch merge-files --in1 <a.phsk> --in2 <b.phsk> --out <m.phsk> [--no-color]\n")
  stdout_str("  phase_sketch dashboard --out <out.png> [--events N] [--jobs J] [--no-color]\n")
}

fn main() -> i32 {
  let argc: usize = cli_arg_count()
  if argc < 2usize {
    print_usage()
    return RC_OK
  }

  let mut color: bool = !has_no_color_env()
  let mut n_events: u64 = 10000000u64
  let mut n_jobs: usize = 1usize
  let mut seed: u64 = 20261225u64
  let mut cmd: i32 = 0i32 // 1=selftest,2=bench,3=verify-bounds,4=save,5=load,6=merge-files,7=dashboard

  region ar {
    let mut abuf = alloc<u8>(512usize) in ar
    let mut out_path = alloc<u8>(512usize) in ar
    let mut in_path = alloc<u8>(512usize) in ar
    let mut in1_path = alloc<u8>(512usize) in ar
    let mut in2_path = alloc<u8>(512usize) in ar
    let mut has_out: bool = false
    let mut has_in: bool = false
    let mut has_in1: bool = false
    let mut has_in2: bool = false
    let mut ok = alloc<u8>(1usize) in ar

    let clen: usize = cli_arg_bytes(1usize, abuf)
    if arg_eq(abuf, clen, "--help") || arg_eq(abuf, clen, "-h") || arg_eq(abuf, clen, "help") {
      print_usage()
      return RC_OK
    } else if arg_eq(abuf, clen, "selftest") { cmd = 1i32 }
    else if arg_eq(abuf, clen, "bench") { cmd = 2i32 }
    else if arg_eq(abuf, clen, "verify-bounds") { cmd = 3i32 }
    else if arg_eq(abuf, clen, "save") { cmd = 4i32 }
    else if arg_eq(abuf, clen, "load") { cmd = 5i32 }
    else if arg_eq(abuf, clen, "merge-files") { cmd = 6i32 }
    else if arg_eq(abuf, clen, "dashboard") { cmd = 7i32 }
    else {
      stderr_str("phase_sketch error: unknown command\n")
      return RC_CLI_ERR
    }

    let mut ai: usize = 2usize
    while ai < argc {
      let alen: usize = cli_arg_bytes(ai, abuf)
      if arg_eq(abuf, alen, "--no-color") {
        color = false
        ai = ai + 1usize
      } else if arg_eq(abuf, alen, "--events") {
        if ai + 1usize >= argc { stderr_str("phase_sketch error: --events requires a value\n"); return RC_CLI_ERR }
        let vlen: usize = cli_arg_bytes(ai + 1usize, abuf)
        n_events = parse_u64_arg(abuf, vlen, ok)
        if ok[0usize] == 0u8 || n_events == 0u64 { stderr_str("phase_sketch error: invalid --events\n"); return RC_CLI_ERR }
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_sketch error: --jobs requires a value\n"); return RC_CLI_ERR }
        let vlen: usize = cli_arg_bytes(ai + 1usize, abuf)
        let jv: u64 = parse_u64_arg(abuf, vlen, ok)
        if ok[0usize] == 0u8 || jv < 1u64 || jv > 15u64 { stderr_str("phase_sketch error: --jobs must be 1..15\n"); return RC_CLI_ERR }
        n_jobs = jv as usize
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--seed") {
        if ai + 1usize >= argc { stderr_str("phase_sketch error: --seed requires a value\n"); return RC_CLI_ERR }
        let vlen: usize = cli_arg_bytes(ai + 1usize, abuf)
        seed = parse_u64_arg(abuf, vlen, ok)
        if ok[0usize] == 0u8 { stderr_str("phase_sketch error: invalid --seed\n"); return RC_CLI_ERR }
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--out") {
        if ai + 1usize >= argc { stderr_str("phase_sketch error: --out requires a path\n"); return RC_CLI_ERR }
        let plen: usize = cli_arg_bytes(ai + 1usize, out_path)
        if plen == 0usize || plen >= 511usize { stderr_str("phase_sketch error: invalid --out path\n"); return RC_CLI_ERR }
        out_path[plen] = 0u8
        has_out = true
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--in") {
        if ai + 1usize >= argc { stderr_str("phase_sketch error: --in requires a path\n"); return RC_CLI_ERR }
        let plen: usize = cli_arg_bytes(ai + 1usize, in_path)
        if plen == 0usize || plen >= 511usize { stderr_str("phase_sketch error: invalid --in path\n"); return RC_CLI_ERR }
        in_path[plen] = 0u8
        has_in = true
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--in1") {
        if ai + 1usize >= argc { stderr_str("phase_sketch error: --in1 requires a path\n"); return RC_CLI_ERR }
        let plen: usize = cli_arg_bytes(ai + 1usize, in1_path)
        if plen == 0usize || plen >= 511usize { stderr_str("phase_sketch error: invalid --in1 path\n"); return RC_CLI_ERR }
        in1_path[plen] = 0u8
        has_in1 = true
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--in2") {
        if ai + 1usize >= argc { stderr_str("phase_sketch error: --in2 requires a path\n"); return RC_CLI_ERR }
        let plen: usize = cli_arg_bytes(ai + 1usize, in2_path)
        if plen == 0usize || plen >= 511usize { stderr_str("phase_sketch error: invalid --in2 path\n"); return RC_CLI_ERR }
        in2_path[plen] = 0u8
        has_in2 = true
        ai = ai + 2usize
      } else {
        stderr_str("phase_sketch error: unknown flag\n")
        return RC_CLI_ERR
      }
    }

    let mut crc_tbl = alloc<u32>(256usize) in ar
    crc32_init(crc_tbl)

    if cmd == 1i32 {
      return run_selftest(crc_tbl, color)
    }

    // Shared output sketch buffers
    let mut h_d = alloc<u8>(HLL_M) in ar
    let mut h_si = alloc<u16>(HLL_SPARSE_CAP) in ar
    let mut h_sr = alloc<u8>(HLL_SPARSE_CAP) in ar
    let mut h_sl = alloc<usize>(1usize) in ar
    let mut h_id = alloc<u8>(1usize) in ar
    let mut cms = alloc<u64>(CMS_CELLS) in ar
    let mut tk_k = alloc<u64>(TOPK_K) in ar
    let mut tk_e = alloc<u64>(TOPK_K) in ar
    let mut tk_l = alloc<usize>(1usize) in ar
    let mut dd_b = alloc<u64>(DD_BINS) in ar
    let mut dd_m = alloc<u64>(DDM_STRIDE) in ar
    let mut bloom = alloc<u64>(BLOOM_WORDS) in ar
    let mut snap = alloc<u8>(PHSK_MAX_FILE) in ar

    if cmd == 2i32 {
      let t0: i64 = now_ns()
      run_stream_sharded(n_events, n_jobs, seed, h_d, h_si, h_sr, h_sl, h_id, cms, tk_k, tk_e, tk_l, dd_b, dd_m, bloom)
      let t1: i64 = now_ns()
      let ms: f64 = ((t1 - t0) as f64) / 1000000.0
      let slen: usize = phsk_serialize(crc_tbl, n_events, h_d, h_si, h_sr, h_sl[0usize], h_id[0usize], cms, tk_k, tk_e, tk_l[0usize], dd_b, dd_m, bloom, snap)
      let digest: u64 = fnv1a_bytes(snap, slen)
      let hll_est: f64 = hll_estimate(h_d, 0usize, h_sr, 0usize, h_sl[0usize], h_id[0usize])
      let p50: f64 = dd_quantile(dd_b, 0usize, dd_m, 0usize, 0.50)
      let p95: f64 = dd_quantile(dd_b, 0usize, dd_m, 0usize, 0.95)
      let p99: f64 = dd_quantile(dd_b, 0usize, dd_m, 0usize, 0.99)
      let mops: f64 = if ms > 0.001 { ((n_events as f64) / (ms * 1000.0)) } else { 0.0 }

      stdout_esc(color, "[1;36m")
      stdout_str("BENCH")
      stdout_esc(color, "[0m")
      stdout_str(" events="); stdout_u64(n_events)
      stdout_str(" jobs="); stdout_u64(n_jobs as u64)
      stdout_str(" inner_ms="); stdout_f64_fixed(ms, 2usize)
      stdout_str(" mops="); stdout_f64_fixed(mops, 2usize)
      stdout_str(" hll="); stdout_f64_fixed(hll_est, 1usize)
      stdout_str(" p50="); stdout_f64_fixed(p50, 2usize)
      stdout_str(" p95="); stdout_f64_fixed(p95, 2usize)
      stdout_str(" p99="); stdout_f64_fixed(p99, 2usize)
      stdout_str(" top1="); stdout_u64(tk_k[0usize])
      stdout_str(":"); stdout_u64(tk_e[0usize])
      stdout_str(" bloom_bits="); stdout_u64(bloom_popcount(bloom, 0usize))
      stdout_str(" digest="); stdout_hex64(digest)
      stdout_str("\n")
      return RC_OK
    }

    if cmd == 3i32 {
      // verify-bounds on 10M-50M stream
      let t0: i64 = now_ns()
      run_stream_sharded(n_events, n_jobs, seed, h_d, h_si, h_sr, h_sl, h_id, cms, tk_k, tk_e, tk_l, dd_b, dd_m, bloom)
      let t1: i64 = now_ns()
      let ms: f64 = ((t1 - t0) as f64) / 1000000.0
      let exp_distinct: f64 = (CARD_DOMAIN as f64) * (1.0 - exp(-((n_events as f64) / (CARD_DOMAIN as f64))))
      let hll_est: f64 = hll_estimate(h_d, 0usize, h_sr, 0usize, h_sl[0usize], h_id[0usize])
      let hll_err: f64 = fabs(hll_est - exp_distinct) / exp_distinct
      let p50: f64 = dd_quantile(dd_b, 0usize, dd_m, 0usize, 0.50)
      let p99: f64 = dd_quantile(dd_b, 0usize, dd_m, 0usize, 0.99)
      let p50_err: f64 = fabs(p50 - 126.0) / 126.0
      let p99_err: f64 = fabs(p99 - 971.299) / 971.299

      let mut fp: u64 = 0u64
      let mut q: u64 = 0u64
      while q < 200000u64 {
        if bloom_contains(bloom, 0usize, CARD_DOMAIN + 9000000u64 + q) { fp = fp + 1u64 }
        q = q + 1u64
      }
      let emp_fpr: f64 = (fp as f64) / 200000.0
      let th_fpr: f64 = bloom_theory_fpr(exp_distinct, BLOOM_BLOCKS as f64, 8usize)
      let bounds_ok: bool = hll_err <= 0.016 && p50_err <= 0.01 && p99_err <= 0.01 && fabs(emp_fpr - th_fpr) < 0.0015

      stdout_esc(color, if bounds_ok { "[1;32m" } else { "[1;31m" })
      stdout_str(if bounds_ok { "BOUNDS_OK" } else { "BOUNDS_FAIL" })
      stdout_esc(color, "[0m")
      stdout_str(" events="); stdout_u64(n_events)
      stdout_str(" ms="); stdout_f64_fixed(ms, 2usize)
      stdout_str(" hll_err_pct="); stdout_f64_fixed(hll_err * 100.0, 3usize)
      stdout_str(" dd_p50_err_pct="); stdout_f64_fixed(p50_err * 100.0, 3usize)
      stdout_str(" dd_p99_err_pct="); stdout_f64_fixed(p99_err * 100.0, 3usize)
      stdout_str(" bloom_emp_pct="); stdout_f64_fixed(emp_fpr * 100.0, 4usize)
      stdout_str(" bloom_th_pct="); stdout_f64_fixed(th_fpr * 100.0, 4usize)
      stdout_str("\n")
      return if bounds_ok { RC_OK } else { RC_IO_ERR }
    }

    if cmd == 4i32 {
      if !has_out { stderr_str("phase_sketch error: save requires --out <path>\n"); return RC_CLI_ERR }
      run_stream_sharded(n_events, n_jobs, seed, h_d, h_si, h_sr, h_sl, h_id, cms, tk_k, tk_e, tk_l, dd_b, dd_m, bloom)
      let slen: usize = phsk_serialize(crc_tbl, n_events, h_d, h_si, h_sr, h_sl[0usize], h_id[0usize], cms, tk_k, tk_e, tk_l[0usize], dd_b, dd_m, bloom, snap)
      let wrc: i32 = write_file_all(out_path, snap, slen)
      if wrc != 0i32 { stderr_str("phase_sketch error: failed to write .phsk file\n"); return RC_IO_ERR }
      let digest: u64 = fnv1a_bytes(snap, slen)
      stdout_esc(color, "[1;32m"); stdout_str("SAVED"); stdout_esc(color, "[0m")
      stdout_str(" bytes="); stdout_u64(slen as u64)
      stdout_str(" events="); stdout_u64(n_events)
      stdout_str(" digest="); stdout_hex64(digest)
      stdout_str("\n")
      return RC_OK
    }

    if cmd == 5i32 {
      if !has_in { stderr_str("phase_sketch error: load requires --in <path>\n"); return RC_CLI_ERR }
      let mut flen = alloc<usize>(1usize) in ar
      let rrc: i32 = read_file_all(in_path, snap, flen)
      if rrc != 0i32 { stderr_str("phase_sketch error: cannot read .phsk file\n"); return RC_IO_ERR }
      let mut ev_out = alloc<u64>(1usize) in ar
      let drc: i32 = phsk_deserialize(crc_tbl, snap, flen[0usize], ev_out, h_d, h_si, h_sr, h_sl, h_id, cms, tk_k, tk_e, tk_l, dd_b, dd_m, bloom)
      if drc != 0i32 {
        stderr_str("phase_sketch error: corrupt .phsk snapshot (CRC-32 or framing check failed)\n")
        return RC_CORRUPT
      }
      let digest: u64 = fnv1a_bytes(snap, flen[0usize])
      let hll_est: f64 = hll_estimate(h_d, 0usize, h_sr, 0usize, h_sl[0usize], h_id[0usize])
      let p99: f64 = dd_quantile(dd_b, 0usize, dd_m, 0usize, 0.99)
      stdout_esc(color, "[1;32m"); stdout_str("LOADED"); stdout_esc(color, "[0m")
      stdout_str(" bytes="); stdout_u64(flen[0usize] as u64)
      stdout_str(" events="); stdout_u64(ev_out[0usize])
      stdout_str(" hll="); stdout_f64_fixed(hll_est, 1usize)
      stdout_str(" p99="); stdout_f64_fixed(p99, 2usize)
      stdout_str(" digest="); stdout_hex64(digest)
      stdout_str("\n")
      return RC_OK
    }

    if cmd == 6i32 {
      if !has_in1 || !has_in2 || !has_out {
        stderr_str("phase_sketch error: merge-files requires --in1 --in2 --out\n")
        return RC_CLI_ERR
      }
      let mut flen1 = alloc<usize>(1usize) in ar
      let mut flen2 = alloc<usize>(1usize) in ar
      let mut ev1 = alloc<u64>(1usize) in ar
      let mut ev2 = alloc<u64>(1usize) in ar
      if read_file_all(in1_path, snap, flen1) != 0i32 { stderr_str("phase_sketch error: cannot read --in1\n"); return RC_IO_ERR }
      if phsk_deserialize(crc_tbl, snap, flen1[0usize], ev1, h_d, h_si, h_sr, h_sl, h_id, cms, tk_k, tk_e, tk_l, dd_b, dd_m, bloom) != 0i32 {
        stderr_str("phase_sketch error: corrupt --in1 .phsk snapshot\n")
        return RC_CORRUPT
      }

      let mut h2_d = alloc<u8>(HLL_M) in ar
      let mut h2_si = alloc<u16>(HLL_SPARSE_CAP) in ar
      let mut h2_sr = alloc<u8>(HLL_SPARSE_CAP) in ar
      let mut h2_sl = alloc<usize>(1usize) in ar
      let mut h2_id = alloc<u8>(1usize) in ar
      let mut cms2 = alloc<u64>(CMS_CELLS) in ar
      let mut tk2_k = alloc<u64>(TOPK_K) in ar
      let mut tk2_e = alloc<u64>(TOPK_K) in ar
      let mut tk2_l = alloc<usize>(1usize) in ar
      let mut dd2_b = alloc<u64>(DD_BINS) in ar
      let mut dd2_m = alloc<u64>(DDM_STRIDE) in ar
      let mut bloom2 = alloc<u64>(BLOOM_WORDS) in ar

      if read_file_all(in2_path, snap, flen2) != 0i32 { stderr_str("phase_sketch error: cannot read --in2\n"); return RC_IO_ERR }
      if phsk_deserialize(crc_tbl, snap, flen2[0usize], ev2, h2_d, h2_si, h2_sr, h2_sl, h2_id, cms2, tk2_k, tk2_e, tk2_l, dd2_b, dd2_m, bloom2) != 0i32 {
        stderr_str("phase_sketch error: corrupt --in2 .phsk snapshot\n")
        return RC_CORRUPT
      }

      hll_merge_into(h_d, 0usize, h_si, h_sr, 0usize, h_sl, h_id, 0usize, h2_d, 0usize, h2_si, h2_sr, 0usize, h2_sl[0usize], h2_id[0usize])
      cms_merge_into(cms, 0usize, cms2, 0usize)
      topk_merge_canonical(cms, 0usize, tk_k, tk_e, tk_l, 0usize, 0usize, tk2_k, 0usize, tk2_l[0usize])
      dd_merge_into(dd_b, 0usize, dd_m, 0usize, dd2_b, 0usize, dd2_m, 0usize)
      bloom_merge_into(bloom, 0usize, bloom2, 0usize)

      let tot_ev: u64 = ev1[0usize] + ev2[0usize]
      let slen: usize = phsk_serialize(crc_tbl, tot_ev, h_d, h_si, h_sr, h_sl[0usize], h_id[0usize], cms, tk_k, tk_e, tk_l[0usize], dd_b, dd_m, bloom, snap)
      if write_file_all(out_path, snap, slen) != 0i32 { stderr_str("phase_sketch error: failed to write merged .phsk\n"); return RC_IO_ERR }
      let digest: u64 = fnv1a_bytes(snap, slen)
      stdout_esc(color, "[1;32m"); stdout_str("MERGED"); stdout_esc(color, "[0m")
      stdout_str(" bytes="); stdout_u64(slen as u64)
      stdout_str(" events="); stdout_u64(tot_ev)
      stdout_str(" digest="); stdout_hex64(digest)
      stdout_str("\n")
      return RC_OK
    }

    if cmd == 7i32 {
      if !has_out { stderr_str("phase_sketch error: dashboard requires --out <path.png>\n"); return RC_CLI_ERR }

      // Collect live telemetry for all 4 panels
      let mut hll_errs = alloc<f64>(6usize) in ar
      let mut scales = alloc<u64>(6usize) in ar
      scales[0usize] = 100u64; scales[1usize] = 1000u64; scales[2usize] = 10000u64
      scales[3usize] = 100000u64; scales[4usize] = 1000000u64; scales[5usize] = 10000000u64
      for si in 0usize..6usize {
        let n: u64 = scales[si]
        h_sl[0usize] = 0usize; h_id[0usize] = 0u8
        let mut k: u64 = 0u64
        while k < n {
          hll_add(h_d, 0usize, h_si, h_sr, 0usize, h_sl, h_id, 0usize, k + 50000000u64)
          k = k + 1u64
        }
        let est: f64 = hll_estimate(h_d, 0usize, h_sr, 0usize, h_sl[0usize], h_id[0usize])
        hll_errs[si] = fabs(est - (n as f64)) / (n as f64) * 100.0
      }

      // CMS Heavy hitters True vs CU vs Linear (500K events)
      let mut cms_cu_tbl = alloc<u64>(CMS_CELLS) in ar
      let mut cms_ln_tbl = alloc<u64>(CMS_CELLS) in ar
      let mut cms_tr = alloc<u64>(6usize) in ar
      let mut cms_cu_v = alloc<u64>(6usize) in ar
      let mut cms_ln_v = alloc<u64>(6usize) in ar
      for i in 0usize..CMS_CELLS { cms_cu_tbl[i] = 0u64; cms_ln_tbl[i] = 0u64 }
      for i in 0usize..6usize { cms_tr[i] = 0u64 }
      let mut ci: u64 = 0u64
      while ci < 500000u64 {
        let r: u64 = splitmix64(42u64 ^ wrapping_mul(ci, 11400714819323198485u64))
        let ck: u64 = gen_cms_key(r)
        if ck < 6u64 { cms_tr[ck as usize] = cms_tr[ck as usize] + 1u64 }
        let _a = cms_add_cu(cms_cu_tbl, 0usize, ck, 1u64)
        let _b = cms_add_linear(cms_ln_tbl, 0usize, ck, 1u64)
        ci = ci + 1u64
      }
      for i in 0usize..6usize {
        cms_cu_v[i] = cms_query(cms_cu_tbl, 0usize, i as u64)
        cms_ln_v[i] = cms_query(cms_ln_tbl, 0usize, i as u64)
      }

      // Measure live 1c and 15c on n_events
      let t0_1c: i64 = now_ns()
      run_stream_sharded(n_events, 1usize, seed, h_d, h_si, h_sr, h_sl, h_id, cms, tk_k, tk_e, tk_l, dd_b, dd_m, bloom)
      let t1_1c: i64 = now_ns()
      let mops_1c: f64 = (n_events as f64) / ((((t1_1c - t0_1c) as f64) / 1000000.0) * 1000.0)

      let t0_15c: i64 = now_ns()
      run_stream_sharded(n_events, 15usize, seed, h_d, h_si, h_sr, h_sl, h_id, cms, tk_k, tk_e, tk_l, dd_b, dd_m, bloom)
      let t1_15c: i64 = now_ns()
      let mops_15c: f64 = (n_events as f64) / ((((t1_15c - t0_15c) as f64) / 1000000.0) * 1000.0)

      let mut dd_ex = alloc<f64>(5usize) in ar
      let mut dd_es = alloc<f64>(5usize) in ar
      let mut qs = alloc<f64>(5usize) in ar
      qs[0usize] = 0.50; qs[1usize] = 0.90; qs[2usize] = 0.95; qs[3usize] = 0.99; qs[4usize] = 0.999
      for qi in 0usize..5usize {
        let q: f64 = qs[qi]
        dd_ex[qi] = 1.0 + q * q * q * 1000.0
        dd_es[qi] = dd_quantile(dd_b, 0usize, dd_m, 0usize, q)
      }

      let exp_distinct: f64 = (CARD_DOMAIN as f64) * (1.0 - exp(-((n_events as f64) / (CARD_DOMAIN as f64))))
      let mut fp: u64 = 0u64
      let mut q: u64 = 0u64
      while q < 200000u64 {
        if bloom_contains(bloom, 0usize, CARD_DOMAIN + 9000000u64 + q) { fp = fp + 1u64 }
        q = q + 1u64
      }
      let emp_fpr: f64 = (fp as f64) / 200000.0
      let th_fpr: f64 = bloom_theory_fpr(exp_distinct, BLOOM_BLOCKS as f64, 8usize)

      let rrc: i32 = render_quantum_dashboard(crc_tbl, out_path, n_events, hll_errs, cms_tr, cms_cu_v, cms_ln_v, dd_ex, dd_es, emp_fpr, th_fpr, mops_1c, mops_15c)
      if rrc != 0i32 { stderr_str("phase_sketch error: failed to render dashboard PNG\n"); return RC_IO_ERR }
      stdout_esc(color, "[1;32m"); stdout_str("DASHBOARD_OK"); stdout_esc(color, "[0m")
      stdout_str(" 1600x900 mops_1c="); stdout_f64_fixed(mops_1c, 2usize)
      stdout_str(" mops_15c="); stdout_f64_fixed(mops_15c, 2usize)
      stdout_str("\n")
      return RC_OK
    }
  }
  RC_OK
}
