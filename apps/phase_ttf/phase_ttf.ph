// phase_ttf.ph
// Pure-Phase Zero-Unsafe TrueType/OpenType (TTF) Font Engine:
//   - Strict SFNT parser: head, hhea, maxp, hmtx, cmap (format 4 & 12),
//     loca (short/long), glyf (simple + compound glyphs), kern (format 0)
//   - Strict bounds, table checksum, and compound recursion depth validation
//   - Adaptive quadratic Bezier contour flattener (de Casteljau flatness tolerance)
//   - 16x supersampled analytical signed-area coverage AA glyph rasterizer
//   - Exact Euclidean Signed Distance Field (SDF) generator
//   - Shelf-packing glyph atlas builder + subpixel kerning layout engine
//   - 1600x900 RGBA8 DEFLATE Phase Quantum Typography Atlas PNG (`render-png`)
//   - Matched-core parallel glyph-atlas + SDF benchmark (`bench`, `#tile(64) par for`)
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime +
// macOS libSystem POSIX syscalls and GCD dispatch_apply_f for `par for`.

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// 1. Constants, Error Codes & Core Helpers
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_MAGIC: i32 = -2i32
const ERR_TRUNCATED: i32 = -3i32
const ERR_BAD_CHECKSUM: i32 = -4i32
const ERR_MISSING_TABLE: i32 = -5i32
const ERR_BAD_HEAD: i32 = -6i32
const ERR_BAD_CMAP: i32 = -7i32
const ERR_BAD_LOCA: i32 = -8i32
const ERR_BAD_GLYF: i32 = -9i32
const ERR_COMPOUND_DEPTH: i32 = -10i32
const ERR_CAPACITY: i32 = -11i32

const MAX_FONT_BYTES: usize = 8388608usize
const MAX_COMPOUND_DEPTH: i32 = 8i32
const MAX_OUTLINE_PTS: usize = 4096usize
const MAX_OUTLINE_CONTOURS: usize = 256usize
const MAX_FLAT_SEGS: usize = 8192usize
const MAX_GLYPH_DIM: usize = 256usize
const SUBPIXEL_Y: usize = 16usize
const SDF_SPREAD: f64 = 6.0f64

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn abs_f64(x: f64) -> f64 {
  if x < 0.0f64 { return 0.0f64 - x }
  x
}

fn min_f64(a: f64, b: f64) -> f64 {
  if a < b { return a }
  b
}

fn max_f64(a: f64, b: f64) -> f64 {
  if a > b { return a }
  b
}

fn clamp_f64(x: f64, lo: f64, hi: f64) -> f64 {
  if x < lo { return lo }
  if x > hi { return hi }
  x
}

fn floor_i32(x: f64) -> i32 {
  let t: i32 = x as i32
  if (t as f64) > x { return t - 1i32 }
  t
}

fn ceil_i32(x: f64) -> i32 {
  let t: i32 = x as i32
  if (t as f64) < x { return t + 1i32 }
  t
}

fn round_i32(x: f64) -> i32 {
  if x >= 0.0f64 { return floor_i32(x + 0.5f64) }
  0i32 - floor_i32(0.5f64 - x)
}

fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  let mut s: u64 = 0u64
  while s < 64u64 {
    h = h ^ ((v >> s) & 255u64)
    h = wrapping_mul(h, FNV_PRIME)
    s = s + 8u64
  }
  h
}

fn fnv1a_bytes(h_in: u64, buf: &[u8], n: usize) -> u64
  requires buf.len() >= n
{
  let mut h: u64 = h_in
  for i in 0usize..n {
    h = h ^ (buf[i] as u64)
    h = wrapping_mul(h, FNV_PRIME)
  }
  h
}

// ============================================================================
// 2. Formatting, ANSI (NO_COLOR), Big-Endian Readers & POSIX File I/O
// ============================================================================

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn cstr_len(s: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < s.len() && s[i] != 0u8 { i = i + 1usize }
  i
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

fn stdout_u64(v_in: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let mut v: u64 = v_in
    let mut n: usize = 0usize
    if v == 0u64 {
      b[0usize] = 48u8
      n = 1usize
    } else {
      let mut tmp = alloc<u8>(24usize) in r
      let mut k: usize = 0usize
      while v > 0u64 {
        tmp[k] = (48u64 + (v % 10u64)) as u8
        v = v / 10u64
        k = k + 1usize
      }
      for i in 0usize..k { b[i] = tmp[k - 1usize - i] }
      n = k
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_i64(v: i64) -> () {
  if v < 0i64 {
    stdout_str("-")
    stdout_u64((0i64 - v) as u64)
  } else {
    stdout_u64(v as u64)
  }
}

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    let hex: str = "0123456789abcdef"
    for i in 0usize..16usize {
      let sh: u64 = ((15usize - i) * 4usize) as u64
      let nib: usize = ((v >> sh) & 15u64) as usize
      b[i] = str_byte(hex, nib)
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_f64_2(x_in: f64) -> () {
  let mut x: f64 = x_in
  if x < 0.0f64 {
    stdout_str("-")
    x = 0.0f64 - x
  }
  let scaled: u64 = (x * 100.0f64 + 0.5f64) as u64
  let ip: u64 = scaled / 100u64
  let fp: u64 = scaled % 100u64
  stdout_u64(ip)
  stdout_str(".")
  if fp < 10u64 { stdout_str("0") }
  stdout_u64(fp)
}

fn err_name(code: i32) -> str {
  if code == ERR_IO { return "ERR_IO" }
  if code == ERR_BAD_MAGIC { return "ERR_BAD_MAGIC" }
  if code == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if code == ERR_BAD_CHECKSUM { return "ERR_BAD_CHECKSUM" }
  if code == ERR_MISSING_TABLE { return "ERR_MISSING_TABLE" }
  if code == ERR_BAD_HEAD { return "ERR_BAD_HEAD" }
  if code == ERR_BAD_CMAP { return "ERR_BAD_CMAP" }
  if code == ERR_BAD_LOCA { return "ERR_BAD_LOCA" }
  if code == ERR_BAD_GLYF { return "ERR_BAD_GLYF" }
  if code == ERR_COMPOUND_DEPTH { return "ERR_COMPOUND_DEPTH" }
  if code == ERR_CAPACITY { return "ERR_CAPACITY" }
  "ERR_UNKNOWN"
}

fn read_u16_be(b: &[u8], off: usize) -> u32 {
  ((b[off] as u32) << 8u32) | (b[off + 1usize] as u32)
}

fn read_i16_be(b: &[u8], off: usize) -> i32 {
  let v: u32 = read_u16_be(b, off)
  if v >= 32768u32 { return (v as i32) - 65536i32 }
  v as i32
}

fn read_u32_be(b: &[u8], off: usize) -> u32 {
  ((b[off] as u32) << 24u32) | ((b[off + 1usize] as u32) << 16u32) | ((b[off + 2usize] as u32) << 8u32) | (b[off + 3usize] as u32)
}

fn write_u16_be(b: &mut [u8], off: usize, v: u32) -> () {
  b[off] = ((v >> 8u32) & 255u32) as u8
  b[off + 1usize] = (v & 255u32) as u8
}

fn write_u32_be(b: &mut [u8], off: usize, v: u32) -> () {
  b[off] = ((v >> 24u32) & 255u32) as u8
  b[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  b[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  b[off + 3usize] = (v & 255u32) as u8
}

fn read_file_all(path_z: &[u8], out: &mut [u8], max_len: usize) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_ttf: invalid input path\n"); return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz <= 0i64 || (sz as usize) > max_len || (sz as usize) > out.len() {
    let _c: i32 = close_fd(fd)
    return -1i64
  }
  let _r0: i64 = lseek_fd(fd, 0i64, seek_set())
  let mut got: usize = 0usize
  let target: usize = sz as usize
  while got < target {
    let chunk: usize = target - got
    let rd: i64 = read_fd_range(fd, &mut out[got..target], chunk)
    if rd <= 0i64 {
      let _c: i32 = close_fd(fd)
      return -1i64
    }
    got = got + (rd as usize)
  }
  let _c: i32 = close_fd(fd)
  target as i64
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i32 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || len > data.len() { stderr_str("phase_ttf: invalid output path\n"); return ERR_IO }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut off: usize = 0usize
  while off < len {
    let w: i64 = write_fd_range(fd, &data[off..len], len - off)
    if w <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    off = off + (w as usize)
  }
  let _c: i32 = close_fd(fd)
  OK
}

fn bytes_eq_str(b: &[u8], n: usize, s: str) -> bool {
  if n != s.len() { return false }
  for i in 0usize..n {
    if b[i] != str_byte(s, i) { return false }
  }
  true
}

fn parse_usize_bytes(b: &[u8], n: usize) -> i64 {
  if n == 0usize || n > 12usize { return -1i64 }
  let mut v: i64 = 0i64
  for i in 0usize..n {
    let c: u8 = b[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    v = v * 10i64 + ((c - 48u8) as i64)
  }
  v
}

// ============================================================================
// 3. Strict SFNT / TrueType Binary Table Parser
// ============================================================================
// FontMeta layout (meta: [i64; 32]):
//   0: num_tables
//   1: head_off,  2: head_len
//   3: hhea_off,  4: hhea_len
//   5: maxp_off,  6: maxp_len
//   7: hmtx_off,  8: hmtx_len
//   9: cmap_off, 10: cmap_len
//  11: loca_off, 12: loca_len
//  13: glyf_off, 14: glyf_len
//  15: kern_off, 16: kern_len (0 if absent)
//  17: units_per_em
//  18: index_to_loc_fmt (0=short, 1=long)
//  19: num_glyphs
//  20: num_hmetrics
//  21: ascent
//  22: descent
//  23: line_gap
//  24: cmap_sub_off (file offset to chosen cmap subtable)
//  25: cmap_sub_fmt (4 or 12)
//  26: kern_sub_off (file offset to format 0 kern pair table, or 0)
//  27: kern_num_pairs
//  28: xmin, 29: ymin, 30: xmax, 31: ymax

const TAG_HEAD: u32 = 1751474532u32 // 'head'
const TAG_HHEA: u32 = 1751672161u32 // 'hhea'
const TAG_MAXP: u32 = 1835104368u32 // 'maxp'
const TAG_HMTX: u32 = 1752003704u32 // 'hmtx'
const TAG_CMAP: u32 = 1668112752u32 // 'cmap'
const TAG_LOCA: u32 = 1819239265u32 // 'loca'
const TAG_GLYF: u32 = 1735162214u32 // 'glyf'
const TAG_KERN: u32 = 1801810542u32 // 'kern'

fn sfnt_table_checksum(data: &[u8], off: usize, len: usize, is_head: bool) -> u32 {
  let mut sum: u32 = 0u32
  let mut pos: usize = 0usize
  while pos + 4usize <= len {
    let w: u32 = read_u32_be(data, off + pos)
    if is_head && pos == 8usize {
      // skip checkSumAdjustment field
    } else {
      sum = wrapping_add_u32(sum, w)
    }
    pos = pos + 4usize
  }
  if pos < len {
    let mut tail: u32 = 0u32
    let rem: usize = len - pos
    if rem >= 1usize { tail = tail | ((data[off + pos] as u32) << 24u32) }
    if rem >= 2usize { tail = tail | ((data[off + pos + 1usize] as u32) << 16u32) }
    if rem >= 3usize { tail = tail | ((data[off + pos + 2usize] as u32) << 8u32) }
    sum = wrapping_add_u32(sum, tail)
  }
  sum
}

fn wrapping_add_u32(a: u32, b: u32) -> u32 {
  let s: u64 = (a as u64) + (b as u64)
  (s & 4294967295u64) as u32
}

fn parse_sfnt(data: &[u8], file_len: usize, meta: &mut [i64]) -> i32
  requires meta.len() >= 32usize
{
  for i in 0usize..32usize { meta[i] = 0i64 }
  if file_len < 12usize { return ERR_TRUNCATED }

  let sfnt_ver: u32 = read_u32_be(data, 0usize)
  if sfnt_ver != 65536u32 && sfnt_ver != 1953658213u32 {
    return ERR_BAD_MAGIC
  }

  let num_tables: usize = read_u16_be(data, 4usize) as usize
  if num_tables == 0usize || num_tables > 128usize { return ERR_BAD_MAGIC }
  if 12usize + num_tables * 16usize > file_len { return ERR_TRUNCATED }
  meta[0usize] = num_tables as i64

  for i in 0usize..num_tables {
    let rec: usize = 12usize + i * 16usize
    let tag: u32 = read_u32_be(data, rec)
    let csum: u32 = read_u32_be(data, rec + 4usize)
    let toff: usize = read_u32_be(data, rec + 8usize) as usize
    let tlen: usize = read_u32_be(data, rec + 12usize) as usize
    if tlen == 0usize || toff > file_len || tlen > file_len - toff {
      return ERR_TRUNCATED
    }
    let is_head: bool = tag == TAG_HEAD
    let calc: u32 = sfnt_table_checksum(data, toff, tlen, is_head)
    if calc != csum { return ERR_BAD_CHECKSUM }

    if tag == TAG_HEAD { meta[1usize] = toff as i64; meta[2usize] = tlen as i64 }
    if tag == TAG_HHEA { meta[3usize] = toff as i64; meta[4usize] = tlen as i64 }
    if tag == TAG_MAXP { meta[5usize] = toff as i64; meta[6usize] = tlen as i64 }
    if tag == TAG_HMTX { meta[7usize] = toff as i64; meta[8usize] = tlen as i64 }
    if tag == TAG_CMAP { meta[9usize] = toff as i64; meta[10usize] = tlen as i64 }
    if tag == TAG_LOCA { meta[11usize] = toff as i64; meta[12usize] = tlen as i64 }
    if tag == TAG_GLYF { meta[13usize] = toff as i64; meta[14usize] = tlen as i64 }
    if tag == TAG_KERN { meta[15usize] = toff as i64; meta[16usize] = tlen as i64 }
  }

  // Require core TrueType tables
  if meta[2usize] < 54i64 || meta[4usize] < 36i64 || meta[6usize] < 6i64 || meta[8usize] < 4i64 || meta[10usize] < 4i64 || meta[12usize] < 4i64 || meta[14usize] < 1i64 {
    return ERR_MISSING_TABLE
  }

  // Validate head
  let head_off: usize = meta[1usize] as usize
  let head_magic: u32 = read_u32_be(data, head_off + 12usize)
  if head_magic != 1594834165u32 { return ERR_BAD_HEAD }
  let upem: i64 = read_u16_be(data, head_off + 18usize) as i64
  if upem < 16i64 || upem > 16384i64 { return ERR_BAD_HEAD }
  let loc_fmt: i32 = read_i16_be(data, head_off + 50usize)
  if loc_fmt != 0i32 && loc_fmt != 1i32 { return ERR_BAD_HEAD }
  meta[17usize] = upem
  meta[18usize] = loc_fmt as i64
  meta[28usize] = read_i16_be(data, head_off + 36usize) as i64
  meta[29usize] = read_i16_be(data, head_off + 38usize) as i64
  meta[30usize] = read_i16_be(data, head_off + 40usize) as i64
  meta[31usize] = read_i16_be(data, head_off + 42usize) as i64

  // Validate hhea & maxp
  let hhea_off: usize = meta[3usize] as usize
  meta[21usize] = read_i16_be(data, hhea_off + 4usize) as i64
  meta[22usize] = read_i16_be(data, hhea_off + 6usize) as i64
  meta[23usize] = read_i16_be(data, hhea_off + 8usize) as i64
  let num_hm: usize = read_u16_be(data, hhea_off + 34usize) as usize
  let maxp_off: usize = meta[5usize] as usize
  let num_g: usize = read_u16_be(data, maxp_off + 4usize) as usize
  if num_g == 0usize || num_hm == 0usize || num_hm > num_g { return ERR_BAD_HEAD }
  meta[19usize] = num_g as i64
  meta[20usize] = num_hm as i64

  // Validate hmtx length
  let hmtx_need: usize = num_hm * 4usize + (num_g - num_hm) * 2usize
  if (meta[8usize] as usize) < hmtx_need { return ERR_TRUNCATED }

  // Validate loca length and monotonic in-bounds glyph offsets
  let loca_off: usize = meta[11usize] as usize
  let loca_len: usize = meta[12usize] as usize
  let glyf_len: usize = meta[14usize] as usize
  let loca_need: usize = if loc_fmt == 0i32 { (num_g + 1usize) * 2usize } else { (num_g + 1usize) * 4usize }
  if loca_len < loca_need { return ERR_BAD_LOCA }
  let mut prev_goff: usize = 0usize
  for g in 0usize..(num_g + 1usize) {
    let goff: usize = if loc_fmt == 0i32 {
      (read_u16_be(data, loca_off + g * 2usize) as usize) * 2usize
    } else {
      read_u32_be(data, loca_off + g * 4usize) as usize
    }
    if goff > glyf_len { return ERR_BAD_LOCA }
    if g > 0usize && goff < prev_goff { return ERR_BAD_LOCA }
    prev_goff = goff
  }

  // Validate cmap and pick best subtable (prefer Format 12, then Format 4)
  let cmap_off: usize = meta[9usize] as usize
  let cmap_len: usize = meta[10usize] as usize
  let num_sub: usize = read_u16_be(data, cmap_off + 2usize) as usize
  if num_sub == 0usize || 4usize + num_sub * 8usize > cmap_len { return ERR_BAD_CMAP }

  let mut best_off: usize = 0usize
  let mut best_fmt: i64 = 0i64
  let mut best_prio: i32 = -1i32
  for i in 0usize..num_sub {
    let rec: usize = cmap_off + 4usize + i * 8usize
    let pid: u32 = read_u16_be(data, rec)
    let eid: u32 = read_u16_be(data, rec + 2usize)
    let soff: usize = read_u32_be(data, rec + 4usize) as usize
    if soff + 2usize > cmap_len { return ERR_BAD_CMAP }
    let fmt: u32 = read_u16_be(data, cmap_off + soff)
    let mut prio: i32 = -1i32
    if fmt == 12u32 {
      if soff + 16usize > cmap_len { return ERR_BAD_CMAP }
      let slen: usize = read_u32_be(data, cmap_off + soff + 4usize) as usize
      let ngroups: usize = read_u32_be(data, cmap_off + soff + 12usize) as usize
      if slen < 16usize || soff + slen > cmap_len || 16usize + ngroups * 12usize > slen {
        return ERR_BAD_CMAP
      }
      if pid == 3u32 && eid == 10u32 { prio = 4i32 }
      else if pid == 0u32 { prio = 3i32 }
      else { prio = 2i32 }
    } else if fmt == 4u32 {
      if soff + 14usize > cmap_len { return ERR_BAD_CMAP }
      let slen: usize = read_u16_be(data, cmap_off + soff + 2usize) as usize
      let seg_x2: usize = read_u16_be(data, cmap_off + soff + 6usize) as usize
      if slen < 16usize || soff + slen > cmap_len || seg_x2 == 0usize || (seg_x2 & 1usize) != 0usize {
        return ERR_BAD_CMAP
      }
      if 16usize + seg_x2 * 4usize > slen { return ERR_BAD_CMAP }
      if pid == 3u32 && eid == 1u32 { prio = 2i32 }
      else if pid == 0u32 { prio = 1i32 }
      else { prio = 0i32 }
    }
    if prio > best_prio {
      best_prio = prio
      best_off = cmap_off + soff
      best_fmt = fmt as i64
    }
  }
  if best_fmt == 0i64 { return ERR_BAD_CMAP }
  meta[24usize] = best_off as i64
  meta[25usize] = best_fmt

  // Parse optional kern table (Format 0)
  if meta[16usize] >= 4i64 {
    let koff: usize = meta[15usize] as usize
    let klen: usize = meta[16usize] as usize
    let kver: u32 = read_u16_be(data, koff)
    let knt: usize = read_u16_be(data, koff + 2usize) as usize
    if kver == 0u32 && knt > 0usize {
      let mut pos: usize = 4usize
      let mut ki: usize = 0usize
      while ki < knt && pos + 6usize <= klen {
        let slen: usize = read_u16_be(data, koff + pos + 2usize) as usize
        let cov: u32 = read_u16_be(data, koff + pos + 4usize)
        if slen < 6usize || pos + slen > klen { break }
        let kfmt: u32 = cov >> 8u32
        let horiz: u32 = cov & 1u32
        if kfmt == 0u32 && horiz == 1u32 && slen >= 14usize {
          let npairs: usize = read_u16_be(data, koff + pos + 6usize) as usize
          if 14usize + npairs * 6usize <= slen {
            meta[26usize] = (koff + pos + 14usize) as i64
            meta[27usize] = npairs as i64
            break
          }
        }
        pos = pos + slen
        ki = ki + 1usize
      }
    }
  }

  OK
}

fn cmap_lookup(data: &[u8], meta: &[i64], cp: u32) -> usize
  requires meta.len() >= 32usize
{
  let sub: usize = meta[24usize] as usize
  let fmt: i64 = meta[25usize]
  let num_g: usize = meta[19usize] as usize
  if fmt == 12i64 {
    let ngroups: usize = read_u32_be(data, sub + 12usize) as usize
    let mut lo: usize = 0usize
    let mut hi: usize = ngroups
    while lo < hi {
      let mid: usize = lo + (hi - lo) / 2usize
      let g: usize = sub + 16usize + mid * 12usize
      let sc: u32 = read_u32_be(data, g)
      let ec: u32 = read_u32_be(data, g + 4usize)
      if cp < sc {
        hi = mid
      } else if cp > ec {
        lo = mid + 1usize
      } else {
        let sgid: u32 = read_u32_be(data, g + 8usize)
        let gid: usize = (sgid + (cp - sc)) as usize
        if gid < num_g { return gid }
        return 0usize
      }
    }
    return 0usize
  }
  // Format 4 (BMP)
  if cp > 65535u32 { return 0usize }
  let slen: usize = read_u16_be(data, sub + 2usize) as usize
  let seg_x2: usize = read_u16_be(data, sub + 6usize) as usize
  let seg_cnt: usize = seg_x2 / 2usize
  let end_base: usize = sub + 14usize
  let start_base: usize = end_base + seg_x2 + 2usize
  let delta_base: usize = start_base + seg_x2
  let roff_base: usize = delta_base + seg_x2
  for i in 0usize..seg_cnt {
    let ec: u32 = read_u16_be(data, end_base + i * 2usize)
    if cp <= ec {
      let sc: u32 = read_u16_be(data, start_base + i * 2usize)
      if cp < sc { return 0usize }
      let delta: i32 = read_i16_be(data, delta_base + i * 2usize)
      let roff: usize = read_u16_be(data, roff_base + i * 2usize) as usize
      let mut gid: usize = 0usize
      if roff == 0usize {
        gid = (((cp as i32) + delta) & 65535i32) as usize
      } else {
        let addr: usize = roff_base + i * 2usize + roff + ((cp - sc) as usize) * 2usize
        if addr + 2usize > sub + slen { return 0usize }
        let raw_g: u32 = read_u16_be(data, addr)
        if raw_g != 0u32 {
          gid = (((raw_g as i32) + delta) & 65535i32) as usize
        }
      }
      if gid < num_g { return gid }
      return 0usize
    }
  }
  0usize
}

fn get_advance_width(data: &[u8], meta: &[i64], gid: usize) -> i32
  requires meta.len() >= 32usize
{
  let hmtx_off: usize = meta[7usize] as usize
  let num_hm: usize = meta[20usize] as usize
  if gid < num_hm {
    return read_u16_be(data, hmtx_off + gid * 4usize) as i32
  }
  read_u16_be(data, hmtx_off + (num_hm - 1usize) * 4usize) as i32
}

fn get_lsb(data: &[u8], meta: &[i64], gid: usize) -> i32
  requires meta.len() >= 32usize
{
  let hmtx_off: usize = meta[7usize] as usize
  let num_hm: usize = meta[20usize] as usize
  if gid < num_hm {
    return read_i16_be(data, hmtx_off + gid * 4usize + 2usize)
  }
  read_i16_be(data, hmtx_off + num_hm * 4usize + (gid - num_hm) * 2usize)
}

fn get_kerning(data: &[u8], meta: &[i64], left_gid: usize, right_gid: usize) -> i32
  requires meta.len() >= 32usize
{
  let npairs: usize = meta[27usize] as usize
  if npairs == 0usize { return 0i32 }
  let base: usize = meta[26usize] as usize
  let key: u32 = ((left_gid as u32) << 16u32) | (right_gid as u32)
  let mut lo: usize = 0usize
  let mut hi: usize = npairs
  while lo < hi {
    let mid: usize = lo + (hi - lo) / 2usize
    let k: u32 = read_u32_be(data, base + mid * 6usize)
    if key < k {
      hi = mid
    } else if key > k {
      lo = mid + 1usize
    } else {
      return read_i16_be(data, base + mid * 6usize + 4usize)
    }
  }
  0i32
}

fn glyph_loca_range(data: &[u8], meta: &[i64], gid: usize, out_rng: &mut [usize]) -> i32
  requires meta.len() >= 32usize && out_rng.len() >= 2usize
{
  let num_g: usize = meta[19usize] as usize
  if gid >= num_g { return ERR_BAD_LOCA }
  let loca_off: usize = meta[11usize] as usize
  let loc_fmt: i64 = meta[18usize]
  let o0: usize = if loc_fmt == 0i64 {
    (read_u16_be(data, loca_off + gid * 2usize) as usize) * 2usize
  } else {
    read_u32_be(data, loca_off + gid * 4usize) as usize
  }
  let o1: usize = if loc_fmt == 0i64 {
    (read_u16_be(data, loca_off + (gid + 1usize) * 2usize) as usize) * 2usize
  } else {
    read_u32_be(data, loca_off + (gid + 1usize) * 4usize) as usize
  }
  let glyf_len: usize = meta[14usize] as usize
  if o0 > o1 || o1 > glyf_len { return ERR_BAD_LOCA }
  out_rng[0usize] = o0
  out_rng[1usize] = o1
  OK
}

// Extract simple or compound glyph outline into flat arrays:
//   ox[0..npts], oy[0..npts], on_curve[0..npts], c_ends[0..ncontours]
//   counts[0] = npts, counts[1] = ncontours
fn extract_glyph_outline(
  data: &[u8], meta: &[i64], gid: usize,
  m00: f64, m01: f64, m10: f64, m11: f64, tx: f64, ty: f64,
  depth: i32,
  ox: &mut [f64], oy: &mut [f64], on_curve: &mut [u8],
  c_ends: &mut [usize], counts: &mut [usize]
) -> i32
  requires meta.len() >= 32usize && counts.len() >= 2usize
  requires ox.len() >= MAX_OUTLINE_PTS && oy.len() >= MAX_OUTLINE_PTS && on_curve.len() >= MAX_OUTLINE_PTS
  requires c_ends.len() >= MAX_OUTLINE_CONTOURS
{
  if depth > MAX_COMPOUND_DEPTH { return ERR_COMPOUND_DEPTH }
  region gr {
    let mut rng = alloc<usize>(2usize) in gr
    let rrc: i32 = glyph_loca_range(data, meta, gid, rng)
    if rrc != OK { return rrc }
    let o0: usize = rng[0usize]
    let o1: usize = rng[1usize]
    if o0 == o1 { return OK }
    if o1 - o0 < 10usize { return ERR_BAD_GLYF }

    let gbase: usize = (meta[13usize] as usize) + o0
    let gend: usize = (meta[13usize] as usize) + o1
    if gend > data.len() { return ERR_BAD_GLYF }
    let nc: i32 = read_i16_be(data, gbase)

    if nc >= 0i32 {
      let ncu: usize = nc as usize
      if ncu == 0usize { return OK }
      let c_base: usize = counts[1usize]
      if c_base + ncu > MAX_OUTLINE_CONTOURS { return ERR_CAPACITY }
      if gbase + 10usize + ncu * 2usize + 2usize > gend { return ERR_BAD_GLYF }

      let pt_base: usize = counts[0usize]
      let mut last_end: i32 = -1i32
      for c in 0usize..ncu {
        let ep: usize = read_u16_be(data, gbase + 10usize + c * 2usize) as usize
        if (ep as i32) <= last_end { return ERR_BAD_GLYF }
        last_end = ep as i32
        let ci: usize = c_base + c
        if ci >= MAX_OUTLINE_CONTOURS { return ERR_CAPACITY }
        c_ends[ci] = pt_base + ep
      }
      let npts: usize = (last_end as usize) + 1usize
      if pt_base + npts > MAX_OUTLINE_PTS { return ERR_CAPACITY }

      let inst_pos: usize = gbase + 10usize + ncu * 2usize
      let inst_len: usize = read_u16_be(data, inst_pos) as usize
      let mut pos: usize = inst_pos + 2usize + inst_len
      if pos > gend { return ERR_BAD_GLYF }

      // Decode flags
      let mut flags = alloc<u8>(npts) in gr
      let mut pi: usize = 0usize
      while pi < npts {
        if pos >= gend || pos >= data.len() { return ERR_BAD_GLYF }
        let fl: u8 = data[pos]
        pos = pos + 1usize
        flags[pi] = fl
        pi = pi + 1usize
        if (fl & 8u8) != 0u8 {
          if pos >= gend || pos >= data.len() { return ERR_BAD_GLYF }
          let rep: usize = data[pos] as usize
          pos = pos + 1usize
          if pi + rep > npts { return ERR_BAD_GLYF }
          for _r in 0usize..rep {
            flags[pi] = fl
            pi = pi + 1usize
          }
        }
      }

      // Decode X coordinates
      let mut raw_x = alloc<f64>(npts) in gr
      let mut cx: i32 = 0i32
      for i in 0usize..npts {
        let fl: u8 = flags[i]
        if (fl & 2u8) != 0u8 {
          if pos >= gend || pos >= data.len() { return ERR_BAD_GLYF }
          let dx: i32 = data[pos] as i32
          pos = pos + 1usize
          if (fl & 16u8) != 0u8 { cx = cx + dx } else { cx = cx - dx }
        } else if (fl & 16u8) == 0u8 {
          if pos + 2usize > gend { return ERR_BAD_GLYF }
          cx = cx + read_i16_be(data, pos)
          pos = pos + 2usize
        }
        raw_x[i] = cx as f64
      }

      // Decode Y coordinates
      let mut cy: i32 = 0i32
      for i in 0usize..npts {
        let fl: u8 = flags[i]
        if (fl & 4u8) != 0u8 {
          if pos >= gend || pos >= data.len() { return ERR_BAD_GLYF }
          let dy: i32 = data[pos] as i32
          pos = pos + 1usize
          if (fl & 32u8) != 0u8 { cy = cy + dy } else { cy = cy - dy }
        } else if (fl & 32u8) == 0u8 {
          if pos + 2usize > gend { return ERR_BAD_GLYF }
          cy = cy + read_i16_be(data, pos)
          pos = pos + 2usize
        }
        let lx: f64 = raw_x[i]
        let ly: f64 = cy as f64
        let oi: usize = pt_base + i
        if oi >= MAX_OUTLINE_PTS { return ERR_CAPACITY }
        ox[oi] = m00 * lx + m01 * ly + tx
        oy[oi] = m10 * lx + m11 * ly + ty
        on_curve[oi] = fl & 1u8
      }
      counts[0usize] = pt_base + npts
      counts[1usize] = c_base + ncu
      return OK
    }

    // Compound glyph (nc < 0)
    let mut pos: usize = gbase + 10usize
    let mut more: bool = true
    let mut comp_cnt: usize = 0usize
    while more {
      comp_cnt = comp_cnt + 1usize
      if comp_cnt > 64usize { return ERR_COMPOUND_DEPTH }
      if pos + 4usize > gend { return ERR_BAD_GLYF }
      let cflags: u32 = read_u16_be(data, pos)
      let cgid: usize = read_u16_be(data, pos + 2usize) as usize
      pos = pos + 4usize
      if cgid >= (meta[19usize] as usize) { return ERR_BAD_GLYF }

      let mut arg1: f64 = 0.0f64
      let mut arg2: f64 = 0.0f64
      if (cflags & 1u32) != 0u32 {
        if pos + 4usize > gend { return ERR_BAD_GLYF }
        arg1 = read_i16_be(data, pos) as f64
        arg2 = read_i16_be(data, pos + 2usize) as f64
        pos = pos + 4usize
      } else {
        if pos + 2usize > gend || pos + 1usize >= data.len() { return ERR_BAD_GLYF }
        let b1: i32 = data[pos] as i32
        let b2: i32 = data[pos + 1usize] as i32
        arg1 = (if b1 >= 128i32 { b1 - 256i32 } else { b1 }) as f64
        arg2 = (if b2 >= 128i32 { b2 - 256i32 } else { b2 }) as f64
        pos = pos + 2usize
      }

      let mut cm00: f64 = 1.0f64
      let mut cm01: f64 = 0.0f64
      let mut cm10: f64 = 0.0f64
      let mut cm11: f64 = 1.0f64
      if (cflags & 8u32) != 0u32 {
        if pos + 2usize > gend { return ERR_BAD_GLYF }
        let sc: f64 = (read_i16_be(data, pos) as f64) / 16384.0f64
        pos = pos + 2usize
        cm00 = sc
        cm11 = sc
      } else if (cflags & 64u32) != 0u32 {
        if pos + 4usize > gend { return ERR_BAD_GLYF }
        cm00 = (read_i16_be(data, pos) as f64) / 16384.0f64
        cm11 = (read_i16_be(data, pos + 2usize) as f64) / 16384.0f64
        pos = pos + 4usize
      } else if (cflags & 128u32) != 0u32 {
        if pos + 8usize > gend { return ERR_BAD_GLYF }
        cm00 = (read_i16_be(data, pos) as f64) / 16384.0f64
        cm10 = (read_i16_be(data, pos + 2usize) as f64) / 16384.0f64
        cm01 = (read_i16_be(data, pos + 4usize) as f64) / 16384.0f64
        cm11 = (read_i16_be(data, pos + 6usize) as f64) / 16384.0f64
        pos = pos + 8usize
      }

      let mut cdx: f64 = 0.0f64
      let mut cdy: f64 = 0.0f64
      if (cflags & 2u32) != 0u32 {
        cdx = arg1
        cdy = arg2
      }
      // Compose parent transform * component transform
      let nm00: f64 = m00 * cm00 + m01 * cm10
      let nm01: f64 = m00 * cm01 + m01 * cm11
      let nm10: f64 = m10 * cm00 + m11 * cm10
      let nm11: f64 = m10 * cm01 + m11 * cm11
      let ntx: f64 = m00 * cdx + m01 * cdy + tx
      let nty: f64 = m10 * cdx + m11 * cdy + ty

      let crc: i32 = extract_glyph_outline(
        data, meta, cgid,
        nm00, nm01, nm10, nm11, ntx, nty,
        depth + 1i32,
        ox, oy, on_curve, c_ends, counts
      )
      if crc != OK { return crc }
      more = (cflags & 32u32) != 0u32
    }
    OK
  }
}

// ============================================================================
// 4. Adaptive Quadratic Bezier Flattener (Iterative de Casteljau)
// ============================================================================

fn emit_seg(
  x0: f64, y0: f64, x1: f64, y1: f64,
  sx0: &mut [f64], sy0: &mut [f64], sx1: &mut [f64], sy1: &mut [f64],
  nseg: &mut [usize]
) -> ()
  requires nseg.len() >= 1usize
  requires sx0.len() >= MAX_FLAT_SEGS && sy0.len() >= MAX_FLAT_SEGS && sx1.len() >= MAX_FLAT_SEGS && sy1.len() >= MAX_FLAT_SEGS
{
  let idx: usize = nseg[0usize]
  if idx >= MAX_FLAT_SEGS { return }
  let dx: f64 = x1 - x0
  let dy: f64 = y1 - y0
  if dx * dx + dy * dy < 1.0e-12f64 { return }
  sx0[idx] = x0
  sy0[idx] = y0
  sx1[idx] = x1
  sy1[idx] = y1
  nseg[0usize] = idx + 1usize
}

fn flatten_quad_bezier(
  p0x: f64, p0y: f64, p1x: f64, p1y: f64, p2x: f64, p2y: f64,
  tol_sq4: f64,
  st: &mut [f64], sd: &mut [i32],
  sx0: &mut [f64], sy0: &mut [f64], sx1: &mut [f64], sy1: &mut [f64],
  nseg: &mut [usize]
) -> ()
  requires st.len() >= 192usize && sd.len() >= 32usize
  requires nseg.len() >= 1usize
  requires sx0.len() >= MAX_FLAT_SEGS && sy0.len() >= MAX_FLAT_SEGS && sx1.len() >= MAX_FLAT_SEGS && sy1.len() >= MAX_FLAT_SEGS
{
  let mut sp: usize = 0usize
  st[0usize] = p0x; st[1usize] = p0y
  st[2usize] = p1x; st[3usize] = p1y
  st[4usize] = p2x; st[5usize] = p2y
  sd[0usize] = 0i32
  sp = 1usize

  while sp > 0usize {
    sp = sp - 1usize
    if sp >= 32usize { break }
    let base: usize = sp * 6usize
    let x0: f64 = st[base]
    let y0: f64 = st[base + 1usize]
    let x1: f64 = st[base + 2usize]
    let y1: f64 = st[base + 3usize]
    let x2: f64 = st[base + 4usize]
    let y2: f64 = st[base + 5usize]
    let dep: i32 = sd[sp]

    let mx: f64 = 0.5f64 * (x0 + x2) - x1
    let my: f64 = 0.5f64 * (y0 + y2) - y1
    let err2: f64 = mx * mx + my * my
    if err2 <= tol_sq4 || dep >= 10i32 || sp + 2usize >= 32usize {
      emit_seg(x0, y0, x2, y2, sx0, sy0, sx1, sy1, nseg)
    } else {
      let q0x: f64 = 0.5f64 * (x0 + x1)
      let q0y: f64 = 0.5f64 * (y0 + y1)
      let q1x: f64 = 0.5f64 * (x1 + x2)
      let q1y: f64 = 0.5f64 * (y1 + y2)
      let rx: f64 = 0.5f64 * (q0x + q1x)
      let ry: f64 = 0.5f64 * (q0y + q1y)
      // Push right half first, then left half so left is emitted first
      let b1: usize = sp * 6usize
      st[b1] = rx; st[b1 + 1usize] = ry
      st[b1 + 2usize] = q1x; st[b1 + 3usize] = q1y
      st[b1 + 4usize] = x2; st[b1 + 5usize] = y2
      sd[sp] = dep + 1i32
      sp = sp + 1usize

      let b2: usize = sp * 6usize
      st[b2] = x0; st[b2 + 1usize] = y0
      st[b2 + 2usize] = q0x; st[b2 + 3usize] = q0y
      st[b2 + 4usize] = rx; st[b2 + 5usize] = ry
      sd[sp] = dep + 1i32
      sp = sp + 1usize
    }
  }
}

// Flatten glyph outline into pixel-space segments (y-down):
//   px = (ox * scale) + off_x
//   py = off_y - (oy * scale)
fn flatten_outline_to_segs(
  ox: &[f64], oy: &[f64], on_curve: &[u8], c_ends: &[usize], ncontours: usize,
  scale: f64, off_x: f64, off_y: f64, flatness_px: f64,
  sx0: &mut [f64], sy0: &mut [f64], sx1: &mut [f64], sy1: &mut [f64],
  nseg: &mut [usize]
) -> ()
  requires nseg.len() >= 1usize
  requires c_ends.len() >= MAX_OUTLINE_CONTOURS
  requires ox.len() >= MAX_OUTLINE_PTS && oy.len() >= MAX_OUTLINE_PTS && on_curve.len() >= MAX_OUTLINE_PTS
  requires sx0.len() >= MAX_FLAT_SEGS && sy0.len() >= MAX_FLAT_SEGS && sx1.len() >= MAX_FLAT_SEGS && sy1.len() >= MAX_FLAT_SEGS
{
  nseg[0usize] = 0usize
  let tol_sq4: f64 = (2.0f64 * flatness_px) * (2.0f64 * flatness_px)
  region fr {
    let mut st = alloc<f64>(192usize) in fr
    let mut sd = alloc<i32>(32usize) in fr
    let mut c_start: usize = 0usize
    for c in 0usize..ncontours {
      assert(c < MAX_OUTLINE_CONTOURS)
      let c_end: usize = c_ends[c]
      assert(c_start < MAX_OUTLINE_PTS && c_end < MAX_OUTLINE_PTS)
      let cnt: usize = c_end - c_start + 1usize
      if cnt >= 2usize {
        // Find starting on-curve point (or implicit midpoint between last and first)
        let first_on: bool = on_curve[c_start] != 0u8
        let last_on: bool = on_curve[c_end] != 0u8
        let mut cur_x: f64 = 0.0f64
        let mut cur_y: f64 = 0.0f64
        let mut start_x: f64 = 0.0f64
        let mut start_y: f64 = 0.0f64
        let mut idx: usize = 0usize

        if first_on {
          cur_x = ox[c_start] * scale + off_x
          cur_y = off_y - oy[c_start] * scale
          start_x = cur_x
          start_y = cur_y
          idx = 1usize
        } else if last_on {
          cur_x = ox[c_end] * scale + off_x
          cur_y = off_y - oy[c_end] * scale
          start_x = cur_x
          start_y = cur_y
          idx = 0usize
        } else {
          let fx: f64 = ox[c_start] * scale + off_x
          let fy: f64 = off_y - oy[c_start] * scale
          let lx: f64 = ox[c_end] * scale + off_x
          let ly: f64 = off_y - oy[c_end] * scale
          cur_x = 0.5f64 * (fx + lx)
          cur_y = 0.5f64 * (fy + ly)
          start_x = cur_x
          start_y = cur_y
          idx = 0usize
        }

        let mut have_ctrl: bool = false
        let mut ctrl_x: f64 = 0.0f64
        let mut ctrl_y: f64 = 0.0f64

        let limit: usize = if !first_on && last_on { cnt - 1usize } else { cnt }
        while idx < limit {
          let p: usize = c_start + idx
          assert(p < MAX_OUTLINE_PTS)
          let px: f64 = ox[p] * scale + off_x
          let py: f64 = off_y - oy[p] * scale
          if on_curve[p] != 0u8 {
            if have_ctrl {
              flatten_quad_bezier(cur_x, cur_y, ctrl_x, ctrl_y, px, py, tol_sq4, st, sd, sx0, sy0, sx1, sy1, nseg)
              have_ctrl = false
            } else {
              emit_seg(cur_x, cur_y, px, py, sx0, sy0, sx1, sy1, nseg)
            }
            cur_x = px
            cur_y = py
          } else {
            if have_ctrl {
              let mx: f64 = 0.5f64 * (ctrl_x + px)
              let my: f64 = 0.5f64 * (ctrl_y + py)
              flatten_quad_bezier(cur_x, cur_y, ctrl_x, ctrl_y, mx, my, tol_sq4, st, sd, sx0, sy0, sx1, sy1, nseg)
              cur_x = mx
              cur_y = my
            }
            ctrl_x = px
            ctrl_y = py
            have_ctrl = true
          }
          idx = idx + 1usize
        }

        // Close contour back to start
        if have_ctrl {
          flatten_quad_bezier(cur_x, cur_y, ctrl_x, ctrl_y, start_x, start_y, tol_sq4, st, sd, sx0, sy0, sx1, sy1, nseg)
        } else {
          emit_seg(cur_x, cur_y, start_x, start_y, sx0, sy0, sx1, sy1, nseg)
        }
      }
      c_start = c_end + 1usize
    }
  }
}

// ============================================================================
// 5. 16x Supersampled Analytical Signed-Area Coverage AA Rasterizer
//    & Exact Euclidean Signed Distance Field (SDF) Generator
// ============================================================================

fn rasterize_aa_16x(
  sx0: &[f64], sy0: &[f64], sx1: &[f64], sy1: &[f64], nseg: usize,
  gw: usize, gh: usize, out_aa: &mut [u8]
) -> ()
  requires out_aa.len() >= gw * gh
  requires sx0.len() >= nseg && sy0.len() >= nseg && sx1.len() >= nseg && sy1.len() >= nseg
{
  let total_px: usize = gw * gh
  for i in 0usize..total_px { out_aa[i] = 0u8 }
  if nseg == 0usize || gw == 0usize || gh == 0usize { return }

  region rr {
    let sub_h: f64 = 1.0f64 / (SUBPIXEL_Y as f64)
    let inv_sub_h: f64 = SUBPIXEL_Y as f64
    let mut row_cov = alloc<f64>(gw + 2usize) in rr
    let mut row_acc = alloc<f64>(gw) in rr

    // Pre-orient non-horizontal segments once (y0 < y1) and precompute inv_dy & dir*inv_sub_h
    let mut ex0 = alloc<f64>(nseg) in rr
    let mut ey0 = alloc<f64>(nseg) in rr
    let mut ey1 = alloc<f64>(nseg) in rr
    let mut einv = alloc<f64>(nseg) in rr
    let mut edir = alloc<f64>(nseg) in rr
    let mut ne: usize = 0usize
    for s in 0usize..nseg {
      let mut x0: f64 = sx0[s]
      let mut y0: f64 = sy0[s]
      let mut x1: f64 = sx1[s]
      let mut y1: f64 = sy1[s]
      if y0 == y1 { continue }
      let mut dir: f64 = inv_sub_h
      if y0 > y1 {
        let tx: f64 = x0; x0 = x1; x1 = tx
        let ty: f64 = y0; y0 = y1; y1 = ty
        dir = 0.0f64 - inv_sub_h
      }
      if ne < nseg {
        ex0[ne] = x0
        ey0[ne] = y0
        ey1[ne] = y1
        einv[ne] = (x1 - x0) / (y1 - y0)
        edir[ne] = dir
        ne = ne + 1usize
      }
    }
    let ne_lim: usize = if ne < nseg { ne } else { nseg }
    if ne_lim == 0usize { return }

    // Per-pixel-row active edge buffers
    let mut ax0 = alloc<f64>(nseg) in rr
    let mut ay0 = alloc<f64>(nseg) in rr
    let mut ay1 = alloc<f64>(nseg) in rr
    let mut ainv = alloc<f64>(nseg) in rr
    let mut adir = alloc<f64>(nseg) in rr

    for py in 0usize..gh {
      let py_f: f64 = py as f64
      let py_end: f64 = py_f + 1.0f64
      let mut na: usize = 0usize
      let mut e: usize = 0usize
      while e < ne_lim && e < nseg {
        if ey1[e] > py_f && ey0[e] < py_end {
          if na < nseg {
            ax0[na] = ex0[e]
            ay0[na] = ey0[e]
            ay1[na] = ey1[e]
            ainv[na] = einv[e]
            adir[na] = edir[e]
            na = na + 1usize
          }
        }
        e = e + 1usize
      }
      let na_lim: usize = if na < nseg { na } else { nseg }
      if na_lim == 0usize { continue }

      for px in 0usize..gw { row_acc[px] = 0.0f64 }

      for sy in 0usize..SUBPIXEL_Y {
        let y_top: f64 = py_f + (sy as f64) * sub_h
        let y_bot: f64 = y_top + sub_h
        for px in 0usize..(gw + 2usize) { row_cov[px] = 0.0f64 }

        let mut a: usize = 0usize
        while a < na_lim && a < nseg {
          let y0: f64 = ay0[a]
          let y1: f64 = ay1[a]
          if y1 > y_top && y0 < y_bot {
            let ya: f64 = if y0 > y_top { y0 } else { y_top }
            let yb: f64 = if y1 < y_bot { y1 } else { y_bot }
            let dy: f64 = yb - ya
            if dy > 0.0f64 {
              let x0: f64 = ax0[a]
              let inv_dy: f64 = ainv[a]
              let xa: f64 = x0 + (ya - y0) * inv_dy
              let xb: f64 = x0 + (yb - y0) * inv_dy
              let x_mid: f64 = 0.5f64 * (xa + xb)
              let h_frac: f64 = dy * adir[a]

              let xi: i32 = floor_i32(x_mid)
              if xi < 0i32 {
                row_cov[0usize] = row_cov[0usize] + h_frac
              } else {
                let ux: usize = xi as usize
                if ux < gw {
                  let frac_right: f64 = ((ux + 1usize) as f64) - x_mid
                  let clamped: f64 = clamp_f64(frac_right, 0.0f64, 1.0f64)
                  row_cov[ux] = row_cov[ux] + h_frac * clamped
                  row_cov[ux + 1usize] = row_cov[ux + 1usize] + h_frac * (1.0f64 - clamped)
                }
              }
            }
          }
          a = a + 1usize
        }

        // Prefix-sum signed area across scanline into coverage
        let mut winding: f64 = 0.0f64
        for px in 0usize..gw {
          winding = winding + row_cov[px]
          let cov: f64 = clamp_f64(abs_f64(winding), 0.0f64, 1.0f64)
          row_acc[px] = row_acc[px] + cov
        }
      }

      let row_off: usize = py * gw
      for px in 0usize..gw {
        let avg: f64 = row_acc[px] * sub_h
        let v: i32 = round_i32(avg * 255.0f64)
        let c: i32 = if v < 0i32 { 0i32 } else if v > 255i32 { 255i32 } else { v }
        out_aa[row_off + px] = c as u8
      }
    }
  }
}

fn compute_sdf_exact(
  sx0: &[f64], sy0: &[f64], sx1: &[f64], sy1: &[f64], nseg: usize,
  gw: usize, gh: usize, spread: f64, out_sdf: &mut [u8]
) -> ()
  requires out_sdf.len() >= gw * gh
  requires sx0.len() >= nseg && sy0.len() >= nseg && sx1.len() >= nseg && sy1.len() >= nseg
{
  let total_px: usize = gw * gh
  if nseg == 0usize || gw == 0usize || gh == 0usize {
    for i in 0usize..total_px { out_sdf[i] = 0u8 }
    return
  }

  region sr {
    // Precompute segment dx, dy, inv_len2, and AABB bounds once per glyph
    let mut sdx = alloc<f64>(nseg) in sr
    let mut sdy = alloc<f64>(nseg) in sr
    let mut sinv = alloc<f64>(nseg) in sr
    let mut sxmin = alloc<f64>(nseg) in sr
    let mut sxmax = alloc<f64>(nseg) in sr
    let mut symin = alloc<f64>(nseg) in sr
    let mut symax = alloc<f64>(nseg) in sr
    for s in 0usize..nseg {
      let x0: f64 = sx0[s]
      let y0: f64 = sy0[s]
      let x1: f64 = sx1[s]
      let y1: f64 = sy1[s]
      let dx: f64 = x1 - x0
      let dy: f64 = y1 - y0
      let l2: f64 = dx * dx + dy * dy
      sdx[s] = dx
      sdy[s] = dy
      sinv[s] = if l2 > 1.0e-18f64 { 1.0f64 / l2 } else { 0.0f64 }
      sxmin[s] = if x0 < x1 { x0 } else { x1 }
      sxmax[s] = if x0 > x1 { x0 } else { x1 }
      symin[s] = if y0 < y1 { y0 } else { y1 }
      symax[s] = if y0 > y1 { y0 } else { y1 }
    }

    // Per-row active winding-crossing and active distance-band buffers
    let mut wx0 = alloc<f64>(nseg) in sr
    let mut wdy = alloc<f64>(nseg) in sr
    let mut wc0 = alloc<f64>(nseg) in sr
    let mut wdir = alloc<i32>(nseg) in sr

    let mut ax0 = alloc<f64>(nseg) in sr
    let mut ay0 = alloc<f64>(nseg) in sr
    let mut adx = alloc<f64>(nseg) in sr
    let mut ady = alloc<f64>(nseg) in sr
    let mut ainv = alloc<f64>(nseg) in sr
    let mut ady_term = alloc<f64>(nseg) in sr
    let mut ady2 = alloc<f64>(nseg) in sr
    let mut axmin = alloc<f64>(nseg) in sr
    let mut axmax = alloc<f64>(nseg) in sr

    let inv_spread: f64 = 127.0f64 / spread
    // Any distance >= max_dist saturates 128 +/- dist * inv_spread past [0, 255]
    let max_dist: f64 = spread * (129.0f64 / 127.0f64) + 0.01f64
    let cap_d2: f64 = max_dist * max_dist

    for py in 0usize..gh {
      let cy: f64 = (py as f64) + 0.5f64
      let row_off: usize = py * gw

      // Pre-filter row-active crossing segments and distance-band segments
      let mut nw: usize = 0usize
      let mut na: usize = 0usize
      for s in 0usize..nseg {
        let y0: f64 = sy0[s]
        let y1: f64 = sy1[s]
        if y0 <= cy {
          if y1 > cy {
            if nw < nseg {
              wx0[nw] = sx0[s]
              wdy[nw] = sdy[s]
              wc0[nw] = sdx[s] * (cy - y0)
              wdir[nw] = 1i32
              nw = nw + 1usize
            }
          }
        } else {
          if y1 <= cy {
            if nw < nseg {
              wx0[nw] = sx0[s]
              wdy[nw] = sdy[s]
              wc0[nw] = sdx[s] * (cy - y0)
              wdir[nw] = -1i32
              nw = nw + 1usize
            }
          }
        }

        let dy_lo: f64 = if cy < symin[s] { symin[s] - cy } else if cy > symax[s] { cy - symax[s] } else { 0.0f64 }
        let dy2: f64 = dy_lo * dy_lo
        if dy2 < cap_d2 {
          if na < nseg {
            ax0[na] = sx0[s]
            ay0[na] = y0
            adx[na] = sdx[s]
            ady[na] = sdy[s]
            ainv[na] = sinv[s]
            ady_term[na] = (cy - y0) * sdy[s]
            ady2[na] = dy2
            axmin[na] = sxmin[s]
            axmax[na] = sxmax[s]
            na = na + 1usize
          }
        }
      }

      let nw_lim: usize = if nw < nseg { nw } else { nseg }
      let na_lim: usize = if na < nseg { na } else { nseg }
      let mut best_m: usize = 0usize
      for px in 0usize..gw {
        let cx: f64 = (px as f64) + 0.5f64
        let mut wind: i32 = 0i32
        let mut w: usize = 0usize
        while w < nw_lim && w < nseg {
          let cross: f64 = wc0[w] - (cx - wx0[w]) * wdy[w]
          if wdir[w] > 0i32 {
            if cross > 0.0f64 { wind = wind + 1i32 }
          } else {
            if cross < 0.0f64 { wind = wind - 1i32 }
          }
          w = w + 1usize
        }

        let mut min_d2: f64 = cap_d2
        if na_lim > 0usize && best_m < na_lim && best_m < nseg {
          let x0b: f64 = ax0[best_m]
          let y0b: f64 = ay0[best_m]
          let dxb: f64 = adx[best_m]
          let dyb: f64 = ady[best_m]
          let tb: f64 = clamp_f64(((cx - x0b) * dxb + ady_term[best_m]) * ainv[best_m], 0.0f64, 1.0f64)
          let qxb: f64 = x0b + tb * dxb - cx
          let qyb: f64 = y0b + tb * dyb - cy
          let d2b: f64 = qxb * qxb + qyb * qyb
          if d2b < min_d2 { min_d2 = d2b }
        }

        let mut m: usize = 0usize
        while m < na_lim && m < nseg {
          let dy2: f64 = ady2[m]
          if dy2 < min_d2 {
            let dx_lo: f64 = if cx < axmin[m] { axmin[m] - cx } else if cx > axmax[m] { cx - axmax[m] } else { 0.0f64 }
            if dy2 + dx_lo * dx_lo < min_d2 {
              let x0: f64 = ax0[m]
              let y0: f64 = ay0[m]
              let dx: f64 = adx[m]
              let dy: f64 = ady[m]
              let t: f64 = clamp_f64(((cx - x0) * dx + ady_term[m]) * ainv[m], 0.0f64, 1.0f64)
              let qx: f64 = x0 + t * dx - cx
              let qy: f64 = y0 + t * dy - cy
              let d2: f64 = qx * qx + qy * qy
              if d2 < min_d2 {
                min_d2 = d2
                best_m = m
              }
            }
          }
          m = m + 1usize
        }

        let dist: f64 = sqrt(min_d2)
        let sd: f64 = if wind != 0i32 { dist } else { 0.0f64 - dist }
        let v: i32 = round_i32(128.0f64 + sd * inv_spread)
        let c: i32 = if v < 0i32 { 0i32 } else if v > 255i32 { 255i32 } else { v }
        out_sdf[row_off + px] = c as u8
      }
    }
  }
}

// ============================================================================
// 6. Shelf-Packing Glyph Atlas Builder & Kerning Layout Engine
// ============================================================================

// Shelf-packs `n` glyph rects (gw[i], gh[i]) sorted by height descending into
// an atlas of width `atlas_w` with `pad` pixels between tiles.
// Outputs out_x[i], out_y[i], and returns total packed height (or -1 if overflow).
fn pack_shelf_atlas(
  gw: &[usize], gh: &[usize], n: usize, atlas_w: usize, pad: usize,
  out_x: &mut [usize], out_y: &mut [usize]
) -> i32
  requires gw.len() >= n && gh.len() >= n && out_x.len() >= n && out_y.len() >= n
{
  if n == 0usize { return 0i32 }
  region pr {
    let mut order = alloc<usize>(n) in pr
    for i in 0usize..n { order[i] = i }
    // Deterministic insertion sort by height desc, then width desc, then index asc
    for i in 1usize..n {
      let key: usize = order[i]
      if key >= n { return -1i32 }
      let kh: usize = gh[key]
      let kw: usize = gw[key]
      let mut j: usize = i
      while j > 0usize {
        let jm1: usize = j - 1usize
        let prev: usize = order[jm1]
        if prev >= n { return -1i32 }
        let ph: usize = gh[prev]
        let pw: usize = gw[prev]
        if ph < kh || (ph == kh && pw < kw) {
          order[j] = prev
          j = jm1
        } else {
          break
        }
      }
      order[j] = key
    }

    let mut cur_x: usize = pad
    let mut cur_y: usize = pad
    let mut shelf_h: usize = 0usize
    for k in 0usize..n {
      let id: usize = order[k]
      if id >= n { return -1i32 }
      let w: usize = gw[id]
      let h: usize = gh[id]
      if w + pad * 2usize > atlas_w { return -1i32 }
      if cur_x + w + pad > atlas_w {
        cur_y = cur_y + shelf_h + pad
        cur_x = pad
        shelf_h = 0usize
      }
      out_x[id] = cur_x
      out_y[id] = cur_y
      cur_x = cur_x + w + pad
      if h > shelf_h { shelf_h = h }
    }
    (cur_y + shelf_h + pad) as i32
  }
}

// ============================================================================
// 7. Synthetic Complete TrueType (.ttf) Generator (Format 4 + 12, Compound, Kern)
// ============================================================================
// Builds a real, valid, checksum-verified SFNT TrueType font in memory with:
//   - 24 glyphs: .notdef (0), space (1), A..P (2..17), Q, R, S, T, V (18..22),
//     compound 'E-acute' (U+00C9, gid=23, composed of 'E' + acute accent gid=24),
//     acute accent (gid=24), plus 'g' (gid=25) -> 26 glyphs total!
//   - Quadratic Bezier curves (off-curve control points) on O, C, Q, S, g, etc.
//   - Both cmap Format 4 (BMP) and cmap Format 12 (32-bit segmented coverage)
//   - Both short (loc_fmt=0) or long (loc_fmt=1) loca
//   - kern Format 0 with pairs (A,V), (T,A), (V,A), (P,A), (F,A)

fn write_be16_push(buf: &mut [u8], pos: &mut [usize], v: i32) -> ()
  requires pos.len() >= 1usize
{
  let u: u32 = (v & 65535i32) as u32
  let p: usize = pos[0usize]
  write_u16_be(buf, p, u)
  pos[0usize] = p + 2usize
}

fn write_be32_push(buf: &mut [u8], pos: &mut [usize], v: u32) -> ()
  requires pos.len() >= 1usize
{
  let p: usize = pos[0usize]
  write_u32_be(buf, p, v)
  pos[0usize] = p + 4usize
}

fn write_simple_glyph(
  buf: &mut [u8], pos: &mut [usize],
  nc: usize, ends: &[usize],
  px: &[i32], py: &[i32], on: &[u8], npts: usize
) -> ()
  requires pos.len() >= 1usize && ends.len() >= nc
  requires px.len() >= npts && py.len() >= npts && on.len() >= npts
{
  let mut xmin: i32 = 32767i32
  let mut ymin: i32 = 32767i32
  let mut xmax: i32 = -32768i32
  let mut ymax: i32 = -32768i32
  for i in 0usize..npts {
    if px[i] < xmin { xmin = px[i] }
    if py[i] < ymin { ymin = py[i] }
    if px[i] > xmax { xmax = px[i] }
    if py[i] > ymax { ymax = py[i] }
  }
  write_be16_push(buf, pos, nc as i32)
  write_be16_push(buf, pos, xmin)
  write_be16_push(buf, pos, ymin)
  write_be16_push(buf, pos, xmax)
  write_be16_push(buf, pos, ymax)
  for c in 0usize..nc { write_be16_push(buf, pos, ends[c] as i32) }
  write_be16_push(buf, pos, 0i32) // instructionLength = 0
  // Flags: 16-bit signed deltas (bits 1,2,4,5 = 0; bit 0 = on_curve)
  let mut p: usize = pos[0usize]
  let blen: usize = buf.len()
  for i in 0usize..npts {
    if p < blen { buf[p] = on[i] & 1u8 }
    p = p + 1usize
  }
  pos[0usize] = p
  let mut cx: i32 = 0i32
  for i in 0usize..npts {
    let dx: i32 = px[i] - cx
    cx = px[i]
    write_be16_push(buf, pos, dx)
  }
  let mut cy: i32 = 0i32
  for i in 0usize..npts {
    let dy: i32 = py[i] - cy
    cy = py[i]
    write_be16_push(buf, pos, dy)
  }
  // Pad to 4-byte boundary for clean short/long loca
  p = pos[0usize]
  while (p & 3usize) != 0usize {
    if p < blen { buf[p] = 0u8 }
    p = p + 1usize
  }
  pos[0usize] = p
}

fn write_compound_glyph(
  buf: &mut [u8], pos: &mut [usize],
  gid1: u32, dx1: i32, dy1: i32,
  gid2: u32, dx2: i32, dy2: i32
) -> ()
  requires pos.len() >= 1usize
{
  write_be16_push(buf, pos, -1i32) // compound
  write_be16_push(buf, pos, 60i32)
  write_be16_push(buf, pos, 0i32)
  write_be16_push(buf, pos, 620i32)
  write_be16_push(buf, pos, 980i32)
  // Component 1: ARG_1_AND_2_ARE_WORDS (1) | ARGS_ARE_XY_VALUES (2) | MORE_COMPONENTS (32) = 35
  write_be16_push(buf, pos, 35i32)
  write_be16_push(buf, pos, gid1 as i32)
  write_be16_push(buf, pos, dx1)
  write_be16_push(buf, pos, dy1)
  // Component 2: ARG_1_AND_2_ARE_WORDS (1) | ARGS_ARE_XY_VALUES (2) = 3
  write_be16_push(buf, pos, 3i32)
  write_be16_push(buf, pos, gid2 as i32)
  write_be16_push(buf, pos, dx2)
  write_be16_push(buf, pos, dy2)
  let mut p: usize = pos[0usize]
  let blen: usize = buf.len()
  while (p & 3usize) != 0usize {
    if p < blen { buf[p] = 0u8 }
    p = p + 1usize
  }
  pos[0usize] = p
}

fn build_synthetic_ttf(out: &mut [u8], use_long_loca: bool, use_fmt12: bool) -> usize {
  region tr {
    let num_g: usize = 26usize
    let mut glyf = alloc<u8>(16384usize) in tr
    let mut gpos = alloc<usize>(1usize) in tr
    let mut goffs = alloc<usize>(num_g + 1usize) in tr
    gpos[0usize] = 0usize

    let mut px = alloc<i32>(32usize) in tr
    let mut py = alloc<i32>(32usize) in tr
    let mut on = alloc<u8>(32usize) in tr
    let mut ends = alloc<usize>(4usize) in tr

    // Helper: push a 2-contour hollow box (gid=0 .notdef)
    goffs[0usize] = gpos[0usize]
    px[0usize]=80i32;  py[0usize]=0i32;   on[0usize]=1u8
    px[1usize]=80i32;  py[1usize]=700i32; on[1usize]=1u8
    px[2usize]=520i32; py[2usize]=700i32; on[2usize]=1u8
    px[3usize]=520i32; py[3usize]=0i32;   on[3usize]=1u8
    px[4usize]=160i32; py[4usize]=80i32;  on[4usize]=1u8
    px[5usize]=440i32; py[5usize]=80i32;  on[5usize]=1u8
    px[6usize]=440i32; py[6usize]=620i32; on[6usize]=1u8
    px[7usize]=160i32; py[7usize]=620i32; on[7usize]=1u8
    ends[0usize] = 3usize; ends[1usize] = 7usize
    write_simple_glyph(glyf, gpos, 2usize, ends, px, py, on, 8usize)

    // gid=1: space (empty)
    goffs[1usize] = gpos[0usize]

    // gid=2..22: 21 distinct geometric + quadratic-Bezier glyphs (A..U)
    for gi in 2usize..23usize {
      goffs[gi] = gpos[0usize]
      let k: i32 = (gi - 2usize) as i32
      let m: i32 = k % 3i32
      if m == 0i32 {
        // Curved quadratic Bezier oval/arch with inner counter
        let w_var: i32 = 540i32 + (k * 7i32)
        let h_var: i32 = 720i32 + ((k % 4i32) * 18i32)
        let mx: i32 = (60i32 + w_var) / 2i32
        let my: i32 = h_var / 2i32
        // Outer contour (8 pts alternating on/off quadratic Bezier)
        px[0usize]=mx;    py[0usize]=0i32;   on[0usize]=1u8
        px[1usize]=60i32; py[1usize]=0i32;   on[1usize]=0u8
        px[2usize]=60i32; py[2usize]=my;     on[2usize]=1u8
        px[3usize]=60i32; py[3usize]=h_var;  on[3usize]=0u8
        px[4usize]=mx;    py[4usize]=h_var;  on[4usize]=1u8
        px[5usize]=w_var; py[5usize]=h_var;  on[5usize]=0u8
        px[6usize]=w_var; py[6usize]=my;     on[6usize]=1u8
        px[7usize]=w_var; py[7usize]=0i32;   on[7usize]=0u8
        // Inner counter (opposite winding)
        let ix0: i32 = 175i32
        let ix1: i32 = w_var - 115i32
        let iy0: i32 = 120i32
        let iy1: i32 = h_var - 120i32
        px[8usize]=mx;   py[8usize]=iy0;  on[8usize]=1u8
        px[9usize]=ix1;  py[9usize]=iy0;  on[9usize]=0u8
        px[10usize]=ix1; py[10usize]=my;  on[10usize]=1u8
        px[11usize]=ix1; py[11usize]=iy1; on[11usize]=0u8
        px[12usize]=mx;  py[12usize]=iy1; on[12usize]=1u8
        px[13usize]=ix0; py[13usize]=iy1; on[13usize]=0u8
        px[14usize]=ix0; py[14usize]=my;  on[14usize]=1u8
        px[15usize]=ix0; py[15usize]=iy0; on[15usize]=0u8
        ends[0usize] = 7usize; ends[1usize] = 15usize
        write_simple_glyph(glyf, gpos, 2usize, ends, px, py, on, 16usize)
      } else if m == 1i32 {
        // Curved S/B-like glyph with diagonal + Bezier bulge
        let top: i32 = 720i32 + (k * 4i32)
        px[0usize]=80i32;  py[0usize]=0i32;       on[0usize]=1u8
        px[1usize]=80i32;  py[1usize]=top;        on[1usize]=1u8
        px[2usize]=460i32; py[2usize]=top;        on[2usize]=1u8
        px[3usize]=600i32; py[3usize]=top - 80i32; on[3usize]=0u8
        px[4usize]=480i32; py[4usize]=top / 2i32; on[4usize]=1u8
        px[5usize]=620i32; py[5usize]=140i32;     on[5usize]=0u8
        px[6usize]=440i32; py[6usize]=0i32;       on[6usize]=1u8
        ends[0usize] = 6usize
        write_simple_glyph(glyf, gpos, 1usize, ends, px, py, on, 7usize)
      } else {
        // Stem + curved crossbar glyph (like A/H/E)
        let top: i32 = 740i32
        let mid: i32 = 340i32 + ((k % 3i32) * 30i32)
        px[0usize]=70i32;  py[0usize]=0i32;   on[0usize]=1u8
        px[1usize]=70i32;  py[1usize]=top;    on[1usize]=1u8
        px[2usize]=560i32; py[2usize]=top;    on[2usize]=1u8
        px[3usize]=560i32; py[3usize]=top - 110i32; on[3usize]=1u8
        px[4usize]=190i32; py[4usize]=top - 110i32; on[4usize]=1u8
        px[5usize]=190i32; py[5usize]=mid + 55i32;  on[5usize]=1u8
        px[6usize]=490i32; py[6usize]=mid + 55i32;  on[6usize]=1u8
        px[7usize]=490i32; py[7usize]=mid - 55i32;  on[7usize]=1u8
        px[8usize]=190i32; py[8usize]=mid - 55i32;  on[8usize]=1u8
        px[9usize]=190i32; py[9usize]=110i32;       on[9usize]=1u8
        px[10usize]=570i32; py[10usize]=110i32;     on[10usize]=1u8
        px[11usize]=570i32; py[11usize]=0i32;       on[11usize]=1u8
        ends[0usize] = 11usize
        write_simple_glyph(glyf, gpos, 1usize, ends, px, py, on, 12usize)
      }
    }

    // gid=23: compound glyph (base gid=6 'E' + acute accent gid=24 shifted up)
    goffs[23usize] = gpos[0usize]
    write_compound_glyph(glyf, gpos, 6u32, 0i32, 0i32, 24u32, 180i32, 790i32)

    // gid=24: acute accent
    goffs[24usize] = gpos[0usize]
    px[0usize]=0i32;   py[0usize]=0i32;   on[0usize]=1u8
    px[1usize]=120i32; py[1usize]=160i32; on[1usize]=1u8
    px[2usize]=210i32; py[2usize]=130i32; on[2usize]=1u8
    px[3usize]=60i32;  py[3usize]=-20i32; on[3usize]=1u8
    ends[0usize] = 3usize
    write_simple_glyph(glyf, gpos, 1usize, ends, px, py, on, 4usize)

    // gid=25: double-curved 'g'-like glyph with descender
    goffs[25usize] = gpos[0usize]
    px[0usize]=300i32; py[0usize]=-180i32; on[0usize]=1u8
    px[1usize]=80i32;  py[1usize]=-180i32; on[1usize]=0u8
    px[2usize]=80i32;  py[2usize]=120i32;  on[2usize]=1u8
    px[3usize]=80i32;  py[3usize]=560i32;  on[3usize]=0u8
    px[4usize]=300i32; py[4usize]=560i32;  on[4usize]=1u8
    px[5usize]=540i32; py[5usize]=560i32;  on[5usize]=0u8
    px[6usize]=540i32; py[6usize]=120i32;  on[6usize]=1u8
    px[7usize]=540i32; py[7usize]=-180i32; on[7usize]=0u8
    px[8usize]=300i32; py[8usize]=120i32;  on[8usize]=1u8
    px[9usize]=430i32; py[9usize]=120i32;  on[9usize]=0u8
    px[10usize]=430i32; py[10usize]=300i32; on[10usize]=1u8
    px[11usize]=430i32; py[11usize]=450i32; on[11usize]=0u8
    px[12usize]=300i32; py[12usize]=450i32; on[12usize]=1u8
    px[13usize]=180i32; py[13usize]=450i32; on[13usize]=0u8
    px[14usize]=180i32; py[14usize]=300i32; on[14usize]=1u8
    px[15usize]=180i32; py[15usize]=120i32; on[15usize]=0u8
    ends[0usize] = 7usize; ends[1usize] = 15usize
    write_simple_glyph(glyf, gpos, 2usize, ends, px, py, on, 16usize)

    goffs[num_g] = gpos[0usize]
    let glyf_len: usize = gpos[0usize]

    // Build individual tables in separate buffers, then assemble SFNT
    // 1. head (54 bytes)
    let mut t_head = alloc<u8>(64usize) in tr
    for i in 0usize..64usize { t_head[i] = 0u8 }
    write_u32_be(t_head, 0usize, 65536u32)      // version 1.0
    write_u32_be(t_head, 4usize, 65536u32)      // fontRevision
    write_u32_be(t_head, 12usize, 1594834165u32) // magic 0x5F0F3CF5
    write_u16_be(t_head, 18usize, 1000u32)      // unitsPerEm
    write_u16_be(t_head, 36usize, 60u32)        // xMin
    write_u16_be(t_head, 38usize, 65356u32)     // yMin = -180
    write_u16_be(t_head, 40usize, 660u32)       // xMax
    write_u16_be(t_head, 42usize, 980u32)       // yMax
    write_u16_be(t_head, 50usize, if use_long_loca { 1u32 } else { 0u32 })

    // 2. hhea (36 bytes)
    let mut t_hhea = alloc<u8>(40usize) in tr
    for i in 0usize..40usize { t_hhea[i] = 0u8 }
    write_u32_be(t_hhea, 0usize, 65536u32)
    write_u16_be(t_hhea, 4usize, 820u32)   // ascent
    write_u16_be(t_hhea, 6usize, 65336u32) // descent = -200
    write_u16_be(t_hhea, 8usize, 80u32)    // lineGap
    write_u16_be(t_hhea, 10usize, 700u32)  // advanceWidthMax
    write_u16_be(t_hhea, 34usize, num_g as u32) // numberOfHMetrics

    // 3. maxp (6 bytes)
    let mut t_maxp = alloc<u8>(8usize) in tr
    for i in 0usize..8usize { t_maxp[i] = 0u8 }
    write_u32_be(t_maxp, 0usize, 65536u32)
    write_u16_be(t_maxp, 4usize, num_g as u32)

    // 4. hmtx (num_g * 4 bytes)
    let hmtx_len: usize = num_g * 4usize
    let mut t_hmtx = alloc<u8>(hmtx_len + 4usize) in tr
    for g in 0usize..num_g {
      let adv: u32 = if g == 1usize { 320u32 } else { 640u32 + ((g % 5usize) as u32) * 15u32 }
      let lsb: u32 = if g == 1usize { 0u32 } else { 60u32 }
      write_u16_be(t_hmtx, g * 4usize, adv)
      write_u16_be(t_hmtx, g * 4usize + 2usize, lsb)
    }

    // 5. loca
    let loca_len: usize = if use_long_loca { (num_g + 1usize) * 4usize } else { (num_g + 1usize) * 2usize }
    let mut t_loca = alloc<u8>(loca_len + 4usize) in tr
    for g in 0usize..(num_g + 1usize) {
      if use_long_loca {
        write_u32_be(t_loca, g * 4usize, goffs[g] as u32)
      } else {
        write_u16_be(t_loca, g * 2usize, (goffs[g] / 2usize) as u32)
      }
    }

    // 6. cmap (Format 4, optionally plus Format 12)
    // Segments: space(32->1), 'A'..'U'(65..85 -> 2..22), 'g'(103->25), E-acute(201->23)
    let mut t_cmap = alloc<u8>(256usize) in tr
    for i in 0usize..256usize { t_cmap[i] = 0u8 }
    let nsub: usize = if use_fmt12 { 2usize } else { 1usize }
    write_u16_be(t_cmap, 0usize, 0u32)
    write_u16_be(t_cmap, 2usize, nsub as u32)
    let f4_off: usize = 4usize + nsub * 8usize
    // Subtable 0: Platform 3, Enc 1 -> Format 4
    write_u16_be(t_cmap, 4usize, 3u32)
    write_u16_be(t_cmap, 6usize, 1u32)
    write_u32_be(t_cmap, 8usize, f4_off as u32)
    // Format 4: 5 segments (32, 65..85, 103, 201, 0xFFFF)
    let seg_cnt: usize = 5usize
    let seg_x2: usize = seg_cnt * 2usize
    let f4_len: usize = 16usize + seg_cnt * 8usize
    write_u16_be(t_cmap, f4_off, 4u32)
    write_u16_be(t_cmap, f4_off + 2usize, f4_len as u32)
    write_u16_be(t_cmap, f4_off + 4usize, 0u32)
    write_u16_be(t_cmap, f4_off + 6usize, seg_x2 as u32)
    write_u16_be(t_cmap, f4_off + 8usize, 8u32)
    write_u16_be(t_cmap, f4_off + 10usize, 2u32)
    write_u16_be(t_cmap, f4_off + 12usize, 2u32)
    let e_b: usize = f4_off + 14usize
    let s_b: usize = e_b + seg_x2 + 2usize
    let d_b: usize = s_b + seg_x2
    // endCode
    write_u16_be(t_cmap, e_b + 0usize, 32u32)
    write_u16_be(t_cmap, e_b + 2usize, 85u32)
    write_u16_be(t_cmap, e_b + 4usize, 103u32)
    write_u16_be(t_cmap, e_b + 6usize, 201u32)
    write_u16_be(t_cmap, e_b + 8usize, 65535u32)
    // startCode
    write_u16_be(t_cmap, s_b + 0usize, 32u32)
    write_u16_be(t_cmap, s_b + 2usize, 65u32)
    write_u16_be(t_cmap, s_b + 4usize, 103u32)
    write_u16_be(t_cmap, s_b + 6usize, 201u32)
    write_u16_be(t_cmap, s_b + 8usize, 65535u32)
    // idDelta (mod 65536)
    write_u16_be(t_cmap, d_b + 0usize, (65536i32 + 1i32 - 32i32) as u32)
    write_u16_be(t_cmap, d_b + 2usize, (65536i32 + 2i32 - 65i32) as u32)
    write_u16_be(t_cmap, d_b + 4usize, (65536i32 + 25i32 - 103i32) as u32)
    write_u16_be(t_cmap, d_b + 6usize, (65536i32 + 23i32 - 201i32) as u32)
    write_u16_be(t_cmap, d_b + 8usize, 1u32)

    let mut cmap_len: usize = f4_off + f4_len
    if use_fmt12 {
      let f12_off: usize = (cmap_len + 3usize) & wrapping_sub(0usize, 4usize)
      write_u16_be(t_cmap, 12usize, 3u32)
      write_u16_be(t_cmap, 14usize, 10u32)
      write_u32_be(t_cmap, 16usize, f12_off as u32)
      let ng: usize = 5usize
      let f12_len: usize = 16usize + ng * 12usize
      write_u16_be(t_cmap, f12_off, 12u32)
      write_u32_be(t_cmap, f12_off + 4usize, f12_len as u32)
      write_u32_be(t_cmap, f12_off + 12usize, ng as u32)
      let gb: usize = f12_off + 16usize
      // Group 0: space 32->1
      write_u32_be(t_cmap, gb + 0usize, 32u32); write_u32_be(t_cmap, gb + 4usize, 32u32); write_u32_be(t_cmap, gb + 8usize, 1u32)
      // Group 1: 'A'..'U' 65..85 -> 2
      write_u32_be(t_cmap, gb + 12usize, 65u32); write_u32_be(t_cmap, gb + 16usize, 85u32); write_u32_be(t_cmap, gb + 20usize, 2u32)
      // Group 2: 'g' 103->25
      write_u32_be(t_cmap, gb + 24usize, 103u32); write_u32_be(t_cmap, gb + 28usize, 103u32); write_u32_be(t_cmap, gb + 32usize, 25u32)
      // Group 3: E-acute 201->23
      write_u32_be(t_cmap, gb + 36usize, 201u32); write_u32_be(t_cmap, gb + 40usize, 201u32); write_u32_be(t_cmap, gb + 44usize, 23u32)
      // Group 4: Astral Plane U+1D400 (Mathematical Bold A) -> 2
      write_u32_be(t_cmap, gb + 48usize, 119808u32); write_u32_be(t_cmap, gb + 52usize, 119808u32); write_u32_be(t_cmap, gb + 56usize, 2u32)
      cmap_len = f12_off + f12_len
    }

    // 7. kern (Format 0, 4 sorted pairs)
    let kern_len: usize = 4usize + 14usize + 4usize * 6usize
    let mut t_kern = alloc<u8>(64usize) in tr
    for i in 0usize..64usize { t_kern[i] = 0u8 }
    write_u16_be(t_kern, 0usize, 0u32) // ver
    write_u16_be(t_kern, 2usize, 1u32) // nTables
    write_u16_be(t_kern, 4usize, 0u32) // sub ver
    write_u16_be(t_kern, 6usize, (14usize + 4usize * 6usize) as u32)
    write_u16_be(t_kern, 8usize, 1u32) // coverage: fmt=0, horizontal=1
    write_u16_be(t_kern, 10usize, 4u32) // nPairs
    write_u16_be(t_kern, 12usize, 24u32) // searchRange
    write_u16_be(t_kern, 14usize, 2u32)  // entrySelector
    write_u16_be(t_kern, 16usize, 0u32)  // rangeShift
    // Pairs sorted by (left<<16)|right: (2,21) A-T=-45, (7,2) F-A=-55, (17,2) P-A=-60, (21,2) T-A=-70
    write_u16_be(t_kern, 18usize, 2u32);  write_u16_be(t_kern, 20usize, 21u32); write_u16_be(t_kern, 22usize, (65536i32 - 45i32) as u32)
    write_u16_be(t_kern, 24usize, 7u32);  write_u16_be(t_kern, 26usize, 2u32);  write_u16_be(t_kern, 28usize, (65536i32 - 55i32) as u32)
    write_u16_be(t_kern, 30usize, 17u32); write_u16_be(t_kern, 32usize, 2u32);  write_u16_be(t_kern, 34usize, (65536i32 - 60i32) as u32)
    write_u16_be(t_kern, 36usize, 21u32); write_u16_be(t_kern, 38usize, 2u32);  write_u16_be(t_kern, 40usize, (65536i32 - 70i32) as u32)

    // Assemble SFNT header + 8 sorted table records (cmap, glyf, head, hhea, hmtx, kern, loca, maxp)
    let nt: usize = 8usize
    write_u32_be(out, 0usize, 65536u32)
    write_u16_be(out, 4usize, nt as u32)
    write_u16_be(out, 6usize, 128u32)
    write_u16_be(out, 8usize, 3u32)
    write_u16_be(out, 10usize, 0u32)

    let mut cur: usize = 12usize + nt * 16usize
    let mut tags = alloc<u32>(8usize) in tr
    let mut lens = alloc<usize>(8usize) in tr
    let mut offs = alloc<usize>(8usize) in tr
    tags[0usize] = TAG_CMAP; lens[0usize] = cmap_len
    tags[1usize] = TAG_GLYF; lens[1usize] = glyf_len
    tags[2usize] = TAG_HEAD; lens[2usize] = 54usize
    tags[3usize] = TAG_HHEA; lens[3usize] = 36usize
    tags[4usize] = TAG_HMTX; lens[4usize] = hmtx_len
    tags[5usize] = TAG_KERN; lens[5usize] = kern_len
    tags[6usize] = TAG_LOCA; lens[6usize] = loca_len
    tags[7usize] = TAG_MAXP; lens[7usize] = 6usize

    for t in 0usize..8usize {
      offs[t] = cur
      let ln: usize = lens[t]
      let pad_len: usize = (ln + 3usize) & wrapping_sub(0usize, 4usize)
      if cur + pad_len > out.len() || cur + ln > out.len() { return 0usize }
      for j in 0usize..ln {
        let dst: usize = cur + j
        if dst >= out.len() { return 0usize }
        if t == 0usize {
          if j < t_cmap.len() { out[dst] = t_cmap[j] } else { return 0usize }
        } else if t == 1usize {
          if j < glyf.len() { out[dst] = glyf[j] } else { return 0usize }
        } else if t == 2usize {
          if j < t_head.len() { out[dst] = t_head[j] } else { return 0usize }
        } else if t == 3usize {
          if j < t_hhea.len() { out[dst] = t_hhea[j] } else { return 0usize }
        } else if t == 4usize {
          if j < t_hmtx.len() { out[dst] = t_hmtx[j] } else { return 0usize }
        } else if t == 5usize {
          if j < t_kern.len() { out[dst] = t_kern[j] } else { return 0usize }
        } else if t == 6usize {
          if j < t_loca.len() { out[dst] = t_loca[j] } else { return 0usize }
        } else {
          if j < t_maxp.len() { out[dst] = t_maxp[j] } else { return 0usize }
        }
      }
      for j in ln..pad_len { out[cur + j] = 0u8 }
      let cs: u32 = sfnt_table_checksum(out, cur, ln, t == 2usize)
      let rec: usize = 12usize + t * 16usize
      write_u32_be(out, rec, tags[t])
      write_u32_be(out, rec + 4usize, cs)
      write_u32_be(out, rec + 8usize, cur as u32)
      write_u32_be(out, rec + 12usize, ln as u32)
      cur = cur + pad_len
    }

    // Write head.checkSumAdjustment = 0xB1B0AFBA - full_file_sum
    let full_sum: u32 = sfnt_table_checksum(out, 0usize, cur, false)
    let adj: u32 = ((2981146554u64 + 4294967296u64 - (full_sum as u64)) & 4294967295u64) as u32
    write_u32_be(out, offs[2usize] + 8usize, adj)
    cur
  }
}

// ============================================================================
// 8. Workload Kernel: Parse + Flatten + 16x AA + Euclidean SDF + Shelf Pack
// ============================================================================

fn run_atlas_workload(
  font_data: &[u8], font_len: usize, px_size: usize,
  cps: &[u32], ncps: usize, atlas_w: usize,
  out_stats: &mut [i64]
) -> i32
  requires cps.len() >= ncps && out_stats.len() >= 6usize
{
  region wr {
    let mut meta = alloc<i64>(32usize) in wr
    let rc: i32 = parse_sfnt(font_data, font_len, meta)
    if rc != OK { return rc }

    let upem: f64 = meta[17usize] as f64
    let scale: f64 = (px_size as f64) / upem
    let pad: usize = 4usize

    let mut ox = alloc<f64>(MAX_OUTLINE_PTS) in wr
    let mut oy = alloc<f64>(MAX_OUTLINE_PTS) in wr
    let mut on_c = alloc<u8>(MAX_OUTLINE_PTS) in wr
    let mut c_ends = alloc<usize>(MAX_OUTLINE_CONTOURS) in wr
    let mut counts = alloc<usize>(2usize) in wr
    let mut sx0 = alloc<f64>(MAX_FLAT_SEGS) in wr
    let mut sy0 = alloc<f64>(MAX_FLAT_SEGS) in wr
    let mut sx1 = alloc<f64>(MAX_FLAT_SEGS) in wr
    let mut sy1 = alloc<f64>(MAX_FLAT_SEGS) in wr
    let mut nseg = alloc<usize>(1usize) in wr

    let mut aa_buf = alloc<u8>(MAX_GLYPH_DIM * MAX_GLYPH_DIM) in wr
    let mut sdf_buf = alloc<u8>(MAX_GLYPH_DIM * MAX_GLYPH_DIM) in wr
    let mut tile_w = alloc<usize>(ncps) in wr
    let mut tile_h = alloc<usize>(ncps) in wr
    let mut pack_x = alloc<usize>(ncps) in wr
    let mut pack_y = alloc<usize>(ncps) in wr

    let mut h: u64 = FNV_OFFSET
    let mut total_segs: i64 = 0i64
    let mut total_adv: i64 = 0i64
    let mut total_kern: i64 = 0i64
    let mut prev_gid: usize = 0usize

    for i in 0usize..ncps {
      let gid: usize = cmap_lookup(font_data, meta, cps[i])
      let adv: i32 = get_advance_width(font_data, meta, gid)
      let krn: i32 = if i > 0usize { get_kerning(font_data, meta, prev_gid, gid) } else { 0i32 }
      prev_gid = gid
      total_adv = total_adv + (adv as i64) + (krn as i64)
      total_kern = total_kern + (krn as i64)

      counts[0usize] = 0usize
      counts[1usize] = 0usize
      let erc: i32 = extract_glyph_outline(
        font_data, meta, gid,
        1.0f64, 0.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0i32,
        ox, oy, on_c, c_ends, counts
      )
      if erc != OK { return erc }

      let npts: usize = counts[0usize]
      let ncont: usize = counts[1usize]
      if npts == 0usize || ncont == 0usize {
        tile_w[i] = 2usize
        tile_h[i] = 2usize
        h = fnv1a_u64(h, gid as u64)
        continue
      }
      if npts > ox.len() || npts > oy.len() || ncont > c_ends.len() { return ERR_CAPACITY }

      let mut xmin: f64 = ox[0usize]
      let mut xmax: f64 = ox[0usize]
      let mut ymin: f64 = oy[0usize]
      let mut ymax: f64 = oy[0usize]
      for p in 1usize..npts {
        let xpv: f64 = ox[p]
        let ypv: f64 = oy[p]
        if xpv < xmin { xmin = xpv }
        if xpv > xmax { xmax = xpv }
        if ypv < ymin { ymin = ypv }
        if ypv > ymax { ymax = ypv }
      }
      let gw_i: i32 = ceil_i32((xmax - xmin) * scale) + (pad as i32) * 2i32
      let gh_i: i32 = ceil_i32((ymax - ymin) * scale) + (pad as i32) * 2i32
      let gw: usize = if gw_i < 2i32 { 2usize } else if (gw_i as usize) > MAX_GLYPH_DIM { MAX_GLYPH_DIM } else { gw_i as usize }
      let gh: usize = if gh_i < 2i32 { 2usize } else if (gh_i as usize) > MAX_GLYPH_DIM { MAX_GLYPH_DIM } else { gh_i as usize }
      let off_x: f64 = (pad as f64) - xmin * scale
      let off_y: f64 = (pad as f64) + ymax * scale

      flatten_outline_to_segs(ox, oy, on_c, c_ends, ncont, scale, off_x, off_y, 0.25f64, sx0, sy0, sx1, sy1, nseg)
      let ns: usize = nseg[0usize]
      total_segs = total_segs + (ns as i64)

      if aa_buf.len() < gw * gh || sdf_buf.len() < gw * gh || sx0.len() < ns || sy0.len() < ns || sx1.len() < ns || sy1.len() < ns {
        return ERR_BAD_MAGIC
      }
      rasterize_aa_16x(sx0, sy0, sx1, sy1, ns, gw, gh, aa_buf)
      compute_sdf_exact(sx0, sy0, sx1, sy1, ns, gw, gh, SDF_SPREAD, sdf_buf)

      tile_w[i] = gw
      tile_h[i] = gh
      h = fnv1a_u64(h, ((gw as u64) << 16u64) | (gh as u64))
      h = fnv1a_bytes(h, aa_buf, gw * gh)
      h = fnv1a_bytes(h, sdf_buf, gw * gh)
    }

    let atlas_h: i32 = pack_shelf_atlas(tile_w, tile_h, ncps, atlas_w, 1usize, pack_x, pack_y)
    if atlas_h < 0i32 { return ERR_CAPACITY }
    for i in 0usize..ncps {
      h = fnv1a_u64(h, ((pack_x[i] as u64) << 16u64) | (pack_y[i] as u64))
    }
    h = fnv1a_u64(h, total_adv as u64)

    out_stats[0usize] = h as i64
    out_stats[1usize] = total_segs
    out_stats[2usize] = atlas_h as i64
    out_stats[3usize] = total_adv
    out_stats[4usize] = total_kern
    out_stats[5usize] = meta[19usize]
    OK
  }
}

// ============================================================================
// 9. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Typography Atlas PNG
// ============================================================================

fn build_crc32_table(tbl: &mut [u32]) -> () {
  for n in 0usize..256usize {
    let mut c: u32 = n as u32
    for _k in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = 3988292384u32 ^ (c >> 1u32)
      } else {
        c = c >> 1u32
      }
    }
    tbl[n] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 4294967295u32
  for i in start..end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  c ^ 4294967295u32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  for i in 0usize..len {
    s1 = (s1 + (buf[i] as u32)) % 65521u32
    s2 = (s2 + s1) % 65521u32
  }
  (s2 << 16u32) | s1
}

fn bit_put(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], bits: u64, cnt: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  let mut a: u64 = acc[0usize]
  let mut n: u32 = nb[0usize]
  let mut p: usize = pos[0usize]
  let olen: usize = out.len()
  a = a | (bits << (n as u64))
  n = n + cnt
  while n >= 8u32 {
    if p < olen { out[p] = (a & 255u64) as u8 }
    p = p + 1usize
    a = a >> 8u64
    n = n - 8u32
  }
  acc[0usize] = a
  nb[0usize] = n
  pos[0usize] = p
}

fn rev_bits(v: u32, n: u32) -> u64 {
  let mut r: u32 = 0u32
  let mut x: u32 = v
  for _i in 0u32..n {
    r = (r << 1u32) | (x & 1u32)
    x = x >> 1u32
  }
  r as u64
}

fn emit_fixed_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], sym: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  if sym <= 143u32 {
    bit_put(out, pos, acc, nb, rev_bits(48u32 + sym, 8u32), 8u32)
  } else if sym <= 255u32 {
    bit_put(out, pos, acc, nb, rev_bits(400u32 + (sym - 144u32), 9u32), 9u32)
  } else if sym <= 279u32 {
    bit_put(out, pos, acc, nb, rev_bits(sym - 256u32, 7u32), 7u32)
  } else {
    bit_put(out, pos, acc, nb, rev_bits(192u32 + (sym - 280u32), 8u32), 8u32)
  }
}

fn emit_fixed_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  // Emit length symbol (3..258)
  let mut lsym: u32 = 257u32
  let mut lextra: u32 = 0u32
  let mut lbits: u32 = 0u32
  if mlen <= 10usize {
    lsym = 254u32 + (mlen as u32)
  } else if mlen <= 18usize {
    let d: u32 = (mlen - 11usize) as u32
    lsym = 265u32 + (d >> 1u32); lextra = d & 1u32; lbits = 1u32
  } else if mlen <= 34usize {
    let d: u32 = (mlen - 19usize) as u32
    lsym = 269u32 + (d >> 2u32); lextra = d & 3u32; lbits = 2u32
  } else if mlen <= 66usize {
    let d: u32 = (mlen - 35usize) as u32
    lsym = 273u32 + (d >> 3u32); lextra = d & 7u32; lbits = 3u32
  } else if mlen <= 130usize {
    let d: u32 = (mlen - 67usize) as u32
    lsym = 277u32 + (d >> 4u32); lextra = d & 15u32; lbits = 4u32
  } else if mlen <= 257usize {
    let d: u32 = (mlen - 131usize) as u32
    lsym = 281u32 + (d >> 5u32); lextra = d & 31u32; lbits = 5u32
  } else {
    lsym = 285u32
  }
  emit_fixed_lit(out, pos, acc, nb, lsym)
  if lbits > 0u32 { bit_put(out, pos, acc, nb, lextra as u64, lbits) }

  // Emit distance code (dist == 1 or 4 for fast RLE/RGBA repeat)
  let mut dcode: u32 = 0u32
  let mut dextra: u32 = 0u32
  let mut dbits: u32 = 0u32
  if dist == 1usize { dcode = 0u32 }
  else if dist == 2usize { dcode = 1u32 }
  else if dist == 3usize { dcode = 2u32 }
  else if dist == 4usize { dcode = 3u32 }
  else {
    let mut b: u32 = 1u32
    let mut base: usize = 5usize
    let mut span: usize = 2usize
    dcode = 4u32
    while dist >= base + span * 2usize {
      base = base + span * 2usize
      span = span * 2usize
      b = b + 1u32
      dcode = dcode + 2u32
    }
    if dist >= base + span {
      dcode = dcode + 1u32
      dextra = (dist - base - span) as u32
    } else {
      dextra = (dist - base) as u32
    }
    dbits = b
  }
  bit_put(out, pos, acc, nb, rev_bits(dcode, 5u32), 5u32)
  if dbits > 0u32 { bit_put(out, pos, acc, nb, dextra as u64, dbits) }
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> usize
  requires rgba.len() >= w * h * 4usize
  requires out.len() >= w * h * 4usize + 65536usize
{
  region pr {
    let mut crc_tbl = alloc<u32>(256usize) in pr
    build_crc32_table(crc_tbl)

    let stride: usize = w * 4usize
    let stride_p1: usize = stride + 1usize
    let raw_len: usize = h * stride_p1
    let rgba_len: usize = rgba.len()
    let mut raw = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let dst: usize = y * stride_p1
      let src: usize = y * stride
      if src + stride > rgba_len { return 0usize }
      if dst < raw_len { raw[dst] = 1u8 } // Sub filter for high compression
      for x in 0usize..stride {
        let sx: usize = src + x
        if sx >= rgba_len { return 0usize }
        let cur: u8 = rgba[sx]
        let left: u8 = if x >= 4usize {
          let lx: usize = sx - 4usize
          if lx < rgba_len { rgba[lx] } else { 0u8 }
        } else { 0u8 }
        let dx: usize = dst + 1usize + x
        if dx < raw_len { raw[dx] = (((cur as i32) - (left as i32)) & 255i32) as u8 }
      }
    }

    // PNG signature
    let olen: usize = out.len()
    if olen < 65536usize { return 0usize }
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8;  out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    // IHDR
    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    let p1: usize = p + 1usize; let p2: usize = p + 2usize; let p3: usize = p + 3usize
    if p3 >= olen { return 0usize }
    out[p] = 73u8; out[p1] = 72u8; out[p2] = 68u8; out[p3] = 82u8; p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    let q1: usize = p + 1usize; let q2: usize = p + 2usize; let q3: usize = p + 3usize; let q4: usize = p + 4usize
    if q4 >= olen { return 0usize }
    out[p] = 8u8; out[q1] = 6u8; out[q2] = 0u8; out[q3] = 0u8; out[q4] = 0u8; p = p + 5usize
    let ihdr_crc: u32 = crc32_range(crc_tbl, out, ihdr_s, p)
    write_u32_be(out, p, ihdr_crc); p = p + 4usize

    // IDAT (Fixed Huffman + fast RLE/4-byte-stride/row-stride LZ77)
    let idat_len_pos: usize = p; p = p + 4usize
    let idat_s: usize = p
    let r1: usize = p + 1usize; let r2: usize = p + 2usize; let r3: usize = p + 3usize
    if r3 >= olen { return 0usize }
    out[p] = 73u8; out[r1] = 68u8; out[r2] = 65u8; out[r3] = 84u8; p = p + 4usize
    let z_start: usize = p
    let z1: usize = p + 1usize
    if z1 >= olen { return 0usize }
    out[p] = 120u8; out[z1] = 1u8; p = p + 2usize

    let mut pos_a = alloc<usize>(1usize) in pr
    let mut acc_a = alloc<u64>(1usize) in pr
    let mut nb_a = alloc<u32>(1usize) in pr
    pos_a[0usize] = p; acc_a[0usize] = 0u64; nb_a[0usize] = 0u32
    // BFINAL=1, BTYPE=01 (fixed Huffman)
    bit_put(out, pos_a, acc_a, nb_a, 3u64, 3u32)

    let mut i: usize = 0usize
    let row_d: usize = stride + 1usize
    while i < raw_len {
      let mut best_l: usize = 0usize
      let mut best_d: usize = 1usize
      let max_m: usize = if raw_len - i < 258usize { raw_len - i } else { 258usize }
      if max_m >= 3usize {
        if i >= 1usize {
          let mut ml: usize = 0usize
          while ml < max_m && raw[i + ml] == raw[i - 1usize + ml] { ml = ml + 1usize }
          if ml > best_l { best_l = ml; best_d = 1usize }
        }
        if best_l < 16usize && i >= 4usize {
          let mut ml: usize = 0usize
          while ml < max_m && raw[i + ml] == raw[i - 4usize + ml] { ml = ml + 1usize }
          if ml > best_l { best_l = ml; best_d = 4usize }
        }
        if best_l < 16usize && i >= row_d {
          let mut ml: usize = 0usize
          while ml < max_m && raw[i + ml] == raw[i - row_d + ml] { ml = ml + 1usize }
          if ml > best_l { best_l = ml; best_d = row_d }
        }
      }
      if best_l >= 3usize {
        emit_fixed_match(out, pos_a, acc_a, nb_a, best_l, best_d)
        i = i + best_l
      } else {
        emit_fixed_lit(out, pos_a, acc_a, nb_a, raw[i] as u32)
        i = i + 1usize
      }
    }
    emit_fixed_lit(out, pos_a, acc_a, nb_a, 256u32)
    if nb_a[0usize] > 0u32 {
      let wp: usize = pos_a[0usize]
      if wp >= olen { return 0usize }
      out[wp] = (acc_a[0usize] & 255u64) as u8
      pos_a[0usize] = wp + 1usize
    }
    p = pos_a[0usize]
    let adler: u32 = png_adler32(raw, raw_len)
    write_u32_be(out, p, adler); p = p + 4usize
    let idat_payload_len: usize = p - z_start
    write_u32_be(out, idat_len_pos, idat_payload_len as u32)
    let idat_crc: u32 = crc32_range(crc_tbl, out, idat_s, p)
    write_u32_be(out, p, idat_crc); p = p + 4usize

    // IEND
    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    let e1: usize = p + 1usize; let e2: usize = p + 2usize; let e3: usize = p + 3usize
    if e3 >= olen { return 0usize }
    out[p] = 73u8; out[e1] = 69u8; out[e2] = 78u8; out[e3] = 68u8; p = p + 4usize
    let iend_crc: u32 = crc32_range(crc_tbl, out, iend_s, p)
    write_u32_be(out, p, iend_crc); p = p + 4usize
    p
  }
}

fn blend_px(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, r: u8, g: u8, b: u8, a: u8) -> ()
  requires img.len() >= w * h * 4usize
{
  if x < 0i32 || y < 0i32 || (x as usize) >= w || (y as usize) >= h || a == 0u8 { return }
  let off: usize = ((y as usize) * w + (x as usize)) * 4usize
  let o1: usize = off + 1usize
  let o2: usize = off + 2usize
  let o3: usize = off + 3usize
  if o3 >= img.len() { return }
  let af: u32 = a as u32
  let inv: u32 = 255u32 - af
  img[off] = (((r as u32) * af + (img[off] as u32) * inv) / 255u32) as u8
  img[o1]  = (((g as u32) * af + (img[o1] as u32) * inv) / 255u32) as u8
  img[o2]  = (((b as u32) * af + (img[o2] as u32) * inv) / 255u32) as u8
  img[o3]  = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> ()
  requires img.len() >= w * h * 4usize
{
  for dy in 0i32..rh {
    for dx in 0i32..rw {
      blend_px(img, w, h, x0 + dx, y0 + dy, r, g, b, a)
    }
  }
}

fn stroke_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> ()
  requires img.len() >= w * h * 4usize
{
  for dx in 0i32..rw {
    blend_px(img, w, h, x0 + dx, y0, r, g, b, a)
    blend_px(img, w, h, x0 + dx, y0 + rh - 1i32, r, g, b, a)
  }
  for dy in 0i32..rh {
    blend_px(img, w, h, x0, y0 + dy, r, g, b, a)
    blend_px(img, w, h, x0 + rw - 1i32, y0 + dy, r, g, b, a)
  }
}

fn draw_line(img: &mut [u8], w: usize, h: usize, x0: f64, y0: f64, x1: f64, y1: f64, r: u8, g: u8, b: u8, a: u8, thick: i32) -> ()
  requires img.len() >= w * h * 4usize
{
  let dx: f64 = x1 - x0
  let dy: f64 = y1 - y0
  let steps_f: f64 = max_f64(abs_f64(dx), abs_f64(dy))
  let steps: i32 = if steps_f < 1.0f64 { 1i32 } else { ceil_i32(steps_f) }
  let inv: f64 = 1.0f64 / (steps as f64)
  for s in 0i32..(steps + 1i32) {
    let t: f64 = (s as f64) * inv
    let px: i32 = round_i32(x0 + dx * t)
    let py: i32 = round_i32(y0 + dy * t)
    if thick <= 1i32 {
      blend_px(img, w, h, px, py, r, g, b, a)
    } else {
      for oy in -1i32..2i32 {
        for ox in -1i32..2i32 {
          blend_px(img, w, h, px + ox, py + oy, r, g, b, a)
        }
      }
    }
  }
}

fn draw_circle(img: &mut [u8], w: usize, h: usize, cx: i32, cy: i32, rad: i32, r: u8, g: u8, b: u8, a: u8) -> ()
  requires img.len() >= w * h * 4usize
{
  let r2: i32 = rad * rad
  for dy in (0i32 - rad)..(rad + 1i32) {
    for dx in (0i32 - rad)..(rad + 1i32) {
      if dx * dx + dy * dy <= r2 {
        blend_px(img, w, h, cx + dx, cy + dy, r, g, b, a)
      }
    }
  }
}

// Render real TTF string directly onto RGBA canvas using our own 16x AA rasterizer!
fn draw_ttf_string(
  img: &mut [u8], img_w: usize, img_h: usize,
  font_data: &[u8], meta: &[i64],
  text: str, px_size: f64, start_x: f64, baseline_y: f64,
  r: u8, g: u8, b: u8,
  ox: &mut [f64], oy: &mut [f64], on_c: &mut [u8], c_ends: &mut [usize], counts: &mut [usize],
  sx0: &mut [f64], sy0: &mut [f64], sx1: &mut [f64], sy1: &mut [f64], nseg: &mut [usize],
  aa_buf: &mut [u8]
) -> f64
  requires img.len() >= img_w * img_h * 4usize
  requires ox.len() >= MAX_OUTLINE_PTS && oy.len() >= MAX_OUTLINE_PTS && on_c.len() >= MAX_OUTLINE_PTS
  requires c_ends.len() >= MAX_OUTLINE_CONTOURS
{
  if meta.len() < 32usize || counts.len() < 2usize || nseg.len() < 1usize || sx0.len() < MAX_FLAT_SEGS || sy0.len() < MAX_FLAT_SEGS || sx1.len() < MAX_FLAT_SEGS || sy1.len() < MAX_FLAT_SEGS {
    return start_x
  }
  let upem: f64 = meta[17usize] as f64
  let scale: f64 = px_size / upem
  let mut pen_x: f64 = start_x
  let mut prev_gid: usize = 0usize
  let n: usize = text.len()
  for i in 0usize..n {
    let cp: u32 = str_byte(text, i) as u32
    let gid: usize = cmap_lookup(font_data, meta, cp)
    if i > 0usize {
      pen_x = pen_x + (get_kerning(font_data, meta, prev_gid, gid) as f64) * scale
    }
    prev_gid = gid

    counts[0usize] = 0usize
    counts[1usize] = 0usize
    let rc: i32 = extract_glyph_outline(
      font_data, meta, gid,
      1.0f64, 0.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0i32,
      ox, oy, on_c, c_ends, counts
    )
    if rc == OK && counts[0usize] > 0usize && counts[1usize] > 0usize {
      let npts: usize = counts[0usize]
      if npts > ox.len() || npts > oy.len() { return start_x }
      let mut xmin: f64 = ox[0usize]; let mut xmax: f64 = ox[0usize]
      let mut ymin: f64 = oy[0usize]; let mut ymax: f64 = oy[0usize]
      for p in 1usize..npts {
        let xpv: f64 = ox[p]
        let ypv: f64 = oy[p]
        if xpv < xmin { xmin = xpv }
        if xpv > xmax { xmax = xpv }
        if ypv < ymin { ymin = ypv }
        if ypv > ymax { ymax = ypv }
      }
      let gx0: i32 = floor_i32(pen_x + xmin * scale) - 1i32
      let gy0: i32 = floor_i32(baseline_y - ymax * scale) - 1i32
      let gw_i: i32 = ceil_i32((xmax - xmin) * scale) + 3i32
      let gh_i: i32 = ceil_i32((ymax - ymin) * scale) + 3i32
      if gw_i > 0i32 && gh_i > 0i32 && (gw_i as usize) <= MAX_GLYPH_DIM && (gh_i as usize) <= MAX_GLYPH_DIM {
        let gw: usize = gw_i as usize
        let gh: usize = gh_i as usize
        let off_x: f64 = pen_x - (gx0 as f64)
        let off_y: f64 = baseline_y - (gy0 as f64)
        let ncont: usize = counts[1usize]
        if ncont > MAX_OUTLINE_CONTOURS { return start_x }
        flatten_outline_to_segs(ox, oy, on_c, c_ends, ncont, scale, off_x, off_y, 0.20f64, sx0, sy0, sx1, sy1, nseg)
        let ns: usize = nseg[0usize]
        if aa_buf.len() >= gw * gh && sx0.len() >= ns && sy0.len() >= ns && sx1.len() >= ns && sy1.len() >= ns {
          rasterize_aa_16x(sx0, sy0, sx1, sy1, ns, gw, gh, aa_buf)
          for py in 0usize..gh {
            let arow: usize = py * gw
            for px in 0usize..gw {
              let ai: usize = arow + px
              if ai >= aa_buf.len() { return start_x }
              let a: u8 = aa_buf[ai]
              if a > 0u8 {
                blend_px(img, img_w, img_h, gx0 + (px as i32), gy0 + (py as i32), r, g, b, a)
              }
            }
          }
        }
      }
    }
    pen_x = pen_x + (get_advance_width(font_data, meta, gid) as f64) * scale
  }
  pen_x
}

fn render_quantum_ttf_png(out_path_z: &[u8], font_path_z: &[u8], has_font_path: bool) -> i32 {
  region gr {
    let w: usize = 1600usize
    let h: usize = 900usize
    let mut font_data = alloc<u8>(MAX_FONT_BYTES) in gr
    let mut font_len: usize = 0usize

    if has_font_path {
      let rd: i64 = read_file_all(font_path_z, font_data, MAX_FONT_BYTES)
      if rd <= 0i64 { return ERR_IO }
      font_len = rd as usize
    } else {
      // Try live macOS Arial.ttf first, fallback to built-in synthetic TTF
      let mut sys_p = alloc<u8>(64usize) in gr
      let sp: str = "/System/Library/Fonts/Supplemental/Arial.ttf"
      let sp_len: usize = sp.len()
      if sp_len >= 64usize { return ERR_CAPACITY }
      for i in 0usize..sp_len { sys_p[i] = str_byte(sp, i) }
      sys_p[sp_len] = 0u8
      let rd: i64 = read_file_all(sys_p, font_data, MAX_FONT_BYTES)
      if rd > 0i64 {
        font_len = rd as usize
      } else {
        font_len = build_synthetic_ttf(font_data, true, true)
      }
    }

    let mut meta = alloc<i64>(32usize) in gr
    let prc: i32 = parse_sfnt(font_data, font_len, meta)
    if prc != OK { return prc }

    let mut img = alloc<u8>(w * h * 4usize) in gr
    // Phase Quantum deep space gradient background (#070913 -> #0c1228)
    for y in 0usize..h {
      let t: f64 = (y as f64) / (h as f64)
      let br: u8 = (7.0f64 + 6.0f64 * t) as u8
      let bg: u8 = (9.0f64 + 10.0f64 * t) as u8
      let bb: u8 = (19.0f64 + 22.0f64 * t) as u8
      for x in 0usize..w {
        let off: usize = (y * w + x) * 4usize
        img[off] = br; img[off + 1usize] = bg; img[off + 2usize] = bb; img[off + 3usize] = 255u8
      }
    }

    // Subtle background quantum grid
    for gx in 0usize..40usize {
      let x: i32 = (gx * 40usize) as i32
      for y in 0usize..h { blend_px(img, w, h, x, y as i32, 37u8, 99u8, 235u8, 16u8) }
    }
    for gy in 0usize..23usize {
      let y: i32 = (gy * 40usize) as i32
      for x in 0usize..w { blend_px(img, w, h, x as i32, y, 37u8, 99u8, 235u8, 16u8) }
    }

    // Scratch outline/raster buffers
    let mut ox = alloc<f64>(MAX_OUTLINE_PTS) in gr
    let mut oy = alloc<f64>(MAX_OUTLINE_PTS) in gr
    let mut on_c = alloc<u8>(MAX_OUTLINE_PTS) in gr
    let mut c_ends = alloc<usize>(MAX_OUTLINE_CONTOURS) in gr
    let mut counts = alloc<usize>(2usize) in gr
    let mut sx0 = alloc<f64>(MAX_FLAT_SEGS) in gr
    let mut sy0 = alloc<f64>(MAX_FLAT_SEGS) in gr
    let mut sx1 = alloc<f64>(MAX_FLAT_SEGS) in gr
    let mut sy1 = alloc<f64>(MAX_FLAT_SEGS) in gr
    let mut nseg = alloc<usize>(1usize) in gr
    let mut aa_buf = alloc<u8>(MAX_GLYPH_DIM * MAX_GLYPH_DIM) in gr
    let mut sdf_buf = alloc<u8>(MAX_GLYPH_DIM * MAX_GLYPH_DIM) in gr

    // Header bar
    fill_rect(img, w, h, 0i32, 0i32, 1600i32, 74i32, 11u8, 15u8, 34u8, 240u8)
    fill_rect(img, w, h, 0i32, 72i32, 1600i32, 2i32, 56u8, 189u8, 248u8, 190u8)
    let _hx1: f64 = draw_ttf_string(img, w, h, font_data, meta, "PHASE_TTF  //  PURE SAFE TRUETYPE & SDF ENGINE", 26.0f64, 32.0f64, 46.0f64, 56u8, 189u8, 248u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
    let _hx2: f64 = draw_ttf_string(img, w, h, font_data, meta, "16X ANALYTICAL AA  |  EUCLIDEAN SDF  |  0 UNSAFE", 17.0f64, 1110.0f64, 44.0f64, 168u8, 85u8, 247u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)

    // 4 Clean Non-Overlapping Panels:
    //   P1 (Top-Left):     x=28..788,  y=94..476  (760x382) - Rendered TTF Glyphs + Kerning Guides
    //   P2 (Top-Right):    x=812..1572, y=94..476 (760x382) - Euclidean SDF Distance Halo Heatmap
    //   P3 (Bottom-Left):  x=28..788,  y=498..876 (760x378) - Quadratic Bezier Control-Point Wireframe
    //   P4 (Bottom-Right): x=812..1572, y=498..876 (760x378) - Shelf-Packed Glyph Atlas (AA + SDF)
    fill_rect(img, w, h, 28i32, 94i32, 760i32, 382i32, 12u8, 17u8, 36u8, 225u8)
    stroke_rect(img, w, h, 28i32, 94i32, 760i32, 382i32, 37u8, 99u8, 235u8, 200u8)
    fill_rect(img, w, h, 812i32, 94i32, 760i32, 382i32, 12u8, 17u8, 36u8, 225u8)
    stroke_rect(img, w, h, 812i32, 94i32, 760i32, 382i32, 124u8, 58u8, 237u8, 200u8)
    fill_rect(img, w, h, 28i32, 498i32, 760i32, 378i32, 12u8, 17u8, 36u8, 225u8)
    stroke_rect(img, w, h, 28i32, 498i32, 760i32, 378i32, 34u8, 211u8, 238u8, 200u8)
    fill_rect(img, w, h, 812i32, 498i32, 760i32, 378i32, 12u8, 17u8, 36u8, 225u8)
    stroke_rect(img, w, h, 812i32, 498i32, 760i32, 378i32, 168u8, 85u8, 247u8, 200u8)

    // Panel Titles
    let _t1: f64 = draw_ttf_string(img, w, h, font_data, meta, "1. 16X ANALYTICAL AA & KERNING LAYOUT", 17.0f64, 48.0f64, 124.0f64, 56u8, 189u8, 248u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
    let _t2: f64 = draw_ttf_string(img, w, h, font_data, meta, "2. EUCLIDEAN SDF DISTANCE HALO HEATMAP", 17.0f64, 832.0f64, 124.0f64, 168u8, 85u8, 247u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
    let _t3: f64 = draw_ttf_string(img, w, h, font_data, meta, "3. QUADRATIC BEZIER CONTROL-POINT WIREFRAME", 17.0f64, 48.0f64, 528.0f64, 34u8, 211u8, 238u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
    let _t4: f64 = draw_ttf_string(img, w, h, font_data, meta, "4. SHELF-PACKED GLYPH ATLAS (AA + SDF)", 17.0f64, 832.0f64, 528.0f64, 168u8, 85u8, 247u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)

    // --- Panel 1: Large Crisp Rendered TTF Glyphs + Metric Guides ---
    // Baseline, cap-height, descender guides
    draw_line(img, w, h, 48.0f64, 275.0f64, 768.0f64, 275.0f64, 37u8, 99u8, 235u8, 140u8, 1i32)
    draw_line(img, w, h, 48.0f64, 178.0f64, 768.0f64, 178.0f64, 124u8, 58u8, 237u8, 90u8, 1i32)
    draw_line(img, w, h, 48.0f64, 304.0f64, 768.0f64, 304.0f64, 124u8, 58u8, 237u8, 90u8, 1i32)
    let _p1a: f64 = draw_ttf_string(img, w, h, font_data, meta, "Phase Q", 132.0f64, 58.0f64, 275.0f64, 224u8, 242u8, 254u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
    draw_line(img, w, h, 48.0f64, 412.0f64, 768.0f64, 412.0f64, 37u8, 99u8, 235u8, 120u8, 1i32)
    let _p1b: f64 = draw_ttf_string(img, w, h, font_data, meta, "AV To Wa  &  0123456789", 54.0f64, 58.0f64, 412.0f64, 56u8, 189u8, 248u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
    let _p1c: f64 = draw_ttf_string(img, w, h, font_data, meta, "KERN PAIRS ACTIVE  |  SFNT CHECKSUM VERIFIED", 14.0f64, 58.0f64, 456.0f64, 148u8, 163u8, 184u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)

    // --- Panel 2: Euclidean SDF Distance Halo Heatmap for Glyph 'Q' (or 'A') ---
    let mut sdf_gid: usize = cmap_lookup(font_data, meta, 81u32) // 'Q'
    if sdf_gid == 0usize { sdf_gid = cmap_lookup(font_data, meta, 65u32) }
    counts[0usize] = 0usize; counts[1usize] = 0usize
    let _src: i32 = extract_glyph_outline(font_data, meta, sdf_gid, 1.0f64, 0.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0i32, ox, oy, on_c, c_ends, counts)
    if counts[0usize] > 0usize && counts[1usize] > 0usize {
      let npts: usize = counts[0usize]
      if npts > ox.len() || npts > oy.len() { return ERR_CAPACITY }
      let mut xmin: f64 = ox[0usize]; let mut xmax: f64 = ox[0usize]
      let mut ymin: f64 = oy[0usize]; let mut ymax: f64 = oy[0usize]
      for p in 1usize..npts {
        let xpv: f64 = ox[p]
        let ypv: f64 = oy[p]
        if xpv < xmin { xmin = xpv }
        if xpv > xmax { xmax = xpv }
        if ypv < ymin { ymin = ypv }
        if ypv > ymax { ymax = ypv }
      }
      let sw: usize = 160usize
      let sh: usize = 152usize
      let sc: f64 = min_f64(104.0f64 / max_f64(xmax - xmin, 1.0f64), 104.0f64 / max_f64(ymax - ymin, 1.0f64))
      let ox_s: f64 = ((sw as f64) - (xmax - xmin) * sc) * 0.5f64 - xmin * sc
      let oy_s: f64 = ((sh as f64) + (ymax + ymin) * sc) * 0.5f64
      let ncont_s: usize = counts[1usize]
      if ncont_s > MAX_OUTLINE_CONTOURS { return ERR_CAPACITY }
      flatten_outline_to_segs(ox, oy, on_c, c_ends, ncont_s, sc, ox_s, oy_s, 0.25f64, sx0, sy0, sx1, sy1, nseg)
      let ns_sdf: usize = nseg[0usize]
      if sdf_buf.len() < sw * sh || sx0.len() < ns_sdf || sy0.len() < ns_sdf || sx1.len() < ns_sdf || sy1.len() < ns_sdf {
        return ERR_BAD_MAGIC
      }
      compute_sdf_exact(sx0, sy0, sx1, sy1, ns_sdf, sw, sh, 28.0f64, sdf_buf)

      // Blit 2x2 upscaled with Phase Quantum iso-contour halo colormap
      let bx: i32 = 852i32
      let by: i32 = 148i32
      for py in 0usize..sh {
        for px in 0usize..sw {
          let v: i32 = sdf_buf[py * sw + px] as i32
          let mut cr: u8 = 7u8; let mut cg: u8 = 9u8; let mut cb: u8 = 19u8
          if v >= 128i32 {
            // Inside glyph: bright cyan #22d3ee -> white core
            let t: f64 = ((v - 128i32) as f64) / 127.0f64
            cr = (34.0f64 + 190.0f64 * t) as u8
            cg = (211.0f64 + 40.0f64 * t) as u8
            cb = (238.0f64 + 17.0f64 * t) as u8
          } else {
            // Outside halo: #070913 -> #2563eb -> #7c3aed -> #a855f7
            let t: f64 = (v as f64) / 128.0f64
            if t < 0.5f64 {
              let u: f64 = t * 2.0f64
              cr = (7.0f64 + 30.0f64 * u) as u8
              cg = (9.0f64 + 90.0f64 * u) as u8
              cb = (19.0f64 + 216.0f64 * u) as u8
            } else {
              let u: f64 = (t - 0.5f64) * 2.0f64
              cr = (37.0f64 + 131.0f64 * u) as u8
              cg = (99.0f64 - 14.0f64 * u) as u8
              cb = (235.0f64 + 12.0f64 * u) as u8
            }
          }
          // Iso-distance contour rings (only in active distance band, not clamped 0/255)
          if v > 4i32 && v < 252i32 {
            let ring: i32 = (v - 128i32) % 16i32
            if ring == 0i32 || ring == 1i32 || ring == -1i32 {
              cr = 56u8; cg = 189u8; cb = 248u8
            }
          }
          if v >= 126i32 && v <= 130i32 {
            cr = 255u8; cg = 255u8; cb = 255u8
          }
          fill_rect(img, w, h, bx + (px as i32) * 2i32, by + (py as i32) * 2i32, 2i32, 2i32, cr, cg, cb, 255u8)
        }
      }
      stroke_rect(img, w, h, bx, by, (sw * 2usize) as i32, (sh * 2usize) as i32, 56u8, 189u8, 248u8, 180u8)

      // SDF Legend on right side of Panel 2
      let _lg1: f64 = draw_ttf_string(img, w, h, font_data, meta, "GLYPH: 'Q'", 20.0f64, 1210.0f64, 186.0f64, 224u8, 242u8, 254u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
      let _lg2: f64 = draw_ttf_string(img, w, h, font_data, meta, "EXACT EUCLIDEAN", 15.0f64, 1210.0f64, 222.0f64, 56u8, 189u8, 248u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
      let _lg3: f64 = draw_ttf_string(img, w, h, font_data, meta, "POINT-TO-SEGMENT", 15.0f64, 1210.0f64, 244.0f64, 56u8, 189u8, 248u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
      let _lg4: f64 = draw_ttf_string(img, w, h, font_data, meta, "WINDING SIGN", 15.0f64, 1210.0f64, 266.0f64, 168u8, 85u8, 247u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
      // Colorbar
      for cy in 0i32..140i32 {
        let t: f64 = 1.0f64 - (cy as f64) / 140.0f64
        let cr: u8 = if t > 0.5f64 { (34.0f64 + 190.0f64 * (t - 0.5f64) * 2.0f64) as u8 } else { (37.0f64 + 131.0f64 * t * 2.0f64) as u8 }
        let cg: u8 = if t > 0.5f64 { 211u8 } else { (99.0f64 - 14.0f64 * t * 2.0f64) as u8 }
        let cb: u8 = 238u8
        fill_rect(img, w, h, 1214i32, 296i32 + cy, 24i32, 1i32, cr, cg, cb, 255u8)
      }
      stroke_rect(img, w, h, 1214i32, 296i32, 24i32, 140i32, 56u8, 189u8, 248u8, 180u8)
      let _cb1: f64 = draw_ttf_string(img, w, h, font_data, meta, "+1.0 INSIDE", 13.0f64, 1248.0f64, 308.0f64, 34u8, 211u8, 238u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
      let _cb2: f64 = draw_ttf_string(img, w, h, font_data, meta, " 0.0 EDGE", 13.0f64, 1248.0f64, 370.0f64, 255u8, 255u8, 255u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
      let _cb3: f64 = draw_ttf_string(img, w, h, font_data, meta, "-1.0 HALO", 13.0f64, 1248.0f64, 434.0f64, 168u8, 85u8, 247u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
    }

    // --- Panel 3: Quadratic Bezier Control-Point Wireframe for 'g' ---
    let mut wf_gid: usize = cmap_lookup(font_data, meta, 103u32) // 'g'
    if wf_gid == 0usize { wf_gid = cmap_lookup(font_data, meta, 65u32) }
    counts[0usize] = 0usize; counts[1usize] = 0usize
    let _wrc: i32 = extract_glyph_outline(font_data, meta, wf_gid, 1.0f64, 0.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0i32, ox, oy, on_c, c_ends, counts)
    if counts[0usize] > 0usize && counts[1usize] > 0usize {
      let npts: usize = counts[0usize]
      let ncont: usize = counts[1usize]
      if npts > ox.len() || npts > oy.len() || npts > on_c.len() || ncont > c_ends.len() { return ERR_CAPACITY }
      let mut xmin: f64 = ox[0usize]; let mut xmax: f64 = ox[0usize]
      let mut ymin: f64 = oy[0usize]; let mut ymax: f64 = oy[0usize]
      for p in 1usize..npts {
        let xpv: f64 = ox[p]
        let ypv: f64 = oy[p]
        if xpv < xmin { xmin = xpv }
        if xpv > xmax { xmax = xpv }
        if ypv < ymin { ymin = ypv }
        if ypv > ymax { ymax = ypv }
      }
      let sc: f64 = min_f64(260.0f64 / max_f64(xmax - xmin, 1.0f64), 260.0f64 / max_f64(ymax - ymin, 1.0f64))
      let wx0: f64 = 240.0f64 - 0.5f64 * (xmax + xmin) * sc
      let wy0: f64 = 708.0f64 + 0.5f64 * (ymax + ymin) * sc

      // Draw control polygon hull lines in violet
      let mut cs: usize = 0usize
      for c in 0usize..ncont {
        let ce: usize = c_ends[c]
        if cs >= ox.len() || ce >= ox.len() { return ERR_BAD_GLYF }
        for p in cs..(ce + 1usize) {
          let np: usize = if p == ce { cs } else { p + 1usize }
          if p >= ox.len() || np >= ox.len() { return ERR_BAD_GLYF }
          draw_line(img, w, h, ox[p] * sc + wx0, wy0 - oy[p] * sc, ox[np] * sc + wx0, wy0 - oy[np] * sc, 124u8, 58u8, 237u8, 150u8, 1i32)
        }
        cs = ce + 1usize
      }

      // Draw flattened Bezier curve segments in bright cyan
      flatten_outline_to_segs(ox, oy, on_c, c_ends, ncont, sc, wx0, wy0, 0.25f64, sx0, sy0, sx1, sy1, nseg)
      let ns_wf: usize = nseg[0usize]
      if ns_wf > sx0.len() || ns_wf > sy0.len() || ns_wf > sx1.len() || ns_wf > sy1.len() { return ERR_CAPACITY }
      for s in 0usize..ns_wf {
        draw_line(img, w, h, sx0[s], sy0[s], sx1[s], sy1[s], 34u8, 211u8, 238u8, 255u8, 2i32)
      }

      // Draw on-curve points (cyan squares) and off-curve quadratic control points (purple circles)
      for p in 0usize..npts {
        let px: i32 = round_i32(ox[p] * sc + wx0)
        let py: i32 = round_i32(wy0 - oy[p] * sc)
        if on_c[p] != 0u8 {
          fill_rect(img, w, h, px - 4i32, py - 4i32, 8i32, 8i32, 56u8, 189u8, 248u8, 255u8)
        } else {
          draw_circle(img, w, h, px, py, 4i32, 168u8, 85u8, 247u8, 255u8)
        }
      }

      // Wireframe Legend on right side of Panel 3
      let _wl1: f64 = draw_ttf_string(img, w, h, font_data, meta, "GLYPH: 'g'", 20.0f64, 460.0f64, 594.0f64, 224u8, 242u8, 254u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
      fill_rect(img, w, h, 462i32, 626i32, 12i32, 12i32, 56u8, 189u8, 248u8, 255u8)
      let _wl2: f64 = draw_ttf_string(img, w, h, font_data, meta, "ON-CURVE VERTEX", 15.0f64, 486.0f64, 638.0f64, 56u8, 189u8, 248u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
      draw_circle(img, w, h, 468i32, 668i32, 6i32, 168u8, 85u8, 247u8, 255u8)
      let _wl3: f64 = draw_ttf_string(img, w, h, font_data, meta, "OFF-CURVE CONTROL", 15.0f64, 486.0f64, 674.0f64, 168u8, 85u8, 247u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
      fill_rect(img, w, h, 460i32, 704i32, 18i32, 4i32, 34u8, 211u8, 238u8, 255u8)
      let _wl4: f64 = draw_ttf_string(img, w, h, font_data, meta, "DE CASTELJAU CURVE", 15.0f64, 486.0f64, 712.0f64, 34u8, 211u8, 238u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
      fill_rect(img, w, h, 460i32, 740i32, 18i32, 3i32, 124u8, 58u8, 237u8, 200u8)
      let _wl5: f64 = draw_ttf_string(img, w, h, font_data, meta, "CONTROL POLYGON", 15.0f64, 486.0f64, 748.0f64, 148u8, 163u8, 184u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
      let _wl6: f64 = draw_ttf_string(img, w, h, font_data, meta, "FLATNESS TOL = 0.25 PX", 14.0f64, 460.0f64, 804.0f64, 148u8, 163u8, 184u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)
    }

    // --- Panel 4: Shelf-Packed Glyph Atlas Preview (AA on left, SDF on right) ---
    let atlas_chars: str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789&@#%$+"
    let na: usize = atlas_chars.len()
    let mut aw = alloc<usize>(na) in gr
    let mut ah = alloc<usize>(na) in gr
    let mut ax = alloc<usize>(na) in gr
    let mut ay = alloc<usize>(na) in gr
    let a_scale: f64 = 38.0f64 / (meta[17usize] as f64)

    for i in 0usize..na {
      let cp: u32 = str_byte(atlas_chars, i) as u32
      let gid: usize = cmap_lookup(font_data, meta, cp)
      counts[0usize] = 0usize; counts[1usize] = 0usize
      let _rc: i32 = extract_glyph_outline(font_data, meta, gid, 1.0f64, 0.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0i32, ox, oy, on_c, c_ends, counts)
      if counts[0usize] > 0usize {
        let np_a: usize = counts[0usize]
        if np_a > ox.len() || np_a > oy.len() { return ERR_CAPACITY }
        let mut xmin: f64 = ox[0usize]; let mut xmax: f64 = ox[0usize]
        let mut ymin: f64 = oy[0usize]; let mut ymax: f64 = oy[0usize]
        for p in 1usize..np_a {
          let xpv: f64 = ox[p]
          let ypv: f64 = oy[p]
          if xpv < xmin { xmin = xpv }
          if xpv > xmax { xmax = xpv }
          if ypv < ymin { ymin = ypv }
          if ypv > ymax { ymax = ypv }
        }
        aw[i] = (ceil_i32((xmax - xmin) * a_scale) + 8i32) as usize
        ah[i] = (ceil_i32((ymax - ymin) * a_scale) + 8i32) as usize
      } else {
        aw[i] = 16usize; ah[i] = 16usize
      }
    }

    let _ph: i32 = pack_shelf_atlas(aw, ah, na, 704usize, 4usize, ax, ay)
    let px_base: i32 = 840i32
    let py_base: i32 = 554i32
    for i in 0usize..na {
      if ay[i] + ah[i] > 280usize { continue }
      let cp: u32 = str_byte(atlas_chars, i) as u32
      let gid: usize = cmap_lookup(font_data, meta, cp)
      counts[0usize] = 0usize; counts[1usize] = 0usize
      let _rc: i32 = extract_glyph_outline(font_data, meta, gid, 1.0f64, 0.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0i32, ox, oy, on_c, c_ends, counts)
      let gw: usize = aw[i]; let gh: usize = ah[i]
      let tx: i32 = px_base + (ax[i] as i32)
      let ty: i32 = py_base + (ay[i] as i32)
      stroke_rect(img, w, h, tx, ty, gw as i32, gh as i32, 37u8, 99u8, 235u8, 120u8)
      if counts[0usize] > 0usize && gw <= MAX_GLYPH_DIM && gh <= MAX_GLYPH_DIM {
        let np_b: usize = counts[0usize]
        let nc_b: usize = counts[1usize]
        if np_b > ox.len() || np_b > oy.len() || nc_b > c_ends.len() { return ERR_CAPACITY }
        let mut xmin: f64 = ox[0usize]; let mut ymax: f64 = oy[0usize]
        for p in 1usize..np_b {
          let xpv: f64 = ox[p]
          let ypv: f64 = oy[p]
          if xpv < xmin { xmin = xpv }
          if ypv > ymax { ymax = ypv }
        }
        flatten_outline_to_segs(ox, oy, on_c, c_ends, nc_b, a_scale, 4.0f64 - xmin * a_scale, 4.0f64 + ymax * a_scale, 0.25f64, sx0, sy0, sx1, sy1, nseg)
        let ns_a: usize = nseg[0usize]
        if sx0.len() >= ns_a && sy0.len() >= ns_a && sx1.len() >= ns_a && sy1.len() >= ns_a && sdf_buf.len() >= gw * gh && aa_buf.len() >= gw * gh {
          let show_sdf: bool = ax[i] >= 352usize
          if show_sdf {
            compute_sdf_exact(sx0, sy0, sx1, sy1, ns_a, gw, gh, 4.0f64, sdf_buf)
            for y in 0usize..gh {
              let row_b: usize = y * gw
              for x in 0usize..gw {
                let bi: usize = row_b + x
                if bi >= sdf_buf.len() { return ERR_CAPACITY }
                let v: u8 = sdf_buf[bi]
                let cr: u8 = if v >= 128u8 { 34u8 } else { ((v as u32) * 168u32 / 128u32) as u8 }
                let cg: u8 = if v >= 128u8 { 211u8 } else { ((v as u32) * 85u32 / 128u32) as u8 }
                let cb: u8 = if v >= 128u8 { 238u8 } else { ((v as u32) * 247u32 / 128u32) as u8 }
                blend_px(img, w, h, tx + (x as i32), ty + (y as i32), cr, cg, cb, 220u8)
              }
            }
          } else {
            rasterize_aa_16x(sx0, sy0, sx1, sy1, ns_a, gw, gh, aa_buf)
            for y in 0usize..gh {
              let row_b: usize = y * gw
              for x in 0usize..gw {
                let bi: usize = row_b + x
                if bi >= aa_buf.len() { return ERR_CAPACITY }
                let a: u8 = aa_buf[bi]
                if a > 0u8 {
                  blend_px(img, w, h, tx + (x as i32), ty + (y as i32), 224u8, 242u8, 254u8, a)
                }
              }
            }
          }
        }
      }
    }
    let _p4cap: f64 = draw_ttf_string(img, w, h, font_data, meta, "LEFT: 16X AA COVERAGE   |   RIGHT: EUCLIDEAN SDF TILES", 14.0f64, 840.0f64, 858.0f64, 148u8, 163u8, 184u8, ox, oy, on_c, c_ends, counts, sx0, sy0, sx1, sy1, nseg, aa_buf)

    let mut png_out = alloc<u8>(w * h * 4usize + 65536usize) in gr
    let plen: usize = encode_png_rgba8(img, w, h, png_out)
    write_file_all(out_path_z, png_out, plen)
  }
}

// ============================================================================
// 10. Parallel Bench Kernel, Selftest, Inspect, Atlas & Fail-Closed CLI
// ============================================================================

#tile(64)
fn bench_batches_par(
  n_batches: usize, px_size: usize,
  font_data: &[u8], font_len: usize,
  cps: &[u32], ncps: usize,
  b_hash: &mut [u64], b_segs: &mut [i64]
) -> ()
  requires b_hash.len() >= n_batches && b_segs.len() >= n_batches
{
  let total_slots: usize = if n_batches >= 64usize { n_batches } else { 64usize }
  if cps.len() < ncps { return () }
  par for idx in 0usize..total_slots {
    if idx < n_batches {
      region lr {
        let mut stats = alloc<i64>(6usize) in lr
        let eff_px: usize = px_size + (idx % 3usize) * 2usize
        let _rc: i32 = run_atlas_workload(font_data, font_len, eff_px, cps, ncps, 512usize, stats)
        b_hash[idx] = stats[0usize] as u64
        b_segs[idx] = stats[1usize]
      }
    }
  }
}

fn fill_bench_cps(cps: &mut [u32]) -> usize {
  // 24 glyphs: A..U (21), compound E-acute (201), 'g' (103), Astral U+1D400 (119808)
  for i in 0usize..21usize { cps[i] = (65usize + i) as u32 }
  cps[21usize] = 201u32
  cps[22usize] = 103u32
  cps[23usize] = 119808u32
  24usize
}

fn run_bench(n_batches: usize, px_size: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut font_data = alloc<u8>(32768usize) in br
    let font_len: usize = build_synthetic_ttf(font_data, true, true)
    let mut cps = alloc<u32>(32usize) in br
    let ncps: usize = fill_bench_cps(cps)
    if cps.len() < ncps { return ERR_BAD_MAGIC }
    let mut b_hash = alloc<u64>(n_batches) in br
    let mut b_segs = alloc<i64>(n_batches) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut stats = alloc<i64>(6usize) in br
      for idx in 0usize..n_batches {
        let eff_px: usize = px_size + (idx % 3usize) * 2usize
        let _rc: i32 = run_atlas_workload(font_data, font_len, eff_px, cps, ncps, 512usize, stats)
        b_hash[idx] = stats[0usize] as u64
        b_segs[idx] = stats[1usize]
      }
    } else {
      bench_batches_par(n_batches, px_size, font_data, font_len, cps, ncps, b_hash, b_segs)
    }
    let t1: u64 = now_ns()
    let inner_ms: f64 = ((t1 - t0) as f64) / 1000000.0f64

    let mut digest: u64 = FNV_OFFSET
    let mut total_segs: i64 = 0i64
    for i in 0usize..n_batches {
      digest = fnv1a_u64(digest, b_hash[i])
      total_segs = total_segs + b_segs[i]
    }

    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("phase_ttf bench")
    stdout_esc(color, "[0m")
    stdout_str(" batches=")
    stdout_u64(n_batches as u64)
    stdout_str(" glyphs=")
    stdout_u64((n_batches * ncps) as u64)
    stdout_str(" px=")
    stdout_u64(px_size as u64)
    stdout_str(" jobs=")
    stdout_u64(jobs as u64)
    stdout_str(" segs=")
    stdout_i64(total_segs)
    stdout_str(" inner_ms=")
    stdout_f64_2(inner_ms)
    stdout_str(" digest=")
    stdout_hex64(digest)
    stdout_str("\n")
    0i32
  }
}

fn run_selftest(color: bool) -> i32 {
  region sr {
    let mut passed: i64 = 0i64
    let mut dig: u64 = FNV_OFFSET
    let mut fbuf = alloc<u8>(32768usize) in sr
    let mut meta = alloc<i64>(32usize) in sr
    let mut stats = alloc<i64>(6usize) in sr
    let mut cps = alloc<u32>(32usize) in sr
    let ncps: usize = fill_bench_cps(cps)
    if cps.len() < ncps { return 1i32 }

    // 1. Short loca + Format 4 parse & checksum validation
    let l1: usize = build_synthetic_ttf(fbuf, false, false)
    if parse_sfnt(fbuf, l1, meta) == OK && meta[18usize] == 0i64 && meta[25usize] == 4i64 {
      passed = passed + 1i64
      dig = fnv1a_u64(dig, 101u64)
    }

    // 2. Long loca + Format 12 parse & astral codepoint lookup (U+1D400 -> gid 2)
    let l2: usize = build_synthetic_ttf(fbuf, true, true)
    if l2 < 4usize || l2 > 32768usize { return 1i32 }
    if parse_sfnt(fbuf, l2, meta) == OK && meta[18usize] == 1i64 && meta[25usize] == 12i64 && cmap_lookup(fbuf, meta, 119808u32) == 2usize {
      passed = passed + 1i64
      dig = fnv1a_u64(dig, 102u64)
    }

    // 3. Compound glyph (E-acute U+00C9 -> gid 23) combines 2 contours
    let mut ox = alloc<f64>(MAX_OUTLINE_PTS) in sr
    let mut oy = alloc<f64>(MAX_OUTLINE_PTS) in sr
    let mut on_c = alloc<u8>(MAX_OUTLINE_PTS) in sr
    let mut c_ends = alloc<usize>(MAX_OUTLINE_CONTOURS) in sr
    let mut counts = alloc<usize>(2usize) in sr
    counts[0usize] = 0usize; counts[1usize] = 0usize
    let gid_ec: usize = cmap_lookup(fbuf, meta, 201u32)
    if gid_ec == 23usize && extract_glyph_outline(fbuf, meta, gid_ec, 1.0f64, 0.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0i32, ox, oy, on_c, c_ends, counts) == OK && counts[1usize] == 2usize && counts[0usize] == 11usize {
      passed = passed + 1i64
      dig = fnv1a_u64(dig, counts[0usize] as u64)
    }

    // 4. Kerning Format 0 lookup (T-A = -70, A-T = -45)
    let k1: i32 = get_kerning(fbuf, meta, 21usize, 2usize)
    let k2: i32 = get_kerning(fbuf, meta, 2usize, 21usize)
    if k1 == -70i32 && k2 == -45i32 {
      passed = passed + 1i64
      dig = fnv1a_u64(dig, ((k1 + 1000i32) as u64) * 1000u64 + ((k2 + 1000i32) as u64))
    }

    // 5. Full atlas workload (flatten + 16x AA + Euclidean SDF + shelf pack)
    if run_atlas_workload(fbuf, l2, 32usize, cps, ncps, 512usize, stats) == OK && stats[1usize] > 200i64 && stats[2usize] > 0i64 {
      passed = passed + 1i64
      dig = fnv1a_u64(dig, stats[0usize] as u64)
    }

    // 6. Fail-closed: bad SFNT magic
    let mut bad = alloc<u8>(32768usize) in sr
    for i in 0usize..l2 { bad[i] = fbuf[i] }
    bad[0usize] = 66u8; bad[1usize] = 65u8; bad[2usize] = 68u8; bad[3usize] = 33u8
    if parse_sfnt(bad, l2, meta) == ERR_BAD_MAGIC { passed = passed + 1i64; dig = fnv1a_u64(dig, 106u64) }

    // 7. Fail-closed: truncated file
    if parse_sfnt(fbuf, l2 / 2usize, meta) == ERR_TRUNCATED { passed = passed + 1i64; dig = fnv1a_u64(dig, 107u64) }

    // 8. Fail-closed: corrupted table checksum
    for i in 0usize..l2 { bad[i] = fbuf[i] }
    bad[l2 - 4usize] = bad[l2 - 4usize] ^ 1u8
    if parse_sfnt(bad, l2, meta) == ERR_BAD_CHECKSUM { passed = passed + 1i64; dig = fnv1a_u64(dig, 108u64) }

    // 9. Fail-closed: OOB loca glyph offset (with updated checksum!)
    for i in 0usize..l2 { bad[i] = fbuf[i] }
    let _p9: i32 = parse_sfnt(fbuf, l2, meta)
    let loff: usize = meta[11usize] as usize
    let llen: usize = meta[12usize] as usize
    write_u32_be(bad, loff + 8usize, 999999u32)
    // Fix loca checksum in directory (record 6)
    let lcs: u32 = sfnt_table_checksum(bad, loff, llen, false)
    write_u32_be(bad, 12usize + 6usize * 16usize + 4usize, lcs)
    if parse_sfnt(bad, l2, meta) == ERR_BAD_LOCA { passed = passed + 1i64; dig = fnv1a_u64(dig, 109u64) }

    // 10. Fail-closed: invalid cmap subtable offset
    for i in 0usize..l2 { bad[i] = fbuf[i] }
    let coff: usize = meta[9usize] as usize
    let clen: usize = meta[10usize] as usize
    write_u32_be(bad, coff + 8usize, 999999u32)
    let ccs: u32 = sfnt_table_checksum(bad, coff, clen, false)
    write_u32_be(bad, 12usize + 0usize * 16usize + 4usize, ccs)
    if parse_sfnt(bad, l2, meta) == ERR_BAD_CMAP { passed = passed + 1i64; dig = fnv1a_u64(dig, 110u64) }

    // 11. Fail-closed: cyclic compound recursion depth (> MAX_COMPOUND_DEPTH)
    for i in 0usize..l2 { bad[i] = fbuf[i] }
    let _p11: i32 = parse_sfnt(bad, l2, meta)
    let mut rng = alloc<usize>(2usize) in sr
    let _r11: i32 = glyph_loca_range(bad, meta, 23usize, rng)
    let g23_pos: usize = (meta[13usize] as usize) + rng[0usize]
    // Point component 1 of gid=23 to itself (gid=23) -> infinite recursion caught!
    write_u16_be(bad, g23_pos + 12usize, 23u32)
    let gcs: u32 = sfnt_table_checksum(bad, meta[13usize] as usize, meta[14usize] as usize, false)
    write_u32_be(bad, 12usize + 1usize * 16usize + 4usize, gcs)
    counts[0usize] = 0usize; counts[1usize] = 0usize
    if parse_sfnt(bad, l2, meta) == OK && extract_glyph_outline(bad, meta, 23usize, 1.0f64, 0.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0i32, ox, oy, on_c, c_ends, counts) == ERR_COMPOUND_DEPTH {
      passed = passed + 1i64
      dig = fnv1a_u64(dig, 111u64)
    }

    // 12. 1c vs 15c parallel determinism (16 batches)
    let nb: usize = 16usize
    let mut h1 = alloc<u64>(nb) in sr
    let mut s1 = alloc<i64>(nb) in sr
    let mut h2 = alloc<u64>(nb) in sr
    let mut s2 = alloc<i64>(nb) in sr
    for idx in 0usize..nb {
      let _r: i32 = run_atlas_workload(fbuf, l2, 24usize + (idx % 3usize) * 2usize, cps, ncps, 512usize, stats)
      h1[idx] = stats[0usize] as u64; s1[idx] = stats[1usize]
    }
    bench_batches_par(nb, 24usize, fbuf, l2, cps, ncps, h2, s2)
    let mut same: bool = true
    for idx in 0usize..nb {
      if h1[idx] != h2[idx] || s1[idx] != s2[idx] { same = false }
    }
    if same {
      passed = passed + 1i64
      for idx in 0usize..nb { dig = fnv1a_u64(dig, h1[idx]) }
    }

    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("phase_ttf selftest")
    stdout_esc(color, "[0m")
    stdout_str(" passed=")
    stdout_i64(passed)
    stdout_str("/12 digest=")
    stdout_hex64(dig)
    stdout_str("\n")
    if passed == 12i64 { 0i32 } else { 1i32 }
  }
}

fn run_inspect(path_z: &[u8], color: bool) -> i32 {
  region ir {
    let mut buf = alloc<u8>(MAX_FONT_BYTES) in ir
    let flen: i64 = read_file_all(path_z, buf, MAX_FONT_BYTES)
    if flen <= 0i64 {
      stderr_str("error: ERR_IO cannot read font file\n")
      return 1i32
    }
    let mut meta = alloc<i64>(32usize) in ir
    let rc: i32 = parse_sfnt(buf, flen as usize, meta)
    if rc != OK {
      stderr_str("error: ")
      stderr_str(err_name(rc))
      stderr_str("\n")
      return 1i32
    }
    // Count simple, compound, empty glyphs
    let num_g: usize = meta[19usize] as usize
    let glyf_off: usize = meta[13usize] as usize
    let mut n_simple: i64 = 0i64
    let mut n_comp: i64 = 0i64
    let mut n_empty: i64 = 0i64
    let mut rng = alloc<usize>(2usize) in ir
    for g in 0usize..num_g {
      let _r: i32 = glyph_loca_range(buf, meta, g, rng)
      if rng[0usize] == rng[1usize] {
        n_empty = n_empty + 1i64
      } else {
        let nc: i32 = read_i16_be(buf, glyf_off + rng[0usize])
        if nc >= 0i32 { n_simple = n_simple + 1i64 } else { n_comp = n_comp + 1i64 }
      }
    }
    // Verify extracting a real compound glyph if present (e.g. U+00C9 'E-acute')
    let mut ox = alloc<f64>(MAX_OUTLINE_PTS) in ir
    let mut oy = alloc<f64>(MAX_OUTLINE_PTS) in ir
    let mut on_c = alloc<u8>(MAX_OUTLINE_PTS) in ir
    let mut c_ends = alloc<usize>(MAX_OUTLINE_CONTOURS) in ir
    let mut counts = alloc<usize>(2usize) in ir
    counts[0usize] = 0usize; counts[1usize] = 0usize
    let ec_gid: usize = cmap_lookup(buf, meta, 201u32)
    let erc: i32 = extract_glyph_outline(buf, meta, ec_gid, 1.0f64, 0.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0i32, ox, oy, on_c, c_ends, counts)
    if erc != OK {
      stderr_str("error: ")
      stderr_str(err_name(erc))
      stderr_str("\n")
      return 1i32
    }

    let mut dig: u64 = FNV_OFFSET
    dig = fnv1a_u64(dig, meta[17usize] as u64)
    dig = fnv1a_u64(dig, num_g as u64)
    dig = fnv1a_u64(dig, n_simple as u64)
    dig = fnv1a_u64(dig, n_comp as u64)
    dig = fnv1a_u64(dig, meta[27usize] as u64)
    dig = fnv1a_u64(dig, counts[0usize] as u64)

    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("phase_ttf inspect")
    stdout_esc(color, "[0m")
    stdout_str(" bytes=")
    stdout_i64(flen)
    stdout_str(" tables=")
    stdout_i64(meta[0usize])
    stdout_str(" upem=")
    stdout_i64(meta[17usize])
    stdout_str(" glyphs=")
    stdout_i64(meta[19usize])
    stdout_str(" simple=")
    stdout_i64(n_simple)
    stdout_str(" compound=")
    stdout_i64(n_comp)
    stdout_str(" cmap_fmt=")
    stdout_i64(meta[25usize])
    stdout_str(" kern_pairs=")
    stdout_i64(meta[27usize])
    stdout_str(" digest=")
    stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_atlas_cmd(path_z: &[u8], px_size: usize, color: bool) -> i32 {
  region ar {
    let mut buf = alloc<u8>(MAX_FONT_BYTES) in ar
    let flen: i64 = read_file_all(path_z, buf, MAX_FONT_BYTES)
    if flen <= 0i64 {
      stderr_str("error: ERR_IO cannot read font file\n")
      return 1i32
    }
    let sample: str = "Phase Quantum TTF AV To Wa 0123456789"
    let n: usize = sample.len()
    let mut cps = alloc<u32>(n + 1usize) in ar
    for i in 0usize..n { cps[i] = str_byte(sample, i) as u32 }
    cps[n] = 201u32 // include compound E-acute
    let mut stats = alloc<i64>(6usize) in ar
    let rc: i32 = run_atlas_workload(buf, flen as usize, px_size, cps, n + 1usize, 512usize, stats)
    if rc != OK {
      stderr_str("error: ")
      stderr_str(err_name(rc))
      stderr_str("\n")
      return 1i32
    }
    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("phase_ttf atlas")
    stdout_esc(color, "[0m")
    stdout_str(" px=")
    stdout_u64(px_size as u64)
    stdout_str(" glyphs=")
    stdout_u64((n + 1usize) as u64)
    stdout_str(" segs=")
    stdout_i64(stats[1usize])
    stdout_str(" atlas_h=")
    stdout_i64(stats[2usize])
    stdout_str(" adv=")
    stdout_i64(stats[3usize])
    stdout_str(" kern=")
    stdout_i64(stats[4usize])
    stdout_str(" digest=")
    stdout_hex64(stats[0usize] as u64)
    stdout_str("\n")
    0i32
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_ttf")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe TrueType Parser, 16x AA Rasterizer & SDF Atlas Engine\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_ttf selftest [--no-color]\n")
  stdout_str("  phase_ttf inspect <font.ttf> [--no-color]\n")
  stdout_str("  phase_ttf atlas <font.ttf> [--px N] [--no-color]\n")
  stdout_str("  phase_ttf render-png <out.png> [--font <font.ttf>] [--no-color]\n")
  stdout_str("  phase_ttf bench [--batches N] [--px N] [--jobs J] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc: usize = cli_arg_count() as usize
    let mut no_color: bool = has_no_color_env()
    let mut cmd: i32 = 0i32 // 1=selftest, 2=inspect, 3=atlas, 4=render-png, 5=bench, 6=help
    let mut batches: usize = 60usize
    let mut px_size: usize = 32usize
    let mut jobs: usize = 1usize
    let mut pos_path = alloc<u8>(1024usize) in mr
    let mut pos_len: usize = 0usize
    let mut font_path = alloc<u8>(1024usize) in mr
    let mut font_len: usize = 0usize
    let mut tmp = alloc<u8>(1024usize) in mr

    if argc < 2usize {
      stderr_str("error: missing command (try --help)\n")
      return 2i32
    }

    let n1: usize = cli_arg_bytes(1usize, tmp) as usize
    if bytes_eq_str(tmp, n1, "--help") || bytes_eq_str(tmp, n1, "-h") {
      cmd = 6i32
    } else if bytes_eq_str(tmp, n1, "selftest") {
      cmd = 1i32
    } else if bytes_eq_str(tmp, n1, "inspect") {
      cmd = 2i32
    } else if bytes_eq_str(tmp, n1, "atlas") {
      cmd = 3i32
    } else if bytes_eq_str(tmp, n1, "render-png") {
      cmd = 4i32
    } else if bytes_eq_str(tmp, n1, "bench") {
      cmd = 5i32
    } else {
      stderr_str("error: unknown command\n")
      return 2i32
    }

    let mut ai: usize = 2usize
    while ai < argc {
      let n: usize = cli_arg_bytes(ai, tmp) as usize
      if bytes_eq_str(tmp, n, "--no-color") {
        no_color = true
        ai = ai + 1usize
      } else if bytes_eq_str(tmp, n, "--batches") {
        if cmd != 5i32 || ai + 1usize >= argc { stderr_str("error: invalid --batches\n"); return 2i32 }
        let vn: usize = cli_arg_bytes(ai + 1usize, tmp) as usize
        let v: i64 = parse_usize_bytes(tmp, vn)
        if v <= 0i64 || v > 10000i64 { stderr_str("error: --batches out of range\n"); return 1i32 }
        batches = v as usize
        ai = ai + 2usize
      } else if bytes_eq_str(tmp, n, "--px") {
        if (cmd != 3i32 && cmd != 5i32) || ai + 1usize >= argc { stderr_str("error: invalid --px\n"); return 2i32 }
        let vn: usize = cli_arg_bytes(ai + 1usize, tmp) as usize
        let v: i64 = parse_usize_bytes(tmp, vn)
        if v < 8i64 || v > 128i64 { stderr_str("error: --px out of range\n"); return 1i32 }
        px_size = v as usize
        ai = ai + 2usize
      } else if bytes_eq_str(tmp, n, "--jobs") {
        if cmd != 5i32 || ai + 1usize >= argc { stderr_str("error: invalid --jobs\n"); return 2i32 }
        let vn: usize = cli_arg_bytes(ai + 1usize, tmp) as usize
        let v: i64 = parse_usize_bytes(tmp, vn)
        if v <= 0i64 || v > 64i64 { stderr_str("error: --jobs out of range\n"); return 1i32 }
        jobs = v as usize
        ai = ai + 2usize
      } else if bytes_eq_str(tmp, n, "--font") {
        if cmd != 4i32 || ai + 1usize >= argc { stderr_str("error: invalid --font\n"); return 2i32 }
        let vn: usize = cli_arg_bytes(ai + 1usize, tmp) as usize
        if vn == 0usize || vn >= 1023usize { stderr_str("error: bad --font path\n"); return 2i32 }
        for j in 0usize..vn { font_path[j] = tmp[j] }
        font_path[vn] = 0u8
        font_len = vn
        ai = ai + 2usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("error: unknown flag\n")
        return 2i32
      } else {
        if (cmd != 2i32 && cmd != 3i32 && cmd != 4i32) || pos_len > 0usize || n >= 1023usize {
          stderr_str("error: unexpected positional argument\n")
          return 2i32
        }
        for j in 0usize..n { pos_path[j] = tmp[j] }
        pos_path[n] = 0u8
        pos_len = n
        ai = ai + 1usize
      }
    }

    let color: bool = !no_color
    if cmd == 6i32 { print_help(color); return 0i32 }
    if cmd == 1i32 { return run_selftest(color) }
    if cmd == 2i32 {
      if pos_len == 0usize { stderr_str("error: inspect requires <font.ttf>\n"); return 2i32 }
      return run_inspect(pos_path, color)
    }
    if cmd == 3i32 {
      if pos_len == 0usize { stderr_str("error: atlas requires <font.ttf>\n"); return 2i32 }
      return run_atlas_cmd(pos_path, px_size, color)
    }
    if cmd == 4i32 {
      if pos_len == 0usize { stderr_str("error: render-png requires <out.png>\n"); return 2i32 }
      let rrc: i32 = render_quantum_ttf_png(pos_path, font_path, font_len > 0usize)
      if rrc != OK {
        stderr_str("error: ")
        stderr_str(err_name(rrc))
        stderr_str("\n")
        return 1i32
      }
      stdout_esc(color, "[38;2;56;189;248m")
      stdout_str("phase_ttf render-png")
      stdout_esc(color, "[0m")
      stdout_str(" ok 1600x900 RGBA8 DEFLATE\n")
      return 0i32
    }
    run_bench(batches, px_size, jobs, color)
  }
}
