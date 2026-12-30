use std::fs::{open_ro, read_fd_range, close_fd}

// phase_sed: Pure safe Phase streaming replacement for BSD /usr/bin/sed.
// Features:
//   - Flags: -n (suppress auto-print), -e script (multiple scripts), -E/-r (ERE regex),
//            combined flags (-nE, -En, -ne..., etc.), -- end of options, "-" stdin, file paths
//   - Commands: s/pat/rep/[g][p][i][N] (custom delimiter, &, \1-\9, \n), p, d, q, y/src/dst/
//   - Addresses: N (1-based line), $ (last line), /re/ (regex), N,M / ranges, ! negation
//   - Fast paths: 64-bit SWAR newline/literal scan, chunk-streaming literal s/pat/rep/g,
//     256-byte LUT for y///, zero-copy pass-through for unmodified lines
//   - General regex: Linear-time Thompson NFA / PikeVM (BRE & ERE, zero backtracking, O(M*N))
//   - Streaming 64 KiB buffered I/O with dynamic overflow line buffer (low flat RSS)
//   - Stops with an error on: invalid flags, missing -e, malformed s/// or y///, invalid regex/address,
//     undefined \1-\9 backref, missing input file -> rc=1, stdout=0 B, clear stderr, NO_COLOR=1
//   - Zero unsafe, zero unproven phasec verify contracts, libSystem.B.dylib only.

// Zero extern "C", zero unsafe: uses safe Phase runtime I/O and mmap builtins.

// ---------- Low-level buffer, stderr & file helpers ----------

fn b_push(out: &mut [u8], pos: usize, ch: u8) -> usize {
  if pos < out.len() {
    out[pos] = ch
    return pos + 1usize
  }
  return pos
}

fn b_push_str(out: &mut [u8], pos: usize, s: str) -> usize {
  let mut p: usize = pos
  let n: usize = s.len()
  let out_len: usize = out.len()
  let mut i: usize = 0usize
  while i < n && p < out_len {
    out[p] = str_byte(s, i)
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn b_push_bytes(out: &mut [u8], pos: usize, src: &[u8], off: usize, n: usize) -> usize
  requires off <= src.len()
  requires n <= src.len() - off
{
  let mut p: usize = pos
  let out_len: usize = out.len()
  let mut i: usize = 0usize
  while i < n && p < out_len {
    out[p] = src[off + i]
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn copy_bytes(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize)
  requires dst_off <= dst.len()
  requires len <= dst.len() - dst_off
  requires src_off <= src.len()
  requires len <= src.len() - src_off
{
  let mut i: usize = 0usize
  while i < len {
    dst[dst_off + i] = src[src_off + i]
    i = i + 1usize
  }
}

fn write_all_fd(fd: i32, buf: &[u8], off: usize, len: usize) -> bool
  requires off <= buf.len()
  requires len <= buf.len() - off
{
  let mut done: usize = 0usize
  while done < len {
    let idx: usize = off + done
    let rem: usize = len - done
    let wn: i64 = if fd == 1i32 {
      write_stdout_bytes(&buf[idx..(idx + rem)])
    } else {
      write_stderr_bytes(&buf[idx..(idx + rem)])
    }
    if wn <= 0i64 {
      return false
    }
    let w: usize = wn as usize
    if w > rem {
      return false
    }
    done = done + w
  }
  return true
}

fn open_readonly(path: &[u8], path_len: usize) -> i64
  requires path_len <= path.len()
{
  if path_len == 0usize || path_len >= 4096usize {
    return -1i64
  }
  let mut i: usize = 0usize
  while i < path_len {
    if path[i] == 0u8 {
      return -1i64
    }
    i = i + 1usize
  }
  return open_ro(&path[0usize..path_len]) as i64
}

fn read_src(handle: i64, _foff: i64, dst: &mut [u8], dst_off: usize, max_len: usize) -> i64
  requires dst_off <= dst.len()
  requires max_len <= dst.len() - dst_off
{
  if handle == -2i64 {
    return read_stdin_bytes(&mut dst[dst_off..(dst_off + max_len)])
  }
  return read_fd_range(handle as i32, &mut dst[dst_off..(dst_off + max_len)], max_len)
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  let _w: i64 = write_stderr_bytes(&errbuf[0..p])
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_sed: illegal option -- ")
  p = b_push(errbuf, p, bad)
  p = b_push_str(errbuf, p, "\nusage: phase_sed [-En] script [file ...]\n       phase_sed [-En] [-e script] ... [file ...]\n")
  let _w: i64 = write_stderr_bytes(&errbuf[0..p])
}

fn emit_file_err(errbuf: &mut [u8], path: &[u8], path_len: usize, msg: str)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_sed: ")
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, 10u8)
  let _w: i64 = write_stderr_bytes(&errbuf[0..p])
}

// ---------- ASCII & SWAR helpers ----------

#inline
fn ascii_lower(b: u8) -> u8 {
  if b >= 65u8 && b <= 90u8 {
    return b + 32u8
  }
  return b
}

// ---------- Strict RFC 3629 UTF-8 helpers ----------

fn utf8_has_non_ascii(buf: &[u8], off: usize, len: usize) -> bool
  requires off <= buf.len()
  requires len <= buf.len() - off
{
  let mut i: usize = 0usize
  while i < len {
    if buf[off + i] >= 128u8 {
      return true
    }
    i = i + 1usize
  }
  return false
}

// Decode one strict RFC 3629 UTF-8 codepoint at buf[pos..end].
// Sets out_len[0] to 1..4 on success, or returns 0xFFFFFFFF (4294967295u32) on invalid sequence.
fn utf8_decode_at(buf: &[u8], pos: usize, end: usize, out_len: &mut [usize]) -> u32
  requires pos <= end
  requires end <= buf.len()
{
  if out_len.len() == 0usize || pos >= end {
    if out_len.len() > 0usize { out_len[0] = 1usize }
    return 4294967295u32
  }
  let b0: u8 = buf[pos]
  if b0 < 128u8 {
    out_len[0] = 1usize
    return b0 as u32
  }
  if b0 < 194u8 || b0 > 244u8 {
    out_len[0] = 1usize
    return 4294967295u32
  }
  if b0 <= 223u8 {
    if pos + 2usize > end {
      out_len[0] = 1usize
      return 4294967295u32
    }
    let b1: u8 = buf[pos + 1usize]
    if b1 < 128u8 || b1 > 191u8 {
      out_len[0] = 1usize
      return 4294967295u32
    }
    out_len[0] = 2usize
    return (((b0 & 31u8) as u32) << 6u32) | ((b1 & 63u8) as u32)
  }
  if b0 <= 239u8 {
    if pos + 3usize > end {
      out_len[0] = 1usize
      return 4294967295u32
    }
    let b1: u8 = buf[pos + 1usize]
    let b2: u8 = buf[pos + 2usize]
    if b1 < 128u8 || b1 > 191u8 || b2 < 128u8 || b2 > 191u8 {
      out_len[0] = 1usize
      return 4294967295u32
    }
    // Reject overlong (< U+0800) and UTF-16 surrogates (U+D800..U+DFFF)
    if b0 == 224u8 && b1 < 160u8 {
      out_len[0] = 1usize
      return 4294967295u32
    }
    if b0 == 237u8 && b1 >= 160u8 {
      out_len[0] = 1usize
      return 4294967295u32
    }
    out_len[0] = 3usize
    return (((b0 & 15u8) as u32) << 12u32) | (((b1 & 63u8) as u32) << 6u32) | ((b2 & 63u8) as u32)
  }
  // 4-byte sequence (b0 in 240..244)
  if pos + 4usize > end {
    out_len[0] = 1usize
    return 4294967295u32
  }
  let b1: u8 = buf[pos + 1usize]
  let b2: u8 = buf[pos + 2usize]
  let b3: u8 = buf[pos + 3usize]
  if b1 < 128u8 || b1 > 191u8 || b2 < 128u8 || b2 > 191u8 || b3 < 128u8 || b3 > 191u8 {
    out_len[0] = 1usize
    return 4294967295u32
  }
  // Reject overlong (< U+10000) and > U+10FFFF
  if b0 == 240u8 && b1 < 144u8 {
    out_len[0] = 1usize
    return 4294967295u32
  }
  if b0 == 244u8 && b1 > 143u8 {
    out_len[0] = 1usize
    return 4294967295u32
  }
  out_len[0] = 4usize
  return (((b0 & 7u8) as u32) << 18u32) | (((b1 & 63u8) as u32) << 12u32) | (((b2 & 63u8) as u32) << 6u32) | ((b3 & 63u8) as u32)
}

fn utf8_valid_slice(buf: &[u8], off: usize, len: usize) -> bool
  requires off <= buf.len()
  requires len <= buf.len() - off
{
  let end: usize = off + len
  let mut p: usize = off
  let mut step: [usize; 1] = [1usize]
  while p < end {
    let b: u8 = buf[p]
    if b < 128u8 {
      p = p + 1usize
    } else if p <= end && end <= buf.len() {
      let cp: u32 = utf8_decode_at(buf, p, end, &mut step)
      if cp == 4294967295u32 {
        return false
      }
      p = p + step[0]
    } else {
      return false
    }
  }
  return true
}

fn utf8_encode(cp: u32, out: &mut [u8], pos: usize) -> usize {
  if cp < 128u32 {
    if pos < out.len() {
      out[pos] = cp as u8
      return 1usize
    }
    return 0usize
  }
  if cp < 2048u32 {
    if pos + 2usize <= out.len() {
      out[pos] = (192u32 | (cp >> 6u32)) as u8
      out[pos + 1usize] = (128u32 | (cp & 63u32)) as u8
      return 2usize
    }
    return 0usize
  }
  if cp < 65536u32 {
    if pos + 3usize <= out.len() {
      out[pos] = (224u32 | (cp >> 12u32)) as u8
      out[pos + 1usize] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
      out[pos + 2usize] = (128u32 | (cp & 63u32)) as u8
      return 3usize
    }
    return 0usize
  }
  if cp <= 1114111u32 {
    if pos + 4usize <= out.len() {
      out[pos] = (240u32 | (cp >> 18u32)) as u8
      out[pos + 1usize] = (128u32 | ((cp >> 12u32) & 63u32)) as u8
      out[pos + 2usize] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
      out[pos + 3usize] = (128u32 | (cp & 63u32)) as u8
      return 4usize
    }
    return 0usize
  }
  return 0usize
}

fn ucls_add_range(
  ucls_len: &mut [usize],
  ucls_off: &[usize],
  ucls_lo: &mut [u32],
  ucls_hi: &mut [u32],
  ucls_used: &mut [usize],
  cid: usize,
  lo: u32,
  hi: u32
) -> bool {
  let u: usize = ucls_used[0]
  if u >= ucls_lo.len() || u >= ucls_hi.len() || cid >= ucls_len.len() || cid >= ucls_off.len() {
    return false
  }
  ucls_lo[u] = lo
  ucls_hi[u] = hi
  ucls_used[0] = u + 1usize
  ucls_len[cid] = ucls_len[cid] + 1usize
  return true
}

fn class_matches_cp(
  cbits: &[u64],
  ucls_neg: &[u8],
  ucls_off: &[usize],
  ucls_len: &[usize],
  ucls_lo: &[u32],
  ucls_hi: &[u32],
  cid: usize,
  cp: u32
) -> bool {
  let mut hit: bool = false
  if cp < 128u32 {
    hit = class_has_bit(cbits, cid, cp as u8)
  } else if cid < ucls_off.len() && cid < ucls_len.len() {
    let off: usize = ucls_off[cid]
    let cnt: usize = ucls_len[cid]
    let mut k: usize = 0usize
    while k < cnt {
      let idx: usize = off + k
      if idx < ucls_lo.len() && idx < ucls_hi.len() {
        if cp >= ucls_lo[idx] && cp <= ucls_hi[idx] {
          hit = true
          break
        }
      }
      k = k + 1usize
    }
  }
  if cid < ucls_neg.len() && ucls_neg[cid] != 0u8 {
    return !hit
  }
  return hit
}

// Compute safe chunk end in buf[0..raw_end] so a valid multi-byte UTF-8 sequence
// straddling the 64 KiB read boundary is kept for the next chunk.
fn utf8_safe_cut(buf: &[u8], raw_end: usize) -> usize
  requires raw_end <= buf.len()
{
  if raw_end == 0usize {
    return 0usize
  }
  let mut back: usize = 1usize
  while back <= 3usize && back <= raw_end {
    let b: u8 = buf[raw_end - back]
    if b < 128u8 {
      return raw_end
    }
    if b >= 192u8 {
      let need: usize = if b <= 223u8 { 2usize } else if b <= 239u8 { 3usize } else { 4usize }
      if back < need {
        return raw_end - back
      }
      return raw_end
    }
    back = back + 1usize
  }
  return raw_end
}

#inline
fn load_u64_le(buf: &[u8], i: usize) -> u64
  requires i + 8usize <= buf.len()
{
  let b0: u64 = buf[i] as u64
  let b1: u64 = buf[i + 1usize] as u64
  let b2: u64 = buf[i + 2usize] as u64
  let b3: u64 = buf[i + 3usize] as u64
  let b4: u64 = buf[i + 4usize] as u64
  let b5: u64 = buf[i + 5usize] as u64
  let b6: u64 = buf[i + 6usize] as u64
  let b7: u64 = buf[i + 7usize] as u64
  return b0 | (b1 << 8u64) | (b2 << 16u64) | (b3 << 24u64) | (b4 << 32u64) | (b5 << 40u64) | (b6 << 48u64) | (b7 << 56u64)
}

// Find first occurrence of target byte in buf[start..end], or end if not found.
fn find_byte_swar(buf: &[u8], start: usize, end: usize, target: u8) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let ones: u64 = 72340172838076673u64
  let highs: u64 = 9259542123273814144u64
  let mask: u64 = wrapping_mul(target as u64, ones)
  let mut i: usize = start
  while i + 8usize <= end {
    let w: u64 = if i + 8usize <= buf.len() { load_u64_le(buf, i) } else { 0u64 }
    let x: u64 = w ^ mask
    let m: u64 = wrapping_sub(x, ones) & (x ^ 18446744073709551615u64) & highs
    if m != 0u64 {
      let mut k: usize = 0usize
      while k < 8usize {
        if buf[i + k] == target {
          return i + k
        }
        k = k + 1usize
      }
    }
    i = i + 8usize
  }
  while i < end {
    if buf[i] == target {
      return i
    }
    i = i + 1usize
  }
  return end
}

fn find_lit_exact(
  hay: &[u8],
  start: usize,
  end: usize,
  needle: &[u8],
  n_off: usize,
  n_len: usize
) -> usize
  requires start <= end
  requires end <= hay.len()
  requires n_off <= needle.len()
  requires n_len <= needle.len() - n_off
{
  if n_len == 0usize {
    return start
  }
  if end - start < n_len {
    return end + 1usize
  }
  let first: u8 = needle[n_off]
  let limit: usize = end - n_len + 1usize
  let mut pos: usize = start
  while pos < limit {
    if pos > limit || limit > hay.len() {
      return end + 1usize
    }
    let hit: usize = find_byte_swar(hay, pos, limit, first)
    if hit >= limit {
      return end + 1usize
    }
    if n_len == 1usize {
      return hit
    }
    let mut k: usize = 1usize
    let mut ok: bool = true
    while k < n_len {
      if hay[hit + k] != needle[n_off + k] {
        ok = false
        break
      }
      k = k + 1usize
    }
    if ok {
      return hit
    }
    pos = hit + 1usize
  }
  return end + 1usize
}

fn find_lit_icase(
  hay: &[u8],
  start: usize,
  end: usize,
  needle: &[u8],
  n_off: usize,
  n_len: usize
) -> usize
  requires start <= end
  requires end <= hay.len()
  requires n_off <= needle.len()
  requires n_len <= needle.len() - n_off
{
  if n_len == 0usize {
    return start
  }
  if end - start < n_len {
    return end + 1usize
  }
  let first_lo: u8 = ascii_lower(needle[n_off])
  let limit: usize = end - n_len + 1usize
  let mut pos: usize = start
  while pos < limit {
    if ascii_lower(hay[pos]) == first_lo {
      let mut k: usize = 1usize
      let mut ok: bool = true
      while k < n_len {
        if ascii_lower(hay[pos + k]) != ascii_lower(needle[n_off + k]) {
          ok = false
          break
        }
        k = k + 1usize
      }
      if ok {
        return pos
      }
    }
    pos = pos + 1usize
  }
  return end + 1usize
}

// ---------- Character Class Bitmaps (256-bit per class) ----------

#inline
fn class_set_bit(cbits: &mut [u64], cid: usize, b: u8) {
  let w: usize = cid * 4usize + ((b as usize) >> 6usize)
  if w < cbits.len() {
    cbits[w] = cbits[w] | (1u64 << ((b & 63u8) as u64))
  }
}

#inline
fn class_has_bit(cbits: &[u64], cid: usize, b: u8) -> bool {
  let w: usize = cid * 4usize + ((b as usize) >> 6usize)
  if w < cbits.len() {
    return (cbits[w] & (1u64 << ((b & 63u8) as u64))) != 0u64
  }
  return false
}

fn class_clear(cbits: &mut [u64], cid: usize) {
  let base: usize = cid * 4usize
  if base + 3usize < cbits.len() {
    cbits[base] = 0u64
    cbits[base + 1usize] = 0u64
    cbits[base + 2usize] = 0u64
    cbits[base + 3usize] = 0u64
  }
}

fn class_invert(cbits: &mut [u64], cid: usize) {
  let base: usize = cid * 4usize
  if base + 3usize < cbits.len() {
    let all: u64 = 18446744073709551615u64
    cbits[base] = cbits[base] ^ all
    cbits[base + 1usize] = cbits[base + 1usize] ^ all
    cbits[base + 2usize] = cbits[base + 2usize] ^ all
    cbits[base + 3usize] = cbits[base + 3usize] ^ all
  }
}

fn class_fold_icase(cbits: &mut [u64], cid: usize) {
  let mut c: usize = 65usize
  while c <= 90usize {
    let up: u8 = c as u8
    let lo: u8 = (c + 32usize) as u8
    if class_has_bit(cbits, cid, up) || class_has_bit(cbits, cid, lo) {
      class_set_bit(cbits, cid, up)
      class_set_bit(cbits, cid, lo)
    }
    c = c + 1usize
  }
}

fn class_add_range(cbits: &mut [u64], cid: usize, lo: u8, hi: u8) {
  let mut c: usize = lo as usize
  let end: usize = hi as usize
  while c <= end {
    class_set_bit(cbits, cid, c as u8)
    c = c + 1usize
  }
}

fn match_posix_name(pat: &[u8], off: usize, end: usize, name: str) -> bool
  requires off <= end
  requires end <= pat.len()
{
  let n: usize = name.len()
  if end - off < n + 2usize {
    return false
  }
  let mut i: usize = 0usize
  while i < n {
    if pat[off + i] != str_byte(name, i) {
      return false
    }
    i = i + 1usize
  }
  return pat[off + n] == 58u8 && pat[off + n + 1usize] == 93u8
}

fn add_posix_class(cbits: &mut [u64], cid: usize, pat: &[u8], off: usize, end: usize) -> usize
  requires off <= end
  requires end <= pat.len()
{
  if match_posix_name(pat, off, end, "digit") {
    class_add_range(cbits, cid, 48u8, 57u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "lower") {
    class_add_range(cbits, cid, 97u8, 122u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "upper") {
    class_add_range(cbits, cid, 65u8, 90u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "alpha") {
    class_add_range(cbits, cid, 65u8, 90u8)
    class_add_range(cbits, cid, 97u8, 122u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "alnum") {
    class_add_range(cbits, cid, 48u8, 57u8)
    class_add_range(cbits, cid, 65u8, 90u8)
    class_add_range(cbits, cid, 97u8, 122u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "space") {
    class_add_range(cbits, cid, 9u8, 13u8)
    class_set_bit(cbits, cid, 32u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "blank") {
    class_set_bit(cbits, cid, 9u8)
    class_set_bit(cbits, cid, 32u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "xdigit") {
    class_add_range(cbits, cid, 48u8, 57u8)
    class_add_range(cbits, cid, 65u8, 70u8)
    class_add_range(cbits, cid, 97u8, 102u8)
    return off + 8usize
  }
  if match_posix_name(pat, off, end, "punct") {
    class_add_range(cbits, cid, 33u8, 47u8)
    class_add_range(cbits, cid, 58u8, 64u8)
    class_add_range(cbits, cid, 91u8, 96u8)
    class_add_range(cbits, cid, 123u8, 126u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "print") {
    class_add_range(cbits, cid, 32u8, 126u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "graph") {
    class_add_range(cbits, cid, 33u8, 126u8)
    return off + 7usize
  }
  return 0usize
}

// ---------- Thompson NFA Compiler (BRE & ERE) ----------

fn emit_inst(
  nfa_op: &mut [u8],
  nfa_a1: &mut [u32],
  nfa_a2: &mut [u32],
  nfa_len: &mut [usize],
  op: u8,
  a1: u32,
  a2: u32
) -> bool {
  let idx: usize = nfa_len[0]
  if idx >= nfa_op.len() || idx >= nfa_a1.len() || idx >= nfa_a2.len() {
    return false
  }
  nfa_op[idx] = op
  nfa_a1[idx] = a1
  nfa_a2[idx] = a2
  nfa_len[0] = idx + 1usize
  return true
}

fn shift_nfa_right_1(
  nfa_op: &mut [u8],
  nfa_a1: &mut [u32],
  nfa_a2: &mut [u32],
  nfa_len: &mut [usize],
  start_pc: usize
) -> bool {
  let cur_end: usize = nfa_len[0]
  if cur_end + 2usize >= nfa_op.len() {
    return false
  }
  let mut i: usize = cur_end
  while i > start_pc {
    let op: u8 = nfa_op[i - 1usize]
    let mut a1: u32 = nfa_a1[i - 1usize]
    let mut a2: u32 = nfa_a2[i - 1usize]
    if op == 4u8 {
      a1 = a1 + 1u32
      a2 = a2 + 1u32
    } else if op == 5u8 {
      a1 = a1 + 1u32
    }
    nfa_op[i] = op
    nfa_a1[i] = a1
    nfa_a2[i] = a2
    i = i - 1usize
  }
  nfa_len[0] = cur_end + 1usize
  return true
}

fn clone_nfa_range(
  nfa_op: &mut [u8],
  nfa_a1: &mut [u32],
  nfa_a2: &mut [u32],
  nfa_len: &mut [usize],
  src_s: usize,
  src_e: usize
) -> bool {
  let count: usize = src_e - src_s
  let dst_s: usize = nfa_len[0]
  if dst_s + count > nfa_op.len() {
    return false
  }
  let delta: u32 = (dst_s - src_s) as u32
  let mut i: usize = 0usize
  while i < count {
    let sp: usize = src_s + i
    let op: u8 = nfa_op[sp]
    let mut a1: u32 = nfa_a1[sp]
    let mut a2: u32 = nfa_a2[sp]
    if op == 4u8 {
      a1 = a1 + delta
      a2 = a2 + delta
    } else if op == 5u8 {
      a1 = a1 + delta
    }
    nfa_op[dst_s + i] = op
    nfa_a1[dst_s + i] = a1
    nfa_a2[dst_s + i] = a2
    i = i + 1usize
  }
  nfa_len[0] = dst_s + count
  return true
}

fn parse_re_expr(
  pat: &[u8],
  pat_end: usize,
  ere: bool,
  icase: bool,
  base_off: usize,
  nfa_op: &mut [u8],
  nfa_a1: &mut [u32],
  nfa_a2: &mut [u32],
  nfa_len: &mut [usize],
  cbits: &mut [u64],
  ucls_neg: &mut [u8],
  ucls_off: &mut [usize],
  ucls_len: &mut [usize],
  ucls_lo: &mut [u32],
  ucls_hi: &mut [u32],
  ucls_used: &mut [usize],
  st: &mut [usize],
  depth: usize
) {
  if st[3] != 0usize || depth > 32usize {
    st[3] = 1usize
    return
  }
  let start_pc: usize = nfa_len[0]
  parse_re_concat(pat, pat_end, ere, icase, base_off, nfa_op, nfa_a1, nfa_a2, nfa_len, cbits, ucls_neg, ucls_off, ucls_len, ucls_lo, ucls_hi, ucls_used, st, depth)
  if st[3] != 0usize {
    return
  }
  if ere {
    while st[0] < pat_end && pat[st[0]] == 124u8 {
      st[0] = st[0] + 1usize
      if !shift_nfa_right_1(nfa_op, nfa_a1, nfa_a2, nfa_len, start_pc) {
        st[3] = 1usize
        return
      }
      let jmp_pc: usize = nfa_len[0]
      if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 5u8, 0u32, 0u32) {
        st[3] = 1usize
        return
      }
      let rhs_pc: usize = nfa_len[0]
      nfa_op[start_pc] = 4u8
      nfa_a1[start_pc] = (start_pc + 1usize - base_off) as u32
      nfa_a2[start_pc] = (rhs_pc - base_off) as u32
      parse_re_concat(pat, pat_end, ere, icase, base_off, nfa_op, nfa_a1, nfa_a2, nfa_len, cbits, ucls_neg, ucls_off, ucls_len, ucls_lo, ucls_hi, ucls_used, st, depth)
      if st[3] != 0usize {
        return
      }
      nfa_a1[jmp_pc] = (nfa_len[0] - base_off) as u32
    }
  }
}

fn parse_re_concat(
  pat: &[u8],
  pat_end: usize,
  ere: bool,
  icase: bool,
  base_off: usize,
  nfa_op: &mut [u8],
  nfa_a1: &mut [u32],
  nfa_a2: &mut [u32],
  nfa_len: &mut [usize],
  cbits: &mut [u64],
  ucls_neg: &mut [u8],
  ucls_off: &mut [usize],
  ucls_len: &mut [usize],
  ucls_lo: &mut [u32],
  ucls_hi: &mut [u32],
  ucls_used: &mut [usize],
  st: &mut [usize],
  depth: usize
) {
  let mut cp_len_box: [usize; 1] = [1usize]
  while st[0] < pat_end && st[3] == 0usize {
    let p: usize = st[0]
    let c: u8 = pat[p]
    if ere && (c == 41u8 || c == 124u8) {
      break
    }
    if !ere && c == 92u8 && p + 1usize < pat_end && pat[p + 1usize] == 41u8 {
      break
    }
    let atom_start: usize = nfa_len[0]
    let mut is_anchor: bool = false

    if c == 94u8 {
      st[0] = p + 1usize
      if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 7u8, 0u32, 0u32) { st[3] = 1usize; return }
      is_anchor = true
    } else if c == 36u8 {
      st[0] = p + 1usize
      if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 8u8, 0u32, 0u32) { st[3] = 1usize; return }
      is_anchor = true
    } else if c == 46u8 {
      st[0] = p + 1usize
      if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 2u8, 0u32, 0u32) { st[3] = 1usize; return }
    } else if c == 91u8 {
      if st[2] >= 128usize { st[3] = 1usize; return }
      let cid: usize = st[2]
      st[2] = cid + 1usize
      class_clear(cbits, cid)
      if cid < ucls_neg.len() { ucls_neg[cid] = 0u8 }
      if cid < ucls_off.len() { ucls_off[cid] = ucls_used[0] }
      if cid < ucls_len.len() { ucls_len[cid] = 0usize }
      let mut q: usize = p + 1usize
      let mut neg: bool = false
      if q < pat_end && pat[q] == 94u8 {
        neg = true
        q = q + 1usize
      }
      let mut first_in_class: bool = true
      let mut closed: bool = false
      while q < pat_end {
        if pat[q] == 93u8 && !first_in_class {
          q = q + 1usize
          closed = true
          break
        }
        first_in_class = false
        if pat[q] == 91u8 && q + 1usize < pat_end && pat[q + 1usize] == 58u8 {
          if q + 2usize <= pat_end && pat_end <= pat.len() {
            let nq: usize = add_posix_class(cbits, cid, pat, q + 2usize, pat_end)
            if nq > 0usize { q = nq; continue }
          }
        }
        if pat_end > pat.len() || q > pat_end { st[3] = 1usize; return }
        let lo_cp: u32 = utf8_decode_at(pat, q, pat_end, &mut cp_len_box)
        if lo_cp == 4294967295u32 { st[3] = 1usize; return }
        let lo_len: usize = cp_len_box[0]
        let q_after_lo: usize = q + lo_len
        if q_after_lo + 1usize < pat_end && pat[q_after_lo] == 45u8 && pat[q_after_lo + 1usize] != 93u8 {
          let r_start: usize = q_after_lo + 1usize
          if r_start > pat_end || pat_end > pat.len() { st[3] = 1usize; return }
          let hi_cp: u32 = utf8_decode_at(pat, r_start, pat_end, &mut cp_len_box)
          if hi_cp == 4294967295u32 || hi_cp < lo_cp { st[3] = 1usize; return }
          let hi_len: usize = cp_len_box[0]
          if hi_cp < 128u32 {
            class_add_range(cbits, cid, lo_cp as u8, hi_cp as u8)
          } else if lo_cp < 128u32 {
            class_add_range(cbits, cid, lo_cp as u8, 127u8)
            if !ucls_add_range(ucls_len, ucls_off, ucls_lo, ucls_hi, ucls_used, cid, 128u32, hi_cp) { st[3] = 1usize; return }
          } else {
            if !ucls_add_range(ucls_len, ucls_off, ucls_lo, ucls_hi, ucls_used, cid, lo_cp, hi_cp) { st[3] = 1usize; return }
          }
          q = r_start + hi_len
        } else {
          if lo_cp < 128u32 {
            class_set_bit(cbits, cid, lo_cp as u8)
          } else {
            if !ucls_add_range(ucls_len, ucls_off, ucls_lo, ucls_hi, ucls_used, cid, lo_cp, lo_cp) { st[3] = 1usize; return }
          }
          q = q_after_lo
        }
      }
      if !closed { st[3] = 1usize; return }
      if icase { class_fold_icase(cbits, cid) }
      if neg && cid < ucls_neg.len() { ucls_neg[cid] = 1u8 }
      st[0] = q
      if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 3u8, cid as u32, 0u32) { st[3] = 1usize; return }
    } else if (ere && c == 40u8) || (!ere && c == 92u8 && p + 1usize < pat_end && pat[p + 1usize] == 40u8) {
      st[0] = if ere { p + 1usize } else { p + 2usize }
      let grp: usize = st[1] + 1usize
      st[1] = grp
      let save_ok: bool = grp <= 9usize
      if save_ok {
        if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 6u8, (grp * 2usize) as u32, 0u32) { st[3] = 1usize; return }
      }
      parse_re_expr(pat, pat_end, ere, icase, base_off, nfa_op, nfa_a1, nfa_a2, nfa_len, cbits, ucls_neg, ucls_off, ucls_len, ucls_lo, ucls_hi, ucls_used, st, depth + 1usize)
      if st[3] != 0usize { return }
      if ere {
        if st[0] >= pat_end || pat[st[0]] != 41u8 { st[3] = 1usize; return }
        st[0] = st[0] + 1usize
      } else {
        if st[0] + 1usize >= pat_end || pat[st[0]] != 92u8 || pat[st[0] + 1usize] != 41u8 { st[3] = 1usize; return }
        st[0] = st[0] + 2usize
      }
      if save_ok {
        if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 6u8, (grp * 2usize + 1usize) as u32, 0u32) { st[3] = 1usize; return }
      }
    } else if c == 92u8 {
      if p + 1usize >= pat_end { st[3] = 1usize; return }
      let ec: u8 = pat[p + 1usize]
      if ec < 128u8 {
        st[0] = p + 2usize
        let lit_ch: u8 = if ec == 110u8 { 10u8 } else if ec == 116u8 { 9u8 } else { ec }
        let op_c: u8 = if icase { 1u8 } else { 0u8 }
        let arg_c: u32 = if icase { ascii_lower(lit_ch) as u32 } else { lit_ch as u32 }
        if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, op_c, arg_c, 0u32) { st[3] = 1usize; return }
      } else {
        if p + 1usize > pat_end || pat_end > pat.len() { st[3] = 1usize; return }
        let cp: u32 = utf8_decode_at(pat, p + 1usize, pat_end, &mut cp_len_box)
        if cp == 4294967295u32 { st[3] = 1usize; return }
        st[0] = p + 1usize + cp_len_box[0]
        if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 10u8, cp, 0u32) { st[3] = 1usize; return }
      }
    } else if ere && (c == 42u8 || c == 43u8 || c == 63u8) {
      st[3] = 1usize
      return
    } else if c >= 128u8 {
      if p > pat_end || pat_end > pat.len() { st[3] = 1usize; return }
      let cp: u32 = utf8_decode_at(pat, p, pat_end, &mut cp_len_box)
      if cp == 4294967295u32 { st[3] = 1usize; return }
      st[0] = p + cp_len_box[0]
      if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 10u8, cp, 0u32) { st[3] = 1usize; return }
    } else {
      st[0] = p + 1usize
      let op_c: u8 = if icase { 1u8 } else { 0u8 }
      let arg_c: u32 = if icase { ascii_lower(c) as u32 } else { c as u32 }
      if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, op_c, arg_c, 0u32) { st[3] = 1usize; return }
    }

    if !is_anchor && st[0] < pat_end {
      let qp: usize = st[0]
      let qc: u8 = pat[qp]
      let atom_end: usize = nfa_len[0]
      if qc == 42u8 {
        st[0] = qp + 1usize
        if !shift_nfa_right_1(nfa_op, nfa_a1, nfa_a2, nfa_len, atom_start) { st[3] = 1usize; return }
        if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 5u8, (atom_start - base_off) as u32, 0u32) { st[3] = 1usize; return }
        nfa_op[atom_start] = 4u8
        nfa_a1[atom_start] = (atom_start + 1usize - base_off) as u32
        nfa_a2[atom_start] = (nfa_len[0] - base_off) as u32
      } else if ere && qc == 43u8 {
        st[0] = qp + 1usize
        if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 4u8, (atom_start - base_off) as u32, (atom_end + 1usize - base_off) as u32) { st[3] = 1usize; return }
      } else if ere && qc == 63u8 {
        st[0] = qp + 1usize
        if !shift_nfa_right_1(nfa_op, nfa_a1, nfa_a2, nfa_len, atom_start) { st[3] = 1usize; return }
        nfa_op[atom_start] = 4u8
        nfa_a1[atom_start] = (atom_start + 1usize - base_off) as u32
        nfa_a2[atom_start] = (nfa_len[0] - base_off) as u32
      } else if (ere && qc == 123u8) || (!ere && qc == 92u8 && qp + 1usize < pat_end && pat[qp + 1usize] == 123u8) {
        let mut q2: usize = if ere { qp + 1usize } else { qp + 2usize }
        let mut min_r: usize = 0usize
        let mut has_min: bool = false
        while q2 < pat_end && pat[q2] >= 48u8 && pat[q2] <= 57u8 {
          has_min = true
          min_r = min_r * 10usize + ((pat[q2] - 48u8) as usize)
          if min_r > 64usize { st[3] = 1usize; return }
          q2 = q2 + 1usize
        }
        if !has_min { st[3] = 1usize; return }
        let mut max_r: usize = min_r
        let mut unbounded: bool = false
        if q2 < pat_end && pat[q2] == 44u8 {
          q2 = q2 + 1usize
          if (ere && q2 < pat_end && pat[q2] == 125u8) || (!ere && q2 + 1usize < pat_end && pat[q2] == 92u8 && pat[q2 + 1usize] == 125u8) {
            unbounded = true
          } else {
            max_r = 0usize
            let mut has_max: bool = false
            while q2 < pat_end && pat[q2] >= 48u8 && pat[q2] <= 57u8 {
              has_max = true
              max_r = max_r * 10usize + ((pat[q2] - 48u8) as usize)
              if max_r > 64usize { st[3] = 1usize; return }
              q2 = q2 + 1usize
            }
            if !has_max || max_r < min_r { st[3] = 1usize; return }
          }
        }
        if ere {
          if q2 >= pat_end || pat[q2] != 125u8 { st[3] = 1usize; return }
          q2 = q2 + 1usize
        } else {
          if q2 + 1usize >= pat_end || pat[q2] != 92u8 || pat[q2 + 1usize] != 125u8 { st[3] = 1usize; return }
          q2 = q2 + 2usize
        }
        st[0] = q2
        if min_r == 0usize {
          if unbounded {
            if !shift_nfa_right_1(nfa_op, nfa_a1, nfa_a2, nfa_len, atom_start) { st[3] = 1usize; return }
            if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 5u8, (atom_start - base_off) as u32, 0u32) { st[3] = 1usize; return }
            nfa_op[atom_start] = 4u8
            nfa_a1[atom_start] = (atom_start + 1usize - base_off) as u32
            nfa_a2[atom_start] = (nfa_len[0] - base_off) as u32
          } else if max_r == 0usize {
            nfa_len[0] = atom_start
          } else {
            if !shift_nfa_right_1(nfa_op, nfa_a1, nfa_a2, nfa_len, atom_start) { st[3] = 1usize; return }
            let opt_end: usize = nfa_len[0]
            nfa_op[atom_start] = 4u8
            nfa_a1[atom_start] = (atom_start + 1usize - base_off) as u32
            nfa_a2[atom_start] = (opt_end - base_off) as u32
            let mut m: usize = 1usize
            while m < max_r {
              if !clone_nfa_range(nfa_op, nfa_a1, nfa_a2, nfa_len, atom_start, opt_end) { st[3] = 1usize; return }
              m = m + 1usize
            }
          }
        } else {
          let mut k: usize = 1usize
          while k < min_r {
            if !clone_nfa_range(nfa_op, nfa_a1, nfa_a2, nfa_len, atom_start, atom_end) { st[3] = 1usize; return }
            k = k + 1usize
          }
          if unbounded {
            let star_s: usize = nfa_len[0]
            if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 4u8, (star_s + 1usize - base_off) as u32, 0u32) { st[3] = 1usize; return }
            if !clone_nfa_range(nfa_op, nfa_a1, nfa_a2, nfa_len, atom_start, atom_end) { st[3] = 1usize; return }
            if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 5u8, (star_s - base_off) as u32, 0u32) { st[3] = 1usize; return }
            nfa_a2[star_s] = (nfa_len[0] - base_off) as u32
          } else {
            let mut extra: usize = max_r - min_r
            while extra > 0usize {
              let sp: usize = nfa_len[0]
              if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 4u8, (sp + 1usize - base_off) as u32, 0u32) { st[3] = 1usize; return }
              if !clone_nfa_range(nfa_op, nfa_a1, nfa_a2, nfa_len, atom_start, atom_end) { st[3] = 1usize; return }
              nfa_a2[sp] = (nfa_len[0] - base_off) as u32
              extra = extra - 1usize
            }
          }
        }
      }
    }
  }
}

fn try_compile_literal(
  pat: &[u8],
  pat_off: usize,
  pat_len: usize,
  ere: bool,
  icase: bool,
  lit_pool: &mut [u8],
  lit_used: &mut [usize],
  re_idx: usize,
  re_is_lit: &mut [u8],
  re_lit_off: &mut [usize],
  re_lit_len: &mut [usize],
  re_icase: &mut [u8],
  re_bol: &mut [u8],
  re_eol: &mut [u8],
  re_num_groups: &mut [usize]
) -> bool
  requires pat_off <= pat.len()
  requires pat_len <= pat.len() - pat_off
{
  let mut i: usize = 0usize
  let mut bol: u8 = 0u8
  let mut eol: u8 = 0u8
  if i < pat_len && pat[pat_off + i] == 94u8 {
    bol = 1u8
    i = i + 1usize
  }
  let mut end: usize = pat_len
  if end > i && pat[pat_off + end - 1usize] == 36u8 {
    let mut bs: usize = 0usize
    let mut k: usize = end - 1usize
    while k > i && pat[pat_off + k - 1usize] == 92u8 {
      bs = bs + 1usize
      k = k - 1usize
    }
    if (bs & 1usize) == 0usize {
      eol = 1u8
      end = end - 1usize
    }
  }
  let out_start: usize = lit_used[0]
  let mut out_pos: usize = out_start
  while i < end {
    let c: u8 = pat[pat_off + i]
    if c == 46u8 || c == 91u8 || c == 42u8 || c == 94u8 || c == 36u8 {
      return false
    }
    if ere && (c == 43u8 || c == 63u8 || c == 40u8 || c == 41u8 || c == 124u8 || c == 123u8 || c == 125u8) {
      return false
    }
    if c == 92u8 {
      if i + 1usize >= end { return false }
      let nc: u8 = pat[pat_off + i + 1usize]
      if !ere && (nc == 40u8 || nc == 41u8 || nc == 123u8 || nc == 125u8) { return false }
      let b: u8 = if nc == 110u8 { 10u8 } else if nc == 116u8 { 9u8 } else { nc }
      if out_pos >= lit_pool.len() { return false }
      lit_pool[out_pos] = b
      out_pos = out_pos + 1usize
      i = i + 2usize
    } else {
      if out_pos >= lit_pool.len() { return false }
      lit_pool[out_pos] = c
      out_pos = out_pos + 1usize
      i = i + 1usize
    }
  }
  lit_used[0] = out_pos
  re_is_lit[re_idx] = 1u8
  re_lit_off[re_idx] = out_start
  re_lit_len[re_idx] = out_pos - out_start
  re_icase[re_idx] = if icase { 1u8 } else { 0u8 }
  re_bol[re_idx] = bol
  re_eol[re_idx] = eol
  re_num_groups[re_idx] = 0usize
  return true
}

fn compile_regex(
  pat: &[u8],
  pat_off: usize,
  pat_len: usize,
  ere: bool,
  icase: bool,
  re_idx: usize,
  lit_pool: &mut [u8],
  lit_used: &mut [usize],
  re_is_lit: &mut [u8],
  re_lit_off: &mut [usize],
  re_lit_len: &mut [usize],
  re_icase: &mut [u8],
  re_bol: &mut [u8],
  re_eol: &mut [u8],
  re_prog_off: &mut [usize],
  re_prog_len: &mut [usize],
  re_num_groups: &mut [usize],
  nfa_op: &mut [u8],
  nfa_a1: &mut [u32],
  nfa_a2: &mut [u32],
  nfa_len: &mut [usize],
  cbits: &mut [u64],
  class_count: &mut [usize],
  ucls_neg: &mut [u8],
  ucls_off: &mut [usize],
  ucls_len: &mut [usize],
  ucls_lo: &mut [u32],
  ucls_hi: &mut [u32],
  ucls_used: &mut [usize]
) -> bool
  requires pat_off <= pat.len()
  requires pat_len <= pat.len() - pat_off
{
  if try_compile_literal(
    pat, pat_off, pat_len, ere, icase,
    lit_pool, lit_used, re_idx,
    re_is_lit, re_lit_off, re_lit_len, re_icase, re_bol, re_eol, re_num_groups
  ) {
    re_prog_off[re_idx] = 0usize
    re_prog_len[re_idx] = 0usize
    return true
  }

  re_is_lit[re_idx] = 0u8
  re_icase[re_idx] = if icase { 1u8 } else { 0u8 }
  re_bol[re_idx] = 0u8
  re_eol[re_idx] = 0u8
  let base_off: usize = nfa_len[0]
  if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 6u8, 0u32, 0u32) { return false }
  let mut st: [usize; 4] = [pat_off, 0usize, class_count[0], 0usize]
  parse_re_expr(pat, pat_off + pat_len, ere, icase, base_off, nfa_op, nfa_a1, nfa_a2, nfa_len, cbits, ucls_neg, ucls_off, ucls_len, ucls_lo, ucls_hi, ucls_used, &mut st, 0usize)
  if st[3] != 0usize || st[0] != pat_off + pat_len { return false }
  if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 6u8, 1u32, 0u32) { return false }
  if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 9u8, 0u32, 0u32) { return false }
  class_count[0] = st[2]
  re_prog_off[re_idx] = base_off
  re_prog_len[re_idx] = nfa_len[0] - base_off
  re_num_groups[re_idx] = st[1]
  return true
}

// ---------- Linear-Time PikeVM Matcher ----------

fn add_thread(
  prog_off: usize,
  prog_len: usize,
  nfa_op: &[u8],
  nfa_a1: &[u32],
  nfa_a2: &[u32],
  line_len: usize,
  sp: usize,
  pc: u32,
  caps_in: &[u32],
  caps_off: usize,
  list_pc: &mut [u32],
  list_caps: &mut [u32],
  list_len: &mut [usize],
  visited: &mut [u32],
  gen: u32,
  eps_stack: &mut [u32],
  eps_caps: &mut [u32]
) {
  let mut top: usize = 1usize
  eps_stack[0] = pc
  let mut ci: usize = 0usize
  while ci < 20usize {
    eps_caps[ci] = caps_in[caps_off + ci]
    ci = ci + 1usize
  }

  while top > 0usize {
    top = top - 1usize
    let cur: u32 = eps_stack[top]
    let cur_u: usize = cur as usize
    if cur_u >= prog_len || cur_u >= visited.len() { continue }
    if visited[cur_u] == gen { continue }
    visited[cur_u] = gen
    let abs_pc: usize = prog_off + cur_u
    let op: u8 = nfa_op[abs_pc]
    let a1: u32 = nfa_a1[abs_pc]
    let a2: u32 = nfa_a2[abs_pc]
    let base_c: usize = top * 20usize

    if op == 5u8 {
      eps_stack[top] = a1
      top = top + 1usize
    } else if op == 4u8 {
      if top + 2usize <= 256usize {
        let hi_c: usize = (top + 1usize) * 20usize
        let mut k: usize = 0usize
        while k < 20usize {
          eps_caps[hi_c + k] = eps_caps[base_c + k]
          k = k + 1usize
        }
        eps_stack[top] = a2
        eps_stack[top + 1usize] = a1
        top = top + 2usize
      }
    } else if op == 6u8 {
      let slot: usize = a1 as usize
      if slot < 20usize { eps_caps[base_c + slot] = sp as u32 }
      eps_stack[top] = cur + 1u32
      top = top + 1usize
    } else if op == 7u8 {
      if sp == 0usize { eps_stack[top] = cur + 1u32; top = top + 1usize }
    } else if op == 8u8 {
      if sp == line_len { eps_stack[top] = cur + 1u32; top = top + 1usize }
    } else {
      let idx: usize = list_len[0]
      if idx < list_pc.len() {
        list_pc[idx] = cur
        let dst_c: usize = idx * 20usize
        let mut k: usize = 0usize
        while k < 20usize {
          list_caps[dst_c + k] = eps_caps[base_c + k]
          k = k + 1usize
        }
        list_len[0] = idx + 1usize
      }
    }
  }
}

fn regex_find_from(
  re_id: usize,
  line: &[u8],
  line_off: usize,
  line_len: usize,
  search_start: usize,
  disallow_empty_at: usize,
  re_is_lit: &[u8],
  re_lit_off: &[usize],
  re_lit_len: &[usize],
  re_icase: &[u8],
  re_bol: &[u8],
  re_eol: &[u8],
  lit_pool: &[u8],
  re_prog_off: &[usize],
  re_prog_len: &[usize],
  nfa_op: &[u8],
  nfa_a1: &[u32],
  nfa_a2: &[u32],
  cbits: &[u64],
  ucls_neg: &[u8],
  ucls_off: &[usize],
  ucls_len: &[usize],
  ucls_lo: &[u32],
  ucls_hi: &[u32],
  cur_pc: &mut [u32],
  nxt_pc: &mut [u32],
  cur_caps: &mut [u32],
  nxt_caps: &mut [u32],
  visited: &mut [u32],
  gen_box: &mut [u32],
  eps_stack: &mut [u32],
  eps_caps: &mut [u32],
  out_caps: &mut [u32]
) -> bool
  requires line_off <= line.len()
  requires line_len <= line.len() - line_off
{
  let unset: u32 = 4294967295u32
  if re_is_lit[re_id] != 0u8 {
    let loff: usize = re_lit_off[re_id]
    let llen: usize = re_lit_len[re_id]
    let ic: bool = re_icase[re_id] != 0u8
    let bol: bool = re_bol[re_id] != 0u8
    let eol: bool = re_eol[re_id] != 0u8
    if bol && search_start > 0usize { return false }
    if llen > line_len { return false }
    let mut s_from: usize = search_start
    let mut s_end: usize = line_len
    if bol && eol {
      if llen != line_len || search_start != 0usize { return false }
    } else if bol {
      s_end = llen
    } else if eol {
      let cand: usize = line_len - llen
      if cand < search_start { return false }
      s_from = cand
    } else if llen == 0usize && s_from == disallow_empty_at {
      if s_from < line_len { s_from = s_from + 1usize } else { return false }
    }
    let abs_from: usize = line_off + s_from
    let abs_end: usize = line_off + s_end
    if abs_from > abs_end || abs_end > line.len() || loff > lit_pool.len() || llen > lit_pool.len() - loff {
      return false
    }
    let hit: usize = if ic {
      find_lit_icase(line, abs_from, abs_end, lit_pool, loff, llen)
    } else {
      find_lit_exact(line, abs_from, abs_end, lit_pool, loff, llen)
    }
    if hit > line_off + s_end { return false }
    let m_pos: usize = hit - line_off
    if llen == 0usize && m_pos == disallow_empty_at { return false }
    out_caps[0] = m_pos as u32
    out_caps[1] = (m_pos + llen) as u32
    let mut k: usize = 2usize
    while k < 20usize {
      out_caps[k] = unset
      k = k + 1usize
    }
    return true
  }

  let prog_off: usize = re_prog_off[re_id]
  let prog_len: usize = re_prog_len[re_id]
  let mut init_caps: [u32; 20] = [
    unset, unset, unset, unset, unset, unset, unset, unset, unset, unset,
    unset, unset, unset, unset, unset, unset, unset, unset, unset, unset
  ]
  let mut cur_len: [usize; 1] = [0usize]
  let mut nxt_len: [usize; 1] = [0usize]
  let mut cp_len_box: [usize; 1] = [1usize]
  let mut matched: bool = false
  let mut sp: usize = search_start

  while sp <= line_len {
    if !matched {
      gen_box[0] = gen_box[0] + 1u32
      if gen_box[0] == 0u32 {
        let mut vi: usize = 0usize
        while vi < visited.len() { visited[vi] = 0u32; vi = vi + 1usize }
        gen_box[0] = 1u32
      }
      let mut ei: usize = 0usize
      while ei < cur_len[0] {
        let epc: usize = cur_pc[ei] as usize
        if epc < visited.len() { visited[epc] = gen_box[0] }
        ei = ei + 1usize
      }
      add_thread(
        prog_off, prog_len, nfa_op, nfa_a1, nfa_a2, line_len, sp, 0u32,
        &init_caps, 0usize, cur_pc, cur_caps, &mut cur_len, visited, gen_box[0], eps_stack, eps_caps
      )
    }
    if cur_len[0] == 0usize { break }

    nxt_len[0] = 0usize
    gen_box[0] = gen_box[0] + 1u32
    if gen_box[0] == 0u32 {
      let mut vi: usize = 0usize
      while vi < visited.len() { visited[vi] = 0u32; vi = vi + 1usize }
      gen_box[0] = 1u32
    }
    let gen_nxt: u32 = gen_box[0]
    let has_ch: bool = sp < line_len
    cp_len_box[0] = 1usize
    let mut cp: u32 = 0u32
    if has_ch {
      let b0: u8 = line[line_off + sp]
      if b0 < 128u8 {
        cp = b0 as u32
      } else {
        let abs_sp: usize = line_off + sp
        let abs_end: usize = line_off + line_len
        if abs_sp <= abs_end && abs_end <= line.len() {
          cp = utf8_decode_at(line, abs_sp, abs_end, &mut cp_len_box)
          if cp == unset { return false }
        } else {
          return false
        }
      }
    }
    let step_len: usize = cp_len_box[0]
    let ch: u8 = if cp < 128u32 { cp as u8 } else { 0u8 }
    let ch_lo: u8 = if has_ch && cp < 128u32 { ascii_lower(ch) } else { 0u8 }

    let mut ti: usize = 0usize
    while ti < cur_len[0] {
      let pc: u32 = cur_pc[ti]
      let abs_pc: usize = prog_off + (pc as usize)
      let op: u8 = nfa_op[abs_pc]
      let a1: u32 = nfa_a1[abs_pc]
      let coff: usize = ti * 20usize

      if op == 9u8 {
        let ms: usize = cur_caps[coff] as usize
        let me: usize = cur_caps[coff + 1usize] as usize
        if ms == me && ms == disallow_empty_at {
          ti = ti + 1usize
          continue
        }
        let mut k: usize = 0usize
        while k < 20usize { out_caps[k] = cur_caps[coff + k]; k = k + 1usize }
        matched = true
        break
      } else if has_ch {
        let mut ok: bool = false
        if op == 0u8 { ok = cp < 128u32 && ch == (a1 as u8) }
        else if op == 1u8 { ok = cp < 128u32 && ch_lo == (a1 as u8) }
        else if op == 2u8 { ok = true }
        else if op == 3u8 { ok = class_matches_cp(cbits, ucls_neg, ucls_off, ucls_len, ucls_lo, ucls_hi, a1 as usize, cp) }
        else if op == 10u8 { ok = cp == a1 }
        if ok {
          add_thread(
            prog_off, prog_len, nfa_op, nfa_a1, nfa_a2, line_len, sp + step_len, pc + 1u32,
            cur_caps, coff, nxt_pc, nxt_caps, &mut nxt_len, visited, gen_nxt, eps_stack, eps_caps
          )
        }
      }
      ti = ti + 1usize
    }

    let ncnt: usize = nxt_len[0]
    let mut ci: usize = 0usize
    while ci < ncnt {
      cur_pc[ci] = nxt_pc[ci]
      let base: usize = ci * 20usize
      let mut k: usize = 0usize
      while k < 20usize { cur_caps[base + k] = nxt_caps[base + k]; k = k + 1usize }
      ci = ci + 1usize
    }
    cur_len[0] = ncnt
    sp = sp + step_len
  }
  return matched
}

// ---------- Script Parsing Helpers ----------

fn is_blank(b: u8) -> bool {
  return b == 32u8 || b == 9u8
}

fn parse_delimited_re(
  src: &[u8],
  pos: usize,
  end: usize,
  delim: u8,
  out_buf: &mut [u8],
  out_len: &mut [usize],
  next_pos: &mut [usize]
) -> bool
  requires pos <= end
  requires end <= src.len()
{
  let mut p: usize = pos
  let mut o: usize = 0usize
  let mut in_bracket: bool = false
  let mut first_br: bool = false
  while p < end {
    let c: u8 = src[p]
    if c == 10u8 { return false }
    if !in_bracket && c == delim {
      out_len[0] = o
      next_pos[0] = p + 1usize
      return true
    }
    if c == 92u8 && !in_bracket {
      if p + 1usize >= end { return false }
      let nc: u8 = src[p + 1usize]
      if nc == 10u8 { return false }
      if nc == delim {
        if o >= out_buf.len() { return false }
        out_buf[o] = delim
        o = o + 1usize
      } else {
        if o + 2usize > out_buf.len() { return false }
        out_buf[o] = 92u8
        out_buf[o + 1usize] = nc
        o = o + 2usize
      }
      p = p + 2usize
      continue
    }
    if c == 91u8 && !in_bracket {
      in_bracket = true
      first_br = true
    } else if in_bracket {
      if c == 94u8 && first_br {
      } else if c == 93u8 && !first_br {
        in_bracket = false
      } else {
        first_br = false
      }
    }
    if o >= out_buf.len() { return false }
    out_buf[o] = c
    o = o + 1usize
    p = p + 1usize
  }
  return false
}

fn parse_y_part(
  src: &[u8],
  pos: usize,
  end: usize,
  delim: u8,
  out_buf: &mut [u8],
  out_len: &mut [usize],
  next_pos: &mut [usize]
) -> bool
  requires pos <= end
  requires end <= src.len()
{
  let mut p: usize = pos
  let mut o: usize = 0usize
  while p < end {
    let c: u8 = src[p]
    if c == 10u8 { return false }
    if c == delim {
      out_len[0] = o
      next_pos[0] = p + 1usize
      return true
    }
    if c == 92u8 {
      if p + 1usize >= end || src[p + 1usize] == 10u8 { return false }
      let nc: u8 = src[p + 1usize]
      let b: u8 = if nc == 110u8 { 10u8 } else if nc == 116u8 { 9u8 } else { nc }
      if o >= out_buf.len() { return false }
      out_buf[o] = b
      o = o + 1usize
      p = p + 2usize
    } else {
      if o >= out_buf.len() { return false }
      out_buf[o] = c
      o = o + 1usize
      p = p + 1usize
    }
  }
  return false
}

fn parse_address(
  src: &[u8],
  pos: usize,
  end: usize,
  ere: bool,
  tmp_re: &mut [u8],
  kind_out: &mut [u8],
  val_out: &mut [u64],
  next_pos: &mut [usize],
  re_count: &mut [usize],
  last_re: &mut [usize],
  has_last_re: &mut [u8],
  lit_pool: &mut [u8],
  lit_used: &mut [usize],
  re_is_lit: &mut [u8],
  re_lit_off: &mut [usize],
  re_lit_len: &mut [usize],
  re_icase: &mut [u8],
  re_bol: &mut [u8],
  re_eol: &mut [u8],
  re_prog_off: &mut [usize],
  re_prog_len: &mut [usize],
  re_num_groups: &mut [usize],
  nfa_op: &mut [u8],
  nfa_a1: &mut [u32],
  nfa_a2: &mut [u32],
  nfa_len: &mut [usize],
  cbits: &mut [u64],
  class_count: &mut [usize],
  ucls_neg: &mut [u8],
  ucls_off: &mut [usize],
  ucls_len: &mut [usize],
  ucls_lo: &mut [u32],
  ucls_hi: &mut [u32],
  ucls_used: &mut [usize]
) -> i32
  requires pos <= end
  requires end <= src.len()
{
  let mut p: usize = pos
  while p < end && is_blank(src[p]) { p = p + 1usize }
  if p >= end { return 0i32 }
  let c: u8 = src[p]
  if c >= 48u8 && c <= 57u8 {
    let mut num: u64 = 0u64
    while p < end && src[p] >= 48u8 && src[p] <= 57u8 {
      let d: u64 = (src[p] - 48u8) as u64
      if num > 1844674407370955161u64 { return -1i32 }
      num = num * 10u64 + d
      p = p + 1usize
    }
    kind_out[0] = 1u8
    val_out[0] = num
    next_pos[0] = p
    return 1i32
  }
  if c == 36u8 {
    kind_out[0] = 2u8
    val_out[0] = 0u64
    next_pos[0] = p + 1usize
    return 1i32
  }
  if c == 47u8 || c == 92u8 {
    let mut delim: u8 = 47u8
    let mut re_start: usize = p + 1usize
    if c == 92u8 {
      if p + 1usize >= end || src[p + 1usize] == 10u8 { return -1i32 }
      delim = src[p + 1usize]
      re_start = p + 2usize
    }
    if re_start > end { return -1i32 }
    let mut rlen: [usize; 1] = [0usize]
    let mut npos: [usize; 1] = [0usize]
    if !parse_delimited_re(src, re_start, end, delim, tmp_re, &mut rlen, &mut npos) { return -1i32 }
    let mut rid: usize = 0usize
    let rl_v: usize = rlen[0]
    if rl_v == 0usize {
      if has_last_re[0] == 0u8 { return -1i32 }
      rid = last_re[0]
    } else {
      if re_count[0] >= 64usize || rl_v > tmp_re.len() { return -1i32 }
      rid = re_count[0]
      if !compile_regex(
        tmp_re, 0usize, rl_v, ere, false, rid,
        lit_pool, lit_used, re_is_lit, re_lit_off, re_lit_len, re_icase, re_bol, re_eol,
        re_prog_off, re_prog_len, re_num_groups, nfa_op, nfa_a1, nfa_a2, nfa_len, cbits, class_count,
        ucls_neg, ucls_off, ucls_len, ucls_lo, ucls_hi, ucls_used
      ) {
        return -1i32
      }
      re_count[0] = rid + 1usize
      last_re[0] = rid
      has_last_re[0] = 1u8
    }
    kind_out[0] = 3u8
    val_out[0] = rid as u64
    next_pos[0] = npos[0]
    return 1i32
  }
  return 0i32
}

// ---------- Output & Input Stream Helpers ----------

fn emit_bytes_buffered(
  out_fd: i32,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  src: &[u8],
  off: usize,
  len: usize
) -> bool
  requires out_cap <= out_buf.len()
  requires off <= src.len()
  requires len <= src.len() - off
{
  if len == 0usize { return true }
  let mut opos: usize = out_pos_box[0]
  if opos > out_buf.len() { return false }
  if len <= out_cap {
    if opos + len > out_cap {
      if opos > 0usize {
        if !write_all_fd(out_fd, out_buf, 0usize, opos) { return false }
        opos = 0usize
      }
    }
    if opos > out_buf.len() || len > out_buf.len() - opos { return false }
    copy_bytes(out_buf, opos, src, off, len)
    out_pos_box[0] = opos + len
    return true
  }
  if opos > 0usize {
    if !write_all_fd(out_fd, out_buf, 0usize, opos) { return false }
    out_pos_box[0] = 0usize
  }
  return write_all_fd(out_fd, src, off, len)
}

fn emit_line_buffered(
  out_fd: i32,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  line: &[u8],
  line_off: usize,
  line_len: usize,
  has_nl: bool
) -> bool
  requires out_cap <= out_buf.len()
  requires line_off <= line.len()
  requires line_len <= line.len() - line_off
{
  if !emit_bytes_buffered(out_fd, out_buf, out_cap, out_pos_box, line, line_off, line_len) {
    return false
  }
  if has_nl {
    let mut opos: usize = out_pos_box[0]
    if opos >= out_cap {
      if opos > out_buf.len() { return false }
      if !write_all_fd(out_fd, out_buf, 0usize, opos) { return false }
      opos = 0usize
    }
    out_buf[opos] = 10u8
    out_pos_box[0] = opos + 1usize
  }
  return true
}

// Read more bytes from fds[cur_fd_idx..num_fds] into buf[dst_off..dst_off+max_n].
// Returns: >0 bytes read, 0 on all_eof, -1 on I/O error.
fn read_multi_fd(
  fds: &[i64],
  foffs: &mut [i64],
  num_fds: usize,
  fd_idx_box: &mut [usize],
  buf: &mut [u8],
  dst_off: usize,
  max_n: usize
) -> i64
  requires dst_off <= buf.len()
  requires max_n <= buf.len() - dst_off
{
  if max_n == 0usize { return 0i64 }
  while fd_idx_box[0] < num_fds {
    let fidx: usize = fd_idx_box[0]
    let fd: i64 = fds[fidx]
    let nr: i64 = read_src(fd, foffs[fidx], buf, dst_off, max_n)
    if nr < 0i64 { return -1i64 }
    if nr > 0i64 {
      if fd != -2i64 { foffs[fidx] = foffs[fidx] + nr }
      return nr
    }
    fd_idx_box[0] = fidx + 1usize
  }
  return 0i64
}

// Fast chunk-streaming path for single global literal substitution: s/lit/rep/g
// (when lit has no '\n', simple replacement, no address, no -n, no p flag, case-sensitive).
fn run_fast_lit_sub_g(
  fds: &[i64],
  foffs: &mut [i64],
  num_fds: usize,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  lit_pool: &[u8],
  lit_off: usize,
  lit_len: usize,
  rep_pool: &[u8],
  rep_off: usize,
  rep_len: usize
) -> i32
  requires in_cap <= in_buf.len()
  requires out_cap <= out_buf.len()
  requires lit_off <= lit_pool.len()
  requires lit_len <= lit_pool.len() - lit_off
  requires rep_off <= rep_pool.len()
  requires rep_len <= rep_pool.len() - rep_off
{
  let mut fd_idx: [usize; 1] = [0usize]
  let mut fill: usize = 0usize
  let tail_keep: usize = if lit_len > 1usize { lit_len - 1usize } else { 0usize }
  let mut eof: bool = false

  while !eof {
    if fill > in_cap || fill > in_buf.len() { return -1i32 }
    let space: usize = in_cap - fill
    if space > in_buf.len() - fill { return -1i32 }
    let nr: i64 = read_multi_fd(fds, foffs, num_fds, &mut fd_idx, in_buf, fill, space)
    if nr < 0i64 { return -1i32 }
    if nr == 0i64 {
      eof = true
    } else {
      fill = fill + (nr as usize)
    }
    if fill > in_buf.len() { return -1i32 }
    let mut safe_end: usize = if eof { fill } else if fill > tail_keep { fill - tail_keep } else { 0usize }
    if !eof && safe_end <= in_buf.len() {
      let ucut: usize = utf8_safe_cut(in_buf, safe_end)
      safe_end = ucut
    }
    if safe_end > 0usize && safe_end <= in_buf.len() {
      if utf8_has_non_ascii(in_buf, 0usize, safe_end) {
        if !utf8_valid_slice(in_buf, 0usize, safe_end) {
          return -2i32
        }
      }
    }
    let mut pos: usize = 0usize
    while pos < safe_end {
      if pos > fill || fill > in_buf.len() { return -1i32 }
      let hit: usize = find_lit_exact(in_buf, pos, fill, lit_pool, lit_off, lit_len)
      if hit >= safe_end {
        if pos > in_buf.len() || safe_end < pos || safe_end - pos > in_buf.len() - pos { return -1i32 }
        if !emit_bytes_buffered(1i32, out_buf, out_cap, out_pos_box, in_buf, pos, safe_end - pos) {
          return -1i32
        }
        pos = safe_end
        break
      }
      if hit > pos {
        if pos > in_buf.len() || hit - pos > in_buf.len() - pos { return -1i32 }
        if !emit_bytes_buffered(1i32, out_buf, out_cap, out_pos_box, in_buf, pos, hit - pos) {
          return -1i32
        }
      }
      if rep_len > 0usize {
        if !emit_bytes_buffered(1i32, out_buf, out_cap, out_pos_box, rep_pool, rep_off, rep_len) {
          return -1i32
        }
      }
      pos = hit + lit_len
    }
    let rem: usize = if fill > pos { fill - pos } else { 0usize }
    if rem > 0usize && pos > 0usize {
      let mut ci: usize = 0usize
      while ci < rem {
        in_buf[ci] = in_buf[pos + ci]
        ci = ci + 1usize
      }
    }
    fill = rem
  }
  return 0i32
}

// ---------- Main Entry Point ----------

fn read_next_line_append(
  fds: &[i64],
  foffs: &mut [i64],
  num_fds: usize,
  fd_idx_box: &mut [usize],
  in_buf: &mut [u8],
  in_cap: usize,
  in_pos_box: &mut [usize],
  in_end_box: &mut [usize],
  all_eof_box: &mut [bool],
  out_buf: &mut [u8],
  out_off: usize,
  out_cap: usize,
  out_len_box: &mut [usize],
  has_nl_box: &mut [bool]
) -> i32
  requires in_cap <= in_buf.len()
  requires out_cap <= out_buf.len()
{
  // Returns: 1 = read a line (appended at out_off), 0 = EOF before any bytes, -1 = I/O error, -2 = buffer too small
  let mut in_pos: usize = in_pos_box[0]
  let mut in_end: usize = in_end_box[0]
  let mut all_eof: bool = all_eof_box[0]
  if in_pos == in_end && !all_eof {
    let nr: i64 = read_multi_fd(fds, foffs, num_fds, fd_idx_box, in_buf, 0usize, in_cap)
    if nr < 0i64 { return -1i32 }
    if nr == 0i64 {
      all_eof_box[0] = true
      in_pos_box[0] = 0usize
      in_end_box[0] = 0usize
      return 0i32
    }
    in_pos = 0usize
    in_end = nr as usize
  }
  if in_pos == in_end && all_eof {
    return 0i32
  }
  let mut written: usize = 0usize
  let mut got_nl: bool = false
  loop {
    if in_pos > in_end || in_end > in_buf.len() { return -1i32 }
    let nl_c: usize = find_byte_swar(in_buf, in_pos, in_end, 10u8)
    let chunk: usize = in_end - in_pos
    let take: usize = if nl_c < in_end { nl_c - in_pos } else { chunk }
    if out_off + written + take > out_cap {
      in_pos_box[0] = in_pos
      in_end_box[0] = in_end
      all_eof_box[0] = all_eof
      out_len_box[0] = written
      return -2i32
    }
    if take > 0usize {
      if out_off + written <= out_buf.len() && take <= out_buf.len() - (out_off + written) && in_pos <= in_buf.len() && take <= in_buf.len() - in_pos {
        copy_bytes(out_buf, out_off + written, in_buf, in_pos, take)
        written = written + take
      } else {
        return -1i32
      }
    }
    if nl_c < in_end {
      in_pos = nl_c + 1usize
      got_nl = true
      break
    }
    in_pos = 0usize
    in_end = 0usize
    let nr: i64 = read_multi_fd(fds, foffs, num_fds, fd_idx_box, in_buf, 0usize, in_cap)
    if nr < 0i64 { return -1i32 }
    if nr == 0i64 {
      all_eof = true
      got_nl = false
      break
    }
    in_end = nr as usize
  }
  in_pos_box[0] = in_pos
  in_end_box[0] = in_end
  all_eof_box[0] = all_eof
  out_len_box[0] = written
  has_nl_box[0] = got_nl
  return 1i32
}

fn emit_u64_line(
  fd: i32,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  val: u64
) -> bool
  requires out_cap <= out_buf.len()
{
  let mut digs: [u8; 24] = [0u8; 24]
  let mut n: usize = 0usize
  let mut v: u64 = val
  if v == 0u64 {
    digs[0] = 48u8
    n = 1usize
  } else {
    while v > 0u64 {
      digs[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
  }
  let mut rev: [u8; 24] = [0u8; 24]
  let mut i: usize = 0usize
  while i < n {
    rev[i] = digs[n - 1usize - i]
    i = i + 1usize
  }
  let mut ok: bool = false
  if n <= rev.len() - 0usize {
    ok = emit_line_buffered(fd, out_buf, out_cap, out_pos_box, &rev, 0usize, n, true)
  }
  return ok
}

fn emit_list_escaped(
  out_fd: i32,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  src: &[u8],
  off: usize,
  len: usize
) -> bool
  requires out_cap <= out_buf.len()
  requires off <= src.len()
  requires len <= src.len() - off
{
  let mut tok = [0u8; 4]
  let mut i: usize = 0usize
  let mut col: usize = 0usize
  let wrap_col: usize = 60usize
  while i < len {
    let ch: u8 = src[off + i]
    i = i + 1usize
    if ch == 10u8 {
      tok[0] = 36u8
      tok[1] = 10u8
      if !emit_bytes_buffered(out_fd, out_buf, out_cap, out_pos_box, &tok, 0usize, 2usize) {
        return false
      }
      col = 0usize
      continue
    }
    let mut tlen: usize = 0usize
    if ch == 92u8 {
      tok[0] = 92u8; tlen = 1usize
    } else if ch == 7u8 {
      tok[0] = 92u8; tok[1] = 97u8; tlen = 2usize
    } else if ch == 8u8 {
      tok[0] = 92u8; tok[1] = 98u8; tlen = 2usize
    } else if ch == 12u8 {
      tok[0] = 92u8; tok[1] = 102u8; tlen = 2usize
    } else if ch == 13u8 {
      tok[0] = 92u8; tok[1] = 114u8; tlen = 2usize
    } else if ch == 9u8 {
      tok[0] = 92u8; tok[1] = 116u8; tlen = 2usize
    } else if ch == 11u8 {
      tok[0] = 92u8; tok[1] = 118u8; tlen = 2usize
    } else if ch < 32u8 || ch >= 127u8 {
      let v: u32 = ch as u32
      let d0: u8 = (48u32 + (v / 64u32)) as u8
      let d1: u8 = (48u32 + ((v / 8u32) % 8u32)) as u8
      let d2: u8 = (48u32 + (v % 8u32)) as u8
      tok[0] = 92u8; tok[1] = d0; tok[2] = d1; tok[3] = d2; tlen = 4usize
    } else {
      tok[0] = ch; tlen = 1usize
    }
    if col > 0usize && col + tlen >= wrap_col {
      let mut brk = [92u8, 10u8]
      if !emit_bytes_buffered(out_fd, out_buf, out_cap, out_pos_box, &brk, 0usize, 2usize) {
        return false
      }
      col = 0usize
    }
    if !emit_bytes_buffered(out_fd, out_buf, out_cap, out_pos_box, &tok, 0usize, tlen) {
      return false
    }
    col = col + tlen
  }
  if col > 0usize && col + 1usize >= wrap_col {
    let mut brk = [92u8, 10u8]
    if !emit_bytes_buffered(out_fd, out_buf, out_cap, out_pos_box, &brk, 0usize, 2usize) {
      return false
    }
  }
  tok[0] = 36u8
  tok[1] = 10u8
  return emit_bytes_buffered(out_fd, out_buf, out_cap, out_pos_box, &tok, 0usize, 2usize)
}

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut arg = alloc<u8>(4096usize) in r
    let mut errbuf = alloc<u8>(4608usize) in r
    let mut script_buf = alloc<u8>(32768usize) in r
    let mut script_len: usize = 0usize

    let mut opt_n: bool = false
    let mut opt_ere: bool = false
    let mut had_e: bool = false

    let mut first_pos: i64 = argc
    let mut idx: i64 = 1i64
    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_sed: argument too long\n")
        return 1i32
      }
      let len: usize = an as usize
      if len == 0usize || arg[0] != 45u8 || len == 1usize {
        first_pos = idx
        break
      }
      if len == 2usize && arg[1] == 45u8 {
        first_pos = idx + 1i64
        break
      }
      let mut j: usize = 1usize
      while j < len {
        let ch: u8 = arg[j]
        if ch == 110u8 {
          opt_n = true
          j = j + 1usize
        } else if ch == 69u8 || ch == 114u8 {
          opt_ere = true
          j = j + 1usize
        } else if ch == 101u8 {
          had_e = true
          let mut s_off: usize = 0usize
          let mut slen: usize = 0usize
          if j + 1usize < len {
            s_off = j + 1usize
            slen = len - s_off
          } else {
            idx = idx + 1i64
            if idx >= argc {
              emit_err_str(errbuf, "phase_sed: option requires an argument -- e\n")
              return 1i32
            }
            let sn: i64 = cli_arg_bytes(idx as usize, arg)
            if sn < 0i64 || sn >= 4096i64 {
              emit_err_str(errbuf, "phase_sed: script argument too long\n")
              return 1i32
            }
            slen = sn as usize
          }
          if script_len + slen + 1usize > 32768usize || script_len > script_buf.len() || slen > script_buf.len() - script_len || s_off > arg.len() || slen > arg.len() - s_off {
            emit_err_str(errbuf, "phase_sed: script too long\n")
            return 1i32
          }
          copy_bytes(script_buf, script_len, arg, s_off, slen)
          script_len = script_len + slen
          script_buf[script_len] = 10u8
          script_len = script_len + 1usize
          j = len
        } else if ch == 102u8 {
          had_e = true
          let mut f_off: usize = 0usize
          let mut flen: usize = 0usize
          if j + 1usize < len {
            f_off = j + 1usize
            flen = len - f_off
          } else {
            idx = idx + 1i64
            if idx >= argc {
              emit_err_str(errbuf, "phase_sed: option requires an argument -- f\n")
              return 1i32
            }
            let fn_n: i64 = cli_arg_bytes(idx as usize, arg)
            if fn_n < 0i64 || fn_n >= 4096i64 {
              emit_err_str(errbuf, "phase_sed: script file path too long\n")
              return 1i32
            }
            flen = fn_n as usize
          }
          let mut sfd: i64 = -2i64
          let mut sfoff: i64 = 0i64
          if flen == 1usize && arg[f_off] == 45u8 {
            sfd = 0i32
          } else {
            let mut fpath = alloc<u8>(flen + 1usize) in r
            if flen <= fpath.len() - 0usize && f_off <= arg.len() && flen <= arg.len() - f_off {
              copy_bytes(fpath, 0usize, arg, f_off, flen)
              fpath[flen] = 0u8
              sfd = open_readonly(fpath, flen)
              if sfd < 0i64 {
                emit_file_err(errbuf, fpath, flen, "No such file or directory")
                return 1i32
              }
            } else {
              return 1i32
            }
          }
          loop {
            if script_len + 1usize >= 32768usize || script_len > script_buf.len() {
              if sfd >= 0i64 { let _c: i32 = close_fd(sfd as i32) }
              emit_err_str(errbuf, "phase_sed: script too long\n")
              return 1i32
            }
            let max_r: usize = 32767usize - script_len
            let nr: i64 = if script_len <= script_buf.len() && max_r <= script_buf.len() - script_len {
              read_src(sfd, sfoff, script_buf, script_len, max_r)
            } else {
              if sfd >= 0i64 { let _c: i32 = close_fd(sfd as i32) }
              emit_err_str(errbuf, "phase_sed: script too long\n")
              return 1i32
            }
            if nr > 0i64 && sfd != -2i64 { sfoff = sfoff + nr }
            if nr < 0i64 {
              if sfd >= 0i64 { let _c: i32 = close_fd(sfd as i32) }
              emit_err_str(errbuf, "phase_sed: I/O error reading script file\n")
              return 1i32
            }
            if nr == 0i64 { break }
            script_len = script_len + (nr as usize)
          }
          if sfd >= 0i64 { let _c: i32 = close_fd(sfd as i32) }
          script_buf[script_len] = 10u8
          script_len = script_len + 1usize
          j = len
        } else {
          emit_illegal_opt(errbuf, ch)
          return 1i32
        }
      }
      idx = idx + 1i64
    }

    if !had_e {
      if first_pos >= argc {
        emit_err_str(errbuf, "usage: phase_sed [-En] script [file ...]\n       phase_sed [-En] [-e script] ... [file ...]\n")
        return 1i32
      }
      let sn: i64 = cli_arg_bytes(first_pos as usize, arg)
      if sn < 0i64 || sn >= 4096i64 {
        emit_err_str(errbuf, "phase_sed: script argument too long\n")
        return 1i32
      }
      let slen: usize = sn as usize
      copy_bytes(script_buf, 0usize, arg, 0usize, slen)
      script_len = slen
      script_buf[script_len] = 10u8
      script_len = script_len + 1usize
      first_pos = first_pos + 1i64
    }

    if script_len > 0usize && script_len <= script_buf.len() {
      if utf8_has_non_ascii(script_buf, 0usize, script_len) {
        if !utf8_valid_slice(script_buf, 0usize, script_len) {
          emit_err_str(errbuf, "phase_sed: Illegal byte sequence\n")
          return 1i32
        }
      }
    }

    // Command & Regex pools
    let mut cmd_kind = alloc<u8>(64usize) in r
    let mut cmd_a1k = alloc<u8>(64usize) in r
    let mut cmd_a1v = alloc<u64>(64usize) in r
    let mut cmd_a2k = alloc<u8>(64usize) in r
    let mut cmd_a2v = alloc<u64>(64usize) in r
    let mut cmd_neg = alloc<u8>(64usize) in r
    let mut cmd_in_rng = alloc<u8>(64usize) in r
    let mut cmd_re = alloc<usize>(64usize) in r
    let mut cmd_rep_off = alloc<usize>(64usize) in r
    let mut cmd_rep_len = alloc<usize>(64usize) in r
    let mut cmd_rep_simple = alloc<u8>(64usize) in r
    let mut cmd_s_flags = alloc<u32>(64usize) in r
    let mut cmd_s_nth = alloc<u32>(64usize) in r
    let mut cmd_y_id = alloc<usize>(64usize) in r
    let mut cmd_y_utf8 = alloc<u8>(64usize) in r
    let mut cmd_lbl_id = alloc<usize>(64usize) in r
    let mut cmd_lbl_has = alloc<u8>(64usize) in r
    let mut cmd_count: usize = 0usize
    let mut lbl_pool = alloc<u8>(4096usize) in r
    let mut lbl_used: usize = 0usize
    let mut lbl_off = alloc<usize>(64usize) in r
    let mut lbl_len = alloc<usize>(64usize) in r
    let mut lbl_cmd = alloc<usize>(64usize) in r
    let mut lbl_count: usize = 0usize
    let mut br_pool = alloc<u8>(4096usize) in r
    let mut br_used: usize = 0usize
    let mut br_off = alloc<usize>(64usize) in r
    let mut br_len = alloc<usize>(64usize) in r
    let mut br_count: usize = 0usize
    let mut grp_stack = alloc<usize>(32usize) in r
    let mut grp_depth: usize = 0usize
    let mut txt_pool = alloc<u8>(32768usize) in r
    let mut txt_used: usize = 0usize
    let mut cmd_txt_off = alloc<usize>(64usize) in r
    let mut cmd_txt_len = alloc<usize>(64usize) in r
    let mut app_queue = alloc<usize>(64usize) in r

    let mut rep_pool = alloc<u8>(16384usize) in r
    let mut rep_used: usize = 0usize
    let mut lit_pool = alloc<u8>(16384usize) in r
    let mut lit_used = alloc<usize>(1usize) in r
    lit_used[0] = 0usize
    let mut y_luts = alloc<u8>(4096usize) in r
    let mut y_count: usize = 0usize
    let mut yu_off = alloc<usize>(16usize) in r
    let mut yu_len = alloc<usize>(16usize) in r
    let mut yu_src = alloc<u32>(4096usize) in r
    let mut yu_dst = alloc<u32>(4096usize) in r
    let mut yu_used: usize = 0usize
    let mut yu_count: usize = 0usize

    let mut re_is_lit = alloc<u8>(64usize) in r
    let mut re_lit_off = alloc<usize>(64usize) in r
    let mut re_lit_len = alloc<usize>(64usize) in r
    let mut re_icase = alloc<u8>(64usize) in r
    let mut re_bol = alloc<u8>(64usize) in r
    let mut re_eol = alloc<u8>(64usize) in r
    let mut re_prog_off = alloc<usize>(64usize) in r
    let mut re_prog_len = alloc<usize>(64usize) in r
    let mut re_num_groups = alloc<usize>(64usize) in r
    let mut re_count = alloc<usize>(1usize) in r
    re_count[0] = 0usize
    let mut last_re = alloc<usize>(1usize) in r
    last_re[0] = 0usize
    let mut has_last_re = alloc<u8>(1usize) in r
    has_last_re[0] = 0u8

    let mut nfa_op = alloc<u8>(4096usize) in r
    let mut nfa_a1 = alloc<u32>(4096usize) in r
    let mut nfa_a2 = alloc<u32>(4096usize) in r
    let mut nfa_len = alloc<usize>(1usize) in r
    nfa_len[0] = 0usize
    let mut cbits = alloc<u64>(512usize) in r
    let mut class_count = alloc<usize>(1usize) in r
    class_count[0] = 0usize
    let mut ucls_neg = alloc<u8>(128usize) in r
    let mut ucls_off = alloc<usize>(128usize) in r
    let mut ucls_len = alloc<usize>(128usize) in r
    let mut ucls_lo = alloc<u32>(1024usize) in r
    let mut ucls_hi = alloc<u32>(1024usize) in r
    let mut ucls_used = alloc<usize>(1usize) in r
    ucls_used[0] = 0usize

    let mut tmp_re = alloc<u8>(4096usize) in r
    let mut tmp_y1 = alloc<u8>(4096usize) in r
    let mut tmp_y2 = alloc<u8>(4096usize) in r
    let mut a_kind = alloc<u8>(1usize) in r
    let mut a_val = alloc<u64>(1usize) in r
    let mut npos_box = alloc<usize>(1usize) in r
    let mut rlen_box = alloc<usize>(1usize) in r
    let mut uses_dollar: bool = false

    // Parse script commands
    let mut sp: usize = 0usize
    while sp < script_len {
      while sp < script_len && (is_blank(script_buf[sp]) || script_buf[sp] == 59u8 || script_buf[sp] == 10u8) {
        sp = sp + 1usize
      }
      if sp >= script_len { break }
      if script_buf[sp] == 35u8 {
        while sp < script_len && script_buf[sp] != 10u8 { sp = sp + 1usize }
        continue
      }
      if cmd_count >= 64usize {
        emit_err_str(errbuf, "phase_sed: too many commands\n")
        return 1i32
      }
      let ci: usize = cmd_count
      cmd_a1k[ci] = 0u8
      cmd_a1v[ci] = 0u64
      cmd_a2k[ci] = 0u8
      cmd_a2v[ci] = 0u64
      cmd_neg[ci] = 0u8
      cmd_in_rng[ci] = 0u8
      cmd_lbl_has[ci] = 0u8
      cmd_lbl_id[ci] = 0usize

      if sp > script_len || script_len > script_buf.len() {
        emit_err_str(errbuf, "phase_sed: script parse error\n")
        return 1i32
      }
      let r1: i32 = parse_address(
        script_buf, sp, script_len, opt_ere, tmp_re, a_kind, a_val, npos_box,
        re_count, last_re, has_last_re, lit_pool, lit_used, re_is_lit, re_lit_off, re_lit_len,
        re_icase, re_bol, re_eol, re_prog_off, re_prog_len, re_num_groups,
        nfa_op, nfa_a1, nfa_a2, nfa_len, cbits, class_count,
        ucls_neg, ucls_off, ucls_len, ucls_lo, ucls_hi, ucls_used
      )
      if r1 < 0i32 {
        emit_err_str(errbuf, "phase_sed: invalid address or regular expression\n")
        return 1i32
      }
      if r1 == 1i32 {
        cmd_a1k[ci] = a_kind[0]
        cmd_a1v[ci] = a_val[0]
        if a_kind[0] == 2u8 { uses_dollar = true }
        sp = npos_box[0]
        while sp < script_len && is_blank(script_buf[sp]) { sp = sp + 1usize }
        if sp < script_len && script_buf[sp] == 44u8 {
          sp = sp + 1usize
          if sp > script_len || script_len > script_buf.len() {
            emit_err_str(errbuf, "phase_sed: invalid second address in range\n")
            return 1i32
          }
          let r2: i32 = parse_address(
            script_buf, sp, script_len, opt_ere, tmp_re, a_kind, a_val, npos_box,
            re_count, last_re, has_last_re, lit_pool, lit_used, re_is_lit, re_lit_off, re_lit_len,
            re_icase, re_bol, re_eol, re_prog_off, re_prog_len, re_num_groups,
            nfa_op, nfa_a1, nfa_a2, nfa_len, cbits, class_count,
            ucls_neg, ucls_off, ucls_len, ucls_lo, ucls_hi, ucls_used
          )
          if r2 != 1i32 {
            emit_err_str(errbuf, "phase_sed: invalid second address in range\n")
            return 1i32
          }
          cmd_a2k[ci] = a_kind[0]
          cmd_a2v[ci] = a_val[0]
          if a_kind[0] == 2u8 { uses_dollar = true }
          sp = npos_box[0]
        }
      }

      while sp < script_len && is_blank(script_buf[sp]) { sp = sp + 1usize }
      if sp < script_len && script_buf[sp] == 33u8 {
        cmd_neg[ci] = 1u8
        sp = sp + 1usize
        while sp < script_len && is_blank(script_buf[sp]) { sp = sp + 1usize }
      }
      if sp >= script_len || script_buf[sp] == 10u8 || script_buf[sp] == 59u8 {
        emit_err_str(errbuf, "phase_sed: missing command after address\n")
        return 1i32
      }

      let cmd_ch: u8 = script_buf[sp]
      sp = sp + 1usize

      if cmd_ch == 112u8 || cmd_ch == 100u8 || cmd_ch == 113u8 || cmd_ch == 104u8 || cmd_ch == 72u8 || cmd_ch == 103u8 || cmd_ch == 71u8 || cmd_ch == 120u8 || cmd_ch == 61u8 || cmd_ch == 80u8 || cmd_ch == 110u8 || cmd_ch == 78u8 || cmd_ch == 68u8 || cmd_ch == 81u8 || cmd_ch == 122u8 || cmd_ch == 108u8 {
        if (cmd_ch == 113u8 || cmd_ch == 61u8 || cmd_ch == 81u8) && cmd_a2k[ci] != 0u8 {
          emit_err_str(errbuf, "phase_sed: command expects at most 1 address\n")
          return 1i32
        }
        cmd_kind[ci] = if cmd_ch == 112u8 { 2u8 }
          else if cmd_ch == 100u8 { 3u8 }
          else if cmd_ch == 113u8 { 4u8 }
          else if cmd_ch == 104u8 { 6u8 }
          else if cmd_ch == 72u8 { 7u8 }
          else if cmd_ch == 103u8 { 8u8 }
          else if cmd_ch == 71u8 { 9u8 }
          else if cmd_ch == 120u8 { 10u8 }
          else if cmd_ch == 61u8 { 11u8 }
          else if cmd_ch == 80u8 { 15u8 }
          else if cmd_ch == 110u8 { 16u8 }
          else if cmd_ch == 78u8 { 17u8 }
          else if cmd_ch == 68u8 { 18u8 }
          else if cmd_ch == 81u8 { 25u8 }
          else if cmd_ch == 122u8 { 26u8 }
          else { 27u8 }
        while sp < script_len && is_blank(script_buf[sp]) { sp = sp + 1usize }
        if sp < script_len && script_buf[sp] != 59u8 && script_buf[sp] != 10u8 && script_buf[sp] != 125u8 {
          emit_err_str(errbuf, "phase_sed: extra characters at end of command\n")
          return 1i32
        }
        cmd_count = cmd_count + 1usize
      } else if cmd_ch == 58u8 {
        if cmd_a1k[ci] != 0u8 {
          emit_err_str(errbuf, "phase_sed: : cannot be used with address\n")
          return 1i32
        }
        while sp < script_len && is_blank(script_buf[sp]) { sp = sp + 1usize }
        let lstart: usize = lbl_used
        let mut lp: usize = lstart
        while sp < script_len && script_buf[sp] != 10u8 && script_buf[sp] != 59u8 && script_buf[sp] != 125u8 && !is_blank(script_buf[sp]) {
          if lp >= 4096usize { emit_err_str(errbuf, "phase_sed: label too long\n"); return 1i32 }
          lbl_pool[lp] = script_buf[sp]
          lp = lp + 1usize
          sp = sp + 1usize
        }
        if lp == lstart { emit_err_str(errbuf, "phase_sed: empty label\n"); return 1i32 }
        if lbl_count >= 64usize { emit_err_str(errbuf, "phase_sed: too many labels\n"); return 1i32 }
        lbl_off[lbl_count] = lstart
        lbl_len[lbl_count] = lp - lstart
        lbl_cmd[lbl_count] = ci
        lbl_count = lbl_count + 1usize
        lbl_used = lp
        while sp < script_len && is_blank(script_buf[sp]) { sp = sp + 1usize }
        if sp < script_len && script_buf[sp] != 59u8 && script_buf[sp] != 10u8 && script_buf[sp] != 125u8 {
          emit_err_str(errbuf, "phase_sed: extra characters at end of label\n")
          return 1i32
        }
        cmd_kind[ci] = 12u8
        cmd_count = cmd_count + 1usize
      } else if cmd_ch == 98u8 || cmd_ch == 116u8 || cmd_ch == 84u8 {
        while sp < script_len && is_blank(script_buf[sp]) { sp = sp + 1usize }
        let bstart: usize = br_used
        let mut bp: usize = bstart
        while sp < script_len && script_buf[sp] != 10u8 && script_buf[sp] != 59u8 && script_buf[sp] != 125u8 && !is_blank(script_buf[sp]) {
          if bp >= 4096usize { emit_err_str(errbuf, "phase_sed: branch label too long\n"); return 1i32 }
          br_pool[bp] = script_buf[sp]
          bp = bp + 1usize
          sp = sp + 1usize
        }
        if bp > bstart {
          if br_count >= 64usize { emit_err_str(errbuf, "phase_sed: too many branch targets\n"); return 1i32 }
          br_off[br_count] = bstart
          br_len[br_count] = bp - bstart
          cmd_lbl_has[ci] = 1u8
          cmd_lbl_id[ci] = br_count
          br_count = br_count + 1usize
          br_used = bp
        }
        while sp < script_len && is_blank(script_buf[sp]) { sp = sp + 1usize }
        if sp < script_len && script_buf[sp] != 59u8 && script_buf[sp] != 10u8 && script_buf[sp] != 125u8 {
          emit_err_str(errbuf, "phase_sed: extra characters at end of branch\n")
          return 1i32
        }
        cmd_kind[ci] = if cmd_ch == 98u8 { 13u8 } else if cmd_ch == 116u8 { 14u8 } else { 24u8 }
        cmd_count = cmd_count + 1usize
      } else if cmd_ch == 123u8 {
        if grp_depth >= 32usize {
          emit_err_str(errbuf, "phase_sed: { nesting too deep\n")
          return 1i32
        }
        cmd_kind[ci] = 19u8
        grp_stack[grp_depth] = ci
        grp_depth = grp_depth + 1usize
        cmd_count = cmd_count + 1usize
      } else if cmd_ch == 125u8 {
        if cmd_a1k[ci] != 0u8 || cmd_neg[ci] != 0u8 {
          emit_err_str(errbuf, "phase_sed: } cannot be used with address\n")
          return 1i32
        }
        if grp_depth == 0usize {
          emit_err_str(errbuf, "phase_sed: extra }\n")
          return 1i32
        }
        grp_depth = grp_depth - 1usize
        let open_ci: usize = grp_stack[grp_depth]
        cmd_lbl_id[open_ci] = ci
        cmd_kind[ci] = 20u8
        while sp < script_len && is_blank(script_buf[sp]) { sp = sp + 1usize }
        if sp < script_len && script_buf[sp] != 59u8 && script_buf[sp] != 10u8 && script_buf[sp] != 125u8 {
          emit_err_str(errbuf, "phase_sed: extra characters at end of }\n")
          return 1i32
        }
        cmd_count = cmd_count + 1usize
      } else if cmd_ch == 97u8 || cmd_ch == 105u8 || cmd_ch == 99u8 {
        if cmd_ch != 99u8 && cmd_a2k[ci] != 0u8 {
          emit_err_str(errbuf, "phase_sed: command expects at most 1 address\n")
          return 1i32
        }
        while sp < script_len && is_blank(script_buf[sp]) { sp = sp + 1usize }
        if sp < script_len && script_buf[sp] == 92u8 {
          sp = sp + 1usize
          if sp < script_len && script_buf[sp] == 10u8 {
            sp = sp + 1usize
          }
        }
        let tstart: usize = txt_used
        let mut tp: usize = tstart
        while sp < script_len {
          let tc: u8 = script_buf[sp]
          if tc == 92u8 && sp + 1usize < script_len {
            let nc: u8 = script_buf[sp + 1usize]
            if nc == 10u8 {
              if tp >= 32768usize { emit_err_str(errbuf, "phase_sed: text too long\n"); return 1i32 }
              txt_pool[tp] = 10u8
              tp = tp + 1usize
              sp = sp + 2usize
              continue
            }
            if tp >= 32768usize { emit_err_str(errbuf, "phase_sed: text too long\n"); return 1i32 }
            txt_pool[tp] = nc
            tp = tp + 1usize
            sp = sp + 2usize
            continue
          }
          if tc == 10u8 {
            sp = sp + 1usize
            break
          }
          if tp >= 32768usize { emit_err_str(errbuf, "phase_sed: text too long\n"); return 1i32 }
          txt_pool[tp] = tc
          tp = tp + 1usize
          sp = sp + 1usize
        }
        cmd_txt_off[ci] = tstart
        cmd_txt_len[ci] = tp - tstart
        txt_used = tp
        cmd_kind[ci] = if cmd_ch == 97u8 { 21u8 } else if cmd_ch == 105u8 { 22u8 } else { 23u8 }
        cmd_count = cmd_count + 1usize
      } else if cmd_ch == 121u8 {
        if sp >= script_len || script_buf[sp] == 10u8 || script_buf[sp] == 92u8 {
          emit_err_str(errbuf, "phase_sed: malformed y command delimiter\n")
          return 1i32
        }
        let delim: u8 = script_buf[sp]
        sp = sp + 1usize
        if sp > script_len || script_len > script_buf.len() {
          emit_err_str(errbuf, "phase_sed: unterminated y command\n")
          return 1i32
        }
        if !parse_y_part(script_buf, sp, script_len, delim, tmp_y1, rlen_box, npos_box) {
          emit_err_str(errbuf, "phase_sed: unterminated y command\n")
          return 1i32
        }
        let l1: usize = rlen_box[0]
        sp = npos_box[0]
        if sp > script_len || script_len > script_buf.len() {
          emit_err_str(errbuf, "phase_sed: unterminated y command\n")
          return 1i32
        }
        if !parse_y_part(script_buf, sp, script_len, delim, tmp_y2, rlen_box, npos_box) {
          emit_err_str(errbuf, "phase_sed: unterminated y command\n")
          return 1i32
        }
        let l2: usize = rlen_box[0]
        sp = npos_box[0]
        while sp < script_len && is_blank(script_buf[sp]) { sp = sp + 1usize }
        if sp < script_len && script_buf[sp] != 59u8 && script_buf[sp] != 10u8 && script_buf[sp] != 125u8 {
          emit_err_str(errbuf, "phase_sed: extra characters at end of y command\n")
          return 1i32
        }
        let mut y_has_utf8: bool = false
        if l1 <= tmp_y1.len() {
          if utf8_has_non_ascii(tmp_y1, 0usize, l1) { y_has_utf8 = true }
        }
        if !y_has_utf8 && l2 <= tmp_y2.len() {
          if utf8_has_non_ascii(tmp_y2, 0usize, l2) { y_has_utf8 = true }
        }
        if !y_has_utf8 {
          if l1 != l2 {
            emit_err_str(errbuf, "phase_sed: y transform strings are not the same length\n")
            return 1i32
          }
          if y_count >= 16usize {
            emit_err_str(errbuf, "phase_sed: too many y commands\n")
            return 1i32
          }
          let yid: usize = y_count
          y_count = y_count + 1usize
          let base: usize = yid * 256usize
          let mut bi: usize = 0usize
          while bi < 256usize { y_luts[base + bi] = bi as u8; bi = bi + 1usize }
          // Forward order: matches macOS BSD sed when duplicate bytes appear in src
          let mut yi: usize = 0usize
          while yi < l1 {
            y_luts[base + (tmp_y1[yi] as usize)] = tmp_y2[yi]
            yi = yi + 1usize
          }
          cmd_kind[ci] = 5u8
          cmd_y_id[ci] = yid
          cmd_y_utf8[ci] = 0u8
          cmd_count = cmd_count + 1usize
        } else {
          if yu_count >= 16usize {
            emit_err_str(errbuf, "phase_sed: too many y commands\n")
            return 1i32
          }
          let yid: usize = yu_count
          let ystart: usize = yu_used
          let mut p1: usize = 0usize
          let mut p2: usize = 0usize
          let mut cnt1: usize = 0usize
          let mut st1: [usize; 1] = [1usize]
          let mut st2: [usize; 1] = [1usize]
          while p1 < l1 && p2 < l2 {
            if p1 > l1 || p2 > l2 || l1 > tmp_y1.len() || l2 > tmp_y2.len() {
              emit_err_str(errbuf, "phase_sed: Illegal byte sequence\n")
              return 1i32
            }
            let c1: u32 = utf8_decode_at(tmp_y1, p1, l1, &mut st1)
            let c2: u32 = utf8_decode_at(tmp_y2, p2, l2, &mut st2)
            if c1 == 4294967295u32 || c2 == 4294967295u32 {
              emit_err_str(errbuf, "phase_sed: Illegal byte sequence\n")
              return 1i32
            }
            if yu_used >= 4096usize {
              emit_err_str(errbuf, "phase_sed: y transform too large\n")
              return 1i32
            }
            yu_src[yu_used] = c1
            yu_dst[yu_used] = c2
            yu_used = yu_used + 1usize
            cnt1 = cnt1 + 1usize
            p1 = p1 + st1[0]
            p2 = p2 + st2[0]
          }
          if p1 != l1 || p2 != l2 {
            emit_err_str(errbuf, "phase_sed: y transform strings are not the same length\n")
            return 1i32
          }
          yu_off[yid] = ystart
          yu_len[yid] = cnt1
          yu_count = yu_count + 1usize
          cmd_kind[ci] = 5u8
          cmd_y_id[ci] = yid
          cmd_y_utf8[ci] = 1u8
          cmd_count = cmd_count + 1usize
        }
      } else if cmd_ch == 115u8 {
        if sp >= script_len || script_buf[sp] == 10u8 || script_buf[sp] == 92u8 {
          emit_err_str(errbuf, "phase_sed: malformed substitute delimiter\n")
          return 1i32
        }
        let delim: u8 = script_buf[sp]
        sp = sp + 1usize
        if sp > script_len || script_len > script_buf.len() {
          emit_err_str(errbuf, "phase_sed: unterminated substitute pattern\n")
          return 1i32
        }
        if !parse_delimited_re(script_buf, sp, script_len, delim, tmp_re, rlen_box, npos_box) {
          emit_err_str(errbuf, "phase_sed: unterminated substitute pattern\n")
          return 1i32
        }
        sp = npos_box[0]
        let pat_len: usize = rlen_box[0]

        let rep_start: usize = rep_used
        let mut rep_p: usize = rep_start
        let mut rep_simple: u8 = 1u8
        let mut max_backref: usize = 0usize
        let mut closed_rep: bool = false
        while sp < script_len {
          let c: u8 = script_buf[sp]
          if c == 10u8 { break }
          if c == delim { sp = sp + 1usize; closed_rep = true; break }
          if c == 38u8 {
            rep_simple = 0u8
            if rep_p >= 16384usize { break }
            rep_pool[rep_p] = 38u8
            rep_p = rep_p + 1usize
            sp = sp + 1usize
          } else if c == 92u8 {
            if sp + 1usize >= script_len { break }
            let nc: u8 = script_buf[sp + 1usize]
            if nc == 10u8 || nc == 110u8 {
              if rep_p >= 16384usize { break }
              rep_pool[rep_p] = 10u8
              rep_p = rep_p + 1usize
              sp = sp + 2usize
            } else if nc >= 49u8 && nc <= 57u8 {
              rep_simple = 0u8
              let gnum: usize = (nc - 48u8) as usize
              if gnum > max_backref { max_backref = gnum }
              if rep_p + 2usize > 16384usize { break }
              rep_pool[rep_p] = 92u8
              rep_pool[rep_p + 1usize] = nc
              rep_p = rep_p + 2usize
              sp = sp + 2usize
            } else if nc == 38u8 || nc == 92u8 {
              rep_simple = 0u8
              if rep_p + 2usize > 16384usize { break }
              rep_pool[rep_p] = 92u8
              rep_pool[rep_p + 1usize] = nc
              rep_p = rep_p + 2usize
              sp = sp + 2usize
            } else {
              if rep_p >= 16384usize { break }
              rep_pool[rep_p] = nc
              rep_p = rep_p + 1usize
              sp = sp + 2usize
            }
          } else {
            if rep_p >= 16384usize { break }
            rep_pool[rep_p] = c
            rep_p = rep_p + 1usize
            sp = sp + 1usize
          }
        }
        if !closed_rep {
          emit_err_str(errbuf, "phase_sed: unterminated substitute replacement\n")
          return 1i32
        }
        rep_used = rep_p

        let mut s_flags: u32 = 0u32
        let mut s_nth: u32 = 1u32
        let mut has_g_or_n: bool = false
        while sp < script_len && script_buf[sp] != 59u8 && script_buf[sp] != 10u8 && script_buf[sp] != 125u8 {
          let fc: u8 = script_buf[sp]
          if is_blank(fc) { sp = sp + 1usize; continue }
          if fc == 103u8 {
            if has_g_or_n { emit_err_str(errbuf, "phase_sed: more than one number or 'g' in substitute flags\n"); return 1i32 }
            has_g_or_n = true
            s_flags = s_flags | 1u32
            s_nth = 0u32
            sp = sp + 1usize
          } else if fc == 112u8 {
            s_flags = s_flags | 2u32
            sp = sp + 1usize
          } else if fc == 105u8 || fc == 73u8 {
            s_flags = s_flags | 4u32
            sp = sp + 1usize
          } else if fc >= 48u8 && fc <= 57u8 {
            if has_g_or_n { emit_err_str(errbuf, "phase_sed: more than one number or 'g' in substitute flags\n"); return 1i32 }
            has_g_or_n = true
            let mut nval: u32 = 0u32
            while sp < script_len && script_buf[sp] >= 48u8 && script_buf[sp] <= 57u8 {
              let d: u32 = (script_buf[sp] - 48u8) as u32
              if nval > 1000000u32 { emit_err_str(errbuf, "phase_sed: substitute occurrence number too large\n"); return 1i32 }
              nval = nval * 10u32 + d
              sp = sp + 1usize
            }
            if nval == 0u32 { emit_err_str(errbuf, "phase_sed: substitute occurrence number must be > 0\n"); return 1i32 }
            s_nth = nval
          } else {
            emit_err_str(errbuf, "phase_sed: bad flag in substitute command\n")
            return 1i32
          }
        }

        let icase: bool = (s_flags & 4u32) != 0u32
        let mut rid: usize = 0usize
        if pat_len == 0usize {
          if has_last_re[0] == 0u8 { emit_err_str(errbuf, "phase_sed: first RE may not be empty\n"); return 1i32 }
          rid = last_re[0]
        } else {
          if re_count[0] >= 64usize || pat_len > tmp_re.len() { emit_err_str(errbuf, "phase_sed: too many regular expressions\n"); return 1i32 }
          rid = re_count[0]
          if !compile_regex(
            tmp_re, 0usize, pat_len, opt_ere, icase, rid,
            lit_pool, lit_used, re_is_lit, re_lit_off, re_lit_len, re_icase, re_bol, re_eol,
            re_prog_off, re_prog_len, re_num_groups, nfa_op, nfa_a1, nfa_a2, nfa_len, cbits, class_count,
            ucls_neg, ucls_off, ucls_len, ucls_lo, ucls_hi, ucls_used
          ) {
            emit_err_str(errbuf, "phase_sed: invalid regular expression in substitute\n")
            return 1i32
          }
          re_count[0] = rid + 1usize
          last_re[0] = rid
          has_last_re[0] = 1u8
        }

        if max_backref > re_num_groups[rid] {
          emit_err_str(errbuf, "phase_sed: backreference not defined in the RE\n")
          return 1i32
        }

        cmd_kind[ci] = 1u8
        cmd_re[ci] = rid
        cmd_rep_off[ci] = rep_start
        cmd_rep_len[ci] = rep_p - rep_start
        cmd_rep_simple[ci] = rep_simple
        cmd_s_flags[ci] = s_flags
        cmd_s_nth[ci] = s_nth
        cmd_count = cmd_count + 1usize
      } else {
        emit_err_str(errbuf, "phase_sed: invalid or unsupported command\n")
        return 1i32
      }
    }

    // Open input files
    let file_count: i64 = argc - first_pos
    let mut fds = alloc<i64>(64usize) in r
    let mut foffs = alloc<i64>(64usize) in r
    let mut num_fds: usize = 0usize
    if file_count <= 0i64 {
      fds[0] = -2i64
      foffs[0] = 0i64
      num_fds = 1usize
    } else {
      if file_count > 64i64 {
        emit_err_str(errbuf, "phase_sed: too many input files\n")
        return 1i32
      }
      let mut fi: i64 = 0i64
      while fi < file_count {
        let pn: i64 = cli_arg_bytes((first_pos + fi) as usize, arg)
        if pn < 0i64 || pn >= 4096i64 {
          emit_err_str(errbuf, "phase_sed: file path too long\n")
          return 1i32
        }
        let plen: usize = pn as usize
        if plen == 1usize && arg[0] == 45u8 {
          fds[num_fds] = -2i64
          foffs[num_fds] = 0i64
          num_fds = num_fds + 1usize
        } else {
          let fd: i64 = open_readonly(arg, plen)
          if fd < 0i64 {
            emit_file_err(errbuf, arg, plen, "No such file or directory")
            let mut k: usize = 0usize
            while k < num_fds {
              if fds[k] >= 0i64 { let _c: i32 = close_fd(fds[k] as i32) }
              k = k + 1usize
            }
            return 1i32
          }
          fds[num_fds] = fd
          foffs[num_fds] = 0i64
          num_fds = num_fds + 1usize
        }
        fi = fi + 1i64
      }
    }

    if grp_depth != 0usize {
      emit_err_str(errbuf, "phase_sed: unclosed {\n")
      return 1i32
    }

    // Resolve branch labels (b / t) to target command indices
    let mut rci: usize = 0usize
    while rci < cmd_count {
      if (cmd_kind[rci] == 13u8 || cmd_kind[rci] == 14u8 || cmd_kind[rci] == 24u8) && cmd_lbl_has[rci] != 0u8 {
        let bid: usize = cmd_lbl_id[rci]
        let boff: usize = br_off[bid]
        let blen: usize = br_len[bid]
        let mut found_lbl: bool = false
        let mut li: usize = 0usize
        while li < lbl_count {
          if lbl_len[li] == blen {
            let loff: usize = lbl_off[li]
            let mut eq: bool = true
            let mut mi: usize = 0usize
            while mi < blen {
              if lbl_pool[loff + mi] != br_pool[boff + mi] { eq = false; break }
              mi = mi + 1usize
            }
            if eq {
              cmd_lbl_id[rci] = lbl_cmd[li]
              found_lbl = true
              break
            }
          }
          li = li + 1usize
        }
        if !found_lbl {
          emit_err_str(errbuf, "phase_sed: undefined label\n")
          return 1i32
        }
      }
      rci = rci + 1usize
    }

    let in_cap: usize = 65536usize
    let out_cap: usize = 65536usize
    let max_line_cap: usize = 67108864usize
    let mut in_buf = alloc<u8>(in_cap) in r
    let mut out_buf = alloc<u8>(out_cap) in r
    let mut out_pos_box = alloc<usize>(1usize) in r
    out_pos_box[0] = 0usize
    let mut io_err: bool = false
    let mut utf8_err: bool = false

    // Check fast chunk-streaming path: single unaddressed global literal s/lit/rep/g
    let mut did_fast_path: bool = false
    if !opt_n && cmd_count == 1usize && cmd_kind[0] == 1u8 && cmd_a1k[0] == 0u8 && cmd_neg[0] == 0u8 && cmd_rep_simple[0] != 0u8 {
      let sf: u32 = cmd_s_flags[0]
      let rid: usize = cmd_re[0]
      if sf == 1u32 && re_is_lit[rid] != 0u8 && re_icase[rid] == 0u8 && re_bol[rid] == 0u8 && re_eol[rid] == 0u8 {
        let loff: usize = re_lit_off[rid]
        let llen: usize = re_lit_len[rid]
        let ro0: usize = cmd_rep_off[0]
        let rl0: usize = cmd_rep_len[0]
        if llen > 0usize && llen < 4096usize && loff <= lit_pool.len() && llen <= lit_pool.len() - loff && loff <= loff + llen && loff + llen <= lit_pool.len() && ro0 <= rep_pool.len() && rl0 <= rep_pool.len() - ro0 {
          let nl_in_lit: usize = find_byte_swar(lit_pool, loff, loff + llen, 10u8)
          if nl_in_lit == loff + llen {
            did_fast_path = true
            let frc: i32 = run_fast_lit_sub_g(
              fds, foffs, num_fds, in_buf, in_cap, out_buf, out_cap, out_pos_box,
              lit_pool, loff, llen, rep_pool, ro0, rl0
            )
            if frc == -2i32 {
              utf8_err = true
            } else if frc != 0i32 {
              io_err = true
            }
          }
        }
      }
    }

    if !did_fast_path {
      let mut pat_cap: usize = 16384usize
      let mut pat_buf = alloc<u8>(pat_cap) in r
      let mut hold_cap: usize = 16384usize
      let mut hold_buf = alloc<u8>(hold_cap) in r
      let mut hold_len: usize = 0usize
      let mut tmp_cap: usize = 16384usize
      let mut tmp_buf = alloc<u8>(tmp_cap) in r

      let mut cur_pc = alloc<u32>(512usize) in r
      let mut nxt_pc = alloc<u32>(512usize) in r
      let mut cur_caps = alloc<u32>(10240usize) in r
      let mut nxt_caps = alloc<u32>(10240usize) in r
      let mut visited = alloc<u32>(512usize) in r
      let mut gen_box = alloc<u32>(1usize) in r
      gen_box[0] = 1u32
      let mut eps_stack = alloc<u32>(256usize) in r
      let mut eps_caps = alloc<u32>(5120usize) in r
      let mut caps_out = alloc<u32>(20usize) in r

      let mut fd_idx_box = alloc<usize>(1usize) in r
      fd_idx_box[0] = 0usize
      let mut in_pos: usize = 0usize
      let mut in_end: usize = 0usize
      let mut all_eof: bool = false
      let mut quit_now: bool = false
      let mut line_no: u64 = 0u64

      while !quit_now && !io_err {
        if in_pos == in_end && !all_eof {
          let nr: i64 = read_multi_fd(fds, foffs, num_fds, fd_idx_box, in_buf, 0usize, in_cap)
          if nr < 0i64 { io_err = true; break }
          if nr == 0i64 { all_eof = true } else { in_pos = 0usize; in_end = nr as usize }
        }
        if io_err || (in_pos == in_end && all_eof) { break }
        let nl_idx: usize = if in_pos <= in_end && in_end <= in_buf.len() {
          find_byte_swar(in_buf, in_pos, in_end, 10u8)
        } else {
          io_err = true
          break
        }
        let mut in_pat_buf: bool = false
        let mut line_start: usize = in_pos
        let mut line_len: usize = 0usize
        let mut has_nl: bool = false

        if nl_idx < in_end {
          line_len = nl_idx - in_pos
          has_nl = true
          in_pos = nl_idx + 1usize
        } else {
          let rem: usize = in_end - in_pos
          if !all_eof && in_pos > 0usize && rem < in_cap {
            let mut ci: usize = 0usize
            while ci < rem { in_buf[ci] = in_buf[in_pos + ci]; ci = ci + 1usize }
            in_pos = 0usize
            in_end = rem
            let nr: i64 = if in_end <= in_cap && in_end <= in_buf.len() && in_cap - in_end <= in_buf.len() - in_end {
              read_multi_fd(fds, foffs, num_fds, fd_idx_box, in_buf, in_end, in_cap - in_end)
            } else {
              -1i64
            }
            if nr < 0i64 { io_err = true; break }
            if nr == 0i64 { all_eof = true } else { in_end = in_end + (nr as usize) }
            let nl2: usize = if in_end <= in_buf.len() {
              find_byte_swar(in_buf, 0usize, in_end, 10u8)
            } else {
              io_err = true
              break
            }
            if nl2 < in_end {
              line_start = 0usize; line_len = nl2; has_nl = true; in_pos = nl2 + 1usize
            } else if all_eof {
              line_start = 0usize; line_len = in_end; has_nl = false; in_pos = in_end
            } else {
              in_pat_buf = true
            }
          } else if all_eof {
            line_start = in_pos; line_len = rem; has_nl = false; in_pos = in_end
          } else {
            in_pat_buf = true
          }
        }

        if in_pat_buf {
          let mut cur_len: usize = 0usize
          loop {
            let nl_c: usize = if in_pos <= in_end && in_end <= in_buf.len() {
              find_byte_swar(in_buf, in_pos, in_end, 10u8)
            } else {
              io_err = true
              break
            }
            let chunk: usize = in_end - in_pos
            let take: usize = if nl_c < in_end { nl_c - in_pos } else { chunk }
            if cur_len + take > pat_cap {
              let mut ncap: usize = pat_cap
              while ncap < cur_len + take {
                if ncap >= max_line_cap { io_err = true; break }
                ncap = ncap * 2usize
              }
              if io_err { break }
              let mut nbuf = alloc<u8>(ncap) in r
              if cur_len <= nbuf.len() && cur_len <= pat_buf.len() {
                copy_bytes(nbuf, 0usize, pat_buf, 0usize, cur_len)
              } else {
                io_err = true
                break
              }
              pat_buf = nbuf
              pat_cap = ncap
            }
            if cur_len <= pat_buf.len() && take <= pat_buf.len() - cur_len && in_pos <= in_buf.len() && take <= in_buf.len() - in_pos {
              copy_bytes(pat_buf, cur_len, in_buf, in_pos, take)
            } else {
              io_err = true
              break
            }
            cur_len = cur_len + take
            if nl_c < in_end {
              in_pos = nl_c + 1usize; has_nl = true; break
            }
            in_pos = 0usize; in_end = 0usize
            let nr: i64 = read_multi_fd(fds, foffs, num_fds, fd_idx_box, in_buf, 0usize, in_cap)
            if nr < 0i64 { io_err = true; break }
            if nr == 0i64 { all_eof = true; has_nl = false; break }
            in_end = nr as usize
          }
          if io_err { break }
          line_start = 0usize
          line_len = cur_len
        }

        let mut is_last_line: bool = false
        if uses_dollar {
          if in_pos < in_end {
            is_last_line = false
          } else if all_eof {
            is_last_line = true
          } else {
            if !in_pat_buf {
              if line_len > pat_cap {
                let mut ncap: usize = pat_cap
                while ncap < line_len {
                  if ncap >= max_line_cap { io_err = true; break }
                  ncap = ncap * 2usize
                }
                if io_err { break }
                pat_buf = alloc<u8>(ncap) in r
                pat_cap = ncap
              }
              if line_len <= pat_buf.len() && line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
                copy_bytes(pat_buf, 0usize, in_buf, line_start, line_len)
              } else {
                io_err = true
                break
              }
              in_pat_buf = true
              line_start = 0usize
            }
            in_pos = 0usize; in_end = 0usize
            let nr: i64 = read_multi_fd(fds, foffs, num_fds, fd_idx_box, in_buf, 0usize, in_cap)
            if nr < 0i64 { io_err = true; break }
            if nr == 0i64 { all_eof = true; is_last_line = true } else { in_end = nr as usize }
          }
        }

        line_no = line_no + 1u64
        let mut deleted: bool = false

        if in_pat_buf {
          if line_len <= pat_buf.len() {
            if utf8_has_non_ascii(pat_buf, 0usize, line_len) {
              if !utf8_valid_slice(pat_buf, 0usize, line_len) {
                utf8_err = true
                break
              }
            }
          }
        } else {
          if line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
            if utf8_has_non_ascii(in_buf, line_start, line_len) {
              if !utf8_valid_slice(in_buf, line_start, line_len) {
                utf8_err = true
                break
              }
            }
          }
        }

        let mut subst_made: bool = false
        let mut app_cnt: usize = 0usize
        let mut ci: usize = 0usize
        while ci < cmd_count {
          let a1k: u8 = cmd_a1k[ci]
          let a2k: u8 = cmd_a2k[ci]
          let mut active: bool = true
          let mut range_last: bool = false

          if a1k != 0u8 {
            // Check which address (1 or 2) needs evaluation
            let checking_end: bool = a2k != 0u8 && cmd_in_rng[ci] != 0u8
            let ak: u8 = if checking_end { a2k } else { a1k }
            let av: u64 = if checking_end { cmd_a2v[ci] } else { cmd_a1v[ci] }
            let mut m: bool = false
            if ak == 1u8 {
              m = if checking_end { line_no >= av } else { line_no == av }
            } else if ak == 2u8 {
              m = is_last_line
            } else {
              let rid: usize = av as usize
              if in_pat_buf {
                if line_len <= pat_buf.len() {
                  m = regex_find_from(
                    rid, pat_buf, 0usize, line_len, 0usize, line_len + 2usize,
                    re_is_lit, re_lit_off, re_lit_len, re_icase, re_bol, re_eol, lit_pool,
                    re_prog_off, re_prog_len, nfa_op, nfa_a1, nfa_a2, cbits,
                    ucls_neg, ucls_off, ucls_len, ucls_lo, ucls_hi,
                    cur_pc, nxt_pc, cur_caps, nxt_caps, visited, gen_box, eps_stack, eps_caps, caps_out
                  )
                } else {
                  io_err = true
                  break
                }
              } else {
                if line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
                  m = regex_find_from(
                    rid, in_buf, line_start, line_len, 0usize, line_len + 2usize,
                    re_is_lit, re_lit_off, re_lit_len, re_icase, re_bol, re_eol, lit_pool,
                    re_prog_off, re_prog_len, nfa_op, nfa_a1, nfa_a2, cbits,
                    ucls_neg, ucls_off, ucls_len, ucls_lo, ucls_hi,
                    cur_pc, nxt_pc, cur_caps, nxt_caps, visited, gen_box, eps_stack, eps_caps, caps_out
                  )
                } else {
                  io_err = true
                  break
                }
              }
            }
            if a2k == 0u8 {
              active = m
            } else if !checking_end {
              if m {
                active = true
                if a2k == 1u8 && cmd_a2v[ci] <= line_no { cmd_in_rng[ci] = 0u8; range_last = true } else { cmd_in_rng[ci] = 1u8; range_last = is_last_line }
              } else {
                active = false
              }
            } else if a2k == 1u8 && line_no > cmd_a2v[ci] {
              // an earlier `d` skipped the line this range ends on
              cmd_in_rng[ci] = 0u8
              active = false
            } else {
              active = true
              if m { cmd_in_rng[ci] = 0u8; range_last = true } else { range_last = is_last_line }
            }
          }

          if cmd_neg[ci] != 0u8 { active = !active }
          if !active {
            if cmd_kind[ci] == 19u8 {
              ci = cmd_lbl_id[ci] + 1usize
              continue
            }
            ci = ci + 1usize
            continue
          }

          let kind: u8 = cmd_kind[ci]
          if kind == 2u8 {
            let ok: bool = if in_pat_buf {
              if line_len <= pat_buf.len() {
                emit_line_buffered(1i32, out_buf, out_cap, out_pos_box, pat_buf, 0usize, line_len, has_nl)
              } else { false }
            } else {
              if line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
                emit_line_buffered(1i32, out_buf, out_cap, out_pos_box, in_buf, line_start, line_len, has_nl)
              } else { false }
            }
            if !ok { io_err = true; break }
          } else if kind == 3u8 {
            deleted = true
            break
          } else if kind == 4u8 {
            quit_now = true
            break
          } else if kind == 6u8 {
            // h: copy pattern space to hold space
            if line_len > hold_cap {
              let mut ncap: usize = hold_cap
              while ncap < line_len {
                if ncap >= max_line_cap { io_err = true; break }
                ncap = ncap * 2usize
              }
              if io_err { break }
              hold_buf = alloc<u8>(ncap) in r
              hold_cap = ncap
            }
            if line_len > 0usize {
              if in_pat_buf {
                if line_len <= hold_buf.len() - 0usize && line_len <= pat_buf.len() - 0usize {
                  copy_bytes(hold_buf, 0usize, pat_buf, 0usize, line_len)
                } else { io_err = true; break }
              } else {
                if line_len <= hold_buf.len() - 0usize && line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
                  copy_bytes(hold_buf, 0usize, in_buf, line_start, line_len)
                } else { io_err = true; break }
              }
            }
            hold_len = line_len
          } else if kind == 7u8 {
            // H: append newline + pattern space to hold space
            let need: usize = hold_len + 1usize + line_len
            if need > hold_cap {
              let mut ncap: usize = hold_cap
              while ncap < need {
                if ncap >= max_line_cap { io_err = true; break }
                ncap = ncap * 2usize
              }
              if io_err { break }
              let mut nh = alloc<u8>(ncap) in r
              if hold_len > 0usize {
                if hold_len <= nh.len() - 0usize && hold_len <= hold_buf.len() - 0usize {
                  copy_bytes(nh, 0usize, hold_buf, 0usize, hold_len)
                } else { io_err = true; break }
              }
              hold_buf = nh
              hold_cap = ncap
            }
            hold_buf[hold_len] = 10u8
            if line_len > 0usize {
              if in_pat_buf {
                if hold_len + 1usize <= hold_buf.len() && line_len <= hold_buf.len() - (hold_len + 1usize) && line_len <= pat_buf.len() - 0usize {
                  copy_bytes(hold_buf, hold_len + 1usize, pat_buf, 0usize, line_len)
                } else { io_err = true; break }
              } else {
                if hold_len + 1usize <= hold_buf.len() && line_len <= hold_buf.len() - (hold_len + 1usize) && line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
                  copy_bytes(hold_buf, hold_len + 1usize, in_buf, line_start, line_len)
                } else { io_err = true; break }
              }
            }
            hold_len = need
          } else if kind == 8u8 {
            // g: copy hold space to pattern space
            if hold_len > pat_cap {
              let mut ncap: usize = pat_cap
              while ncap < hold_len {
                if ncap >= max_line_cap { io_err = true; break }
                ncap = ncap * 2usize
              }
              if io_err { break }
              pat_buf = alloc<u8>(ncap) in r
              pat_cap = ncap
            }
            if hold_len > 0usize {
              if hold_len <= pat_buf.len() - 0usize && hold_len <= hold_buf.len() - 0usize {
                copy_bytes(pat_buf, 0usize, hold_buf, 0usize, hold_len)
              } else { io_err = true; break }
            }
            in_pat_buf = true
            line_start = 0usize
            line_len = hold_len
          } else if kind == 9u8 {
            // G: append newline + hold space to pattern space
            let need: usize = line_len + 1usize + hold_len
            if !in_pat_buf {
              let mut ncap: usize = pat_cap
              while ncap < need {
                if ncap >= max_line_cap { io_err = true; break }
                ncap = ncap * 2usize
              }
              if io_err { break }
              if ncap > pat_cap { pat_buf = alloc<u8>(ncap) in r; pat_cap = ncap }
              if line_len > 0usize {
                if line_len <= pat_buf.len() - 0usize && line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
                  copy_bytes(pat_buf, 0usize, in_buf, line_start, line_len)
                } else { io_err = true; break }
              }
              in_pat_buf = true
              line_start = 0usize
            } else if need > pat_cap {
              let mut ncap: usize = pat_cap
              while ncap < need {
                if ncap >= max_line_cap { io_err = true; break }
                ncap = ncap * 2usize
              }
              if io_err { break }
              let mut np = alloc<u8>(ncap) in r
              if line_len > 0usize {
                if line_len <= np.len() - 0usize && line_len <= pat_buf.len() - 0usize {
                  copy_bytes(np, 0usize, pat_buf, 0usize, line_len)
                } else { io_err = true; break }
              }
              pat_buf = np
              pat_cap = ncap
            }
            pat_buf[line_len] = 10u8
            if hold_len > 0usize {
              if line_len + 1usize <= pat_buf.len() && hold_len <= pat_buf.len() - (line_len + 1usize) && hold_len <= hold_buf.len() - 0usize {
                copy_bytes(pat_buf, line_len + 1usize, hold_buf, 0usize, hold_len)
              } else { io_err = true; break }
            }
            line_len = need
          } else if kind == 10u8 {
            // x: swap pattern space and hold space
            if !in_pat_buf {
              if line_len > pat_cap {
                let mut ncap: usize = pat_cap
                while ncap < line_len {
                  if ncap >= max_line_cap { io_err = true; break }
                  ncap = ncap * 2usize
                }
                if io_err { break }
                pat_buf = alloc<u8>(ncap) in r
                pat_cap = ncap
              }
              if line_len > 0usize {
                if line_len <= pat_buf.len() - 0usize && line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
                  copy_bytes(pat_buf, 0usize, in_buf, line_start, line_len)
                } else { io_err = true; break }
              }
              in_pat_buf = true
              line_start = 0usize
            }
            let tmp_b = pat_buf
            let tmp_c = pat_cap
            let tmp_l = line_len
            pat_buf = hold_buf
            pat_cap = hold_cap
            line_len = hold_len
            hold_buf = tmp_b
            hold_cap = tmp_c
            hold_len = tmp_l
          } else if kind == 11u8 {
            // =: print current 1-based line number + newline
            if !emit_u64_line(1i32, out_buf, out_cap, out_pos_box, line_no) {
              io_err = true
              break
            }
          } else if kind == 12u8 {
            // :label no-op
            ci = ci + 1usize
            continue
          } else if kind == 13u8 {
            // b [label]: unconditional branch
            if cmd_lbl_has[ci] != 0u8 {
              ci = cmd_lbl_id[ci]
              continue
            } else {
              break
            }
          } else if kind == 14u8 {
            // t [label]: branch if substitution occurred since last read or t
            if subst_made {
              subst_made = false
              if cmd_lbl_has[ci] != 0u8 {
                ci = cmd_lbl_id[ci]
                continue
              } else {
                break
              }
            }
          } else if kind == 15u8 {
            // P: print pattern space up to first newline
            let mut plen: usize = line_len
            let mut p_nl: bool = has_nl
            let first_nl: usize = if in_pat_buf {
              if line_len <= pat_buf.len() { find_byte_swar(pat_buf, 0usize, line_len, 10u8) } else { line_len }
            } else {
              if line_start <= line_start + line_len && line_start + line_len <= in_buf.len() {
                find_byte_swar(in_buf, line_start, line_start + line_len, 10u8) - line_start
              } else { line_len }
            }
            if first_nl < line_len {
              plen = first_nl
              p_nl = true
            }
            let ok: bool = if in_pat_buf {
              if plen <= pat_buf.len() - 0usize {
                emit_line_buffered(1i32, out_buf, out_cap, out_pos_box, pat_buf, 0usize, plen, p_nl)
              } else { false }
            } else {
              if line_start <= in_buf.len() && plen <= in_buf.len() - line_start {
                emit_line_buffered(1i32, out_buf, out_cap, out_pos_box, in_buf, line_start, plen, p_nl)
              } else { false }
            }
            if !ok { io_err = true; break }
          } else if kind == 16u8 {
            // n: print pattern space (unless -n), read next line into pattern space
            if !opt_n {
              let ok: bool = if in_pat_buf {
                if line_len <= pat_buf.len() - 0usize {
                  emit_line_buffered(1i32, out_buf, out_cap, out_pos_box, pat_buf, 0usize, line_len, has_nl)
                } else { false }
              } else {
                if line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
                  emit_line_buffered(1i32, out_buf, out_cap, out_pos_box, in_buf, line_start, line_len, has_nl)
                } else { false }
              }
              if !ok { io_err = true; break }
            }
            let mut ip_b: [usize; 1] = [in_pos]
            let mut ie_b: [usize; 1] = [in_end]
            let mut ae_b: [bool; 1] = [all_eof]
            let mut ol_b: [usize; 1] = [0usize]
            let mut hn_b: [bool; 1] = [false]
            let mut rrc: i32 = if pat_cap <= pat_buf.len() {
              read_next_line_append(
                fds, foffs, num_fds, fd_idx_box, in_buf, in_cap, &mut ip_b, &mut ie_b, &mut ae_b,
                pat_buf, 0usize, pat_cap, &mut ol_b, &mut hn_b
              )
            } else { -1i32 }
            if rrc == -2i32 {
              // Grow pat_buf and continue appending the remainder
              let mut so_far: usize = ol_b[0]
              in_pos = ip_b[0]
              in_end = ie_b[0]
              all_eof = ae_b[0]
              while rrc == -2i32 {
                if pat_cap >= max_line_cap { io_err = true; break }
                let ncap: usize = pat_cap * 2usize
                let mut np = alloc<u8>(ncap) in r
                if so_far > 0usize {
                  if so_far <= np.len() - 0usize && so_far <= pat_buf.len() - 0usize {
                    copy_bytes(np, 0usize, pat_buf, 0usize, so_far)
                  } else { io_err = true; break }
                }
                pat_buf = np
                pat_cap = ncap
                if pat_cap <= pat_buf.len() {
                  rrc = read_next_line_append(
                    fds, foffs, num_fds, fd_idx_box, in_buf, in_cap, &mut ip_b, &mut ie_b, &mut ae_b,
                    pat_buf, so_far, pat_cap, &mut ol_b, &mut hn_b
                  )
                } else { io_err = true; break }
                if rrc == 1i32 || rrc == -2i32 { so_far = so_far + ol_b[0] }
                in_pos = ip_b[0]
                in_end = ie_b[0]
                all_eof = ae_b[0]
              }
              ol_b[0] = so_far
            } else {
              in_pos = ip_b[0]
              in_end = ie_b[0]
              all_eof = ae_b[0]
            }
            if rrc < 0i32 || io_err { io_err = true; break }
            if rrc == 0i32 {
              deleted = true
              quit_now = true
              break
            }
            in_pat_buf = true
            line_start = 0usize
            line_len = ol_b[0]
            has_nl = hn_b[0]
            line_no = line_no + 1u64
            subst_made = false
            if uses_dollar {
              if in_pos < in_end { is_last_line = false }
              else if all_eof { is_last_line = true }
              else {
                in_pos = 0usize; in_end = 0usize
                let nr: i64 = read_multi_fd(fds, foffs, num_fds, fd_idx_box, in_buf, 0usize, in_cap)
                if nr < 0i64 { io_err = true; break }
                if nr == 0i64 { all_eof = true; is_last_line = true } else { in_end = nr as usize; is_last_line = false }
              }
            }
            if line_len > 0usize && line_len <= pat_buf.len() - 0usize {
              if utf8_has_non_ascii(pat_buf, 0usize, line_len) {
                if !utf8_valid_slice(pat_buf, 0usize, line_len) { utf8_err = true; break }
              }
            }
          } else if kind == 17u8 {
            // N: append newline + next line to pattern space
            if !in_pat_buf {
              let need0: usize = line_len + 1usize
              if need0 > pat_cap {
                let mut ncap: usize = pat_cap
                while ncap < need0 {
                  if ncap >= max_line_cap { io_err = true; break }
                  ncap = ncap * 2usize
                }
                if io_err { break }
                pat_buf = alloc<u8>(ncap) in r
                pat_cap = ncap
              }
              if line_len > 0usize {
                if line_len <= pat_buf.len() - 0usize && line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
                  copy_bytes(pat_buf, 0usize, in_buf, line_start, line_len)
                } else { io_err = true; break }
              }
              in_pat_buf = true
              line_start = 0usize
            } else if line_len + 1usize > pat_cap {
              let ncap: usize = pat_cap * 2usize
              let mut np = alloc<u8>(ncap) in r
              if line_len > 0usize {
                if line_len <= np.len() - 0usize && line_len <= pat_buf.len() - 0usize {
                  copy_bytes(np, 0usize, pat_buf, 0usize, line_len)
                } else { io_err = true; break }
              }
              pat_buf = np
              pat_cap = ncap
            }
            let mut ip_b: [usize; 1] = [in_pos]
            let mut ie_b: [usize; 1] = [in_end]
            let mut ae_b: [bool; 1] = [all_eof]
            let mut ol_b: [usize; 1] = [0usize]
            let mut hn_b: [bool; 1] = [false]
            let base_off: usize = line_len + 1usize
            let mut rrc: i32 = if pat_cap <= pat_buf.len() {
              read_next_line_append(
                fds, foffs, num_fds, fd_idx_box, in_buf, in_cap, &mut ip_b, &mut ie_b, &mut ae_b,
                pat_buf, base_off, pat_cap, &mut ol_b, &mut hn_b
              )
            } else { -1i32 }
            if rrc == -2i32 {
              let mut so_far: usize = ol_b[0]
              in_pos = ip_b[0]
              in_end = ie_b[0]
              all_eof = ae_b[0]
              while rrc == -2i32 {
                if pat_cap >= max_line_cap { io_err = true; break }
                let ncap: usize = pat_cap * 2usize
                let mut np = alloc<u8>(ncap) in r
                if line_len > 0usize {
                  if line_len <= np.len() - 0usize && line_len <= pat_buf.len() - 0usize {
                    copy_bytes(np, 0usize, pat_buf, 0usize, line_len)
                  } else { io_err = true; break }
                }
                if so_far > 0usize {
                  if base_off <= np.len() && so_far <= np.len() - base_off && base_off <= pat_buf.len() && so_far <= pat_buf.len() - base_off {
                    copy_bytes(np, base_off, pat_buf, base_off, so_far)
                  } else { io_err = true; break }
                }
                pat_buf = np
                pat_cap = ncap
                if pat_cap <= pat_buf.len() {
                  rrc = read_next_line_append(
                    fds, foffs, num_fds, fd_idx_box, in_buf, in_cap, &mut ip_b, &mut ie_b, &mut ae_b,
                    pat_buf, base_off + so_far, pat_cap, &mut ol_b, &mut hn_b
                  )
                } else { io_err = true; break }
                if rrc == 1i32 || rrc == -2i32 { so_far = so_far + ol_b[0] }
                in_pos = ip_b[0]
                in_end = ie_b[0]
                all_eof = ae_b[0]
              }
              ol_b[0] = so_far
            } else {
              in_pos = ip_b[0]
              in_end = ie_b[0]
              all_eof = ae_b[0]
            }
            if rrc < 0i32 || io_err { io_err = true; break }
            if rrc == 0i32 {
              // EOF on N (BSD/POSIX): discard pattern space and quit
              deleted = true
              quit_now = true
              break
            }
            pat_buf[line_len] = 10u8
            let add_len: usize = ol_b[0]
            line_len = base_off + add_len
            has_nl = hn_b[0]
            line_no = line_no + 1u64
            if uses_dollar {
              if in_pos < in_end { is_last_line = false }
              else if all_eof { is_last_line = true }
              else {
                in_pos = 0usize; in_end = 0usize
                let nr: i64 = read_multi_fd(fds, foffs, num_fds, fd_idx_box, in_buf, 0usize, in_cap)
                if nr < 0i64 { io_err = true; break }
                if nr == 0i64 { all_eof = true; is_last_line = true } else { in_end = nr as usize; is_last_line = false }
              }
            }
            if add_len > 0usize && base_off <= pat_buf.len() && add_len <= pat_buf.len() - base_off {
              if utf8_has_non_ascii(pat_buf, base_off, add_len) {
                if !utf8_valid_slice(pat_buf, base_off, add_len) { utf8_err = true; break }
              }
            }
          } else if kind == 18u8 {
            // D: delete up to first newline and restart script; else delete and next cycle
            let fnl: usize = if in_pat_buf {
              if line_len <= pat_buf.len() { find_byte_swar(pat_buf, 0usize, line_len, 10u8) } else { line_len }
            } else {
              if line_start <= line_start + line_len && line_start + line_len <= in_buf.len() {
                find_byte_swar(in_buf, line_start, line_start + line_len, 10u8) - line_start
              } else { line_len }
            }
            if fnl < line_len {
              let rem_off: usize = fnl + 1usize
              let rem_len: usize = line_len - rem_off
              if !in_pat_buf {
                if rem_len > pat_cap {
                  let mut ncap: usize = pat_cap
                  while ncap < rem_len {
                    if ncap >= max_line_cap { io_err = true; break }
                    ncap = ncap * 2usize
                  }
                  if io_err { break }
                  pat_buf = alloc<u8>(ncap) in r
                  pat_cap = ncap
                }
                if rem_len > 0usize {
                  if rem_len <= pat_buf.len() - 0usize && line_start + rem_off <= in_buf.len() && rem_len <= in_buf.len() - (line_start + rem_off) {
                    copy_bytes(pat_buf, 0usize, in_buf, line_start + rem_off, rem_len)
                  } else { io_err = true; break }
                }
                in_pat_buf = true
                line_start = 0usize
              } else {
                let mut si: usize = 0usize
                while si < rem_len {
                  pat_buf[si] = pat_buf[rem_off + si]
                  si = si + 1usize
                }
              }
              line_len = rem_len
              subst_made = false
              ci = 0usize
              continue
            } else {
              deleted = true
              break
            }
          } else if kind == 19u8 || kind == 20u8 {
            // { active entry or } close: fall through to next command
            ci = ci + 1usize
            continue
          } else if kind == 21u8 {
            // a: queue append text for end of cycle
            if app_cnt < 64usize {
              app_queue[app_cnt] = ci
              app_cnt = app_cnt + 1usize
            }
          } else if kind == 22u8 {
            // i: print insert text immediately
            let toff: usize = cmd_txt_off[ci]
            let tlen: usize = cmd_txt_len[ci]
            if toff <= txt_pool.len() && tlen <= txt_pool.len() - toff {
              if toff <= txt_pool.len() && tlen <= txt_pool.len() - toff {
                if !emit_line_buffered(1i32, out_buf, out_cap, out_pos_box, txt_pool, toff, tlen, true) {
                  io_err = true
                  break
                }
              } else { io_err = true; break }
            } else { io_err = true; break }
          } else if kind == 23u8 {
            // c: delete pattern space and output replacement text (once for range)
            let emit_c: bool = if a2k == 0u8 || cmd_neg[ci] != 0u8 { true } else { range_last }
            if emit_c {
              let toff: usize = cmd_txt_off[ci]
              let tlen: usize = cmd_txt_len[ci]
              if toff <= txt_pool.len() && tlen <= txt_pool.len() - toff {
                if !emit_line_buffered(1i32, out_buf, out_cap, out_pos_box, txt_pool, toff, tlen, true) {
                  io_err = true
                  break
                }
              } else { io_err = true; break }
            }
            deleted = true
            break
          } else if kind == 24u8 {
            // T: branch if NO substitution occurred since last read or branch
            if !subst_made {
              if cmd_lbl_has[ci] != 0u8 {
                ci = cmd_lbl_id[ci]
                continue
              } else {
                break
              }
            } else {
              subst_made = false
            }
          } else if kind == 25u8 {
            // Q: quit immediately without auto-printing pattern space or flushing a\
            app_cnt = 0usize
            deleted = true
            quit_now = true
            break
          } else if kind == 26u8 {
            // z: clear pattern space (GNU extension)
            in_pat_buf = true
            line_len = 0usize
          } else if kind == 27u8 {
            // l: list pattern space unambiguously (BSD wrap at 60 cols)
            let ok: bool = if in_pat_buf {
              if line_len <= pat_buf.len() {
                emit_list_escaped(1i32, out_buf, out_cap, out_pos_box, pat_buf, 0usize, line_len)
              } else { false }
            } else {
              if line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
                emit_list_escaped(1i32, out_buf, out_cap, out_pos_box, in_buf, line_start, line_len)
              } else { false }
            }
            if !ok { io_err = true; break }
          } else if kind == 5u8 {
            if !in_pat_buf {
              if line_len > pat_cap {
                let mut ncap: usize = pat_cap
                while ncap < line_len {
                  if ncap >= max_line_cap { io_err = true; break }
                  ncap = ncap * 2usize
                }
                if io_err { break }
                pat_buf = alloc<u8>(ncap) in r
                pat_cap = ncap
              }
              if line_len <= pat_buf.len() && line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
                copy_bytes(pat_buf, 0usize, in_buf, line_start, line_len)
              } else {
                io_err = true
                break
              }
              in_pat_buf = true
              line_start = 0usize
            }
            if cmd_y_utf8[ci] == 0u8 {
              let base: usize = cmd_y_id[ci] * 256usize
              let mut yi: usize = 0usize
              while yi < line_len {
                pat_buf[yi] = y_luts[base + (pat_buf[yi] as usize)]
                yi = yi + 1usize
              }
            } else {
              let yid: usize = cmd_y_id[ci]
              let yoff: usize = yu_off[yid]
              let ycnt: usize = yu_len[yid]
              let mut out_l: usize = 0usize
              let mut yp: usize = 0usize
              let mut ystep: [usize; 1] = [1usize]
              while yp < line_len {
                let mut cp: u32 = 4294967295u32
                if yp <= line_len && line_len <= pat_buf.len() {
                  cp = utf8_decode_at(pat_buf, yp, line_len, &mut ystep)
                } else {
                  io_err = true
                  break
                }
                if cp == 4294967295u32 { utf8_err = true; break }
                let mut k: usize = 0usize
                while k < ycnt {
                  let idx: usize = yoff + k
                  if idx < yu_src.len() && idx < yu_dst.len() && yu_src[idx] == cp {
                    cp = yu_dst[idx]
                    break
                  }
                  k = k + 1usize
                }
                if out_l + 4usize > tmp_cap {
                  let mut ncap: usize = tmp_cap
                  while ncap < out_l + 4usize {
                    if ncap >= max_line_cap { io_err = true; break }
                    ncap = ncap * 2usize
                  }
                  if io_err { break }
                  let mut nbuf = alloc<u8>(ncap) in r
                  if out_l <= nbuf.len() && out_l <= tmp_buf.len() {
                    copy_bytes(nbuf, 0usize, tmp_buf, 0usize, out_l)
                  } else {
                    io_err = true
                    break
                  }
                  tmp_buf = nbuf
                  tmp_cap = ncap
                }
                let wn: usize = utf8_encode(cp, tmp_buf, out_l)
                if wn == 0usize { io_err = true; break }
                out_l = out_l + wn
                yp = yp + ystep[0]
              }
              if io_err || utf8_err { break }
              if out_l > pat_cap {
                let mut ncap: usize = pat_cap
                while ncap < out_l {
                  if ncap >= max_line_cap { io_err = true; break }
                  ncap = ncap * 2usize
                }
                if io_err { break }
                pat_buf = alloc<u8>(ncap) in r
                pat_cap = ncap
              }
              if out_l <= pat_buf.len() && out_l <= tmp_buf.len() {
                copy_bytes(pat_buf, 0usize, tmp_buf, 0usize, out_l)
              } else {
                io_err = true
                break
              }
              line_len = out_l
            }
          } else if kind == 1u8 {
            let rid: usize = cmd_re[ci]
            let s_flags: u32 = cmd_s_flags[ci]
            let is_g: bool = (s_flags & 1u32) != 0u32
            let is_p: bool = (s_flags & 2u32) != 0u32
            let nth: u32 = cmd_s_nth[ci]
            let roff: usize = cmd_rep_off[ci]
            let rlen: usize = cmd_rep_len[ci]
            let rsimple: bool = cmd_rep_simple[ci] != 0u8

            let found1: bool = if in_pat_buf {
              if line_len <= pat_buf.len() {
                regex_find_from(
                  rid, pat_buf, 0usize, line_len, 0usize, line_len + 2usize,
                  re_is_lit, re_lit_off, re_lit_len, re_icase, re_bol, re_eol, lit_pool,
                  re_prog_off, re_prog_len, nfa_op, nfa_a1, nfa_a2, cbits,
                  ucls_neg, ucls_off, ucls_len, ucls_lo, ucls_hi,
                  cur_pc, nxt_pc, cur_caps, nxt_caps, visited, gen_box, eps_stack, eps_caps, caps_out
                )
              } else { false }
            } else {
              if line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
                regex_find_from(
                  rid, in_buf, line_start, line_len, 0usize, line_len + 2usize,
                  re_is_lit, re_lit_off, re_lit_len, re_icase, re_bol, re_eol, lit_pool,
                  re_prog_off, re_prog_len, nfa_op, nfa_a1, nfa_a2, cbits,
                  ucls_neg, ucls_off, ucls_len, ucls_lo, ucls_hi,
                  cur_pc, nxt_pc, cur_caps, nxt_caps, visited, gen_box, eps_stack, eps_caps, caps_out
                )
              } else { false }
            }

            if found1 {
              if !in_pat_buf {
                if line_len > pat_cap {
                  let mut ncap: usize = pat_cap
                  while ncap < line_len {
                    if ncap >= max_line_cap { io_err = true; break }
                    ncap = ncap * 2usize
                  }
                  if io_err { break }
                  pat_buf = alloc<u8>(ncap) in r
                  pat_cap = ncap
                }
                if line_len <= pat_buf.len() && line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
                  copy_bytes(pat_buf, 0usize, in_buf, line_start, line_len)
                } else {
                  io_err = true
                  break
                }
                in_pat_buf = true
                line_start = 0usize
              }

              let mut out_l: usize = 0usize
              let mut copy_from: usize = 0usize
              let mut search_p: usize = 0usize
              let mut disallow_empty: usize = line_len + 2usize
              let mut match_num: u32 = 0u32
              let mut did_sub: bool = false
              let mut has_match: bool = true

              while has_match {
                let ms: usize = caps_out[0] as usize
                let me: usize = caps_out[1] as usize
                match_num = match_num + 1u32
                let do_rep: bool = is_g || (match_num == nth)

                if do_rep {
                  did_sub = true
                  let pre_len: usize = ms - copy_from
                  // Ensure enough room for prefix + worst-case replacement expansion
                  let max_add: usize = pre_len + (if rsimple { rlen } else { rlen * (line_len + 1usize) })
                  if out_l + max_add > tmp_cap {
                    let mut ncap: usize = tmp_cap
                    while ncap < out_l + max_add {
                      if ncap >= max_line_cap { io_err = true; break }
                      ncap = ncap * 2usize
                    }
                    if io_err { break }
                    let mut nbuf = alloc<u8>(ncap) in r
                    if out_l <= nbuf.len() && out_l <= tmp_buf.len() {
                      copy_bytes(nbuf, 0usize, tmp_buf, 0usize, out_l)
                    } else {
                      io_err = true
                      break
                    }
                    tmp_buf = nbuf
                    tmp_cap = ncap
                  }
                  if pre_len > 0usize {
                    if out_l <= tmp_buf.len() && pre_len <= tmp_buf.len() - out_l && copy_from <= pat_buf.len() && pre_len <= pat_buf.len() - copy_from {
                      copy_bytes(tmp_buf, out_l, pat_buf, copy_from, pre_len)
                    } else {
                      io_err = true
                      break
                    }
                    out_l = out_l + pre_len
                  }
                  if rsimple {
                    if rlen > 0usize {
                      if out_l <= tmp_buf.len() && rlen <= tmp_buf.len() - out_l && roff <= rep_pool.len() && rlen <= rep_pool.len() - roff {
                        copy_bytes(tmp_buf, out_l, rep_pool, roff, rlen)
                      } else {
                        io_err = true
                        break
                      }
                      out_l = out_l + rlen
                    }
                  } else {
                    let mut ri: usize = 0usize
                    while ri < rlen {
                      let rc: u8 = rep_pool[roff + ri]
                      if rc == 38u8 {
                        let mlen: usize = me - ms
                        if mlen > 0usize && out_l <= tmp_buf.len() && mlen <= tmp_buf.len() - out_l && ms <= pat_buf.len() && mlen <= pat_buf.len() - ms {
                          copy_bytes(tmp_buf, out_l, pat_buf, ms, mlen)
                          out_l = out_l + mlen
                        }
                        ri = ri + 1usize
                      } else if rc == 92u8 && ri + 1usize < rlen {
                        let nc: u8 = rep_pool[roff + ri + 1usize]
                        if nc >= 49u8 && nc <= 57u8 {
                          let g: usize = (nc - 48u8) as usize
                          let gs: u32 = caps_out[g * 2usize]
                          let ge: u32 = caps_out[g * 2usize + 1usize]
                          if gs != 4294967295u32 && ge != 4294967295u32 && ge >= gs {
                            let gs_u: usize = gs as usize
                            let gl: usize = (ge - gs) as usize
                            if gs_u + gl <= line_len && out_l <= tmp_buf.len() && gl <= tmp_buf.len() - out_l && gs_u <= pat_buf.len() && gl <= pat_buf.len() - gs_u {
                              copy_bytes(tmp_buf, out_l, pat_buf, gs_u, gl)
                              out_l = out_l + gl
                            }
                          }
                        } else if out_l < tmp_cap {
                          tmp_buf[out_l] = nc
                          out_l = out_l + 1usize
                        }
                        ri = ri + 2usize
                      } else {
                        if out_l < tmp_cap {
                          tmp_buf[out_l] = rc
                          out_l = out_l + 1usize
                        }
                        ri = ri + 1usize
                      }
                    }
                  }
                  copy_from = me
                  if !is_g { break }
                }

                if me > ms {
                  search_p = me
                  disallow_empty = me
                } else {
                  if me >= line_len { break }
                  let mut zstep: [usize; 1] = [1usize]
                  if me <= line_len && line_len <= pat_buf.len() {
                    let b0: u8 = pat_buf[me]
                    if b0 >= 128u8 {
                      let _zcp: u32 = utf8_decode_at(pat_buf, me, line_len, &mut zstep)
                    }
                  }
                  search_p = me + zstep[0]
                  disallow_empty = line_len + 2usize
                }
                if search_p <= line_len && line_len <= pat_buf.len() {
                  has_match = regex_find_from(
                    rid, pat_buf, 0usize, line_len, search_p, disallow_empty,
                    re_is_lit, re_lit_off, re_lit_len, re_icase, re_bol, re_eol, lit_pool,
                    re_prog_off, re_prog_len, nfa_op, nfa_a1, nfa_a2, cbits,
                    ucls_neg, ucls_off, ucls_len, ucls_lo, ucls_hi,
                    cur_pc, nxt_pc, cur_caps, nxt_caps, visited, gen_box, eps_stack, eps_caps, caps_out
                  )
                } else {
                  break
                }
              }

              if io_err { break }

              if did_sub {
                subst_made = true
                let tail_len: usize = line_len - copy_from
                if out_l + tail_len > tmp_cap {
                  let mut ncap: usize = tmp_cap
                  while ncap < out_l + tail_len {
                    if ncap >= max_line_cap { io_err = true; break }
                    ncap = ncap * 2usize
                  }
                  if io_err { break }
                  let mut nbuf = alloc<u8>(ncap) in r
                  if out_l <= nbuf.len() && out_l <= tmp_buf.len() {
                    copy_bytes(nbuf, 0usize, tmp_buf, 0usize, out_l)
                  } else {
                    io_err = true
                    break
                  }
                  tmp_buf = nbuf
                  tmp_cap = ncap
                }
                if tail_len > 0usize {
                  if out_l <= tmp_buf.len() && tail_len <= tmp_buf.len() - out_l && copy_from <= pat_buf.len() && tail_len <= pat_buf.len() - copy_from {
                    copy_bytes(tmp_buf, out_l, pat_buf, copy_from, tail_len)
                  } else {
                    io_err = true
                    break
                  }
                  out_l = out_l + tail_len
                }
                if out_l > pat_cap {
                  let mut ncap: usize = pat_cap
                  while ncap < out_l {
                    if ncap >= max_line_cap { io_err = true; break }
                    ncap = ncap * 2usize
                  }
                  if io_err { break }
                  pat_buf = alloc<u8>(ncap) in r
                  pat_cap = ncap
                }
                if out_l <= pat_buf.len() && out_l <= tmp_buf.len() {
                  copy_bytes(pat_buf, 0usize, tmp_buf, 0usize, out_l)
                } else {
                  io_err = true
                  break
                }
                line_len = out_l
                if is_p {
                  if line_len <= pat_buf.len() {
                    if !emit_line_buffered(1i32, out_buf, out_cap, out_pos_box, pat_buf, 0usize, line_len, has_nl) {
                      io_err = true
                      break
                    }
                  } else {
                    io_err = true
                    break
                  }
                }
              }
            }
          }
          ci = ci + 1usize
        }

        if io_err || utf8_err { break }
        if !opt_n && !deleted {
          let ok: bool = if in_pat_buf {
            if line_len <= pat_buf.len() {
              emit_line_buffered(1i32, out_buf, out_cap, out_pos_box, pat_buf, 0usize, line_len, has_nl)
            } else { false }
          } else {
            if line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
              emit_line_buffered(1i32, out_buf, out_cap, out_pos_box, in_buf, line_start, line_len, has_nl)
            } else { false }
          }
          if !ok { io_err = true; break }
        }
        if app_cnt > 0usize {
          let mut ai: usize = 0usize
          while ai < app_cnt {
            let aci: usize = app_queue[ai]
            let toff: usize = cmd_txt_off[aci]
            let tlen: usize = cmd_txt_len[aci]
            if toff <= txt_pool.len() && tlen <= txt_pool.len() - toff {
              if toff <= txt_pool.len() && tlen <= txt_pool.len() - toff {
                if !emit_line_buffered(1i32, out_buf, out_cap, out_pos_box, txt_pool, toff, tlen, true) {
                  io_err = true
                  break
                }
              } else { io_err = true; break }
            } else { io_err = true; break }
            ai = ai + 1usize
          }
          if io_err { break }
        }
      }
    }

    if !io_err && !utf8_err {
      let rem_out: usize = out_pos_box[0]
      if rem_out > 0usize && rem_out <= out_cap {
        if !write_all_fd(1i32, out_buf, 0usize, rem_out) { io_err = true }
      }
    }

    let mut k: usize = 0usize
    while k < num_fds {
      if fds[k] >= 0i64 { let _c: i32 = close_fd(fds[k] as i32) }
      k = k + 1usize
    }

    if utf8_err {
      emit_err_str(errbuf, "phase_sed: Illegal byte sequence\n")
      return 1i32
    }
    if io_err {
      emit_err_str(errbuf, "phase_sed: I/O error\n")
      return 1i32
    }
    return 0i32
  }
}
