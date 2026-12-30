// phase_tr: Pure safe Phase streaming replacement for BSD /usr/bin/tr.
//
// Features:
//   - Modes: translate (SET1 SET2), delete (-d SET1), squeeze (-s SET1),
//     translate+squeeze (-s SET1 SET2), delete+squeeze (-ds SET1 SET2)
//   - Flags: -c, -C (complement SET1), -d (delete), -s (squeeze), -u (unbuffered),
//     -h, --help, --no-color, -- (end of options), combined short flags (-cd, -cs, -ds, -cds, etc.)
//   - Set specs: literals (ASCII and UTF-8), ranges (a-z, 0-9, Unicode ranges),
//     backslash escapes (\a, \b, \f, \n, \r, \t, \v, \\, octal \NNN),
//     POSIX classes ([:alnum:], [:alpha:], [:blank:], [:cntrl:], [:digit:],
//     [:graph:], [:lower:], [:print:], [:punct:], [:space:], [:upper:], [:xdigit:]),
//     repeat syntax ([c*n], [c*]), equivalence classes ([=c=]), SET2 repeat-last extension
//   - Dual-path streaming engine:
//     1) Fast 64 KiB in-place 256-byte LUT path when BOTH sets and input chunk are pure ASCII.
//     2) Strict RFC 3629 UTF-8 codepoint path with 3-byte carry buffer across read() chunks
//        whenever any non-ASCII byte appears in SET1, SET2, or input.
//   - Stops with an error on: invalid flags, missing SET1/SET2, extra args, empty SET2 on translate,
//     malformed ranges (z-a), unknown/unterminated POSIX classes ([:bogus:]), trailing backslash,
//     invalid repeat specs, invalid/truncated UTF-8 in args or input -> rc=1, stderr reason.
//   - Zero unsafe, zero unproven phasec verify contracts, libSystem.B.dylib only, pure ASCII LF.

const IO_BUF_SIZE: usize = 65536usize
const IO_OUT_SIZE: usize = 262160usize
const ARG_BUF_SIZE: usize = 8192usize
const SET_CAP: usize = 16384usize
const HASH_CAP: usize = 32768usize
const HASH_MASK: usize = 32767usize
const UTF8_MAX_CP: u32 = 1114111u32
const UTF8_NONE: u32 = 4294967295u32

// ============================================================================
// Low-level POSIX & Error Helpers
// ============================================================================

fn write_all_stdout(buf: &[u8], len: usize) -> bool
  requires len <= buf.len()
{
  let mut off: usize = 0usize
  while off < len {
    let rem: usize = len - off
    let nw: i64 = write_stdout_bytes(&buf[off..len])
    if nw <= 0i64 {
      return false
    }
    let w: usize = nw as usize
    if w > rem {
      return false
    }
    off = off + w
  }
  return true
}

fn err_str(s: str) {
  region r {
    let n: usize = s.len()
    if n == 0usize {
      return
    }
    let mut b = alloc<u8>(n) in r
    let mut i: usize = 0usize
    while i < n {
      b[i] = str_byte(s, i)
      i = i + 1usize
    }
    let _w: i64 = write_stderr_bytes(&b[0usize..n])
  }
}

fn err_illegal_byte_seq() {
  err_str("tr: Illegal byte sequence\n")
}

fn err_illegal_opt(bad: u8) {
  err_str("phase_tr: illegal option -- ")
  region r {
    let mut c = alloc<u8>(1usize) in r
    c[0usize] = bad
    let _w: i64 = write_stderr_bytes(&c[0usize..1usize])
  }
  err_str("\nusage: phase_tr [-Ccsu] string1 string2\n       phase_tr [-Ccu] -d string1\n       phase_tr [-Ccu] -s string1\n       phase_tr [-Ccu] -ds string1 string2\n")
}

fn err_unknown_long(arg: &[u8], alen: usize)
  requires alen <= arg.len()
{
  err_str("phase_tr: unknown option: ")
  if alen > 0usize {
    let _w: i64 = write_stderr_bytes(&arg[0usize..alen])
  }
  err_str("\nusage: phase_tr [-Ccsu] string1 string2\n       phase_tr [-Ccu] -d string1\n       phase_tr [-Ccu] -s string1\n       phase_tr [-Ccu] -ds string1 string2\n")
}

fn err_usage() {
  err_str("usage: phase_tr [-Ccsu] string1 string2\n       phase_tr [-Ccu] -d string1\n       phase_tr [-Ccu] -s string1\n       phase_tr [-Ccu] -ds string1 string2\n")
}

fn print_help() {
  let msg: str = "usage: phase_tr [-Ccsu] string1 string2\n       phase_tr [-Ccu] -d string1\n       phase_tr [-Ccu] -s string1\n       phase_tr [-Ccu] -ds string1 string2\n  -c, -C      complement the set of characters in string1\n  -d          delete characters in string1 from the input\n  -s          squeeze multiple occurrences of characters in the last set\n  -u          guarantee unbuffered output\n  -h, --help  display this help and exit\n  --no-color  accepted for compatibility (output is always plain ASCII)\n"
  region r {
    let n: usize = msg.len()
    let mut b = alloc<u8>(n) in r
    let mut i: usize = 0usize
    while i < n {
      b[i] = str_byte(msg, i)
      i = i + 1usize
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool
  requires off <= buf.len()
  requires len <= buf.len() - off
{
  if len != s.len() {
    return false
  }
  let mut i: usize = 0usize
  while i < len {
    if buf[off + i] != str_byte(s, i) {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn has_non_ascii(buf: &[u8], n: usize) -> bool
  requires n <= buf.len()
{
  let mut i: usize = 0usize
  while i < n {
    if buf[i] >= 128u8 {
      return true
    }
    i = i + 1usize
  }
  return false
}

// ============================================================================
// Strict RFC 3629 UTF-8 Decode / Encode / Validation
// ============================================================================

// Return value of decode_utf8_at:
//   > 0: number of bytes consumed (1..4), decoded codepoint stored in out_cp[0]
//   0:   incomplete valid UTF-8 prefix at end of chunk (need more bytes)
//   -1:  illegal UTF-8 byte sequence (fail closed)
fn decode_utf8_at(buf: &[u8], total: usize, idx: usize, out_cp: &mut [u32]) -> i32
  requires total <= buf.len()
  requires idx < total
  requires out_cp.len() >= 1usize
{
  let b0: u8 = buf[idx]
  if b0 < 128u8 {
    out_cp[0usize] = b0 as u32
    return 1i32
  }
  if b0 >= 194u8 && b0 <= 223u8 {
    // 2-byte sequence: C2..DF 80..BF
    if idx + 1usize >= total {
      return 0i32
    }
    let b1: u8 = buf[idx + 1usize]
    if b1 < 128u8 || b1 > 191u8 {
      return -1i32
    }
    let cp: u32 = (((b0 & 31u8) as u32) << 6u32) | ((b1 & 63u8) as u32)
    out_cp[0usize] = cp
    return 2i32
  }
  if b0 >= 224u8 && b0 <= 239u8 {
    // 3-byte sequence: E0 A0..BF, E1..EC 80..BF, ED 80..9F, EE..EF 80..BF
    if idx + 1usize >= total {
      return 0i32
    }
    let b1: u8 = buf[idx + 1usize]
    if b0 == 224u8 {
      if b1 < 160u8 || b1 > 191u8 {
        return -1i32
      }
    } else if b0 == 237u8 {
      if b1 < 128u8 || b1 > 159u8 {
        return -1i32
      }
    } else {
      if b1 < 128u8 || b1 > 191u8 {
        return -1i32
      }
    }
    if idx + 2usize >= total {
      return 0i32
    }
    let b2: u8 = buf[idx + 2usize]
    if b2 < 128u8 || b2 > 191u8 {
      return -1i32
    }
    let cp: u32 = (((b0 & 15u8) as u32) << 12u32) | (((b1 & 63u8) as u32) << 6u32) | ((b2 & 63u8) as u32)
    out_cp[0usize] = cp
    return 3i32
  }
  if b0 >= 240u8 && b0 <= 244u8 {
    // 4-byte sequence: F0 90..BF, F1..F3 80..BF, F4 80..8F
    if idx + 1usize >= total {
      return 0i32
    }
    let b1: u8 = buf[idx + 1usize]
    if b0 == 240u8 {
      if b1 < 144u8 || b1 > 191u8 {
        return -1i32
      }
    } else if b0 == 244u8 {
      if b1 < 128u8 || b1 > 143u8 {
        return -1i32
      }
    } else {
      if b1 < 128u8 || b1 > 191u8 {
        return -1i32
      }
    }
    if idx + 2usize >= total {
      return 0i32
    }
    let b2: u8 = buf[idx + 2usize]
    if b2 < 128u8 || b2 > 191u8 {
      return -1i32
    }
    if idx + 3usize >= total {
      return 0i32
    }
    let b3: u8 = buf[idx + 3usize]
    if b3 < 128u8 || b3 > 191u8 {
      return -1i32
    }
    let cp: u32 = (((b0 & 7u8) as u32) << 18u32) | (((b1 & 63u8) as u32) << 12u32) | (((b2 & 63u8) as u32) << 6u32) | ((b3 & 63u8) as u32)
    out_cp[0usize] = cp
    return 4i32
  }
  return -1i32
}

fn validate_utf8_bytes(buf: &[u8], len: usize) -> bool
  requires len <= buf.len()
{
  region vr {
    let mut cp_box = alloc<u32>(1usize) in vr
    cp_box[0usize] = 0u32
    let mut i: usize = 0usize
    while i < len {
      let step: i32 = decode_utf8_at(buf, len, i, cp_box)
      if step <= 0i32 {
        return false
      }
      i = i + (step as usize)
    }
    return true
  }
}

fn encode_utf8(cp: u32, out: &mut [u8], pos: usize) -> usize
  requires pos <= out.len()
  requires out.len() - pos >= 4usize
{
  if cp < 128u32 {
    out[pos] = cp as u8
    return pos + 1usize
  }
  if cp < 2048u32 {
    out[pos] = (192u32 | (cp >> 6u32)) as u8
    out[pos + 1usize] = (128u32 | (cp & 63u32)) as u8
    return pos + 2usize
  }
  if cp < 65536u32 {
    out[pos] = (224u32 | (cp >> 12u32)) as u8
    out[pos + 1usize] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
    out[pos + 2usize] = (128u32 | (cp & 63u32)) as u8
    return pos + 3usize
  }
  out[pos] = (240u32 | (cp >> 18u32)) as u8
  out[pos + 1usize] = (128u32 | ((cp >> 12u32) & 63u32)) as u8
  out[pos + 2usize] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
  out[pos + 3usize] = (128u32 | (cp & 63u32)) as u8
  return pos + 4usize
}

// ============================================================================
// Set Specification Parser (codepoint u32, strict UTF-8, fail-closed)
// ============================================================================

fn push_cp(dst: &mut [u32], pos: usize, cp: u32) -> i64 {
  if pos >= dst.len() {
    err_str("phase_tr: character set exceeds maximum capacity\n")
    return -1i64
  }
  dst[pos] = cp
  return (pos + 1usize) as i64
}

fn push_cp_range(dst: &mut [u32], pos_in: usize, lo: u32, hi: u32) -> i64 {
  let mut pos: usize = pos_in
  let mut v: u32 = lo
  while v <= hi {
    if pos >= dst.len() {
      err_str("phase_tr: character set exceeds maximum capacity\n")
      return -1i64
    }
    dst[pos] = v
    pos = pos + 1usize
    if v == hi {
      break
    }
    v = v + 1u32
  }
  return pos as i64
}

fn push_posix_class_cp(dst: &mut [u32], pos_in: usize, spec: &[u8], off: usize, len: usize) -> i64
  requires off <= spec.len()
  requires len <= spec.len() - off
{
  let mut pos: i64 = pos_in as i64
  if eq_str(spec, off, len, "alnum") {
    pos = push_cp_range(dst, pos as usize, 48u32, 57u32)
    if pos < 0i64 { return -1i64 }
    pos = push_cp_range(dst, pos as usize, 65u32, 90u32)
    if pos < 0i64 { return -1i64 }
    return push_cp_range(dst, pos as usize, 97u32, 122u32)
  }
  if eq_str(spec, off, len, "alpha") {
    pos = push_cp_range(dst, pos as usize, 65u32, 90u32)
    if pos < 0i64 { return -1i64 }
    return push_cp_range(dst, pos as usize, 97u32, 122u32)
  }
  if eq_str(spec, off, len, "blank") {
    pos = push_cp(dst, pos as usize, 9u32)
    if pos < 0i64 { return -1i64 }
    return push_cp(dst, pos as usize, 32u32)
  }
  if eq_str(spec, off, len, "cntrl") {
    pos = push_cp_range(dst, pos as usize, 0u32, 31u32)
    if pos < 0i64 { return -1i64 }
    return push_cp(dst, pos as usize, 127u32)
  }
  if eq_str(spec, off, len, "digit") {
    return push_cp_range(dst, pos as usize, 48u32, 57u32)
  }
  if eq_str(spec, off, len, "graph") {
    return push_cp_range(dst, pos as usize, 33u32, 126u32)
  }
  if eq_str(spec, off, len, "lower") {
    return push_cp_range(dst, pos as usize, 97u32, 122u32)
  }
  if eq_str(spec, off, len, "print") {
    return push_cp_range(dst, pos as usize, 32u32, 126u32)
  }
  if eq_str(spec, off, len, "punct") {
    pos = push_cp_range(dst, pos as usize, 33u32, 47u32)
    if pos < 0i64 { return -1i64 }
    pos = push_cp_range(dst, pos as usize, 58u32, 64u32)
    if pos < 0i64 { return -1i64 }
    pos = push_cp_range(dst, pos as usize, 91u32, 96u32)
    if pos < 0i64 { return -1i64 }
    return push_cp_range(dst, pos as usize, 123u32, 126u32)
  }
  if eq_str(spec, off, len, "space") {
    pos = push_cp_range(dst, pos as usize, 9u32, 13u32)
    if pos < 0i64 { return -1i64 }
    return push_cp(dst, pos as usize, 32u32)
  }
  if eq_str(spec, off, len, "upper") {
    return push_cp_range(dst, pos as usize, 65u32, 90u32)
  }
  if eq_str(spec, off, len, "xdigit") {
    pos = push_cp_range(dst, pos as usize, 48u32, 57u32)
    if pos < 0i64 { return -1i64 }
    pos = push_cp_range(dst, pos as usize, 65u32, 70u32)
    if pos < 0i64 { return -1i64 }
    return push_cp_range(dst, pos as usize, 97u32, 102u32)
  }
  err_str("phase_tr: unknown character class: ")
  if len > 0usize {
    let _w: i64 = write_stderr_bytes(&spec[off..off + len])
  }
  err_str("\n")
  return -1i64
}

// Parse one codepoint atom (UTF-8 literal or backslash escape) at spec[idx].
// Stores parsed codepoint into out_val[0] and returns new byte index, or -1 on error.
fn parse_atom_cp(spec: &[u8], slen: usize, idx: usize, out_val: &mut [u32]) -> i64
  requires slen <= spec.len()
  requires idx < slen
  requires out_val.len() >= 1usize
{
  let b: u8 = spec[idx]
  if b != 92u8 {
    let step: i32 = decode_utf8_at(spec, slen, idx, out_val)
    if step <= 0i32 {
      err_illegal_byte_seq()
      return -1i64
    }
    return (idx + (step as usize)) as i64
  }
  // Backslash escape
  let next: usize = idx + 1usize
  if next >= slen {
    err_str("phase_tr: trailing backslash in set specification\n")
    return -1i64
  }
  let esc: u8 = spec[next]
  if esc >= 48u8 && esc <= 55u8 {
    // Octal \NNN (1 to 3 octal digits, stopping if value would exceed 255)
    let mut val: usize = (esc - 48u8) as usize
    let mut pos: usize = next + 1usize
    let mut count: usize = 1usize
    while count < 3usize && pos < slen {
      let dch: u8 = spec[pos]
      if dch < 48u8 || dch > 55u8 {
        break
      }
      let cand: usize = val * 8usize + ((dch - 48u8) as usize)
      if cand > 255usize {
        break
      }
      val = cand
      pos = pos + 1usize
      count = count + 1usize
    }
    out_val[0usize] = val as u32
    return pos as i64
  }
  if esc == 97u8 { out_val[0usize] = 7u32; return (next + 1usize) as i64 }   // \a
  if esc == 98u8 { out_val[0usize] = 8u32; return (next + 1usize) as i64 }   // \b
  if esc == 102u8 { out_val[0usize] = 12u32; return (next + 1usize) as i64 } // \f
  if esc == 110u8 { out_val[0usize] = 10u32; return (next + 1usize) as i64 } // \n
  if esc == 114u8 { out_val[0usize] = 13u32; return (next + 1usize) as i64 } // \r
  if esc == 116u8 { out_val[0usize] = 9u32; return (next + 1usize) as i64 }  // \t
  if esc == 118u8 { out_val[0usize] = 11u32; return (next + 1usize) as i64 } // \v
  if esc == 92u8 { out_val[0usize] = 92u32; return (next + 1usize) as i64 }  // \\
  let step: i32 = decode_utf8_at(spec, slen, next, out_val)
  if step <= 0i32 {
    err_illegal_byte_seq()
    return -1i64
  }
  return (next + (step as usize)) as i64
}

// Parse repeat count inside [c*N]. Leading '0' means octal, else decimal.
// Returns >= 0 on success, -1 on invalid number.
fn parse_repeat_count(spec: &[u8], start: usize, end: usize) -> i64
  requires start <= end
  requires end <= spec.len()
{
  if start == end {
    return 0i64
  }
  let base: usize = if spec[start] == 48u8 { 8usize } else { 10usize }
  let mut val: usize = 0usize
  let mut i: usize = start
  while i < end {
    let b: u8 = spec[i]
    if b < 48u8 || b > 57u8 {
      return -1i64
    }
    let d: usize = (b - 48u8) as usize
    if d >= base {
      return -1i64
    }
    if val > (SET_CAP - d) / base {
      return -1i64
    }
    val = val * base + d
    i = i + 1usize
  }
  return val as i64
}

// Parse a full SET specification into dst (u32 codepoints).
// star_info[0]: 1 if unbounded [c*] was seen, 0 otherwise
// star_info[1]: position in dst where [c*] should expand
// star_info[2]: codepoint value c of [c*]
// allow_star: true only for SET2 in translate mode.
// Returns expanded length (>= 0) or -1 on error.
fn parse_set_cp(
  spec: &[u8],
  slen: usize,
  dst: &mut [u32],
  allow_star: bool,
  star_info: &mut [usize]
) -> i64
  requires slen <= spec.len()
  requires star_info.len() >= 3usize
{
  star_info[0usize] = 0usize
  star_info[1usize] = 0usize
  star_info[2usize] = 0usize

  region pr {
    let mut atom_buf = alloc<u32>(2usize) in pr
    atom_buf[0usize] = 0u32
    atom_buf[1usize] = 0u32
    let mut out_len: usize = 0usize
    let mut i: usize = 0usize

    while i < slen {
      // Check for [:class:], [=c=], or [c*n] / [c*]
      if spec[i] == 91u8 && i + 1usize < slen {
        let nch: u8 = spec[i + 1usize]
        if nch == 58u8 {
          // POSIX class [:name:]
          let name_start: usize = i + 2usize
          let mut j: usize = name_start
          let mut found: bool = false
          while j + 1usize < slen {
            if spec[j] == 58u8 && spec[j + 1usize] == 93u8 {
              found = true
              break
            }
            j = j + 1usize
          }
          if !found {
            err_str("phase_tr: unterminated character class\n")
            return -1i64
          }
          if name_start > j || j > spec.len() {
            return -1i64
          }
          let name_len: usize = j - name_start
          if name_len > spec.len() - name_start {
            return -1i64
          }
          let next_len: i64 = push_posix_class_cp(dst, out_len, spec, name_start, name_len)
          if next_len < 0i64 {
            return -1i64
          }
          out_len = next_len as usize
          i = j + 2usize
          continue
        }
        if nch == 61u8 && i + 2usize < slen {
          // Equivalence class [=c=] -> single codepoint c
          let eq_p: i64 = parse_atom_cp(spec, slen, i + 2usize, atom_buf)
          if eq_p > 0i64 {
            let ep: usize = eq_p as usize
            if ep + 1usize < slen && spec[ep] == 61u8 && spec[ep + 1usize] == 93u8 {
              let next_len: i64 = push_cp(dst, out_len, atom_buf[0usize])
              if next_len < 0i64 {
                return -1i64
              }
              out_len = next_len as usize
              i = ep + 2usize
              continue
            }
          }
        }
        // Check for [c*n] or [c*]
        let mut probe_end: i64 = -1i64
        if i + 2usize < slen {
          let a_idx: usize = i + 1usize
          if a_idx < slen {
            let p1: i64 = parse_atom_cp(spec, slen, a_idx, atom_buf)
            if p1 > 0i64 && (p1 as usize) < slen && spec[p1 as usize] == 42u8 {
              let mut k: usize = (p1 as usize) + 1usize
              while k < slen && spec[k] != 93u8 {
                k = k + 1usize
              }
              if k < slen && spec[k] == 93u8 {
                let rep_cp: u32 = atom_buf[0usize]
                let count_start: usize = (p1 as usize) + 1usize
                if count_start == k {
                  // [c*] unbounded repeat
                  if !allow_star {
                    err_str("phase_tr: [c*] repeat only allowed in string2\n")
                    return -1i64
                  }
                  if star_info[0usize] != 0usize {
                    err_str("phase_tr: only one [c*] repeat allowed in string2\n")
                    return -1i64
                  }
                  star_info[0usize] = 1usize
                  star_info[1usize] = out_len
                  star_info[2usize] = rep_cp as usize
                } else {
                  if count_start > k || k > spec.len() {
                    return -1i64
                  }
                  let cnt: i64 = parse_repeat_count(spec, count_start, k)
                  if cnt < 0i64 {
                    err_str("phase_tr: invalid repeat count\n")
                    return -1i64
                  }
                  if cnt == 0i64 {
                    if !allow_star {
                      err_str("phase_tr: [c*0] repeat only allowed in string2\n")
                      return -1i64
                    }
                    if star_info[0usize] != 0usize {
                      err_str("phase_tr: only one [c*] repeat allowed in string2\n")
                      return -1i64
                    }
                    star_info[0usize] = 1usize
                    star_info[1usize] = out_len
                    star_info[2usize] = rep_cp as usize
                  } else {
                    let mut r: i64 = 0i64
                    while r < cnt {
                      let nl: i64 = push_cp(dst, out_len, rep_cp)
                      if nl < 0i64 { return -1i64 }
                      out_len = nl as usize
                      r = r + 1i64
                    }
                  }
                }
                probe_end = (k + 1usize) as i64
              }
            }
          }
        }
        if probe_end > 0i64 {
          i = probe_end as usize
          continue
        }
      }

      // Regular atom (literal or escape), possibly followed by -end range
      if i >= slen {
        break
      } else {
        let p1: i64 = parse_atom_cp(spec, slen, i, atom_buf)
        if p1 < 0i64 {
          return -1i64
        }
        let start_cp: u32 = atom_buf[0usize]
        let next_i: usize = p1 as usize

        // Check for range: start_cp - end_cp (only if '-' is NOT the last char)
        if next_i + 1usize < slen && spec[next_i] == 45u8 {
          // Disallow class as range endpoint
          if spec[next_i + 1usize] == 91u8 && next_i + 2usize < slen && spec[next_i + 2usize] == 58u8 {
            err_str("phase_tr: malformed range endpoint\n")
            return -1i64
          }
          let end_idx: usize = next_i + 1usize
          if end_idx >= slen {
            return -1i64
          }
          let p2: i64 = parse_atom_cp(spec, slen, end_idx, atom_buf)
          if p2 < 0i64 {
            return -1i64
          }
          let end_cp: u32 = atom_buf[0usize]
          if start_cp > end_cp {
            err_str("phase_tr: reverse character range\n")
            return -1i64
          }
          let next_len: i64 = push_cp_range(dst, out_len, start_cp, end_cp)
          if next_len < 0i64 {
            return -1i64
          }
          out_len = next_len as usize
          i = p2 as usize
        } else {
          let next_len: i64 = push_cp(dst, out_len, start_cp)
          if next_len < 0i64 {
            return -1i64
          }
          out_len = next_len as usize
          i = next_i
        }
      }
    }

    return out_len as i64
  }
}

fn sets_are_ascii(set1: &[u32], len1: usize, set2: &[u32], len2: usize) -> bool
  requires len1 <= set1.len()
  requires len2 <= set2.len()
{
  let mut i: usize = 0usize
  while i < len1 {
    if set1[i] >= 128u32 {
      return false
    }
    i = i + 1usize
  }
  i = 0usize
  while i < len2 {
    if set2[i] >= 128u32 {
      return false
    }
    i = i + 1usize
  }
  return true
}

// ============================================================================
// Open-Addressing Hash Map / Set for u32 Codepoints (O(1) non-ASCII lookup)
// ============================================================================

fn cp_hash(cp: u32) -> usize {
  let x: u32 = wrapping_mul(cp, 2654435761u32)
  return ((x >> 17u32) as usize) & HASH_MASK
}

fn hmap_clear(used: &mut [u8])
  requires used.len() >= HASH_CAP
{
  let mut i: usize = 0usize
  while i < HASH_CAP {
    used[i] = 0u8
    i = i + 1usize
  }
}

fn hmap_set(keys: &mut [u32], vals: &mut [u32], used: &mut [u8], key: u32, val: u32)
  requires keys.len() >= HASH_CAP
  requires vals.len() >= HASH_CAP
  requires used.len() >= HASH_CAP
{
  let mut slot: usize = cp_hash(key)
  let mut probes: usize = 0usize
  while probes < HASH_CAP {
    if used[slot] == 0u8 || keys[slot] == key {
      keys[slot] = key
      vals[slot] = val
      used[slot] = 1u8
      return
    }
    slot = (slot + 1usize) & HASH_MASK
    probes = probes + 1usize
  }
}

fn hmap_get(keys: &[u32], vals: &[u32], used: &[u8], key: u32, fallback: u32) -> u32
  requires keys.len() >= HASH_CAP
  requires vals.len() >= HASH_CAP
  requires used.len() >= HASH_CAP
{
  let mut slot: usize = cp_hash(key)
  let mut probes: usize = 0usize
  while probes < HASH_CAP {
    if used[slot] == 0u8 {
      return fallback
    }
    if keys[slot] == key {
      return vals[slot]
    }
    slot = (slot + 1usize) & HASH_MASK
    probes = probes + 1usize
  }
  return fallback
}

fn hset_contains(keys: &[u32], used: &[u8], key: u32) -> bool
  requires keys.len() >= HASH_CAP
  requires used.len() >= HASH_CAP
{
  let mut slot: usize = cp_hash(key)
  let mut probes: usize = 0usize
  while probes < HASH_CAP {
    if used[slot] == 0u8 {
      return false
    }
    if keys[slot] == key {
      return true
    }
    slot = (slot + 1usize) & HASH_MASK
    probes = probes + 1usize
  }
  return false
}

// Sort and deduplicate u32 array in place (insertion sort for small arrays, Shell sort for larger).
fn sort_dedup_u32(arr: &mut [u32], len: usize) -> usize
  requires len <= arr.len()
{
  if len <= 1usize {
    return len
  }
  let mut gap: usize = len / 2usize
  while gap > 0usize {
    let mut i: usize = gap
    while i < len {
      let tmp: u32 = arr[i]
      let mut j: usize = i
      while j >= gap && arr[j - gap] > tmp {
        arr[j] = arr[j - gap]
        j = j - gap
      }
      arr[j] = tmp
      i = i + 1usize
    }
    gap = gap / 2usize
  }
  let mut out: usize = 1usize
  let mut i: usize = 1usize
  while i < len {
    if arr[i] != arr[out - 1usize] {
      arr[out] = arr[i]
      out = out + 1usize
    }
    i = i + 1usize
  }
  return out
}

// Count how many elements in sorted unique arr[0..len] are strictly less than cp.
fn count_less_u32(arr: &[u32], len: usize, cp: u32) -> usize
  requires len <= arr.len()
{
  let mut lo: usize = 0usize
  let mut hi: usize = len
  while lo < hi {
    let mid: usize = lo + (hi - lo) / 2usize
    if arr[mid] < cp {
      lo = mid + 1usize
    } else {
      hi = mid
    }
  }
  return lo
}

// Translate codepoint cp in complement mode (-c / -C).
// sorted1[0..s1_len] is sorted deduplicated raw SET1.
fn translate_complement_cp(
  cp: u32,
  sorted1: &[u32],
  s1_len: usize,
  set2: &[u32],
  s2_len: usize,
  star_on: bool,
  star_pos: usize,
  star_cp: u32
) -> u32
  requires s1_len <= sorted1.len()
  requires s2_len <= set2.len()
{
  if s2_len == 0usize && !star_on {
    return cp
  }
  let idx: usize = count_less_u32(sorted1, s1_len, cp)
  if idx < s1_len && sorted1[idx] == cp {
    return cp
  }
  // Rank among all codepoints NOT in sorted1
  let rank: usize = (cp as usize) - idx
  if star_on {
    if rank < star_pos && rank < s2_len {
      return set2[rank]
    }
    return star_cp
  }
  if rank < s2_len {
    return set2[rank]
  }
  if s2_len > 0usize {
    return set2[s2_len - 1usize]
  }
  return cp
}

// ============================================================================
// Fast ASCII-only 64 KiB In-Place Streaming Hot Loops
// ============================================================================

fn transform_chunk_translate(buf: &mut [u8], n: usize, lut: &[u8])
  requires n <= buf.len()
  requires lut.len() >= 128usize
{
  let mut i: usize = 0usize
  while i < n {
    let b: u8 = buf[i]
    if (b as usize) < 128usize {
      buf[i] = lut[b as usize]
    }
    i = i + 1usize
  }
}

fn transform_chunk_delete(buf: &mut [u8], n: usize, del_lut: &[u8], complement: bool) -> usize
  requires n <= buf.len()
  requires del_lut.len() >= 128usize
{
  let mut out_pos: usize = 0usize
  let mut i: usize = 0usize
  while i < n {
    let b: u8 = buf[i]
    if (b as usize) < 128usize {
      let hit: bool = del_lut[b as usize] != 0u8
      let do_del: bool = if complement { !hit } else { hit }
      if !do_del {
        if out_pos < n {
          buf[out_pos] = b
          out_pos = out_pos + 1usize
        }
      }
    }
    i = i + 1usize
  }
  return out_pos
}

fn transform_chunk_squeeze(buf: &mut [u8], n: usize, sq_lut: &[u8], complement: bool, prev_box: &mut [i32]) -> usize
  requires n <= buf.len()
  requires sq_lut.len() >= 128usize
  requires prev_box.len() >= 1usize
{
  let mut prev: i32 = prev_box[0usize]
  let mut out_pos: usize = 0usize
  let mut i: usize = 0usize
  while i < n {
    let b: u8 = buf[i]
    let bi: i32 = b as i32
    let mut do_sq: bool = false
    if (b as usize) < 128usize {
      let hit: bool = sq_lut[b as usize] != 0u8
      do_sq = if complement { !hit } else { hit }
    }
    if !do_sq || bi != prev {
      if out_pos < n {
        buf[out_pos] = b
        out_pos = out_pos + 1usize
      }
      prev = bi
    }
    i = i + 1usize
  }
  prev_box[0usize] = prev
  return out_pos
}

fn transform_chunk_translate_squeeze(buf: &mut [u8], n: usize, lut: &[u8], sq_lut: &[u8], prev_box: &mut [i32]) -> usize
  requires n <= buf.len()
  requires lut.len() >= 128usize
  requires sq_lut.len() >= 128usize
  requires prev_box.len() >= 1usize
{
  let mut prev: i32 = prev_box[0usize]
  let mut out_pos: usize = 0usize
  let mut i: usize = 0usize
  while i < n {
    let b0: u8 = buf[i]
    let b: u8 = if (b0 as usize) < 128usize { lut[b0 as usize] } else { b0 }
    let bi: i32 = b as i32
    if (b as usize) >= 128usize || sq_lut[b as usize] == 0u8 || bi != prev {
      if out_pos < n {
        buf[out_pos] = b
        out_pos = out_pos + 1usize
      }
      prev = bi
    }
    i = i + 1usize
  }
  prev_box[0usize] = prev
  return out_pos
}

fn transform_chunk_delete_squeeze(buf: &mut [u8], n: usize, del_lut: &[u8], complement: bool, sq_lut: &[u8], prev_box: &mut [i32]) -> usize
  requires n <= buf.len()
  requires del_lut.len() >= 128usize
  requires sq_lut.len() >= 128usize
  requires prev_box.len() >= 1usize
{
  let mut prev: i32 = prev_box[0usize]
  let mut out_pos: usize = 0usize
  let mut i: usize = 0usize
  while i < n {
    let b: u8 = buf[i]
    if (b as usize) < 128usize {
      let hit: bool = del_lut[b as usize] != 0u8
      let do_del: bool = if complement { !hit } else { hit }
      if !do_del {
        let bi: i32 = b as i32
        if sq_lut[b as usize] == 0u8 || bi != prev {
          if out_pos < n {
            buf[out_pos] = b
            out_pos = out_pos + 1usize
          }
          prev = bi
        }
      }
    }
    i = i + 1usize
  }
  prev_box[0usize] = prev
  return out_pos
}

// ============================================================================
// Unified Streaming Engine (ASCII Fast Path + Strict UTF-8 Codepoint Path)
// ============================================================================
// mode:
//   0 = translate
//   1 = delete
//   2 = squeeze (1-set)
//   3 = translate + squeeze
//   4 = delete + squeeze

fn is_in_set1_cp(
  cp: u32,
  opt_c: bool,
  ascii1: &[u8],
  s1_keys: &[u32],
  s1_used: &[u8]
) -> bool
  requires ascii1.len() >= 128usize
  requires s1_keys.len() >= HASH_CAP
  requires s1_used.len() >= HASH_CAP
{
  let mut raw_hit: bool = false
  if cp < 128u32 {
    raw_hit = ascii1[cp as usize] != 0u8
  } else {
    raw_hit = hset_contains(s1_keys, s1_used, cp)
  }
  if opt_c {
    return !raw_hit
  }
  return raw_hit
}

fn is_in_sq_cp(
  cp: u32,
  sq_complement: bool,
  sq_ascii: &[u8],
  sq_keys: &[u32],
  sq_used: &[u8]
) -> bool
  requires sq_ascii.len() >= 128usize
  requires sq_keys.len() >= HASH_CAP
  requires sq_used.len() >= HASH_CAP
{
  let mut raw_hit: bool = false
  if cp < 128u32 {
    raw_hit = sq_ascii[cp as usize] != 0u8
  } else {
    raw_hit = hset_contains(sq_keys, sq_used, cp)
  }
  if sq_complement {
    return !raw_hit
  }
  return raw_hit
}

fn run_stream(
  mode: i32,
  opt_c: bool,
  ascii_only_sets: bool,
  is_identity: bool,
  ascii_lut: &[u8],
  ascii_del: &[u8],
  ascii_sq: &[u8],
  tr_keys: &[u32],
  tr_vals: &[u32],
  tr_used: &[u8],
  s1_keys: &[u32],
  s1_used: &[u8],
  sq_keys: &[u32],
  sq_used: &[u8],
  sorted1: &[u32],
  sorted1_len: usize,
  set2: &[u32],
  set2_len: usize,
  star_on: bool,
  star_pos: usize,
  star_cp: u32
) -> i32
  requires ascii_lut.len() >= 128usize
  requires ascii_del.len() >= 128usize
  requires ascii_sq.len() >= 128usize
  requires tr_keys.len() >= HASH_CAP
  requires tr_vals.len() >= HASH_CAP
  requires tr_used.len() >= HASH_CAP
  requires s1_keys.len() >= HASH_CAP
  requires s1_used.len() >= HASH_CAP
  requires sq_keys.len() >= HASH_CAP
  requires sq_used.len() >= HASH_CAP
  requires sorted1_len <= sorted1.len()
  requires set2_len <= set2.len()
{
  region sr {
    let mut in_buf = alloc<u8>(IO_BUF_SIZE + 4usize) in sr
    let mut out_buf = alloc<u8>(IO_OUT_SIZE) in sr
    let mut cp_box = alloc<u32>(1usize) in sr
    let mut prev_box = alloc<i32>(1usize) in sr
    let mut carry = alloc<u8>(4usize) in sr
    cp_box[0usize] = 0u32
    prev_box[0usize] = -1i32
    let mut carry_len: usize = 0usize
    let sq_complement: bool = opt_c && mode == 2i32

    while true {
      let nr: i64 = read_stdin_bytes(&mut in_buf[carry_len..(carry_len + IO_BUF_SIZE)])
      if nr < 0i64 {
        err_str("phase_tr: read error\n")
        return 1i32
      }
      if nr == 0i64 {
        if carry_len > 0usize {
          err_illegal_byte_seq()
          return 1i32
        }
        return 0i32
      }
      let n: usize = nr as usize
      if n > IO_BUF_SIZE {
        err_str("phase_tr: read overflow\n")
        return 1i32
      }
      let total: usize = carry_len + n
      if total > in_buf.len() {
        err_str("phase_tr: read overflow\n")
        return 1i32
      }

      // Fast ASCII-only in-place path when sets are pure ASCII, no carry, and chunk has no byte >= 0x80
      if ascii_only_sets && carry_len == 0usize && !has_non_ascii(in_buf, total) {
        if mode == 0i32 {
          if !is_identity {
            transform_chunk_translate(in_buf, total, ascii_lut)
          }
          if !write_all_stdout(in_buf, total) {
            err_str("phase_tr: write error\n")
            return 1i32
          }
        } else if mode == 1i32 {
          let out_len: usize = transform_chunk_delete(in_buf, total, ascii_del, opt_c)
          if out_len > 0usize && out_len <= total && out_len <= in_buf.len() {
            if !write_all_stdout(in_buf, out_len) {
              err_str("phase_tr: write error\n")
              return 1i32
            }
          }
        } else if mode == 2i32 {
          let out_len: usize = transform_chunk_squeeze(in_buf, total, ascii_sq, sq_complement, prev_box)
          if out_len > 0usize && out_len <= total && out_len <= in_buf.len() {
            if !write_all_stdout(in_buf, out_len) {
              err_str("phase_tr: write error\n")
              return 1i32
            }
          }
        } else if mode == 3i32 {
          let out_len: usize = transform_chunk_translate_squeeze(in_buf, total, ascii_lut, ascii_sq, prev_box)
          if out_len > 0usize && out_len <= total && out_len <= in_buf.len() {
            if !write_all_stdout(in_buf, out_len) {
              err_str("phase_tr: write error\n")
              return 1i32
            }
          }
        } else {
          let out_len: usize = transform_chunk_delete_squeeze(in_buf, total, ascii_del, opt_c, ascii_sq, prev_box)
          if out_len > 0usize && out_len <= total && out_len <= in_buf.len() {
            if !write_all_stdout(in_buf, out_len) {
              err_str("phase_tr: write error\n")
              return 1i32
            }
          }
        }
        continue
      }

      // Strict RFC 3629 UTF-8 codepoint streaming path
      let mut i: usize = 0usize
      let mut out_pos: usize = 0usize
      let mut prev_cp: i32 = prev_box[0usize]
      let mut new_carry: usize = 0usize

      while i < total {
        if total > in_buf.len() {
          err_illegal_byte_seq()
          return 1i32
        }
        let step: i32 = decode_utf8_at(in_buf, total, i, cp_box)
        if step < 0i32 {
          if out_pos > 0usize && out_pos <= out_buf.len() {
            let _w: bool = write_all_stdout(out_buf, out_pos)
          }
          err_illegal_byte_seq()
          return 1i32
        }
        if step == 0i32 {
          let rem: usize = total - i
          if rem > 3usize {
            err_illegal_byte_seq()
            return 1i32
          }
          let mut ci: usize = 0usize
          while ci < rem {
            carry[ci] = in_buf[i + ci]
            ci = ci + 1usize
          }
          new_carry = rem
          break
        }
        let cp: u32 = cp_box[0usize]
        i = i + (step as usize)

        // Ensure room for up to 4 UTF-8 bytes in out_buf
        if out_pos > out_buf.len() || out_buf.len() - out_pos < 4usize {
          if out_pos > 0usize && out_pos <= out_buf.len() {
            if !write_all_stdout(out_buf, out_pos) {
              err_str("phase_tr: write error\n")
              return 1i32
            }
          }
          out_pos = 0usize
        }
        if out_pos > out_buf.len() || out_buf.len() - out_pos < 4usize {
          err_str("phase_tr: output buffer overflow\n")
          return 1i32
        }

        if mode == 0i32 {
          let mut dst_cp: u32 = cp
          if opt_c {
            dst_cp = translate_complement_cp(cp, sorted1, sorted1_len, set2, set2_len, star_on, star_pos, star_cp)
          } else {
            if cp < 128u32 {
              dst_cp = hmap_get(tr_keys, tr_vals, tr_used, cp, ascii_lut[cp as usize] as u32)
            } else {
              dst_cp = hmap_get(tr_keys, tr_vals, tr_used, cp, cp)
            }
          }
          out_pos = encode_utf8(dst_cp, out_buf, out_pos)
        } else if mode == 1i32 {
          if !is_in_set1_cp(cp, opt_c, ascii_del, s1_keys, s1_used) {
            out_pos = encode_utf8(cp, out_buf, out_pos)
          }
        } else if mode == 2i32 {
          let cpi: i32 = cp as i32
          if !is_in_sq_cp(cp, sq_complement, ascii_sq, sq_keys, sq_used) || cpi != prev_cp {
            out_pos = encode_utf8(cp, out_buf, out_pos)
            prev_cp = cpi
          }
        } else if mode == 3i32 {
          let mut dst_cp: u32 = cp
          if opt_c {
            dst_cp = translate_complement_cp(cp, sorted1, sorted1_len, set2, set2_len, star_on, star_pos, star_cp)
          } else {
            if cp < 128u32 {
              dst_cp = hmap_get(tr_keys, tr_vals, tr_used, cp, ascii_lut[cp as usize] as u32)
            } else {
              dst_cp = hmap_get(tr_keys, tr_vals, tr_used, cp, cp)
            }
          }
          let dci: i32 = dst_cp as i32
          if !is_in_sq_cp(dst_cp, false, ascii_sq, sq_keys, sq_used) || dci != prev_cp {
            out_pos = encode_utf8(dst_cp, out_buf, out_pos)
            prev_cp = dci
          }
        } else {
          if !is_in_set1_cp(cp, opt_c, ascii_del, s1_keys, s1_used) {
            let cpi: i32 = cp as i32
            if !is_in_sq_cp(cp, false, ascii_sq, sq_keys, sq_used) || cpi != prev_cp {
              out_pos = encode_utf8(cp, out_buf, out_pos)
              prev_cp = cpi
            }
          }
        }
      }

      prev_box[0usize] = prev_cp
      if out_pos > 0usize && out_pos <= out_buf.len() {
        if !write_all_stdout(out_buf, out_pos) {
          err_str("phase_tr: write error\n")
          return 1i32
        }
      }

      carry_len = new_carry
      let mut ci: usize = 0usize
      while ci < carry_len {
        in_buf[ci] = carry[ci]
        ci = ci + 1usize
      }
    }
    return 0i32
  }
}

// ============================================================================
// Main Entry & CLI Parsing
// ============================================================================

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut arg = alloc<u8>(ARG_BUF_SIZE) in r
    let mut raw1 = alloc<u8>(ARG_BUF_SIZE) in r
    let mut raw2 = alloc<u8>(ARG_BUF_SIZE) in r
    let mut raw1_len: usize = 0usize
    let mut raw2_len: usize = 0usize
    let mut pos_count: usize = 0usize

    let mut opt_c: bool = false
    let mut opt_d: bool = false
    let mut opt_s: bool = false
    let mut parse_opts: bool = true

    let mut idx: i64 = 1i64
    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= (ARG_BUF_SIZE as i64) {
        err_str("phase_tr: argument too long\n")
        return 1i32
      }
      let alen: usize = an as usize
      if alen > arg.len() {
        err_str("phase_tr: argument too long\n")
        return 1i32
      }

      if parse_opts && alen >= 2usize && arg[0usize] == 45u8 {
        if eq_str(arg, 0usize, alen, "--") {
          parse_opts = false
        } else if eq_str(arg, 0usize, alen, "--help") {
          print_help()
          return 0i32
        } else if eq_str(arg, 0usize, alen, "--no-color") {
          // Always plain ASCII.
        } else if arg[1usize] == 45u8 {
          err_unknown_long(arg, alen)
          return 1i32
        } else {
          let mut k: usize = 1usize
          while k < alen {
            let f: u8 = arg[k]
            if f == 99u8 || f == 67u8 {
              opt_c = true
            } else if f == 100u8 {
              opt_d = true
            } else if f == 115u8 {
              opt_s = true
            } else if f == 117u8 {
              // -u: unbuffered (each read chunk is flushed immediately)
            } else if f == 104u8 {
              print_help()
              return 0i32
            } else {
              err_illegal_opt(f)
              return 1i32
            }
            k = k + 1usize
          }
        }
      } else {
        // BSD getopt stops parsing options at first non-option argument
        parse_opts = false
        if pos_count == 0usize {
          let mut j: usize = 0usize
          while j < alen {
            raw1[j] = arg[j]
            j = j + 1usize
          }
          raw1_len = alen
          pos_count = 1usize
        } else if pos_count == 1usize {
          let mut j: usize = 0usize
          while j < alen {
            raw2[j] = arg[j]
            j = j + 1usize
          }
          raw2_len = alen
          pos_count = 2usize
        } else {
          err_str("phase_tr: extra operand\n")
          err_usage()
          return 1i32
        }
      }
      idx = idx + 1i64
    }

    // Validate operand counts per mode
    if opt_d && !opt_s {
      if pos_count != 1usize {
        err_usage()
        return 1i32
      }
    } else if opt_d && opt_s {
      if pos_count != 2usize {
        err_usage()
        return 1i32
      }
    } else if !opt_d && opt_s {
      if pos_count != 1usize && pos_count != 2usize {
        err_usage()
        return 1i32
      }
    } else {
      if pos_count != 2usize {
        err_usage()
        return 1i32
      }
    }

    if raw1_len > raw1.len() || raw2_len > raw2.len() {
      return 1i32
    }

    // Fail closed on invalid UTF-8 in SET1 or SET2 arguments
    if !validate_utf8_bytes(raw1, raw1_len) {
      err_illegal_byte_seq()
      return 1i32
    }
    if pos_count == 2usize && !validate_utf8_bytes(raw2, raw2_len) {
      err_illegal_byte_seq()
      return 1i32
    }

    let mut set1 = alloc<u32>(SET_CAP) in r
    let mut star1 = alloc<usize>(3usize) in r
    star1[0usize] = 0usize; star1[1usize] = 0usize; star1[2usize] = 0usize
    let s1_res: i64 = parse_set_cp(raw1, raw1_len, set1, false, star1)
    if s1_res < 0i64 {
      return 1i32
    }
    let set1_len: usize = s1_res as usize
    if set1_len > set1.len() {
      return 1i32
    }

    let mut set2 = alloc<u32>(SET_CAP) in r
    let mut star2 = alloc<usize>(3usize) in r
    star2[0usize] = 0usize; star2[1usize] = 0usize; star2[2usize] = 0usize
    let mut set2_len: usize = 0usize
    let allow_star2: bool = !opt_d && pos_count == 2usize
    if pos_count == 2usize {
      let s2_res: i64 = parse_set_cp(raw2, raw2_len, set2, allow_star2, star2)
      if s2_res < 0i64 {
        return 1i32
      }
      set2_len = s2_res as usize
      if !opt_d && (set1_len > 0usize || opt_c) && set2_len == 0usize && star2[0usize] == 0usize {
        err_str("phase_tr: empty string2\n")
        return 1i32
      }
      // Expand [c*] in set2 if present and NOT in complement mode
      if !opt_c && star2[0usize] != 0usize {
        let rep_pos: usize = star2[1usize]
        let rep_cp: u32 = star2[2usize] as u32
        if set1_len > set2_len {
          let fill: usize = set1_len - set2_len
          if set2_len + fill > SET_CAP {
            err_str("phase_tr: expanded string2 exceeds maximum capacity\n")
            return 1i32
          }
          let mut t: usize = set2_len
          while t > rep_pos {
            t = t - 1usize
            set2[t + fill] = set2[t]
          }
          let mut f: usize = 0usize
          while f < fill {
            set2[rep_pos + f] = rep_cp
            f = f + 1usize
          }
          set2_len = set2_len + fill
        }
      }
    }
    if set2_len > set2.len() {
      return 1i32
    }

    let star_on: bool = star2[0usize] != 0usize
    let star_pos: usize = star2[1usize]
    let star_cp: u32 = star2[2usize] as u32

    let mut mode: i32 = 0i32
    if opt_d && !opt_s {
      mode = 1i32
    } else if !opt_d && opt_s && pos_count == 1usize {
      mode = 2i32
    } else if !opt_d && opt_s && pos_count == 2usize {
      mode = 3i32
    } else if opt_d && opt_s {
      mode = 4i32
    }

    // Build lookup tables
    let mut ascii_lut = alloc<u8>(128usize) in r
    let mut ascii_del = alloc<u8>(128usize) in r
    let mut ascii_sq = alloc<u8>(128usize) in r
    let mut i: usize = 0usize
    while i < 128usize {
      ascii_lut[i] = i as u8
      ascii_del[i] = 0u8
      ascii_sq[i] = 0u8
      i = i + 1usize
    }

    let mut tr_keys = alloc<u32>(HASH_CAP) in r
    let mut tr_vals = alloc<u32>(HASH_CAP) in r
    let mut tr_used = alloc<u8>(HASH_CAP) in r
    hmap_clear(tr_used)

    let mut s1_keys = alloc<u32>(HASH_CAP) in r
    let mut s1_vals = alloc<u32>(HASH_CAP) in r
    let mut s1_used = alloc<u8>(HASH_CAP) in r
    hmap_clear(s1_used)

    let mut sq_keys = alloc<u32>(HASH_CAP) in r
    let mut sq_vals = alloc<u32>(HASH_CAP) in r
    let mut sq_used = alloc<u8>(HASH_CAP) in r
    hmap_clear(sq_used)

    // Populate raw SET1 membership tables
    i = 0usize
    while i < set1_len {
      let cp: u32 = set1[i]
      if cp < 128u32 {
        ascii_del[cp as usize] = 1u8
      } else {
        hmap_set(s1_keys, s1_vals, s1_used, cp, 1u32)
      }
      i = i + 1usize
    }

    // Sorted deduplicated raw SET1 for complement-mode translate rank calculation
    let mut sorted1 = alloc<u32>(SET_CAP) in r
    let mut sorted1_len: usize = 0usize
    if opt_c && (mode == 0i32 || mode == 3i32) {
      i = 0usize
      while i < set1_len {
        sorted1[i] = set1[i]
        i = i + 1usize
      }
      if set1_len <= sorted1.len() {
        sorted1_len = sort_dedup_u32(sorted1, set1_len)
      }
    }
    if sorted1_len > sorted1.len() {
      return 1i32
    }

    // Populate squeeze tables (kept raw; sq_complement applied at lookup time)
    if mode == 2i32 {
      i = 0usize
      while i < set1_len {
        let cp: u32 = set1[i]
        if cp < 128u32 {
          ascii_sq[cp as usize] = 1u8
        } else {
          hmap_set(sq_keys, sq_vals, sq_used, cp, 1u32)
        }
        i = i + 1usize
      }
    } else if mode == 3i32 || mode == 4i32 {
      i = 0usize
      while i < set2_len {
        let cp: u32 = set2[i]
        if cp < 128u32 {
          ascii_sq[cp as usize] = 1u8
        } else {
          hmap_set(sq_keys, sq_vals, sq_used, cp, 1u32)
        }
        i = i + 1usize
      }
      if mode == 3i32 && star_on {
        if star_cp < 128u32 {
          ascii_sq[star_cp as usize] = 1u8
        } else {
          hmap_set(sq_keys, sq_vals, sq_used, star_cp, 1u32)
        }
      }
    }

    // Populate translation tables
    let ascii_only_sets: bool = sets_are_ascii(set1, set1_len, set2, set2_len) && (!star_on || star_cp < 128u32)
    if mode == 0i32 || mode == 3i32 {
      if opt_c {
        if ascii_only_sets {
          i = 0usize
          while i < 128usize {
            let dst_cp: u32 = translate_complement_cp(i as u32, sorted1, sorted1_len, set2, set2_len, star_on, star_pos, star_cp)
            if dst_cp < 128u32 {
              ascii_lut[i] = dst_cp as u8
            }
            i = i + 1usize
          }
        }
      } else if set1_len > 0usize && set2_len > 0usize {
        let last2: u32 = set2[set2_len - 1usize]
        i = 0usize
        while i < set1_len {
          let src_cp: u32 = set1[i]
          let dst_cp: u32 = if i < set2_len { set2[i] } else { last2 }
          hmap_set(tr_keys, tr_vals, tr_used, src_cp, dst_cp)
          if src_cp < 128u32 && dst_cp < 128u32 {
            ascii_lut[src_cp as usize] = dst_cp as u8
          }
          i = i + 1usize
        }
      }
    }

    let mut is_identity: bool = true
    i = 0usize
    while i < 128usize {
      if ascii_lut[i] != (i as u8) {
        is_identity = false
        break
      }
      i = i + 1usize
    }

    return run_stream(
      mode,
      opt_c,
      ascii_only_sets,
      is_identity,
      ascii_lut,
      ascii_del,
      ascii_sq,
      tr_keys,
      tr_vals,
      tr_used,
      s1_keys,
      s1_used,
      sq_keys,
      sq_used,
      sorted1,
      sorted1_len,
      set2,
      set2_len,
      star_on,
      star_pos,
      star_cp
    )
  }
}
