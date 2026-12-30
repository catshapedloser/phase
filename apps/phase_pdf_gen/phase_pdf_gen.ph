// phase_pdf_gen.ph - Pure-Phase Zero-Unsafe PDF 1.7 Document Writer, Strict Parser,
// Vector/Table/Chart Layout Engine, FlateDecode Stream Codec & Incremental-Update Verifier
//
// Zero external libraries. Zero `unsafe`. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime
// (CLI args, stdout/stderr, now_ns, lexical regions, par for GCD dispatch) +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// safe std::env::env_is_nonempty and built-in mmap_*/write_bytes.

use std::env::env_is_nonempty

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const PDF_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_HEADER: i32 = -2i32
const ERR_MISSING_EOF: i32 = -3i32
const ERR_TRUNCATED_TRAILER: i32 = -4i32
const ERR_BAD_XREF: i32 = -5i32
const ERR_BAD_OBJECT: i32 = -6i32
const ERR_CORRUPT_FLATE: i32 = -7i32
const ERR_BAD_PREV_CHAIN: i32 = -8i32
const ERR_BAD_FORMAT: i32 = -9i32
const ERR_NUL_BYTE: i32 = -10i32
const ERR_CAPACITY: i32 = -11i32

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64
const U64_MAX: u64 = 18446744073709551615u64
const BENCH_SHARDS: usize = 120usize
const MAX_FILE_BYTES: usize = 16777216usize
const MAX_OBJS: usize = 256usize
const MAX_REVS: usize = 32usize
const LZ_HASH_SIZE: usize = 4096usize
const LZ_HASH_MASK: usize = 4095usize

const FONT_HELV: u8 = 1u8
const FONT_HELV_BOLD: u8 = 2u8
const FONT_COURIER: u8 = 3u8

// Pre-packed pure byte LUT indices (zero str_byte inside par for)
const K_PDF_HDR: usize = 0usize
const K_PDF_PREFIX: usize = 1usize
const K_EOF: usize = 2usize
const K_STARTXREF: usize = 3usize
const K_XREF: usize = 4usize
const K_TRAILER: usize = 5usize
const K_DICT_OPEN: usize = 6usize
const K_DICT_CLOSE: usize = 7usize
const K_K_SIZE: usize = 8usize
const K_K_ROOT: usize = 9usize
const K_K_PREV: usize = 10usize
const K_OBJ: usize = 11usize
const K_ENDOBJ: usize = 12usize
const K_STREAM: usize = 13usize
const K_ENDSTREAM: usize = 14usize
const K_K_LENGTH: usize = 15usize
const K_K_FLATE: usize = 16usize
const K_TYPE_PAGE: usize = 17usize
const K_OBJ1: usize = 18usize
const K_OBJ2_A: usize = 19usize
const K_ZERO_R: usize = 20usize
const K_OBJ2_B: usize = 21usize
const K_OBJ2_C: usize = 22usize
const K_OBJ3: usize = 23usize
const K_OBJ4: usize = 87usize
const K_OBJ5: usize = 88usize
const K_LUT_CNT: usize = 89usize
const K_OBJ6_A: usize = 24usize
const K_OBJ6_R1: usize = 25usize
const K_OBJ6_R2: usize = 26usize
const K_PAGE_A: usize = 27usize
const K_PAGE_B: usize = 28usize
const K_STRM_A: usize = 29usize
const K_STRM_B: usize = 30usize
const K_STRM_C: usize = 31usize
const K_XREF_HDR: usize = 32usize
const K_XREF_FREE0: usize = 33usize
const K_XREF_N: usize = 34usize
const K_TRL_A: usize = 35usize
const K_TRL_B: usize = 36usize
const K_TRL_EOF: usize = 37usize
const K_AUDIT_A: usize = 38usize
const K_AUDIT_B: usize = 39usize
const K_XREF_R2A: usize = 40usize
const K_XREF_R2B: usize = 41usize
const K_TRL_PREV: usize = 42usize
const K_TRL_SX: usize = 43usize
const K_TITLE_P1: usize = 44usize
const K_TITLE_P2: usize = 45usize
const K_DOC_PRE: usize = 46usize
const K_DOC_SUF: usize = 47usize
const K_PAGE_PRE: usize = 48usize
const K_EMPTY: usize = 49usize
const K_KPI_0: usize = 50usize
const K_KPI_1: usize = 51usize
const K_KPI_2: usize = 52usize
const K_KPI_V0: usize = 53usize
const K_KPI_V1: usize = 54usize
const K_KPI_V2: usize = 55usize
const K_TBL_H0: usize = 56usize
const K_TBL_H1: usize = 57usize
const K_TBL_H2: usize = 58usize
const K_TBL_H3: usize = 59usize
const K_TBL_M0: usize = 60usize
const K_TBL_M1: usize = 61usize
const K_TBL_M2: usize = 62usize
const K_TBL_M3: usize = 63usize
const K_TBL_M4: usize = 64usize
const K_TBL_C0: usize = 65usize
const K_TBL_C1: usize = 66usize
const K_TBL_C2: usize = 67usize
const K_TBL_C3: usize = 68usize
const K_TBL_C4: usize = 69usize
const K_VERIFIED: usize = 70usize
const K_BAR_TITLE: usize = 71usize
const K_BAR_L0: usize = 72usize
const K_BAR_L1: usize = 73usize
const K_BAR_L2: usize = 74usize
const K_BAR_L3: usize = 75usize
const K_BAR_L4: usize = 76usize
const K_BAR_L5: usize = 77usize
const K_P2_CURVE: usize = 78usize
const K_P2_SPEC_H: usize = 79usize
const K_P2_SPEC_0: usize = 80usize
const K_P2_SPEC_1: usize = 81usize
const K_P2_SPEC_2: usize = 82usize
const K_P2_SPEC_3: usize = 83usize
const K_FOOTER: usize = 84usize
const K_SP_B: usize = 85usize
const K_PCT: usize = 86usize

fn err_name(rc: i32) -> str {
  if rc == PDF_OK { return "OK" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_BAD_HEADER { return "ERR_BAD_HEADER" }
  if rc == ERR_MISSING_EOF { return "ERR_MISSING_EOF" }
  if rc == ERR_TRUNCATED_TRAILER { return "ERR_TRUNCATED_TRAILER" }
  if rc == ERR_BAD_XREF { return "ERR_BAD_XREF" }
  if rc == ERR_BAD_OBJECT { return "ERR_BAD_OBJECT" }
  if rc == ERR_CORRUPT_FLATE { return "ERR_CORRUPT_FLATE" }
  if rc == ERR_BAD_PREV_CHAIN { return "ERR_BAD_PREV_CHAIN" }
  if rc == ERR_BAD_FORMAT { return "ERR_BAD_FORMAT" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Byte, LUT, FNV-1a, I/O, Formatting & ANSI Helpers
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

fn lut_pack(lut: &mut [u8], loff: &mut [usize], llen: &mut [usize], cur: &mut [usize], idx: &mut [usize], s: str) -> () {
  let n: usize = s.len()
  let mut start: usize = 0usize
  for i in 0usize..(n + 1usize) {
    let is_sep: bool = if i == n { true } else { str_byte(s, i) == 124u8 } // '|'
    if is_sep {
      let id: usize = idx[0usize]
      let p: usize = cur[0usize]
      let seg_n: usize = i - start
      loff[id] = p
      llen[id] = seg_n
      for j in 0usize..seg_n {
        if p + j < lut.len { lut[p + j] = str_byte(s, start + j) }
      }
      cur[0usize] = p + seg_n
      idx[0usize] = id + 1usize
      start = i + 1usize
    }
  }
}

fn init_pdf_lut(lut: &mut [u8], loff: &mut [usize], llen: &mut [usize]) -> () {
  let mut cur = [0usize]
  let mut idx = [0usize]
  lut_pack(lut, loff, llen, &mut cur, &mut idx, "%PDF-1.7\n%|%PDF-1.|%%EOF|startxref|xref|trailer|<<|>>|/Size|/Root|/Prev|obj|endobj|stream|endstream|/Length|/FlateDecode|/Type /Page")
  lut_pack(lut, loff, llen, &mut cur, &mut idx, "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n|2 0 obj\n<< /Type /Pages /Kids [| 0 R|] /Count | >>\nendobj\n|3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
  lut_pack(lut, loff, llen, &mut cur, &mut idx, "6 0 obj\n<< /Title (Phase Quantum Report |) /Producer (phase_pdf_gen 1.7) /Revision 1 >>\nendobj\n|) /Producer (phase_pdf_gen 1.7) /Revision 2 >>\nendobj\n")
  lut_pack(lut, loff, llen, &mut cur, &mut idx, " 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents | 0 R >>\nendobj\n")
  lut_pack(lut, loff, llen, &mut cur, &mut idx, " 0 obj\n<< /Length | /Filter /FlateDecode >>\nstream\n|\nendstream\nendobj\n|xref\n0 |\n0000000000 65535 f \n| 00000 n \n")
  lut_pack(lut, loff, llen, &mut cur, &mut idx, "trailer\n<< /Size | /Root 1 0 R /Info 6 0 R >>\nstartxref\n|\n%%EOF\n| 0 obj\n<< /Type /AuditStamp /Rev 2 /DocSeed | /Engine (phase_pdf_gen) >>\nendobj\n|xref\n6 1\n| 1\n| /Root 1 0 R /Info 6 0 R /Prev | >>\nstartxref\n")
  lut_pack(lut, loff, llen, &mut cur, &mut idx, "PHASE QUANTUM PDF 1.7 TELEMETRY REPORT|VECTOR BEZIER CURVES & XREF AUDIT|DOC#|  PDF-1.7  FLATE/ZLIB  ZERO-UNSAFE|PAGE ||THROUGHPUT|FLATE RATIO|XREF AUDIT| DOC/S|3.42x ZLIB|100% PASS")
  lut_pack(lut, loff, llen, &mut cur, &mut idx, "SUBSYSTEM MODULE|CODEC|STREAM|STATUS|PDF 1.7 Catalog & Pages|FlateDecode RFC 1951|Vector Bezier & Tables|XREF & Prev Chain|Incremental Rev Append|ISO 32000|FLATE/ZLIB|PDF OPS|20B OFFSET|REV CHAIN|VERIFIED")
  lut_pack(lut, loff, llen, &mut cur, &mut idx, "MATCHED-CORE THROUGHPUT BY STAGE (DOCS/SEC)|PARSE|LAYOUT|VECTOR|FLATE|XREF|AUDIT|CUBIC BEZIER COMPRESSION & SCALING CURVE|ISO 32000-1 XREF & INCREMENTAL UPDATE SPECIFICATION")
  lut_pack(lut, loff, llen, &mut cur, &mut idx, "HEADER : %PDF-1.7 + 4-BYTE BINARY MARKER (E2 E3 CF D3)|STREAMS: RFC 1950 ZLIB + RFC 1951 DEFLATE + ADLER-32|XREF   : EXACT 20-BYTE OFFSETS + /Prev REVISION CHAIN|POLICY : FAIL-CLOSED ON BAD HEADER/XREF/FLATE/TRAILER|Generated by phase_pdf_gen (Pure Safe Phase, 0 unsafe, 0 external libs)| B|%")
  lut_pack(lut, loff, llen, &mut cur, &mut idx, "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n|5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n")
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  if doff + n <= dst.len && soff + n <= src.len {
    for i in 0usize..n { dst[doff + i] = src[soff + i] }
  }
}

fn append_byte(dst: &mut [u8], pos: usize, b: u8) -> usize {
  if pos < dst.len { dst[pos] = b; return pos + 1usize }
  pos
}

fn append_k(dst: &mut [u8], pos: usize, lut: &[u8], loff: &[usize], llen: &[usize], k: usize) -> usize {
  let o: usize = loff[k]
  let n: usize = llen[k]
  if pos + n <= dst.len && o + n <= lut.len {
    for i in 0usize..n { dst[pos + i] = lut[o + i] }
    return pos + n
  }
  pos
}

fn append_str(dst: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  if pos + n <= dst.len {
    for i in 0usize..n { dst[pos + i] = str_byte(s, i) }
    return pos + n
  }
  pos
}

fn fmt_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  let blen: usize = buf.len
  if val < 10u64 {
    if off < blen { buf[off] = (48u64 + val) as u8 }
    return 1usize
  }
  if val < 100u64 {
    if off + 1usize < blen {
      buf[off] = (48u64 + (val / 10u64)) as u8
      buf[off + 1usize] = (48u64 + (val % 10u64)) as u8
    }
    return 2usize
  }
  if val < 1000u64 {
    if off + 2usize < blen {
      let q: u64 = val / 10u64
      buf[off + 2usize] = (48u64 + (val % 10u64)) as u8
      buf[off + 1usize] = (48u64 + (q % 10u64)) as u8
      buf[off] = (48u64 + (q / 10u64)) as u8
    }
    return 3usize
  }
  if val < 10000u64 {
    if off + 3usize < blen {
      let q1: u64 = val / 10u64
      let q2: u64 = q1 / 10u64
      buf[off + 3usize] = (48u64 + (val % 10u64)) as u8
      buf[off + 2usize] = (48u64 + (q1 % 10u64)) as u8
      buf[off + 1usize] = (48u64 + (q2 % 10u64)) as u8
      buf[off] = (48u64 + (q2 / 10u64)) as u8
    }
    return 4usize
  }
  let mut tmp: u64 = val
  let mut n: usize = 0usize
  while tmp > 0u64 { n = n + 1usize; tmp = tmp / 10u64 }
  let mut v: u64 = val
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    if off + i < blen { buf[off + i] = (48u64 + (v % 10u64)) as u8 }
    v = v / 10u64
  }
  n
}

fn fmt_u64_pad(buf: &mut [u8], off: usize, val: u64, width: usize) -> usize {
  if off + width > buf.len { return 0usize }
  let mut v: u64 = val
  let mut i: usize = width
  while i > 0usize {
    i = i - 1usize
    buf[off + i] = (48u64 + (v % 10u64)) as u8
    v = v / 10u64
  }
  width
}

fn fmt_fixed2(buf: &mut [u8], off: usize, hundredths: u64) -> usize {
  let mut p: usize = off
  p = p + fmt_u64_dec(buf, p, hundredths / 100u64)
  let frac: u64 = hundredths % 100u64
  if p + 3usize <= buf.len {
    buf[p] = 46u8
    buf[p + 1usize] = (48u64 + (frac / 10u64)) as u8
    buf[p + 2usize] = (48u64 + (frac % 10u64)) as u8
    p = p + 3usize
  }
  p - off
}

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = fmt_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_fixed2(hundredths: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = fmt_fixed2(b, 0usize, hundredths)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn put_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 3usize < buf.len {
    buf[off] = ((v >> 24u32) & 255u32) as u8
    buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
    buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
    buf[off + 3usize] = (v & 255u32) as u8
  }
}

fn put_u64_be(buf: &mut [u8], off: usize, v: u64) -> () {
  if off + 7usize < buf.len {
    buf[off] = ((v >> 56u64) & 255u64) as u8
    buf[off + 1usize] = ((v >> 48u64) & 255u64) as u8
    buf[off + 2usize] = ((v >> 40u64) & 255u64) as u8
    buf[off + 3usize] = ((v >> 32u64) & 255u64) as u8
    buf[off + 4usize] = ((v >> 24u64) & 255u64) as u8
    buf[off + 5usize] = ((v >> 16u64) & 255u64) as u8
    buf[off + 6usize] = ((v >> 8u64) & 255u64) as u8
    buf[off + 7usize] = (v & 255u64) as u8
  }
}

fn get_u32_be(buf: &[u8], off: usize) -> u32 {
  if off + 3usize >= buf.len { return 0u32 }
  ((buf[off] as u32) << 24u32) | ((buf[off + 1usize] as u32) << 16u32) | ((buf[off + 2usize] as u32) << 8u32) | (buf[off + 3usize] as u32)
}

fn stdout_hex_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(8usize) in r
    let mut h = alloc<u8>(16usize) in r
    put_u64_be(b, 0usize, v)
    for i in 0usize..8usize {
      let hi: u32 = ((b[i] >> 4u8) & 15u8) as u32
      let lo: u32 = (b[i] & 15u8) as u32
      h[i * 2usize] = if hi < 10u32 { (48u32 + hi) as u8 } else { (87u32 + hi) as u8 }
      h[i * 2usize + 1usize] = if lo < 10u32 { (48u32 + lo) as u8 } else { (87u32 + lo) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&h[0usize..16usize])
  }
}

fn fnv1a_bytes(h0: u64, src: &[u8], off: usize, n: usize) -> u64 {
  let mut h: u64 = h0
  if off + n <= src.len {
    for i in 0usize..n { h = wrapping_mul(h ^ (src[off + i] as u64), FNV_PRIME) }
  }
  h
}

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  h = wrapping_mul(h ^ (v & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 8u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 16u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 24u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 32u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 40u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 48u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 56u64) & 255u64), FNV_PRIME)
  h
}

fn arg_eq(buf: &[u8], blen: usize, s: str) -> bool {
  if blen != s.len() || blen > buf.len { return false }
  for i in 0usize..blen { if buf[i] != str_byte(s, i) { return false } }
  true
}

fn match_k(buf: &[u8], blen: usize, off: usize, lut: &[u8], loff: &[usize], llen: &[usize], k: usize) -> bool {
  let o: usize = loff[k]
  let n: usize = llen[k]
  if off + n > blen || off + n > buf.len || o + n > lut.len { return false }
  for i in 0usize..n { if buf[off + i] != lut[o + i] { return false } }
  true
}

fn find_k(buf: &[u8], start: usize, end: usize, lut: &[u8], loff: &[usize], llen: &[usize], k: usize) -> i64 {
  let o: usize = loff[k]
  let plen: usize = llen[k]
  if plen == 0usize || end < start || (end - start) < plen || end > buf.len || o + plen > lut.len { return -1i64 }
  let lim: usize = end - plen
  let b0: u8 = lut[o]
  let mut i: usize = start
  while i <= lim {
    if buf[i] == b0 {
      let mut ok: bool = true
      for j in 1usize..plen { if buf[i + j] != lut[o + j] { ok = false; break } }
      if ok { return i as i64 }
    }
    i = i + 1usize
  }
  -1i64
}

fn find_last_k(buf: &[u8], start: usize, end: usize, lut: &[u8], loff: &[usize], llen: &[usize], k: usize) -> i64 {
  let o: usize = loff[k]
  let plen: usize = llen[k]
  if plen == 0usize || end < start || (end - start) < plen || end > buf.len || o + plen > lut.len { return -1i64 }
  let mut i: usize = end - plen
  let b0: u8 = lut[o]
  while true {
    if buf[i] == b0 {
      let mut ok: bool = true
      for j in 1usize..plen { if buf[i + j] != lut[o + j] { ok = false; break } }
      if ok { return i as i64 }
    }
    if i == start { break }
    i = i - 1usize
  }
  -1i64
}

fn parse_u64_slice(buf: &[u8], off: usize, len: usize, out: &mut [u64]) -> i32 {
  if len == 0usize || off + len > buf.len || out.len == 0usize { return ERR_BAD_FORMAT }
  let mut acc: u64 = 0u64
  if len <= 18usize {
    for i in 0usize..len {
      let c: u8 = buf[off + i]
      if c < 48u8 || c > 57u8 { return ERR_BAD_FORMAT }
      acc = acc * 10u64 + ((c - 48u8) as u64)
    }
  } else {
    for i in 0usize..len {
      let c: u8 = buf[off + i]
      if c < 48u8 || c > 57u8 { return ERR_BAD_FORMAT }
      let d: u64 = (c - 48u8) as u64
      if acc > (U64_MAX - d) / 10u64 { return ERR_BAD_FORMAT }
      acc = acc * 10u64 + d
    }
  }
  out[0usize] = acc
  PDF_OK
}

fn write_file_all(path: &[u8], plen: usize, src: &[u8], n: usize) -> i32 {
  if plen == 0usize || plen >= 4096usize || plen > path.len || n > src.len { return ERR_IO }
  for i in 0usize..plen { if path[i] == 0u8 { return ERR_NUL_BYTE } }
  if write_bytes(bytes_to_str(path, plen), &src[0usize..n]) != (n as i64) { return ERR_IO }
  PDF_OK
}

fn read_file_all(path: &[u8], plen: usize, dst: &mut [u8], out_len: &mut [usize]) -> i32 {
  if plen == 0usize || plen >= 4096usize || plen > path.len || out_len.len == 0usize { return ERR_IO }
  for i in 0usize..plen { if path[i] == 0u8 { return ERR_NUL_BYTE } }
  let fd: i64 = mmap_open(bytes_to_str(path, plen))
  if fd < 0i64 { return ERR_IO }
  let sz: i64 = mmap_size(fd)
  if sz < 0i64 || (sz as usize) > dst.len || (sz as usize) > MAX_FILE_BYTES {
    let _c: i64 = mmap_close(fd)
    return ERR_IO
  }
  let want: usize = sz as usize
  let mut off: usize = 0usize
  while off < want {
    let nr: i64 = mmap_read_slice(fd, off as i64, &mut dst[off..want])
    if nr <= 0i64 { let _c: i64 = mmap_close(fd); return ERR_IO }
    off = off + (nr as usize)
  }
  let _c: i64 = mmap_close(fd)
  out_len[0usize] = want
  PDF_OK
}

// ============================================================================
// 3. RFC 1950 (zlib) + RFC 1951 (DEFLATE / INFLATE) Stream Codec
// ============================================================================

fn adler32_bytes(buf: &[u8], off: usize, len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  if off + len > buf.len { return 0u32 }
  while i < len {
    let mut blk: usize = len - i
    if blk > 5552usize { blk = 5552usize }
    let base: usize = off + i
    let mut j: usize = 0usize
    while j + 4usize <= blk {
      let b0: u32 = buf[base + j] as u32
      let b1: u32 = buf[base + j + 1usize] as u32
      let b2: u32 = buf[base + j + 2usize] as u32
      let b3: u32 = buf[base + j + 3usize] as u32
      s1 = s1 + b0; s2 = s2 + s1
      s1 = s1 + b1; s2 = s2 + s1
      s1 = s1 + b2; s2 = s2 + s1
      s1 = s1 + b3; s2 = s2 + s1
      j = j + 4usize
    }
    while j < blk {
      s1 = s1 + (buf[base + j] as u32)
      s2 = s2 + s1
      j = j + 1usize
    }
    s1 = s1 % 65521u32
    s2 = s2 % 65521u32
    i = i + blk
  }
  (s2 << 16u32) | s1
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], bits: u32, cnt: u32) -> () {
  acc[0usize] = acc[0usize] | ((bits as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + cnt
  while nbits[0usize] >= 8u32 {
    if pos[0usize] < out.len { out[pos[0usize]] = (acc[0usize] & 255u64) as u8 }
    pos[0usize] = pos[0usize] + 1usize
    acc[0usize] = acc[0usize] >> 8u64
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bit_rev(v: u32, cnt: u32) -> u32 {
  let mut r: u32 = 0u32
  let mut i: u32 = 0u32
  while i < cnt {
    r = (r << 1u32) | ((v >> i) & 1u32)
    i = i + 1u32
  }
  r
}

fn bit_rev5(v: u32) -> u32 {
  ((v & 1u32) << 4u32) | ((v & 2u32) << 2u32) | (v & 4u32) | ((v & 8u32) >> 2u32) | ((v & 16u32) >> 4u32)
}

fn init_fixed_enc_tables(lit_code: &mut [u32], lit_len: &mut [u32], dec_lut: &mut [u32]) -> () {
  if lit_code.len < 288usize || lit_len.len < 288usize || dec_lut.len < 512usize { return }
  for i in 0usize..512usize { dec_lut[i] = 0u32 }
  for s in 0usize..288usize {
    let su: u32 = s as u32
    let mut rc: u32 = 0u32
    let mut bl: u32 = 8u32
    if su <= 143u32 { rc = bit_rev(48u32 + su, 8u32); bl = 8u32 }
    else if su <= 255u32 { rc = bit_rev(400u32 + (su - 144u32), 9u32); bl = 9u32 }
    else if su <= 279u32 { rc = bit_rev(su - 256u32, 7u32); bl = 7u32 }
    else { rc = bit_rev(192u32 + (su - 280u32), 8u32); bl = 8u32 }
    lit_code[s] = rc
    lit_len[s] = bl
    let step: usize = 1usize << (bl as usize)
    let entry: u32 = (su << 4u32) | bl
    let mut idx: usize = rc as usize
    while idx < 512usize {
      dec_lut[idx] = entry
      idx = idx + step
    }
  }
}

fn len_sym_idx(mlen: usize) -> usize {
  if mlen <= 10usize { return mlen - 3usize }
  if mlen <= 18usize { return 8usize + ((mlen - 11usize) >> 1usize) }
  if mlen <= 34usize { return 12usize + ((mlen - 19usize) >> 2usize) }
  if mlen <= 66usize { return 16usize + ((mlen - 35usize) >> 3usize) }
  if mlen <= 130usize { return 20usize + ((mlen - 67usize) >> 4usize) }
  if mlen <= 257usize { return 24usize + ((mlen - 131usize) >> 5usize) }
  28usize
}

fn len_base_of(li: usize) -> usize {
  if li < 8usize { return li + 3usize }
  let grp: usize = (li - 4usize) >> 2usize
  let sub: usize = li & 3usize
  3usize + (4usize << grp) + (sub << grp)
}

fn dst_sym_idx(dist: usize) -> usize {
  if dist <= 4usize { return dist - 1usize }
  let mut d: usize = dist - 1usize
  let mut bi: usize = 2usize
  while d >= 4usize { d = d >> 1usize; bi = bi + 1usize }
  (bi - 1usize) * 2usize + (d & 1usize)
}

fn dst_base_of(di: usize) -> usize {
  if di < 4usize { return di + 1usize }
  let grp: usize = (di - 2usize) >> 1usize
  let sub: usize = di & 1usize
  1usize + (2usize << grp) + (sub << grp)
}

fn deflate_emit_match_fast(
  out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32],
  lit_code: &[u32], lit_len: &[u32], mlen: usize, dist: usize
) -> () {
  let li: usize = len_sym_idx(mlen)
  let leb: u32 = if li < 8usize || li == 28usize { 0u32 } else { ((li - 4usize) >> 2usize) as u32 }
  let lb: usize = len_base_of(li)
  let lsym: usize = 257usize + li
  bw_put_lsb(out, pos, acc, nbits, lit_code[lsym], lit_len[lsym])
  if leb > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - lb) as u32, leb) }

  let di: usize = dst_sym_idx(dist)
  let deb: u32 = if di < 4usize { 0u32 } else { ((di - 2usize) >> 1usize) as u32 }
  let db: usize = dst_base_of(di)
  bw_put_lsb(out, pos, acc, nbits, bit_rev5(di as u32), 5u32)
  if deb > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - db) as u32, deb) }
}

fn zlib_compress_ex(
  src: &[u8], slen: usize,
  lit_code: &[u32], lit_len: &[u32],
  htab: &mut [i32], hbase: &mut [i32],
  out: &mut [u8], out_off: usize,
  out_len: &mut [usize]
) -> i32 {
  if slen > src.len || htab.len < LZ_HASH_SIZE || out_off + slen + 64usize > out.len || out_len.len == 0usize || lit_code.len < 288usize || lit_len.len < 288usize || hbase.len == 0usize {
    return ERR_CAPACITY
  }
  let mut base: i32 = hbase[0usize]
  if base < 0i32 || (base as usize) + slen + 4usize > 1073741824usize {
    for h in 0usize..LZ_HASH_SIZE { htab[h] = 0i32 }
    base = 0i32
  }
  let base_next: i32 = base + (slen as i32) + 1i32
  hbase[0usize] = base_next

  out[out_off] = 120u8
  out[out_off + 1usize] = 1u8
  let mut po: usize = out_off + 2usize
  let mut a: u64 = 3u64
  let mut nb: u32 = 3u32
  let mut pos_arr = [po]
  let mut acc_arr = [a]
  let mut nb_arr = [nb]
  let out_cap: usize = out.len
  let lim3: usize = if slen >= 3usize { slen - 3usize } else { 0usize }
  let have3: bool = slen >= 3usize

  let mut i: usize = 0usize
  while i < slen {
    let mut best_len: usize = 0usize
    let mut best_dist: usize = 0usize
    if have3 && i <= lim3 {
      let s0: u8 = src[i]
      let s1: u8 = src[i + 1usize]
      let s2: u8 = src[i + 2usize]
      let hv: usize = (wrapping_mul(((s0 as usize) << 8usize) ^ ((s1 as usize) << 4usize) ^ (s2 as usize), 2654435761usize) >> 20usize) & LZ_HASH_MASK
      let raw_p: i32 = htab[hv]
      htab[hv] = (i as i32) + base + 1i32
      if raw_p > base {
        let p: usize = (raw_p - base - 1i32) as usize
        let dist: usize = i - p
        if dist >= 1usize && dist <= 32768usize && src[p] == s0 && src[p + 1usize] == s1 && src[p + 2usize] == s2 {
          let mut max_m: usize = slen - i
          if max_m > 258usize { max_m = 258usize }
          let mut m: usize = 3usize
          while m < max_m && src[p + m] == src[i + m] { m = m + 1usize }
          best_len = m
          best_dist = dist
        }
      }
    }
    if best_len >= 3usize {
      let li: usize = len_sym_idx(best_len)
      let leb: u32 = if li < 8usize || li == 28usize { 0u32 } else { ((li - 4usize) >> 2usize) as u32 }
      let lb: usize = len_base_of(li)
      let lsym: usize = 257usize + li
      a = a | ((lit_code[lsym] as u64) << (nb as u64)); nb = nb + lit_len[lsym]
      if leb > 0u32 { a = a | (((best_len - lb) as u64) << (nb as u64)); nb = nb + leb }
      while nb >= 8u32 { if po < out_cap { out[po] = (a & 255u64) as u8 }; po = po + 1usize; a = a >> 8u64; nb = nb - 8u32 }

      let di: usize = dst_sym_idx(best_dist)
      let deb: u32 = if di < 4usize { 0u32 } else { ((di - 2usize) >> 1usize) as u32 }
      let db: usize = dst_base_of(di)
      a = a | ((bit_rev5(di as u32) as u64) << (nb as u64)); nb = nb + 5u32
      if deb > 0u32 { a = a | (((best_dist - db) as u64) << (nb as u64)); nb = nb + deb }
      while nb >= 8u32 { if po < out_cap { out[po] = (a & 255u64) as u8 }; po = po + 1usize; a = a >> 8u64; nb = nb - 8u32 }

      let mut k: usize = 1usize
      while k < best_len && i + k <= lim3 && have3 {
        let idx: usize = i + k
        let hv2: usize = (wrapping_mul(((src[idx] as usize) << 8usize) ^ ((src[idx + 1usize] as usize) << 4usize) ^ (src[idx + 2usize] as usize), 2654435761usize) >> 20usize) & LZ_HASH_MASK
        htab[hv2] = (idx as i32) + base + 1i32
        k = k + 1usize
      }
      i = i + best_len
    } else {
      let sym: usize = src[i] as usize
      a = a | ((lit_code[sym] as u64) << (nb as u64))
      nb = nb + lit_len[sym]
      while nb >= 8u32 {
        if po < out_cap { out[po] = (a & 255u64) as u8 }
        po = po + 1usize; a = a >> 8u64; nb = nb - 8u32
      }
      i = i + 1usize
    }
  }
  pos_arr[0usize] = po; acc_arr[0usize] = a; nb_arr[0usize] = nb
  bw_put_lsb(out, &mut pos_arr, &mut acc_arr, &mut nb_arr, lit_code[256usize], lit_len[256usize])
  if nb_arr[0usize] > 0u32 {
    if pos_arr[0usize] < out_cap { out[pos_arr[0usize]] = (acc_arr[0usize] & 255u64) as u8 }
    pos_arr[0usize] = pos_arr[0usize] + 1usize
  }
  let adl: u32 = adler32_bytes(src, 0usize, slen)
  let p_end: usize = pos_arr[0usize]
  if p_end + 4usize > out_cap { return ERR_CAPACITY }
  put_u32_be(out, p_end, adl)
  out_len[0usize] = (p_end + 4usize) - out_off
  PDF_OK
}

fn zlib_compress(
  src: &[u8], slen: usize,
  lit_code: &[u32], lit_len: &[u32],
  htab: &mut [i32],
  out: &mut [u8], out_off: usize,
  out_len: &mut [usize]
) -> i32 {
  let mut hb = [0i32]
  if htab.len >= LZ_HASH_SIZE {
    for h in 0usize..LZ_HASH_SIZE { htab[h] = 0i32 }
  }
  zlib_compress_ex(src, slen, lit_code, lit_len, htab, &mut hb, out, out_off, out_len)
}

fn zlib_compress_stored(src: &[u8], slen: usize, out: &mut [u8], out_len: &mut [usize]) -> i32 {
  if slen > 65535usize || slen + 11usize > out.len || out_len.len == 0usize { return ERR_CAPACITY }
  out[0usize] = 120u8; out[1usize] = 1u8; out[2usize] = 1u8
  let lo: u8 = (slen & 255usize) as u8
  let hi: u8 = ((slen >> 8usize) & 255usize) as u8
  out[3usize] = lo; out[4usize] = hi; out[5usize] = 255u8 ^ lo; out[6usize] = 255u8 ^ hi
  copy_bytes(out, 7usize, src, 0usize, slen)
  put_u32_be(out, 7usize + slen, adler32_bytes(src, 0usize, slen))
  out_len[0usize] = 11usize + slen
  PDF_OK
}

fn br_ensure(src: &[u8], end: usize, bpos: &mut [usize], bbuf: &mut [u64], bcnt: &mut [u32], need: u32) -> bool {
  while bcnt[0usize] < need {
    if bpos[0usize] >= end { return false }
    bbuf[0usize] = bbuf[0usize] | ((src[bpos[0usize]] as u64) << (bcnt[0usize] as u64))
    bpos[0usize] = bpos[0usize] + 1usize
    bcnt[0usize] = bcnt[0usize] + 8u32
  }
  true
}

fn br_take(src: &[u8], end: usize, bpos: &mut [usize], bbuf: &mut [u64], bcnt: &mut [u32], n: u32, ok: &mut [u8]) -> u32 {
  if n == 0u32 { return 0u32 }
  if !br_ensure(src, end, bpos, bbuf, bcnt, n) { ok[0usize] = 0u8; return 0u32 }
  let mask: u64 = (1u64 << (n as u64)) - 1u64
  let v: u32 = (bbuf[0usize] & mask) as u32
  bbuf[0usize] = bbuf[0usize] >> (n as u64)
  bcnt[0usize] = bcnt[0usize] - n
  v
}

fn huff_build(lengths: &[u32], n_syms: usize, counts: &mut [u32], syms: &mut [u32]) -> i32 {
  if counts.len < 16usize || syms.len < n_syms { return ERR_CORRUPT_FLATE }
  for i in 0usize..16usize { counts[i] = 0u32 }
  for s in 0usize..n_syms {
    let l: u32 = lengths[s]
    if l > 15u32 { return ERR_CORRUPT_FLATE }
    counts[l as usize] = counts[l as usize] + 1u32
  }
  let mut left: i32 = 1i32
  for b in 1usize..16usize {
    left = left * 2i32 - (counts[b] as i32)
    if left < 0i32 { return ERR_CORRUPT_FLATE }
  }
  let mut offs = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32]
  for b in 1usize..15usize { offs[b + 1usize] = offs[b] + counts[b] }
  for s in 0usize..n_syms {
    let l: usize = lengths[s] as usize
    if l != 0usize {
      let idx: usize = offs[l] as usize
      if idx >= syms.len { return ERR_CORRUPT_FLATE }
      syms[idx] = s as u32
      offs[l] = offs[l] + 1u32
    }
  }
  PDF_OK
}

fn huff_decode(
  src: &[u8], end: usize, bpos: &mut [usize], bbuf: &mut [u64], bcnt: &mut [u32],
  counts: &[u32], syms: &[u32], ok: &mut [u8]
) -> u32 {
  let mut code: i32 = 0i32
  let mut first: i32 = 0i32
  let mut index: i32 = 0i32
  for b in 1usize..16usize {
    let bit: u32 = br_take(src, end, bpos, bbuf, bcnt, 1u32, ok)
    if ok[0usize] == 0u8 { return 0u32 }
    code = (code << 1i32) | (bit as i32)
    let cnt: i32 = counts[b] as i32
    if code - cnt < first {
      let si: usize = (index + (code - first)) as usize
      if si >= syms.len { ok[0usize] = 0u8; return 0u32 }
      return syms[si]
    }
    index = index + cnt
    first = (first + cnt) << 1i32
  }
  ok[0usize] = 0u8
  0u32
}

fn zlib_inflate(src: &[u8], soff: usize, slen: usize, dec_lut: &[u32], dst: &mut [u8], out_len: &mut [usize]) -> i32 {
  if slen < 6usize || soff + slen > src.len || out_len.len == 0usize || dec_lut.len < 512usize { return ERR_CORRUPT_FLATE }
  let cmf: u32 = src[soff] as u32
  let flg: u32 = src[soff + 1usize] as u32
  if (cmf & 15u32) != 8u32 || (cmf >> 4u32) > 7u32 || ((cmf * 256u32 + flg) % 31u32) != 0u32 || (flg & 32u32) != 0u32 {
    return ERR_CORRUPT_FLATE
  }

  let data_end: usize = soff + slen - 4usize
  let expect_adler: u32 = get_u32_be(src, data_end)
  let mut bpos = [soff + 2usize]
  let mut bbuf = [0u64]
  let mut bcnt = [0u32]
  let mut ok = [1u8]
  let mut opos: usize = 0usize

  let mut bfinal: u32 = 0u32
  while bfinal == 0u32 {
    bfinal = br_take(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, 1u32, &mut ok)
    let btype: u32 = br_take(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, 2u32, &mut ok)
    if ok[0usize] == 0u8 || btype == 3u32 { return ERR_CORRUPT_FLATE }
    if btype == 0u32 {
      let drop_b: u32 = bcnt[0usize] & 7u32
      if drop_b > 0u32 { bbuf[0usize] = bbuf[0usize] >> (drop_b as u64); bcnt[0usize] = bcnt[0usize] - drop_b }
      let blen: u32 = br_take(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, 16u32, &mut ok)
      let nlen: u32 = br_take(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, 16u32, &mut ok)
      if ok[0usize] == 0u8 || ((blen ^ 65535u32) != nlen) { return ERR_CORRUPT_FLATE }
      let ncopy: usize = blen as usize
      if opos + ncopy > dst.len { return ERR_CORRUPT_FLATE }
      for _k in 0usize..ncopy {
        let bv: u32 = br_take(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, 8u32, &mut ok)
        if ok[0usize] == 0u8 { return ERR_CORRUPT_FLATE }
        dst[opos] = bv as u8; opos = opos + 1usize
      }
    } else if btype == 1u32 {
      // Fast 9-bit table-driven fixed-Huffman decode (zero region alloc, zero stack table rebuild)
      let mut bp: usize = bpos[0usize]
      let mut bb: u64 = bbuf[0usize]
      let mut bc: u32 = bcnt[0usize]
      let dst_cap: usize = dst.len
      let mut blk_done: bool = false
      while !blk_done {
        while bc < 15u32 && bp < data_end {
          bb = bb | ((src[bp] as u64) << (bc as u64))
          bp = bp + 1usize
          bc = bc + 8u32
        }
        let ent: u32 = dec_lut[(bb & 511u64) as usize]
        let bl: u32 = ent & 15u32
        if bl == 0u32 || bc < bl { return ERR_CORRUPT_FLATE }
        let sym: u32 = ent >> 4u32
        bb = bb >> (bl as u64)
        bc = bc - bl
        if sym < 256u32 {
          if opos >= dst_cap { return ERR_CORRUPT_FLATE }
          dst[opos] = sym as u8; opos = opos + 1usize
        } else if sym == 256u32 {
          blk_done = true
        } else if sym <= 285u32 {
          let li: usize = (sym - 257u32) as usize
          let eb: u32 = if li < 8usize || li == 28usize { 0u32 } else { ((li - 4usize) >> 2usize) as u32 }
          while bc < eb + 5u32 && bp < data_end {
            bb = bb | ((src[bp] as u64) << (bc as u64))
            bp = bp + 1usize
            bc = bc + 8u32
          }
          if bc < eb + 5u32 { return ERR_CORRUPT_FLATE }
          let ex_l: usize = if eb > 0u32 { (bb & ((1u64 << (eb as u64)) - 1u64)) as usize } else { 0usize }
          bb = bb >> (eb as u64); bc = bc - eb
          let mlen: usize = len_base_of(li) + ex_l
          let dsym: u32 = bit_rev5((bb & 31u64) as u32)
          bb = bb >> 5u64; bc = bc - 5u32
          if dsym >= 30u32 { return ERR_CORRUPT_FLATE }
          let di: usize = dsym as usize
          let deb: u32 = if di < 4usize { 0u32 } else { ((di - 2usize) >> 1usize) as u32 }
          while bc < deb && bp < data_end {
            bb = bb | ((src[bp] as u64) << (bc as u64))
            bp = bp + 1usize
            bc = bc + 8u32
          }
          if bc < deb { return ERR_CORRUPT_FLATE }
          let ex_d: usize = if deb > 0u32 { (bb & ((1u64 << (deb as u64)) - 1u64)) as usize } else { 0usize }
          bb = bb >> (deb as u64); bc = bc - deb
          let dist: usize = dst_base_of(di) + ex_d
          if dist == 0usize || dist > opos || opos + mlen > dst_cap { return ERR_CORRUPT_FLATE }
          for _m in 0usize..mlen { dst[opos] = dst[opos - dist]; opos = opos + 1usize }
        } else { return ERR_CORRUPT_FLATE }
      }
      bpos[0usize] = bp; bbuf[0usize] = bb; bcnt[0usize] = bc
    } else {
      // BTYPE == 2: Dynamic Huffman (supports Python zlib.compress & any RFC 1951 stream)
      let cl_order = [16usize,17usize,18usize,0usize,8usize,7usize,9usize,6usize,10usize,5usize,11usize,4usize,12usize,3usize,13usize,2usize,14usize,1usize,15usize]
      region ir {
        let mut ll_lens = alloc<u32>(320usize) in ir
        let mut ll_cnt = alloc<u32>(16usize) in ir
        let mut ll_sym = alloc<u32>(288usize) in ir
        let mut dt_cnt = alloc<u32>(16usize) in ir
        let mut dt_sym = alloc<u32>(32usize) in ir
        let mut cl_lens = alloc<u32>(19usize) in ir
        let mut cl_cnt = alloc<u32>(16usize) in ir
        let mut cl_sym = alloc<u32>(19usize) in ir
        let hlit: usize = (br_take(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, 5u32, &mut ok) as usize) + 257usize
        let hdist: usize = (br_take(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, 5u32, &mut ok) as usize) + 1usize
        let hclen: usize = (br_take(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, 4u32, &mut ok) as usize) + 4usize
        if ok[0usize] == 0u8 || hlit > 286usize || hdist > 30usize { return ERR_CORRUPT_FLATE }
        for i in 0usize..19usize { cl_lens[i] = 0u32 }
        for i in 0usize..hclen { cl_lens[cl_order[i]] = br_take(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, 3u32, &mut ok) }
        if ok[0usize] == 0u8 || huff_build(cl_lens, 19usize, cl_cnt, cl_sym) != PDF_OK { return ERR_CORRUPT_FLATE }
        let total: usize = hlit + hdist
        let mut idx: usize = 0usize
        while idx < total {
          let sym: u32 = huff_decode(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, cl_cnt, cl_sym, &mut ok)
          if ok[0usize] == 0u8 { return ERR_CORRUPT_FLATE }
          if sym < 16u32 { ll_lens[idx] = sym; idx = idx + 1usize }
          else if sym == 16u32 {
            if idx == 0usize { return ERR_CORRUPT_FLATE }
            let rep: usize = (br_take(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, 2u32, &mut ok) as usize) + 3usize
            if ok[0usize] == 0u8 || idx + rep > total { return ERR_CORRUPT_FLATE }
            let prev_l: u32 = ll_lens[idx - 1usize]
            for _r in 0usize..rep { ll_lens[idx] = prev_l; idx = idx + 1usize }
          } else if sym == 17u32 {
            let rep: usize = (br_take(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, 3u32, &mut ok) as usize) + 3usize
            if ok[0usize] == 0u8 || idx + rep > total { return ERR_CORRUPT_FLATE }
            for _r in 0usize..rep { ll_lens[idx] = 0u32; idx = idx + 1usize }
          } else if sym == 18u32 {
            let rep: usize = (br_take(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, 7u32, &mut ok) as usize) + 11usize
            if ok[0usize] == 0u8 || idx + rep > total { return ERR_CORRUPT_FLATE }
            for _r in 0usize..rep { ll_lens[idx] = 0u32; idx = idx + 1usize }
          } else { return ERR_CORRUPT_FLATE }
        }
        if huff_build(ll_lens, hlit, ll_cnt, ll_sym) != PDF_OK { return ERR_CORRUPT_FLATE }
        let mut dlens = alloc<u32>(32usize) in ir
        for i in 0usize..hdist { dlens[i] = ll_lens[hlit + i] }
        if huff_build(dlens, hdist, dt_cnt, dt_sym) != PDF_OK { return ERR_CORRUPT_FLATE }
        let mut blk_done: bool = false
        while !blk_done {
          let sym: u32 = huff_decode(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, ll_cnt, ll_sym, &mut ok)
          if ok[0usize] == 0u8 { return ERR_CORRUPT_FLATE }
          if sym < 256u32 {
            if opos >= dst.len { return ERR_CORRUPT_FLATE }
            dst[opos] = sym as u8; opos = opos + 1usize
          } else if sym == 256u32 {
            blk_done = true
          } else if sym <= 285u32 {
            let li: usize = (sym - 257u32) as usize
            let eb: u32 = if li < 8usize || li == 28usize { 0u32 } else { ((li - 4usize) >> 2usize) as u32 }
            let mlen: usize = len_base_of(li) + (br_take(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, eb, &mut ok) as usize)
            let dsym: u32 = huff_decode(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, dt_cnt, dt_sym, &mut ok)
            if ok[0usize] == 0u8 || dsym >= 30u32 { return ERR_CORRUPT_FLATE }
            let di: usize = dsym as usize
            let deb: u32 = if di < 4usize { 0u32 } else { ((di - 2usize) >> 1usize) as u32 }
            let dist: usize = dst_base_of(di) + (br_take(src, data_end, &mut bpos, &mut bbuf, &mut bcnt, deb, &mut ok) as usize)
            if ok[0usize] == 0u8 || dist == 0usize || dist > opos || opos + mlen > dst.len { return ERR_CORRUPT_FLATE }
            for _m in 0usize..mlen { dst[opos] = dst[opos - dist]; opos = opos + 1usize }
          } else { return ERR_CORRUPT_FLATE }
        }
      }
    }
  }
  if adler32_bytes(dst, 0usize, opos) != expect_adler { return ERR_CORRUPT_FLATE }
  out_len[0usize] = opos
  PDF_OK
}

// ============================================================================
// 4. Adobe Standard Type 1 Font Metrics (Helvetica & Courier, 1/1000 em)
// ============================================================================

fn helv_width_1000(ch: u8) -> u32 {
  if ch < 32u8 || ch > 126u8 { return 556u32 }
  let w = [
    278u32,278u32,355u32,556u32,556u32,889u32,667u32,191u32,333u32,333u32,389u32,584u32,278u32,333u32,278u32,278u32,
    556u32,556u32,556u32,556u32,556u32,556u32,556u32,556u32,556u32,556u32,278u32,278u32,584u32,584u32,584u32,556u32,
    1015u32,667u32,667u32,722u32,722u32,667u32,611u32,778u32,722u32,278u32,500u32,667u32,556u32,833u32,722u32,778u32,
    667u32,778u32,722u32,667u32,611u32,722u32,667u32,944u32,667u32,667u32,611u32,278u32,278u32,278u32,469u32,556u32,
    333u32,556u32,556u32,500u32,556u32,556u32,278u32,556u32,556u32,222u32,222u32,500u32,222u32,833u32,556u32,556u32,
    556u32,556u32,333u32,500u32,278u32,556u32,500u32,722u32,500u32,500u32,500u32,334u32,260u32,334u32,584u32
  ]
  w[(ch - 32u8) as usize]
}

fn measure_k_pt100(font: u8, lut: &[u8], loff: &[usize], llen: &[usize], k: usize, size_pt: u32) -> u32 {
  let o: usize = loff[k]
  let n: usize = llen[k]
  let mut sum: u64 = 0u64
  for i in 0usize..n {
    let cw: u32 = if font == FONT_COURIER { 600u32 } else { helv_width_1000(lut[o + i]) }
    sum = sum + (cw as u64)
  }
  ((sum * (size_pt as u64)) / 10u64) as u32
}

// ============================================================================
// 5. PDF 1.7 Vector Graphics, Table & Chart Content Stream Builder (Pure Byte)
// ============================================================================

fn cs_pt100(dst: &mut [u8], pos: usize, val: u32) -> usize {
  let mut p: usize = pos + fmt_u64_dec(dst, pos, (val / 100u32) as u64)
  let frac: u32 = val % 100u32
  if frac != 0u32 && p + 3usize <= dst.len {
    dst[p] = 46u8
    dst[p + 1usize] = (48u32 + (frac / 10u32)) as u8
    p = p + 2usize
    let f1: u32 = frac % 10u32
    if f1 != 0u32 { dst[p] = (48u32 + f1) as u8; p = p + 1usize }
  }
  p
}

fn cs_pct(dst: &mut [u8], pos: usize, pct: u32) -> usize {
  if pos + 4usize > dst.len { return pos }
  if pct == 0u32 { dst[pos] = 48u8; return pos + 1usize }
  if pct >= 100u32 { dst[pos] = 49u8; return pos + 1usize }
  dst[pos] = 48u8; dst[pos + 1usize] = 46u8; dst[pos + 2usize] = (48u32 + (pct / 10u32)) as u8
  let rem: u32 = pct % 10u32
  if rem != 0u32 { dst[pos + 3usize] = (48u32 + rem) as u8; return pos + 4usize }
  pos + 3usize
}

fn cs_rgb(dst: &mut [u8], pos: usize, r: u32, g: u32, b: u32, stroke: bool) -> usize {
  if pos + 24usize > dst.len { return pos }
  let mut p: usize = cs_pct(dst, pos, (r * 100u32 + 127u32) / 255u32); dst[p] = 32u8; p = p + 1usize
  p = cs_pct(dst, p, (g * 100u32 + 127u32) / 255u32); dst[p] = 32u8; p = p + 1usize
  p = cs_pct(dst, p, (b * 100u32 + 127u32) / 255u32); dst[p] = 32u8; p = p + 1usize
  if stroke { dst[p] = 82u8; dst[p + 1usize] = 71u8 } else { dst[p] = 114u8; dst[p + 1usize] = 103u8 }
  dst[p + 2usize] = 10u8
  p + 3usize
}

fn cs_lw(dst: &mut [u8], pos: usize, w100: u32) -> usize {
  if pos + 16usize > dst.len { return pos }
  let p: usize = cs_pt100(dst, pos, w100)
  dst[p] = 32u8; dst[p + 1usize] = 119u8; dst[p + 2usize] = 10u8
  p + 3usize
}

fn cs_rect_op(dst: &mut [u8], pos: usize, x: u32, y: u32, w: u32, h: u32, op_ch: u8) -> usize {
  if pos + 48usize > dst.len { return pos }
  let mut p: usize = cs_pt100(dst, pos, x); dst[p] = 32u8; p = p + 1usize
  p = cs_pt100(dst, p, y); dst[p] = 32u8; p = p + 1usize
  p = cs_pt100(dst, p, w); dst[p] = 32u8; p = p + 1usize
  p = cs_pt100(dst, p, h)
  dst[p] = 32u8; dst[p + 1usize] = 114u8; dst[p + 2usize] = 101u8; dst[p + 3usize] = 32u8
  dst[p + 4usize] = op_ch; dst[p + 5usize] = 10u8
  p + 6usize
}

fn cs_line(dst: &mut [u8], pos: usize, x0: u32, y0: u32, x1: u32, y1: u32) -> usize {
  if pos + 48usize > dst.len { return pos }
  let mut p: usize = cs_pt100(dst, pos, x0); dst[p] = 32u8; p = p + 1usize
  p = cs_pt100(dst, p, y0); dst[p] = 32u8; dst[p + 1usize] = 109u8; dst[p + 2usize] = 32u8; p = p + 3usize
  p = cs_pt100(dst, p, x1); dst[p] = 32u8; p = p + 1usize
  p = cs_pt100(dst, p, y1); dst[p] = 32u8; dst[p + 1usize] = 108u8; dst[p + 2usize] = 32u8
  dst[p + 3usize] = 83u8; dst[p + 4usize] = 10u8
  p + 5usize
}

fn cs_curve(dst: &mut [u8], pos: usize, x1: u32, y1: u32, x2: u32, y2: u32, x3: u32, y3: u32) -> usize {
  if pos + 64usize > dst.len { return pos }
  let mut p: usize = cs_pt100(dst, pos, x1); dst[p] = 32u8; p = p + 1usize
  p = cs_pt100(dst, p, y1); dst[p] = 32u8; p = p + 1usize
  p = cs_pt100(dst, p, x2); dst[p] = 32u8; p = p + 1usize
  p = cs_pt100(dst, p, y2); dst[p] = 32u8; p = p + 1usize
  p = cs_pt100(dst, p, x3); dst[p] = 32u8; p = p + 1usize
  p = cs_pt100(dst, p, y3); dst[p] = 32u8; dst[p + 1usize] = 99u8; dst[p + 2usize] = 10u8
  p + 3usize
}

fn cs_moveto(dst: &mut [u8], pos: usize, x: u32, y: u32, op_ch: u8) -> usize {
  if pos + 24usize > dst.len { return pos }
  let mut p: usize = cs_pt100(dst, pos, x); dst[p] = 32u8; p = p + 1usize
  p = cs_pt100(dst, p, y); dst[p] = 32u8; dst[p + 1usize] = op_ch; dst[p + 2usize] = 10u8
  p + 3usize
}

fn cs_rounded_rect(dst: &mut [u8], pos: usize, x: u32, y: u32, w: u32, h: u32, r: u32, op_ch: u8) -> usize {
  let k: u32 = (r * 5523u32) / 10000u32
  let x1: u32 = x + w
  let y1: u32 = y + h
  let mut p: usize = cs_moveto(dst, pos, x + r, y, 109u8)
  p = cs_moveto(dst, p, x1 - r, y, 108u8)
  p = cs_curve(dst, p, x1 - r + k, y, x1, y + r - k, x1, y + r)
  p = cs_moveto(dst, p, x1, y1 - r, 108u8)
  p = cs_curve(dst, p, x1, y1 - r + k, x1 - r + k, y1, x1 - r, y1)
  p = cs_moveto(dst, p, x + r, y1, 108u8)
  p = cs_curve(dst, p, x + r - k, y1, x, y1 - r + k, x, y1 - r)
  p = cs_moveto(dst, p, x, y + r, 108u8)
  p = cs_curve(dst, p, x, y + r - k, x + r - k, y, x + r, y)
  if p + 4usize <= dst.len { dst[p] = 104u8; dst[p + 1usize] = 32u8; dst[p + 2usize] = op_ch; dst[p + 3usize] = 10u8; p = p + 4usize }
  p
}

fn cs_text_hdr(dst: &mut [u8], pos: usize, font: u8, size_pt: u32, x: u32, y: u32) -> usize {
  if pos + 48usize > dst.len { return pos }
  dst[pos] = 66u8; dst[pos + 1usize] = 84u8; dst[pos + 2usize] = 32u8
  dst[pos + 3usize] = 47u8; dst[pos + 4usize] = 70u8; dst[pos + 5usize] = 48u8 + font; dst[pos + 6usize] = 32u8
  let mut p: usize = pos + 7usize
  p = p + fmt_u64_dec(dst, p, size_pt as u64)
  dst[p] = 32u8; dst[p + 1usize] = 84u8; dst[p + 2usize] = 102u8; dst[p + 3usize] = 32u8; p = p + 4usize
  p = cs_pt100(dst, p, x); dst[p] = 32u8; p = p + 1usize
  p = cs_pt100(dst, p, y)
  dst[p] = 32u8; dst[p + 1usize] = 84u8; dst[p + 2usize] = 100u8; dst[p + 3usize] = 32u8; dst[p + 4usize] = 40u8
  p + 5usize
}

fn cs_text_end(dst: &mut [u8], pos: usize) -> usize {
  if pos + 8usize > dst.len { return pos }
  dst[pos] = 41u8; dst[pos + 1usize] = 32u8; dst[pos + 2usize] = 84u8; dst[pos + 3usize] = 106u8
  dst[pos + 4usize] = 32u8; dst[pos + 5usize] = 69u8; dst[pos + 6usize] = 84u8; dst[pos + 7usize] = 10u8
  pos + 8usize
}

fn cs_text_k(dst: &mut [u8], pos: usize, font: u8, size_pt: u32, x: u32, y: u32, lut: &[u8], loff: &[usize], llen: &[usize], k: usize) -> usize {
  let mut p: usize = cs_text_hdr(dst, pos, font, size_pt, x, y)
  let o: usize = loff[k]
  let n: usize = llen[k]
  if p + n * 2usize + 8usize > dst.len || o + n > lut.len { return pos }
  for i in 0usize..n {
    let c: u8 = lut[o + i]
    if c == 40u8 || c == 41u8 || c == 92u8 { dst[p] = 92u8; p = p + 1usize }
    dst[p] = c; p = p + 1usize
  }
  cs_text_end(dst, p)
}

fn cs_text_u64_k(dst: &mut [u8], pos: usize, font: u8, size_pt: u32, x: u32, y: u32, lut: &[u8], loff: &[usize], llen: &[usize], k_pre: usize, val: u64, k_suf: usize) -> usize {
  let mut p: usize = cs_text_hdr(dst, pos, font, size_pt, x, y)
  p = append_k(dst, p, lut, loff, llen, k_pre)
  p = p + fmt_u64_dec(dst, p, val)
  p = append_k(dst, p, lut, loff, llen, k_suf)
  cs_text_end(dst, p)
}

fn compute_auto_col_widths(total_w: u32, w0: u32, w1: u32, w2: u32, w3: u32, out_cw: &mut [u32]) -> () {
  if out_cw.len < 4usize { return }
  let pad: u32 = 1600u32
  let r0: u32 = w0 + pad; let r1: u32 = w1 + pad; let r2: u32 = w2 + pad; let r3: u32 = w3 + pad
  let sum: u32 = r0 + r1 + r2 + r3
  if sum == 0u32 { for i in 0usize..4usize { out_cw[i] = total_w / 4u32 }; return }
  out_cw[0usize] = ((r0 as u64 * (total_w as u64)) / (sum as u64)) as u32
  out_cw[1usize] = ((r1 as u64 * (total_w as u64)) / (sum as u64)) as u32
  out_cw[2usize] = ((r2 as u64 * (total_w as u64)) / (sum as u64)) as u32
  out_cw[3usize] = total_w - out_cw[0usize] - out_cw[1usize] - out_cw[2usize]
}

fn build_page_content(page_idx: usize, doc_seed: u64, lut: &[u8], loff: &[usize], llen: &[usize], dst: &mut [u8]) -> usize {
  let mut cw = [0u32, 0u32, 0u32, 0u32]
  let m0: u32 = measure_k_pt100(FONT_HELV_BOLD, lut, loff, llen, K_TBL_H0, 9u32)
  let m1: u32 = measure_k_pt100(FONT_COURIER, lut, loff, llen, K_TBL_C1, 9u32)
  let m2: u32 = measure_k_pt100(FONT_COURIER, lut, loff, llen, K_TBL_H2, 9u32)
  let m3: u32 = measure_k_pt100(FONT_HELV_BOLD, lut, loff, llen, K_VERIFIED, 9u32)
  compute_auto_col_widths(52800u32, m0, m1, m2, m3, &mut cw)
  build_page_content_ex(page_idx, doc_seed, lut, loff, llen, &cw[0usize..4usize], dst)
}

fn build_page_content_ex(page_idx: usize, doc_seed: u64, lut: &[u8], loff: &[usize], llen: &[usize], cw: &[u32], dst: &mut [u8]) -> usize {
  let mut p: usize = 0usize
  let seed_mod: u32 = ((doc_seed * 17u64 + (page_idx as u64) * 31u64) % 40u64) as u32
  p = cs_rgb(dst, p, 7u32, 9u32, 19u32, false)
  p = cs_rect_op(dst, p, 0u32, 71200u32, 61200u32, 8000u32, 102u8)
  p = cs_rgb(dst, p, 56u32, 189u32, 248u32, false)
  p = cs_rect_op(dst, p, 0u32, 71000u32, 61200u32, 200u32, 102u8)

  p = cs_rgb(dst, p, 240u32, 246u32, 255u32, false)
  if (page_idx & 1usize) == 0usize {
    p = cs_text_k(dst, p, FONT_HELV_BOLD, 18u32, 4200u32, 75600u32, lut, loff, llen, K_TITLE_P1)
  } else {
    p = cs_text_k(dst, p, FONT_HELV_BOLD, 18u32, 4200u32, 75600u32, lut, loff, llen, K_TITLE_P2)
  }
  p = cs_rgb(dst, p, 56u32, 189u32, 248u32, false)
  p = cs_text_u64_k(dst, p, FONT_COURIER, 9u32, 4200u32, 73200u32, lut, loff, llen, K_DOC_PRE, doc_seed, K_DOC_SUF)
  p = cs_text_u64_k(dst, p, FONT_COURIER, 9u32, 51000u32, 75600u32, lut, loff, llen, K_PAGE_PRE, (page_idx + 1usize) as u64, K_EMPTY)

  if (page_idx & 1usize) == 0usize {
    let card_x = [4200u32, 22400u32, 40600u32]
    let card_r = [37u32, 124u32, 34u32]
    let card_g = [99u32, 58u32, 211u32]
    let card_b = [235u32, 237u32, 238u32]
    for c in 0usize..3usize {
      p = cs_rgb(dst, p, 244u32, 247u32, 252u32, false)
      p = cs_rgb(dst, p, card_r[c], card_g[c], card_b[c], true)
      p = cs_lw(dst, p, 120u32)
      p = cs_rounded_rect(dst, p, card_x[c], 61500u32, 16400u32, 6800u32, 800u32, 66u8)
      p = cs_rgb(dst, p, card_r[c], card_g[c], card_b[c], false)
      p = cs_rect_op(dst, p, card_x[c] + 800u32, 67500u32, 14800u32, 280u32, 102u8)
    }
    p = cs_rgb(dst, p, 71u32, 85u32, 105u32, false)
    p = cs_text_k(dst, p, FONT_HELV_BOLD, 8u32, 5400u32, 65700u32, lut, loff, llen, K_KPI_0)
    p = cs_text_k(dst, p, FONT_HELV_BOLD, 8u32, 23600u32, 65700u32, lut, loff, llen, K_KPI_1)
    p = cs_text_k(dst, p, FONT_HELV_BOLD, 8u32, 41800u32, 65700u32, lut, loff, llen, K_KPI_2)
    p = cs_rgb(dst, p, 15u32, 23u32, 42u32, false)
    p = cs_text_u64_k(dst, p, FONT_HELV_BOLD, 15u32, 5400u32, 63000u32, lut, loff, llen, K_EMPTY, (14200u32 + seed_mod * 15u32) as u64, K_KPI_V0)
    p = cs_text_k(dst, p, FONT_HELV_BOLD, 15u32, 23600u32, 63000u32, lut, loff, llen, K_KPI_V1)
    p = cs_text_k(dst, p, FONT_HELV_BOLD, 15u32, 41800u32, 63000u32, lut, loff, llen, K_KPI_V2)

    let tx0: u32 = 4200u32
    let ty_top: u32 = 57000u32
    let row_h: u32 = 2400u32
    p = cs_rgb(dst, p, 37u32, 99u32, 235u32, false)
    p = cs_rounded_rect(dst, p, tx0, ty_top, 52800u32, row_h, 400u32, 102u8)
    p = cs_rgb(dst, p, 255u32, 255u32, 255u32, false)
    p = cs_text_k(dst, p, FONT_HELV_BOLD, 9u32, tx0 + 600u32, ty_top + 800u32, lut, loff, llen, K_TBL_H0)
    p = cs_text_k(dst, p, FONT_HELV_BOLD, 9u32, tx0 + cw[0usize] + 600u32, ty_top + 800u32, lut, loff, llen, K_TBL_H1)
    p = cs_text_k(dst, p, FONT_HELV_BOLD, 9u32, tx0 + cw[0usize] + cw[1usize] + 600u32, ty_top + 800u32, lut, loff, llen, K_TBL_H2)
    p = cs_text_k(dst, p, FONT_HELV_BOLD, 9u32, tx0 + cw[0usize] + cw[1usize] + cw[2usize] + 600u32, ty_top + 800u32, lut, loff, llen, K_TBL_H3)

    let r_mod = [K_TBL_M0, K_TBL_M1, K_TBL_M2, K_TBL_M3, K_TBL_M4]
    let r_cod = [K_TBL_C0, K_TBL_C1, K_TBL_C2, K_TBL_C3, K_TBL_C4]
    let r_val = [1024u64, 2840u64, 3410u64, 860u64, 512u64]
    for r in 0usize..5usize {
      let ry: u32 = ty_top - ((r + 1usize) as u32) * row_h
      if (r & 1usize) == 0usize { p = cs_rgb(dst, p, 248u32, 250u32, 252u32, false) }
      else { p = cs_rgb(dst, p, 238u32, 242u32, 255u32, false) }
      p = cs_rect_op(dst, p, tx0, ry, 52800u32, row_h, 102u8)
      p = cs_rgb(dst, p, 203u32, 213u32, 225u32, true)
      p = cs_lw(dst, p, 50u32)
      p = cs_line(dst, p, tx0, ry, tx0 + 52800u32, ry)
      p = cs_rgb(dst, p, 15u32, 23u32, 42u32, false)
      p = cs_text_k(dst, p, FONT_HELV, 9u32, tx0 + 600u32, ry + 800u32, lut, loff, llen, r_mod[r])
      p = cs_text_k(dst, p, FONT_COURIER, 8u32, tx0 + cw[0usize] + 600u32, ry + 800u32, lut, loff, llen, r_cod[r])
      p = cs_text_u64_k(dst, p, FONT_COURIER, 8u32, tx0 + cw[0usize] + cw[1usize] + 600u32, ry + 800u32, lut, loff, llen, K_EMPTY, r_val[r] + (seed_mod as u64), K_SP_B)
      p = cs_rgb(dst, p, 37u32, 99u32, 235u32, false)
      p = cs_text_k(dst, p, FONT_HELV_BOLD, 8u32, tx0 + cw[0usize] + cw[1usize] + cw[2usize] + 600u32, ry + 800u32, lut, loff, llen, K_VERIFIED)
    }

    p = cs_rgb(dst, p, 15u32, 23u32, 42u32, false)
    p = cs_text_k(dst, p, FONT_HELV_BOLD, 11u32, 4200u32, 39500u32, lut, loff, llen, K_BAR_TITLE)
    let bx0: u32 = 7200u32
    let by0: u32 = 16000u32
    let bw_tot: u32 = 48000u32
    let bh_tot: u32 = 20000u32
    p = cs_rgb(dst, p, 226u32, 232u32, 240u32, true)
    p = cs_lw(dst, p, 60u32)
    for g in 0usize..5usize {
      let gy: u32 = by0 + (g as u32) * 5000u32
      p = cs_line(dst, p, bx0, gy, bx0 + bw_tot, gy)
      p = cs_rgb(dst, p, 100u32, 116u32, 139u32, false)
      p = cs_text_u64_k(dst, p, FONT_COURIER, 8u32, 4200u32, gy - 200u32, lut, loff, llen, K_EMPTY, (g as u64) * 25u64, K_PCT)
    }
    let bar_h = [11200u32 + seed_mod * 60u32, 14800u32 + seed_mod * 40u32, 17600u32 + seed_mod * 30u32, 13200u32 + seed_mod * 50u32, 18400u32 + seed_mod * 20u32, 16200u32 + seed_mod * 35u32]
    let bar_lbl = [K_BAR_L0, K_BAR_L1, K_BAR_L2, K_BAR_L3, K_BAR_L4, K_BAR_L5]
    let br_c = [37u32, 56u32, 124u32, 168u32, 34u32, 37u32]
    let bg_c = [99u32, 189u32, 58u32, 85u32, 211u32, 99u32]
    let bb_c = [235u32, 248u32, 237u32, 247u32, 238u32, 235u32]
    for b in 0usize..6usize {
      let x_b: u32 = bx0 + 2000u32 + (b as u32) * 7600u32
      let h_b: u32 = if bar_h[b] > bh_tot { bh_tot } else { bar_h[b] }
      p = cs_rgb(dst, p, br_c[b], bg_c[b], bb_c[b], false)
      p = cs_rounded_rect(dst, p, x_b, by0, 4800u32, h_b, 400u32, 102u8)
      p = cs_rgb(dst, p, 30u32, 41u32, 59u32, false)
      p = cs_text_k(dst, p, FONT_COURIER, 8u32, x_b + 400u32, by0 - 1400u32, lut, loff, llen, bar_lbl[b])
    }
  } else {
    p = cs_rgb(dst, p, 15u32, 23u32, 42u32, false)
    p = cs_text_k(dst, p, FONT_HELV_BOLD, 12u32, 4200u32, 66500u32, lut, loff, llen, K_P2_CURVE)
    let cx0: u32 = 7200u32
    let cy0: u32 = 42000u32
    p = cs_rgb(dst, p, 226u32, 232u32, 240u32, true)
    p = cs_lw(dst, p, 60u32)
    for g in 0usize..5usize { p = cs_line(dst, p, cx0, cy0 + (g as u32) * 5000u32, cx0 + 48000u32, cy0 + (g as u32) * 5000u32) }
    let px = [8200u32, 17400u32, 26600u32, 35800u32, 45000u32, 54200u32]
    let py = [45000u32, 49500u32 + seed_mod * 40u32, 53800u32 + seed_mod * 30u32, 52000u32 + seed_mod * 50u32, 57800u32 + seed_mod * 20u32, 60800u32 + seed_mod * 15u32]
    p = cs_rgb(dst, p, 124u32, 58u32, 237u32, true)
    p = cs_lw(dst, p, 220u32)
    p = cs_moveto(dst, p, px[0usize], py[0usize], 109u8)
    for s in 0usize..5usize {
      let mid_x: u32 = (px[s] + px[s + 1usize]) / 2u32
      p = cs_curve(dst, p, mid_x, py[s], mid_x, py[s + 1usize], px[s + 1usize], py[s + 1usize])
    }
    p = append_byte(dst, p, 83u8); p = append_byte(dst, p, 10u8)
    for s in 0usize..6usize {
      p = cs_rgb(dst, p, 34u32, 211u32, 238u32, false)
      p = cs_rounded_rect(dst, p, px[s] - 350u32, py[s] - 350u32, 700u32, 700u32, 300u32, 102u8)
    }
    p = cs_rgb(dst, p, 244u32, 247u32, 252u32, false)
    p = cs_rgb(dst, p, 37u32, 99u32, 235u32, true)
    p = cs_lw(dst, p, 100u32)
    p = cs_rounded_rect(dst, p, 4200u32, 16000u32, 52800u32, 20000u32, 800u32, 66u8)
    p = cs_rgb(dst, p, 15u32, 23u32, 42u32, false)
    p = cs_text_k(dst, p, FONT_HELV_BOLD, 11u32, 6000u32, 33000u32, lut, loff, llen, K_P2_SPEC_H)
    p = cs_text_k(dst, p, FONT_COURIER, 9u32, 6000u32, 29500u32, lut, loff, llen, K_P2_SPEC_0)
    p = cs_text_k(dst, p, FONT_COURIER, 9u32, 6000u32, 26500u32, lut, loff, llen, K_P2_SPEC_1)
    p = cs_text_k(dst, p, FONT_COURIER, 9u32, 6000u32, 23500u32, lut, loff, llen, K_P2_SPEC_2)
    p = cs_text_k(dst, p, FONT_COURIER, 9u32, 6000u32, 20500u32, lut, loff, llen, K_P2_SPEC_3)
  }

  p = cs_rgb(dst, p, 148u32, 163u32, 184u32, false)
  p = cs_text_k(dst, p, FONT_COURIER, 8u32, 4200u32, 4000u32, lut, loff, llen, K_FOOTER)
  p
}

// ============================================================================
// 6. PDF 1.7 Document Serializer & Incremental Update Appender
// ============================================================================

fn generate_pdf_doc(
  pages: usize, doc_seed: u64, with_incr: bool,
  lut: &[u8], loff: &[usize], llen: &[usize],
  lit_code: &[u32], lit_len: &[u32],
  htab: &mut [i32], raw_cs: &mut [u8], cmp_cs: &mut [u8],
  offs: &mut [usize],
  out: &mut [u8], stats: &mut [usize]
) -> i32 {
  let mut hb = [0i32]
  if htab.len >= LZ_HASH_SIZE {
    for h in 0usize..LZ_HASH_SIZE { htab[h] = 0i32 }
  }
  let mut cw = [0u32, 0u32, 0u32, 0u32]
  let m0: u32 = measure_k_pt100(FONT_HELV_BOLD, lut, loff, llen, K_TBL_H0, 9u32)
  let m1: u32 = measure_k_pt100(FONT_COURIER, lut, loff, llen, K_TBL_C1, 9u32)
  let m2: u32 = measure_k_pt100(FONT_COURIER, lut, loff, llen, K_TBL_H2, 9u32)
  let m3: u32 = measure_k_pt100(FONT_HELV_BOLD, lut, loff, llen, K_VERIFIED, 9u32)
  compute_auto_col_widths(52800u32, m0, m1, m2, m3, &mut cw)
  generate_pdf_doc_ex(pages, doc_seed, with_incr, lut, loff, llen, lit_code, lit_len, &cw[0usize..4usize], htab, &mut hb, raw_cs, cmp_cs, offs, out, stats)
}

fn generate_pdf_doc_ex(
  pages: usize, doc_seed: u64, with_incr: bool,
  lut: &[u8], loff: &[usize], llen: &[usize],
  lit_code: &[u32], lit_len: &[u32], cw: &[u32],
  htab: &mut [i32], hbase: &mut [i32], raw_cs: &mut [u8], cmp_cs: &mut [u8],
  offs: &mut [usize],
  out: &mut [u8], stats: &mut [usize]
) -> i32 {
  if pages == 0usize || pages > 64usize || out.len < 4096usize || stats.len < 6usize || offs.len < MAX_OBJS { return ERR_CAPACITY }
  let total_objs: usize = 6usize + pages * 2usize
  if total_objs + 4usize >= MAX_OBJS { return ERR_CAPACITY }
  for i in 0usize..(total_objs + 2usize) { offs[i] = 0usize }
  let mut p: usize = 0usize

    p = append_k(out, p, lut, loff, llen, K_PDF_HDR)
    p = append_byte(out, p, 226u8); p = append_byte(out, p, 227u8); p = append_byte(out, p, 207u8); p = append_byte(out, p, 211u8); p = append_byte(out, p, 10u8)

    offs[1usize] = p
    p = append_k(out, p, lut, loff, llen, K_OBJ1)

    offs[2usize] = p
    p = append_k(out, p, lut, loff, llen, K_OBJ2_A)
    for pg in 0usize..pages {
      if pg > 0usize { p = append_byte(out, p, 32u8) }
      p = p + fmt_u64_dec(out, p, (7usize + pg * 2usize) as u64)
      p = append_k(out, p, lut, loff, llen, K_ZERO_R)
    }
    p = append_k(out, p, lut, loff, llen, K_OBJ2_B)
    p = p + fmt_u64_dec(out, p, pages as u64)
    p = append_k(out, p, lut, loff, llen, K_OBJ2_C)

    offs[3usize] = p
    p = append_k(out, p, lut, loff, llen, K_OBJ3)
    offs[4usize] = p
    p = append_k(out, p, lut, loff, llen, K_OBJ4)
    offs[5usize] = p
    p = append_k(out, p, lut, loff, llen, K_OBJ5)

    offs[6usize] = p
    p = append_k(out, p, lut, loff, llen, K_OBJ6_A)
    p = p + fmt_u64_dec(out, p, doc_seed)
    p = append_k(out, p, lut, loff, llen, K_OBJ6_R1)

    let mut raw_tot: usize = 0usize
    let mut cmp_tot: usize = 0usize
    let mut clen_arr = [0usize]

    for pg in 0usize..pages {
      let page_id: usize = 7usize + pg * 2usize
      let strm_id: usize = page_id + 1usize

      offs[page_id] = p
      p = p + fmt_u64_dec(out, p, page_id as u64)
      p = append_k(out, p, lut, loff, llen, K_PAGE_A)
      p = p + fmt_u64_dec(out, p, strm_id as u64)
      p = append_k(out, p, lut, loff, llen, K_PAGE_B)

      let raw_n: usize = build_page_content_ex(pg, doc_seed, lut, loff, llen, cw, raw_cs)
      let zrc: i32 = zlib_compress_ex(raw_cs, raw_n, lit_code, lit_len, htab, hbase, cmp_cs, 0usize, &mut clen_arr)
      if zrc != PDF_OK { return zrc }
      let cmp_n: usize = clen_arr[0usize]
      raw_tot = raw_tot + raw_n
      cmp_tot = cmp_tot + cmp_n

      offs[strm_id] = p
      p = p + fmt_u64_dec(out, p, strm_id as u64)
      p = append_k(out, p, lut, loff, llen, K_STRM_A)
      p = p + fmt_u64_dec(out, p, cmp_n as u64)
      p = append_k(out, p, lut, loff, llen, K_STRM_B)
      if p + cmp_n + 256usize > out.len { return ERR_CAPACITY }
      copy_bytes(out, p, cmp_cs, 0usize, cmp_n)
      p = p + cmp_n
      p = append_k(out, p, lut, loff, llen, K_STRM_C)
    }

    let xref1_off: usize = p
    let size1: usize = total_objs + 1usize
    p = append_k(out, p, lut, loff, llen, K_XREF_HDR)
    p = p + fmt_u64_dec(out, p, size1 as u64)
    p = append_k(out, p, lut, loff, llen, K_XREF_FREE0)
    for id in 1usize..size1 {
      p = p + fmt_u64_pad(out, p, offs[id] as u64, 10usize)
      p = append_k(out, p, lut, loff, llen, K_XREF_N)
    }
    p = append_k(out, p, lut, loff, llen, K_TRL_A)
    p = p + fmt_u64_dec(out, p, size1 as u64)
    p = append_k(out, p, lut, loff, llen, K_TRL_B)
    p = p + fmt_u64_dec(out, p, xref1_off as u64)
    p = append_k(out, p, lut, loff, llen, K_TRL_EOF)

    let mut rev_cnt: usize = 1usize
    let mut final_xref: usize = xref1_off
    let mut final_objs: usize = total_objs

    if with_incr {
      let rev2_info_off: usize = p
      p = append_k(out, p, lut, loff, llen, K_OBJ6_A)
      p = p + fmt_u64_dec(out, p, doc_seed)
      p = append_k(out, p, lut, loff, llen, K_OBJ6_R2)

      let audit_id: usize = total_objs + 1usize
      let audit_off: usize = p
      p = p + fmt_u64_dec(out, p, audit_id as u64)
      p = append_k(out, p, lut, loff, llen, K_AUDIT_A)
      p = p + fmt_u64_dec(out, p, doc_seed)
      p = append_k(out, p, lut, loff, llen, K_AUDIT_B)

      let xref2_off: usize = p
      let size2: usize = audit_id + 1usize
      p = append_k(out, p, lut, loff, llen, K_XREF_R2A)
      p = p + fmt_u64_pad(out, p, rev2_info_off as u64, 10usize)
      p = append_k(out, p, lut, loff, llen, K_XREF_N)
      p = p + fmt_u64_dec(out, p, audit_id as u64)
      p = append_k(out, p, lut, loff, llen, K_XREF_R2B)
      p = p + fmt_u64_pad(out, p, audit_off as u64, 10usize)
      p = append_k(out, p, lut, loff, llen, K_XREF_N)
      p = append_k(out, p, lut, loff, llen, K_TRL_A)
      p = p + fmt_u64_dec(out, p, size2 as u64)
      p = append_k(out, p, lut, loff, llen, K_TRL_PREV)
      p = p + fmt_u64_dec(out, p, xref1_off as u64)
      p = append_k(out, p, lut, loff, llen, K_TRL_SX)
      p = p + fmt_u64_dec(out, p, xref2_off as u64)
      p = append_k(out, p, lut, loff, llen, K_TRL_EOF)

      rev_cnt = 2usize
      final_xref = xref2_off
      final_objs = audit_id
    }

    stats[0usize] = final_objs
    stats[1usize] = raw_tot
    stats[2usize] = cmp_tot
    stats[3usize] = xref1_off
    stats[4usize] = rev_cnt
    stats[5usize] = final_xref
    p as i32
}

// ============================================================================
// 7. Strict PDF 1.7 Parser, XREF / Prev Chain Validator & FlateDecode Auditor
// ============================================================================

fn skip_ws(buf: &[u8], len: usize, pos: usize) -> usize {
  let mut p: usize = pos
  while p < len && (buf[p] == 32u8 || buf[p] == 9u8 || buf[p] == 10u8 || buf[p] == 13u8) { p = p + 1usize }
  p
}

fn parse_uint_at(buf: &[u8], end: usize, pos: usize, out_val: &mut [u64], out_next: &mut [usize]) -> bool {
  let p0: usize = skip_ws(buf, end, pos)
  if p0 >= end || buf[p0] < 48u8 || buf[p0] > 57u8 { return false }
  let mut p: usize = p0
  let mut acc: u64 = 0u64
  while p < end && buf[p] >= 48u8 && buf[p] <= 57u8 {
    let d: u64 = (buf[p] - 48u8) as u64
    if acc >= 1000000000000000000u64 && acc > (U64_MAX - d) / 10u64 { return false }
    acc = acc * 10u64 + d
    p = p + 1usize
  }
  out_val[0usize] = acc
  out_next[0usize] = p
  true
}

fn parse_dict_uint_k(buf: &[u8], d_start: usize, d_end: usize, lut: &[u8], loff: &[usize], llen: &[usize], k: usize, out_val: &mut [u64]) -> bool {
  let kp: i64 = find_k(buf, d_start, d_end, lut, loff, llen, k)
  if kp < 0i64 { return false }
  let mut next_p = [0usize]
  parse_uint_at(buf, d_end, (kp as usize) + llen[k], out_val, &mut next_p)
}

fn verify_pdf_bytes(
  buf: &[u8], blen: usize,
  lut: &[u8], loff: &[usize], llen: &[usize], dec_lut: &[u32],
  v_off: &mut [usize], v_gen: &mut [u32], v_state: &mut [u8], v_seen: &mut [usize],
  inf_scratch: &mut [u8], info: &mut [u64]
) -> i32 {
  if blen < 32usize || blen > buf.len || info.len < 7usize || v_off.len < MAX_OBJS || v_gen.len < MAX_OBJS || v_state.len < MAX_OBJS || v_seen.len < MAX_REVS { return ERR_BAD_HEADER }
  if !match_k(buf, blen, 0usize, lut, loff, llen, K_PDF_PREFIX) { return ERR_BAD_HEADER }
  let minor: u8 = buf[7usize]
  if minor < 48u8 || minor > 55u8 { return ERR_BAD_HEADER }
  let ver_num: u64 = 10u64 + ((minor - 48u8) as u64)

  let mut tail_end: usize = blen
  while tail_end > 0usize && (buf[tail_end - 1usize] == 10u8 || buf[tail_end - 1usize] == 13u8 || buf[tail_end - 1usize] == 32u8) {
    tail_end = tail_end - 1usize
  }
  if tail_end < 5usize || !match_k(buf, tail_end, tail_end - 5usize, lut, loff, llen, K_EOF) {
    return ERR_MISSING_EOF
  }

  let search_s: usize = if tail_end > 128usize { tail_end - 128usize } else { 0usize }
  let sxref_pos: i64 = find_last_k(buf, search_s, tail_end - 5usize, lut, loff, llen, K_STARTXREF)
  if sxref_pos < 0i64 { return ERR_TRUNCATED_TRAILER }
  let mut val_a = [0u64]
  let mut nxt_a = [0usize]
  if !parse_uint_at(buf, tail_end - 5usize, (sxref_pos as usize) + 9usize, &mut val_a, &mut nxt_a) {
    return ERR_TRUNCATED_TRAILER
  }
  let mut cur_xref: usize = val_a[0usize] as usize
  for i in 0usize..MAX_OBJS { v_state[i] = 0u8 }

    let mut num_revs: usize = 0usize
    let mut max_size: usize = 0usize
    let mut have_root: bool = false
    let mut walking: bool = true

    while walking {
      if num_revs >= MAX_REVS { return ERR_BAD_PREV_CHAIN }
      if cur_xref >= blen { return ERR_BAD_XREF }
      for r in 0usize..num_revs { if v_seen[r] == cur_xref { return ERR_BAD_PREV_CHAIN } }
      v_seen[num_revs] = cur_xref
      num_revs = num_revs + 1usize

      if !match_k(buf, blen, cur_xref, lut, loff, llen, K_XREF) { return ERR_BAD_XREF }
      let mut p: usize = skip_ws(buf, blen, cur_xref + 4usize)
      let mut sub_cnt: usize = 0usize

      while p < blen && !match_k(buf, blen, p, lut, loff, llen, K_TRAILER) {
        let mut s_id = [0u64]
        let mut s_num = [0u64]
        if !parse_uint_at(buf, blen, p, &mut s_id, &mut nxt_a) { return ERR_BAD_XREF }
        p = nxt_a[0usize]
        if !parse_uint_at(buf, blen, p, &mut s_num, &mut nxt_a) { return ERR_BAD_XREF }
        p = nxt_a[0usize]
        while p < blen && (buf[p] == 32u8 || buf[p] == 13u8 || buf[p] == 10u8) { p = p + 1usize }
        let start_id: usize = s_id[0usize] as usize
        let cnt: usize = s_num[0usize] as usize
        if start_id + cnt > MAX_OBJS { return ERR_BAD_XREF }
        sub_cnt = sub_cnt + 1usize

        for k in 0usize..cnt {
          if p + 20usize > blen { return ERR_BAD_XREF }
          if buf[p + 10usize] != 32u8 || buf[p + 16usize] != 32u8 { return ERR_BAD_XREF }
          let tag: u8 = buf[p + 17usize]
          if tag != 110u8 && tag != 102u8 { return ERR_BAD_XREF }
          let mut e_off = [0u64]
          let mut e_gen = [0u64]
          if parse_u64_slice(buf, p, 10usize, &mut e_off) != PDF_OK { return ERR_BAD_XREF }
          if parse_u64_slice(buf, p + 11usize, 5usize, &mut e_gen) != PDF_OK { return ERR_BAD_XREF }
          let oid: usize = start_id + k
          if v_state[oid] == 0u8 {
            if tag == 110u8 {
              v_off[oid] = e_off[0usize] as usize
              v_gen[oid] = e_gen[0usize] as u32
              v_state[oid] = 1u8
            } else {
              v_state[oid] = 2u8
            }
          }
          p = p + 20usize
        }
        p = skip_ws(buf, blen, p)
      }
      if sub_cnt == 0usize { return ERR_BAD_XREF }
      if !match_k(buf, blen, p, lut, loff, llen, K_TRAILER) { return ERR_TRUNCATED_TRAILER }
      p = skip_ws(buf, blen, p + 7usize)
      if !match_k(buf, blen, p, lut, loff, llen, K_DICT_OPEN) { return ERR_TRUNCATED_TRAILER }
      let dict_end_i: i64 = find_k(buf, p + 2usize, blen, lut, loff, llen, K_DICT_CLOSE)
      if dict_end_i < 0i64 { return ERR_TRUNCATED_TRAILER }
      let dict_end: usize = dict_end_i as usize

      let mut t_size = [0u64]
      if !parse_dict_uint_k(buf, p, dict_end, lut, loff, llen, K_K_SIZE, &mut t_size) { return ERR_TRUNCATED_TRAILER }
      if (t_size[0usize] as usize) > max_size { max_size = t_size[0usize] as usize }
      let mut t_root = [0u64]
      if parse_dict_uint_k(buf, p, dict_end, lut, loff, llen, K_K_ROOT, &mut t_root) { have_root = true }

      let mut t_prev = [0u64]
      if parse_dict_uint_k(buf, p, dict_end, lut, loff, llen, K_K_PREV, &mut t_prev) {
        let prev_off: usize = t_prev[0usize] as usize
        if prev_off >= cur_xref || prev_off == 0usize { return ERR_BAD_PREV_CHAIN }
        cur_xref = prev_off
      } else {
        walking = false
      }
    }

    if !have_root || max_size == 0usize || max_size > MAX_OBJS { return ERR_TRUNCATED_TRAILER }

    let mut active_objs: usize = 0usize
    let mut num_pages: usize = 0usize
    let mut raw_tot: usize = 0usize
    let mut cmp_tot: usize = 0usize
    let mut dig: u64 = FNV_OFFSET
    dig = fnv1a_u64(dig, ver_num)
    dig = fnv1a_u64(dig, num_revs as u64)

    for id in 1usize..max_size {
      if v_state[id] != 1u8 { continue }
      let off: usize = v_off[id]
      if off >= blen { return ERR_BAD_XREF }
      let mut oid_p = [0u64]
      let mut ogen_p = [0u64]
      if !parse_uint_at(buf, blen, off, &mut oid_p, &mut nxt_a) { return ERR_BAD_OBJECT }
      let p1: usize = nxt_a[0usize]
      if !parse_uint_at(buf, blen, p1, &mut ogen_p, &mut nxt_a) { return ERR_BAD_OBJECT }
      let p2: usize = skip_ws(buf, blen, nxt_a[0usize])
      if (oid_p[0usize] as usize) != id || (ogen_p[0usize] as u32) != v_gen[id] || !match_k(buf, blen, p2, lut, loff, llen, K_OBJ) {
        return ERR_BAD_OBJECT
      }
      let body_s: usize = skip_ws(buf, blen, p2 + 3usize)
      let endobj_i: i64 = find_k(buf, body_s, blen, lut, loff, llen, K_ENDOBJ)
      if endobj_i < 0i64 { return ERR_BAD_OBJECT }
      let endobj_p: usize = endobj_i as usize
      active_objs = active_objs + 1usize

      dig = fnv1a_u64(dig, id as u64)
      dig = fnv1a_u64(dig, v_gen[id] as u64)

      let strm_kw: i64 = find_k(buf, body_s, endobj_p, lut, loff, llen, K_STREAM)
      if strm_kw >= 0i64 {
        let dict_end_s: usize = strm_kw as usize
        let mut s_len_a = [0u64]
        if !parse_dict_uint_k(buf, body_s, dict_end_s, lut, loff, llen, K_K_LENGTH, &mut s_len_a) { return ERR_BAD_OBJECT }
        let slen: usize = s_len_a[0usize] as usize
        let mut data_s: usize = dict_end_s + 6usize
        if data_s < endobj_p && buf[data_s] == 13u8 { data_s = data_s + 1usize }
        if data_s < endobj_p && buf[data_s] == 10u8 { data_s = data_s + 1usize }
        if data_s + slen > endobj_p { return ERR_BAD_OBJECT }
        if find_k(buf, data_s + slen, endobj_p, lut, loff, llen, K_ENDSTREAM) < 0i64 { return ERR_BAD_OBJECT }

        dig = fnv1a_u64(dig, 1u64)
        if find_k(buf, body_s, dict_end_s, lut, loff, llen, K_K_FLATE) >= 0i64 {
          let mut out_n = [0usize]
          let irc: i32 = zlib_inflate(buf, data_s, slen, dec_lut, inf_scratch, &mut out_n)
          if irc != PDF_OK { return irc }
          let rn: usize = out_n[0usize]
          raw_tot = raw_tot + rn; cmp_tot = cmp_tot + slen
          dig = fnv1a_u64(dig, rn as u64)
          dig = fnv1a_bytes(dig, inf_scratch, 0usize, rn)
        } else {
          raw_tot = raw_tot + slen; cmp_tot = cmp_tot + slen
          dig = fnv1a_u64(dig, slen as u64)
          dig = fnv1a_bytes(dig, buf, data_s, slen)
        }
      } else {
        let tp: i64 = find_k(buf, body_s, endobj_p, lut, loff, llen, K_TYPE_PAGE)
        if tp >= 0i64 {
          let after: usize = (tp as usize) + 11usize
          if after >= endobj_p || buf[after] != 115u8 { num_pages = num_pages + 1usize }
        }
        let mut b_end: usize = endobj_p
        while b_end > body_s && (buf[b_end - 1usize] == 10u8 || buf[b_end - 1usize] == 13u8 || buf[b_end - 1usize] == 32u8) {
          b_end = b_end - 1usize
        }
        dig = fnv1a_u64(dig, 0u64)
        dig = fnv1a_u64(dig, (b_end - body_s) as u64)
        dig = fnv1a_bytes(dig, buf, body_s, b_end - body_s)
      }
    }

    dig = fnv1a_u64(dig, active_objs as u64)
    dig = fnv1a_u64(dig, num_pages as u64)
    info[0usize] = ver_num; info[1usize] = num_revs as u64; info[2usize] = active_objs as u64
    info[3usize] = num_pages as u64; info[4usize] = raw_tot as u64; info[5usize] = cmp_tot as u64
    info[6usize] = dig
    PDF_OK
}

// ============================================================================
// 8. Matched-Core Benchmark Shards (`#tile(120)` `par for`)
// ============================================================================

fn run_bench_shard(
  shard: usize, d0: usize, d1: usize, pages: usize,
  lut: &[u8], loff: &[usize], llen: &[usize],
  lit_code: &[u32], lit_len: &[u32], dec_lut: &[u32]
) -> u64 {
  region sr {
    let small: bool = pages <= 2usize
    let cs_cap: usize = if small { 8192usize } else { 16384usize }
    let pdf_cap: usize = if small { 16384usize } else { 65536usize }
    let mut htab = alloc<i32>(LZ_HASH_SIZE) in sr
    let mut hbase = [0i32]
    let mut raw_cs = alloc<u8>(cs_cap) in sr
    let mut cmp_cs = alloc<u8>(cs_cap) in sr
    let mut pdf_buf = alloc<u8>(pdf_cap) in sr
    let mut inf_buf = alloc<u8>(cs_cap) in sr
    let mut stats = alloc<usize>(6usize) in sr
    let mut info = alloc<u64>(7usize) in sr
    let mut w_offs = alloc<usize>(MAX_OBJS) in sr
    let mut v_off = alloc<usize>(MAX_OBJS) in sr
    let mut v_gen = alloc<u32>(MAX_OBJS) in sr
    let mut v_state = alloc<u8>(MAX_OBJS) in sr
    let mut v_seen = alloc<usize>(MAX_REVS) in sr

    let mut d: u64 = FNV_OFFSET
    d = fnv1a_u64(d, shard as u64)
    let mut cw = [0u32, 0u32, 0u32, 0u32]
    let m0: u32 = measure_k_pt100(FONT_HELV_BOLD, lut, loff, llen, K_TBL_H0, 9u32)
    let m1: u32 = measure_k_pt100(FONT_COURIER, lut, loff, llen, K_TBL_C1, 9u32)
    let m2: u32 = measure_k_pt100(FONT_COURIER, lut, loff, llen, K_TBL_H2, 9u32)
    let m3: u32 = measure_k_pt100(FONT_HELV_BOLD, lut, loff, llen, K_VERIFIED, 9u32)
    compute_auto_col_widths(52800u32, m0, m1, m2, m3, &mut cw)
    for doc_i in d0..d1 {
      let seed: u64 = (doc_i as u64) + 1u64
      let plen: i32 = generate_pdf_doc_ex(pages, seed, true, lut, loff, llen, lit_code, lit_len, &cw[0usize..4usize], htab, &mut hbase, raw_cs, cmp_cs, w_offs, pdf_buf, stats)
      if plen <= 0i32 { return 0u64 }
      let vrc: i32 = verify_pdf_bytes(pdf_buf, plen as usize, lut, loff, llen, dec_lut, v_off, v_gen, v_state, v_seen, inf_buf, info)
      if vrc != PDF_OK { return 0u64 }
      d = fnv1a_u64(d, info[6usize])
    }
    if d == 0u64 { 1u64 } else { d }
  }
}

#tile(120)
fn run_bench_par(
  docs: usize, pages: usize, n_shards: usize,
  lut: &[u8], loff: &[usize], llen: &[usize],
  lit_code: &[u32], lit_len: &[u32], dec_lut: &[u32], s_dig: &mut [u64]
) -> () {
  if s_dig.len < n_shards { return }
  par for s in 0usize..n_shards {
    let d0: usize = (s * docs) / n_shards
    let d1: usize = ((s + 1usize) * docs) / n_shards
    s_dig[s] = run_bench_shard(s, d0, d1, pages, lut, loff, llen, lit_code, lit_len, dec_lut)
  }
}

// ============================================================================
// 9. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum PDF Preview PNG
// ============================================================================

fn init_crc32_table(tbl: &mut [u32]) -> () {
  if tbl.len < 256usize { return }
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) } else { c = c >> 1u32 }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 4294967295u32
  let mut i: usize = start
  while i < end {
    c = tbl[((c ^ (buf[i] as u32)) & 255u32) as usize] ^ (c >> 8u32)
    i = i + 1usize
  }
  c ^ 4294967295u32
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, lit_code: &[u32], lit_len: &[u32], out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len || out.len < raw_len + 65536usize { return -1i64 }
  region pr {
    let mut crc_tbl = alloc<u32>(256usize) in pr
    init_crc32_table(crc_tbl)
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let sr: usize = y * row_bytes
      let dr: usize = y * row_raw
      fbuf[dr] = 1u8
      for bx in 0usize..row_bytes {
        let cur: i32 = rgba[sr + bx] as i32
        let lf: i32 = if bx >= 4usize { rgba[sr + bx - 4usize] as i32 } else { 0i32 }
        fbuf[dr + 1usize + bx] = ((cur - lf) & 255i32) as u8
      }
    }
    let adler: u32 = adler32_bytes(fbuf, 0usize, raw_len)

    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    put_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    put_u32_be(out, p, w as u32); p = p + 4usize
    put_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    put_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_s, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut pos = [p]
    let mut acc = [0u64]
    let mut nbits = [0u32]
    bw_put_lsb(out, &mut pos, &mut acc, &mut nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i >= 1usize {
        let mut m1: usize = 0usize
        while m1 < max_m && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
        if m1 >= 3usize { best_len = m1; best_dist = 1usize }
      }
      if max_m >= 3usize && i >= 4usize && best_len < 258usize {
        let mut m4: usize = 0usize
        while m4 < max_m && fbuf[i + m4] == fbuf[i + m4 - 4usize] { m4 = m4 + 1usize }
        if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
      }
      if max_m >= 3usize && i >= row_raw && best_len < 258usize {
        let mut mr: usize = 0usize
        while mr < max_m && fbuf[i + mr] == fbuf[i + mr - row_raw] { mr = mr + 1usize }
        if mr > best_len && mr >= 3usize { best_len = mr; best_dist = row_raw }
      }
      if best_len >= 3usize {
        deflate_emit_match_fast(out, &mut pos, &mut acc, &mut nbits, lit_code, lit_len, best_len, best_dist)
        i = i + best_len
      } else {
        let sym: usize = fbuf[i] as usize
        bw_put_lsb(out, &mut pos, &mut acc, &mut nbits, lit_code[sym], lit_len[sym])
        i = i + 1usize
      }
    }
    bw_put_lsb(out, &mut pos, &mut acc, &mut nbits, lit_code[256usize], lit_len[256usize])
    if nbits[0usize] > 0u32 {
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8
      pos[0usize] = pos[0usize] + 1usize
    }
    p = pos[0usize]
    put_u32_be(out, p, adler); p = p + 4usize
    put_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    put_u32_be(out, p, crc32_range(crc_tbl, out, idat_crc_s, p)); p = p + 4usize

    put_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    put_u32_be(out, p, crc32_range(crc_tbl, out, iend_s, p)); p = p + 4usize
    p as i64
  }
}

fn blend_px(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  if x < 0i32 || y < 0i32 { return }
  let ux: usize = x as usize
  let uy: usize = y as usize
  if ux >= w || uy >= h { return }
  let idx: usize = (uy * w + ux) * 4usize
  if a == 255u8 {
    img[idx] = r; img[idx + 1usize] = g; img[idx + 2usize] = b; img[idx + 3usize] = 255u8
    return
  }
  let af: u32 = a as u32
  let inv: u32 = 255u32 - af
  img[idx] = (((r as u32) * af + (img[idx] as u32) * inv) / 255u32) as u8
  img[idx + 1usize] = (((g as u32) * af + (img[idx + 1usize] as u32) * inv) / 255u32) as u8
  img[idx + 2usize] = (((b as u32) * af + (img[idx + 2usize] as u32) * inv) / 255u32) as u8
  img[idx + 3usize] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, rgb: u32, a: u8) -> () {
  let r: u8 = ((rgb >> 16u32) & 255u32) as u8
  let g: u8 = ((rgb >> 8u32) & 255u32) as u8
  let b: u8 = (rgb & 255u32) as u8
  let mut y: i32 = y0
  while y < y0 + rh {
    let mut x: i32 = x0
    while x < x0 + rw { blend_px(img, w, h, x, y, r, g, b, a); x = x + 1i32 }
    y = y + 1i32
  }
}

fn stroke_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, rgb: u32, a: u8) -> () {
  fill_rect(img, w, h, x0, y0, rw, 2i32, rgb, a)
  fill_rect(img, w, h, x0, y0 + rh - 2i32, rw, 2i32, rgb, a)
  fill_rect(img, w, h, x0, y0, 2i32, rh, rgb, a)
  fill_rect(img, w, h, x0 + rw - 2i32, y0, 2i32, rh, rgb, a)
}

fn fill_circle(img: &mut [u8], w: usize, h: usize, cx: i32, cy: i32, rad: i32, rgb: u32, a: u8) -> () {
  let r: u8 = ((rgb >> 16u32) & 255u32) as u8
  let g: u8 = ((rgb >> 8u32) & 255u32) as u8
  let b: u8 = (rgb & 255u32) as u8
  let r2: i32 = rad * rad
  let mut dy: i32 = 0i32 - rad
  while dy <= rad {
    let mut dx: i32 = 0i32 - rad
    while dx <= rad {
      if dx * dx + dy * dy <= r2 { blend_px(img, w, h, cx + dx, cy + dy, r, g, b, a) }
      dx = dx + 1i32
    }
    dy = dy + 1i32
  }
}

fn draw_line(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, x1: i32, y1: i32, thick: i32, rgb: u32) -> () {
  let dx: i32 = if x1 >= x0 { x1 - x0 } else { x0 - x1 }
  let dy: i32 = if y1 >= y0 { y1 - y0 } else { y0 - y1 }
  let steps: i32 = if dx > dy { dx } else { dy }
  if steps <= 0i32 { fill_circle(img, w, h, x0, y0, thick, rgb, 255u8); return }
  let mut s: i32 = 0i32
  while s <= steps {
    let px: i32 = x0 + ((x1 - x0) * s) / steps
    let py: i32 = y0 + ((y1 - y0) * s) / steps
    fill_circle(img, w, h, px, py, thick, rgb, 255u8)
    s = s + 1i32
  }
}

fn glyph_bits(ch_in: u8) -> u64 {
  let ch: u8 = if ch_in >= 97u8 && ch_in <= 122u8 { ch_in - 32u8 } else { ch_in }
  if ch == 65u8 { return 15621670449u64 } // A
  if ch == 66u8 { return 32801506878u64 } // B
  if ch == 67u8 { return 15620129326u64 } // C
  if ch == 68u8 { return 30687151708u64 } // D
  if ch == 69u8 { return 33840644639u64 } // E
  if ch == 70u8 { return 33840644624u64 } // F
  if ch == 71u8 { return 15620359726u64 } // G
  if ch == 72u8 { return 18842895921u64 } // H
  if ch == 73u8 { return 15170932878u64 } // I
  if ch == 74u8 { return 7585483340u64 }  // J
  if ch == 75u8 { return 18879369809u64 } // K
  if ch == 76u8 { return 17734058527u64 } // L
  if ch == 77u8 { return 19182306865u64 } // M
  if ch == 78u8 { return 19115132465u64 } // N
  if ch == 79u8 { return 15621211694u64 } // O
  if ch == 80u8 { return 32801505808u64 } // P
  if ch == 81u8 { return 15621215821u64 } // Q
  if ch == 82u8 { return 32801509969u64 } // R
  if ch == 83u8 { return 16660235326u64 } // S
  if ch == 84u8 { return 33424543876u64 } // T
  if ch == 85u8 { return 18842437166u64 } // U
  if ch == 86u8 { return 18842436932u64 } // V
  if ch == 87u8 { return 18842572657u64 } // W
  if ch == 88u8 { return 18834663985u64 } // X
  if ch == 89u8 { return 18834657412u64 } // Y
  if ch == 90u8 { return 33321787935u64 } // Z
  if ch == 48u8 { return 15623448110u64 } // 0
  if ch == 49u8 { return 4701950094u64 }  // 1
  if ch == 50u8 { return 15604064799u64 } // 2
  if ch == 51u8 { return 32247317566u64 } // 3
  if ch == 52u8 { return 2359917634u64 }  // 4
  if ch == 53u8 { return 33854359086u64 } // 5
  if ch == 54u8 { return 15601288750u64 } // 6
  if ch == 55u8 { return 33321787656u64 } // 7
  if ch == 56u8 { return 15621113390u64 } // 8
  if ch == 57u8 { return 15621129292u64 } // 9
  if ch == 45u8 { return 1015808u64 }     // -
  if ch == 46u8 { return 396u64 }         // .
  if ch == 58u8 { return 138416256u64 }   // :
  if ch == 47u8 { return 1143087376u64 }  // /
  if ch == 43u8 { return 139432064u64 }   // +
  if ch == 61u8 { return 32537600u64 }    // =
  if ch == 44u8 { return 4232u64 }        // ,
  if ch == 37u8 { return 27718197619u64 } // %
  if ch == 40u8 { return 2290360450u64 }  // (
  if ch == 41u8 { return 8726317192u64 }  // )
  if ch == 124u8 { return 4433514628u64 } // |
  if ch == 38u8 { return 13510137421u64 } // &
  if ch == 95u8 { return 31u64 }          // _
  0u64
}

fn draw_char(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, ch: u8, scale: i32, rgb: u32) -> () {
  let bits: u64 = glyph_bits(ch)
  if bits == 0u64 { return }
  for row in 0usize..7usize {
    let rbits: u64 = (bits >> (((6usize - row) * 5usize) as u64)) & 31u64
    for col in 0usize..5usize {
      if ((rbits >> ((4usize - col) as u64)) & 1u64) != 0u64 {
        fill_rect(img, w, h, x0 + (col as i32) * scale, y0 + (row as i32) * scale, scale, scale, rgb, 255u8)
      }
    }
  }
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, s: str, scale: i32, rgb: u32) -> () {
  let n: usize = s.len()
  let step: i32 = 6i32 * scale
  for i in 0usize..n { draw_char(img, w, h, x0 + (i as i32) * step, y0, str_byte(s, i), scale, rgb) }
}

fn draw_bytes(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, buf: &[u8], len: usize, scale: i32, rgb: u32) -> () {
  let step: i32 = 6i32 * scale
  for i in 0usize..len { draw_char(img, w, h, x0 + (i as i32) * step, y0, buf[i], scale, rgb) }
}

fn render_preview_png(path: &[u8], plen: usize, color: bool) -> i32 {
  region gr {
    let mut lut = alloc<u8>(4096usize) in gr
    let mut loff = alloc<usize>(K_LUT_CNT) in gr
    let mut llen = alloc<usize>(K_LUT_CNT) in gr
    init_pdf_lut(lut, loff, llen)
    let mut lit_code = alloc<u32>(288usize) in gr
    let mut lit_len = alloc<u32>(288usize) in gr
    let mut dec_lut = alloc<u32>(512usize) in gr
    init_fixed_enc_tables(lit_code, lit_len, dec_lut)
    let mut htab = alloc<i32>(LZ_HASH_SIZE) in gr
    let mut raw_cs = alloc<u8>(16384usize) in gr
    let mut cmp_cs = alloc<u8>(16384usize) in gr
    let mut pdf_buf = alloc<u8>(65536usize) in gr
    let mut inf_buf = alloc<u8>(16384usize) in gr
    let mut stats = alloc<usize>(6usize) in gr
    let mut info = alloc<u64>(7usize) in gr
    let mut w_offs = alloc<usize>(MAX_OBJS) in gr
    let mut v_off = alloc<usize>(MAX_OBJS) in gr
    let mut v_gen = alloc<u32>(MAX_OBJS) in gr
    let mut v_state = alloc<u8>(MAX_OBJS) in gr
    let mut v_seen = alloc<usize>(MAX_REVS) in gr

    let pdf_n: i32 = generate_pdf_doc(2usize, 2026u64, true, lut, loff, llen, lit_code, lit_len, htab, raw_cs, cmp_cs, w_offs, pdf_buf, stats)
    if pdf_n <= 0i32 { stderr_str("phase_pdf_gen render-png: generate failed\n"); return 1i32 }
    let vrc: i32 = verify_pdf_bytes(pdf_buf, pdf_n as usize, lut, loff, llen, dec_lut, v_off, v_gen, v_state, v_seen, inf_buf, info)
    if vrc != PDF_OK { stderr_str("phase_pdf_gen render-png: verify failed\n"); return 1i32 }

    let raw_b: u64 = info[4usize]
    let cmp_b: u64 = info[5usize]
    let ratio_x100: u64 = if cmp_b > 0u64 { (raw_b * 100u64) / cmp_b } else { 100u64 }

    let w: usize = 1600usize
    let h: usize = 900usize
    let mut img = alloc<u8>(w * h * 4usize) in gr
    for y in 0usize..h {
      let r_bg: u8 = (7usize + (y * 6usize) / h) as u8
      let g_bg: u8 = (9usize + (y * 8usize) / h) as u8
      let b_bg: u8 = (19usize + (y * 16usize) / h) as u8
      for x in 0usize..w {
        let idx: usize = (y * w + x) * 4usize
        img[idx] = r_bg; img[idx + 1usize] = g_bg; img[idx + 2usize] = b_bg; img[idx + 3usize] = 255u8
      }
    }

    let mut gx: i32 = 40i32
    while gx < 1600i32 { fill_rect(img, w, h, gx, 86i32, 1i32, 700i32, 0x2563EBu32, 18u8); gx = gx + 80i32 }

    // Top Header Bar
    fill_rect(img, w, h, 0i32, 0i32, 1600i32, 84i32, 0x0B0F20u32, 255u8)
    fill_rect(img, w, h, 0i32, 82i32, 1600i32, 3i32, 0x38BDF8u32, 255u8)
    draw_text(img, w, h, 32i32, 18i32, "PHASE PDF 1.7 ENGINE", 3i32, 0xF0F6FFu32)
    draw_text(img, w, h, 32i32, 50i32, "PURE SAFE PHASE | ZERO UNSAFE | FLATEDECODE ZLIB | XREF + PREV CHAIN", 2i32, 0x38BDF8u32)

    fill_rect(img, w, h, 1080i32, 16i32, 230i32, 50i32, 0x182042u32, 255u8)
    stroke_rect(img, w, h, 1080i32, 16i32, 230i32, 50i32, 0x22D3EEu32, 255u8)
    draw_text(img, w, h, 1096i32, 24i32, "FLATE RATIO", 1i32, 0x94A3B8u32)
    let mut rb = alloc<u8>(32usize) in gr
    let mut rbp: usize = fmt_fixed2(rb, 0usize, ratio_x100)
    rb[rbp] = 88u8; rbp = rbp + 1usize; rb[rbp] = 32u8; rbp = rbp + 1usize
    rbp = append_str(rb, rbp, "ZLIB")
    draw_bytes(img, w, h, 1096i32, 40i32, rb, rbp, 2i32, 0x22D3EEu32)

    fill_rect(img, w, h, 1330i32, 16i32, 238i32, 50i32, 0x1E1642u32, 255u8)
    stroke_rect(img, w, h, 1330i32, 16i32, 238i32, 50i32, 0xA855F7u32, 255u8)
    draw_text(img, w, h, 1346i32, 24i32, "XREF AUDIT", 1i32, 0x94A3B8u32)
    draw_text(img, w, h, 1346i32, 40i32, "2 REVS PASS", 2i32, 0xA855F7u32)

    // Left Page Preview (Page 1 of 2)
    let p1x: i32 = 36i32
    let p1y: i32 = 104i32
    let pw: i32 = 746i32
    let ph: i32 = 640i32
    fill_rect(img, w, h, p1x, p1y, pw, ph, 0x0E1326u32, 255u8)
    stroke_rect(img, w, h, p1x, p1y, pw, ph, 0x2563EBu32, 255u8)
    fill_rect(img, w, h, p1x + 2i32, p1y + 2i32, pw - 4i32, 56i32, 0x162044u32, 255u8)
    fill_rect(img, w, h, p1x + 2i32, p1y + 56i32, pw - 4i32, 2i32, 0x38BDF8u32, 255u8)
    draw_text(img, w, h, p1x + 20i32, p1y + 14i32, "PAGE 1 / 2 : TELEMETRY REPORT", 2i32, 0xF0F6FFu32)
    draw_text(img, w, h, p1x + 20i32, p1y + 38i32, "612 X 792 PT  |  HELVETICA + COURIER  |  AUTO TABLE", 1i32, 0x38BDF8u32)

    let kx = [p1x + 20i32, p1x + 258i32, p1x + 496i32]
    let kc = [0x2563EBu32, 0x7C3AEDu32, 0x22D3EEu32]
    let klbl = ["PDF OBJECTS", "RAW STREAM", "COMPRESSED"]
    let kval = [info[2usize], raw_b, cmp_b]
    for c in 0usize..3usize {
      fill_rect(img, w, h, kx[c], p1y + 74i32, 228i32, 68i32, 0x121932u32, 255u8)
      stroke_rect(img, w, h, kx[c], p1y + 74i32, 228i32, 68i32, kc[c], 255u8)
      fill_rect(img, w, h, kx[c] + 2i32, p1y + 74i32, 224i32, 4i32, kc[c], 255u8)
      draw_text(img, w, h, kx[c] + 14i32, p1y + 88i32, klbl[c], 1i32, 0x94A3B8u32)
      let mut nb = alloc<u8>(24usize) in gr
      let mut np: usize = fmt_u64_dec(nb, 0usize, kval[c])
      if c > 0usize { nb[np] = 32u8; np = np + 1usize; nb[np] = 66u8; np = np + 1usize }
      draw_bytes(img, w, h, kx[c] + 14i32, p1y + 108i32, nb, np, 2i32, 0xF0F6FFu32)
    }

    let ty: i32 = p1y + 160i32
    fill_rect(img, w, h, p1x + 20i32, ty, 706i32, 32i32, 0x2563EBu32, 255u8)
    draw_text(img, w, h, p1x + 34i32, ty + 10i32, "SUBSYSTEM", 2i32, 0xFFFFFFu32)
    draw_text(img, w, h, p1x + 310i32, ty + 10i32, "CODEC", 2i32, 0xFFFFFFu32)
    draw_text(img, w, h, p1x + 470i32, ty + 10i32, "BYTES", 2i32, 0xFFFFFFu32)
    draw_text(img, w, h, p1x + 594i32, ty + 10i32, "AUDIT", 2i32, 0xFFFFFFu32)

    let t_sub = ["CATALOG & PAGES", "FLATEDECODE ZLIB", "VECTOR BEZIER OPS", "XREF 20B OFFSETS", "INCR REV 2 CHAIN"]
    let t_cod = ["ISO 32000", "RFC 1951", "PDF PATH", "EXACT OFF", "/PREV LINK"]
    let t_byt = ["1024 B", "2840 B", "3410 B", "860 B", "512 B"]
    for r in 0usize..5usize {
      let ry: i32 = ty + 32i32 + (r as i32) * 32i32
      let bg_c: u32 = if (r & 1usize) == 0usize { 0x121830u32 } else { 0x18203Eu32 }
      fill_rect(img, w, h, p1x + 20i32, ry, 706i32, 32i32, bg_c, 255u8)
      fill_rect(img, w, h, p1x + 20i32, ry + 31i32, 706i32, 1i32, 0x38BDF8u32, 55u8)
      draw_text(img, w, h, p1x + 34i32, ry + 10i32, t_sub[r], 2i32, 0xE2E8F0u32)
      draw_text(img, w, h, p1x + 310i32, ry + 10i32, t_cod[r], 2i32, 0x38BDF8u32)
      draw_text(img, w, h, p1x + 470i32, ry + 10i32, t_byt[r], 2i32, 0xA855F7u32)
      draw_text(img, w, h, p1x + 594i32, ry + 10i32, "PASS", 2i32, 0x22D3EEu32)
    }

    let by_top: i32 = p1y + 372i32
    draw_text(img, w, h, p1x + 20i32, by_top, "VECTOR BAR CHART : STAGE THROUGHPUT", 2i32, 0xE2E8F0u32)
    fill_rect(img, w, h, p1x + 20i32, by_top + 28i32, 706i32, 220i32, 0x0A0E1Eu32, 255u8)
    stroke_rect(img, w, h, p1x + 20i32, by_top + 28i32, 706i32, 220i32, 0x2563EBu32, 140u8)
    for g in 0usize..4usize { fill_rect(img, w, h, p1x + 40i32, by_top + 56i32 + (g as i32) * 42i32, 666i32, 1i32, 0x38BDF8u32, 45u8) }
    let bh_px = [110i32, 142i32, 168i32, 128i32, 176i32, 152i32]
    let bl_s = ["PARSE", "LAYOUT", "VECTOR", "FLATE", "XREF", "AUDIT"]
    let bc_c = [0x2563EBu32, 0x38BDF8u32, 0x7C3AEDu32, 0xA855F7u32, 0x22D3EEu32, 0x2563EBu32]
    for b in 0usize..6usize {
      let bx: i32 = p1x + 62i32 + (b as i32) * 108i32
      let bh: i32 = bh_px[b]
      let by: i32 = by_top + 216i32 - bh
      fill_rect(img, w, h, bx, by, 68i32, bh, bc_c[b], 255u8)
      fill_rect(img, w, h, bx, by, 68i32, 4i32, 0xF0F6FFu32, 180u8)
      draw_text(img, w, h, bx + 4i32, by_top + 226i32, bl_s[b], 1i32, 0x94A3B8u32)
    }

    // Right Page Preview (Page 2 of 2)
    let p2x: i32 = 818i32
    let p2y: i32 = 104i32
    fill_rect(img, w, h, p2x, p2y, pw, ph, 0x0E1326u32, 255u8)
    stroke_rect(img, w, h, p2x, p2y, pw, ph, 0x7C3AEDu32, 255u8)
    fill_rect(img, w, h, p2x + 2i32, p2y + 2i32, pw - 4i32, 56i32, 0x1A163Eu32, 255u8)
    fill_rect(img, w, h, p2x + 2i32, p2y + 56i32, pw - 4i32, 2i32, 0xA855F7u32, 255u8)
    draw_text(img, w, h, p2x + 20i32, p2y + 14i32, "PAGE 2 / 2 : BEZIER CURVE & AUDIT", 2i32, 0xF0F6FFu32)
    draw_text(img, w, h, p2x + 20i32, p2y + 38i32, "CUBIC BEZIER PATHS  |  INCREMENTAL REV 2  |  STRICT INFLATE", 1i32, 0xA855F7u32)

    let cy_top: i32 = p2y + 78i32
    draw_text(img, w, h, p2x + 20i32, cy_top, "CUBIC BEZIER COMPRESSION & SCALING CURVE", 2i32, 0xE2E8F0u32)
    fill_rect(img, w, h, p2x + 20i32, cy_top + 28i32, 706i32, 260i32, 0x0A0E1Eu32, 255u8)
    stroke_rect(img, w, h, p2x + 20i32, cy_top + 28i32, 706i32, 260i32, 0x7C3AEDu32, 160u8)
    for g in 0usize..5usize { fill_rect(img, w, h, p2x + 40i32, cy_top + 56i32 + (g as i32) * 50i32, 666i32, 1i32, 0xA855F7u32, 45u8) }
    let cpx = [p2x + 64i32, p2x + 186i32, p2x + 308i32, p2x + 430i32, p2x + 552i32, p2x + 674i32]
    let cpy = [cy_top + 240i32, cy_top + 196i32, cy_top + 148i32, cy_top + 162i32, cy_top + 102i32, cy_top + 68i32]
    for s in 0usize..5usize {
      let x0: i32 = cpx[s]; let y0: i32 = cpy[s]
      let x3: i32 = cpx[s + 1usize]; let y3: i32 = cpy[s + 1usize]
      let mx: i32 = (x0 + x3) / 2i32
      let mut prev_x: i32 = x0; let mut prev_y: i32 = y0
      for st in 1usize..21usize {
        let t: i32 = (st as i32) * 5i32
        let u: i32 = 100i32 - t
        let u3: i64 = (u as i64) * (u as i64) * (u as i64)
        let u2t: i64 = 3i64 * (u as i64) * (u as i64) * (t as i64)
        let ut2: i64 = 3i64 * (u as i64) * (t as i64) * (t as i64)
        let t3: i64 = (t as i64) * (t as i64) * (t as i64)
        let nx: i32 = ((u3 * (x0 as i64) + u2t * (mx as i64) + ut2 * (mx as i64) + t3 * (x3 as i64)) / 1000000i64) as i32
        let ny: i32 = ((u3 * (y0 as i64) + u2t * (y0 as i64) + ut2 * (y3 as i64) + t3 * (y3 as i64)) / 1000000i64) as i32
        draw_line(img, w, h, prev_x, prev_y, nx, ny, 2i32, 0xA855F7u32)
        prev_x = nx; prev_y = ny
      }
    }
    for s in 0usize..6usize {
      fill_circle(img, w, h, cpx[s], cpy[s], 7i32, 0x22D3EEu32, 255u8)
      fill_circle(img, w, h, cpx[s], cpy[s], 3i32, 0x070913u32, 255u8)
    }

    let sy_top: i32 = p2y + 392i32
    fill_rect(img, w, h, p2x + 20i32, sy_top, 706i32, 224i32, 0x121932u32, 255u8)
    stroke_rect(img, w, h, p2x + 20i32, sy_top, 706i32, 224i32, 0x22D3EEu32, 200u8)
    draw_text(img, w, h, p2x + 38i32, sy_top + 18i32, "STRICT ISO 32000-1 VERIFICATION MATRIX", 2i32, 0x22D3EEu32)
    let m_rows = [
      "HEADER  : %PDF-1.7 + BINARY MARKER   [PASS]",
      "STREAMS : FLATEDECODE + ADLER-32     [PASS]",
      "XREF    : 20-BYTE EXACT OFFSETS      [PASS]",
      "REV 2   : /PREV INCREMENTAL CHAIN    [PASS]",
      "SAFETY : FAIL-CLOSED RC=1 / RC=2    [PASS]"
    ]
    for mr_i in 0usize..5usize {
      let mc: u32 = if mr_i == 4usize { 0x38BDF8u32 } else { 0xE2E8F0u32 }
      draw_text(img, w, h, p2x + 38i32, sy_top + 54i32 + (mr_i as i32) * 32i32, m_rows[mr_i], 2i32, mc)
    }

    // Bottom XREF Byte-Offset Map Bar
    let my: i32 = 762i32
    fill_rect(img, w, h, 36i32, my, 1528i32, 118i32, 0x0E1326u32, 255u8)
    stroke_rect(img, w, h, 36i32, my, 1528i32, 118i32, 0x38BDF8u32, 200u8)
    draw_text(img, w, h, 56i32, my + 14i32, "LIVE XREF BYTE-OFFSET MAP (GENERATED 2-PAGE PDF WITH REV 2 INCREMENTAL UPDATE)", 2i32, 0xF0F6FFu32)

    let tot_b: usize = pdf_n as usize
    let x1_off: usize = stats[3usize]
    let x2_off: usize = stats[5usize]
    let bar_x: i32 = 56i32
    let bar_w: i32 = 1488i32
    let bar_y: i32 = my + 44i32
    let bar_h: i32 = 34i32
    let w_hdr: i32 = 56i32
    let w_x1: i32 = ((x1_off * (bar_w as usize)) / tot_b) as i32
    let w_x2: i32 = ((x2_off * (bar_w as usize)) / tot_b) as i32
    fill_rect(img, w, h, bar_x, bar_y, w_hdr, bar_h, 0x22D3EEu32, 255u8)
    fill_rect(img, w, h, bar_x + w_hdr, bar_y, w_x1 - w_hdr, bar_h, 0x2563EBu32, 255u8)
    fill_rect(img, w, h, bar_x + w_x1, bar_y, 120i32, bar_h, 0x38BDF8u32, 255u8)
    let r2_s: i32 = bar_x + w_x1 + 120i32
    let r2_w: i32 = if bar_x + w_x2 > r2_s { (bar_x + w_x2) - r2_s } else { 40i32 }
    fill_rect(img, w, h, r2_s, bar_y, r2_w, bar_h, 0x7C3AEDu32, 255u8)
    let eof_s: i32 = r2_s + r2_w
    let eof_w: i32 = (bar_x + bar_w) - eof_s
    if eof_w > 0i32 { fill_rect(img, w, h, eof_s, bar_y, eof_w, bar_h, 0xA855F7u32, 255u8) }

    let lg_x = [56i32, 210i32, 560i32, 760i32, 1020i32]
    let lg_c = [0x22D3EEu32, 0x2563EBu32, 0x38BDF8u32, 0x7C3AEDu32, 0xA855F7u32]
    let lg_t = ["HEADER", "OBJECTS + FLATE STREAMS", "XREF REV 1", "INCR REV 2 OBJS", "XREF REV 2 + EOF"]
    for li in 0usize..5usize {
      fill_rect(img, w, h, lg_x[li], my + 90i32, 14i32, 14i32, lg_c[li], 255u8)
      draw_text(img, w, h, lg_x[li] + 22i32, my + 90i32, lg_t[li], 2i32, 0xE2E8F0u32)
    }

    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in gr
    let png_n: i64 = encode_png_rgba8(img, w, h, lit_code, lit_len, png_out)
    if png_n <= 0i64 { stderr_str("phase_pdf_gen render-png: encode failed\n"); return 1i32 }
    let wrc: i32 = write_file_all(path, plen, png_out, png_n as usize)
    if wrc != PDF_OK { stderr_str("phase_pdf_gen render-png: ERR_IO write failed\n"); return 1i32 }

    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("render-png")
    stdout_esc(color, "[0m")
    stdout_str(" 1600x900 RGBA8 bytes=")
    stdout_u64(png_n as u64)
    stdout_str(" pdf_bytes=")
    stdout_u64(tot_b as u64)
    stdout_str(" flate_ratio=")
    stdout_fixed2(ratio_x100)
    stdout_str("x digest=")
    stdout_hex_u64(info[6usize])
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 10. Selftest (16 Cases) & CLI Commands
// ============================================================================

fn run_selftest(color: bool) -> i32 {
  region tr {
    let mut lut = alloc<u8>(4096usize) in tr
    let mut loff = alloc<usize>(K_LUT_CNT) in tr
    let mut llen = alloc<usize>(K_LUT_CNT) in tr
    init_pdf_lut(lut, loff, llen)
    let mut lit_code = alloc<u32>(288usize) in tr
    let mut lit_len = alloc<u32>(288usize) in tr
    let mut dec_lut = alloc<u32>(512usize) in tr
    init_fixed_enc_tables(lit_code, lit_len, dec_lut)
    let mut htab = alloc<i32>(LZ_HASH_SIZE) in tr
    let mut raw_cs = alloc<u8>(16384usize) in tr
    let mut cmp_cs = alloc<u8>(16384usize) in tr
    let mut pdf_buf = alloc<u8>(65536usize) in tr
    let mut tmp_buf = alloc<u8>(65536usize) in tr
    let mut inf_buf = alloc<u8>(16384usize) in tr
    let mut stats = alloc<usize>(6usize) in tr
    let mut info = alloc<u64>(7usize) in tr
    let mut w_offs = alloc<usize>(MAX_OBJS) in tr
    let mut v_off = alloc<usize>(MAX_OBJS) in tr
    let mut v_gen = alloc<u32>(MAX_OBJS) in tr
    let mut v_state = alloc<u8>(MAX_OBJS) in tr
    let mut v_seen = alloc<usize>(MAX_REVS) in tr

    let mut dig: u64 = FNV_OFFSET
    let mut pass: u64 = 0u64

    // Case 1: Helvetica & Courier metrics + auto column sizing
    let hw: u32 = measure_k_pt100(FONT_HELV, lut, loff, llen, K_TBL_H0, 12u32)
    let cw_c: u32 = measure_k_pt100(FONT_COURIER, lut, loff, llen, K_TBL_H0, 12u32)
    let mut cols = [0u32, 0u32, 0u32, 0u32]
    compute_auto_col_widths(52800u32, hw, cw_c, 3000u32, 4000u32, &mut cols)
    if hw == 0u32 || cw_c != 11520u32 || (cols[0usize] + cols[1usize] + cols[2usize] + cols[3usize]) != 52800u32 {
      stderr_str("selftest case 1 failed\n"); return 1i32
    }
    dig = fnv1a_u64(dig, hw as u64); dig = fnv1a_u64(dig, cw_c as u64); pass = pass + 1u64

    // Case 2: Vector page content builder
    let cs0: usize = build_page_content(0usize, 42u64, lut, loff, llen, raw_cs)
    let cs1: usize = build_page_content(1usize, 42u64, lut, loff, llen, tmp_buf)
    if cs0 < 500usize || cs1 < 500usize { stderr_str("selftest case 2 failed\n"); return 1i32 }
    dig = fnv1a_u64(dig, cs0 as u64); dig = fnv1a_u64(dig, cs1 as u64); pass = pass + 1u64

    // Case 3: FlateDecode LZ77+Fixed-Huffman roundtrip + Adler-32
    let mut clen = [0usize]
    let mut ilen = [0usize]
    if zlib_compress(raw_cs, cs0, lit_code, lit_len, htab, cmp_cs, 0usize, &mut clen) != PDF_OK { stderr_str("selftest case 3a failed\n"); return 1i32 }
    if clen[0usize] >= cs0 { stderr_str("selftest case 3b no compression\n"); return 1i32 }
    if zlib_inflate(cmp_cs, 0usize, clen[0usize], dec_lut, inf_buf, &mut ilen) != PDF_OK || ilen[0usize] != cs0 { stderr_str("selftest case 3c inflate failed\n"); return 1i32 }
    for i in 0usize..cs0 { if inf_buf[i] != raw_cs[i] { stderr_str("selftest case 3d mismatch\n"); return 1i32 } }
    dig = fnv1a_bytes(dig, inf_buf, 0usize, cs0); pass = pass + 1u64

    // Case 4: FlateDecode stored-block (BTYPE=00) roundtrip
    let mut slen = [0usize]
    if zlib_compress_stored(raw_cs, 256usize, cmp_cs, &mut slen) != PDF_OK { stderr_str("selftest case 4a failed\n"); return 1i32 }
    if zlib_inflate(cmp_cs, 0usize, slen[0usize], dec_lut, inf_buf, &mut ilen) != PDF_OK || ilen[0usize] != 256usize { stderr_str("selftest case 4b failed\n"); return 1i32 }
    dig = fnv1a_u64(dig, ilen[0usize] as u64); pass = pass + 1u64

    // Case 5: Corrupt FlateDecode fail-closed
    cmp_cs[0usize] = 0u8
    if zlib_inflate(cmp_cs, 0usize, slen[0usize], dec_lut, inf_buf, &mut ilen) != ERR_CORRUPT_FLATE { stderr_str("selftest case 5a failed\n"); return 1i32 }
    cmp_cs[0usize] = 120u8
    cmp_cs[slen[0usize] - 1usize] = cmp_cs[slen[0usize] - 1usize] ^ 1u8
    if zlib_inflate(cmp_cs, 0usize, slen[0usize], dec_lut, inf_buf, &mut ilen) != ERR_CORRUPT_FLATE { stderr_str("selftest case 5b failed\n"); return 1i32 }
    dig = fnv1a_u64(dig, 505u64); pass = pass + 1u64

    // Case 6: 2-page PDF 1.7 generation & strict verify (Rev 1)
    let p1_len: i32 = generate_pdf_doc(2usize, 100u64, false, lut, loff, llen, lit_code, lit_len, htab, raw_cs, cmp_cs, w_offs, pdf_buf, stats)
    if p1_len <= 0i32 || verify_pdf_bytes(pdf_buf, p1_len as usize, lut, loff, llen, dec_lut, v_off, v_gen, v_state, v_seen, inf_buf, info) != PDF_OK { stderr_str("selftest case 6 failed\n"); return 1i32 }
    if info[0usize] != 17u64 || info[1usize] != 1u64 || info[3usize] != 2u64 { stderr_str("selftest case 6 meta failed\n"); return 1i32 }
    dig = fnv1a_u64(dig, info[6usize]); pass = pass + 1u64

    // Case 7: 2-page PDF 1.7 with Incremental Update (Rev 2)
    let p2_len: i32 = generate_pdf_doc(2usize, 100u64, true, lut, loff, llen, lit_code, lit_len, htab, raw_cs, cmp_cs, w_offs, pdf_buf, stats)
    if p2_len <= 0i32 || verify_pdf_bytes(pdf_buf, p2_len as usize, lut, loff, llen, dec_lut, v_off, v_gen, v_state, v_seen, inf_buf, info) != PDF_OK { stderr_str("selftest case 7 failed\n"); return 1i32 }
    if info[1usize] != 2u64 || info[3usize] != 2u64 || info[2usize] != 11u64 { stderr_str("selftest case 7 rev failed\n"); return 1i32 }
    let valid_len: usize = p2_len as usize
    dig = fnv1a_u64(dig, info[6usize]); pass = pass + 1u64

    // Case 8: Fail-closed bad PDF header
    copy_bytes(tmp_buf, 0usize, pdf_buf, 0usize, valid_len)
    tmp_buf[0usize] = 88u8
    if verify_pdf_bytes(tmp_buf, valid_len, lut, loff, llen, dec_lut, v_off, v_gen, v_state, v_seen, inf_buf, info) != ERR_BAD_HEADER { stderr_str("selftest case 8 failed\n"); return 1i32 }
    dig = fnv1a_u64(dig, 808u64); pass = pass + 1u64

    // Case 9: Fail-closed missing %%EOF
    if verify_pdf_bytes(pdf_buf, valid_len - 4usize, lut, loff, llen, dec_lut, v_off, v_gen, v_state, v_seen, inf_buf, info) != ERR_MISSING_EOF { stderr_str("selftest case 9 failed\n"); return 1i32 }
    dig = fnv1a_u64(dig, 909u64); pass = pass + 1u64

    // Case 10: Fail-closed truncated trailer
    copy_bytes(tmp_buf, 0usize, pdf_buf, 0usize, valid_len)
    let sxp: i64 = find_last_k(tmp_buf, 0usize, valid_len, lut, loff, llen, K_STARTXREF)
    if sxp < 0i64 { stderr_str("selftest case 10 setup failed\n"); return 1i32 }
    tmp_buf[sxp as usize] = 88u8
    if verify_pdf_bytes(tmp_buf, valid_len, lut, loff, llen, dec_lut, v_off, v_gen, v_state, v_seen, inf_buf, info) != ERR_TRUNCATED_TRAILER { stderr_str("selftest case 10 failed\n"); return 1i32 }
    dig = fnv1a_u64(dig, 1010u64); pass = pass + 1u64

    // Case 11: Fail-closed broken/OOB xref offset
    copy_bytes(tmp_buf, 0usize, pdf_buf, 0usize, valid_len)
    let e1: usize = stats[3usize] + 30usize
    if e1 < valid_len { tmp_buf[e1] = 57u8 }
    if verify_pdf_bytes(tmp_buf, valid_len, lut, loff, llen, dec_lut, v_off, v_gen, v_state, v_seen, inf_buf, info) != ERR_BAD_XREF { stderr_str("selftest case 11 failed\n"); return 1i32 }
    dig = fnv1a_u64(dig, 1111u64); pass = pass + 1u64

    // Case 12: Fail-closed corrupt FlateDecode stream inside PDF
    copy_bytes(tmp_buf, 0usize, pdf_buf, 0usize, valid_len)
    let stp: i64 = find_k(tmp_buf, 0usize, valid_len, lut, loff, llen, K_STREAM)
    if stp < 0i64 { stderr_str("selftest case 12 setup failed\n"); return 1i32 }
    tmp_buf[(stp as usize) + 9usize] = tmp_buf[(stp as usize) + 9usize] ^ 255u8
    if verify_pdf_bytes(tmp_buf, valid_len, lut, loff, llen, dec_lut, v_off, v_gen, v_state, v_seen, inf_buf, info) != ERR_CORRUPT_FLATE { stderr_str("selftest case 12 failed\n"); return 1i32 }
    dig = fnv1a_u64(dig, 1212u64); pass = pass + 1u64

    // Case 13: Fail-closed /Prev revision chain invalid
    copy_bytes(tmp_buf, 0usize, pdf_buf, 0usize, valid_len)
    let prp: i64 = find_last_k(tmp_buf, 0usize, valid_len, lut, loff, llen, K_K_PREV)
    if prp < 0i64 { stderr_str("selftest case 13 setup failed\n"); return 1i32 }
    tmp_buf[(prp as usize) + 6usize] = 57u8
    if verify_pdf_bytes(tmp_buf, valid_len, lut, loff, llen, dec_lut, v_off, v_gen, v_state, v_seen, inf_buf, info) != ERR_BAD_PREV_CHAIN { stderr_str("selftest case 13 failed\n"); return 1i32 }
    dig = fnv1a_u64(dig, 1313u64); pass = pass + 1u64

    // Case 14: 4-page multi-page PDF generation & verify
    let p4_len: i32 = generate_pdf_doc(4usize, 777u64, true, lut, loff, llen, lit_code, lit_len, htab, raw_cs, cmp_cs, w_offs, pdf_buf, stats)
    if p4_len <= 0i32 || verify_pdf_bytes(pdf_buf, p4_len as usize, lut, loff, llen, dec_lut, v_off, v_gen, v_state, v_seen, inf_buf, info) != PDF_OK || info[3usize] != 4u64 {
      stderr_str("selftest case 14 failed\n"); return 1i32
    }
    dig = fnv1a_u64(dig, info[6usize]); pass = pass + 1u64

    // Case 15: 1c vs 15c parallel shard determinism (240 docs across 120 shards)
    let mut sd1 = alloc<u64>(BENCH_SHARDS) in tr
    let mut sd2 = alloc<u64>(BENCH_SHARDS) in tr
    for s in 0usize..BENCH_SHARDS {
      let d0: usize = (s * 240usize) / BENCH_SHARDS
      let d1: usize = ((s + 1usize) * 240usize) / BENCH_SHARDS
      sd1[s] = run_bench_shard(s, d0, d1, 2usize, lut, loff, llen, lit_code, lit_len, dec_lut)
    }
    run_bench_par(240usize, 2usize, BENCH_SHARDS, lut, loff, llen, lit_code, lit_len, dec_lut, sd2)
    let mut p_dig: u64 = FNV_OFFSET
    for s in 0usize..BENCH_SHARDS {
      if sd1[s] == 0u64 || sd1[s] != sd2[s] { stderr_str("selftest case 15 par mismatch\n"); return 1i32 }
      p_dig = fnv1a_u64(p_dig, sd1[s])
    }
    dig = fnv1a_u64(dig, p_dig); pass = pass + 1u64

    // Case 16: Missing file fail-closed ERR_IO
    let bad_p = [47u8, 110u8, 111u8, 110u8, 101u8, 120u8, 105u8, 115u8, 116u8]
    let mut rlen = [0usize]
    if read_file_all(&bad_p[0usize..9usize], 9usize, tmp_buf, &mut rlen) != ERR_IO { stderr_str("selftest case 16 failed\n"); return 1i32 }
    dig = fnv1a_u64(dig, 1616u64); pass = pass + 1u64

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("selftest")
    stdout_esc(color, "[0m")
    stdout_str(" PASS ")
    stdout_u64(pass)
    stdout_str("/16 digest=")
    stdout_hex_u64(dig)
    stdout_str("\n")
    0i32
  }
}

fn cmd_generate(path: &[u8], plen: usize, pages: usize, with_incr: bool, color: bool) -> i32 {
  region gr {
    let mut lut = alloc<u8>(4096usize) in gr
    let mut loff = alloc<usize>(K_LUT_CNT) in gr
    let mut llen = alloc<usize>(K_LUT_CNT) in gr
    init_pdf_lut(lut, loff, llen)
    let mut lit_code = alloc<u32>(288usize) in gr
    let mut lit_len = alloc<u32>(288usize) in gr
    let mut dec_lut = alloc<u32>(512usize) in gr
    init_fixed_enc_tables(lit_code, lit_len, dec_lut)
    let mut htab = alloc<i32>(LZ_HASH_SIZE) in gr
    let mut raw_cs = alloc<u8>(16384usize) in gr
    let mut cmp_cs = alloc<u8>(16384usize) in gr
    let mut pdf_buf = alloc<u8>(262144usize) in gr
    let mut inf_buf = alloc<u8>(16384usize) in gr
    let mut stats = alloc<usize>(6usize) in gr
    let mut info = alloc<u64>(7usize) in gr
    let mut w_offs = alloc<usize>(MAX_OBJS) in gr
    let mut v_off = alloc<usize>(MAX_OBJS) in gr
    let mut v_gen = alloc<u32>(MAX_OBJS) in gr
    let mut v_state = alloc<u8>(MAX_OBJS) in gr
    let mut v_seen = alloc<usize>(MAX_REVS) in gr

    let pdf_n: i32 = generate_pdf_doc(pages, 2026u64, with_incr, lut, loff, llen, lit_code, lit_len, htab, raw_cs, cmp_cs, w_offs, pdf_buf, stats)
    if pdf_n <= 0i32 { stderr_str("phase_pdf_gen generate: build error\n"); return 1i32 }
    let vrc: i32 = verify_pdf_bytes(pdf_buf, pdf_n as usize, lut, loff, llen, dec_lut, v_off, v_gen, v_state, v_seen, inf_buf, info)
    if vrc != PDF_OK { stderr_str("phase_pdf_gen generate: self-verify failed\n"); return 1i32 }
    let wrc: i32 = write_file_all(path, plen, pdf_buf, pdf_n as usize)
    if wrc != PDF_OK { stderr_str("phase_pdf_gen generate: ERR_IO write failed\n"); return 1i32 }

    let ratio_x100: u64 = if info[5usize] > 0u64 { (info[4usize] * 100u64) / info[5usize] } else { 100u64 }
    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("generate")
    stdout_esc(color, "[0m")
    stdout_str(" PDF-1.7 pages=")
    stdout_u64(info[3usize])
    stdout_str(" revs=")
    stdout_u64(info[1usize])
    stdout_str(" objs=")
    stdout_u64(info[2usize])
    stdout_str(" bytes=")
    stdout_u64(pdf_n as u64)
    stdout_str(" flate=")
    stdout_fixed2(ratio_x100)
    stdout_str("x digest=")
    stdout_hex_u64(info[6usize])
    stdout_str("\n")
    0i32
  }
}

fn cmd_inspect_or_verify(path: &[u8], plen: usize, is_verify: bool, color: bool) -> i32 {
  region ir {
    let mut lut = alloc<u8>(4096usize) in ir
    let mut loff = alloc<usize>(K_LUT_CNT) in ir
    let mut llen = alloc<usize>(K_LUT_CNT) in ir
    init_pdf_lut(lut, loff, llen)
    let mut lit_code = alloc<u32>(288usize) in ir
    let mut lit_len = alloc<u32>(288usize) in ir
    let mut dec_lut = alloc<u32>(512usize) in ir
    init_fixed_enc_tables(lit_code, lit_len, dec_lut)
    let mut fbuf = alloc<u8>(MAX_FILE_BYTES) in ir
    let mut inf_buf = alloc<u8>(131072usize) in ir
    let mut flen = [0usize]
    let mut info = alloc<u64>(7usize) in ir
    let mut v_off = alloc<usize>(MAX_OBJS) in ir
    let mut v_gen = alloc<u32>(MAX_OBJS) in ir
    let mut v_state = alloc<u8>(MAX_OBJS) in ir
    let mut v_seen = alloc<usize>(MAX_REVS) in ir

    let rrc: i32 = read_file_all(path, plen, fbuf, &mut flen)
    if rrc != PDF_OK {
      stderr_str("phase_pdf_gen: ")
      stderr_str(err_name(rrc))
      stderr_str("\n")
      return 1i32
    }
    let vrc: i32 = verify_pdf_bytes(fbuf, flen[0usize], lut, loff, llen, dec_lut, v_off, v_gen, v_state, v_seen, inf_buf, info)
    if vrc != PDF_OK {
      stderr_str("phase_pdf_gen: ")
      stderr_str(err_name(vrc))
      stderr_str("\n")
      return 1i32
    }
    let ratio_x100: u64 = if info[5usize] > 0u64 { (info[4usize] * 100u64) / info[5usize] } else { 100u64 }
    stdout_esc(color, "[38;2;34;211;238m")
    if is_verify { stdout_str("verify-xref") } else { stdout_str("inspect") }
    stdout_esc(color, "[0m")
    stdout_str(" OK PDF-1.")
    stdout_u64(info[0usize] - 10u64)
    stdout_str(" bytes=")
    stdout_u64(flen[0usize] as u64)
    stdout_str(" revs=")
    stdout_u64(info[1usize])
    stdout_str(" objs=")
    stdout_u64(info[2usize])
    stdout_str(" pages=")
    stdout_u64(info[3usize])
    stdout_str(" raw=")
    stdout_u64(info[4usize])
    stdout_str(" cmp=")
    stdout_u64(info[5usize])
    stdout_str(" ratio=")
    stdout_fixed2(ratio_x100)
    stdout_str("x digest=")
    stdout_hex_u64(info[6usize])
    stdout_str("\n")
    0i32
  }
}

fn run_bench(docs: usize, pages: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut lut = alloc<u8>(4096usize) in br
    let mut loff = alloc<usize>(K_LUT_CNT) in br
    let mut llen = alloc<usize>(K_LUT_CNT) in br
    init_pdf_lut(lut, loff, llen)
    let mut lit_code = alloc<u32>(288usize) in br
    let mut lit_len = alloc<u32>(288usize) in br
    let mut dec_lut = alloc<u32>(512usize) in br
    init_fixed_enc_tables(lit_code, lit_len, dec_lut)
    let mut s_dig = alloc<u64>(BENCH_SHARDS) in br

    let t0: i64 = now_ns() as i64
    if jobs <= 1usize {
      for s in 0usize..BENCH_SHARDS {
        let d0: usize = (s * docs) / BENCH_SHARDS
        let d1: usize = ((s + 1usize) * docs) / BENCH_SHARDS
        s_dig[s] = run_bench_shard(s, d0, d1, pages, lut, loff, llen, lit_code, lit_len, dec_lut)
      }
    } else {
      run_bench_par(docs, pages, BENCH_SHARDS, lut, loff, llen, lit_code, lit_len, dec_lut, s_dig)
    }
    let t1: i64 = now_ns() as i64

    let mut dig: u64 = FNV_OFFSET
    for s in 0usize..BENCH_SHARDS {
      if s_dig[s] == 0u64 { stderr_str("phase_pdf_gen bench: shard failed\n"); return 1i32 }
      dig = fnv1a_u64(dig, s_dig[s])
    }
    let ns: u64 = if t1 > t0 { (t1 - t0) as u64 } else { 1u64 }
    let ms_x100: u64 = ns / 10000u64
    let dps: u64 = ((docs as u64) * 1000000000u64) / ns

    stdout_esc(color, "[38;2;168;85;247m")
    stdout_str("bench")
    stdout_esc(color, "[0m")
    stdout_str(" docs=")
    stdout_u64(docs as u64)
    stdout_str(" pages=")
    stdout_u64(pages as u64)
    stdout_str(" jobs=")
    stdout_u64(jobs as u64)
    stdout_str(" inner_ms=")
    stdout_fixed2(ms_x100)
    stdout_str(" docs_per_s=")
    stdout_u64(dps)
    stdout_str(" digest=")
    stdout_hex_u64(dig)
    stdout_str("\n")
    0i32
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_pdf_gen")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure Safe Phase PDF 1.7 Writer, Vector/Table/Chart Engine, FlateDecode Codec & XREF Verifier\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_pdf_gen selftest [--no-color]\n")
  stdout_str("  phase_pdf_gen generate <out.pdf> [--pages N] [--incremental] [--no-color]\n")
  stdout_str("  phase_pdf_gen inspect <in.pdf> [--no-color]\n")
  stdout_str("  phase_pdf_gen verify-xref <in.pdf> [--no-color]\n")
  stdout_str("  phase_pdf_gen render-png <out.png> [--no-color]\n")
  stdout_str("  phase_pdf_gen bench [--docs N] [--pages P] [--jobs J] [--no-color]\n")
  stdout_str("  phase_pdf_gen --help\n")
}

fn main() -> i32 {
  let mut color: bool = !has_no_color_env()
  let argc_i: i64 = cli_arg_count()
  if argc_i < 2i64 { print_help(color); return 0i32 }
  let argc: usize = argc_i as usize

  region mr {
    let mut cmd = alloc<u8>(64usize) in mr
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos1_len: usize = 0usize
    let mut pos_cnt: usize = 0usize
    let mut docs: usize = 3600usize
    let mut pages: usize = 2usize
    let mut jobs: usize = 1usize
    let mut with_incr: bool = false
    let mut have_cmd: bool = false
    let mut cmd_len: usize = 0usize
    let mut tmp_u64 = [0u64]

    let mut ai: usize = 1usize
    while ai < argc {
      let nr: i64 = cli_arg_bytes(ai, tmp)
      if nr < 0i64 { stderr_str("phase_pdf_gen: arg read error\n"); return 2i32 }
      let alen: usize = nr as usize

      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        print_help(color); return 0i32
      } else if arg_eq(tmp, alen, "--incremental") {
        with_incr = true
      } else if arg_eq(tmp, alen, "--docs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_pdf_gen: --docs requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || parse_u64_slice(tmp, 0usize, vn as usize, &mut tmp_u64) != PDF_OK || tmp_u64[0usize] < 1u64 || tmp_u64[0usize] > 1000000u64 {
          stderr_str("phase_pdf_gen: invalid --docs\n"); return 2i32
        }
        docs = tmp_u64[0usize] as usize
      } else if arg_eq(tmp, alen, "--pages") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_pdf_gen: --pages requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || parse_u64_slice(tmp, 0usize, vn as usize, &mut tmp_u64) != PDF_OK || tmp_u64[0usize] < 1u64 || tmp_u64[0usize] > 64u64 {
          stderr_str("phase_pdf_gen: invalid --pages\n"); return 2i32
        }
        pages = tmp_u64[0usize] as usize
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_pdf_gen: --jobs requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || parse_u64_slice(tmp, 0usize, vn as usize, &mut tmp_u64) != PDF_OK || tmp_u64[0usize] < 1u64 || tmp_u64[0usize] > 64u64 {
          stderr_str("phase_pdf_gen: invalid --jobs\n"); return 2i32
        }
        jobs = tmp_u64[0usize] as usize
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_pdf_gen: unknown flag\n"); return 2i32
      } else if !have_cmd {
        if alen > 64usize { stderr_str("phase_pdf_gen: unknown command\n"); return 2i32 }
        copy_bytes(cmd, 0usize, tmp, 0usize, alen)
        cmd_len = alen
        have_cmd = true
      } else {
        if pos_cnt == 0usize && alen < 4095usize {
          copy_bytes(pos1, 0usize, tmp, 0usize, alen)
          pos1_len = alen
          pos_cnt = 1usize
        } else {
          stderr_str("phase_pdf_gen: unexpected positional argument\n"); return 2i32
        }
      }
      ai = ai + 1usize
    }

    if !have_cmd { stderr_str("phase_pdf_gen: missing command\n"); return 2i32 }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos_cnt != 0usize { stderr_str("phase_pdf_gen selftest: unexpected argument\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "generate") {
      if pos_cnt != 1usize { stderr_str("phase_pdf_gen generate: expected <out.pdf>\n"); return 2i32 }
      return cmd_generate(pos1, pos1_len, pages, with_incr, color)
    }
    if arg_eq(cmd, cmd_len, "inspect") {
      if pos_cnt != 1usize { stderr_str("phase_pdf_gen inspect: expected <in.pdf>\n"); return 2i32 }
      return cmd_inspect_or_verify(pos1, pos1_len, false, color)
    }
    if arg_eq(cmd, cmd_len, "verify-xref") {
      if pos_cnt != 1usize { stderr_str("phase_pdf_gen verify-xref: expected <in.pdf>\n"); return 2i32 }
      return cmd_inspect_or_verify(pos1, pos1_len, true, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos_cnt != 1usize { stderr_str("phase_pdf_gen render-png: expected <out.png>\n"); return 2i32 }
      return render_preview_png(pos1, pos1_len, color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos_cnt != 0usize { stderr_str("phase_pdf_gen bench: unexpected argument\n"); return 2i32 }
      return run_bench(docs, pages, jobs, color)
    }
    stderr_str("phase_pdf_gen: unknown command\n")
    2i32
  }
}
