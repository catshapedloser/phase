// phase_jwt: Pure-Phase RFC 7519 JWT + FIPS 180-4 HMAC-SHA256/SHA512 +
// RFC 4648 Branchless Base64URL + Constant-Time Verify + Claims Validator.
//
// Zero external dependencies. Zero unsafe. Zero extern "C". Pure ASCII source.
// SECURITY NOTICE: Educational/engineering implementation in pure Phase.
// NOT independently security-audited for production secrets.

// ============================================================================
// 1. Buffered I/O, Formatting & Phase Quantum ANSI Helpers (--no-color aware)
// ============================================================================

fn stdout_slice(src: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off + len > src.len() { return }
  let _w: i64 = write_stdout_bytes(&src[off..(off + len)])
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
    let n: usize = write_u64_dec_to_buf(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_i64(val: i64) -> () {
  if val < 0i64 {
    stdout_str("-")
    stdout_u64(0u64 - (val as u64))
  } else {
    stdout_u64(val as u64)
  }
}

fn stdout_hex_bytes(src: &[u8], n: usize) -> () {
  if n == 0usize || n > src.len() { return }
  region r {
    let mut b = alloc<u8>(n * 2usize) in r
    for i in 0usize..n {
      let hi: u32 = ((src[i] >> 4u8) & 15u8) as u32
      let lo: u32 = (src[i] & 15u8) as u32
      b[i * 2usize] = if hi < 10u32 { (48u32 + hi) as u8 } else { (87u32 + hi) as u8 }
      b[i * 2usize + 1usize] = if lo < 10u32 { (48u32 + lo) as u8 } else { (87u32 + lo) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..(n * 2usize)])
  }
}

fn stdout_hex_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(8usize) in r
    write_u64_be(b, 0usize, v)
    stdout_hex_bytes(b, 8usize)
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

fn buf_byte(buf: &mut [u8], pos: &mut [usize], b: u8) -> () {
  let p: usize = pos[0usize]
  if p < buf.len() {
    buf[p] = b
    pos[0usize] = p + 1usize
  }
}

fn buf_str(buf: &mut [u8], pos: &mut [usize], s: str) -> () {
  let n: usize = s.len()
  for i in 0usize..n { buf_byte(buf, pos, str_byte(s, i)) }
}

fn buf_i64(buf: &mut [u8], pos: &mut [usize], val: i64) -> () {
  let mut v: u64 = 0u64
  if val < 0i64 {
    buf_byte(buf, pos, 45u8)
    v = 0u64 - (val as u64)
  } else {
    v = val as u64
  }
  let p: usize = pos[0usize]
  let n: usize = write_u64_dec_to_buf(buf, p, v)
  pos[0usize] = p + n
}

fn stderr_str(s: str) -> () {
  region r {
    let n: usize = s.len()
    let cap: usize = if n == 0usize { 1usize } else { n }
    let mut b = alloc<u8>(cap) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    if n > 0usize {
      let _w: i64 = write_stderr_bytes(&b[0usize..n])
    }
  }
}

fn arg_eq(buf: &[u8], len: usize, s: str) -> bool {
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(s, i) { return false }
  }
  true
}

fn bytes_eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool {
  if len != s.len() || off + len > buf.len() { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(s, i) { return false }
  }
  true
}

fn bytes_eq_str_ci(buf: &[u8], off: usize, len: usize, lower_s: str) -> bool {
  if len != lower_s.len() || off + len > buf.len() { return false }
  for i in 0usize..len {
    let mut c: u8 = buf[off + i]
    if c >= 65u8 && c <= 90u8 { c = c + 32u8 }
    if c != str_byte(lower_s, i) { return false }
  }
  true
}

fn bytes_eq_slice(a: &[u8], a_off: usize, a_len: usize, b: &[u8], b_off: usize, b_len: usize) -> bool {
  if a_len != b_len || a_off + a_len > a.len() || b_off + b_len > b.len() { return false }
  for i in 0usize..a_len {
    if a[a_off + i] != b[b_off + i] { return false }
  }
  true
}

fn copy_str_to_buf(s: str, dst: &mut [u8], off: usize) -> usize {
  let n: usize = s.len()
  if off + n > dst.len() { return 0usize }
  for i in 0usize..n {
    dst[off + i] = str_byte(s, i)
  }
  n
}

fn hex_nibble(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  -1i32
}

fn decode_hex_str(s: str, dst: &mut [u8]) -> usize {
  let n: usize = s.len()
  let mut out_len: usize = 0usize
  let mut i: usize = 0usize
  while i + 1usize < n {
    let hi: i32 = hex_nibble(str_byte(s, i))
    let lo: i32 = hex_nibble(str_byte(s, i + 1usize))
    if hi < 0i32 || lo < 0i32 || out_len >= dst.len() { return 0usize }
    dst[out_len] = (((hi << 4i32) | lo) & 255i32) as u8
    out_len = out_len + 1usize
    i = i + 2usize
  }
  out_len
}

fn parse_i64_slice(buf: &[u8], len: usize, ok_out: &mut [u8]) -> i64 {
  ok_out[0usize] = 0u8
  if len == 0usize || len > buf.len() { return 0i64 }
  let mut i: usize = 0usize
  let mut neg: bool = false
  if buf[0usize] == 45u8 {
    neg = true
    i = 1usize
    if len == 1usize { return 0i64 }
  }
  let mut acc: u64 = 0u64
  while i < len {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { return 0i64 }
    let d: u64 = (b - 48u8) as u64
    if acc > 922337203685477580u64 { return 0i64 }
    acc = acc * 10u64 + d
    i = i + 1usize
  }
  if neg {
    if acc > 9223372036854775808u64 { return 0i64 }
    ok_out[0usize] = 1u8
    return (0u64 - acc) as i64
  }
  if acc > 9223372036854775807u64 { return 0i64 }
  ok_out[0usize] = 1u8
  acc as i64
}

fn write_u64_dec_to_buf(dst: &mut [u8], off: usize, val: u64) -> usize {
  if off + 24usize > dst.len() { return 0usize }
  if val == 0u64 {
    dst[off] = 48u8
    return 1usize
  }
  let mut tmp_len: usize = 0usize
  let mut v: u64 = val
  while v > 0u64 {
    dst[off + tmp_len] = (48u64 + (v % 10u64)) as u8
    v = v / 10u64
    tmp_len = tmp_len + 1usize
  }
  let mut l: usize = 0usize
  let mut r: usize = tmp_len - 1usize
  while l < r {
    let t: u8 = dst[off + l]
    dst[off + l] = dst[off + r]
    dst[off + r] = t
    l = l + 1usize
    r = r - 1usize
  }
  tmp_len
}

// ============================================================================
// 2. Constant-Time Primitives
// ============================================================================

fn ct_eq_bytes(a: &[u8], a_off: usize, b: &[u8], b_off: usize, n: usize) -> bool {
  if a_off + n > a.len() || b_off + n > b.len() { return false }
  let mut diff: u32 = 0u32
  for i in 0usize..n {
    diff = diff | ((a[a_off + i] ^ b[b_off + i]) as u32)
  }
  let nz: u32 = (diff | wrapping_sub(0u32, diff)) >> 31u32
  nz == 0u32
}

fn ct_zero_bytes(buf: &mut [u8], off: usize, len: usize) -> () {
  if off + len > buf.len() { return }
  for i in 0usize..len {
    buf[off + i] = 0u8
  }
}

// ============================================================================
// 3. Branchless RFC 4648 Section 5 Base64URL (No Padding, Strict Canonical)
//    Range-rebasing arithmetic inspired by Mula & Lemire (arXiv:1704.00605).
// ============================================================================

fn b64url_enc_sextet(v: u32) -> u8 {
  let c26: u32 = (v + 38u32) >> 6u32
  let c52: u32 = (v + 12u32) >> 6u32
  let c62: u32 = (v + 2u32) >> 6u32
  let c63: u32 = (v + 1u32) >> 6u32
  ((v + 65u32 + c26 * 6u32 + c63 * 49u32) - (c52 * 75u32 + c62 * 13u32)) as u8
}

fn b64url_enc_chunk24(src: &[u8], dst: &mut [u8]) -> ()
  requires src.len() >= 24usize && dst.len() >= 32usize
{
  for q in 0usize..8usize {
    let i: usize = q * 3usize
    let o: usize = q * 4usize
    let b0: u32 = src[i & 31usize] as u32
    let b1: u32 = src[(i + 1usize) & 31usize] as u32
    let b2: u32 = src[(i + 2usize) & 31usize] as u32
    let triple: u32 = (b0 << 16u32) | (b1 << 8u32) | b2
    dst[o & 31usize] = b64url_enc_sextet((triple >> 18u32) & 63u32)
    dst[(o + 1usize) & 31usize] = b64url_enc_sextet((triple >> 12u32) & 63u32)
    dst[(o + 2usize) & 31usize] = b64url_enc_sextet((triple >> 6u32) & 63u32)
    dst[(o + 3usize) & 31usize] = b64url_enc_sextet(triple & 63u32)
  }
}

fn b64url_encode(src: &[u8], src_off: usize, src_len: usize, dst: &mut [u8], dst_off: usize) -> usize {
  let out_need: usize = (src_len / 3usize) * 4usize + (if (src_len % 3usize) == 1usize { 2usize } else if (src_len % 3usize) == 2usize { 3usize } else { 0usize })
  if src_off + src_len > src.len() || dst_off + out_need > dst.len() { return 0usize }
  let mut i: usize = 0usize
  let mut o: usize = dst_off
  while i + 24usize <= src_len {
    let s24 = &src[(src_off + i)..(src_off + i + 24usize)]
    let mut d32 = &mut dst[o..(o + 32usize)]
    if s24.len() >= 24usize && d32.len() >= 32usize {
      b64url_enc_chunk24(s24, d32)
    }
    i = i + 24usize
    o = o + 32usize
  }
  let limit: usize = if src_len >= 3usize { src_len - 2usize } else { 0usize }
  while i < limit {
    let b0: u32 = src[src_off + i] as u32
    let b1: u32 = src[src_off + i + 1usize] as u32
    let b2: u32 = src[src_off + i + 2usize] as u32
    let triple: u32 = (b0 << 16u32) | (b1 << 8u32) | b2
    dst[o] = b64url_enc_sextet((triple >> 18u32) & 63u32)
    dst[o + 1usize] = b64url_enc_sextet((triple >> 12u32) & 63u32)
    dst[o + 2usize] = b64url_enc_sextet((triple >> 6u32) & 63u32)
    dst[o + 3usize] = b64url_enc_sextet(triple & 63u32)
    i = i + 3usize
    o = o + 4usize
  }
  let rem: usize = src_len - i
  if rem == 1usize {
    let b0: u32 = src[src_off + i] as u32
    dst[o] = b64url_enc_sextet((b0 >> 2u32) & 63u32)
    dst[o + 1usize] = b64url_enc_sextet((b0 << 4u32) & 63u32)
    o = o + 2usize
  } else if rem == 2usize {
    let b0: u32 = src[src_off + i] as u32
    let b1: u32 = src[src_off + i + 1usize] as u32
    dst[o] = b64url_enc_sextet((b0 >> 2u32) & 63u32)
    dst[o + 1usize] = b64url_enc_sextet(((b0 << 4u32) | (b1 >> 4u32)) & 63u32)
    dst[o + 2usize] = b64url_enc_sextet((b1 << 2u32) & 63u32)
    o = o + 3usize
  }
  o - dst_off
}

fn b64url_dec_char(c: u32) -> u32 {
  let ua: u32 = (c + 191u32) >> 8u32
  let ub: u32 = (346u32 - c) >> 8u32
  let is_upper: u32 = ua & ub
  let la: u32 = (c + 159u32) >> 8u32
  let lb: u32 = (378u32 - c) >> 8u32
  let is_lower: u32 = la & lb
  let da: u32 = (c + 208u32) >> 8u32
  let db: u32 = (313u32 - c) >> 8u32
  let is_digit: u32 = da & db
  let ma: u32 = (c + 211u32) >> 8u32
  let mb: u32 = (301u32 - c) >> 8u32
  let is_dash: u32 = ma & mb
  let na: u32 = (c + 161u32) >> 8u32
  let nb: u32 = (351u32 - c) >> 8u32
  let is_under: u32 = na & nb
  let valid: u32 = is_upper | is_lower | is_digit | is_dash | is_under
  let v: u32 = (is_upper * ((c + 191u32) & 255u32)) | (is_lower * ((c + 185u32) & 255u32)) | (is_digit * (c + 4u32)) | (is_dash * 62u32) | (is_under * 63u32)
  v | ((1u32 - valid) << 7u32)
}

fn b64url_dec_chunk32(src: &[u8], dst: &mut [u8]) -> u32
  requires src.len() >= 32usize && dst.len() >= 24usize
{
  let mut bad: u32 = 0u32
  for q in 0usize..8usize {
    let i: usize = q * 4usize
    let o: usize = q * 3usize
    let v0: u32 = b64url_dec_char(src[i & 31usize] as u32)
    let v1: u32 = b64url_dec_char(src[(i + 1usize) & 31usize] as u32)
    let v2: u32 = b64url_dec_char(src[(i + 2usize) & 31usize] as u32)
    let v3: u32 = b64url_dec_char(src[(i + 3usize) & 31usize] as u32)
    bad = bad | v0 | v1 | v2 | v3
    let triple: u32 = ((v0 & 63u32) << 18u32) | ((v1 & 63u32) << 12u32) | ((v2 & 63u32) << 6u32) | (v3 & 63u32)
    dst[o & 31usize] = ((triple >> 16u32) & 255u32) as u8
    dst[(o + 1usize) & 31usize] = ((triple >> 8u32) & 255u32) as u8
    dst[(o + 2usize) & 31usize] = (triple & 255u32) as u8
  }
  bad
}

fn b64url_decode(src: &[u8], src_off: usize, src_len: usize, dst: &mut [u8], dst_off: usize, dst_cap: usize) -> i64 {
  let rem: usize = src_len & 3usize
  if rem == 1usize || src_off + src_len > src.len() { return -1i64 }
  let full_quads: usize = src_len >> 2usize
  let need_len: usize = full_quads * 3usize + (if rem == 2usize { 1usize } else if rem == 3usize { 2usize } else { 0usize })
  if need_len > dst_cap || dst_off + need_len > dst.len() { return -1i64 }

  let mut i: usize = 0usize
  let mut o: usize = dst_off
  let mut bad: u32 = 0u32
  let limit: usize = full_quads * 4usize
  while i + 32usize <= limit {
    let s32 = &src[(src_off + i)..(src_off + i + 32usize)]
    let mut d24 = &mut dst[o..(o + 24usize)]
    if s32.len() >= 32usize && d24.len() >= 24usize {
      bad = bad | b64url_dec_chunk32(s32, d24)
    }
    i = i + 32usize
    o = o + 24usize
  }
  while i < limit {
    let v0: u32 = b64url_dec_char(src[src_off + i] as u32)
    let v1: u32 = b64url_dec_char(src[src_off + i + 1usize] as u32)
    let v2: u32 = b64url_dec_char(src[src_off + i + 2usize] as u32)
    let v3: u32 = b64url_dec_char(src[src_off + i + 3usize] as u32)
    bad = bad | v0 | v1 | v2 | v3
    let triple: u32 = ((v0 & 63u32) << 18u32) | ((v1 & 63u32) << 12u32) | ((v2 & 63u32) << 6u32) | (v3 & 63u32)
    dst[o] = ((triple >> 16u32) & 255u32) as u8
    dst[o + 1usize] = ((triple >> 8u32) & 255u32) as u8
    dst[o + 2usize] = (triple & 255u32) as u8
    i = i + 4usize
    o = o + 3usize
  }
  if rem == 2usize {
    let v0: u32 = b64url_dec_char(src[src_off + i] as u32)
    let v1: u32 = b64url_dec_char(src[src_off + i + 1usize] as u32)
    bad = bad | v0 | v1
    if (v1 & 15u32) != 0u32 { bad = bad | 128u32 }
    dst[o] = (((v0 & 63u32) << 2u32) | ((v1 & 63u32) >> 4u32)) as u8
    o = o + 1usize
  } else if rem == 3usize {
    let v0: u32 = b64url_dec_char(src[src_off + i] as u32)
    let v1: u32 = b64url_dec_char(src[src_off + i + 1usize] as u32)
    let v2: u32 = b64url_dec_char(src[src_off + i + 2usize] as u32)
    bad = bad | v0 | v1 | v2
    if (v2 & 3u32) != 0u32 { bad = bad | 128u32 }
    dst[o] = (((v0 & 63u32) << 2u32) | ((v1 & 63u32) >> 4u32)) as u8
    dst[o + 1usize] = ((((v1 & 15u32) << 4u32) | ((v2 & 63u32) >> 2u32)) & 255u32) as u8
    o = o + 2usize
  }
  if (bad & 128u32) != 0u32 { return -1i64 }
  (o - dst_off) as i64
}

// ============================================================================
// 4. Unified Crypto Workspace Layout (Compact Call Signatures, Zero Per-Call Alloc)
//    c32[0..64]  = SHA-256 K,   c32[64..128] = W256,  c32[128..136] = ST256
//    c64[0..80]  = SHA-512 K,   c64[80..160] = W512,  c64[160..168] = ST512
//    cbu[0..256] = tail, cbu[256..384] = kblock, cbu[384..512] = padblk,
//    cbu[512..576] = inner_dig, cbu[576..640] = sig_dec, cbu[640..704] = sig_exp,
//    cbu[704..768] = json key_buf, cbu[768..1280] = json tmp_buf, cbu[1280..1344] = typ_out
// ============================================================================

fn rotr32(x: u32, n: u32) -> u32 {
  let a: u32 = x >> n
  let b: u32 = x << (32u32 - n)
  return a | b
}

fn read_u32_be(buf: &[u8], off: usize) -> u32 {
  if off + 4usize > buf.len() { return 0u32 }
  let b0: u32 = buf[off] as u32
  let b1: u32 = buf[off + 1usize] as u32
  let b2: u32 = buf[off + 2usize] as u32
  let b3: u32 = buf[off + 3usize] as u32
  (b0 << 24u32) | (b1 << 16u32) | (b2 << 8u32) | b3
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 4usize > buf.len() { return }
  buf[off] = ((v >> 24u32) & 255u32) as u8
  buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 3usize] = (v & 255u32) as u8
}

fn rotr64(x: u64, n: u64) -> u64 {
  let a: u64 = x >> n
  let b: u64 = x << (64u64 - n)
  return a | b
}

fn read_u64_be(buf: &[u8], off: usize) -> u64 {
  if off + 8usize > buf.len() { return 0u64 }
  let b0: u64 = buf[off] as u64
  let b1: u64 = buf[off + 1usize] as u64
  let b2: u64 = buf[off + 2usize] as u64
  let b3: u64 = buf[off + 3usize] as u64
  let b4: u64 = buf[off + 4usize] as u64
  let b5: u64 = buf[off + 5usize] as u64
  let b6: u64 = buf[off + 6usize] as u64
  let b7: u64 = buf[off + 7usize] as u64
  (b0 << 56u64) | (b1 << 48u64) | (b2 << 40u64) | (b3 << 32u64) | (b4 << 24u64) | (b5 << 16u64) | (b6 << 8u64) | b7
}

fn write_u64_be(buf: &mut [u8], off: usize, v: u64) -> () {
  if off + 8usize > buf.len() { return }
  buf[off] = ((v >> 56u64) & 255u64) as u8
  buf[off + 1usize] = ((v >> 48u64) & 255u64) as u8
  buf[off + 2usize] = ((v >> 40u64) & 255u64) as u8
  buf[off + 3usize] = ((v >> 32u64) & 255u64) as u8
  buf[off + 4usize] = ((v >> 24u64) & 255u64) as u8
  buf[off + 5usize] = ((v >> 16u64) & 255u64) as u8
  buf[off + 6usize] = ((v >> 8u64) & 255u64) as u8
  buf[off + 7usize] = (v & 255u64) as u8
}

fn init_crypto_tables(c32: &mut [u32], c64: &mut [u64]) -> () {
  if c32.len() < 136usize || c64.len() < 168usize { return }
  // FIPS 180-4 Sec 4.2.2 SHA-256 K[0..64]
  c32[0usize] = 0x428a2f98u32;  c32[1usize] = 0x71374491u32;  c32[2usize] = 0xb5c0fbcfu32;  c32[3usize] = 0xe9b5dba5u32
  c32[4usize] = 0x3956c25bu32;  c32[5usize] = 0x59f111f1u32;  c32[6usize] = 0x923f82a4u32;  c32[7usize] = 0xab1c5ed5u32
  c32[8usize] = 0xd807aa98u32;  c32[9usize] = 0x12835b01u32;  c32[10usize] = 0x243185beu32; c32[11usize] = 0x550c7dc3u32
  c32[12usize] = 0x72be5d74u32; c32[13usize] = 0x80deb1feu32; c32[14usize] = 0x9bdc06a7u32; c32[15usize] = 0xc19bf174u32
  c32[16usize] = 0xe49b69c1u32; c32[17usize] = 0xefbe4786u32; c32[18usize] = 0x0fc19dc6u32; c32[19usize] = 0x240ca1ccu32
  c32[20usize] = 0x2de92c6fu32; c32[21usize] = 0x4a7484aau32; c32[22usize] = 0x5cb0a9dcu32; c32[23usize] = 0x76f988dau32
  c32[24usize] = 0x983e5152u32; c32[25usize] = 0xa831c66du32; c32[26usize] = 0xb00327c8u32; c32[27usize] = 0xbf597fc7u32
  c32[28usize] = 0xc6e00bf3u32; c32[29usize] = 0xd5a79147u32; c32[30usize] = 0x06ca6351u32; c32[31usize] = 0x14292967u32
  c32[32usize] = 0x27b70a85u32; c32[33usize] = 0x2e1b2138u32; c32[34usize] = 0x4d2c6dfcu32; c32[35usize] = 0x53380d13u32
  c32[36usize] = 0x650a7354u32; c32[37usize] = 0x766a0abbu32; c32[38usize] = 0x81c2c92eu32; c32[39usize] = 0x92722c85u32
  c32[40usize] = 0xa2bfe8a1u32; c32[41usize] = 0xa81a664bu32; c32[42usize] = 0xc24b8b70u32; c32[43usize] = 0xc76c51a3u32
  c32[44usize] = 0xd192e819u32; c32[45usize] = 0xd6990624u32; c32[46usize] = 0xf40e3585u32; c32[47usize] = 0x106aa070u32
  c32[48usize] = 0x19a4c116u32; c32[49usize] = 0x1e376c08u32; c32[50usize] = 0x2748774cu32; c32[51usize] = 0x34b0bcb5u32
  c32[52usize] = 0x391c0cb3u32; c32[53usize] = 0x4ed8aa4au32; c32[54usize] = 0x5b9cca4fu32; c32[55usize] = 0x682e6ff3u32
  c32[56usize] = 0x748f82eeu32; c32[57usize] = 0x78a5636fu32; c32[58usize] = 0x84c87814u32; c32[59usize] = 0x8cc70208u32
  c32[60usize] = 0x90befffau32; c32[61usize] = 0xa4506cebu32; c32[62usize] = 0xbef9a3f7u32; c32[63usize] = 0xc67178f2u32

  // FIPS 180-4 Sec 4.2.3 SHA-512 K[0..80]
  c64[0usize] = 0x428a2f98d728ae22u64;  c64[1usize] = 0x7137449123ef65cdu64
  c64[2usize] = 0xb5c0fbcfec4d3b2fu64;  c64[3usize] = 0xe9b5dba58189dbbcu64
  c64[4usize] = 0x3956c25bf348b538u64;  c64[5usize] = 0x59f111f1b605d019u64
  c64[6usize] = 0x923f82a4af194f9bu64;  c64[7usize] = 0xab1c5ed5da6d8118u64
  c64[8usize] = 0xd807aa98a3030242u64;  c64[9usize] = 0x12835b0145706fbeu64
  c64[10usize] = 0x243185be4ee4b28cu64; c64[11usize] = 0x550c7dc3d5ffb4e2u64
  c64[12usize] = 0x72be5d74f27b896fu64; c64[13usize] = 0x80deb1fe3b1696b1u64
  c64[14usize] = 0x9bdc06a725c71235u64; c64[15usize] = 0xc19bf174cf692694u64
  c64[16usize] = 0xe49b69c19ef14ad2u64; c64[17usize] = 0xefbe4786384f25e3u64
  c64[18usize] = 0x0fc19dc68b8cd5b5u64; c64[19usize] = 0x240ca1cc77ac9c65u64
  c64[20usize] = 0x2de92c6f592b0275u64; c64[21usize] = 0x4a7484aa6ea6e483u64
  c64[22usize] = 0x5cb0a9dcbd41fbd4u64; c64[23usize] = 0x76f988da831153b5u64
  c64[24usize] = 0x983e5152ee66dfabu64; c64[25usize] = 0xa831c66d2db43210u64
  c64[26usize] = 0xb00327c898fb213fu64; c64[27usize] = 0xbf597fc7beef0ee4u64
  c64[28usize] = 0xc6e00bf33da88fc2u64; c64[29usize] = 0xd5a79147930aa725u64
  c64[30usize] = 0x06ca6351e003826fu64; c64[31usize] = 0x142929670a0e6e70u64
  c64[32usize] = 0x27b70a8546d22ffcu64; c64[33usize] = 0x2e1b21385c26c926u64
  c64[34usize] = 0x4d2c6dfc5ac42aedu64; c64[35usize] = 0x53380d139d95b3dfu64
  c64[36usize] = 0x650a73548baf63deu64; c64[37usize] = 0x766a0abb3c77b2a8u64
  c64[38usize] = 0x81c2c92e47edaee6u64; c64[39usize] = 0x92722c851482353bu64
  c64[40usize] = 0xa2bfe8a14cf10364u64; c64[41usize] = 0xa81a664bbc423001u64
  c64[42usize] = 0xc24b8b70d0f89791u64; c64[43usize] = 0xc76c51a30654be30u64
  c64[44usize] = 0xd192e819d6ef5218u64; c64[45usize] = 0xd69906245565a910u64
  c64[46usize] = 0xf40e35855771202au64; c64[47usize] = 0x106aa07032bbd1b8u64
  c64[48usize] = 0x19a4c116b8d2d0c8u64; c64[49usize] = 0x1e376c085141ab53u64
  c64[50usize] = 0x2748774cdf8eeb99u64; c64[51usize] = 0x34b0bcb5e19b48a8u64
  c64[52usize] = 0x391c0cb3c5c95a63u64; c64[53usize] = 0x4ed8aa4ae3418acbu64
  c64[54usize] = 0x5b9cca4f7763e373u64; c64[55usize] = 0x682e6ff3d6b2b8a3u64
  c64[56usize] = 0x748f82ee5defb2fcu64; c64[57usize] = 0x78a5636f43172f60u64
  c64[58usize] = 0x84c87814a1f0ab72u64; c64[59usize] = 0x8cc702081a6439ecu64
  c64[60usize] = 0x90befffa23631e28u64; c64[61usize] = 0xa4506cebde82bde9u64
  c64[62usize] = 0xbef9a3f7b2c67915u64; c64[63usize] = 0xc67178f2e372532bu64
  c64[64usize] = 0xca273eceea26619cu64; c64[65usize] = 0xd186b8c721c0c207u64
  c64[66usize] = 0xeada7dd6cde0eb1eu64; c64[67usize] = 0xf57d4f7fee6ed178u64
  c64[68usize] = 0x06f067aa72176fbau64; c64[69usize] = 0x0a637dc5a2c898a6u64
  c64[70usize] = 0x113f9804bef90daeu64; c64[71usize] = 0x1b710b35131c471bu64
  c64[72usize] = 0x28db77f523047d84u64; c64[73usize] = 0x32caab7b40c72493u64
  c64[74usize] = 0x3c9ebe0a15c9bebcu64; c64[75usize] = 0x431d67c49c100d4cu64
  c64[76usize] = 0x4cc5d4becb3e42b6u64; c64[77usize] = 0x597f299cfc657e2au64
  c64[78usize] = 0x5fcb6fab3ad6faecu64; c64[79usize] = 0x6c44198c4a475817u64
}

// ============================================================================
// 5. FIPS 180-4 SHA-256 & HMAC-SHA256 (BCE-Elided Schedule + 8-Round Compress)
// ============================================================================

fn sha256_init_iv(st: &mut [u32]) -> ()
  requires st.len() >= 8usize
{
  st[0usize] = 0x6a09e667u32; st[1usize] = 0xbb67ae85u32
  st[2usize] = 0x3c6ef372u32; st[3usize] = 0xa54ff53au32
  st[4usize] = 0x510e527fu32; st[5usize] = 0x9b05688cu32
  st[6usize] = 0x1f83d9abu32; st[7usize] = 0x5be0cd19u32
}

fn sha256_compress_w(k: &[u32], w: &mut [u32], st: &mut [u32]) -> ()
  requires k.len() >= 64usize && w.len() >= 64usize && st.len() >= 8usize
{
  let mut t: usize = 16usize
  while t < 64usize {
    let x0: u32 = w[(t - 15usize) & 63usize]; let y0: u32 = w[(t - 2usize) & 63usize]
    w[t & 63usize] = wrapping_add(wrapping_add(wrapping_add(w[(t - 16usize) & 63usize], rotr32(x0, 7u32) ^ rotr32(x0, 18u32) ^ (x0 >> 3u32)), w[(t - 7usize) & 63usize]), rotr32(y0, 17u32) ^ rotr32(y0, 19u32) ^ (y0 >> 10u32))
    let x1: u32 = w[(t - 14usize) & 63usize]; let y1: u32 = w[(t - 1usize) & 63usize]
    w[(t + 1usize) & 63usize] = wrapping_add(wrapping_add(wrapping_add(w[(t - 15usize) & 63usize], rotr32(x1, 7u32) ^ rotr32(x1, 18u32) ^ (x1 >> 3u32)), w[(t - 6usize) & 63usize]), rotr32(y1, 17u32) ^ rotr32(y1, 19u32) ^ (y1 >> 10u32))
    let x2: u32 = w[(t - 13usize) & 63usize]; let y2: u32 = w[t & 63usize]
    w[(t + 2usize) & 63usize] = wrapping_add(wrapping_add(wrapping_add(w[(t - 14usize) & 63usize], rotr32(x2, 7u32) ^ rotr32(x2, 18u32) ^ (x2 >> 3u32)), w[(t - 5usize) & 63usize]), rotr32(y2, 17u32) ^ rotr32(y2, 19u32) ^ (y2 >> 10u32))
    let x3: u32 = w[(t - 12usize) & 63usize]; let y3: u32 = w[(t + 1usize) & 63usize]
    w[(t + 3usize) & 63usize] = wrapping_add(wrapping_add(wrapping_add(w[(t - 13usize) & 63usize], rotr32(x3, 7u32) ^ rotr32(x3, 18u32) ^ (x3 >> 3u32)), w[(t - 4usize) & 63usize]), rotr32(y3, 17u32) ^ rotr32(y3, 19u32) ^ (y3 >> 10u32))
    t = t + 4usize
  }
  let mut a: u32 = st[0usize]; let mut b: u32 = st[1usize]
  let mut c: u32 = st[2usize]; let mut d: u32 = st[3usize]
  let mut e: u32 = st[4usize]; let mut f: u32 = st[5usize]
  let mut g: u32 = st[6usize]; let mut h: u32 = st[7usize]
  let mut i: usize = 0usize
  while i < 64usize {
    let t1_0: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), (e & f) ^ ((e ^ 0xffffffffu32) & g)), k[i & 63usize]), w[i & 63usize])
    let t2_0: u32 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) ^ (a & c) ^ (b & c))
    d = wrapping_add(d, t1_0); h = wrapping_add(t1_0, t2_0)
    let t1_1: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32)), (d & e) ^ ((d ^ 0xffffffffu32) & f)), k[(i + 1usize) & 63usize]), w[(i + 1usize) & 63usize])
    let t2_1: u32 = wrapping_add(rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32), (h & a) ^ (h & b) ^ (a & b))
    c = wrapping_add(c, t1_1); g = wrapping_add(t1_1, t2_1)
    let t1_2: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32)), (c & d) ^ ((c ^ 0xffffffffu32) & e)), k[(i + 2usize) & 63usize]), w[(i + 2usize) & 63usize])
    let t2_2: u32 = wrapping_add(rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32), (g & h) ^ (g & a) ^ (h & a))
    b = wrapping_add(b, t1_2); f = wrapping_add(t1_2, t2_2)
    let t1_3: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32)), (b & c) ^ ((b ^ 0xffffffffu32) & d)), k[(i + 3usize) & 63usize]), w[(i + 3usize) & 63usize])
    let t2_3: u32 = wrapping_add(rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32), (f & g) ^ (f & h) ^ (g & h))
    a = wrapping_add(a, t1_3); e = wrapping_add(t1_3, t2_3)
    let t1_4: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32)), (a & b) ^ ((a ^ 0xffffffffu32) & c)), k[(i + 4usize) & 63usize]), w[(i + 4usize) & 63usize])
    let t2_4: u32 = wrapping_add(rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32), (e & f) ^ (e & g) ^ (f & g))
    h = wrapping_add(h, t1_4); d = wrapping_add(t1_4, t2_4)
    let t1_5: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32)), (h & a) ^ ((h ^ 0xffffffffu32) & b)), k[(i + 5usize) & 63usize]), w[(i + 5usize) & 63usize])
    let t2_5: u32 = wrapping_add(rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32), (d & e) ^ (d & f) ^ (e & f))
    g = wrapping_add(g, t1_5); c = wrapping_add(t1_5, t2_5)
    let t1_6: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32)), (g & h) ^ ((g ^ 0xffffffffu32) & a)), k[(i + 6usize) & 63usize]), w[(i + 6usize) & 63usize])
    let t2_6: u32 = wrapping_add(rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32), (c & d) ^ (c & e) ^ (d & e))
    f = wrapping_add(f, t1_6); b = wrapping_add(t1_6, t2_6)
    let t1_7: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32)), (f & g) ^ ((f ^ 0xffffffffu32) & h)), k[(i + 7usize) & 63usize]), w[(i + 7usize) & 63usize])
    let t2_7: u32 = wrapping_add(rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32), (b & c) ^ (b & d) ^ (c & d))
    e = wrapping_add(e, t1_7); a = wrapping_add(t1_7, t2_7)
    i = i + 8usize
  }
  st[0usize] = wrapping_add(st[0usize], a); st[1usize] = wrapping_add(st[1usize], b)
  st[2usize] = wrapping_add(st[2usize], c); st[3usize] = wrapping_add(st[3usize], d)
  st[4usize] = wrapping_add(st[4usize], e); st[5usize] = wrapping_add(st[5usize], f)
  st[6usize] = wrapping_add(st[6usize], g); st[7usize] = wrapping_add(st[7usize], h)
}

fn sha256_compress(k: &[u32], w: &mut [u32], st: &mut [u32], blk: &[u8]) -> ()
  requires k.len() >= 64usize && w.len() >= 64usize && st.len() >= 8usize && blk.len() >= 64usize
{
  for i in 0usize..16usize {
    let o: usize = i * 4usize
    let b0: u32 = blk[o & 63usize] as u32
    let b1: u32 = blk[(o + 1usize) & 63usize] as u32
    let b2: u32 = blk[(o + 2usize) & 63usize] as u32
    let b3: u32 = blk[(o + 3usize) & 63usize] as u32
    w[i] = (b0 << 24u32) | (b1 << 16u32) | (b2 << 8u32) | b3
  }
  sha256_compress_w(k, w, st)
}

fn sha256_ctx(c32: &mut [u32], cbu: &mut [u8], msg: &[u8], msg_off: usize, msg_len: usize, out: &mut [u8], out_off: usize) -> ()
  requires c32.len() >= 136usize && cbu.len() >= 256usize
{
  region sr {
    let mut k = alloc<u32>(64usize) in sr
    let mut w = alloc<u32>(64usize) in sr
    let mut st = alloc<u32>(8usize) in sr
    let mut blk = alloc<u8>(64usize) in sr
    for i in 0usize..64usize { k[i] = c32[i] }
    sha256_init_iv(st)
    let mut off: usize = 0usize
    while off + 64usize <= msg_len {
      let mb = &msg[(msg_off + off)..(msg_off + off + 64usize)]
      if mb.len() >= 64usize {
        sha256_compress(k, w, st, mb)
      }
      off = off + 64usize
    }
    let rem: usize = msg_len - off
    let pad_blocks: usize = if rem + 9usize <= 64usize { 64usize } else { 128usize }
    for i in 0usize..pad_blocks { cbu[i & 127usize] = 0u8 }
    for i in 0usize..rem { cbu[i & 127usize] = msg[msg_off + off + i] }
    cbu[rem & 127usize] = 0x80u8
    let total_bits: u64 = (msg_len as u64) * 8u64
    write_u32_be(cbu, pad_blocks - 8usize, ((total_bits >> 32u64) & 0xffffffffu64) as u32)
    write_u32_be(cbu, pad_blocks - 4usize, (total_bits & 0xffffffffu64) as u32)
    for i in 0usize..64usize { blk[i] = cbu[i] }
    sha256_compress(k, w, st, blk)
    if pad_blocks == 128usize {
      for i in 0usize..64usize { blk[i] = cbu[64usize + i] }
      sha256_compress(k, w, st, blk)
    }
    for i in 0usize..8usize {
      c32[128usize + i] = st[i]
      write_u32_be(out, out_off + i * 4usize, st[i])
    }
  }
}

fn hmac_sha256_ctx(c32: &mut [u32], cbu: &mut [u8], key: &[u8], key_len: usize, msg: &[u8], msg_off: usize, msg_len: usize, out: &mut [u8], out_off: usize) -> ()
  requires c32.len() >= 136usize && cbu.len() >= 576usize
{
  if key_len > 64usize {
    sha256_ctx(c32, cbu, key, 0usize, key_len, out, out_off)
    for i in 0usize..32usize { cbu[256usize + i] = out[out_off + i] }
    for i in 32usize..64usize { cbu[256usize + i] = 0u8 }
  } else {
    for i in 0usize..key_len { cbu[256usize + i] = key[i] }
    for i in key_len..64usize { cbu[256usize + i] = 0u8 }
  }
  region sr {
    let mut k = alloc<u32>(64usize) in sr
    let mut w = alloc<u32>(64usize) in sr
    let mut st = alloc<u32>(8usize) in sr
    let mut blk = alloc<u8>(64usize) in sr
    for i in 0usize..64usize { k[i] = c32[i] }
    for i in 0usize..64usize {
      let b: u8 = cbu[256usize + i] ^ 0x36u8
      cbu[384usize + i] = b
      blk[i] = b
    }
    sha256_init_iv(st)
    sha256_compress(k, w, st, blk)
    let mut off: usize = 0usize
    while off + 64usize <= msg_len {
      let mb = &msg[(msg_off + off)..(msg_off + off + 64usize)]
      if mb.len() >= 64usize {
        sha256_compress(k, w, st, mb)
      }
      off = off + 64usize
    }
    let rem: usize = msg_len - off
    let pad_blocks: usize = if rem + 9usize <= 64usize { 64usize } else { 128usize }
    for i in 0usize..rem { cbu[i & 127usize] = msg[msg_off + off + i] }
    cbu[rem & 127usize] = 0x80u8
    let zstart: usize = rem + 1usize
    for i in zstart..(pad_blocks - 8usize) { cbu[i & 127usize] = 0u8 }
    let total_bits: u64 = ((64usize + msg_len) as u64) * 8u64
    write_u32_be(cbu, pad_blocks - 8usize, ((total_bits >> 32u64) & 0xffffffffu64) as u32)
    write_u32_be(cbu, pad_blocks - 4usize, (total_bits & 0xffffffffu64) as u32)
    for i in 0usize..64usize { blk[i] = cbu[i] }
    sha256_compress(k, w, st, blk)
    if pad_blocks == 128usize {
      for i in 0usize..64usize { blk[i] = cbu[64usize + i] }
      sha256_compress(k, w, st, blk)
    }
    let h0: u32 = st[0usize]; let h1: u32 = st[1usize]
    let h2: u32 = st[2usize]; let h3: u32 = st[3usize]
    let h4: u32 = st[4usize]; let h5: u32 = st[5usize]
    let h6: u32 = st[6usize]; let h7: u32 = st[7usize]

    for i in 0usize..64usize {
      let b: u8 = cbu[384usize + i] ^ 0x6au8
      cbu[384usize + i] = b
      blk[i] = b
    }
    sha256_init_iv(st)
    sha256_compress(k, w, st, blk)
    w[0usize] = h0; w[1usize] = h1; w[2usize] = h2; w[3usize] = h3
    w[4usize] = h4; w[5usize] = h5; w[6usize] = h6; w[7usize] = h7
    w[8usize] = 0x80000000u32
    w[9usize] = 0u32; w[10usize] = 0u32; w[11usize] = 0u32
    w[12usize] = 0u32; w[13usize] = 0u32; w[14usize] = 0u32
    w[15usize] = 768u32
    sha256_compress_w(k, w, st)
    for i in 0usize..8usize {
      let v: u32 = st[i]
      c32[128usize + i] = v
      let o: usize = out_off + i * 4usize
      if o + 4usize <= out.len() {
        out[o] = ((v >> 24u32) & 255u32) as u8
        out[o + 1usize] = ((v >> 16u32) & 255u32) as u8
        out[o + 2usize] = ((v >> 8u32) & 255u32) as u8
        out[o + 3usize] = (v & 255u32) as u8
      }
    }
  }
  ct_zero_bytes(cbu, 256usize, 64usize)
  ct_zero_bytes(cbu, 384usize, 64usize)
}

// RFC 2104 precomputed key-pad midstates: ip_st[0..8], op_st[0..8].
fn hmac_sha256_prepare(c32: &mut [u32], cbu: &mut [u8], key: &[u8], key_len: usize, ip_st: &mut [u32], op_st: &mut [u32]) -> ()
  requires c32.len() >= 136usize && cbu.len() >= 576usize && ip_st.len() >= 8usize && op_st.len() >= 8usize
{
  if key_len > 64usize {
    region tr {
      let mut htmp = alloc<u8>(32usize) in tr
      sha256_ctx(c32, cbu, key, 0usize, key_len, htmp, 0usize)
      for i in 0usize..32usize { cbu[256usize + i] = htmp[i] }
    }
    for i in 32usize..64usize { cbu[256usize + i] = 0u8 }
  } else {
    for i in 0usize..key_len { cbu[256usize + i] = key[i] }
    for i in key_len..64usize { cbu[256usize + i] = 0u8 }
  }
  region sr {
    let mut k = alloc<u32>(64usize) in sr
    let mut w = alloc<u32>(64usize) in sr
    let mut blk = alloc<u8>(64usize) in sr
    for i in 0usize..64usize { k[i] = c32[i] }
    for i in 0usize..64usize {
      let b: u8 = cbu[256usize + i] ^ 0x36u8
      cbu[384usize + i] = b
      blk[i] = b
    }
    sha256_init_iv(ip_st)
    sha256_compress(k, w, ip_st, blk)
    for i in 0usize..64usize {
      let b: u8 = cbu[384usize + i] ^ 0x6au8
      cbu[384usize + i] = b
      blk[i] = b
    }
    sha256_init_iv(op_st)
    sha256_compress(k, w, op_st, blk)
  }
  ct_zero_bytes(cbu, 256usize, 64usize)
  ct_zero_bytes(cbu, 384usize, 64usize)
}

fn hmac_sha256_cached(c32: &mut [u32], cbu: &mut [u8], ip_st: &[u32], op_st: &[u32], msg: &[u8], msg_off: usize, msg_len: usize, out: &mut [u8], out_off: usize) -> ()
  requires c32.len() >= 136usize && cbu.len() >= 256usize && ip_st.len() >= 8usize && op_st.len() >= 8usize
{
  region sr {
    let mut k = alloc<u32>(64usize) in sr
    let mut w = alloc<u32>(64usize) in sr
    let mut st = alloc<u32>(8usize) in sr
    let mut blk = alloc<u8>(64usize) in sr
    for i in 0usize..64usize { k[i] = c32[i] }
    for i in 0usize..8usize { st[i] = ip_st[i] }
    let mut off: usize = 0usize
    while off + 64usize <= msg_len {
      let mb = &msg[(msg_off + off)..(msg_off + off + 64usize)]
      if mb.len() >= 64usize {
        sha256_compress(k, w, st, mb)
      }
      off = off + 64usize
    }
    let rem: usize = msg_len - off
    let pad_blocks: usize = if rem + 9usize <= 64usize { 64usize } else { 128usize }
    for i in 0usize..rem { cbu[i & 127usize] = msg[msg_off + off + i] }
    cbu[rem & 127usize] = 0x80u8
    let zstart: usize = rem + 1usize
    for i in zstart..(pad_blocks - 8usize) { cbu[i & 127usize] = 0u8 }
    let total_bits: u64 = ((64usize + msg_len) as u64) * 8u64
    write_u32_be(cbu, pad_blocks - 8usize, ((total_bits >> 32u64) & 0xffffffffu64) as u32)
    write_u32_be(cbu, pad_blocks - 4usize, (total_bits & 0xffffffffu64) as u32)
    for i in 0usize..64usize { blk[i] = cbu[i] }
    sha256_compress(k, w, st, blk)
    if pad_blocks == 128usize {
      for i in 0usize..64usize { blk[i] = cbu[64usize + i] }
      sha256_compress(k, w, st, blk)
    }
    for i in 0usize..8usize { w[i] = st[i] }
    w[8usize] = 0x80000000u32
    w[9usize] = 0u32; w[10usize] = 0u32; w[11usize] = 0u32
    w[12usize] = 0u32; w[13usize] = 0u32; w[14usize] = 0u32
    w[15usize] = 768u32
    for i in 0usize..8usize { st[i] = op_st[i] }
    sha256_compress_w(k, w, st)
    for i in 0usize..8usize {
      let v: u32 = st[i]
      c32[128usize + i] = v
      let o: usize = out_off + i * 4usize
      if o + 4usize <= out.len() {
        out[o] = ((v >> 24u32) & 255u32) as u8
        out[o + 1usize] = ((v >> 16u32) & 255u32) as u8
        out[o + 2usize] = ((v >> 8u32) & 255u32) as u8
        out[o + 3usize] = (v & 255u32) as u8
      }
    }
  }
}

// ============================================================================
// 6. FIPS 180-4 SHA-512 & HMAC-SHA512 (BCE-Elided Schedule + 8-Round Compress)
// ============================================================================

fn sha512_init_iv(st: &mut [u64]) -> ()
  requires st.len() >= 8usize
{
  st[0usize] = 0x6a09e667f3bcc908u64; st[1usize] = 0xbb67ae8584caa73bu64
  st[2usize] = 0x3c6ef372fe94f82bu64; st[3usize] = 0xa54ff53a5f1d36f1u64
  st[4usize] = 0x510e527fade682d1u64; st[5usize] = 0x9b05688c2b3e6c1fu64
  st[6usize] = 0x1f83d9abfb41bd6bu64; st[7usize] = 0x5be0cd19137e2179u64
}

fn sha512_compress_w(k: &[u64], w: &mut [u64], st: &mut [u64]) -> ()
  requires k.len() >= 128usize && w.len() >= 128usize && st.len() >= 8usize
{
  let mut t: usize = 16usize
  while t < 80usize {
    let x0: u64 = w[(t - 15usize) & 127usize]; let y0: u64 = w[(t - 2usize) & 127usize]
    w[t & 127usize] = wrapping_add(wrapping_add(wrapping_add(w[(t - 16usize) & 127usize], rotr64(x0, 1u64) ^ rotr64(x0, 8u64) ^ (x0 >> 7u64)), w[(t - 7usize) & 127usize]), rotr64(y0, 19u64) ^ rotr64(y0, 61u64) ^ (y0 >> 6u64))
    let x1: u64 = w[(t - 14usize) & 127usize]; let y1: u64 = w[(t - 1usize) & 127usize]
    w[(t + 1usize) & 127usize] = wrapping_add(wrapping_add(wrapping_add(w[(t - 15usize) & 127usize], rotr64(x1, 1u64) ^ rotr64(x1, 8u64) ^ (x1 >> 7u64)), w[(t - 6usize) & 127usize]), rotr64(y1, 19u64) ^ rotr64(y1, 61u64) ^ (y1 >> 6u64))
    let x2: u64 = w[(t - 13usize) & 127usize]; let y2: u64 = w[t & 127usize]
    w[(t + 2usize) & 127usize] = wrapping_add(wrapping_add(wrapping_add(w[(t - 14usize) & 127usize], rotr64(x2, 1u64) ^ rotr64(x2, 8u64) ^ (x2 >> 7u64)), w[(t - 5usize) & 127usize]), rotr64(y2, 19u64) ^ rotr64(y2, 61u64) ^ (y2 >> 6u64))
    let x3: u64 = w[(t - 12usize) & 127usize]; let y3: u64 = w[(t + 1usize) & 127usize]
    w[(t + 3usize) & 127usize] = wrapping_add(wrapping_add(wrapping_add(w[(t - 13usize) & 127usize], rotr64(x3, 1u64) ^ rotr64(x3, 8u64) ^ (x3 >> 7u64)), w[(t - 4usize) & 127usize]), rotr64(y3, 19u64) ^ rotr64(y3, 61u64) ^ (y3 >> 6u64))
    t = t + 4usize
  }

  let mut a: u64 = st[0usize]; let mut b: u64 = st[1usize]
  let mut c: u64 = st[2usize]; let mut d: u64 = st[3usize]
  let mut e: u64 = st[4usize]; let mut f: u64 = st[5usize]
  let mut g: u64 = st[6usize]; let mut h: u64 = st[7usize]

  let mut i: usize = 0usize
  while i < 80usize {
    let t1_0: u64 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr64(e, 14u64) ^ rotr64(e, 18u64) ^ rotr64(e, 41u64)), (e & f) ^ ((e ^ 0xffffffffffffffffu64) & g)), k[i & 127usize]), w[i & 127usize])
    let t2_0: u64 = wrapping_add(rotr64(a, 28u64) ^ rotr64(a, 34u64) ^ rotr64(a, 39u64), (a & b) ^ (a & c) ^ (b & c))
    d = wrapping_add(d, t1_0); h = wrapping_add(t1_0, t2_0)
    let t1_1: u64 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, rotr64(d, 14u64) ^ rotr64(d, 18u64) ^ rotr64(d, 41u64)), (d & e) ^ ((d ^ 0xffffffffffffffffu64) & f)), k[(i + 1usize) & 127usize]), w[(i + 1usize) & 127usize])
    let t2_1: u64 = wrapping_add(rotr64(h, 28u64) ^ rotr64(h, 34u64) ^ rotr64(h, 39u64), (h & a) ^ (h & b) ^ (a & b))
    c = wrapping_add(c, t1_1); g = wrapping_add(t1_1, t2_1)
    let t1_2: u64 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, rotr64(c, 14u64) ^ rotr64(c, 18u64) ^ rotr64(c, 41u64)), (c & d) ^ ((c ^ 0xffffffffffffffffu64) & e)), k[(i + 2usize) & 127usize]), w[(i + 2usize) & 127usize])
    let t2_2: u64 = wrapping_add(rotr64(g, 28u64) ^ rotr64(g, 34u64) ^ rotr64(g, 39u64), (g & h) ^ (g & a) ^ (h & a))
    b = wrapping_add(b, t1_2); f = wrapping_add(t1_2, t2_2)
    let t1_3: u64 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotr64(b, 14u64) ^ rotr64(b, 18u64) ^ rotr64(b, 41u64)), (b & c) ^ ((b ^ 0xffffffffffffffffu64) & d)), k[(i + 3usize) & 127usize]), w[(i + 3usize) & 127usize])
    let t2_3: u64 = wrapping_add(rotr64(f, 28u64) ^ rotr64(f, 34u64) ^ rotr64(f, 39u64), (f & g) ^ (f & h) ^ (g & h))
    a = wrapping_add(a, t1_3); e = wrapping_add(t1_3, t2_3)
    let t1_4: u64 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotr64(a, 14u64) ^ rotr64(a, 18u64) ^ rotr64(a, 41u64)), (a & b) ^ ((a ^ 0xffffffffffffffffu64) & c)), k[(i + 4usize) & 127usize]), w[(i + 4usize) & 127usize])
    let t2_4: u64 = wrapping_add(rotr64(e, 28u64) ^ rotr64(e, 34u64) ^ rotr64(e, 39u64), (e & f) ^ (e & g) ^ (f & g))
    h = wrapping_add(h, t1_4); d = wrapping_add(t1_4, t2_4)
    let t1_5: u64 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotr64(h, 14u64) ^ rotr64(h, 18u64) ^ rotr64(h, 41u64)), (h & a) ^ ((h ^ 0xffffffffffffffffu64) & b)), k[(i + 5usize) & 127usize]), w[(i + 5usize) & 127usize])
    let t2_5: u64 = wrapping_add(rotr64(d, 28u64) ^ rotr64(d, 34u64) ^ rotr64(d, 39u64), (d & e) ^ (d & f) ^ (e & f))
    g = wrapping_add(g, t1_5); c = wrapping_add(t1_5, t2_5)
    let t1_6: u64 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotr64(g, 14u64) ^ rotr64(g, 18u64) ^ rotr64(g, 41u64)), (g & h) ^ ((g ^ 0xffffffffffffffffu64) & a)), k[(i + 6usize) & 127usize]), w[(i + 6usize) & 127usize])
    let t2_6: u64 = wrapping_add(rotr64(c, 28u64) ^ rotr64(c, 34u64) ^ rotr64(c, 39u64), (c & d) ^ (c & e) ^ (d & e))
    f = wrapping_add(f, t1_6); b = wrapping_add(t1_6, t2_6)
    let t1_7: u64 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotr64(f, 14u64) ^ rotr64(f, 18u64) ^ rotr64(f, 41u64)), (f & g) ^ ((f ^ 0xffffffffffffffffu64) & h)), k[(i + 7usize) & 127usize]), w[(i + 7usize) & 127usize])
    let t2_7: u64 = wrapping_add(rotr64(b, 28u64) ^ rotr64(b, 34u64) ^ rotr64(b, 39u64), (b & c) ^ (b & d) ^ (c & d))
    e = wrapping_add(e, t1_7); a = wrapping_add(t1_7, t2_7)
    i = i + 8usize
  }

  st[0usize] = wrapping_add(st[0usize], a); st[1usize] = wrapping_add(st[1usize], b)
  st[2usize] = wrapping_add(st[2usize], c); st[3usize] = wrapping_add(st[3usize], d)
  st[4usize] = wrapping_add(st[4usize], e); st[5usize] = wrapping_add(st[5usize], f)
  st[6usize] = wrapping_add(st[6usize], g); st[7usize] = wrapping_add(st[7usize], h)
}

fn sha512_compress(k: &[u64], w: &mut [u64], st: &mut [u64], blk: &[u8]) -> ()
  requires k.len() >= 128usize && w.len() >= 128usize && st.len() >= 8usize && blk.len() >= 128usize
{
  for i in 0usize..16usize {
    let o: usize = i * 8usize
    let b0: u64 = blk[o & 127usize] as u64
    let b1: u64 = blk[(o + 1usize) & 127usize] as u64
    let b2: u64 = blk[(o + 2usize) & 127usize] as u64
    let b3: u64 = blk[(o + 3usize) & 127usize] as u64
    let b4: u64 = blk[(o + 4usize) & 127usize] as u64
    let b5: u64 = blk[(o + 5usize) & 127usize] as u64
    let b6: u64 = blk[(o + 6usize) & 127usize] as u64
    let b7: u64 = blk[(o + 7usize) & 127usize] as u64
    w[i] = (b0 << 56u64) | (b1 << 48u64) | (b2 << 40u64) | (b3 << 32u64) | (b4 << 24u64) | (b5 << 16u64) | (b6 << 8u64) | b7
  }
  sha512_compress_w(k, w, st)
}

fn sha512_ctx(c64: &mut [u64], cbu: &mut [u8], msg: &[u8], msg_off: usize, msg_len: usize, out: &mut [u8], out_off: usize) -> ()
  requires c64.len() >= 264usize && cbu.len() >= 256usize
{
  region sr {
    let mut k = alloc<u64>(128usize) in sr
    let mut w = alloc<u64>(128usize) in sr
    let mut st = alloc<u64>(8usize) in sr
    let mut blk = alloc<u8>(128usize) in sr
    for i in 0usize..128usize { k[i] = c64[i] }
    sha512_init_iv(st)
    let mut off: usize = 0usize
    while off + 128usize <= msg_len {
      let mb = &msg[(msg_off + off)..(msg_off + off + 128usize)]
      if mb.len() >= 128usize {
        sha512_compress(k, w, st, mb)
      }
      off = off + 128usize
    }
    let rem: usize = msg_len - off
    let pad_blocks: usize = if rem + 17usize <= 128usize { 128usize } else { 256usize }
    for i in 0usize..pad_blocks { cbu[i & 255usize] = 0u8 }
    for i in 0usize..rem { cbu[i & 255usize] = msg[msg_off + off + i] }
    cbu[rem & 255usize] = 0x80u8
    let total_bytes: u64 = msg_len as u64
    let hi_bits: u64 = total_bytes >> 61u64
    let lo_bits: u64 = total_bytes << 3u64
    write_u64_be(cbu, pad_blocks - 16usize, hi_bits)
    write_u64_be(cbu, pad_blocks - 8usize, lo_bits)
    for i in 0usize..128usize { blk[i] = cbu[i] }
    sha512_compress(k, w, st, blk)
    if pad_blocks == 256usize {
      for i in 0usize..128usize { blk[i] = cbu[128usize + i] }
      sha512_compress(k, w, st, blk)
    }
    for i in 0usize..8usize {
      c64[256usize + i] = st[i]
      write_u64_be(out, out_off + i * 8usize, st[i])
    }
  }
}

fn hmac_sha512_ctx(c64: &mut [u64], cbu: &mut [u8], key: &[u8], key_len: usize, msg: &[u8], msg_off: usize, msg_len: usize, out: &mut [u8], out_off: usize) -> ()
  requires c64.len() >= 264usize && cbu.len() >= 576usize
{
  if key_len > 128usize {
    sha512_ctx(c64, cbu, key, 0usize, key_len, out, out_off)
    for i in 0usize..64usize { cbu[256usize + i] = out[out_off + i] }
    for i in 64usize..128usize { cbu[256usize + i] = 0u8 }
  } else {
    for i in 0usize..key_len { cbu[256usize + i] = key[i] }
    for i in key_len..128usize { cbu[256usize + i] = 0u8 }
  }
  region sr {
    let mut k = alloc<u64>(128usize) in sr
    let mut w = alloc<u64>(128usize) in sr
    let mut st = alloc<u64>(8usize) in sr
    let mut blk = alloc<u8>(128usize) in sr
    for i in 0usize..128usize { k[i] = c64[i] }
    for i in 0usize..128usize {
      let b: u8 = cbu[256usize + i] ^ 0x36u8
      cbu[384usize + i] = b
      blk[i] = b
    }
    sha512_init_iv(st)
    sha512_compress(k, w, st, blk)
    let mut off: usize = 0usize
    while off + 128usize <= msg_len {
      let mb = &msg[(msg_off + off)..(msg_off + off + 128usize)]
      if mb.len() >= 128usize {
        sha512_compress(k, w, st, mb)
      }
      off = off + 128usize
    }
    let rem: usize = msg_len - off
    let pad_blocks: usize = if rem + 17usize <= 128usize { 128usize } else { 256usize }
    for i in 0usize..rem { cbu[i & 255usize] = msg[msg_off + off + i] }
    cbu[rem & 255usize] = 0x80u8
    let zstart: usize = rem + 1usize
    for i in zstart..(pad_blocks - 16usize) { cbu[i & 255usize] = 0u8 }
    let total_bytes: u64 = (128usize + msg_len) as u64
    let hi_bits: u64 = total_bytes >> 61u64
    let lo_bits: u64 = total_bytes << 3u64
    write_u64_be(cbu, pad_blocks - 16usize, hi_bits)
    write_u64_be(cbu, pad_blocks - 8usize, lo_bits)
    for i in 0usize..128usize { blk[i] = cbu[i] }
    sha512_compress(k, w, st, blk)
    if pad_blocks == 256usize {
      for i in 0usize..128usize { blk[i] = cbu[128usize + i] }
      sha512_compress(k, w, st, blk)
    }
    let h0: u64 = st[0usize]; let h1: u64 = st[1usize]
    let h2: u64 = st[2usize]; let h3: u64 = st[3usize]
    let h4: u64 = st[4usize]; let h5: u64 = st[5usize]
    let h6: u64 = st[6usize]; let h7: u64 = st[7usize]

    for i in 0usize..128usize {
      let b: u8 = cbu[384usize + i] ^ 0x6au8
      cbu[384usize + i] = b
      blk[i] = b
    }
    sha512_init_iv(st)
    sha512_compress(k, w, st, blk)
    w[0usize] = h0; w[1usize] = h1; w[2usize] = h2; w[3usize] = h3
    w[4usize] = h4; w[5usize] = h5; w[6usize] = h6; w[7usize] = h7
    w[8usize] = 0x8000000000000000u64
    w[9usize] = 0u64; w[10usize] = 0u64; w[11usize] = 0u64
    w[12usize] = 0u64; w[13usize] = 0u64; w[14usize] = 0u64
    w[15usize] = 1536u64
    sha512_compress_w(k, w, st)
    for i in 0usize..8usize {
      let v: u64 = st[i]
      c64[256usize + i] = v
      let o: usize = out_off + i * 8usize
      if o + 8usize <= out.len() {
        out[o] = ((v >> 56u64) & 255u64) as u8
        out[o + 1usize] = ((v >> 48u64) & 255u64) as u8
        out[o + 2usize] = ((v >> 40u64) & 255u64) as u8
        out[o + 3usize] = ((v >> 32u64) & 255u64) as u8
        out[o + 4usize] = ((v >> 24u64) & 255u64) as u8
        out[o + 5usize] = ((v >> 16u64) & 255u64) as u8
        out[o + 6usize] = ((v >> 8u64) & 255u64) as u8
        out[o + 7usize] = (v & 255u64) as u8
      }
    }
  }
  ct_zero_bytes(cbu, 256usize, 128usize)
  ct_zero_bytes(cbu, 384usize, 128usize)
}

// RFC 2104 precomputed key-pad midstates: ip_st[0..8], op_st[0..8].
fn hmac_sha512_prepare(c64: &mut [u64], cbu: &mut [u8], key: &[u8], key_len: usize, ip_st: &mut [u64], op_st: &mut [u64]) -> ()
  requires c64.len() >= 264usize && cbu.len() >= 576usize && ip_st.len() >= 8usize && op_st.len() >= 8usize
{
  if key_len > 128usize {
    region tr {
      let mut htmp = alloc<u8>(64usize) in tr
      sha512_ctx(c64, cbu, key, 0usize, key_len, htmp, 0usize)
      for i in 0usize..64usize { cbu[256usize + i] = htmp[i] }
    }
    for i in 64usize..128usize { cbu[256usize + i] = 0u8 }
  } else {
    for i in 0usize..key_len { cbu[256usize + i] = key[i] }
    for i in key_len..128usize { cbu[256usize + i] = 0u8 }
  }
  region sr {
    let mut k = alloc<u64>(128usize) in sr
    let mut w = alloc<u64>(128usize) in sr
    let mut blk = alloc<u8>(128usize) in sr
    for i in 0usize..128usize { k[i] = c64[i] }
    for i in 0usize..128usize {
      let b: u8 = cbu[256usize + i] ^ 0x36u8
      cbu[384usize + i] = b
      blk[i] = b
    }
    sha512_init_iv(ip_st)
    sha512_compress(k, w, ip_st, blk)
    for i in 0usize..128usize {
      let b: u8 = cbu[384usize + i] ^ 0x6au8
      cbu[384usize + i] = b
      blk[i] = b
    }
    sha512_init_iv(op_st)
    sha512_compress(k, w, op_st, blk)
  }
  ct_zero_bytes(cbu, 256usize, 128usize)
  ct_zero_bytes(cbu, 384usize, 128usize)
}

fn hmac_sha512_cached(c64: &mut [u64], cbu: &mut [u8], ip_st: &[u64], op_st: &[u64], msg: &[u8], msg_off: usize, msg_len: usize, out: &mut [u8], out_off: usize) -> ()
  requires c64.len() >= 264usize && cbu.len() >= 256usize && ip_st.len() >= 8usize && op_st.len() >= 8usize
{
  region sr {
    let mut k = alloc<u64>(128usize) in sr
    let mut w = alloc<u64>(128usize) in sr
    let mut st = alloc<u64>(8usize) in sr
    let mut blk = alloc<u8>(128usize) in sr
    for i in 0usize..128usize { k[i] = c64[i] }
    for i in 0usize..8usize { st[i] = ip_st[i] }
    let mut off: usize = 0usize
    while off + 128usize <= msg_len {
      let mb = &msg[(msg_off + off)..(msg_off + off + 128usize)]
      if mb.len() >= 128usize {
        sha512_compress(k, w, st, mb)
      }
      off = off + 128usize
    }
    let rem: usize = msg_len - off
    let pad_blocks: usize = if rem + 17usize <= 128usize { 128usize } else { 256usize }
    for i in 0usize..rem { cbu[i & 255usize] = msg[msg_off + off + i] }
    cbu[rem & 255usize] = 0x80u8
    let zstart: usize = rem + 1usize
    for i in zstart..(pad_blocks - 16usize) { cbu[i & 255usize] = 0u8 }
    let total_bytes: u64 = (128usize + msg_len) as u64
    write_u64_be(cbu, pad_blocks - 16usize, total_bytes >> 61u64)
    write_u64_be(cbu, pad_blocks - 8usize, total_bytes << 3u64)
    for i in 0usize..128usize { blk[i] = cbu[i] }
    sha512_compress(k, w, st, blk)
    if pad_blocks == 256usize {
      for i in 0usize..128usize { blk[i] = cbu[128usize + i] }
      sha512_compress(k, w, st, blk)
    }
    for i in 0usize..8usize { w[i] = st[i] }
    w[8usize] = 0x8000000000000000u64
    w[9usize] = 0u64; w[10usize] = 0u64; w[11usize] = 0u64
    w[12usize] = 0u64; w[13usize] = 0u64; w[14usize] = 0u64
    w[15usize] = 1536u64
    for i in 0usize..8usize { st[i] = op_st[i] }
    sha512_compress_w(k, w, st)
    for i in 0usize..8usize {
      let v: u64 = st[i]
      c64[256usize + i] = v
      let o: usize = out_off + i * 8usize
      if o + 8usize <= out.len() {
        out[o] = ((v >> 56u64) & 255u64) as u8
        out[o + 1usize] = ((v >> 48u64) & 255u64) as u8
        out[o + 2usize] = ((v >> 40u64) & 255u64) as u8
        out[o + 3usize] = ((v >> 32u64) & 255u64) as u8
        out[o + 4usize] = ((v >> 24u64) & 255u64) as u8
        out[o + 5usize] = ((v >> 16u64) & 255u64) as u8
        out[o + 6usize] = ((v >> 8u64) & 255u64) as u8
        out[o + 7usize] = (v & 255u64) as u8
      }
    }
  }
}

// ============================================================================
// 7. Zero-Alloc RFC 8259 JSON Parser & RFC 7519 Header/Claims Validator
// ============================================================================

fn is_valid_utf8(buf: &[u8], len: usize) -> bool {
  if len > buf.len() { return false }
  let mut i: usize = 0usize
  while i < len {
    let b0: u8 = buf[i]
    if b0 < 0x80u8 {
      i = i + 1usize
      while i < len && buf[i] < 0x80u8 { i = i + 1usize }
    } else if b0 >= 0xc2u8 && b0 <= 0xdfu8 {
      if i + 1usize >= len { return false }
      let b1: u8 = buf[i + 1usize]
      if (b1 & 0xc0u8) != 0x80u8 { return false }
      i = i + 2usize
    } else if b0 >= 0xe0u8 && b0 <= 0xefu8 {
      if i + 2usize >= len { return false }
      let b1: u8 = buf[i + 1usize]
      let b2: u8 = buf[i + 2usize]
      if (b1 & 0xc0u8) != 0x80u8 || (b2 & 0xc0u8) != 0x80u8 { return false }
      if b0 == 0xe0u8 && b1 < 0xa0u8 { return false }
      if b0 == 0xedu8 && b1 >= 0xa0u8 { return false }
      i = i + 3usize
    } else if b0 >= 0xf0u8 && b0 <= 0xf4u8 {
      if i + 3usize >= len { return false }
      let b1: u8 = buf[i + 1usize]
      let b2: u8 = buf[i + 2usize]
      let b3: u8 = buf[i + 3usize]
      if (b1 & 0xc0u8) != 0x80u8 || (b2 & 0xc0u8) != 0x80u8 || (b3 & 0xc0u8) != 0x80u8 { return false }
      if b0 == 0xf0u8 && b1 < 0x90u8 { return false }
      if b0 == 0xf4u8 && b1 >= 0x90u8 { return false }
      i = i + 4usize
    } else {
      return false
    }
  }
  true
}

fn json_skip_ws(buf: &[u8], len: usize, p: usize) -> usize {
  let mut i: usize = p
  while i < len {
    let b: u8 = buf[i]
    if b == 32u8 || b == 9u8 || b == 10u8 || b == 13u8 { i = i + 1usize } else { break }
  }
  i
}

fn json_parse_string(buf: &[u8], len: usize, p: usize, capture: bool, out: &mut [u8], out_off: usize, out_cap: usize, out_len: &mut [usize], len_idx: usize) -> i64 {
  if p >= len || buf[p] != 34u8 { return -1i64 }
  let mut i: usize = p + 1usize
  let mut w: usize = 0usize
  while i < len {
    let b: u8 = buf[i]
    if b == 34u8 {
      if capture { out_len[len_idx] = w }
      return (i + 1usize) as i64
    }
    if b < 32u8 { return -1i64 }
    if b == 92u8 {
      i = i + 1usize
      if i >= len { return -1i64 }
      let esc: u8 = buf[i]
      let mut emit: u8 = 0u8
      if esc == 34u8 { emit = 34u8 }
      else if esc == 92u8 { emit = 92u8 }
      else if esc == 47u8 { emit = 47u8 }
      else if esc == 98u8 { emit = 8u8 }
      else if esc == 102u8 { emit = 12u8 }
      else if esc == 110u8 { emit = 10u8 }
      else if esc == 114u8 { emit = 13u8 }
      else if esc == 116u8 { emit = 9u8 }
      else if esc == 117u8 {
        if i + 4usize >= len { return -1i64 }
        let h0: i32 = hex_nibble(buf[i + 1usize])
        let h1: i32 = hex_nibble(buf[i + 2usize])
        let h2: i32 = hex_nibble(buf[i + 3usize])
        let h3: i32 = hex_nibble(buf[i + 4usize])
        if h0 < 0i32 || h1 < 0i32 || h2 < 0i32 || h3 < 0i32 { return -1i64 }
        let mut cp: u32 = (((h0 << 12i32) | (h1 << 8i32) | (h2 << 4i32) | h3) & 65535i32) as u32
        i = i + 5usize
        // Reject lone low surrogate; combine valid UTF-16 high+low surrogate pair
        if cp >= 0xdc00u32 && cp <= 0xdfffu32 { return -1i64 }
        if cp >= 0xd800u32 && cp <= 0xdbffu32 {
          if i + 5usize >= len || buf[i] != 92u8 || buf[i + 1usize] != 117u8 { return -1i64 }
          let l0: i32 = hex_nibble(buf[i + 2usize])
          let l1: i32 = hex_nibble(buf[i + 3usize])
          let l2: i32 = hex_nibble(buf[i + 4usize])
          let l3: i32 = hex_nibble(buf[i + 5usize])
          if l0 < 0i32 || l1 < 0i32 || l2 < 0i32 || l3 < 0i32 { return -1i64 }
          let cp2: u32 = (((l0 << 12i32) | (l1 << 8i32) | (l2 << 4i32) | l3) & 65535i32) as u32
          if cp2 < 0xdc00u32 || cp2 > 0xdfffu32 { return -1i64 }
          cp = 0x10000u32 + ((cp - 0xd800u32) << 10u32) + (cp2 - 0xdc00u32)
          i = i + 6usize
        }
        if capture {
          if cp < 0x80u32 {
            if w >= out_cap { return -1i64 }
            out[out_off + w] = cp as u8; w = w + 1usize
          } else if cp < 0x800u32 {
            if w + 2usize > out_cap { return -1i64 }
            out[out_off + w] = (0xc0u32 | (cp >> 6u32)) as u8
            out[out_off + w + 1usize] = (0x80u32 | (cp & 0x3fu32)) as u8
            w = w + 2usize
          } else if cp < 0x10000u32 {
            if w + 3usize > out_cap { return -1i64 }
            out[out_off + w] = (0xe0u32 | (cp >> 12u32)) as u8
            out[out_off + w + 1usize] = (0x80u32 | ((cp >> 6u32) & 0x3fu32)) as u8
            out[out_off + w + 2usize] = (0x80u32 | (cp & 0x3fu32)) as u8
            w = w + 3usize
          } else {
            if w + 4usize > out_cap { return -1i64 }
            out[out_off + w] = (0xf0u32 | (cp >> 18u32)) as u8
            out[out_off + w + 1usize] = (0x80u32 | ((cp >> 12u32) & 0x3fu32)) as u8
            out[out_off + w + 2usize] = (0x80u32 | ((cp >> 6u32) & 0x3fu32)) as u8
            out[out_off + w + 3usize] = (0x80u32 | (cp & 0x3fu32)) as u8
            w = w + 4usize
          }
        }
        continue
      } else { return -1i64 }
      if capture {
        if w >= out_cap { return -1i64 }
        out[out_off + w] = emit
        w = w + 1usize
      }
      i = i + 1usize
    } else {
      if capture {
        if w >= out_cap { return -1i64 }
        out[out_off + w] = b
        w = w + 1usize
      }
      i = i + 1usize
    }
  }
  -1i64
}

// Exact RFC 8259 decimal/scientific NumericDate parser.
// Stores floor(value) in num_out[num_idx] and packed state in frac_out[frac_idx]:
//   0 = exact integer (floor_sec)
//   1 = strictly between floor_sec and floor_sec + 1 (e.g. 0.5 -> floor=0,code=1; -100.5 -> floor=-101,code=1)
//   2 = +INF (> i64::MAX, e.g. 1e19, 1e30)
//   3 = -INF (< i64::MIN, e.g. -1e30)
fn json_parse_number(buf: &[u8], len: usize, p: usize, store: bool, num_out: &mut [i64], num_idx: usize, frac_out: &mut [u8], frac_idx: usize) -> i64 {
  if p >= len { return -1i64 }
  let mut i: usize = p
  let mut neg: bool = false
  if buf[i] == 45u8 {
    neg = true; i = i + 1usize
    if i >= len { return -1i64 }
  }
  let int_start: usize = i
  if buf[i] == 48u8 {
    i = i + 1usize
    if i < len && buf[i] >= 48u8 && buf[i] <= 57u8 { return -1i64 }
  } else if buf[i] >= 49u8 && buf[i] <= 57u8 {
    while i < len && buf[i] >= 48u8 && buf[i] <= 57u8 { i = i + 1usize }
  } else { return -1i64 }
  let int_end: usize = i

  let mut frac_start: usize = i
  let mut frac_end: usize = i
  if i < len && buf[i] == 46u8 {
    i = i + 1usize
    if i >= len || buf[i] < 48u8 || buf[i] > 57u8 { return -1i64 }
    frac_start = i
    while i < len && buf[i] >= 48u8 && buf[i] <= 57u8 { i = i + 1usize }
    frac_end = i
  }

  let mut exp_neg: bool = false
  let mut exp_mag: i64 = 0i64
  if i < len && (buf[i] == 101u8 || buf[i] == 69u8) {
    i = i + 1usize
    if i < len && (buf[i] == 43u8 || buf[i] == 45u8) {
      if buf[i] == 45u8 { exp_neg = true }
      i = i + 1usize
    }
    if i >= len || buf[i] < 48u8 || buf[i] > 57u8 { return -1i64 }
    while i < len && buf[i] >= 48u8 && buf[i] <= 57u8 {
      if exp_mag < 1000000i64 { exp_mag = exp_mag * 10i64 + ((buf[i] - 48u8) as i64) }
      i = i + 1usize
    }
  }
  if !store { return i as i64 }

  let exp_signed: i64 = if exp_neg { 0i64 - exp_mag } else { exp_mag }

  // Find first non-zero digit and its base-10 exponent E (so value = d0.d1... * 10^E)
  let mut found_nz: bool = false
  let mut first_e: i64 = 0i64
  let mut k: usize = int_start
  while k < int_end {
    if buf[k] != 48u8 {
      found_nz = true
      first_e = ((int_end - k - 1usize) as i64) + exp_signed
      break
    }
    k = k + 1usize
  }
  if !found_nz {
    let mut fk: usize = frac_start
    while fk < frac_end {
      if buf[fk] != 48u8 {
        found_nz = true
        first_e = (0i64 - ((fk - frac_start + 1usize) as i64)) + exp_signed
        break
      }
      fk = fk + 1usize
    }
  }
  if !found_nz {
    num_out[num_idx] = 0i64; frac_out[frac_idx] = 0u8
    return i as i64
  }
  if first_e >= 19i64 {
    num_out[num_idx] = if neg { -9223372036854775807i64 } else { 9223372036854775807i64 }
    frac_out[frac_idx] = if neg { 3u8 } else { 2u8 }
    return i as i64
  }
  if first_e < 0i64 {
    // 0 < |val| < 1
    num_out[num_idx] = if neg { -1i64 } else { 0i64 }
    frac_out[frac_idx] = 1u8
    return i as i64
  }

  // 0 <= first_e <= 18: extract exact integer magnitude and fractional non-zero flag
  let mut int_mag: u64 = 0u64
  let mut frac_nz: u8 = 0u8
  let mut ovf: bool = false
  // Walk all digits in [int_start..int_end) then [frac_start..frac_end)
  let mut cur_e: i64 = ((int_end - int_start - 1usize) as i64) + exp_signed
  let mut idx: usize = int_start
  let mut in_frac: bool = false
  while true {
    if !in_frac && idx >= int_end {
      in_frac = true
      idx = frac_start
    }
    if in_frac && idx >= frac_end { break }
    let d: u64 = (buf[idx] - 48u8) as u64
    if cur_e >= 0i64 {
      if int_mag > 0u64 || d > 0u64 {
        if int_mag > 922337203685477580u64 {
          ovf = true
        } else {
          let next_v: u64 = int_mag * 10u64 + d
          if next_v < int_mag { ovf = true } else { int_mag = next_v }
        }
      }
    } else if d > 0u64 {
      frac_nz = 1u8
    }
    cur_e = cur_e - 1i64
    idx = idx + 1usize
  }
  // Multiply by remaining 10^(cur_e + 1) if digits ended before units place
  while cur_e >= 0i64 && !ovf {
    if int_mag > 922337203685477580u64 { ovf = true } else { int_mag = int_mag * 10u64 }
    cur_e = cur_e - 1i64
  }

  if !neg {
    if ovf || int_mag > 9223372036854775807u64 {
      num_out[num_idx] = 9223372036854775807i64; frac_out[frac_idx] = 2u8
    } else {
      num_out[num_idx] = int_mag as i64; frac_out[frac_idx] = frac_nz
    }
  } else {
    if frac_nz == 0u8 {
      if ovf || int_mag > 9223372036854775808u64 {
        num_out[num_idx] = -9223372036854775807i64; frac_out[frac_idx] = 3u8
      } else {
        num_out[num_idx] = (0u64 - int_mag) as i64; frac_out[frac_idx] = 0u8
      }
    } else {
      if ovf || int_mag >= 9223372036854775808u64 {
        num_out[num_idx] = -9223372036854775807i64; frac_out[frac_idx] = 3u8
      } else {
        num_out[num_idx] = (0u64 - int_mag - 1u64) as i64; frac_out[frac_idx] = 1u8
      }
    }
  }
  i as i64
}

// Compare integer timestamp t against NumericDate (floor_sec, code: 0=exact,1=+frac,2=+INF,3=-INF).
// Returns -1 if t < claim, 0 if t == claim, +1 if t > claim.
fn cmp_ts_vs_claim(t: i64, c_floor: i64, c_code: u8) -> i32 {
  if c_code == 2u8 { return -1i32 }
  if c_code == 3u8 { return 1i32 }
  if t < c_floor { return -1i32 }
  if t > c_floor { return 1i32 }
  if c_code == 1u8 { return -1i32 }
  0i32
}

// Overflow-safe check: is (now - sub_val) >= claim? (used for exp: now - leeway >= exp)
fn ts_sub_ge_claim(now: i64, sub_val: i64, c_floor: i64, c_code: u8) -> bool {
  if c_code == 2u8 { return false }
  if c_code == 3u8 { return true }
  if now < -9223372036854775807i64 + sub_val { return false }
  cmp_ts_vs_claim(now - sub_val, c_floor, c_code) >= 0i32
}

// Overflow-safe check: is (now + add_val) < claim? (used for nbf and check_iat)
fn ts_add_lt_claim(now: i64, add_val: i64, c_floor: i64, c_code: u8) -> bool {
  if c_code == 2u8 { return true }
  if c_code == 3u8 { return false }
  if now > 9223372036854775807i64 - add_val { return false }
  cmp_ts_vs_claim(now + add_val, c_floor, c_code) < 0i32
}

// Overflow-safe check: is (now - max_age - leeway) > claim? (used for max-age)
fn ts_sub2_gt_claim(now: i64, sub1: i64, sub2: i64, c_floor: i64, c_code: u8) -> bool {
  if c_code == 2u8 { return false }
  if c_code == 3u8 { return true }
  if sub1 > 9223372036854775807i64 - sub2 { return false }
  let tot: i64 = sub1 + sub2
  if now < -9223372036854775807i64 + tot { return false }
  cmp_ts_vs_claim(now - tot, c_floor, c_code) > 0i32
}

fn json_skip_value(buf: &[u8], len: usize, p: usize, depth: usize, scratch: &mut [u8], slen: &mut [usize], snum: &mut [i64]) -> i64 {
  if depth > 32usize { return -1i64 }
  let i: usize = json_skip_ws(buf, len, p)
  if i >= len { return -1i64 }
  let b: u8 = buf[i]
  if b == 34u8 {
    return json_parse_string(buf, len, i, false, scratch, 0usize, 0usize, slen, 0usize)
  }
  if b == 123u8 {
    let mut cur: usize = json_skip_ws(buf, len, i + 1usize)
    if cur < len && buf[cur] == 125u8 { return (cur + 1usize) as i64 }
    let mut first: bool = true
    while true {
      if !first {
        cur = json_skip_ws(buf, len, cur)
        if cur >= len { return -1i64 }
        if buf[cur] == 125u8 { return (cur + 1usize) as i64 }
        if buf[cur] != 44u8 { return -1i64 }
        cur = json_skip_ws(buf, len, cur + 1usize)
      }
      first = false
      let kn: i64 = json_parse_string(buf, len, cur, false, scratch, 0usize, 0usize, slen, 0usize)
      if kn < 0i64 { return -1i64 }
      cur = json_skip_ws(buf, len, kn as usize)
      if cur >= len || buf[cur] != 58u8 { return -1i64 }
      let vn: i64 = json_skip_value(buf, len, cur + 1usize, depth + 1usize, scratch, slen, snum)
      if vn < 0i64 { return -1i64 }
      cur = vn as usize
    }
    return -1i64
  }
  if b == 91u8 {
    let mut cur: usize = json_skip_ws(buf, len, i + 1usize)
    if cur < len && buf[cur] == 93u8 { return (cur + 1usize) as i64 }
    let mut first: bool = true
    while true {
      if !first {
        cur = json_skip_ws(buf, len, cur)
        if cur >= len { return -1i64 }
        if buf[cur] == 93u8 { return (cur + 1usize) as i64 }
        if buf[cur] != 44u8 { return -1i64 }
        cur = json_skip_ws(buf, len, cur + 1usize)
      }
      first = false
      let vn: i64 = json_skip_value(buf, len, cur, depth + 1usize, scratch, slen, snum)
      if vn < 0i64 { return -1i64 }
      cur = vn as usize
    }
    return -1i64
  }
  if b == 116u8 {
    return if i + 4usize <= len && bytes_eq_str(buf, i, 4usize, "true") { (i + 4usize) as i64 } else { -1i64 }
  }
  if b == 102u8 {
    return if i + 5usize <= len && bytes_eq_str(buf, i, 5usize, "false") { (i + 5usize) as i64 } else { -1i64 }
  }
  if b == 110u8 {
    return if i + 4usize <= len && bytes_eq_str(buf, i, 4usize, "null") { (i + 4usize) as i64 } else { -1i64 }
  }
  if b == 45u8 || (b >= 48u8 && b <= 57u8) {
    return json_parse_number(buf, len, i, false, snum, 0usize, scratch, 0usize)
  }
  -1i64
}

fn json_validate_object(buf: &[u8], len: usize, scratch: &mut [u8], slen: &mut [usize], snum: &mut [i64]) -> bool {
  let start: usize = json_skip_ws(buf, len, 0usize)
  if start >= len || buf[start] != 123u8 { return false }
  let end_i: i64 = json_skip_value(buf, len, start, 0usize, scratch, slen, snum)
  if end_i < 0i64 { return false }
  json_skip_ws(buf, len, end_i as usize) == len
}

fn err_code_name(code: i32) -> str {
  if code == 0i32 { return "OK" }
  if code == 1i32 { return "ERR_FORMAT" }
  if code == 2i32 { return "ERR_B64URL_HEADER" }
  if code == 3i32 { return "ERR_B64URL_PAYLOAD" }
  if code == 4i32 { return "ERR_B64URL_SIG" }
  if code == 5i32 { return "ERR_HEADER_JSON" }
  if code == 6i32 { return "ERR_ALG_NONE" }
  if code == 7i32 { return "ERR_ALG_UNSUPPORTED" }
  if code == 8i32 { return "ERR_ALG_MISMATCH" }
  if code == 9i32 { return "ERR_SIG_INVALID" }
  if code == 10i32 { return "ERR_PAYLOAD_JSON" }
  if code == 11i32 { return "ERR_CLAIM_TYPE" }
  if code == 12i32 { return "ERR_EXPIRED" }
  if code == 13i32 { return "ERR_NOT_BEFORE" }
  if code == 14i32 { return "ERR_IAT_INVALID" }
  if code == 15i32 { return "ERR_ISS_MISMATCH" }
  if code == 16i32 { return "ERR_AUD_MISMATCH" }
  if code == 17i32 { return "ERR_DUPLICATE_KEY" }
  "ERR_UNKNOWN"
}

fn err_code_desc(code: i32) -> str {
  if code == 0i32 { return "Token signature and all claims are valid" }
  if code == 1i32 { return "Expected 3 non-empty dot-separated parts (header.payload.signature)" }
  if code == 2i32 { return "Header is not valid canonical RFC 4648 Base64URL" }
  if code == 3i32 { return "Payload is not valid canonical RFC 4648 Base64URL" }
  if code == 4i32 { return "Signature is not valid canonical RFC 4648 Base64URL or wrong length" }
  if code == 5i32 { return "Header is not a valid JSON object or missing alg" }
  if code == 6i32 { return "Rejected insecure alg=none token" }
  if code == 7i32 { return "Unsupported JWT alg (only HS256 and HS512 are accepted)" }
  if code == 8i32 { return "Token alg does not match required --alg" }
  if code == 9i32 { return "Signature mismatch (constant-time HMAC check failed)" }
  if code == 10i32 { return "Payload is not a valid JSON object" }
  if code == 11i32 { return "Registered claim has wrong JSON type" }
  if code == 12i32 { return "Token has expired (now >= exp + leeway)" }
  if code == 13i32 { return "Token is not yet valid (now + leeway < nbf)" }
  if code == 14i32 { return "Issued-at (iat) violated max-age or future-time rule" }
  if code == 15i32 { return "Issuer (iss) missing or does not match --iss" }
  if code == 16i32 { return "Audience (aud) missing or does not contain --aud" }
  if code == 17i32 { return "Duplicate top-level key rejected (claim smuggling defense)" }
  "Unknown error"
}

// Verify options/result packed into small arrays (zero alloc in hot path!):
//   vopts[0]=expected_alg (0/1/2), [1]=check_time (0/1), [2]=now_ts, [3]=leeway, [4]=check_iat (0/1), [5]=max_age (<0 off)
//   vmeta (usize[12]):
//     [0]=exp_iss_len, [1]=exp_aud_len, [2]=out_alg, [3]=iss_len, [4]=sub_len, [5]=aud_len, [6]=jti_len,
//     [7]=flags_mask (bit0=exp,1=nbf,2=iat,3=iss,4=sub,5=aud,6=jti,7=aud_match), [8]=tmp_klen, [9]=tmp_vlen
//   vtimes (i64[4]): [0]=exp, [1]=nbf, [2]=iat, [3]=tmp_num
//   vstr (u8[2048]):
//     [0..512]=iss_out, [512..1024]=sub_out, [1024..1536]=aud_out, [1536..2048]=jti_out

// Records a top-level key in cbu[1408..2944] (length-prefixed 2-byte big-endian entries)
// and returns true if it is a duplicate of any previously seen top-level key.
// Uses cbu[2944..2946] as current write offset (reset to 0 at start of object).
fn check_dup_top_key(cbu: &mut [u8], key_off: usize, key_len: usize) -> bool
  requires cbu.len() >= 2948usize
{
  if key_len > 255usize { return false }
  let used: usize = ((cbu[2944usize] as usize) << 8usize) | (cbu[2945usize] as usize)
  let mut p: usize = 0usize
  while p < used {
    let elen: usize = cbu[1408usize + p] as usize
    p = p + 1usize
    if elen == key_len && (elen == 0usize || cbu[1408usize + p] == cbu[key_off]) {
      let mut eq: bool = true
      for j in 1usize..elen {
        if cbu[1408usize + p + j] != cbu[key_off + j] { eq = false; break }
      }
      if eq { return true }
    }
    p = p + elen
  }
  if used + 1usize + key_len <= 1536usize {
    cbu[1408usize + used] = key_len as u8
    for j in 0usize..key_len {
      cbu[1408usize + used + 1usize + j] = cbu[key_off + j]
    }
    let next_used: usize = used + 1usize + key_len
    cbu[2944usize] = ((next_used >> 8usize) & 255usize) as u8
    cbu[2945usize] = (next_used & 255usize) as u8
  }
  false
}

fn parse_jwt_header(buf: &[u8], len: usize, expected_alg: i64, cbu: &mut [u8], vmeta: &mut [usize], vtimes: &mut [i64]) -> i32
  requires cbu.len() >= 2948usize && vmeta.len() >= 12usize && vtimes.len() >= 4usize
{
  vmeta[2usize] = 0usize
  cbu[2944usize] = 0u8; cbu[2945usize] = 0u8
  let mut cur: usize = json_skip_ws(buf, len, 0usize)
  if cur >= len || buf[cur] != 123u8 { return 5i32 }
  cur = json_skip_ws(buf, len, cur + 1usize)
  if cur >= len || buf[cur] == 125u8 { return 5i32 }

  let mut seen_alg: bool = false
  let mut alg_code: usize = 0usize
  let mut alg_is_none: bool = false
  let mut first: bool = true

  while true {
    if !first {
      cur = json_skip_ws(buf, len, cur)
      if cur >= len { return 5i32 }
      if buf[cur] == 125u8 {
        if json_skip_ws(buf, len, cur + 1usize) != len { return 5i32 }
        break
      }
      if buf[cur] != 44u8 { return 5i32 }
      cur = json_skip_ws(buf, len, cur + 1usize)
    }
    first = false

    let mut kn: i64 = json_parse_string(buf, len, cur, true, cbu, 704usize, 64usize, vmeta, 8usize)
    let mut kcap: bool = true
    if kn < 0i64 {
      kn = json_parse_string(buf, len, cur, false, cbu, 0usize, 0usize, vmeta, 8usize)
      if kn < 0i64 { return 5i32 }
      kcap = false
    }
    if kcap && check_dup_top_key(cbu, 704usize, vmeta[8usize]) { return 17i32 }
    cur = json_skip_ws(buf, len, kn as usize)
    if cur >= len || buf[cur] != 58u8 { return 5i32 }
    cur = json_skip_ws(buf, len, cur + 1usize)
    if cur >= len { return 5i32 }

    if kcap && bytes_eq_str(cbu, 704usize, vmeta[8usize], "alg") {
      seen_alg = true
      let vn: i64 = json_parse_string(buf, len, cur, true, cbu, 768usize, 64usize, vmeta, 9usize)
      if vn < 0i64 { return 5i32 }
      let vl: usize = vmeta[9usize]
      if bytes_eq_str_ci(cbu, 768usize, vl, "none") { alg_is_none = true }
      else if bytes_eq_str(cbu, 768usize, vl, "HS256") { alg_code = 1usize }
      else if bytes_eq_str(cbu, 768usize, vl, "HS512") { alg_code = 2usize }
      else { alg_code = 99usize }
      cur = vn as usize
    } else if kcap && bytes_eq_str(cbu, 704usize, vmeta[8usize], "typ") {
      let vn: i64 = json_parse_string(buf, len, cur, true, cbu, 1280usize, 64usize, vmeta, 9usize)
      if vn < 0i64 { return 5i32 }
      cur = vn as usize
    } else {
      let vn: i64 = json_skip_value(buf, len, cur, 1usize, cbu, vmeta, vtimes)
      if vn < 0i64 { return 5i32 }
      cur = vn as usize
    }
  }

  if !seen_alg { return 5i32 }
  if alg_is_none { return 6i32 }
  if alg_code != 1usize && alg_code != 2usize { return 7i32 }
  if expected_alg != 0i64 && (alg_code as i64) != expected_alg { return 8i32 }
  vmeta[2usize] = alg_code
  0i32
}

fn parse_and_validate_payload(
  buf: &[u8],
  len: usize,
  vopts: &[i64],
  exp_iss: &[u8],
  exp_aud: &[u8],
  cbu: &mut [u8],
  vmeta: &mut [usize],
  vtimes: &mut [i64],
  vstr: &mut [u8]
) -> i32
  requires vopts.len() >= 6usize && cbu.len() >= 2948usize && vmeta.len() >= 12usize && vtimes.len() >= 4usize && vstr.len() >= 2048usize
{
  vmeta[3usize] = 0usize; vmeta[4usize] = 0usize; vmeta[5usize] = 0usize; vmeta[6usize] = 0usize
  vmeta[7usize] = 0usize
  vtimes[0usize] = 0i64; vtimes[1usize] = 0i64; vtimes[2usize] = 0i64
  cbu[1344usize] = 0u8; cbu[1345usize] = 0u8; cbu[1346usize] = 0u8
  cbu[2944usize] = 0u8; cbu[2945usize] = 0u8

  let mut cur: usize = json_skip_ws(buf, len, 0usize)
  if cur >= len || buf[cur] != 123u8 { return 10i32 }
  cur = json_skip_ws(buf, len, cur + 1usize)
  if cur >= len { return 10i32 }

  let exp_iss_len: usize = vmeta[0usize]
  let exp_aud_len: usize = vmeta[1usize]

  if buf[cur] == 125u8 {
    if json_skip_ws(buf, len, cur + 1usize) != len { return 10i32 }
  } else {
    let mut first: bool = true
    while true {
      if !first {
        cur = json_skip_ws(buf, len, cur)
        if cur >= len { return 10i32 }
        if buf[cur] == 125u8 {
          if json_skip_ws(buf, len, cur + 1usize) != len { return 10i32 }
          break
        }
        if buf[cur] != 44u8 { return 10i32 }
        cur = json_skip_ws(buf, len, cur + 1usize)
      }
      first = false

      let mut kn: i64 = json_parse_string(buf, len, cur, true, cbu, 704usize, 64usize, vmeta, 8usize)
      let mut kcap: bool = true
      if kn < 0i64 {
        kn = json_parse_string(buf, len, cur, false, cbu, 0usize, 0usize, vmeta, 8usize)
        if kn < 0i64 { return 10i32 }
        kcap = false
      }
      if kcap && check_dup_top_key(cbu, 704usize, vmeta[8usize]) { return 17i32 }
      cur = json_skip_ws(buf, len, kn as usize)
      if cur >= len || buf[cur] != 58u8 { return 10i32 }
      cur = json_skip_ws(buf, len, cur + 1usize)
      if cur >= len { return 10i32 }

      let kl: usize = vmeta[8usize]
      if kcap && kl == 3usize {
        let k0: u8 = cbu[704usize]
        let k1: u8 = cbu[705usize]
        let k2: u8 = cbu[706usize]
        if k0 == 101u8 && k1 == 120u8 && k2 == 112u8 {
          let vn: i64 = json_parse_number(buf, len, cur, true, vtimes, 0usize, cbu, 1344usize)
          if vn < 0i64 { return 11i32 }
          vmeta[7usize] = vmeta[7usize] | 1usize
          cur = vn as usize
        } else if k0 == 110u8 && k1 == 98u8 && k2 == 102u8 {
          let vn: i64 = json_parse_number(buf, len, cur, true, vtimes, 1usize, cbu, 1345usize)
          if vn < 0i64 { return 11i32 }
          vmeta[7usize] = vmeta[7usize] | 2usize
          cur = vn as usize
        } else if k0 == 105u8 && k1 == 97u8 && k2 == 116u8 {
          let vn: i64 = json_parse_number(buf, len, cur, true, vtimes, 2usize, cbu, 1346usize)
          if vn < 0i64 { return 11i32 }
          vmeta[7usize] = vmeta[7usize] | 4usize
          cur = vn as usize
        } else if k0 == 105u8 && k1 == 115u8 && k2 == 115u8 {
          if (vmeta[7usize] & 8usize) != 0usize { return 17i32 }
          let vn: i64 = json_parse_string(buf, len, cur, true, vstr, 0usize, 512usize, vmeta, 3usize)
          if vn < 0i64 { return 11i32 }
          vmeta[7usize] = vmeta[7usize] | 8usize
          cur = vn as usize
        } else if k0 == 115u8 && k1 == 117u8 && k2 == 98u8 {
          if (vmeta[7usize] & 16usize) != 0usize { return 17i32 }
          let vn: i64 = json_parse_string(buf, len, cur, true, vstr, 512usize, 512usize, vmeta, 4usize)
          if vn < 0i64 { return 11i32 }
          vmeta[7usize] = vmeta[7usize] | 16usize
          cur = vn as usize
        } else if k0 == 106u8 && k1 == 116u8 && k2 == 105u8 {
          if (vmeta[7usize] & 64usize) != 0usize { return 17i32 }
          let vn: i64 = json_parse_string(buf, len, cur, true, vstr, 1536usize, 512usize, vmeta, 6usize)
          if vn < 0i64 { return 11i32 }
          vmeta[7usize] = vmeta[7usize] | 64usize
          cur = vn as usize
        } else if k0 == 97u8 && k1 == 117u8 && k2 == 100u8 {
          if (vmeta[7usize] & 32usize) != 0usize { return 17i32 }
          vmeta[7usize] = vmeta[7usize] | 32usize
          if buf[cur] == 34u8 {
            let vn: i64 = json_parse_string(buf, len, cur, true, vstr, 1024usize, 512usize, vmeta, 5usize)
            if vn < 0i64 { return 11i32 }
            if exp_aud_len > 0usize && bytes_eq_slice(vstr, 1024usize, vmeta[5usize], exp_aud, 0usize, exp_aud_len) {
              vmeta[7usize] = vmeta[7usize] | 128usize
            }
            cur = vn as usize
          } else if buf[cur] == 91u8 {
            let mut ac: usize = json_skip_ws(buf, len, cur + 1usize)
            let mut afirst: bool = true
            let mut aw: usize = 0usize
            if ac < len && buf[ac] == 93u8 {
              cur = ac + 1usize
            } else {
              while true {
                if !afirst {
                  ac = json_skip_ws(buf, len, ac)
                  if ac >= len { return 10i32 }
                  if buf[ac] == 93u8 { cur = ac + 1usize; break }
                  if buf[ac] != 44u8 { return 10i32 }
                  ac = json_skip_ws(buf, len, ac + 1usize)
                }
                afirst = false
                let vn: i64 = json_parse_string(buf, len, ac, true, cbu, 768usize, 512usize, vmeta, 9usize)
                if vn < 0i64 { return 11i32 }
                let sl: usize = vmeta[9usize]
                if exp_aud_len > 0usize && bytes_eq_slice(cbu, 768usize, sl, exp_aud, 0usize, exp_aud_len) {
                  vmeta[7usize] = vmeta[7usize] | 128usize
                }
                if aw > 0usize && aw + 1usize < 512usize { vstr[1024usize + aw] = 44u8; aw = aw + 1usize }
                for j in 0usize..sl {
                  if aw < 512usize { vstr[1024usize + aw] = cbu[768usize + j]; aw = aw + 1usize }
                }
                ac = vn as usize
              }
            }
            vmeta[5usize] = aw
          } else { return 11i32 }
        } else {
          let vn: i64 = json_skip_value(buf, len, cur, 1usize, cbu, vmeta, vtimes)
          if vn < 0i64 { return 10i32 }
          cur = vn as usize
        }
      } else {
        let vn: i64 = json_skip_value(buf, len, cur, 1usize, cbu, vmeta, vtimes)
        if vn < 0i64 { return 10i32 }
        cur = vn as usize
      }
    }
  }

  let flags: usize = vmeta[7usize]
  if vopts[1usize] != 0i64 {
    let now_ts: i64 = vopts[2usize]
    let leeway: i64 = vopts[3usize]
    if (flags & 1usize) != 0usize {
      if ts_sub_ge_claim(now_ts, leeway, vtimes[0usize], cbu[1344usize]) { return 12i32 }
    }
    if (flags & 2usize) != 0usize {
      if ts_add_lt_claim(now_ts, leeway, vtimes[1usize], cbu[1345usize]) { return 13i32 }
    }
    if (flags & 4usize) != 0usize {
      if vopts[4usize] != 0i64 {
        if ts_add_lt_claim(now_ts, leeway, vtimes[2usize], cbu[1346usize]) { return 14i32 }
      }
      if vopts[5usize] >= 0i64 {
        if ts_sub2_gt_claim(now_ts, vopts[5usize], leeway, vtimes[2usize], cbu[1346usize]) { return 14i32 }
      }
    } else if vopts[5usize] >= 0i64 {
      return 14i32
    }
  }
  if exp_iss_len > 0usize {
    if (flags & 8usize) == 0usize || !bytes_eq_slice(vstr, 0usize, vmeta[3usize], exp_iss, 0usize, exp_iss_len) {
      return 15i32
    }
  }
  if exp_aud_len > 0usize {
    if (flags & 32usize) == 0usize || (flags & 128usize) == 0usize {
      return 16i32
    }
  }
  0i32
}

// ============================================================================
// 8. Core JWT Sign & Verify (Compact Signatures, Zero Hot-Path Allocs)
// ============================================================================

fn jwt_sign(
  alg: i32,
  secret: &[u8],
  secret_len: usize,
  payload: &[u8],
  payload_len: usize,
  validate_json: bool,
  out_tok: &mut [u8],
  sig_raw: &mut [u8],
  c32: &mut [u32],
  c64: &mut [u64],
  cbu: &mut [u8],
  vmeta: &mut [usize],
  vtimes: &mut [i64]
) -> i64
  requires c32.len() >= 136usize && c64.len() >= 264usize && cbu.len() >= 576usize
{
  if alg != 1i32 && alg != 2i32 { return -1i64 }
  if validate_json && !json_validate_object(payload, payload_len, cbu, vmeta, vtimes) { return -1i64 }
  let pay_b64_max: usize = ((payload_len + 2usize) / 3usize) * 4usize
  let sig_raw_len: usize = if alg == 1i32 { 32usize } else { 64usize }
  let sig_b64_len: usize = if alg == 1i32 { 43usize } else { 86usize }
  if 38usize + pay_b64_max + sig_b64_len > out_tok.len() { return -1i64 }

  let mut pos: usize = copy_str_to_buf(
    if alg == 1i32 { "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" } else { "eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9" },
    out_tok, 0usize
  )
  out_tok[pos] = 46u8; pos = pos + 1usize
  pos = pos + b64url_encode(payload, 0usize, payload_len, out_tok, pos)
  let signing_len: usize = pos

  if alg == 1i32 {
    hmac_sha256_ctx(c32, cbu, secret, secret_len, out_tok, 0usize, signing_len, sig_raw, 0usize)
  } else {
    hmac_sha512_ctx(c64, cbu, secret, secret_len, out_tok, 0usize, signing_len, sig_raw, 0usize)
  }
  out_tok[pos] = 46u8; pos = pos + 1usize
  pos = pos + b64url_encode(sig_raw, 0usize, sig_raw_len, out_tok, pos)
  pos as i64
}

fn jwt_verify(
  tok: &[u8],
  tok_len: usize,
  secret: &[u8],
  secret_len: usize,
  vopts: &[i64],
  exp_iss: &[u8],
  exp_aud: &[u8],
  hdr_dec: &mut [u8],
  pay_dec: &mut [u8],
  c32: &mut [u32],
  c64: &mut [u64],
  cbu: &mut [u8],
  vmeta: &mut [usize],
  vtimes: &mut [i64],
  vstr: &mut [u8]
) -> i32
  requires c32.len() >= 136usize && c64.len() >= 264usize && cbu.len() >= 2948usize && vmeta.len() >= 12usize && vtimes.len() >= 4usize && vopts.len() >= 6usize && vstr.len() >= 2048usize
{
  let mut dot1: usize = 0usize
  let mut dot2: usize = 0usize
  let mut dots: usize = 0usize
  for i in 0usize..tok_len {
    if tok[i] == 46u8 {
      if dots == 0usize { dot1 = i }
      else if dots == 1usize { dot2 = i }
      dots = dots + 1usize
    }
  }
  if dots != 2usize || dot1 == 0usize || dot2 <= dot1 + 1usize || dot2 + 1usize >= tok_len {
    return 1i32
  }

  let hlen_i: i64 = b64url_decode(tok, 0usize, dot1, hdr_dec, 0usize, hdr_dec.len())
  if hlen_i <= 0i64 { return 2i32 }
  if !is_valid_utf8(hdr_dec, hlen_i as usize) { return 5i32 }
  let hrc: i32 = parse_jwt_header(hdr_dec, hlen_i as usize, vopts[0usize], cbu, vmeta, vtimes)
  if hrc != 0i32 { return hrc }
  let alg: usize = vmeta[2usize]

  let need_sig: usize = if alg == 1usize { 32usize } else { 64usize }
  let slen_i: i64 = b64url_decode(tok, dot2 + 1usize, tok_len - dot2 - 1usize, cbu, 576usize, 64usize)
  if slen_i != (need_sig as i64) { return 4i32 }

  if alg == 1usize {
    hmac_sha256_ctx(c32, cbu, secret, secret_len, tok, 0usize, dot2, vstr, 0usize)
  } else {
    hmac_sha512_ctx(c64, cbu, secret, secret_len, tok, 0usize, dot2, vstr, 0usize)
  }
  if !ct_eq_bytes(cbu, 576usize, vstr, 0usize, need_sig) { return 9i32 }

  let plen_i: i64 = b64url_decode(tok, dot1 + 1usize, dot2 - dot1 - 1usize, pay_dec, 0usize, pay_dec.len())
  if plen_i <= 0i64 { return 3i32 }
  if !is_valid_utf8(pay_dec, plen_i as usize) { return 10i32 }

  parse_and_validate_payload(pay_dec, plen_i as usize, vopts, exp_iss, exp_aud, cbu, vmeta, vtimes, vstr)
}

// ============================================================================
// 9. Official Self-Test Suite (FIPS 180-4, RFC 4231, RFC 4648, RFC 7515/7519)
// ============================================================================

fn check_hex_digest(actual: &[u8], expected_hex: str, nbytes: usize) -> bool {
  region r {
    let mut exp = alloc<u8>(64usize) in r
    let elen: usize = decode_hex_str(expected_hex, exp)
    if elen != nbytes { return false }
    ct_eq_bytes(actual, 0usize, exp, 0usize, nbytes)
  }
}

fn run_selftest(color: bool) -> i32 {
  region tr {
    let mut c32 = alloc<u32>(136usize) in tr
    let mut c64 = alloc<u64>(264usize) in tr
    let mut cbu = alloc<u8>(3072usize) in tr
    init_crypto_tables(c32, c64)

    let mut key = alloc<u8>(256usize) in tr
    let mut msg = alloc<u8>(512usize) in tr
    let mut dig = alloc<u8>(64usize) in tr
    let mut b64 = alloc<u8>(512usize) in tr
    let mut dec = alloc<u8>(512usize) in tr
    let mut tok = alloc<u8>(1024usize) in tr
    let mut hdr_dec = alloc<u8>(512usize) in tr
    let mut pay_dec = alloc<u8>(1024usize) in tr
    let mut vopts = alloc<i64>(6usize) in tr
    let mut vmeta = alloc<usize>(12usize) in tr
    let mut vtimes = alloc<i64>(4usize) in tr
    let mut vstr = alloc<u8>(2048usize) in tr
    let mut exp_iss = alloc<u8>(64usize) in tr
    let mut exp_aud = alloc<u8>(64usize) in tr

    let mut passed: u64 = 0u64
    let mut failed: u64 = 0u64

    // 1. FIPS 180-4 SHA-256 & SHA-512
    sha256_ctx(c32, cbu, msg, 0usize, 0usize, dig, 0usize)
    if check_hex_digest(dig, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 32usize) { passed = passed + 1u64 } else { failed = failed + 1u64 }
    let n_abc: usize = copy_str_to_buf("abc", msg, 0usize)
    sha256_ctx(c32, cbu, msg, 0usize, n_abc, dig, 0usize)
    if check_hex_digest(dig, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 32usize) { passed = passed + 1u64 } else { failed = failed + 1u64 }
    sha512_ctx(c64, cbu, msg, 0usize, 0usize, dig, 0usize)
    if check_hex_digest(dig, "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e", 64usize) { passed = passed + 1u64 } else { failed = failed + 1u64 }
    sha512_ctx(c64, cbu, msg, 0usize, n_abc, dig, 0usize)
    if check_hex_digest(dig, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", 64usize) { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // 2. RFC 4231 HMAC-SHA256 & HMAC-SHA512 TC1, TC2, TC3, TC4, TC6, TC7
    for i in 0usize..20usize { key[i] = 0x0bu8 }
    let d1: usize = copy_str_to_buf("Hi There", msg, 0usize)
    hmac_sha256_ctx(c32, cbu, key, 20usize, msg, 0usize, d1, dig, 0usize)
    if check_hex_digest(dig, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", 32usize) { passed = passed + 1u64 } else { failed = failed + 1u64 }
    hmac_sha512_ctx(c64, cbu, key, 20usize, msg, 0usize, d1, dig, 0usize)
    if check_hex_digest(dig, "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854", 64usize) { passed = passed + 1u64 } else { failed = failed + 1u64 }

    let k2: usize = copy_str_to_buf("Jefe", key, 0usize)
    let d2: usize = copy_str_to_buf("what do ya want for nothing?", msg, 0usize)
    hmac_sha256_ctx(c32, cbu, key, k2, msg, 0usize, d2, dig, 0usize)
    if check_hex_digest(dig, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 32usize) { passed = passed + 1u64 } else { failed = failed + 1u64 }
    hmac_sha512_ctx(c64, cbu, key, k2, msg, 0usize, d2, dig, 0usize)
    if check_hex_digest(dig, "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737", 64usize) { passed = passed + 1u64 } else { failed = failed + 1u64 }

    for i in 0usize..20usize { key[i] = 0xaau8 }
    for i in 0usize..50usize { msg[i] = 0xddu8 }
    hmac_sha256_ctx(c32, cbu, key, 20usize, msg, 0usize, 50usize, dig, 0usize)
    if check_hex_digest(dig, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe", 32usize) { passed = passed + 1u64 } else { failed = failed + 1u64 }
    hmac_sha512_ctx(c64, cbu, key, 20usize, msg, 0usize, 50usize, dig, 0usize)
    if check_hex_digest(dig, "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb", 64usize) { passed = passed + 1u64 } else { failed = failed + 1u64 }

    for i in 0usize..25usize { key[i] = (i + 1usize) as u8 }
    for i in 0usize..50usize { msg[i] = 0xcdu8 }
    hmac_sha256_ctx(c32, cbu, key, 25usize, msg, 0usize, 50usize, dig, 0usize)
    if check_hex_digest(dig, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b", 32usize) { passed = passed + 1u64 } else { failed = failed + 1u64 }
    hmac_sha512_ctx(c64, cbu, key, 25usize, msg, 0usize, 50usize, dig, 0usize)
    if check_hex_digest(dig, "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd", 64usize) { passed = passed + 1u64 } else { failed = failed + 1u64 }

    for i in 0usize..131usize { key[i] = 0xaau8 }
    let d6: usize = copy_str_to_buf("Test Using Larger Than Block-Size Key - Hash Key First", msg, 0usize)
    hmac_sha256_ctx(c32, cbu, key, 131usize, msg, 0usize, d6, dig, 0usize)
    if check_hex_digest(dig, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", 32usize) { passed = passed + 1u64 } else { failed = failed + 1u64 }
    hmac_sha512_ctx(c64, cbu, key, 131usize, msg, 0usize, d6, dig, 0usize)
    if check_hex_digest(dig, "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598", 64usize) { passed = passed + 1u64 } else { failed = failed + 1u64 }

    let d7: usize = copy_str_to_buf("This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.", msg, 0usize)
    hmac_sha256_ctx(c32, cbu, key, 131usize, msg, 0usize, d7, dig, 0usize)
    if check_hex_digest(dig, "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2", 32usize) { passed = passed + 1u64 } else { failed = failed + 1u64 }
    hmac_sha512_ctx(c64, cbu, key, 131usize, msg, 0usize, d7, dig, 0usize)
    if check_hex_digest(dig, "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58", 64usize) { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // 3. RFC 4648 Base64URL branchless round-trip + strict canonical checks
    let mut b64_ok: bool = true
    for b in 0usize..256usize { msg[b] = b as u8 }
    let e256: usize = b64url_encode(msg, 0usize, 256usize, b64, 0usize)
    let d256: i64 = b64url_decode(b64, 0usize, e256, dec, 0usize, 512usize)
    if d256 != 256i64 || !ct_eq_bytes(msg, 0usize, dec, 0usize, 256usize) { b64_ok = false }
    msg[0usize] = 0xfbu8; msg[1usize] = 0xffu8; msg[2usize] = 0xbfu8
    if b64url_encode(msg, 0usize, 3usize, b64, 0usize) != 4usize || !bytes_eq_str(b64, 0usize, 4usize, "-_-_") { b64_ok = false }
    if b64url_decode(b64, 0usize, copy_str_to_buf("AB", b64, 0usize), dec, 0usize, 512usize) != -1i64 { b64_ok = false }
    if b64url_decode(b64, 0usize, copy_str_to_buf("Zm8=", b64, 0usize), dec, 0usize, 512usize) != -1i64 { b64_ok = false }
    if b64_ok { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // 4. RFC 7515 Appendix A.1 / RFC 7519 HS256 Vector + Boundary Expiry + Tampered Sig
    let rfc_klen: usize = b64url_decode(
      b64, 0usize, copy_str_to_buf("AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow", b64, 0usize),
      key, 0usize, 256usize
    ) as usize
    let rfc_tlen: usize = copy_str_to_buf(
      "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      tok, 0usize
    )
    vmeta[0usize] = copy_str_to_buf("joe", exp_iss, 0usize)
    vmeta[1usize] = 0usize
    vopts[0usize] = 1i64; vopts[1usize] = 1i64; vopts[2usize] = 1300819379i64; vopts[3usize] = 0i64; vopts[4usize] = 0i64; vopts[5usize] = -1i64
    if jwt_verify(tok, rfc_tlen, key, rfc_klen, vopts, exp_iss, exp_aud, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr) == 0i32 && vtimes[0usize] == 1300819380i64 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    vopts[2usize] = 1300819380i64
    if jwt_verify(tok, rfc_tlen, key, rfc_klen, vopts, exp_iss, exp_aud, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr) == 12i32 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    let sv: u8 = tok[rfc_tlen - 2usize]
    tok[rfc_tlen - 2usize] = if sv == 88u8 { 89u8 } else { 88u8 }
    vopts[1usize] = 0i64; vmeta[0usize] = 0usize
    if jwt_verify(tok, rfc_tlen, key, rfc_klen, vopts, exp_iss, exp_aud, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr) == 9i32 { passed = passed + 1u64 } else { failed = failed + 1u64 }
    tok[rfc_tlen - 2usize] = sv

    // 5. Security Negative Vectors: alg=none, alg=\u006eone, HS512 + alg mismatch + nbf + aud + iss + dup keys
    vopts[0usize] = 0i64; vopts[1usize] = 0i64; vmeta[0usize] = 0usize; vmeta[1usize] = 0usize
    let nl: usize = copy_str_to_buf("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjMifQ.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", tok, 0usize)
    if jwt_verify(tok, nl, key, 10usize, vopts, exp_iss, exp_aud, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr) == 6i32 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    let mut tp: usize = b64url_encode(msg, 0usize, copy_str_to_buf("{\"alg\":\"\\u006eone\",\"typ\":\"JWT\"}", msg, 0usize), tok, 0usize)
    tok[tp] = 46u8; tp = tp + 1usize
    tp = tp + copy_str_to_buf("eyJzdWIiOiIxMjMifQ.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", tok, tp)
    if jwt_verify(tok, tp, key, 10usize, vopts, exp_iss, exp_aud, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr) == 6i32 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    let sk_len: usize = copy_str_to_buf("super-secret-hs512-key", key, 0usize)
    let pl_len: usize = copy_str_to_buf("{\"iss\":\"svc\",\"sub\":\"alice\",\"aud\":[\"web\",\"api\"],\"nbf\":2000,\"exp\":3000,\"iat\":1900}", msg, 0usize)
    let slen: i64 = jwt_sign(2i32, key, sk_len, msg, pl_len, true, tok, dig, c32, c64, cbu, vmeta, vtimes)
    vmeta[0usize] = copy_str_to_buf("svc", exp_iss, 0usize)
    vmeta[1usize] = copy_str_to_buf("api", exp_aud, 0usize)
    vopts[0usize] = 2i64; vopts[1usize] = 1i64; vopts[2usize] = 2500i64; vopts[3usize] = 0i64; vopts[4usize] = 1i64; vopts[5usize] = 1000i64
    if slen > 0i64 && jwt_verify(tok, slen as usize, key, sk_len, vopts, exp_iss, exp_aud, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr) == 0i32 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    vopts[0usize] = 1i64; vopts[4usize] = 0i64; vopts[5usize] = -1i64
    if jwt_verify(tok, slen as usize, key, sk_len, vopts, exp_iss, exp_aud, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr) == 8i32 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    vopts[0usize] = 2i64; vopts[2usize] = 1999i64
    if jwt_verify(tok, slen as usize, key, sk_len, vopts, exp_iss, exp_aud, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr) == 13i32 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    vopts[2usize] = 2500i64
    vmeta[1usize] = copy_str_to_buf("admin", exp_aud, 0usize)
    if jwt_verify(tok, slen as usize, key, sk_len, vopts, exp_iss, exp_aud, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr) == 16i32 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    vmeta[0usize] = copy_str_to_buf("other", exp_iss, 0usize)
    vmeta[1usize] = copy_str_to_buf("api", exp_aud, 0usize)
    if jwt_verify(tok, slen as usize, key, sk_len, vopts, exp_iss, exp_aud, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr) == 15i32 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    let dlen: i64 = jwt_sign(1i32, key, sk_len, msg, copy_str_to_buf("{\"exp\":9999,\"exp\":1}", msg, 0usize), true, tok, dig, c32, c64, cbu, vmeta, vtimes)
    vopts[0usize] = 1i64; vopts[2usize] = 100i64; vmeta[0usize] = 0usize; vmeta[1usize] = 0usize
    if jwt_verify(tok, dlen as usize, key, sk_len, vopts, exp_iss, exp_aud, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr) == 17i32 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
    stdout_str("phase_jwt selftest")
    stdout_esc(color, "[0m")
    stdout_str("  ")
    if failed == 0u64 {
      stdout_esc(color, "[38;2;34;211;238m"); stdout_str("PASS ")
    } else {
      stdout_esc(color, "[38;2;245;158;11m"); stdout_str("FAIL ")
    }
    stdout_u64(passed); stdout_str("/"); stdout_u64(passed + failed)
    stdout_esc(color, "[0m")
    stdout_str(" (FIPS 180-4 SHA-256/512, RFC 4231 TC1-4/6-7, RFC 4648 Base64URL, RFC 7515 A.1, negative security vectors)\n")
    if failed == 0u64 { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 10. Deterministic 100k Sign+Verify Benchmark (Zero Per-Iteration Allocs)
// ============================================================================

fn run_bench(iters: usize, alg: i32, cache_key: bool, color: bool) -> i32 {
  region br {
    let mut c32 = alloc<u32>(136usize) in br
    let mut c64 = alloc<u64>(264usize) in br
    let mut cbu = alloc<u8>(3072usize) in br
    init_crypto_tables(c32, c64)

    let mut secret = alloc<u8>(64usize) in br
    let secret_len: usize = copy_str_to_buf("phase-jwt-benchmark-secret-key-2026", secret, 0usize)
    let mut exp_iss = alloc<u8>(32usize) in br
    let mut exp_aud = alloc<u8>(32usize) in br
    let mut vmeta = alloc<usize>(12usize) in br
    vmeta[0usize] = copy_str_to_buf("phase-auth", exp_iss, 0usize)
    vmeta[1usize] = copy_str_to_buf("api", exp_aud, 0usize)

    let mut vopts = alloc<i64>(6usize) in br
    vopts[0usize] = alg as i64; vopts[1usize] = 1i64; vopts[2usize] = 1700001000i64
    vopts[3usize] = 0i64; vopts[4usize] = 0i64; vopts[5usize] = -1i64

    let mut payload = alloc<u8>(256usize) in br
    let prefix_len: usize = copy_str_to_buf("{\"iss\":\"phase-auth\",\"sub\":\"user\",\"aud\":\"api\",\"iat\":1700000000,\"nbf\":1700000000,\"exp\":1700003600,\"seq\":", payload, 0usize)

    let mut tok = alloc<u8>(512usize) in br
    let mut sig_raw = alloc<u8>(64usize) in br
    let mut hdr_dec = alloc<u8>(128usize) in br
    let mut pay_dec = alloc<u8>(256usize) in br
    let mut vtimes = alloc<i64>(4usize) in br
    let mut vstr = alloc<u8>(2048usize) in br
    let mut ip32 = alloc<u32>(8usize) in br
    let mut op32 = alloc<u32>(8usize) in br
    let mut ip64 = alloc<u64>(8usize) in br
    let mut op64 = alloc<u64>(8usize) in br

    let t0: u64 = now_ns()
    let mut checksum: u64 = 0u64
    let mut ok_count: usize = 0usize

    if cache_key {
      if alg == 1i32 { hmac_sha256_prepare(c32, cbu, secret, secret_len, ip32, op32) }
      else { hmac_sha512_prepare(c64, cbu, secret, secret_len, ip64, op64) }
    }

    for i in 0usize..iters {
      let dlen: usize = write_u64_dec_to_buf(payload, prefix_len, i as u64)
      payload[prefix_len + dlen] = 125u8
      let plen: usize = prefix_len + dlen + 1usize

      let tlen: i64 = if cache_key {
        let mut pos: usize = copy_str_to_buf(
          if alg == 1i32 { "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" } else { "eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9" },
          tok, 0usize
        )
        tok[pos] = 46u8; pos = pos + 1usize
        pos = pos + b64url_encode(payload, 0usize, plen, tok, pos)
        let signing_len: usize = pos
        if alg == 1i32 {
          hmac_sha256_cached(c32, cbu, ip32, op32, tok, 0usize, signing_len, sig_raw, 0usize)
        } else {
          hmac_sha512_cached(c64, cbu, ip64, op64, tok, 0usize, signing_len, sig_raw, 0usize)
        }
        tok[pos] = 46u8; pos = pos + 1usize
        pos = pos + b64url_encode(sig_raw, 0usize, if alg == 1i32 { 32usize } else { 64usize }, tok, pos)
        pos as i64
      } else {
        jwt_sign(alg, secret, secret_len, payload, plen, false, tok, sig_raw, c32, c64, cbu, vmeta, vtimes)
      }
      if tlen <= 0i64 { return 1i32 }

      let rc: i32 = if cache_key {
        let tlen_u: usize = tlen as usize
        let mut dot1: usize = 0usize
        let mut dot2: usize = 0usize
        let mut dots: usize = 0usize
        for k in 0usize..tlen_u {
          if tok[k] == 46u8 {
            if dots == 0usize { dot1 = k } else if dots == 1usize { dot2 = k }
            dots = dots + 1usize
          }
        }
        if dots != 2usize || dot1 == 0usize || dot2 <= dot1 + 1usize || dot2 + 1usize >= tlen_u { 1i32 }
        else {
          let hlen_i: i64 = b64url_decode(tok, 0usize, dot1, hdr_dec, 0usize, hdr_dec.len())
          if hlen_i <= 0i64 || !is_valid_utf8(hdr_dec, hlen_i as usize) { 2i32 }
          else {
            let hrc: i32 = parse_jwt_header(hdr_dec, hlen_i as usize, vopts[0usize], cbu, vmeta, vtimes)
            if hrc != 0i32 { hrc }
            else {
              let need_sig: usize = if vmeta[2usize] == 1usize { 32usize } else { 64usize }
              let slen_i: i64 = b64url_decode(tok, dot2 + 1usize, tlen_u - dot2 - 1usize, cbu, 576usize, 64usize)
              if slen_i != (need_sig as i64) { 4i32 }
              else {
                if vmeta[2usize] == 1usize {
                  hmac_sha256_cached(c32, cbu, ip32, op32, tok, 0usize, dot2, vstr, 0usize)
                } else {
                  hmac_sha512_cached(c64, cbu, ip64, op64, tok, 0usize, dot2, vstr, 0usize)
                }
                if !ct_eq_bytes(cbu, 576usize, vstr, 0usize, need_sig) { 9i32 }
                else {
                  let plen_i: i64 = b64url_decode(tok, dot1 + 1usize, dot2 - dot1 - 1usize, pay_dec, 0usize, pay_dec.len())
                  if plen_i <= 0i64 || !is_valid_utf8(pay_dec, plen_i as usize) { 3i32 }
                  else { parse_and_validate_payload(pay_dec, plen_i as usize, vopts, exp_iss, exp_aud, cbu, vmeta, vtimes, vstr) }
                }
              }
            }
          }
        }
      } else {
        jwt_verify(tok, tlen as usize, secret, secret_len, vopts, exp_iss, exp_aud, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr)
      }
      if rc != 0i32 { return 1i32 }
      ok_count = ok_count + 1usize
      let w0: u64 = read_u64_be(sig_raw, 0usize)
      checksum = ((checksum << 7u64) | (checksum >> 57u64)) ^ w0
    }
    let t1: u64 = now_ns()
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_hundredths: u64 = (dt_ns + 5000u64) / 10000u64
    let ops_per_sec: u64 = ((iters as u64) * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("PHASE_JWT_BENCH"); stdout_esc(color, "[0m")
    stdout_str(" alg="); stdout_str(if alg == 1i32 { "HS256" } else { "HS512" })
    if cache_key { stdout_str(" mode=cached") } else { stdout_str(" mode=uncached") }
    stdout_str(" iters="); stdout_u64(ok_count as u64)
    stdout_str(" elapsed_ms="); stdout_fixed2(ms_hundredths)
    stdout_str(" pairs_per_sec="); stdout_u64(ops_per_sec)
    stdout_str(" checksum="); stdout_hex_u64(checksum)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 11. CLI banner, Demo, Inspect, Sign, Verify
// ============================================================================

fn print_usage(color: bool) -> () {
  stdout_esc(color, "[38;2;37;99;235m")
  stdout_str("+----------------------------------------------------------------------+\n| ")
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
  stdout_str("phase_jwt")
  stdout_esc(color, "[0m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("  Pure-Phase JWT Signer, Verifier & Claims Validator       ")
  stdout_esc(color, "[38;2;37;99;235m")
  stdout_str("|\n+----------------------------------------------------------------------+\n")
  stdout_esc(color, "[0m")
  stdout_str("  1. Mint & verify tamper-proof login passes (HS256/HS512), zero deps.\n  2. Built-in SHA-256/512, branchless Base64URL, constant-time verify.\n  3. Enforces exp/nbf/iat/iss/aud and blocks alg=none or forged tags.\n")
  stdout_esc(color, "[38;2;245;158;11m")
  stdout_str("  Note: NOT independently security-audited for production secrets.\n\n")
  stdout_esc(color, "[38;2;192;132;252m")
  stdout_str("Commands:\n")
  stdout_esc(color, "[0m")
  stdout_str("  sign     --alg <HS256|HS512> (--secret <s>|--secret-b64url <b64>)\n           (--payload <json>|[--iss/--sub/--aud/--jti/--exp/--nbf/--iat])\n  verify   --token <jwt> (--secret <s>|--secret-b64url <b64>) [--alg <A>]\n           [--now <ts>] [--leeway <s>] [--iss <s>] [--aud <s>] [--max-age <s>] [--check-iat] [--quiet]\n  inspect  --token <jwt>\n  selftest Run FIPS 180-4, RFC 4231/4648/7515/7519 & attack checks\n  bench    [--iters <N>] [--alg <HS256|HS512>] (default: 100000 HS256)\n  demo     Mint, verify, tamper-catch, expiry & alg=none walkthrough\n  Global:  --no-color (pure ASCII, zero ANSI escape bytes)\n")
}

fn run_demo(color: bool) -> i32 {
  region dr {
    let mut c32 = alloc<u32>(136usize) in dr
    let mut c64 = alloc<u64>(264usize) in dr
    let mut cbu = alloc<u8>(3072usize) in dr
    init_crypto_tables(c32, c64)

    let mut secret = alloc<u8>(64usize) in dr
    let secret_len: usize = copy_str_to_buf("demo-signing-secret", secret, 0usize)
    let mut payload = alloc<u8>(256usize) in dr
    let pay_len: usize = copy_str_to_buf("{\"iss\":\"phase-auth\",\"sub\":\"eva\",\"aud\":\"api\",\"nbf\":1700000000,\"exp\":1700003600,\"iat\":1700000000}", payload, 0usize)
    let mut tok = alloc<u8>(512usize) in dr
    let mut sig_raw = alloc<u8>(64usize) in dr
    let mut hdr_dec = alloc<u8>(256usize) in dr
    let mut pay_dec = alloc<u8>(512usize) in dr
    let mut vopts = alloc<i64>(6usize) in dr
    let mut vmeta = alloc<usize>(12usize) in dr
    let mut vtimes = alloc<i64>(4usize) in dr
    let mut vstr = alloc<u8>(2048usize) in dr
    let mut exp_iss = alloc<u8>(32usize) in dr
    let mut exp_aud = alloc<u8>(32usize) in dr
    vmeta[0usize] = copy_str_to_buf("phase-auth", exp_iss, 0usize)
    vmeta[1usize] = copy_str_to_buf("api", exp_aud, 0usize)

    let tlen: usize = jwt_sign(1i32, secret, secret_len, payload, pay_len, true, tok, sig_raw, c32, c64, cbu, vmeta, vtimes) as usize

    vopts[0usize] = 1i64; vopts[1usize] = 1i64; vopts[2usize] = 1700001000i64; vopts[3usize] = 0i64; vopts[4usize] = 0i64; vopts[5usize] = -1i64
    let rc1: i32 = jwt_verify(tok, tlen, secret, secret_len, vopts, exp_iss, exp_aud, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr)

    let sv: u8 = tok[tlen - 3usize]
    tok[tlen - 3usize] = if sv == 65u8 { 66u8 } else { 65u8 }
    let rc2: i32 = jwt_verify(tok, tlen, secret, secret_len, vopts, exp_iss, exp_aud, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr)
    tok[tlen - 3usize] = sv

    vopts[2usize] = 1700009999i64
    let rc3: i32 = jwt_verify(tok, tlen, secret, secret_len, vopts, exp_iss, exp_aud, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr)

    let nlen: usize = copy_str_to_buf("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJldmEifQ.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", tok, 0usize)
    vopts[0usize] = 0i64; vopts[1usize] = 0i64; vmeta[0usize] = 0usize; vmeta[1usize] = 0usize
    let rc4: i32 = jwt_verify(tok, nlen, secret, secret_len, vopts, exp_iss, exp_aud, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr)

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
    stdout_str("=== phase_jwt Live Demo (Pure Phase, Zero Deps, Zero unsafe) ===\n")
    stdout_esc(color, "[0m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("[1] Valid HS256 mint + verify (iss=phase-auth, aud=api): ")
    stdout_str(err_code_name(rc1)); stdout_str("\n")
    stdout_esc(color, "[38;2;245;158;11m")
    stdout_str("[2] Flip 1 char in signature:                            "); stdout_str(err_code_name(rc2)); stdout_str("\n")
    stdout_str("[3] Check after expiration (now=1700009999):             "); stdout_str(err_code_name(rc3)); stdout_str("\n")
    stdout_str("[4] Forged alg=none bypass attempt:                      "); stdout_str(err_code_name(rc4)); stdout_esc(color, "[0m"); stdout_str("\n")
    if rc1 == 0i32 && rc2 == 9i32 && rc3 == 12i32 && rc4 == 6i32 { 0i32 } else { 1i32 }
  }
}

fn append_json_escaped(dst: &mut [u8], pos: &mut [usize], src: &[u8], len: usize) -> () {
  buf_byte(dst, pos, 34u8)
  for i in 0usize..len {
    let b: u8 = src[i]
    if b == 34u8 { buf_byte(dst, pos, 92u8); buf_byte(dst, pos, 34u8) }
    else if b == 92u8 { buf_byte(dst, pos, 92u8); buf_byte(dst, pos, 92u8) }
    else if b == 8u8 { buf_byte(dst, pos, 92u8); buf_byte(dst, pos, 98u8) }
    else if b == 12u8 { buf_byte(dst, pos, 92u8); buf_byte(dst, pos, 102u8) }
    else if b == 10u8 { buf_byte(dst, pos, 92u8); buf_byte(dst, pos, 110u8) }
    else if b == 13u8 { buf_byte(dst, pos, 92u8); buf_byte(dst, pos, 114u8) }
    else if b == 9u8 { buf_byte(dst, pos, 92u8); buf_byte(dst, pos, 116u8) }
    else if b < 32u8 {
      buf_str(dst, pos, "\\u00")
      let hi: u32 = ((b >> 4u8) & 15u8) as u32
      let lo: u32 = (b & 15u8) as u32
      buf_byte(dst, pos, if hi < 10u32 { (48u32 + hi) as u8 } else { (87u32 + hi) as u8 })
      buf_byte(dst, pos, if lo < 10u32 { (48u32 + lo) as u8 } else { (87u32 + lo) as u8 })
    } else { buf_byte(dst, pos, b) }
  }
  buf_byte(dst, pos, 34u8)
}

fn run_inspect(tok: &[u8], tok_len: usize, color: bool) -> i32 {
  region ir {
    let mut dot1: usize = 0usize
    let mut dot2: usize = 0usize
    let mut dots: usize = 0usize
    for i in 0usize..tok_len {
      if tok[i] == 46u8 {
        if dots == 0usize { dot1 = i } else if dots == 1usize { dot2 = i }
        dots = dots + 1usize
      }
    }
    if dots != 2usize || dot1 == 0usize || dot2 <= dot1 + 1usize || dot2 + 1usize >= tok_len {
      stderr_str("phase_jwt inspect: invalid JWT structure\n"); return 1i32
    }
    let mut hdr_dec = alloc<u8>(4096usize) in ir
    let mut pay_dec = alloc<u8>(16384usize) in ir
    let mut sig_dec = alloc<u8>(256usize) in ir
    let mut cbu = alloc<u8>(64usize) in ir
    let mut slen = alloc<usize>(4usize) in ir
    let mut snum = alloc<i64>(4usize) in ir
    let hl: i64 = b64url_decode(tok, 0usize, dot1, hdr_dec, 0usize, 4096usize)
    let pl: i64 = b64url_decode(tok, dot1 + 1usize, dot2 - dot1 - 1usize, pay_dec, 0usize, 16384usize)
    let sl: i64 = b64url_decode(tok, dot2 + 1usize, tok_len - dot2 - 1usize, sig_dec, 0usize, 256usize)
    if hl <= 0i64 || pl <= 0i64 || sl < 0i64 || !json_validate_object(hdr_dec, hl as usize, cbu, slen, snum) || !json_validate_object(pay_dec, pl as usize, cbu, slen, snum) {
      stderr_str("phase_jwt inspect: invalid Base64URL or JSON\n"); return 1i32
    }
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
    stdout_str("Header:    "); stdout_esc(color, "[0m"); stdout_slice(hdr_dec, 0usize, hl as usize); stdout_str("\n")
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("Payload:   "); stdout_esc(color, "[0m"); stdout_slice(pay_dec, 0usize, pl as usize); stdout_str("\n")
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;37;99;235m")
    stdout_str("Signature: "); stdout_esc(color, "[0m"); stdout_u64(sl as u64); stdout_str(" bytes (")
    stdout_hex_bytes(sig_dec, if (sl as usize) < 8usize { sl as usize } else { 8usize })
    stdout_str("...)\n")
    stdout_esc(color, "[38;2;245;158;11m")
    stdout_str("WARNING: Signature NOT verified in inspect mode. Use `phase_jwt verify`.\n")
    stdout_esc(color, "[0m")
    0i32
  }
}

fn main() -> i32 {
  let argc_i: i64 = cli_arg_count()
  if argc_i <= 1i64 { print_usage(true); return 0i32 }
  let argc: usize = argc_i as usize

  region mr {
    let mut tmp = alloc<u8>(16384usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut color: bool = true

    for i in 1usize..argc {
      let n_i: i64 = cli_arg_bytes(i, tmp)
      if n_i > 0i64 {
        let n: usize = n_i as usize
        if arg_eq(tmp, n, "--no-color") { color = false }
        else if cmd_len == 0usize && tmp[0usize] != 45u8 {
          let cl: usize = if n < 64usize { n } else { 64usize }
          for k in 0usize..cl { cmd[k] = tmp[k] }
          cmd_len = cl
        }
      }
    }

    if cmd_len == 0usize || arg_eq(cmd, cmd_len, "help") { print_usage(color); return 0i32 }
    if arg_eq(cmd, cmd_len, "selftest") || arg_eq(cmd, cmd_len, "demo") {
      for k in 1usize..argc {
        let kn: i64 = cli_arg_bytes(k, tmp)
        if kn <= 0i64 { continue }
        let kl: usize = kn as usize
        if k == 1usize && arg_eq(tmp, kl, "selftest") { continue }
        if k == 1usize && arg_eq(tmp, kl, "demo") { continue }
        if arg_eq(tmp, kl, "--no-color") { continue }
        if arg_eq(tmp, kl, "-h") || arg_eq(tmp, kl, "--help") { print_usage(color); return 0i32 }
        stderr_str("phase_jwt: unexpected argument\n")
        return 2i32
      }
      if arg_eq(cmd, cmd_len, "selftest") { return run_selftest(color) }
      return run_demo(color)
    }

    let mut tok_buf = alloc<u8>(16384usize) in mr
    let mut tok_len: usize = 0usize
    let mut sec_buf = alloc<u8>(4096usize) in mr
    let mut sec_len: usize = 0usize
    let mut has_secret: bool = false
    let mut pay_buf = alloc<u8>(16384usize) in mr
    let mut pay_len: usize = 0usize
    let mut iss_buf = alloc<u8>(512usize) in mr
    let mut iss_len: usize = 0usize
    let mut sub_buf = alloc<u8>(512usize) in mr
    let mut sub_len: usize = 0usize
    let mut aud_buf = alloc<u8>(512usize) in mr
    let mut aud_len: usize = 0usize
    let mut jti_buf = alloc<u8>(512usize) in mr
    let mut jti_len: usize = 0usize

    let mut alg: i32 = 0i32
    let mut has_exp: bool = false; let mut exp_ts: i64 = 0i64
    let mut has_nbf: bool = false; let mut nbf_ts: i64 = 0i64
    let mut has_iat: bool = false; let mut iat_ts: i64 = 0i64
    let mut has_now: bool = false; let mut now_ts: i64 = 0i64
    let mut leeway: i64 = 0i64
    let mut max_age: i64 = -1i64
    let mut check_iat: bool = false
    let mut quiet: bool = false
    let mut cache_key: bool = false
    let mut iters: usize = 100000usize
    let mut ok_flag = alloc<u8>(1usize) in mr

    let mut i: usize = 1usize
    while i < argc {
      let n_i: i64 = cli_arg_bytes(i, tmp)
      if n_i <= 0i64 { i = i + 1usize; continue }
      let n: usize = n_i as usize

      if arg_eq(tmp, n, "-h") || arg_eq(tmp, n, "--help") { print_usage(color); return 0i32 }
      else if i == 1usize && arg_eq(tmp, n, "sign") { i = i + 1usize; continue }
      else if i == 1usize && arg_eq(tmp, n, "verify") { i = i + 1usize; continue }
      else if i == 1usize && arg_eq(tmp, n, "inspect") { i = i + 1usize; continue }
      else if i == 1usize && arg_eq(tmp, n, "bench") { i = i + 1usize; continue }
      else if arg_eq(tmp, n, "--no-color") { color = false }
      else if arg_eq(tmp, n, "--quiet") || arg_eq(tmp, n, "-q") { quiet = true }
      else if arg_eq(tmp, n, "--cache-key") { cache_key = true }
      else if arg_eq(tmp, n, "--check-iat") { check_iat = true }
      else if arg_eq(tmp, n, "--alg") {
        if i + 1usize >= argc { stderr_str("phase_jwt: --alg requires HS256 or HS512\n"); return 2i32 }
        i = i + 1usize; let vn: i64 = cli_arg_bytes(i, tmp)
        if vn > 0i64 && arg_eq(tmp, vn as usize, "HS256") { alg = 1i32 }
        else if vn > 0i64 && arg_eq(tmp, vn as usize, "HS512") { alg = 2i32 }
        else { stderr_str("phase_jwt: unsupported --alg (use HS256 or HS512)\n"); return 2i32 }
      } else if arg_eq(tmp, n, "--token") {
        if i + 1usize >= argc { stderr_str("phase_jwt: --token requires a value\n"); return 2i32 }
        i = i + 1usize; let vn: i64 = cli_arg_bytes(i, tok_buf); if vn > 0i64 { tok_len = vn as usize }
      } else if arg_eq(tmp, n, "--secret") {
        if i + 1usize >= argc { stderr_str("phase_jwt: --secret requires a value\n"); return 2i32 }
        i = i + 1usize; let vn: i64 = cli_arg_bytes(i, sec_buf); if vn >= 0i64 { sec_len = vn as usize; has_secret = true }
      } else if arg_eq(tmp, n, "--secret-b64url") {
        if i + 1usize >= argc { stderr_str("phase_jwt: --secret-b64url requires a value\n"); return 2i32 }
        i = i + 1usize; let vn: i64 = cli_arg_bytes(i, tmp)
        let dl: i64 = if vn > 0i64 { b64url_decode(tmp, 0usize, vn as usize, sec_buf, 0usize, 4096usize) } else { -1i64 }
        if dl < 0i64 { stderr_str("phase_jwt: invalid --secret-b64url\n"); return 2i32 }
        sec_len = dl as usize; has_secret = true
      } else if arg_eq(tmp, n, "--payload") {
        if i + 1usize >= argc { return 2i32 }
        i = i + 1usize; let vn: i64 = cli_arg_bytes(i, pay_buf); if vn > 0i64 { pay_len = vn as usize }
      } else if arg_eq(tmp, n, "--iss") {
        if i + 1usize >= argc { return 2i32 }
        i = i + 1usize; let vn: i64 = cli_arg_bytes(i, iss_buf); if vn > 0i64 { iss_len = vn as usize }
      } else if arg_eq(tmp, n, "--sub") {
        if i + 1usize >= argc { return 2i32 }
        i = i + 1usize; let vn: i64 = cli_arg_bytes(i, sub_buf); if vn > 0i64 { sub_len = vn as usize }
      } else if arg_eq(tmp, n, "--aud") {
        if i + 1usize >= argc { return 2i32 }
        i = i + 1usize; let vn: i64 = cli_arg_bytes(i, aud_buf); if vn > 0i64 { aud_len = vn as usize }
      } else if arg_eq(tmp, n, "--jti") {
        if i + 1usize >= argc { return 2i32 }
        i = i + 1usize; let vn: i64 = cli_arg_bytes(i, jti_buf); if vn > 0i64 { jti_len = vn as usize }
      } else if arg_eq(tmp, n, "--exp") {
        if i + 1usize >= argc { return 2i32 }
        i = i + 1usize; let vn: i64 = cli_arg_bytes(i, tmp)
        exp_ts = parse_i64_slice(tmp, if vn > 0i64 { vn as usize } else { 0usize }, ok_flag)
        if ok_flag[0usize] == 0u8 { return 2i32 }
        has_exp = true
      } else if arg_eq(tmp, n, "--nbf") {
        if i + 1usize >= argc { return 2i32 }
        i = i + 1usize; let vn: i64 = cli_arg_bytes(i, tmp)
        nbf_ts = parse_i64_slice(tmp, if vn > 0i64 { vn as usize } else { 0usize }, ok_flag)
        if ok_flag[0usize] == 0u8 { return 2i32 }
        has_nbf = true
      } else if arg_eq(tmp, n, "--iat") {
        if i + 1usize >= argc { return 2i32 }
        i = i + 1usize; let vn: i64 = cli_arg_bytes(i, tmp)
        iat_ts = parse_i64_slice(tmp, if vn > 0i64 { vn as usize } else { 0usize }, ok_flag)
        if ok_flag[0usize] == 0u8 { return 2i32 }
        has_iat = true
      } else if arg_eq(tmp, n, "--now") {
        if i + 1usize >= argc { return 2i32 }
        i = i + 1usize; let vn: i64 = cli_arg_bytes(i, tmp)
        now_ts = parse_i64_slice(tmp, if vn > 0i64 { vn as usize } else { 0usize }, ok_flag)
        if ok_flag[0usize] == 0u8 { return 2i32 }
        has_now = true
      } else if arg_eq(tmp, n, "--leeway") {
        if i + 1usize >= argc { return 2i32 }
        i = i + 1usize; let vn: i64 = cli_arg_bytes(i, tmp)
        leeway = parse_i64_slice(tmp, if vn > 0i64 { vn as usize } else { 0usize }, ok_flag)
        if ok_flag[0usize] == 0u8 || leeway < 0i64 { return 2i32 }
      } else if arg_eq(tmp, n, "--max-age") {
        if i + 1usize >= argc { return 2i32 }
        i = i + 1usize; let vn: i64 = cli_arg_bytes(i, tmp)
        max_age = parse_i64_slice(tmp, if vn > 0i64 { vn as usize } else { 0usize }, ok_flag)
        if ok_flag[0usize] == 0u8 || max_age < 0i64 { return 2i32 }
      } else if arg_eq(tmp, n, "--iters") {
        if i + 1usize >= argc { return 2i32 }
        i = i + 1usize; let vn: i64 = cli_arg_bytes(i, tmp)
        let iv: i64 = parse_i64_slice(tmp, if vn > 0i64 { vn as usize } else { 0usize }, ok_flag)
        if ok_flag[0usize] == 0u8 || iv <= 0i64 { return 2i32 }
        iters = iv as usize
      } else {
        stderr_str("phase_jwt: unexpected argument (try --help)\n")
        return 2i32
      }
      i = i + 1usize
    }

    if arg_eq(cmd, cmd_len, "bench") { return run_bench(iters, if alg == 0i32 { 1i32 } else { alg }, cache_key, color) }
    if arg_eq(cmd, cmd_len, "inspect") {
      if tok_len == 0usize { stderr_str("phase_jwt inspect: missing --token\n"); return 2i32 }
      return run_inspect(tok_buf, tok_len, color)
    }

    let mut c32 = alloc<u32>(136usize) in mr
    let mut c64 = alloc<u64>(264usize) in mr
    let mut cbu = alloc<u8>(3072usize) in mr
    init_crypto_tables(c32, c64)
    let mut vmeta = alloc<usize>(12usize) in mr
    let mut vtimes = alloc<i64>(4usize) in mr

    if arg_eq(cmd, cmd_len, "sign") {
      if !has_secret { stderr_str("phase_jwt sign: missing --secret\n"); return 2i32 }
      let salg: i32 = if alg == 0i32 { 1i32 } else { alg }
      if pay_len == 0usize {
        let mut bp = alloc<usize>(1usize) in mr
        bp[0usize] = 0usize
        buf_byte(pay_buf, bp, 123u8)
        let mut nc: bool = false
        if iss_len > 0usize { buf_str(pay_buf, bp, "\"iss\":"); append_json_escaped(pay_buf, bp, iss_buf, iss_len); nc = true }
        if sub_len > 0usize { if nc { buf_byte(pay_buf, bp, 44u8) }; buf_str(pay_buf, bp, "\"sub\":"); append_json_escaped(pay_buf, bp, sub_buf, sub_len); nc = true }
        if aud_len > 0usize { if nc { buf_byte(pay_buf, bp, 44u8) }; buf_str(pay_buf, bp, "\"aud\":"); append_json_escaped(pay_buf, bp, aud_buf, aud_len); nc = true }
        if jti_len > 0usize { if nc { buf_byte(pay_buf, bp, 44u8) }; buf_str(pay_buf, bp, "\"jti\":"); append_json_escaped(pay_buf, bp, jti_buf, jti_len); nc = true }
        if has_iat { if nc { buf_byte(pay_buf, bp, 44u8) }; buf_str(pay_buf, bp, "\"iat\":"); buf_i64(pay_buf, bp, iat_ts); nc = true }
        if has_nbf { if nc { buf_byte(pay_buf, bp, 44u8) }; buf_str(pay_buf, bp, "\"nbf\":"); buf_i64(pay_buf, bp, nbf_ts); nc = true }
        if has_exp { if nc { buf_byte(pay_buf, bp, 44u8) }; buf_str(pay_buf, bp, "\"exp\":"); buf_i64(pay_buf, bp, exp_ts) }
        buf_byte(pay_buf, bp, 125u8)
        pay_len = bp[0usize]
      }
      let mut out_tok = alloc<u8>(24576usize) in mr
      let mut sig_raw = alloc<u8>(64usize) in mr
      let tlen: i64 = jwt_sign(salg, sec_buf, sec_len, pay_buf, pay_len, true, out_tok, sig_raw, c32, c64, cbu, vmeta, vtimes)
      if tlen < 0i64 { stderr_str("phase_jwt sign: payload must be a valid JSON object\n"); return 1i32 }
      out_tok[tlen as usize] = 10u8
      let _w: i64 = write_stdout_bytes(&out_tok[0usize..((tlen as usize) + 1usize)])
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "verify") {
      if tok_len == 0usize || !has_secret { stderr_str("phase_jwt verify: requires --token and --secret\n"); return 2i32 }
      let mut hdr_dec = alloc<u8>(4096usize) in mr
      let mut pay_dec = alloc<u8>(16384usize) in mr
      let mut vopts = alloc<i64>(6usize) in mr
      let mut vstr = alloc<u8>(2048usize) in mr
      vopts[0usize] = alg as i64
      vopts[1usize] = if has_now { 1i64 } else { 0i64 }
      vopts[2usize] = now_ts; vopts[3usize] = leeway
      vopts[4usize] = if check_iat { 1i64 } else { 0i64 }
      vopts[5usize] = max_age
      vmeta[0usize] = iss_len; vmeta[1usize] = aud_len

      let rc: i32 = jwt_verify(tok_buf, tok_len, sec_buf, sec_len, vopts, iss_buf, aud_buf, hdr_dec, pay_dec, c32, c64, cbu, vmeta, vtimes, vstr)
      if !quiet {
        if rc == 0i32 {
          stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
          stdout_str("VALID"); stdout_esc(color, "[0m")
          stdout_str(" alg="); stdout_str(if vmeta[2usize] == 1usize { "HS256" } else { "HS512" })
          let fl: usize = vmeta[7usize]
          if (fl & 8usize) != 0usize { stdout_str(" iss="); stdout_slice(vstr, 0usize, vmeta[3usize]) }
          if (fl & 16usize) != 0usize { stdout_str(" sub="); stdout_slice(vstr, 512usize, vmeta[4usize]) }
          if (fl & 32usize) != 0usize { stdout_str(" aud="); stdout_slice(vstr, 1024usize, vmeta[5usize]) }
          if (fl & 1usize) != 0usize { stdout_str(" exp="); stdout_i64(vtimes[0usize]) }
          if (fl & 2usize) != 0usize { stdout_str(" nbf="); stdout_i64(vtimes[1usize]) }
          if (fl & 4usize) != 0usize { stdout_str(" iat="); stdout_i64(vtimes[2usize]) }
          stdout_str("\n")
        } else {
          stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;245;158;11m")
          stdout_str("REJECTED "); stdout_str(err_code_name(rc)); stdout_esc(color, "[0m")
          stdout_str(": "); stdout_str(err_code_desc(rc)); stdout_str("\n")
        }
      }
      return if rc == 0i32 { 0i32 } else { 1i32 }
    }

    stderr_str("phase_jwt: unknown command (try --help)\n")
    2i32
  }
}
