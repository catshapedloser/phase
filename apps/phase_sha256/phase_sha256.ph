use std::arch::{sha256_block, sha256_block_at}
// phase_sha256.ph - Pure safe Phase FIPS 180-4 SHA-256 CLI tool
// Zero unsafe, zero external crypto libraries, zero non-ASCII bytes.
// Streaming 64 KiB POSIX I/O with flat region-allocated buffers.
// Drop-in replacement for /usr/bin/shasum -a 256 / sha256sum.
//
// Usage:
//   phase_sha256 [OPTION]... [FILE]...
//   -a, --algorithm 256  select SHA-256 (only 256 is supported)
//   -b, --binary         read/emit in binary mode (* marker)
//   -t, --text           read/emit in text mode (default)
//   -c, --check          read SHA-256 sums from the FILEs and check them
//   -q, --quiet          don't print OK for each successfully verified file
//   -s, --status         don't output anything, status code shows success
//       --strict         exit non-zero for improperly formatted checksum lines
//   -h, --help           display this help and exit
//   --no-color           accepted for compatibility (output is always plain text)
//   --                   end of options
//   -                    read standard input

use std::fs::{open_ro, read_fd_range, write_fd_range, close_fd};

const READ_BUF_SIZE: usize = 65536usize
const OUT_BUF_SIZE: usize = 16384usize
const PATH_BUF_SIZE: usize = 4096usize
const LINE_BUF_SIZE: usize = 4352usize

// ============================================================================
// POSIX I/O Helpers
// ============================================================================

fn write_all_fd(fd: i32, buf: &[u8], len: usize) -> i32
  requires buf.len() >= len
{
  if len == 0usize { return 0i32 }
  let mut off: usize = 0usize
  while off < len {
    let rem: usize = len - off
    let nw: i64 = write_fd_range(fd, &buf[off..len], rem)
    if nw <= 0i64 { return -1i32 }
    off = off + (nw as usize)
  }
  return 0i32
}

fn write_str_fd(fd: i32, s: str, tmp: &mut [u8]) -> () {
  let slen: usize = s.len()
  let tlen: usize = tmp.len()
  if tlen == 0usize { return () }
  let mut off: usize = 0usize
  while off < slen {
    let mut n: usize = 0usize
    while n < tlen && off + n < slen {
      tmp[n] = str_byte(s, off + n)
      n = n + 1usize
    }
    if n <= tmp.len() {
      let _w: i32 = write_all_fd(fd, tmp, n)
    }
    off = off + n
  }
}

fn open_readonly(path_buf: &[u8], path_len: usize, path_z: &mut [u8]) -> i32 {
  if path_len == 0usize || path_len >= path_z.len() || path_len > path_buf.len() {
    return -1i32
  }
  let mut i: usize = 0usize
  while i < path_len {
    let b: u8 = path_buf[i]
    if b == 0u8 { return -1i32 }
    path_z[i] = b
    i = i + 1usize
  }
  path_z[path_len] = 0u8
  return open_ro(&path_buf[0usize..path_len])
}

// ============================================================================
// Byte & Hex Formatting Helpers
// ============================================================================

fn eq_str(buf: &[u8], len: usize, s: str) -> bool {
  let slen: usize = s.len()
  if len != slen || len > buf.len() { return false }
  let mut i: usize = 0usize
  while i < slen {
    if buf[i] != str_byte(s, i) { return false }
    i = i + 1usize
  }
  return true
}

fn starts_with_str(buf: &[u8], len: usize, s: str) -> bool {
  let slen: usize = s.len()
  if len < slen || len > buf.len() { return false }
  let mut i: usize = 0usize
  while i < slen {
    if buf[i] != str_byte(s, i) { return false }
    i = i + 1usize
  }
  return true
}

fn hex_nibble_char(v: u8) -> u8 {
  let n: u8 = v & 15u8
  if n < 10u8 { return 48u8 + n }
  return 87u8 + n
}

fn parse_hex_nibble(b: u8) -> i32 {
  if b >= 48u8 && b <= 57u8 { return (b - 48u8) as i32 }
  if b >= 97u8 && b <= 102u8 { return (b - 87u8) as i32 }
  if b >= 65u8 && b <= 70u8 { return (b - 55u8) as i32 }
  return -1i32
}

fn format_digest_hex(state: &[u32], out: &mut [u8]) -> ()
  requires state.len() >= 8usize
  requires out.len() >= 64usize
{
  let mut i: usize = 0usize
  while i < 8usize {
    let w: u32 = state[i]
    let base: usize = i * 8usize
    out[base + 0usize] = hex_nibble_char(((w >> 28u32) & 15u32) as u8)
    out[base + 1usize] = hex_nibble_char(((w >> 24u32) & 15u32) as u8)
    out[base + 2usize] = hex_nibble_char(((w >> 20u32) & 15u32) as u8)
    out[base + 3usize] = hex_nibble_char(((w >> 16u32) & 15u32) as u8)
    out[base + 4usize] = hex_nibble_char(((w >> 12u32) & 15u32) as u8)
    out[base + 5usize] = hex_nibble_char(((w >> 8u32) & 15u32) as u8)
    out[base + 6usize] = hex_nibble_char(((w >> 4u32) & 15u32) as u8)
    out[base + 7usize] = hex_nibble_char((w & 15u32) as u8)
    i = i + 1usize
  }
}

fn push_u64_dec(out: &mut [u8], pos: usize, val: u64) -> usize {
  if pos >= out.len() { return pos }
  if val == 0u64 {
    out[pos] = 48u8
    return pos + 1usize
  }
  let mut v: u64 = val
  let mut digits: usize = 0usize
  while v > 0u64 {
    digits = digits + 1usize
    v = v / 10u64
  }
  if pos + digits > out.len() { return pos }
  v = val
  let mut i: usize = digits
  while i > 0usize {
    i = i - 1usize
    out[pos + i] = (48u64 + (v % 10u64)) as u8
    v = v / 10u64
  }
  return pos + digits
}

fn push_byte(out: &mut [u8], pos: usize, b: u8) -> usize {
  if pos < out.len() {
    out[pos] = b
    return pos + 1usize
  }
  return pos
}

fn push_slice(out: &mut [u8], pos: usize, src: &[u8], src_len: usize) -> usize {
  let out_len: usize = out.len()
  let slen: usize = if src_len <= src.len() { src_len } else { src.len() }
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < slen && p < out_len {
    out[p] = src[i]
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn push_str(out: &mut [u8], pos: usize, s: str) -> usize {
  let out_len: usize = out.len()
  let slen: usize = s.len()
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < slen && p < out_len {
    out[p] = str_byte(s, i)
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn print_err_path(prefix: str, path: &[u8], path_len: usize, suffix: str, tmp: &mut [u8]) -> () {
  let mut p: usize = 0usize
  p = push_str(tmp, p, prefix)
  p = push_slice(tmp, p, path, path_len)
  p = push_str(tmp, p, suffix)
  if p <= tmp.len() {
    let _w: i32 = write_all_fd(2i32, tmp, p)
  }
}

fn print_usage(tmp: &mut [u8]) -> () {
  let mut p: usize = 0usize
  p = push_str(tmp, p, "Usage: phase_sha256 [OPTION]... [FILE]...\n")
  p = push_str(tmp, p, "Print or check SHA-256 (FIPS 180-4) checksums.\n\n")
  p = push_str(tmp, p, "With no FILE, or when FILE is -, read standard input.\n\n")
  p = push_str(tmp, p, "  -a, --algorithm 256  select SHA-256 (only 256 is supported)\n")
  p = push_str(tmp, p, "  -b, --binary         read/emit in binary mode (* marker)\n")
  p = push_str(tmp, p, "  -t, --text           read/emit in text mode (default)\n")
  p = push_str(tmp, p, "  -c, --check          read SHA-256 sums from the FILEs and check them\n")
  p = push_str(tmp, p, "  -q, --quiet          don't print OK for each successfully verified file\n")
  p = push_str(tmp, p, "  -s, --status         don't output anything, status code shows success\n")
  p = push_str(tmp, p, "      --strict         exit non-zero for improperly formatted checksum lines\n")
  p = push_str(tmp, p, "  -h, --help           display this help and exit\n")
  p = push_str(tmp, p, "  --no-color           plain ASCII output (default)\n")
  p = push_str(tmp, p, "  --                   end of options\n")
  if p <= tmp.len() {
    let _w: i32 = write_all_fd(1i32, tmp, p)
  }
}

// ============================================================================
// Pure Safe Phase FIPS 180-4 SHA-256 (Level 2 HW-Accelerated)
// ============================================================================

fn sha256_init(state: &mut [u32]) -> ()
  requires state.len() >= 8usize
{
  state[0usize] = 0x6a09e667u32
  state[1usize] = 0xbb67ae85u32
  state[2usize] = 0x3c6ef372u32
  state[3usize] = 0xa54ff53au32
  state[4usize] = 0x510e527fu32
  state[5usize] = 0x9b05688cu32
  state[6usize] = 0x1f83d9abu32
  state[7usize] = 0x5be0cd19u32
}

fn sha256_update(
  state: &mut [u32],
  block: &mut [u8],
  block_len_in: usize,
  data: &[u8],
  data_len: usize
) -> usize
  requires state.len() >= 8usize
  requires block.len() >= 64usize
  requires data.len() >= data_len
{
  let mut blen: usize = block_len_in
  let mut off: usize = 0usize

  if blen > 0usize && blen < 64usize {
    let need: usize = 64usize - blen
    let take: usize = if data_len < need { data_len } else { need }
    let mut i: usize = 0usize
    while i < take && blen + i < block.len() && i < data.len() {
      block[blen + i] = data[i]
      i = i + 1usize
    }
    blen = blen + take
    off = take
    if blen == 64usize {
      sha256_block(state, block)
      blen = 0usize
    }
  }

  while off + 64usize <= data_len {
    sha256_block_at(state, data, off)
    off = off + 64usize
  }

  while off < data_len && blen < block.len() {
    block[blen] = data[off]
    blen = blen + 1usize
    off = off + 1usize
  }
  return blen
}

fn sha256_final(
  state: &mut [u32],
  block: &mut [u8],
  block_len_in: usize,
  total_bytes: u64
) -> ()
  requires state.len() >= 8usize
  requires block.len() >= 64usize
{
  let mut blen: usize = if block_len_in < 64usize { block_len_in } else { 0usize }
  let total_bits: u64 = total_bytes * 8u64

  block[blen] = 0x80u8
  blen = blen + 1usize

  if blen > 56usize {
    while blen < 64usize {
      block[blen] = 0u8
      blen = blen + 1usize
    }
    sha256_block(state, block)
    blen = 0usize
  }

  while blen < 56usize {
    block[blen] = 0u8
    blen = blen + 1usize
  }

  block[56usize] = ((total_bits >> 56u64) & 255u64) as u8
  block[57usize] = ((total_bits >> 48u64) & 255u64) as u8
  block[58usize] = ((total_bits >> 40u64) & 255u64) as u8
  block[59usize] = ((total_bits >> 32u64) & 255u64) as u8
  block[60usize] = ((total_bits >> 24u64) & 255u64) as u8
  block[61usize] = ((total_bits >> 16u64) & 255u64) as u8
  block[62usize] = ((total_bits >> 8u64) & 255u64) as u8
  block[63usize] = (total_bits & 255u64) as u8

  sha256_block(state, block)
}

fn hash_fd(
  fd: i32,
  read_buf: &mut [u8],
  block: &mut [u8],
  state: &mut [u32]
) -> i32
  requires read_buf.len() >= READ_BUF_SIZE
  requires block.len() >= 64usize
  requires state.len() >= 8usize
{
  sha256_init(state)
  let mut blen: usize = 0usize
  let mut total_bytes: u64 = 0u64

  while true {
    let nr: i64 = read_fd_range(fd, &mut read_buf[0usize..READ_BUF_SIZE], READ_BUF_SIZE)
    if nr < 0i64 { return -1i32 }
    if nr == 0i64 { break }
    let n: usize = nr as usize
    if n > READ_BUF_SIZE { return -1i32 }
    blen = sha256_update(state, block, blen, read_buf, n)
    total_bytes = total_bytes + (n as u64)
  }

  sha256_final(state, block, blen, total_bytes)
  return 0i32
}

// ============================================================================
// Check Mode (-c / --check)
// ============================================================================

fn parse_check_line(line: &[u8], line_len: usize, exp_hex: &mut [u8]) -> i32
  requires exp_hex.len() >= 64usize
{
  // Returns start offset of filename inside line on success, or -1 if malformed.
  // Expected format: <64-hex>  <filename>  OR  <64-hex> *<filename>
  if line_len < 67usize || line_len > line.len() { return -1i32 }
  let mut i: usize = 0usize
  while i < 64usize {
    let b: u8 = line[i]
    let nib: i32 = parse_hex_nibble(b)
    if nib < 0i32 { return -1i32 }
    exp_hex[i] = hex_nibble_char(nib as u8)
    i = i + 1usize
  }
  if line[64usize] != 32u8 { return -1i32 }
  let mode_b: u8 = line[65usize]
  if mode_b != 32u8 && mode_b != 42u8 { return -1i32 }
  return 66i32
}

fn digests_eq(a: &[u8], b: &[u8]) -> bool
  requires a.len() >= 64usize
  requires b.len() >= 64usize
{
  let mut i: usize = 0usize
  while i < 64usize {
    if a[i] != b[i] { return false }
    i = i + 1usize
  }
  return true
}

fn check_one_line(
  line: &[u8],
  line_len_raw: usize,
  quiet_mode: bool,
  status_mode: bool,
  exp_hex: &mut [u8],
  got_hex: &mut [u8],
  target_buf: &mut [u8],
  path_z: &mut [u8],
  read_buf: &mut [u8],
  block: &mut [u8],
  state: &mut [u32],
  out_buf: &mut [u8],
  err_buf: &mut [u8]
) -> i32
  requires exp_hex.len() >= 64usize
  requires got_hex.len() >= 64usize
  requires read_buf.len() >= READ_BUF_SIZE
  requires block.len() >= 64usize
  requires state.len() >= 8usize
{
  // Returns: 0 = OK, 1 = FAILED checksum, 2 = open/read error, 3 = malformed, 4 = empty skip
  let mut line_len: usize = line_len_raw
  if line_len > 0usize && line_len <= line.len() && line[line_len - 1usize] == 13u8 {
    line_len = line_len - 1usize
  }
  if line_len == 0usize { return 4i32 }

  let fname_off_i32: i32 = parse_check_line(line, line_len, exp_hex)
  if fname_off_i32 < 0i32 { return 3i32 }
  let fname_off: usize = fname_off_i32 as usize
  let fname_len: usize = line_len - fname_off
  if fname_len == 0usize || fname_len >= target_buf.len() { return 3i32 }

  let mut i: usize = 0usize
  while i < fname_len {
    target_buf[i] = line[fname_off + i]
    i = i + 1usize
  }

  let is_stdin: bool = (fname_len == 1usize && target_buf[0usize] == 45u8)
  let mut fd: i32 = 0i32
  if !is_stdin {
    fd = open_readonly(target_buf, fname_len, path_z)
    if fd < 0i32 {
      if !status_mode {
        print_err_path("phase_sha256: ", target_buf, fname_len, ": No such file or directory\n", err_buf)
        let mut p: usize = 0usize
        p = push_slice(out_buf, p, target_buf, fname_len)
        p = push_str(out_buf, p, ": FAILED open or read\n")
        if p <= out_buf.len() { let _w: i32 = write_all_fd(1i32, out_buf, p) }
      }
      return 2i32
    }
  }

  let rc: i32 = hash_fd(fd, read_buf, block, state)
  if !is_stdin {
    let _c: i32 = close_fd(fd)
  }
  if rc != 0i32 {
    if !status_mode {
      let mut p: usize = 0usize
      p = push_slice(out_buf, p, target_buf, fname_len)
      p = push_str(out_buf, p, ": FAILED open or read\n")
      if p <= out_buf.len() { let _w: i32 = write_all_fd(1i32, out_buf, p) }
    }
    return 2i32
  }

  format_digest_hex(state, got_hex)
  if digests_eq(exp_hex, got_hex) {
    if !quiet_mode && !status_mode {
      let mut p: usize = 0usize
      p = push_slice(out_buf, p, target_buf, fname_len)
      p = push_str(out_buf, p, ": OK\n")
      if p <= out_buf.len() { let _w: i32 = write_all_fd(1i32, out_buf, p) }
    }
    return 0i32
  } else {
    if !status_mode {
      let mut p: usize = 0usize
      p = push_slice(out_buf, p, target_buf, fname_len)
      p = push_str(out_buf, p, ": FAILED\n")
      if p <= out_buf.len() { let _w: i32 = write_all_fd(1i32, out_buf, p) }
    }
    return 1i32
  }
}

fn check_fd(
  check_fd_in: i32,
  src_name: &[u8],
  src_name_len: usize,
  quiet_mode: bool,
  status_mode: bool,
  chk_read_buf: &mut [u8],
  line_buf: &mut [u8],
  exp_hex: &mut [u8],
  got_hex: &mut [u8],
  target_buf: &mut [u8],
  path_z: &mut [u8],
  read_buf: &mut [u8],
  block: &mut [u8],
  state: &mut [u32],
  out_buf: &mut [u8],
  err_buf: &mut [u8]
) -> i32
  requires chk_read_buf.len() >= READ_BUF_SIZE
  requires exp_hex.len() >= 64usize
  requires got_hex.len() >= 64usize
  requires read_buf.len() >= READ_BUF_SIZE
  requires block.len() >= 64usize
  requires state.len() >= 8usize
{
  let mut line_len: usize = 0usize
  let mut overflow: bool = false
  let mut valid_lines: u64 = 0u64
  let mut mismatched: u64 = 0u64
  let mut read_errs: u64 = 0u64
  let mut bad_fmt: u64 = 0u64

  while true {
    let nr: i64 = read_fd_range(check_fd_in, &mut chk_read_buf[0usize..READ_BUF_SIZE], READ_BUF_SIZE)
    if nr < 0i64 { return 1i32 }
    if nr == 0i64 { break }
    let n: usize = nr as usize
    if n > READ_BUF_SIZE { return 1i32 }

    let mut i: usize = 0usize
    while i < n {
      let b: u8 = chk_read_buf[i]
      if b == 10u8 {
        if overflow {
          bad_fmt = bad_fmt + 1u64
          overflow = false
          line_len = 0usize
        } else {
          let st: i32 = check_one_line(
            line_buf, line_len, quiet_mode, status_mode,
            exp_hex, got_hex, target_buf, path_z,
            read_buf, block, state, out_buf, err_buf
          )
          if st == 0i32 { valid_lines = valid_lines + 1u64 }
          else if st == 1i32 { valid_lines = valid_lines + 1u64; mismatched = mismatched + 1u64 }
          else if st == 2i32 { valid_lines = valid_lines + 1u64; read_errs = read_errs + 1u64 }
          else if st == 3i32 { bad_fmt = bad_fmt + 1u64 }
          line_len = 0usize
        }
      } else {
        if line_len < line_buf.len() {
          line_buf[line_len] = b
          line_len = line_len + 1usize
        } else {
          overflow = true
        }
      }
      i = i + 1usize
    }
  }

  if overflow {
    bad_fmt = bad_fmt + 1u64
  } else if line_len > 0usize {
    let st: i32 = check_one_line(
      line_buf, line_len, quiet_mode, status_mode,
      exp_hex, got_hex, target_buf, path_z,
      read_buf, block, state, out_buf, err_buf
    )
    if st == 0i32 { valid_lines = valid_lines + 1u64 }
    else if st == 1i32 { valid_lines = valid_lines + 1u64; mismatched = mismatched + 1u64 }
    else if st == 2i32 { valid_lines = valid_lines + 1u64; read_errs = read_errs + 1u64 }
    else if st == 3i32 { bad_fmt = bad_fmt + 1u64 }
  }

  if valid_lines == 0u64 {
    print_err_path(
      "phase_sha256: ", src_name, src_name_len,
      ": no properly formatted SHA256 checksum lines found\n", err_buf
    )
    return 1i32
  }

  if !status_mode {
    if bad_fmt > 0u64 {
      let mut p: usize = 0usize
      p = push_str(err_buf, p, "phase_sha256: WARNING: ")
      p = push_u64_dec(err_buf, p, bad_fmt)
      p = push_str(err_buf, p, " line(s) improperly formatted\n")
      if p <= err_buf.len() { let _w: i32 = write_all_fd(2i32, err_buf, p) }
    }
    if read_errs > 0u64 {
      let mut p: usize = 0usize
      p = push_str(err_buf, p, "phase_sha256: WARNING: ")
      p = push_u64_dec(err_buf, p, read_errs)
      p = push_str(err_buf, p, " listed file(s) could not be read\n")
      if p <= err_buf.len() { let _w: i32 = write_all_fd(2i32, err_buf, p) }
    }
    if mismatched > 0u64 {
      let mut p: usize = 0usize
      p = push_str(err_buf, p, "phase_sha256: WARNING: ")
      p = push_u64_dec(err_buf, p, mismatched)
      p = push_str(err_buf, p, " computed checksum(s) did NOT match\n")
      if p <= err_buf.len() { let _w: i32 = write_all_fd(2i32, err_buf, p) }
    }
  }

  if bad_fmt > 0u64 || read_errs > 0u64 || mismatched > 0u64 {
    return 1i32
  }
  return 0i32
}

// ============================================================================
// Output Helper
// ============================================================================

fn emit_digest_line(
  hex_buf: &[u8],
  name_buf: &[u8],
  name_len: usize,
  binary_mode: bool,
  out_buf: &mut [u8]
) -> i32
  requires hex_buf.len() >= 64usize
{
  let mut p: usize = 0usize
  p = push_slice(out_buf, p, hex_buf, 64usize)
  p = push_byte(out_buf, p, 32u8)
  p = push_byte(out_buf, p, if binary_mode { 42u8 } else { 32u8 })
  p = push_slice(out_buf, p, name_buf, name_len)
  p = push_byte(out_buf, p, 10u8)
  if p > out_buf.len() { return -1i32 }
  return write_all_fd(1i32, out_buf, p)
}

// ============================================================================
// Main Entrypoint
// ============================================================================

fn main() -> i32 {
  region r {
    let mut state = alloc<u32>(8usize) in r
    let mut block = alloc<u8>(64usize) in r
    let mut read_buf = alloc<u8>(READ_BUF_SIZE) in r
    let mut out_buf = alloc<u8>(OUT_BUF_SIZE) in r
    let mut err_buf = alloc<u8>(OUT_BUF_SIZE) in r
    let mut arg_buf = alloc<u8>(PATH_BUF_SIZE) in r
    let mut path_z = alloc<u8>(PATH_BUF_SIZE) in r
    let mut hex_buf = alloc<u8>(64usize) in r
    let mut exp_hex = alloc<u8>(64usize) in r
    let mut target_buf = alloc<u8>(PATH_BUF_SIZE) in r
    let mut line_buf = alloc<u8>(LINE_BUF_SIZE) in r
    let mut chk_read_buf = alloc<u8>(READ_BUF_SIZE) in r

    let argc_i64: i64 = cli_arg_count()
    let argc: usize = if argc_i64 > 0i64 { argc_i64 as usize } else { 0usize }

    let mut check_mode: bool = false
    let mut binary_mode: bool = false
    let mut quiet_mode: bool = false
    let mut status_mode: bool = false
    let mut strict_mode: bool = false
    let mut end_opts: bool = false
    let mut file_count: usize = 0usize

    // Pass 1: validate all flags before emitting any stdout (fail closed).
    let mut ai: usize = 1usize
    while ai < argc {
      let an_i64: i64 = cli_arg_bytes(ai, arg_buf)
      if an_i64 < 0i64 || (an_i64 as usize) >= PATH_BUF_SIZE {
        write_str_fd(2i32, "phase_sha256: argument too long\n", err_buf)
        return 1i32
      }
      let an: usize = an_i64 as usize
      if !end_opts && an > 0usize && arg_buf[0usize] == 45u8 {
        if an == 1usize {
          file_count = file_count + 1usize
        } else if eq_str(arg_buf, an, "--") {
          end_opts = true
        } else if eq_str(arg_buf, an, "-c") || eq_str(arg_buf, an, "--check") {
          check_mode = true
        } else if eq_str(arg_buf, an, "-b") || eq_str(arg_buf, an, "--binary") {
          binary_mode = true
        } else if eq_str(arg_buf, an, "-t") || eq_str(arg_buf, an, "--text") {
          binary_mode = false
        } else if eq_str(arg_buf, an, "-q") || eq_str(arg_buf, an, "--quiet") {
          quiet_mode = true
        } else if eq_str(arg_buf, an, "-s") || eq_str(arg_buf, an, "--status") {
          status_mode = true
        } else if eq_str(arg_buf, an, "--strict") {
          strict_mode = true
        } else if eq_str(arg_buf, an, "-a") || eq_str(arg_buf, an, "--algorithm") {
          if ai + 1usize >= argc {
            print_err_path("phase_sha256: option requires an argument: ", arg_buf, an, "\n", err_buf)
            return 1i32
          }
          ai = ai + 1usize
          let vn_i64: i64 = cli_arg_bytes(ai, arg_buf)
          if vn_i64 < 0i64 || (vn_i64 as usize) >= PATH_BUF_SIZE {
            write_str_fd(2i32, "phase_sha256: argument too long\n", err_buf)
            return 1i32
          }
          let vn: usize = vn_i64 as usize
          if !eq_str(arg_buf, vn, "256") {
            print_err_path("phase_sha256: unsupported algorithm (only 256 is supported): ", arg_buf, vn, "\n", err_buf)
            return 1i32
          }
        } else if an > 2usize && arg_buf[1usize] == 97u8 {
          if !eq_str(arg_buf, an, "-a256") {
            print_err_path("phase_sha256: unsupported algorithm (only 256 is supported): ", arg_buf, an, "\n", err_buf)
            return 1i32
          }
        } else if starts_with_str(arg_buf, an, "--algorithm=") {
          if !eq_str(arg_buf, an, "--algorithm=256") {
            print_err_path("phase_sha256: unsupported algorithm (only 256 is supported): ", arg_buf, an, "\n", err_buf)
            return 1i32
          }
        } else if eq_str(arg_buf, an, "-h") || eq_str(arg_buf, an, "--help") {
          print_usage(out_buf)
          return 0i32
        } else if eq_str(arg_buf, an, "--no-color") {
          // Plain ASCII output is always enabled.
        } else {
          print_err_path("phase_sha256: unknown option: ", arg_buf, an, "\n", err_buf)
          return 1i32
        }
      } else {
        file_count = file_count + 1usize
      }
      ai = ai + 1usize
    }

    if !check_mode && (quiet_mode || status_mode || strict_mode) {
      write_str_fd(2i32, "phase_sha256: check-only option requires -c/--check\n", err_buf)
      return 1i32
    }

    // No file arguments: process stdin.
    if file_count == 0usize {
      if check_mode {
        let slen: usize = push_str(arg_buf, 0usize, "standard input")
        return check_fd(
          0i32, arg_buf, slen, quiet_mode, status_mode,
          chk_read_buf, line_buf, exp_hex, hex_buf, target_buf, path_z,
          read_buf, block, state, out_buf, err_buf
        )
      }
      let rc: i32 = hash_fd(0i32, read_buf, block, state)
      if rc != 0i32 {
        write_str_fd(2i32, "phase_sha256: -: read error\n", err_buf)
        return 1i32
      }
      format_digest_hex(state, hex_buf)
      arg_buf[0usize] = 45u8
      let _e: i32 = emit_digest_line(hex_buf, arg_buf, 1usize, binary_mode, out_buf)
      return 0i32
    }

    // Pass 2: process each file argument in order.
    let mut overall_rc: i32 = 0i32
    end_opts = false
    ai = 1usize
    while ai < argc {
      let an_i64: i64 = cli_arg_bytes(ai, arg_buf)
      let an: usize = an_i64 as usize
      if !end_opts && an > 1usize && arg_buf[0usize] == 45u8 {
        if eq_str(arg_buf, an, "--") {
          end_opts = true
          ai = ai + 1usize
          continue
        }
        if eq_str(arg_buf, an, "-a") || eq_str(arg_buf, an, "--algorithm") {
          ai = ai + 2usize
          continue
        }
        ai = ai + 1usize
        continue
      }

      let is_stdin: bool = (an == 1usize && arg_buf[0usize] == 45u8)
      let mut fd: i32 = 0i32
      if !is_stdin {
        fd = open_readonly(arg_buf, an, path_z)
        if fd < 0i32 {
          print_err_path("phase_sha256: ", arg_buf, an, ": No such file or directory\n", err_buf)
          overall_rc = 1i32
          ai = ai + 1usize
          continue
        }
      }

      if check_mode {
        let src_len: usize = if is_stdin { push_str(arg_buf, 0usize, "standard input") } else { an }
        let crc: i32 = check_fd(
          fd, arg_buf, src_len, quiet_mode, status_mode,
          chk_read_buf, line_buf, exp_hex, hex_buf, target_buf, path_z,
          read_buf, block, state, out_buf, err_buf
        )
        if !is_stdin { let _c: i32 = close_fd(fd) }
        if crc != 0i32 { overall_rc = 1i32 }
      } else {
        let rc: i32 = hash_fd(fd, read_buf, block, state)
        if !is_stdin { let _c: i32 = close_fd(fd) }
        if rc != 0i32 {
          print_err_path("phase_sha256: ", arg_buf, an, ": read error\n", err_buf)
          overall_rc = 1i32
        } else {
          format_digest_hex(state, hex_buf)
          let _e: i32 = emit_digest_line(hex_buf, arg_buf, an, binary_mode, out_buf)
        }
      }
      ai = ai + 1usize
    }

    return overall_rc
  }
}
