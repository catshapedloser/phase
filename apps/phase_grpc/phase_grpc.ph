// phase_grpc.ph - Pure-Phase Zero-Unsafe Protobuf v3 Wire Codec,
// RFC 7541 HPACK (Static/Dynamic Table + Prefix-Int + Full Huffman),
// RFC 9113 HTTP/2 Binary Frame Codec & Stream Multiplexer with Flow Control,
// gRPC Length-Prefixed Framing & Metadata Engine, and 1600x900 Phase Quantum PNG.
//
// Zero external libraries. Zero `unsafe`. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime
// (CLI args, stdout/stderr, now_ns, lexical regions, par for GCD dispatch) +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// getenv, strlen) via extern "C".

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const GRPC_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_PROTO_VARINT_TRUNC: i32 = -2i32
const ERR_PROTO_VARINT_OVERLONG: i32 = -3i32
const ERR_PROTO_WIRE_TYPE: i32 = -4i32
const ERR_PROTO_FIELD_ZERO: i32 = -5i32
const ERR_PROTO_TRUNCATED: i32 = -6i32
const ERR_PROTO_DEPTH: i32 = -7i32
const ERR_HPACK_INDEX: i32 = -8i32
const ERR_HPACK_HUFFMAN: i32 = -9i32
const ERR_HPACK_TRUNCATED: i32 = -10i32
const ERR_H2_FRAME_SIZE: i32 = -11i32
const ERR_H2_STREAM_ZERO: i32 = -12i32
const ERR_H2_STREAM_STATE: i32 = -13i32
const ERR_H2_FLOW_CONTROL: i32 = -14i32
const ERR_GRPC_FRAME: i32 = -15i32
const ERR_CAPACITY: i32 = -16i32

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// HTTP/2 Frame Types (RFC 9113)
const H2_DATA: u8 = 0u8
const H2_HEADERS: u8 = 1u8
const H2_RST_STREAM: u8 = 3u8
const H2_SETTINGS: u8 = 4u8
const H2_PING: u8 = 6u8
const H2_GOAWAY: u8 = 7u8
const H2_WINDOW_UPDATE: u8 = 8u8

// HTTP/2 Flags
const FLAG_END_STREAM: u8 = 1u8
const FLAG_ACK: u8 = 1u8
const FLAG_END_HEADERS: u8 = 4u8
const FLAG_PADDED: u8 = 8u8
const FLAG_PRIORITY: u8 = 32u8

// HTTP/2 Stream States
const ST_IDLE: u8 = 0u8
const ST_OPEN: u8 = 1u8
const ST_HALF_CLOSED_REMOTE: u8 = 2u8
const ST_CLOSED: u8 = 3u8

const H2_INIT_WINDOW: i64 = 65535i64
const H2_MAX_WINDOW: i64 = 2147483647i64
const H2_DEFAULT_MAX_FRAME: usize = 16384usize
const HPACK_DEFAULT_TABLE_SIZE: usize = 4096usize
const HPACK_MAX_DYN_ENTRIES: usize = 128usize
const HPACK_ENTRY_STRIDE: usize = 128usize
const HPACK_STATIC_STRIDE: usize = 32usize
const MAX_STREAMS: usize = 16usize
const STREAM_BUF_CAP: usize = 2048usize
const MAX_PROTO_DEPTH: usize = 16usize

fn err_name(code: i32) -> str {
  let names = [
    "OK", "ERR_IO", "ERR_PROTO_VARINT_TRUNC", "ERR_PROTO_VARINT_OVERLONG",
    "ERR_PROTO_WIRE_TYPE", "ERR_PROTO_FIELD_ZERO", "ERR_PROTO_TRUNCATED",
    "ERR_PROTO_DEPTH", "ERR_HPACK_INDEX", "ERR_HPACK_HUFFMAN",
    "ERR_HPACK_TRUNCATED", "ERR_H2_FRAME_SIZE", "ERR_H2_STREAM_ZERO",
    "ERR_H2_STREAM_STATE", "ERR_H2_FLOW_CONTROL", "ERR_GRPC_FRAME",
    "ERR_CAPACITY"
  ]
  if code == 0i32 { return names[0usize] }
  let idx: i32 = 0i32 - code
  if idx >= 1i32 && idx <= 16i32 { return names[idx as usize] }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Byte, Formatting, FNV-1a & File I/O Helpers
// ============================================================================

fn fnv1a_slice(h0: u64, buf: &[u8], len: usize) -> u64
  requires buf.len() >= len
{
  let mut h: u64 = h0
  for i in 0usize..len {
    h = wrapping_mul(h ^ (buf[i] as u64), FNV_PRIME)
  }
  h
}

fn fnv1a_bytes(h0: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  if len == 0usize || off > buf.len || len > buf.len - off { return h0 }
  let sl: &[u8] = &buf[off..(off + len)]
  if sl.len() < len { return h0 }
  fnv1a_slice(h0, sl, len)
}

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  for i in 0usize..8usize {
    let sh: u64 = (i as u64) * 8u64
    h = wrapping_mul(h ^ ((v >> sh) & 255u64), FNV_PRIME)
  }
  h
}

fn bytes_eq_slice(a: &[u8], b: &[u8], len: usize) -> bool
  requires a.len() >= len && b.len() >= len
{
  for i in 0usize..len {
    if a[i] != b[i] { return false }
  }
  true
}

fn bytes_eq(a: &[u8], ao: usize, b: &[u8], bo: usize, len: usize) -> bool {
  if len == 0usize { return true }
  if ao > a.len || len > a.len - ao || bo > b.len || len > b.len - bo { return false }
  let asl: &[u8] = &a[ao..(ao + len)]
  let bsl: &[u8] = &b[bo..(bo + len)]
  if asl.len() < len || bsl.len() < len { return false }
  bytes_eq_slice(asl, bsl, len)
}

fn str_eq_bytes(s: str, b: &[u8], off: usize, len: usize) -> bool {
  let n: usize = s.len()
  if n != len { return false }
  let mut i: usize = 0usize
  while i < n {
    if str_byte(s, i) != b[off + i] { return false }
    i = i + 1usize
  }
  true
}

fn copy_slice(dst: &mut [u8], src: &[u8], len: usize) -> ()
  requires dst.len() >= len && src.len() >= len
{
  for i in 0usize..len {
    dst[i] = src[i]
  }
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  if len == 0usize { return }
  if doff > dst.len || len > dst.len - doff || soff > src.len || len > src.len - soff { return }
  let dsl: &mut [u8] = &mut dst[doff..(doff + len)]
  let ssl: &[u8] = &src[soff..(soff + len)]
  if dsl.len() >= len && ssl.len() >= len {
    copy_slice(dsl, ssl, len)
  }
}

fn append_str(buf: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < n && p < buf.len {
    buf[p] = str_byte(s, i)
    p = p + 1usize
    i = i + 1usize
  }
  p
}

fn append_esc(buf: &mut [u8], pos: usize, seq: str) -> usize {
  let mut p: usize = pos
  if p < buf.len { buf[p] = 27u8; p = p + 1usize }
  append_str(buf, p, seq)
}

fn hex_nibble(n: u8) -> u8 {
  if n < 10u8 { 48u8 + n } else { 87u8 + n }
}

fn append_hex_u64(buf: &mut [u8], pos: usize, v: u64) -> usize {
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < 16usize {
    if p < buf.len {
      let sh: u64 = (15u64 - (i as u64)) * 4u64
      buf[p] = hex_nibble(((v >> sh) & 15u64) as u8)
      p = p + 1usize
    }
    i = i + 1usize
  }
  p
}

fn append_u64_dec(buf: &mut [u8], pos: usize, v0: u64) -> usize {
  region _r {
    if v0 == 0u64 {
      if pos < buf.len { buf[pos] = 48u8; return pos + 1usize }
      return pos
    }
    let mut tmp = alloc<u8>(24usize) in _r
    let mut n: usize = 0usize
    let mut v: u64 = v0
    while v > 0u64 {
      tmp[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    let mut p: usize = pos
    let mut i: usize = 0usize
    while i < n && p < buf.len {
      buf[p] = tmp[n - 1usize - i]
      p = p + 1usize
      i = i + 1usize
    }
    p
  }
}

fn parse_u64_slice(s: &[u8], off: usize, len: usize, out: &mut [u64]) -> bool {
  if len == 0usize || len > 20usize { return false }
  let mut v: u64 = 0u64
  let mut i: usize = 0usize
  while i < len {
    let c: u8 = s[off + i]
    if c < 48u8 || c > 57u8 { return false }
    let d: u64 = (c - 48u8) as u64
    if v > 1844674407370955161u64 { return false }
    v = v * 10u64 + d
    i = i + 1usize
  }
  out[0usize] = v
  true
}

fn parse_hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  -1i32
}

fn hex_to_bytes(hex: str, out: &mut [u8]) -> usize {
  let n: usize = hex.len() / 2usize
  let mut i: usize = 0usize
  while i < n && i < out.len {
    let hi: i32 = parse_hex_val(str_byte(hex, i * 2usize))
    let lo: i32 = parse_hex_val(str_byte(hex, i * 2usize + 1usize))
    if hi < 0i32 || lo < 0i32 { return 0usize }
    out[i] = ((hi << 4i32) | lo) as u8
    i = i + 1usize
  }
  n
}

fn write_u32_be_4(buf: &mut [u8], v: u32) -> ()
  requires buf.len() >= 4usize
{
  buf[0usize] = ((v >> 24u32) & 255u32) as u8
  buf[1usize] = ((v >> 16u32) & 255u32) as u8
  buf[2usize] = ((v >> 8u32) & 255u32) as u8
  buf[3usize] = (v & 255u32) as u8
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  if off > buf.len || 4usize > buf.len - off { return }
  let sl: &mut [u8] = &mut buf[off..(off + 4usize)]
  if sl.len() >= 4usize {
    write_u32_be_4(sl, v)
  }
}

fn read_u32_be_4(buf: &[u8]) -> u32
  requires buf.len() >= 4usize
{
  ((buf[0usize] as u32) << 24u32) | ((buf[1usize] as u32) << 16u32) | ((buf[2usize] as u32) << 8u32) | (buf[3usize] as u32)
}

fn read_u32_be(buf: &[u8], off: usize) -> u32 {
  if off > buf.len || 4usize > buf.len - off { return 0u32 }
  let sl: &[u8] = &buf[off..(off + 4usize)]
  if sl.len() < 4usize { return 0u32 }
  read_u32_be_4(sl)
}

fn write_u32_le_4(buf: &mut [u8], v: u32) -> ()
  requires buf.len() >= 4usize
{
  buf[0usize] = (v & 255u32) as u8
  buf[1usize] = ((v >> 8u32) & 255u32) as u8
  buf[2usize] = ((v >> 16u32) & 255u32) as u8
  buf[3usize] = ((v >> 24u32) & 255u32) as u8
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) -> () {
  if off > buf.len || 4usize > buf.len - off { return }
  let sl: &mut [u8] = &mut buf[off..(off + 4usize)]
  if sl.len() >= 4usize {
    write_u32_le_4(sl, v)
  }
}

fn read_u32_le_4(buf: &[u8]) -> u32
  requires buf.len() >= 4usize
{
  (buf[0usize] as u32) | ((buf[1usize] as u32) << 8u32) | ((buf[2usize] as u32) << 16u32) | ((buf[3usize] as u32) << 24u32)
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
  if off > buf.len || 4usize > buf.len - off { return 0u32 }
  let sl: &[u8] = &buf[off..(off + 4usize)]
  if sl.len() < 4usize { return 0u32 }
  read_u32_le_4(sl)
}

fn write_u64_le_8(buf: &mut [u8], v: u64) -> ()
  requires buf.len() >= 8usize
{
  for i in 0usize..8usize {
    buf[i] = ((v >> ((i as u64) * 8u64)) & 255u64) as u8
  }
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64) -> () {
  if off > buf.len || 8usize > buf.len - off { return }
  let sl: &mut [u8] = &mut buf[off..(off + 8usize)]
  if sl.len() >= 8usize {
    write_u64_le_8(sl, v)
  }
}

fn read_u64_le_8(buf: &[u8]) -> u64
  requires buf.len() >= 8usize
{
  let mut v: u64 = 0u64
  for i in 0usize..8usize {
    v = v | ((buf[i] as u64) << ((i as u64) * 8u64))
  }
  v
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
  if off > buf.len || 8usize > buf.len - off { return 0u64 }
  let sl: &[u8] = &buf[off..(off + 8usize)]
  if sl.len() < 8usize { return 0u64 }
  read_u64_le_8(sl)
}

fn emit_out(buf: &[u8], len: usize) -> () {
  if len > 0usize { let _w: i64 = write_stdout_bytes(&buf[0usize..len]) }
}

fn emit_err(buf: &[u8], len: usize) -> () {
  if len > 0usize { let _w: i64 = write_stderr_bytes(&buf[0usize..len]) }
}

fn emit_err_msg(code: i32, detail: str) -> () {
  region er {
    let mut b = alloc<u8>(512usize) in er
    let mut p: usize = 0usize
    p = append_str(b, p, err_name(code))
    p = append_str(b, p, ": ")
    p = append_str(b, p, detail)
    p = append_str(b, p, "\n")
    emit_err(b, p)
  }
}

fn check_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn read_file_all(path: &[u8], path_len: usize, out: &mut [u8], max_len: usize) -> i64 {
  if path_len == 0usize || path_len > path.len { emit_err_msg(ERR_IO, "invalid input path"); return -1i64 }
  let fd: i32 = open_ro(&path[0usize..path_len])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > max_len || (sz as usize) > out.len { let _ = close_fd(fd); return -2i64 }
  let _ = lseek_fd(fd, 0i64, seek_set())
  let mut total: usize = 0usize
  let target: usize = sz as usize
  while total < target {
    let got: i64 = read_fd_range(fd, &mut out[total..target], target - total)
    if got <= 0i64 { let _ = close_fd(fd); return -1i64 }
    total = total + (got as usize)
  }
  let _ = close_fd(fd)
  total as i64
}

fn write_file_all(path: &[u8], path_len: usize, data: &[u8], len: usize) -> bool {
  if path_len == 0usize || path_len > path.len || len > data.len { emit_err_msg(ERR_IO, "invalid output path"); return false }
  let fd: i32 = creat_file(&path[0usize..path_len], 420i32)
  if fd < 0i32 { return false }
  let mut off: usize = 0usize
  while off < len {
    let w: i64 = write_fd_range(fd, &data[off..len], len - off)
    if w <= 0i64 { let _ = close_fd(fd); return false }
    off = off + (w as usize)
  }
  let _ = close_fd(fd)
  true
}

// ============================================================================
// 3. Protobuf v3 Wire Codec (Varint, ZigZag, Fixed32/64, Packed, Nested, Unknown)
// ============================================================================

fn zigzag_enc32(v: i32) -> u32 {
  ((v as u32) << 1u32) ^ ((v >> 31i32) as u32)
}

fn zigzag_dec32(u: u32) -> i32 {
  ((u >> 1u32) ^ wrapping_sub(0u32, u & 1u32)) as i32
}

fn zigzag_enc64(v: i64) -> u64 {
  ((v as u64) << 1u64) ^ ((v >> 63i64) as u64)
}

fn zigzag_dec64(u: u64) -> i64 {
  ((u >> 1u64) ^ wrapping_sub(0u64, u & 1u64)) as i64
}

fn pb_varint_len(v0: u64) -> usize {
  let mut n: usize = 1usize
  let mut v: u64 = v0
  while v >= 128u64 {
    n = n + 1usize
    v = v >> 7u64
  }
  n
}

fn pb_write_varint(out: &mut [u8], pos: usize, v0: u64) -> i64 {
  let mut p: usize = pos
  let mut v: u64 = v0
  while v >= 128u64 {
    if p >= out.len { return ERR_CAPACITY as i64 }
    out[p] = ((v & 127u64) | 128u64) as u8
    p = p + 1usize
    v = v >> 7u64
  }
  if p >= out.len { return ERR_CAPACITY as i64 }
  out[p] = v as u8
  (p + 1usize) as i64
}

// Decodes a Protobuf base-128 varint; rejects truncated and overlong (>10B or 10th byte > 1).
fn pb_read_varint(buf: &[u8], off: usize, end: usize, out_val: &mut [u64]) -> i64
  requires out_val.len() >= 1usize
{
  let mut p: usize = off
  let mut v: u64 = 0u64
  let mut sh: u64 = 0u64
  let mut count: usize = 0usize
  while p < end {
    let b: u8 = buf[p]
    p = p + 1usize
    if count == 9usize {
      if b > 1u8 { return ERR_PROTO_VARINT_OVERLONG as i64 }
      v = v | ((b as u64) << 63u64)
      out_val[0usize] = v
      return p as i64
    }
    v = v | (((b & 127u8) as u64) << sh)
    if (b & 128u8) == 0u8 {
      out_val[0usize] = v
      return p as i64
    }
    sh = sh + 7u64
    count = count + 1usize
  }
  ERR_PROTO_VARINT_TRUNC as i64
}

// Validate any generic Protobuf v3 wire message recursively (fail-closed).
fn pb_validate_generic(buf: &[u8], off: usize, end: usize, depth: usize, out_fields: &mut [u64]) -> i32 {
  if depth > MAX_PROTO_DEPTH { return ERR_PROTO_DEPTH }
  region vr {
    let mut val = alloc<u64>(1usize) in vr
    let mut p: usize = off
    let mut nfields: u64 = 0u64
    while p < end {
      let np: i64 = pb_read_varint(buf, p, end, val)
      if np < 0i64 { return np as i32 }
      p = np as usize
      let tag: u64 = val[0usize]
      let fnum: u64 = tag >> 3u64
      let wtype: u64 = tag & 7u64
      if fnum == 0u64 || fnum > 536870911u64 { return ERR_PROTO_FIELD_ZERO }
      if wtype == 0u64 {
        let np2: i64 = pb_read_varint(buf, p, end, val)
        if np2 < 0i64 { return np2 as i32 }
        p = np2 as usize
      } else if wtype == 1u64 {
        if p + 8usize > end { return ERR_PROTO_TRUNCATED }
        p = p + 8usize
      } else if wtype == 2u64 {
        let np2: i64 = pb_read_varint(buf, p, end, val)
        if np2 < 0i64 { return np2 as i32 }
        p = np2 as usize
        let l: u64 = val[0usize]
        if l > ((end - p) as u64) { return ERR_PROTO_TRUNCATED }
        p = p + (l as usize)
      } else if wtype == 5u64 {
        if p + 4usize > end { return ERR_PROTO_TRUNCATED }
        p = p + 4usize
      } else {
        return ERR_PROTO_WIRE_TYPE
      }
      nfields = nfields + 1u64
    }
    out_fields[0usize] = nfields
    GRPC_OK
  }
}

// Canonical RpcPayload encoder:
// Fields:
//   1: seq_id (varint, wt=0)
//   2: skew_ns (sint64 zigzag, wt=0)
//   3: checksum32 (fixed32, wt=5)
//   4: timestamp_ns (fixed64, wt=1)
//   5: method (string, wt=2)
//   6: body (bytes, wt=2)
//   7: metrics (packed repeated sint32, wt=2)
//   8: meta (nested TraceMeta: 1=trace_id u64, 2=span_delta sint32, 3=region str)
//   + preserved unknown_buf raw TLV bytes
fn pb_encode_rpc(
  seq_id: u64, skew_ns: i64, checksum32: u32, timestamp_ns: u64,
  method: &[u8], method_len: usize,
  body: &[u8], body_len: usize,
  metrics: &[i32], metrics_len: usize,
  trace_id: u64, span_delta: i32, reg: &[u8], reg_len: usize,
  unk: &[u8], unk_len: usize,
  out: &mut [u8]
) -> i64 {
  let mut p: usize = 0usize
  let mut np: i64 = 0i64
  // Field 1: seq_id (tag = 1<<3 | 0 = 8)
  if seq_id != 0u64 {
    np = pb_write_varint(out, p, 8u64); if np < 0i64 { return np }; p = np as usize
    np = pb_write_varint(out, p, seq_id); if np < 0i64 { return np }; p = np as usize
  }
  // Field 2: skew_ns (tag = 2<<3 | 0 = 16)
  if skew_ns != 0i64 {
    np = pb_write_varint(out, p, 16u64); if np < 0i64 { return np }; p = np as usize
    np = pb_write_varint(out, p, zigzag_enc64(skew_ns)); if np < 0i64 { return np }; p = np as usize
  }
  // Field 3: checksum32 (tag = 3<<3 | 5 = 29)
  if checksum32 != 0u32 {
    np = pb_write_varint(out, p, 29u64); if np < 0i64 { return np }; p = np as usize
    if p + 4usize > out.len { return ERR_CAPACITY as i64 }
    write_u32_le(out, p, checksum32); p = p + 4usize
  }
  // Field 4: timestamp_ns (tag = 4<<3 | 1 = 33)
  if timestamp_ns != 0u64 {
    np = pb_write_varint(out, p, 33u64); if np < 0i64 { return np }; p = np as usize
    if p + 8usize > out.len { return ERR_CAPACITY as i64 }
    write_u64_le(out, p, timestamp_ns); p = p + 8usize
  }
  // Field 5: method (tag = 5<<3 | 2 = 42)
  if method_len > 0usize {
    np = pb_write_varint(out, p, 42u64); if np < 0i64 { return np }; p = np as usize
    np = pb_write_varint(out, p, method_len as u64); if np < 0i64 { return np }; p = np as usize
    if p + method_len > out.len { return ERR_CAPACITY as i64 }
    copy_bytes(out, p, method, 0usize, method_len); p = p + method_len
  }
  // Field 6: body (tag = 6<<3 | 2 = 50)
  if body_len > 0usize {
    np = pb_write_varint(out, p, 50u64); if np < 0i64 { return np }; p = np as usize
    np = pb_write_varint(out, p, body_len as u64); if np < 0i64 { return np }; p = np as usize
    if p + body_len > out.len { return ERR_CAPACITY as i64 }
    copy_bytes(out, p, body, 0usize, body_len); p = p + body_len
  }
  // Field 7: packed repeated sint32 metrics (tag = 7<<3 | 2 = 58), direct write (zero region)
  if metrics_len > 0usize {
    let mut pp: usize = 0usize
    let mut mi: usize = 0usize
    while mi < metrics_len {
      pp = pp + pb_varint_len(zigzag_enc32(metrics[mi]) as u64)
      mi = mi + 1usize
    }
    np = pb_write_varint(out, p, 58u64); if np < 0i64 { return np }; p = np as usize
    np = pb_write_varint(out, p, pp as u64); if np < 0i64 { return np }; p = np as usize
    if p + pp > out.len { return ERR_CAPACITY as i64 }
    mi = 0usize
    while mi < metrics_len {
      np = pb_write_varint(out, p, zigzag_enc32(metrics[mi]) as u64)
      if np < 0i64 { return np }
      p = np as usize
      mi = mi + 1usize
    }
  }
  // Field 8: nested TraceMeta (tag = 8<<3 | 2 = 66), direct write (zero region)
  if trace_id != 0u64 || span_delta != 0i32 || reg_len > 0usize {
    let mut mp: usize = 0usize
    if trace_id != 0u64 { mp = mp + 1usize + pb_varint_len(trace_id) }
    if span_delta != 0i32 { mp = mp + 1usize + pb_varint_len(zigzag_enc32(span_delta) as u64) }
    if reg_len > 0usize { mp = mp + 1usize + pb_varint_len(reg_len as u64) + reg_len }
    np = pb_write_varint(out, p, 66u64); if np < 0i64 { return np }; p = np as usize
    np = pb_write_varint(out, p, mp as u64); if np < 0i64 { return np }; p = np as usize
    if p + mp > out.len { return ERR_CAPACITY as i64 }
    if trace_id != 0u64 {
      np = pb_write_varint(out, p, 8u64); if np < 0i64 { return np }; p = np as usize
      np = pb_write_varint(out, p, trace_id); if np < 0i64 { return np }; p = np as usize
    }
    if span_delta != 0i32 {
      np = pb_write_varint(out, p, 16u64); if np < 0i64 { return np }; p = np as usize
      np = pb_write_varint(out, p, zigzag_enc32(span_delta) as u64); if np < 0i64 { return np }; p = np as usize
    }
    if reg_len > 0usize {
      np = pb_write_varint(out, p, 26u64); if np < 0i64 { return np }; p = np as usize
      np = pb_write_varint(out, p, reg_len as u64); if np < 0i64 { return np }; p = np as usize
      copy_bytes(out, p, reg, 0usize, reg_len); p = p + reg_len
    }
  }
  // Unknown fields preserved verbatim
  if unk_len > 0usize {
    if p + unk_len > out.len { return ERR_CAPACITY as i64 }
    copy_bytes(out, p, unk, 0usize, unk_len); p = p + unk_len
  }
  p as i64
}

// Strict RpcPayload decoder with wire-type checking, nested TraceMeta decode,
// packed repeated sint32 decode, and verbatim unknown-field preservation.
// Outputs scalars into out_u64[0..7]:
//   0=seq_id, 1=skew_ns(as u64), 2=checksum32, 3=timestamp_ns, 4=trace_id,
//   5=span_delta(as u64), 6=metrics_sum(as u64), 7=metrics_count
// Outputs slices lengths into out_lens[0..4]:
//   0=method_len, 1=body_len, 2=reg_len, 3=unk_len
fn pb_decode_rpc_buf(
  buf: &[u8], off: usize, end: usize,
  out_u64: &mut [u64], out_lens: &mut [usize],
  out_method: &mut [u8], out_body: &mut [u8], out_reg: &mut [u8],
  out_metrics: &mut [i32], out_unk: &mut [u8],
  val: &mut [u64]
) -> i32
  requires out_u64.len() >= 8usize && out_lens.len() >= 4usize && val.len() >= 1usize
{
  for i in 0usize..8usize { out_u64[i] = 0u64 }
  for i in 0usize..4usize { out_lens[i] = 0usize }
  let mut p: usize = off
  let mut m_cnt: usize = 0usize
  let mut m_sum: i64 = 0i64
  let mut unk_p: usize = 0usize

    while p < end {
      let field_start: usize = p
      let np: i64 = pb_read_varint(buf, p, end, val)
      if np < 0i64 { return np as i32 }
      p = np as usize
      let tag: u64 = val[0usize]
      let fnum: u64 = tag >> 3u64
      let wtype: u64 = tag & 7u64
      if fnum == 0u64 || fnum > 536870911u64 { return ERR_PROTO_FIELD_ZERO }

      if fnum == 1u64 {
        if wtype != 0u64 { return ERR_PROTO_WIRE_TYPE }
        let np2: i64 = pb_read_varint(buf, p, end, val); if np2 < 0i64 { return np2 as i32 }; p = np2 as usize
        out_u64[0usize] = val[0usize]
      } else if fnum == 2u64 {
        if wtype != 0u64 { return ERR_PROTO_WIRE_TYPE }
        let np2: i64 = pb_read_varint(buf, p, end, val); if np2 < 0i64 { return np2 as i32 }; p = np2 as usize
        out_u64[1usize] = zigzag_dec64(val[0usize]) as u64
      } else if fnum == 3u64 {
        if wtype != 5u64 { return ERR_PROTO_WIRE_TYPE }
        if p + 4usize > end { return ERR_PROTO_TRUNCATED }
        out_u64[2usize] = read_u32_le(buf, p) as u64
        p = p + 4usize
      } else if fnum == 4u64 {
        if wtype != 1u64 { return ERR_PROTO_WIRE_TYPE }
        if p + 8usize > end { return ERR_PROTO_TRUNCATED }
        out_u64[3usize] = read_u64_le(buf, p)
        p = p + 8usize
      } else if fnum == 5u64 {
        if wtype != 2u64 { return ERR_PROTO_WIRE_TYPE }
        let np2: i64 = pb_read_varint(buf, p, end, val); if np2 < 0i64 { return np2 as i32 }; p = np2 as usize
        let l: usize = val[0usize] as usize
        if l > end - p { return ERR_PROTO_TRUNCATED }
        if l > out_method.len { return ERR_CAPACITY }
        copy_bytes(out_method, 0usize, buf, p, l); out_lens[0usize] = l; p = p + l
      } else if fnum == 6u64 {
        if wtype != 2u64 { return ERR_PROTO_WIRE_TYPE }
        let np2: i64 = pb_read_varint(buf, p, end, val); if np2 < 0i64 { return np2 as i32 }; p = np2 as usize
        let l: usize = val[0usize] as usize
        if l > end - p { return ERR_PROTO_TRUNCATED }
        if l > out_body.len { return ERR_CAPACITY }
        copy_bytes(out_body, 0usize, buf, p, l); out_lens[1usize] = l; p = p + l
      } else if fnum == 7u64 {
        if wtype == 2u64 {
          let np2: i64 = pb_read_varint(buf, p, end, val); if np2 < 0i64 { return np2 as i32 }; p = np2 as usize
          let l: usize = val[0usize] as usize
          if l > end - p { return ERR_PROTO_TRUNCATED }
          let pend: usize = p + l
          while p < pend {
            let np3: i64 = pb_read_varint(buf, p, pend, val); if np3 < 0i64 { return np3 as i32 }; p = np3 as usize
            let mv: i32 = zigzag_dec32(val[0usize] as u32)
            if m_cnt < out_metrics.len { out_metrics[m_cnt] = mv }
            m_sum = m_sum + (mv as i64)
            m_cnt = m_cnt + 1usize
          }
        } else if wtype == 0u64 {
          let np2: i64 = pb_read_varint(buf, p, end, val); if np2 < 0i64 { return np2 as i32 }; p = np2 as usize
          let mv: i32 = zigzag_dec32(val[0usize] as u32)
          if m_cnt < out_metrics.len { out_metrics[m_cnt] = mv }
          m_sum = m_sum + (mv as i64)
          m_cnt = m_cnt + 1usize
        } else {
          return ERR_PROTO_WIRE_TYPE
        }
      } else if fnum == 8u64 {
        if wtype != 2u64 { return ERR_PROTO_WIRE_TYPE }
        let np2: i64 = pb_read_varint(buf, p, end, val); if np2 < 0i64 { return np2 as i32 }; p = np2 as usize
        let l: usize = val[0usize] as usize
        if l > end - p { return ERR_PROTO_TRUNCATED }
        let mend: usize = p + l
        while p < mend {
          let mnp: i64 = pb_read_varint(buf, p, mend, val); if mnp < 0i64 { return mnp as i32 }; p = mnp as usize
          let mtag: u64 = val[0usize]
          let mf: u64 = mtag >> 3u64
          let mwt: u64 = mtag & 7u64
          if mf == 0u64 { return ERR_PROTO_FIELD_ZERO }
          if mf == 1u64 {
            if mwt != 0u64 { return ERR_PROTO_WIRE_TYPE }
            let mn2: i64 = pb_read_varint(buf, p, mend, val); if mn2 < 0i64 { return mn2 as i32 }; p = mn2 as usize
            out_u64[4usize] = val[0usize]
          } else if mf == 2u64 {
            if mwt != 0u64 { return ERR_PROTO_WIRE_TYPE }
            let mn2: i64 = pb_read_varint(buf, p, mend, val); if mn2 < 0i64 { return mn2 as i32 }; p = mn2 as usize
            out_u64[5usize] = zigzag_dec32(val[0usize] as u32) as u64
          } else if mf == 3u64 {
            if mwt != 2u64 { return ERR_PROTO_WIRE_TYPE }
            let mn2: i64 = pb_read_varint(buf, p, mend, val); if mn2 < 0i64 { return mn2 as i32 }; p = mn2 as usize
            let rl: usize = val[0usize] as usize
            if rl > mend - p { return ERR_PROTO_TRUNCATED }
            if rl > out_reg.len { return ERR_CAPACITY }
            copy_bytes(out_reg, 0usize, buf, p, rl); out_lens[2usize] = rl; p = p + rl
          } else {
            // Skip unknown sub-field safely
            if mwt == 0u64 { let mn2: i64 = pb_read_varint(buf, p, mend, val); if mn2 < 0i64 { return mn2 as i32 }; p = mn2 as usize }
            else if mwt == 1u64 { if p + 8usize > mend { return ERR_PROTO_TRUNCATED }; p = p + 8usize }
            else if mwt == 2u64 {
              let mn2: i64 = pb_read_varint(buf, p, mend, val); if mn2 < 0i64 { return mn2 as i32 }; p = mn2 as usize
              let sl: usize = val[0usize] as usize; if sl > mend - p { return ERR_PROTO_TRUNCATED }; p = p + sl
            } else if mwt == 5u64 { if p + 4usize > mend { return ERR_PROTO_TRUNCATED }; p = p + 4usize }
            else { return ERR_PROTO_WIRE_TYPE }
          }
        }
      } else {
        // Unknown field: validate wire payload and preserve raw bytes verbatim!
        if wtype == 0u64 {
          let np2: i64 = pb_read_varint(buf, p, end, val); if np2 < 0i64 { return np2 as i32 }; p = np2 as usize
        } else if wtype == 1u64 {
          if p + 8usize > end { return ERR_PROTO_TRUNCATED }
          p = p + 8usize
        } else if wtype == 2u64 {
          let np2: i64 = pb_read_varint(buf, p, end, val); if np2 < 0i64 { return np2 as i32 }; p = np2 as usize
          let l: usize = val[0usize] as usize
          if l > end - p { return ERR_PROTO_TRUNCATED }
          p = p + l
        } else if wtype == 5u64 {
          if p + 4usize > end { return ERR_PROTO_TRUNCATED }
          p = p + 4usize
        } else {
          return ERR_PROTO_WIRE_TYPE
        }
        let ulen: usize = p - field_start
        if unk_p + ulen > out_unk.len { return ERR_CAPACITY }
        copy_bytes(out_unk, unk_p, buf, field_start, ulen)
        unk_p = unk_p + ulen
      }
    }
    out_u64[6usize] = m_sum as u64
    out_u64[7usize] = m_cnt as u64
    out_lens[3usize] = unk_p
    GRPC_OK
}

fn pb_decode_rpc(
  buf: &[u8], off: usize, end: usize,
  out_u64: &mut [u64], out_lens: &mut [usize],
  out_method: &mut [u8], out_body: &mut [u8], out_reg: &mut [u8],
  out_metrics: &mut [i32], out_unk: &mut [u8]
) -> i32
  requires out_u64.len() >= 8usize && out_lens.len() >= 4usize
{
  region dr {
    let mut val = alloc<u64>(1usize) in dr
    pb_decode_rpc_buf(buf, off, end, out_u64, out_lens, out_method, out_body, out_reg, out_metrics, out_unk, val)
  }
}

// ============================================================================
// 4. RFC 7541 HPACK: Canonical Huffman (Appendix B), Static Table (Appendix A),
//    Dynamic Table & Prefix Integer Codec
// ============================================================================

fn huff_build_tables(
  codes: &mut [u32], bits: &mut [u8],
  fast_sym: &mut [u8], fast_len: &mut [u8],
  first_code: &mut [u32], base_idx: &mut [u16], len_cnt: &mut [u16],
  sym_order: &mut [u8]
) -> () {
  // RFC 7541 Appendix B exact bit lengths for all 256 byte symbols (strictly canonical)
  let bl = [
    13u8,23u8,28u8,28u8,28u8,28u8,28u8,28u8,28u8,24u8,30u8,28u8,28u8,30u8,28u8,28u8,
    28u8,28u8,28u8,28u8,28u8,28u8,30u8,28u8,28u8,28u8,28u8,28u8,28u8,28u8,28u8,28u8,
    6u8,10u8,10u8,12u8,13u8,6u8,8u8,11u8,10u8,10u8,8u8,11u8,8u8,6u8,6u8,6u8,
    5u8,5u8,5u8,6u8,6u8,6u8,6u8,6u8,6u8,6u8,7u8,8u8,15u8,6u8,12u8,10u8,
    13u8,6u8,7u8,7u8,7u8,7u8,7u8,7u8,7u8,7u8,7u8,7u8,7u8,7u8,7u8,7u8,
    7u8,7u8,7u8,7u8,7u8,7u8,7u8,7u8,8u8,7u8,8u8,13u8,19u8,13u8,14u8,6u8,
    15u8,5u8,6u8,5u8,6u8,5u8,6u8,6u8,6u8,5u8,7u8,7u8,6u8,6u8,6u8,5u8,
    6u8,7u8,6u8,5u8,5u8,6u8,7u8,7u8,7u8,7u8,7u8,15u8,11u8,14u8,13u8,28u8,
    20u8,22u8,20u8,20u8,22u8,22u8,22u8,23u8,22u8,23u8,23u8,23u8,23u8,23u8,24u8,23u8,
    24u8,24u8,22u8,23u8,24u8,23u8,23u8,23u8,23u8,21u8,22u8,23u8,22u8,23u8,23u8,24u8,
    22u8,21u8,20u8,22u8,22u8,23u8,23u8,21u8,23u8,22u8,22u8,24u8,21u8,22u8,23u8,23u8,
    21u8,21u8,22u8,21u8,23u8,22u8,23u8,23u8,20u8,22u8,22u8,22u8,23u8,22u8,22u8,23u8,
    26u8,26u8,20u8,19u8,22u8,23u8,22u8,25u8,26u8,26u8,26u8,27u8,27u8,26u8,24u8,25u8,
    19u8,21u8,26u8,27u8,27u8,26u8,27u8,24u8,21u8,21u8,26u8,26u8,28u8,27u8,27u8,27u8,
    20u8,24u8,20u8,21u8,22u8,21u8,21u8,23u8,22u8,22u8,25u8,25u8,24u8,24u8,26u8,23u8,
    26u8,27u8,26u8,26u8,27u8,27u8,27u8,27u8,27u8,28u8,27u8,27u8,27u8,27u8,27u8,26u8
  ]
  for i in 0usize..256usize { bits[i] = bl[i]; fast_sym[i] = 0u8; fast_len[i] = 0u8 }
  for l in 0usize..31usize { first_code[l] = 0u32; base_idx[l] = 0u16; len_cnt[l] = 0u16 }
  let mut code: u32 = 0u32
  let mut prev_l: usize = 0usize
  let mut ord: usize = 0usize
  let mut l: usize = 5usize
  while l <= 30usize {
    let mut cnt: usize = 0usize
    let mut s: usize = 0usize
    while s < 256usize {
      if (bits[s] as usize) == l {
        if cnt == 0usize {
          if prev_l > 0usize { code = code << ((l - prev_l) as u32) }
          first_code[l] = code
          base_idx[l] = ord as u16
          prev_l = l
        }
        codes[s] = code
        sym_order[ord] = s as u8
        if l <= 8usize {
          let shift: usize = 8usize - l
          let base: usize = (code as usize) << shift
          let span: usize = 1usize << shift
          let mut k: usize = 0usize
          while k < span {
            fast_sym[base + k] = s as u8
            fast_len[base + k] = l as u8
            k = k + 1usize
          }
        }
        code = code + 1u32
        ord = ord + 1usize
        cnt = cnt + 1usize
      }
      s = s + 1usize
    }
    len_cnt[l] = cnt as u16
    l = l + 1usize
  }
}

fn huff_encoded_len_slice(src: &[u8], len: usize, bits: &[u8]) -> usize
  requires src.len() >= len && bits.len() >= 256usize
{
  let mut total_bits: usize = 0usize
  for i in 0usize..len {
    total_bits = total_bits + (bits[(src[i] as usize) & 255usize] as usize)
  }
  (total_bits + 7usize) >> 3usize
}

fn huff_encoded_len(src: &[u8], off: usize, len: usize, bits: &[u8]) -> usize
  requires bits.len() >= 256usize
{
  if len == 0usize || off > src.len || len > src.len - off { return 0usize }
  let sl: &[u8] = &src[off..(off + len)]
  if sl.len() < len { return 0usize }
  huff_encoded_len_slice(sl, len, bits)
}

fn huff_encode_slice(src: &[u8], len: usize, codes: &[u32], bits: &[u8], out: &mut [u8], out_off: usize) -> i64
  requires src.len() >= len && codes.len() >= 256usize && bits.len() >= 256usize
{
  let mut acc: u64 = 0u64
  let mut nb: u32 = 0u32
  let mut p: usize = out_off
  for i in 0usize..len {
    let sym: usize = (src[i] as usize) & 255usize
    let b: u32 = bits[sym] as u32
    acc = (acc << (b as u64)) | (codes[sym] as u64)
    nb = nb + b
    while nb >= 8u32 {
      if p >= out.len { return ERR_CAPACITY as i64 }
      nb = nb - 8u32
      out[p] = ((acc >> (nb as u64)) & 255u64) as u8
      p = p + 1usize
    }
  }
  if nb > 0u32 {
    if p >= out.len { return ERR_CAPACITY as i64 }
    let pad: u32 = 8u32 - nb
    out[p] = (((acc << (pad as u64)) | ((1u64 << (pad as u64)) - 1u64)) & 255u64) as u8
    p = p + 1usize
  }
  (p - out_off) as i64
}

fn huff_encode(src: &[u8], off: usize, len: usize, codes: &[u32], bits: &[u8], out: &mut [u8], out_off: usize) -> i64
  requires codes.len() >= 256usize && bits.len() >= 256usize
{
  if len == 0usize { return 0i64 }
  if off > src.len || len > src.len - off { return ERR_CAPACITY as i64 }
  let sl: &[u8] = &src[off..(off + len)]
  if sl.len() < len { return ERR_CAPACITY as i64 }
  huff_encode_slice(sl, len, codes, bits, out, out_off)
}

fn huff_decode_slice(
  src: &[u8], len: usize,
  fast_sym: &[u8], fast_len: &[u8],
  first_code: &[u32], base_idx: &[u16], len_cnt: &[u16], sym_order: &[u8],
  out: &mut [u8], out_off: usize
) -> i64
  requires src.len() >= len
  requires fast_sym.len() >= 256usize && fast_len.len() >= 256usize
  requires first_code.len() >= 31usize && base_idx.len() >= 31usize && len_cnt.len() >= 31usize && sym_order.len() >= 256usize
{
  let mut acc: u64 = 0u64
  let mut nb: u32 = 0u32
  let mut ip: usize = 0usize
  let mut op: usize = out_off
  while true {
    while nb <= 56u32 && ip < len {
      acc = acc | ((src[ip] as u64) << ((56u32 - nb) as u64))
      nb = nb + 8u32
      ip = ip + 1usize
    }
    if nb == 0u32 { break }
    let mut decoded_fast: bool = false
    while nb >= 8u32 {
      let top8: usize = ((acc >> 56u64) & 255u64) as usize
      let fl: u32 = fast_len[top8] as u32
      if fl > 0u32 {
        if op >= out.len { return ERR_CAPACITY as i64 }
        out[op] = fast_sym[top8]
        op = op + 1usize
        acc = acc << (fl as u64)
        nb = nb - fl
        decoded_fast = true
      } else {
        break
      }
    }
    if decoded_fast && ip < len { continue }
    if nb == 0u32 { break }
    let top8: usize = ((acc >> 56u64) & 255u64) as usize
    let fl: u32 = fast_len[top8] as u32
    if fl > 0u32 && fl <= nb {
      if op >= out.len { return ERR_CAPACITY as i64 }
      out[op] = fast_sym[top8]
      op = op + 1usize
      acc = acc << (fl as u64)
      nb = nb - fl
      continue
    }
    // Slow path for 10..30 bit codes or end-of-stream padding
    if nb < 5u32 {
      let mask: u64 = ((1u64 << (nb as u64)) - 1u64) << ((64u32 - nb) as u64)
      if (acc & mask) != mask { return ERR_HPACK_HUFFMAN as i64 }
      break
    }
    let mut found: bool = false
    let mut l: usize = 10usize
    while l <= 30usize {
      if (l as u32) > nb { break }
      let cnt: u32 = len_cnt[l] as u32
      if cnt > 0u32 {
        let code: u32 = (acc >> ((64usize - l) as u64)) as u32
        let fc: u32 = first_code[l]
        if code >= fc && (code - fc) < cnt {
          if op >= out.len { return ERR_CAPACITY as i64 }
          let idx: usize = ((base_idx[l] as usize) + ((code - fc) as usize)) & 255usize
          out[op] = sym_order[idx]
          op = op + 1usize
          acc = acc << (l as u64)
          nb = nb - (l as u32)
          found = true
          break
        }
      }
      l = l + 1usize
    }
    if !found {
      if ip < len { return ERR_HPACK_HUFFMAN as i64 }
      if nb > 7u32 { return ERR_HPACK_HUFFMAN as i64 }
      let mask: u64 = ((1u64 << (nb as u64)) - 1u64) << ((64u32 - nb) as u64)
      if (acc & mask) != mask { return ERR_HPACK_HUFFMAN as i64 }
      break
    }
  }
  (op - out_off) as i64
}

fn huff_decode(
  src: &[u8], off: usize, len: usize,
  fast_sym: &[u8], fast_len: &[u8],
  first_code: &[u32], base_idx: &[u16], len_cnt: &[u16], sym_order: &[u8],
  out: &mut [u8], out_off: usize
) -> i64
  requires fast_sym.len() >= 256usize && fast_len.len() >= 256usize
  requires first_code.len() >= 31usize && base_idx.len() >= 31usize && len_cnt.len() >= 31usize && sym_order.len() >= 256usize
{
  if len == 0usize { return 0i64 }
  if off > src.len || len > src.len - off { return ERR_HPACK_TRUNCATED as i64 }
  let sl: &[u8] = &src[off..(off + len)]
  if sl.len() < len { return ERR_HPACK_TRUNCATED as i64 }
  huff_decode_slice(sl, len, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, out, out_off)
}

// RFC 7541 Appendix A Static Table (1-indexed: 1..61)
fn hpack_static_name(idx: usize) -> str {
  let names = [
    "",
    ":authority", ":method", ":method", ":path", ":path", ":scheme", ":scheme",
    ":status", ":status", ":status", ":status", ":status", ":status", ":status",
    "accept-charset", "accept-encoding", "accept-language", "accept-ranges",
    "accept", "access-control-allow-origin", "age", "allow", "authorization",
    "cache-control", "content-disposition", "content-encoding", "content-language",
    "content-length", "content-location", "content-range", "content-type",
    "cookie", "date", "etag", "expect", "expires", "from", "host", "if-match",
    "if-modified-since", "if-none-match", "if-range", "if-unmodified-since",
    "last-modified", "link", "location", "max-forwards", "proxy-authenticate",
    "proxy-authorization", "range", "referer", "refresh", "retry-after", "server",
    "set-cookie", "strict-transport-security", "transfer-encoding", "user-agent",
    "vary", "via", "www-authenticate"
  ]
  if idx >= 1usize && idx <= 61usize { names[idx] } else { "" }
}

fn hpack_static_val(idx: usize) -> str {
  if idx == 2usize { return "GET" }
  if idx == 3usize { return "POST" }
  if idx == 4usize { return "/" }
  if idx == 5usize { return "/index.html" }
  if idx == 6usize { return "http" }
  if idx == 7usize { return "https" }
  if idx == 8usize { return "200" }
  if idx == 9usize { return "204" }
  if idx == 10usize { return "206" }
  if idx == 11usize { return "304" }
  if idx == 12usize { return "400" }
  if idx == 13usize { return "404" }
  if idx == 14usize { return "500" }
  if idx == 16usize { return "gzip, deflate" }
  ""
}

fn hpack_build_static_table(st_names: &mut [u8], st_nlens: &mut [u8], st_vals: &mut [u8], st_vlens: &mut [u8]) -> () {
  for i in 0usize..62usize {
    let sn: str = hpack_static_name(i)
    let nl: usize = sn.len()
    st_nlens[i] = nl as u8
    for k in 0usize..nl { st_names[i * HPACK_STATIC_STRIDE + k] = str_byte(sn, k) }
    let sv: str = hpack_static_val(i)
    let vl: usize = sv.len()
    st_vlens[i] = vl as u8
    for k in 0usize..vl { st_vals[i * HPACK_STATIC_STRIDE + k] = str_byte(sv, k) }
  }
}

// Prefix integer encode (RFC 7541 Section 5.1)
fn hpack_enc_int(out: &mut [u8], pos: usize, prefix_bits: u32, prefix_mask: u8, v0: usize) -> i64 {
  if pos >= out.len { return ERR_CAPACITY as i64 }
  let max_p: usize = (1usize << (prefix_bits as usize)) - 1usize
  if v0 < max_p {
    out[pos] = prefix_mask | (v0 as u8)
    return (pos + 1usize) as i64
  }
  out[pos] = prefix_mask | (max_p as u8)
  let mut p: usize = pos + 1usize
  let mut v: usize = v0 - max_p
  while v >= 128usize {
    if p >= out.len { return ERR_CAPACITY as i64 }
    out[p] = ((v & 127usize) | 128usize) as u8
    p = p + 1usize
    v = v >> 7usize
  }
  if p >= out.len { return ERR_CAPACITY as i64 }
  out[p] = v as u8
  (p + 1usize) as i64
}

fn hpack_dec_int(buf: &[u8], off: usize, end: usize, prefix_bits: u32, out_val: &mut [usize]) -> i64
  requires out_val.len() >= 1usize
{
  if off >= end { return ERR_HPACK_TRUNCATED as i64 }
  let max_p: usize = (1usize << (prefix_bits as usize)) - 1usize
  let mut v: usize = (buf[off] as usize) & max_p
  let mut p: usize = off + 1usize
  if v < max_p {
    out_val[0usize] = v
    return p as i64
  }
  let mut sh: usize = 0usize
  while p < end {
    let b: u8 = buf[p]
    p = p + 1usize
    if sh > 28usize { return ERR_HPACK_INDEX as i64 }
    v = v + (((b & 127u8) as usize) << sh)
    if v > 2147483647usize { return ERR_HPACK_INDEX as i64 }
    if (b & 128u8) == 0u8 {
      out_val[0usize] = v
      return p as i64
    }
    sh = sh + 7usize
  }
  ERR_HPACK_TRUNCATED as i64
}

// Dynamic table state arrays (O(1) ring buffer):
//   d_meta[0]=count, d_meta[1]=cur_bytes, d_meta[2]=max_bytes, d_meta[3]=max_allowed, d_meta[4]=head
//   Entry di (0 <= di < count, HPACK index 62 + di) lives at slot (head + di) & 127.

fn hpack_dyn_evict(d_meta: &mut [usize], d_nlens: &[usize], d_vlens: &[usize], target_max: usize) -> ()
  requires d_meta.len() >= 5usize && d_nlens.len() >= 128usize && d_vlens.len() >= 128usize
{
  while d_meta[0usize] > 0usize && d_meta[1usize] > target_max {
    let last_slot: usize = (d_meta[4usize] + d_meta[0usize] - 1usize) & 127usize
    let esz: usize = d_nlens[last_slot] + d_vlens[last_slot] + 32usize
    d_meta[1usize] = d_meta[1usize] - esz
    d_meta[0usize] = d_meta[0usize] - 1usize
  }
}

fn hpack_dyn_insert(
  d_meta: &mut [usize],
  d_names: &mut [u8], d_nlens: &mut [usize],
  d_vals: &mut [u8], d_vlens: &mut [usize],
  name: &[u8], noff: usize, nlen: usize, val: &[u8], voff: usize, vlen: usize
) -> ()
  requires d_meta.len() >= 5usize && d_nlens.len() >= 128usize && d_vlens.len() >= 128usize
{
  let esz: usize = nlen + vlen + 32usize
  if esz > d_meta[2usize] || nlen > HPACK_ENTRY_STRIDE || vlen > HPACK_ENTRY_STRIDE {
    d_meta[0usize] = 0usize
    d_meta[1usize] = 0usize
    d_meta[4usize] = 0usize
    return
  }
  while d_meta[0usize] > 0usize && (d_meta[1usize] + esz > d_meta[2usize] || d_meta[0usize] >= HPACK_MAX_DYN_ENTRIES) {
    let last_slot: usize = (d_meta[4usize] + d_meta[0usize] - 1usize) & 127usize
    let lsz: usize = d_nlens[last_slot] + d_vlens[last_slot] + 32usize
    d_meta[1usize] = d_meta[1usize] - lsz
    d_meta[0usize] = d_meta[0usize] - 1usize
  }
  let new_head: usize = (d_meta[4usize] + 127usize) & 127usize
  let dst_off: usize = new_head * HPACK_ENTRY_STRIDE
  copy_bytes(d_names, dst_off, name, noff, nlen)
  copy_bytes(d_vals, dst_off, val, voff, vlen)
  d_nlens[new_head] = nlen
  d_vlens[new_head] = vlen
  d_meta[4usize] = new_head
  d_meta[0usize] = d_meta[0usize] + 1usize
  d_meta[1usize] = d_meta[1usize] + esz
}

fn hpack_enc_str(out: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize, codes: &[u32], bits: &[u8]) -> i64
  requires codes.len() >= 256usize && bits.len() >= 256usize
{
  let hlen: usize = huff_encoded_len(src, off, len, bits)
  if hlen < len {
    let np: i64 = hpack_enc_int(out, pos, 7u32, 128u8, hlen)
    if np < 0i64 { return np }
    let p: usize = np as usize
    let wl: i64 = huff_encode(src, off, len, codes, bits, out, p)
    if wl < 0i64 { return wl }
    return (p + (wl as usize)) as i64
  }
  let np: i64 = hpack_enc_int(out, pos, 7u32, 0u8, len)
  if np < 0i64 { return np }
  let p: usize = np as usize
  if p + len > out.len { return ERR_CAPACITY as i64 }
  copy_bytes(out, p, src, off, len)
  (p + len) as i64
}

fn hpack_encode_header(
  out: &mut [u8], pos: usize,
  name: &[u8], noff: usize, nlen: usize, val: &[u8], voff: usize, vlen: usize, index_mode: u8,
  st_names: &[u8], st_nlens: &[u8], st_vals: &[u8], st_vlens: &[u8],
  d_meta: &mut [usize], d_names: &mut [u8], d_nlens: &mut [usize],
  d_vals: &mut [u8], d_vlens: &mut [usize],
  codes: &[u32], bits: &[u8]
) -> i64
  requires st_nlens.len() >= 62usize && st_vlens.len() >= 62usize
  requires d_meta.len() >= 5usize && d_nlens.len() >= 128usize && d_vlens.len() >= 128usize
  requires codes.len() >= 256usize && bits.len() >= 256usize
{
  // 1. Search static table using RFC 7541 Appendix A alphabetical range partitioning
  let mut name_idx: usize = 0usize
  let nb0: u8 = if nlen > 0usize { name[noff] } else { 0u8 }
  let mut si: usize = 1usize
  let mut si_end: usize = 0usize
  if nlen > 0usize {
    if nb0 == 58u8 {
      si = 1usize; si_end = 14usize
    } else if nb0 <= 119u8 {
      if nb0 >= 115u8 { si = 54usize; si_end = 61usize }
      else if nb0 >= 108u8 { si = 44usize; si_end = 53usize }
      else if nb0 >= 104u8 { si = 38usize; si_end = 43usize }
      else if nb0 >= 99u8 { si = 24usize; si_end = 37usize }
      else if nb0 >= 97u8 { si = 15usize; si_end = 23usize }
    }
  }
  while si <= si_end {
    let snl: usize = st_nlens[si] as usize
    if snl == nlen && st_names[si * HPACK_STATIC_STRIDE] == nb0 && bytes_eq(st_names, si * HPACK_STATIC_STRIDE, name, noff, nlen) {
      if name_idx == 0usize { name_idx = si }
      let svl: usize = st_vlens[si] as usize
      if svl == vlen && bytes_eq(st_vals, si * HPACK_STATIC_STRIDE, val, voff, vlen) {
        return hpack_enc_int(out, pos, 7u32, 128u8, si)
      }
      if si == 1usize || si >= 15usize { break }
    }
    si = si + 1usize
  }
  // 2. Search dynamic table for exact match or name match
  let dcnt: usize = d_meta[0usize]
  let head: usize = d_meta[4usize]
  let mut di: usize = 0usize
  while di < dcnt {
    let slot: usize = (head + di) & 127usize
    let doff: usize = slot * HPACK_ENTRY_STRIDE
    if d_nlens[slot] == nlen && (nlen == 0usize || d_names[doff] == nb0) && bytes_eq(d_names, doff, name, noff, nlen) {
      if name_idx == 0usize { name_idx = 62usize + di }
      if d_vlens[slot] == vlen && bytes_eq(d_vals, doff, val, voff, vlen) {
        return hpack_enc_int(out, pos, 7u32, 128u8, 62usize + di)
      }
    }
    di = di + 1usize
  }
  // 3. Literal representation (index_mode: 1=incremental, 0=without, 2=never)
  let mut p: usize = pos
  if index_mode == 1u8 {
    let np: i64 = hpack_enc_int(out, p, 6u32, 64u8, name_idx)
    if np < 0i64 { return np }
    p = np as usize
  } else if index_mode == 2u8 {
    let np: i64 = hpack_enc_int(out, p, 4u32, 16u8, name_idx)
    if np < 0i64 { return np }
    p = np as usize
  } else {
    let np: i64 = hpack_enc_int(out, p, 4u32, 0u8, name_idx)
    if np < 0i64 { return np }
    p = np as usize
  }
  if name_idx == 0usize {
    let np2: i64 = hpack_enc_str(out, p, name, noff, nlen, codes, bits)
    if np2 < 0i64 { return np2 }
    p = np2 as usize
  }
  let np3: i64 = hpack_enc_str(out, p, val, voff, vlen, codes, bits)
  if np3 < 0i64 { return np3 }
  p = np3 as usize
  if index_mode == 1u8 {
    hpack_dyn_insert(d_meta, d_names, d_nlens, d_vals, d_vlens, name, noff, nlen, val, voff, vlen)
  }
  p as i64
}

fn hpack_dec_str(
  buf: &[u8], off: usize, end: usize,
  fast_sym: &[u8], fast_len: &[u8], first_code: &[u32], base_idx: &[u16], len_cnt: &[u16], sym_order: &[u8],
  out: &mut [u8], out_len: &mut [usize], tmp_sl: &mut [usize]
) -> i64
  requires fast_sym.len() >= 256usize && fast_len.len() >= 256usize
  requires first_code.len() >= 31usize && base_idx.len() >= 31usize && len_cnt.len() >= 31usize && sym_order.len() >= 256usize
  requires out_len.len() >= 1usize && tmp_sl.len() >= 1usize
{
  if off >= end { return ERR_HPACK_TRUNCATED as i64 }
  let is_huff: bool = (buf[off] & 128u8) != 0u8
  let np: i64 = hpack_dec_int(buf, off, end, 7u32, tmp_sl)
  if np < 0i64 { return np }
  let p: usize = np as usize
  let raw_l: usize = tmp_sl[0usize]
  if raw_l > end - p { return ERR_HPACK_TRUNCATED as i64 }
  if is_huff {
    let dl: i64 = huff_decode(buf, p, raw_l, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, out, 0usize)
    if dl < 0i64 { return dl }
    out_len[0usize] = dl as usize
  } else {
    if raw_l > out.len { return ERR_CAPACITY as i64 }
    copy_bytes(out, 0usize, buf, p, raw_l)
    out_len[0usize] = raw_l
  }
  (p + raw_l) as i64
}

fn hpack_lookup_name(idx: usize, st_names: &[u8], st_nlens: &[u8], d_meta: &[usize], d_names: &[u8], d_nlens: &[usize], out: &mut [u8]) -> i64
  requires st_nlens.len() >= 62usize && d_meta.len() >= 5usize && d_nlens.len() >= 128usize
{
  if idx == 0usize { return ERR_HPACK_INDEX as i64 }
  if idx <= 61usize {
    let n: usize = st_nlens[idx] as usize
    copy_bytes(out, 0usize, st_names, idx * HPACK_STATIC_STRIDE, n)
    return n as i64
  }
  let di: usize = idx - 62usize
  if di >= d_meta[0usize] { return ERR_HPACK_INDEX as i64 }
  let slot: usize = (d_meta[4usize] + di) & 127usize
  let n: usize = d_nlens[slot]
  copy_bytes(out, 0usize, d_names, slot * HPACK_ENTRY_STRIDE, n)
  n as i64
}

fn hpack_lookup_val(idx: usize, st_vals: &[u8], st_vlens: &[u8], d_meta: &[usize], d_vals: &[u8], d_vlens: &[usize], out: &mut [u8]) -> i64
  requires st_vlens.len() >= 62usize && d_meta.len() >= 5usize && d_vlens.len() >= 128usize
{
  if idx == 0usize { return ERR_HPACK_INDEX as i64 }
  if idx <= 61usize {
    let n: usize = st_vlens[idx] as usize
    copy_bytes(out, 0usize, st_vals, idx * HPACK_STATIC_STRIDE, n)
    return n as i64
  }
  let di: usize = idx - 62usize
  if di >= d_meta[0usize] { return ERR_HPACK_INDEX as i64 }
  let slot: usize = (d_meta[4usize] + di) & 127usize
  let n: usize = d_vlens[slot]
  copy_bytes(out, 0usize, d_vals, slot * HPACK_ENTRY_STRIDE, n)
  n as i64
}

fn is_grpc_status_11(b: &[u8]) -> bool
  requires b.len() >= 11usize
{
  if b[0usize] != 103u8 || b[1usize] != 114u8 || b[2usize] != 112u8 || b[3usize] != 99u8 || b[4usize] != 45u8 { return false }
  b[5usize] == 115u8 && b[6usize] == 116u8 && b[7usize] == 97u8 && b[8usize] == 116u8 && b[9usize] == 117u8 && b[10usize] == 115u8
}

fn is_grpc_status_name_off(b: &[u8], off: usize, len: usize) -> bool {
  if len != 11usize || off > b.len || 11usize > b.len - off { return false }
  let sl: &[u8] = &b[off..(off + 11usize)]
  if sl.len() < 11usize { return false }
  is_grpc_status_11(sl)
}

fn is_grpc_status_name(b: &[u8], len: usize) -> bool {
  is_grpc_status_name_off(b, 0usize, len)
}

// Decodes an HPACK header block, updating dynamic table, folding every (name, val) into out_digest[0],
// counting headers in out_stats[0], raw uncompressed header bytes in out_stats[1],
// and extracting grpc-status into out_grpc_status[0] (-1 if absent, 0..16 if valid, fail-closed if invalid).
fn hpack_decode_block_buf(
  buf: &[u8], off: usize, end: usize,
  st_names: &[u8], st_nlens: &[u8], st_vals: &[u8], st_vlens: &[u8],
  d_meta: &mut [usize], d_names: &mut [u8], d_nlens: &mut [usize],
  d_vals: &mut [u8], d_vlens: &mut [usize],
  fast_sym: &[u8], fast_len: &[u8], first_code: &[u32], base_idx: &[u16], len_cnt: &[u16], sym_order: &[u8],
  nb: &mut [u8], vb: &mut [u8],
  iv: &mut [usize], nl: &mut [usize], vl: &mut [usize], sv: &mut [u64],
  out_stats: &mut [usize], out_grpc_status: &mut [i32], out_digest: &mut [u64]
) -> i32
  requires st_nlens.len() >= 62usize && st_vlens.len() >= 62usize
  requires d_meta.len() >= 5usize && d_nlens.len() >= 128usize && d_vlens.len() >= 128usize
  requires fast_sym.len() >= 256usize && fast_len.len() >= 256usize
  requires first_code.len() >= 31usize && base_idx.len() >= 31usize && len_cnt.len() >= 31usize && sym_order.len() >= 256usize
  requires iv.len() >= 1usize && nl.len() >= 1usize && vl.len() >= 1usize && sv.len() >= 1usize
  requires out_stats.len() >= 2usize && out_grpc_status.len() >= 1usize && out_digest.len() >= 1usize
{
  let mut p: usize = off
  let mut h: u64 = out_digest[0usize]
  let mut count: usize = 0usize
  let mut raw_bytes: usize = 0usize
  let mut saw_header: bool = false

  while p < end {
    let b0: u8 = buf[p]
    if (b0 & 128u8) != 0u8 {
      saw_header = true
      let np: i64 = hpack_dec_int(buf, p, end, 7u32, iv)
      if np < 0i64 { return np as i32 }
      p = np as usize
      let idx: usize = iv[0usize]
      if idx == 0usize { return ERR_HPACK_INDEX }
      if idx <= 61usize {
        let snl: usize = st_nlens[idx] as usize
        let svl: usize = st_vlens[idx] as usize
        let soff: usize = idx * HPACK_STATIC_STRIDE
        h = fnv1a_bytes(h, st_names, soff, snl)
        h = fnv1a_u64(h, 58u64)
        h = fnv1a_bytes(h, st_vals, soff, svl)
        count = count + 1usize
        raw_bytes = raw_bytes + snl + svl
      } else {
        let di: usize = idx - 62usize
        if di >= d_meta[0usize] { return ERR_HPACK_INDEX }
        let slot: usize = (d_meta[4usize] + di) & 127usize
        let doff: usize = slot * HPACK_ENTRY_STRIDE
        let dnl: usize = d_nlens[slot]
        let dvl: usize = d_vlens[slot]
        if is_grpc_status_name_off(d_names, doff, dnl) {
          if !parse_u64_slice(d_vals, doff, dvl, sv) || sv[0usize] > 16u64 {
            return ERR_GRPC_FRAME
          }
          out_grpc_status[0usize] = sv[0usize] as i32
        }
        h = fnv1a_bytes(h, d_names, doff, dnl)
        h = fnv1a_u64(h, 58u64)
        h = fnv1a_bytes(h, d_vals, doff, dvl)
        count = count + 1usize
        raw_bytes = raw_bytes + dnl + dvl
      }
      continue
    } else if (b0 & 64u8) != 0u8 {
      saw_header = true
      let np: i64 = hpack_dec_int(buf, p, end, 6u32, iv)
      if np < 0i64 { return np as i32 }
      p = np as usize
      let idx: usize = iv[0usize]
      if idx > 0usize {
        let nlen_i: i64 = hpack_lookup_name(idx, st_names, st_nlens, d_meta, d_names, d_nlens, nb)
        if nlen_i < 0i64 { return nlen_i as i32 }
        nl[0usize] = nlen_i as usize
      } else {
        let np2: i64 = hpack_dec_str(buf, p, end, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, nb, nl, iv)
        if np2 < 0i64 { return np2 as i32 }
        p = np2 as usize
      }
      let np3: i64 = hpack_dec_str(buf, p, end, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, vb, vl, iv)
      if np3 < 0i64 { return np3 as i32 }
      p = np3 as usize
      hpack_dyn_insert(d_meta, d_names, d_nlens, d_vals, d_vlens, nb, 0usize, nl[0usize], vb, 0usize, vl[0usize])
    } else if (b0 & 32u8) != 0u8 {
      if saw_header { return ERR_HPACK_INDEX }
      let np: i64 = hpack_dec_int(buf, p, end, 5u32, iv)
      if np < 0i64 { return np as i32 }
      p = np as usize
      let new_sz: usize = iv[0usize]
      if new_sz > d_meta[3usize] { return ERR_HPACK_INDEX }
      d_meta[2usize] = new_sz
      hpack_dyn_evict(d_meta, d_nlens, d_vlens, new_sz)
      continue
    } else {
      saw_header = true
      let np: i64 = hpack_dec_int(buf, p, end, 4u32, iv)
      if np < 0i64 { return np as i32 }
      p = np as usize
      let idx: usize = iv[0usize]
      if idx > 0usize {
        let nlen_i: i64 = hpack_lookup_name(idx, st_names, st_nlens, d_meta, d_names, d_nlens, nb)
        if nlen_i < 0i64 { return nlen_i as i32 }
        nl[0usize] = nlen_i as usize
      } else {
        let np2: i64 = hpack_dec_str(buf, p, end, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, nb, nl, iv)
        if np2 < 0i64 { return np2 as i32 }
        p = np2 as usize
      }
      let np3: i64 = hpack_dec_str(buf, p, end, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, vb, vl, iv)
      if np3 < 0i64 { return np3 as i32 }
      p = np3 as usize
    }
    if is_grpc_status_name(nb, nl[0usize]) {
      if !parse_u64_slice(vb, 0usize, vl[0usize], sv) || sv[0usize] > 16u64 {
        return ERR_GRPC_FRAME
      }
      out_grpc_status[0usize] = sv[0usize] as i32
    }
    h = fnv1a_bytes(h, nb, 0usize, nl[0usize])
    h = fnv1a_u64(h, 58u64)
    h = fnv1a_bytes(h, vb, 0usize, vl[0usize])
    count = count + 1usize
    raw_bytes = raw_bytes + nl[0usize] + vl[0usize]
  }
  out_stats[0usize] = out_stats[0usize] + count
  out_stats[1usize] = out_stats[1usize] + raw_bytes
  out_digest[0usize] = h
  GRPC_OK
}

fn hpack_decode_block(
  buf: &[u8], off: usize, end: usize,
  st_names: &[u8], st_nlens: &[u8], st_vals: &[u8], st_vlens: &[u8],
  d_meta: &mut [usize], d_names: &mut [u8], d_nlens: &mut [usize],
  d_vals: &mut [u8], d_vlens: &mut [usize],
  fast_sym: &[u8], fast_len: &[u8], first_code: &[u32], base_idx: &[u16], len_cnt: &[u16], sym_order: &[u8],
  out_stats: &mut [usize], out_grpc_status: &mut [i32], out_digest: &mut [u64]
) -> i32
  requires st_nlens.len() >= 62usize && st_vlens.len() >= 62usize
  requires d_meta.len() >= 5usize && d_nlens.len() >= 128usize && d_vlens.len() >= 128usize
  requires fast_sym.len() >= 256usize && fast_len.len() >= 256usize
  requires first_code.len() >= 31usize && base_idx.len() >= 31usize && len_cnt.len() >= 31usize && sym_order.len() >= 256usize
  requires out_stats.len() >= 2usize && out_grpc_status.len() >= 1usize && out_digest.len() >= 1usize
{
  region hr {
    let mut nb = alloc<u8>(256usize) in hr
    let mut vb = alloc<u8>(256usize) in hr
    let mut iv = alloc<usize>(1usize) in hr
    let mut nl = alloc<usize>(1usize) in hr
    let mut vl = alloc<usize>(1usize) in hr
    let mut sv = alloc<u64>(1usize) in hr
    hpack_decode_block_buf(buf, off, end, st_names, st_nlens, st_vals, st_vlens, d_meta, d_names, d_nlens, d_vals, d_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, nb, vb, iv, nl, vl, sv, out_stats, out_grpc_status, out_digest)
  }
}

// ============================================================================
// 5. RFC 9113 HTTP/2 Binary Frame Codec, Stream Multiplexer & gRPC Framing
// ============================================================================

fn h2_write_frame_hdr(out: &mut [u8], pos: usize, plen: usize, ftype: u8, flags: u8, sid: u32) -> i64 {
  if pos + 9usize > out.len { return ERR_CAPACITY as i64 }
  out[pos] = ((plen >> 16usize) & 255usize) as u8
  out[pos + 1usize] = ((plen >> 8usize) & 255usize) as u8
  out[pos + 2usize] = (plen & 255usize) as u8
  out[pos + 3usize] = ftype
  out[pos + 4usize] = flags
  write_u32_be(out, pos + 5usize, sid & 0x7fffffffu32)
  (pos + 9usize) as i64
}

fn grpc_wrap_envelope(out: &mut [u8], pos: usize, comp_flag: u8, msg: &[u8], mlen: usize) -> i64 {
  if pos + 5usize + mlen > out.len { return ERR_CAPACITY as i64 }
  out[pos] = comp_flag
  write_u32_be(out, pos + 1usize, mlen as u32)
  copy_bytes(out, pos + 5usize, msg, 0usize, mlen)
  (pos + 5usize + mlen) as i64
}

fn find_or_alloc_stream(sids: &mut [u32], scnt: &mut [usize], sid: u32) -> i32
  requires sids.len() >= MAX_STREAMS && scnt.len() >= 1usize
{
  let n: usize = scnt[0usize]
  let mut i: usize = 0usize
  while i < n && i < MAX_STREAMS {
    if sids[i] == sid { return i as i32 }
    i = i + 1usize
  }
  if n >= MAX_STREAMS { return ERR_CAPACITY }
  sids[n] = sid
  scnt[0usize] = n + 1usize
  n as i32
}

// Decodes and validates a complete HTTP/2 binary wire buffer with HPACK + flow control
// + stream state machine + gRPC framing + Protobuf v3 decoding + canonical round-trip check.
// out_summary[0..7]:
//   0=frames, 1=streams, 2=hpack_headers, 3=hpack_raw_bytes, 4=hpack_wire_bytes,
//   5=conn_window, 6=grpc_msgs_ok
fn h2_process_wire_with_buf(
  wire: &[u8], wire_len: usize, verify_grpc: bool,
  st_names: &[u8], st_nlens: &[u8], st_vals: &[u8], st_vlens: &[u8],
  fast_sym: &[u8], fast_len: &[u8], first_code: &[u32], base_idx: &[u16], len_cnt: &[u16], sym_order: &[u8],
  d_names: &mut [u8], d_vals: &mut [u8], sbuf: &mut [u8],
  d_meta: &mut [usize], d_nlens: &mut [usize], d_vlens: &mut [usize],
  sids: &mut [u32], sstate: &mut [u8], swin: &mut [i64], slen: &mut [usize], sstatus: &mut [i32], scnt: &mut [usize],
  h_stats: &mut [usize], gstat: &mut [i32], hdig: &mut [u64],
  h_nb: &mut [u8], h_vb: &mut [u8], h_iv: &mut [usize], h_nl: &mut [usize], h_vl: &mut [usize], h_sv: &mut [u64],
  out_u64: &mut [u64], out_lens: &mut [usize], out_m: &mut [u8], out_b: &mut [u8], out_r: &mut [u8], out_met: &mut [i32], out_unk: &mut [u8], reenc: &mut [u8],
  out_summary: &mut [usize], out_digest: &mut [u64]
) -> i32
  requires st_nlens.len() >= 62usize && st_vlens.len() >= 62usize
  requires fast_sym.len() >= 256usize && fast_len.len() >= 256usize
  requires first_code.len() >= 31usize && base_idx.len() >= 31usize && len_cnt.len() >= 31usize && sym_order.len() >= 256usize
  requires d_meta.len() >= 5usize && d_nlens.len() >= 128usize && d_vlens.len() >= 128usize
  requires sids.len() >= MAX_STREAMS && sstate.len() >= MAX_STREAMS && swin.len() >= MAX_STREAMS && slen.len() >= MAX_STREAMS && sstatus.len() >= MAX_STREAMS && scnt.len() >= 1usize
  requires h_stats.len() >= 2usize && gstat.len() >= 1usize && hdig.len() >= 1usize
  requires h_iv.len() >= 1usize && h_nl.len() >= 1usize && h_vl.len() >= 1usize && h_sv.len() >= 1usize
  requires out_u64.len() >= 8usize && out_lens.len() >= 4usize
  requires out_summary.len() >= 7usize && out_digest.len() >= 1usize
{
  for i in 0usize..7usize { out_summary[i] = 0usize }
  d_meta[0usize] = 0usize; d_meta[1usize] = 0usize
  d_meta[2usize] = HPACK_DEFAULT_TABLE_SIZE; d_meta[3usize] = HPACK_DEFAULT_TABLE_SIZE; d_meta[4usize] = 0usize
  scnt[0usize] = 0usize
  for i in 0usize..MAX_STREAMS {
    sids[i] = 0u32; sstate[i] = ST_IDLE; swin[i] = H2_INIT_WINDOW; slen[i] = 0usize; sstatus[i] = -1i32
  }
  let mut conn_win: i64 = H2_INIT_WINDOW
  let mut max_frame_sz: usize = H2_DEFAULT_MAX_FRAME
  h_stats[0usize] = 0usize; h_stats[1usize] = 0usize
  hdig[0usize] = FNV_OFFSET
  let mut frames: usize = 0usize
  let mut hpack_wire_bytes: usize = 0usize

    let mut p: usize = 0usize
    while p < wire_len {
      if p + 9usize > wire_len { return ERR_H2_FRAME_SIZE }
      let flen: usize = ((wire[p] as usize) << 16usize) | ((wire[p + 1usize] as usize) << 8usize) | (wire[p + 2usize] as usize)
      let ftype: u8 = wire[p + 3usize]
      let flags: u8 = wire[p + 4usize]
      let sid: u32 = read_u32_be(wire, p + 5usize) & 0x7fffffffu32
      p = p + 9usize
      if flen > max_frame_sz || p + flen > wire_len { return ERR_H2_FRAME_SIZE }
      let fend: usize = p + flen
      frames = frames + 1usize
      hdig[0usize] = fnv1a_u64(hdig[0usize], ((ftype as u64) << 40u64) | ((flags as u64) << 32u64) | (sid as u64))

      if ftype == H2_SETTINGS {
        if sid != 0u32 { return ERR_H2_STREAM_ZERO }
        if (flags & FLAG_ACK) != 0u8 {
          if flen != 0usize { return ERR_H2_FRAME_SIZE }
        } else {
          if (flen % 6usize) != 0usize { return ERR_H2_FRAME_SIZE }
          let mut sp: usize = p
          while sp < fend {
            let id: u32 = ((wire[sp] as u32) << 8u32) | (wire[sp + 1usize] as u32)
            let v: u32 = read_u32_be(wire, sp + 2usize)
            if id == 1u32 {
              d_meta[3usize] = v as usize
              if d_meta[2usize] > (v as usize) {
                d_meta[2usize] = v as usize
                hpack_dyn_evict(d_meta, d_nlens, d_vlens, v as usize)
              }
            } else if id == 4u32 {
              if (v as i64) > H2_MAX_WINDOW { return ERR_H2_FLOW_CONTROL }
            } else if id == 5u32 {
              if v < 16384u32 || v > 16777215u32 { return ERR_H2_FRAME_SIZE }
              max_frame_sz = v as usize
            }
            sp = sp + 6usize
          }
        }
      } else if ftype == H2_PING {
        if sid != 0u32 { return ERR_H2_STREAM_ZERO }
        if flen != 8usize { return ERR_H2_FRAME_SIZE }
        hdig[0usize] = fnv1a_bytes(hdig[0usize], wire, p, 8usize)
      } else if ftype == H2_GOAWAY {
        if sid != 0u32 { return ERR_H2_STREAM_ZERO }
        if flen < 8usize { return ERR_H2_FRAME_SIZE }
        hdig[0usize] = fnv1a_bytes(hdig[0usize], wire, p, 8usize)
      } else if ftype == H2_WINDOW_UPDATE {
        if flen != 4usize { return ERR_H2_FRAME_SIZE }
        let inc: i64 = (read_u32_be(wire, p) & 0x7fffffffu32) as i64
        if inc == 0i64 { return ERR_H2_FLOW_CONTROL }
        if sid == 0u32 {
          if conn_win + inc > H2_MAX_WINDOW { return ERR_H2_FLOW_CONTROL }
          conn_win = conn_win + inc
        } else {
          let si: i32 = find_or_alloc_stream(sids, scnt, sid)
          if si < 0i32 { return si }
          let u: usize = si as usize
          if swin[u] + inc > H2_MAX_WINDOW { return ERR_H2_FLOW_CONTROL }
          swin[u] = swin[u] + inc
        }
      } else if ftype == H2_RST_STREAM {
        if sid == 0u32 { return ERR_H2_STREAM_ZERO }
        if flen != 4usize { return ERR_H2_FRAME_SIZE }
        let si: i32 = find_or_alloc_stream(sids, scnt, sid)
        if si < 0i32 { return si }
        let u: usize = si as usize
        if sstate[u] == ST_IDLE { return ERR_H2_STREAM_STATE }
        sstate[u] = ST_CLOSED
      } else if ftype == H2_HEADERS {
        if sid == 0u32 { return ERR_H2_STREAM_ZERO }
        if (sid & 1u32) == 0u32 { return ERR_H2_STREAM_STATE }
        let si: i32 = find_or_alloc_stream(sids, scnt, sid)
        if si < 0i32 { return si }
        let u: usize = si as usize
        if sstate[u] == ST_CLOSED || sstate[u] == ST_HALF_CLOSED_REMOTE { return ERR_H2_STREAM_STATE }
        if sstate[u] == ST_IDLE { sstate[u] = ST_OPEN }
        let mut hp: usize = p
        let mut hend: usize = fend
        if (flags & FLAG_PADDED) != 0u8 {
          if hp >= hend { return ERR_H2_FRAME_SIZE }
          let pad: usize = wire[hp] as usize
          hp = hp + 1usize
          if pad > hend - hp { return ERR_H2_FRAME_SIZE }
          hend = hend - pad
        }
        if (flags & FLAG_PRIORITY) != 0u8 {
          if hp + 5usize > hend { return ERR_H2_FRAME_SIZE }
          hp = hp + 5usize
        }
        hpack_wire_bytes = hpack_wire_bytes + (hend - hp)
        gstat[0usize] = -1i32
        let hrc: i32 = hpack_decode_block_buf(
          wire, hp, hend, st_names, st_nlens, st_vals, st_vlens,
          d_meta, d_names, d_nlens, d_vals, d_vlens,
          fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order,
          h_nb, h_vb, h_iv, h_nl, h_vl, h_sv,
          h_stats, gstat, hdig
        )
        if hrc != GRPC_OK { return hrc }
        if gstat[0usize] >= 0i32 { sstatus[u] = gstat[0usize] }
        if (flags & FLAG_END_STREAM) != 0u8 { sstate[u] = ST_HALF_CLOSED_REMOTE }
      } else if ftype == H2_DATA {
        if sid == 0u32 { return ERR_H2_STREAM_ZERO }
        let si: i32 = find_or_alloc_stream(sids, scnt, sid)
        if si < 0i32 { return si }
        let u: usize = si as usize
        if sstate[u] != ST_OPEN { return ERR_H2_STREAM_STATE }
        // Flow control applies to entire DATA payload (including padding) per RFC 9113 S6.9.1
        conn_win = conn_win - (flen as i64)
        swin[u] = swin[u] - (flen as i64)
        if conn_win < 0i64 || swin[u] < 0i64 { return ERR_H2_FLOW_CONTROL }
        let mut dp: usize = p
        let mut dend: usize = fend
        if (flags & FLAG_PADDED) != 0u8 {
          if dp >= dend { return ERR_H2_FRAME_SIZE }
          let pad: usize = wire[dp] as usize
          dp = dp + 1usize
          if pad > dend - dp { return ERR_H2_FRAME_SIZE }
          dend = dend - pad
        }
        let dlen: usize = dend - dp
        if verify_grpc {
          if slen[u] + dlen > STREAM_BUF_CAP { return ERR_CAPACITY }
          copy_bytes(sbuf, u * STREAM_BUF_CAP + slen[u], wire, dp, dlen)
          slen[u] = slen[u] + dlen
        }
        if (flags & FLAG_END_STREAM) != 0u8 { sstate[u] = ST_HALF_CLOSED_REMOTE }
      } else {
        return ERR_H2_FRAME_SIZE
      }
      p = fend
    }

    // Decode gRPC envelopes + Protobuf v3 messages on each stream that carried DATA
    let mut grpc_ok_cnt: usize = 0usize
    if verify_grpc {

      let ns: usize = scnt[0usize]
      let mut i: usize = 0usize
      while i < ns {
        let dl: usize = slen[i]
        if dl > 0usize {
          let base: usize = i * STREAM_BUF_CAP
          if dl < 5usize { return ERR_GRPC_FRAME }
          let cflag: u8 = sbuf[base]
          if cflag > 1u8 { return ERR_GRPC_FRAME }
          let mlen: usize = read_u32_be(sbuf, base + 1usize) as usize
          if 5usize + mlen != dl { return ERR_GRPC_FRAME }
          let prc: i32 = pb_decode_rpc_buf(
            sbuf, base + 5usize, base + 5usize + mlen,
            out_u64, out_lens, out_m, out_b, out_r, out_met, out_unk, h_sv
          )
          if prc != GRPC_OK { return prc }
          // Verify canonical determinism & unknown-field preservation via re-encode
          let rlen: i64 = pb_encode_rpc(
            out_u64[0usize], out_u64[1usize] as i64, out_u64[2usize] as u32, out_u64[3usize],
            out_m, out_lens[0usize], out_b, out_lens[1usize],
            out_met, out_u64[7usize] as usize,
            out_u64[4usize], out_u64[5usize] as i32, out_r, out_lens[2usize],
            out_unk, out_lens[3usize], reenc
          )
          if rlen < 0i64 || (rlen as usize) != mlen { return ERR_GRPC_FRAME }
          if !bytes_eq(sbuf, base + 5usize, reenc, 0usize, mlen) { return ERR_GRPC_FRAME }
          for k in 0usize..8usize { hdig[0usize] = fnv1a_u64(hdig[0usize], out_u64[k]) }
          hdig[0usize] = fnv1a_bytes(hdig[0usize], out_unk, 0usize, out_lens[3usize])
          if sstatus[i] >= 0i32 { hdig[0usize] = fnv1a_u64(hdig[0usize], sstatus[i] as u64) }
          grpc_ok_cnt = grpc_ok_cnt + 1usize
        }
        i = i + 1usize
      }
    }

    hdig[0usize] = fnv1a_u64(hdig[0usize], conn_win as u64)
    out_summary[0usize] = frames
    out_summary[1usize] = scnt[0usize]
    out_summary[2usize] = h_stats[0usize]
    out_summary[3usize] = h_stats[1usize]
    out_summary[4usize] = hpack_wire_bytes
    out_summary[5usize] = conn_win as usize
    out_summary[6usize] = grpc_ok_cnt
    out_digest[0usize] = hdig[0usize]
    GRPC_OK
}

fn h2_process_wire(
  wire: &[u8], wire_len: usize, verify_grpc: bool,
  st_names: &[u8], st_nlens: &[u8], st_vals: &[u8], st_vlens: &[u8],
  fast_sym: &[u8], fast_len: &[u8], first_code: &[u32], base_idx: &[u16], len_cnt: &[u16], sym_order: &[u8],
  out_summary: &mut [usize], out_digest: &mut [u64]
) -> i32
  requires st_nlens.len() >= 62usize && st_vlens.len() >= 62usize
  requires fast_sym.len() >= 256usize && fast_len.len() >= 256usize
  requires first_code.len() >= 31usize && base_idx.len() >= 31usize && len_cnt.len() >= 31usize && sym_order.len() >= 256usize
  requires out_summary.len() >= 7usize && out_digest.len() >= 1usize
{
  region wr2 {
    let mut d_names = alloc<u8>(HPACK_MAX_DYN_ENTRIES * HPACK_ENTRY_STRIDE) in wr2
    let mut d_vals = alloc<u8>(HPACK_MAX_DYN_ENTRIES * HPACK_ENTRY_STRIDE) in wr2
    let mut sbuf = alloc<u8>(MAX_STREAMS * STREAM_BUF_CAP) in wr2
    let mut d_meta = alloc<usize>(5usize) in wr2
    let mut d_nlens = alloc<usize>(HPACK_MAX_DYN_ENTRIES) in wr2
    let mut d_vlens = alloc<usize>(HPACK_MAX_DYN_ENTRIES) in wr2
    let mut sids = alloc<u32>(MAX_STREAMS) in wr2
    let mut sstate = alloc<u8>(MAX_STREAMS) in wr2
    let mut swin = alloc<i64>(MAX_STREAMS) in wr2
    let mut slen = alloc<usize>(MAX_STREAMS) in wr2
    let mut sstatus = alloc<i32>(MAX_STREAMS) in wr2
    let mut scnt = alloc<usize>(1usize) in wr2
    let mut h_stats = alloc<usize>(2usize) in wr2
    let mut gstat = alloc<i32>(1usize) in wr2
    let mut hdig = alloc<u64>(1usize) in wr2
    let mut h_nb = alloc<u8>(256usize) in wr2
    let mut h_vb = alloc<u8>(256usize) in wr2
    let mut h_iv = alloc<usize>(1usize) in wr2
    let mut h_nl = alloc<usize>(1usize) in wr2
    let mut h_vl = alloc<usize>(1usize) in wr2
    let mut h_sv = alloc<u64>(1usize) in wr2
    let mut out_u64 = alloc<u64>(8usize) in wr2
    let mut out_lens = alloc<usize>(4usize) in wr2
    let mut out_m = alloc<u8>(128usize) in wr2
    let mut out_b = alloc<u8>(512usize) in wr2
    let mut out_r = alloc<u8>(64usize) in wr2
    let mut out_met = alloc<i32>(32usize) in wr2
    let mut out_unk = alloc<u8>(128usize) in wr2
    let mut reenc = alloc<u8>(1024usize) in wr2
    h2_process_wire_with_buf(wire, wire_len, verify_grpc, st_names, st_nlens, st_vals, st_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, d_names, d_vals, sbuf, d_meta, d_nlens, d_vlens, sids, sstate, swin, slen, sstatus, scnt, h_stats, gstat, hdig, h_nb, h_vb, h_iv, h_nl, h_vl, h_sv, out_u64, out_lens, out_m, out_b, out_r, out_met, out_unk, reenc, out_summary, out_digest)
  }
}

// ============================================================================
// 6. Canonical 4-Stream Multiplexed RPC Wire Generator (Demo & Bench)
// ============================================================================

fn fill_str_buf(dst: &mut [u8], s: str) -> usize {
  let n: usize = s.len()
  for i in 0usize..n { dst[i] = str_byte(s, i) }
  n
}

// Template string pack (20 strings) for 100% pure &[u8] batch builder (safe in `par for`):
//  0..3: methods (Invoke, StreamSync, VerifyState, CommitBatch)
//  4..7: regions (us-west-2, eu-central-1, ap-northeast-1, us-east-1)
//  8=":method", 9="POST", 10=":scheme", 11="https", 12=":authority", 13="rpc.quantum.phase",
// 14=":path", 15="content-type", 16="application/grpc+proto", 17="te", 18="trailers",
// 19="x-phase-region", 20="grpc-status", 21="0", 22="grpc-message", 23="OK"
fn build_tpl_strs(tbuf: &mut [u8], toff: &mut [usize], tlen: &mut [usize]) -> () {
  let strs = [
    "/phase.quantum.Rpc/Invoke",
    "/phase.quantum.Rpc/StreamSync",
    "/phase.quantum.Rpc/VerifyState",
    "/phase.quantum.Rpc/CommitBatch",
    "us-west-2", "eu-central-1", "ap-northeast-1", "us-east-1",
    ":method", "POST", ":scheme", "https", ":authority", "rpc.quantum.phase",
    ":path", "content-type", "application/grpc+proto", "te", "trailers",
    "x-phase-region", "grpc-status", "0", "grpc-message", "OK"
  ]
  let mut p: usize = 0usize
  for i in 0usize..24usize {
    let s: str = strs[i]
    let n: usize = s.len()
    toff[i] = p
    tlen[i] = n
    for k in 0usize..n { tbuf[p + k] = str_byte(s, k) }
    p = p + n
  }
}

fn build_mux_batch_wire_with_buf(
  batch_id: usize,
  st_names: &[u8], st_nlens: &[u8], st_vals: &[u8], st_vlens: &[u8],
  tbuf: &[u8], toff: &[usize], tlen: &[usize],
  codes: &[u32], bits: &[u8],
  d_meta: &mut [usize], d_names: &mut [u8], d_vals: &mut [u8],
  d_nlens: &mut [usize], d_vlens: &mut [usize],
  env: &mut [u8], env_len: &mut [usize], mb: &mut [u8], bb: &mut [u8], rb: &mut [u8], mets: &mut [i32], unkb: &mut [u8], pb: &mut [u8], hblk: &mut [u8],
  out_wire: &mut [u8]
) -> i64
  requires st_nlens.len() >= 62usize && st_vlens.len() >= 62usize
  requires toff.len() >= 24usize && tlen.len() >= 24usize
  requires codes.len() >= 256usize && bits.len() >= 256usize
  requires d_meta.len() >= 5usize && d_nlens.len() >= 128usize && d_vlens.len() >= 128usize
  requires env_len.len() >= 4usize && mets.len() >= 8usize
{
  d_meta[0usize] = 0usize; d_meta[1usize] = 0usize
  d_meta[2usize] = HPACK_DEFAULT_TABLE_SIZE; d_meta[3usize] = HPACK_DEFAULT_TABLE_SIZE; d_meta[4usize] = 0usize
  let mut p: usize = 0usize
  let mut np: i64 = 0i64

  // 1. SETTINGS frame (MAX_FRAME_SIZE=16384, HEADER_TABLE_SIZE=4096)
  np = h2_write_frame_hdr(out_wire, p, 12usize, H2_SETTINGS, 0u8, 0u32); if np < 0i64 { return np }; p = np as usize
  out_wire[p] = 0u8; out_wire[p + 1usize] = 1u8; write_u32_be(out_wire, p + 2usize, 4096u32); p = p + 6usize
  out_wire[p] = 0u8; out_wire[p + 1usize] = 5u8; write_u32_be(out_wire, p + 2usize, 16384u32); p = p + 6usize

    for s in 0usize..4usize {
      let ml: usize = tlen[s]
      copy_bytes(mb, 0usize, tbuf, toff[s], ml)
      let rl: usize = tlen[4usize + s]
      copy_bytes(rb, 0usize, tbuf, toff[4usize + s], rl)
      let blen: usize = 64usize + s * 16usize
      for k in 0usize..blen {
        bb[k] = (((batch_id * 31usize + s * 17usize + k * 13usize) & 127usize) | 32usize) as u8
      }
      for k in 0usize..8usize {
        let sign: i32 = if (k & 1usize) == 0usize { 1i32 } else { -1i32 }
        mets[k] = sign * (((batch_id & 255usize) + s * 19usize + k * 7usize + 1usize) as i32)
      }
      // Build 2 unknown fields: #15 varint + #19 bytes ("unkX")
      let mut up: usize = 0usize
      let u1: i64 = pb_write_varint(unkb, up, (15u64 << 3u64) | 0u64); up = u1 as usize
      let u2: i64 = pb_write_varint(unkb, up, (batch_id as u64) * 13u64 + (s as u64) + 7u64); up = u2 as usize
      let u3: i64 = pb_write_varint(unkb, up, (19u64 << 3u64) | 2u64); up = u3 as usize
      let u4: i64 = pb_write_varint(unkb, up, 4u64); up = u4 as usize
      unkb[up] = 117u8; unkb[up + 1usize] = 110u8; unkb[up + 2usize] = 107u8; unkb[up + 3usize] = (48usize + s) as u8
      up = up + 4usize

      let seq_id: u64 = (batch_id as u64) * 4u64 + (s as u64) + 1u64
      let skew: i64 = if (s & 1usize) == 0usize { ((batch_id as i64) + 17i64) * 9i64 } else { -(((batch_id as i64) + 29i64) * 11i64) }
      let cksum: u32 = (wrapping_mul(batch_id as u32, 2654435761u32)) ^ (wrapping_mul(s as u32, 0x9e3779b9u32)) ^ 0x51a5e001u32
      let ts: u64 = 1798200000000000000u64 + (batch_id as u64) * 1000u64 + (s as u64)
      let tid: u64 = 0x7068617365000000u64 | seq_id
      let sdelta: i32 = if (s & 1usize) == 0usize { 42i32 + (s as i32) } else { -19i32 - (s as i32) }

      let plen_i: i64 = pb_encode_rpc(seq_id, skew, cksum, ts, mb, ml, bb, blen, mets, 8usize, tid, sdelta, rb, rl, unkb, up, pb)
      if plen_i < 0i64 { return plen_i }
      let el_i: i64 = grpc_wrap_envelope(env, s * 512usize, 0u8, pb, plen_i as usize)
      if el_i < 0i64 { return el_i }
      env_len[s] = (el_i as usize) - s * 512usize
    }

    // 2. Open all 4 streams (1, 3, 5, 7) with HPACK-compressed HEADERS
    for s in 0usize..4usize {
      let sid: u32 = (s as u32) * 2u32 + 1u32
      let mut hp: usize = 0usize
      np = hpack_encode_header(hblk, hp, tbuf, toff[8usize], tlen[8usize], tbuf, toff[9usize], tlen[9usize], 1u8, st_names, st_nlens, st_vals, st_vlens, d_meta, d_names, d_nlens, d_vals, d_vlens, codes, bits); if np < 0i64 { return np }; hp = np as usize
      np = hpack_encode_header(hblk, hp, tbuf, toff[10usize], tlen[10usize], tbuf, toff[11usize], tlen[11usize], 1u8, st_names, st_nlens, st_vals, st_vlens, d_meta, d_names, d_nlens, d_vals, d_vlens, codes, bits); if np < 0i64 { return np }; hp = np as usize
      np = hpack_encode_header(hblk, hp, tbuf, toff[12usize], tlen[12usize], tbuf, toff[13usize], tlen[13usize], 1u8, st_names, st_nlens, st_vals, st_vlens, d_meta, d_names, d_nlens, d_vals, d_vlens, codes, bits); if np < 0i64 { return np }; hp = np as usize
      np = hpack_encode_header(hblk, hp, tbuf, toff[14usize], tlen[14usize], tbuf, toff[s], tlen[s], 1u8, st_names, st_nlens, st_vals, st_vlens, d_meta, d_names, d_nlens, d_vals, d_vlens, codes, bits); if np < 0i64 { return np }; hp = np as usize
      np = hpack_encode_header(hblk, hp, tbuf, toff[15usize], tlen[15usize], tbuf, toff[16usize], tlen[16usize], 1u8, st_names, st_nlens, st_vals, st_vlens, d_meta, d_names, d_nlens, d_vals, d_vlens, codes, bits); if np < 0i64 { return np }; hp = np as usize
      np = hpack_encode_header(hblk, hp, tbuf, toff[17usize], tlen[17usize], tbuf, toff[18usize], tlen[18usize], 1u8, st_names, st_nlens, st_vals, st_vlens, d_meta, d_names, d_nlens, d_vals, d_vlens, codes, bits); if np < 0i64 { return np }; hp = np as usize
      np = hpack_encode_header(hblk, hp, tbuf, toff[19usize], tlen[19usize], tbuf, toff[4usize + s], tlen[4usize + s], 1u8, st_names, st_nlens, st_vals, st_vlens, d_meta, d_names, d_nlens, d_vals, d_vlens, codes, bits); if np < 0i64 { return np }; hp = np as usize

      np = h2_write_frame_hdr(out_wire, p, hp, H2_HEADERS, FLAG_END_HEADERS, sid); if np < 0i64 { return np }; p = np as usize
      if p + hp > out_wire.len { return ERR_CAPACITY as i64 }
      copy_bytes(out_wire, p, hblk, 0usize, hp); p = p + hp
    }

    // 3. Interleaved DATA frames: chunk 1 for streams 1,3,5,7 then WINDOW_UPDATE + PING then chunk 2
    for s in 0usize..4usize {
      let sid: u32 = (s as u32) * 2u32 + 1u32
      let half: usize = env_len[s] / 2usize
      np = h2_write_frame_hdr(out_wire, p, half, H2_DATA, 0u8, sid); if np < 0i64 { return np }; p = np as usize
      if p + half > out_wire.len { return ERR_CAPACITY as i64 }
      copy_bytes(out_wire, p, env, s * 512usize, half); p = p + half
    }
    np = h2_write_frame_hdr(out_wire, p, 4usize, H2_WINDOW_UPDATE, 0u8, 0u32); if np < 0i64 { return np }; p = np as usize
    write_u32_be(out_wire, p, 256u32); p = p + 4usize
    np = h2_write_frame_hdr(out_wire, p, 8usize, H2_PING, 0u8, 0u32); if np < 0i64 { return np }; p = np as usize
    write_u32_be(out_wire, p, 0x70686173u32); write_u32_be(out_wire, p + 4usize, (batch_id as u32) ^ 0x67727063u32); p = p + 8usize

    for s in 0usize..4usize {
      let sid: u32 = (s as u32) * 2u32 + 1u32
      let half: usize = env_len[s] / 2usize
      let rem: usize = env_len[s] - half
      np = h2_write_frame_hdr(out_wire, p, rem, H2_DATA, 0u8, sid); if np < 0i64 { return np }; p = np as usize
      if p + rem > out_wire.len { return ERR_CAPACITY as i64 }
      copy_bytes(out_wire, p, env, s * 512usize + half, rem); p = p + rem
    }

    // 4. Trailing HEADERS with END_STREAM | END_HEADERS carrying grpc-status=0
    for s in 0usize..4usize {
      let sid: u32 = (s as u32) * 2u32 + 1u32
      let mut hp: usize = 0usize
      np = hpack_encode_header(hblk, hp, tbuf, toff[20usize], tlen[20usize], tbuf, toff[21usize], tlen[21usize], 1u8, st_names, st_nlens, st_vals, st_vlens, d_meta, d_names, d_nlens, d_vals, d_vlens, codes, bits); if np < 0i64 { return np }; hp = np as usize
      np = hpack_encode_header(hblk, hp, tbuf, toff[22usize], tlen[22usize], tbuf, toff[23usize], tlen[23usize], 1u8, st_names, st_nlens, st_vals, st_vlens, d_meta, d_names, d_nlens, d_vals, d_vlens, codes, bits); if np < 0i64 { return np }; hp = np as usize

      np = h2_write_frame_hdr(out_wire, p, hp, H2_HEADERS, FLAG_END_STREAM | FLAG_END_HEADERS, sid); if np < 0i64 { return np }; p = np as usize
      if p + hp > out_wire.len { return ERR_CAPACITY as i64 }
      copy_bytes(out_wire, p, hblk, 0usize, hp); p = p + hp
    }
    p as i64
}

fn build_mux_batch_wire(
  batch_id: usize,
  st_names: &[u8], st_nlens: &[u8], st_vals: &[u8], st_vlens: &[u8],
  tbuf: &[u8], toff: &[usize], tlen: &[usize],
  codes: &[u32], bits: &[u8],
  out_wire: &mut [u8]
) -> i64
  requires st_nlens.len() >= 62usize && st_vlens.len() >= 62usize
  requires toff.len() >= 24usize && tlen.len() >= 24usize
  requires codes.len() >= 256usize && bits.len() >= 256usize
{
  region br2 {
    let mut d_meta = alloc<usize>(5usize) in br2
    let mut d_names = alloc<u8>(HPACK_MAX_DYN_ENTRIES * HPACK_ENTRY_STRIDE) in br2
    let mut d_vals = alloc<u8>(HPACK_MAX_DYN_ENTRIES * HPACK_ENTRY_STRIDE) in br2
    let mut d_nlens = alloc<usize>(HPACK_MAX_DYN_ENTRIES) in br2
    let mut d_vlens = alloc<usize>(HPACK_MAX_DYN_ENTRIES) in br2
    let mut env = alloc<u8>(4usize * 512usize) in br2
    let mut env_len = alloc<usize>(4usize) in br2
    let mut mb = alloc<u8>(64usize) in br2
    let mut bb = alloc<u8>(256usize) in br2
    let mut rb = alloc<u8>(32usize) in br2
    let mut mets = alloc<i32>(8usize) in br2
    let mut unkb = alloc<u8>(32usize) in br2
    let mut pb = alloc<u8>(480usize) in br2
    let mut hblk = alloc<u8>(512usize) in br2
    build_mux_batch_wire_with_buf(batch_id, st_names, st_nlens, st_vals, st_vlens, tbuf, toff, tlen, codes, bits, d_meta, d_names, d_vals, d_nlens, d_vlens, env, env_len, mb, bb, rb, mets, unkb, pb, hblk, out_wire)
  }
}

// ============================================================================
// 7. 20-Case Deterministic Selftest
// ============================================================================

fn run_selftest(out_digest: &mut [u64]) -> i32 {
  region sr {
    let mut codes = alloc<u32>(256usize) in sr
    let mut bits = alloc<u8>(256usize) in sr
    let mut fast_sym = alloc<u8>(256usize) in sr
    let mut fast_len = alloc<u8>(256usize) in sr
    let mut first_code = alloc<u32>(31usize) in sr
    let mut base_idx = alloc<u16>(31usize) in sr
    let mut len_cnt = alloc<u16>(31usize) in sr
    let mut sym_order = alloc<u8>(256usize) in sr
    huff_build_tables(codes, bits, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order)
    let mut st_names = alloc<u8>(62usize * HPACK_STATIC_STRIDE) in sr
    let mut st_nlens = alloc<u8>(62usize) in sr
    let mut st_vals = alloc<u8>(62usize * HPACK_STATIC_STRIDE) in sr
    let mut st_vlens = alloc<u8>(62usize) in sr
    hpack_build_static_table(st_names, st_nlens, st_vals, st_vlens)
    let mut tbuf = alloc<u8>(512usize) in sr
    let mut toff = alloc<usize>(24usize) in sr
    let mut tlen = alloc<usize>(24usize) in sr
    build_tpl_strs(tbuf, toff, tlen)

    let mut passed: i32 = 0i32
    let mut h: u64 = FNV_OFFSET
    let mut buf = alloc<u8>(4096usize) in sr
    let mut out = alloc<u8>(4096usize) in sr
    let mut val64 = alloc<u64>(8usize) in sr
    let mut lens = alloc<usize>(8usize) in sr

    // 1. Varint boundary roundtrip (0, 127, 128, 300, u64::MAX)
    let vs = [0u64, 127u64, 128u64, 300u64, 18446744073709551615u64]
    let mut ok1: bool = true
    for i in 0usize..5usize {
      let n1: i64 = pb_write_varint(buf, 0usize, vs[i])
      let n2: i64 = pb_read_varint(buf, 0usize, n1 as usize, val64)
      if n1 <= 0i64 || n2 != n1 || val64[0usize] != vs[i] { ok1 = false }
      h = fnv1a_u64(h, val64[0usize])
    }
    if ok1 { passed = passed + 1i32 }

    // 2. ZigZag sint32 & sint64 exact mapping
    if zigzag_enc32(0i32) == 0u32 && zigzag_enc32(-1i32) == 1u32 && zigzag_enc32(1i32) == 2u32 && zigzag_enc32(-2i32) == 3u32 &&
       zigzag_dec32(zigzag_enc32(-2147483647i32)) == -2147483647i32 &&
       zigzag_dec64(zigzag_enc64(-9000000000000i64)) == -9000000000000i64 {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, zigzag_enc64(-9000000000000i64))

    // 3. Protobuf v3 full message encode + decode + canonical determinism + unknown-field preservation
    let mut mb = alloc<u8>(64usize) in sr; let ml: usize = fill_str_buf(mb, "/phase.Rpc/Ping")
    let mut bb = alloc<u8>(64usize) in sr; let bl: usize = fill_str_buf(bb, "quantum-payload")
    let mut rb = alloc<u8>(32usize) in sr; let rl: usize = fill_str_buf(rb, "us-west-2")
    let mut mets = alloc<i32>(4usize) in sr; mets[0usize] = -5i32; mets[1usize] = 12i32; mets[2usize] = -100i32; mets[3usize] = 999i32
    let mut unkb = alloc<u8>(32usize) in sr
    let ulen: usize = hex_to_bytes("782a9a0103616263", unkb) // field 15 varint 42 + field 19 bytes "abc"
    let plen: i64 = pb_encode_rpc(42u64, -777i64, 0x12345678u32, 0x0102030405060708u64, mb, ml, bb, bl, mets, 4usize, 9001u64, -13i32, rb, rl, unkb, ulen, buf)
    let mut om = alloc<u8>(64usize) in sr; let mut ob = alloc<u8>(128usize) in sr; let mut or_b = alloc<u8>(64usize) in sr
    let mut omet = alloc<i32>(16usize) in sr; let mut ounk = alloc<u8>(64usize) in sr
    let drc: i32 = pb_decode_rpc(buf, 0usize, plen as usize, val64, lens, om, ob, or_b, omet, ounk)
    let plen2: i64 = pb_encode_rpc(val64[0usize], val64[1usize] as i64, val64[2usize] as u32, val64[3usize], om, lens[0usize], ob, lens[1usize], omet, val64[7usize] as usize, val64[4usize], val64[5usize] as i32, or_b, lens[2usize], ounk, lens[3usize], out)
    if drc == GRPC_OK && plen > 0i64 && plen == plen2 && bytes_eq(buf, 0usize, out, 0usize, plen as usize) && lens[3usize] == ulen && bytes_eq(ounk, 0usize, unkb, 0usize, ulen) {
      passed = passed + 1i32
    }
    h = fnv1a_bytes(h, buf, 0usize, plen as usize)

    // 4. Reject truncated varint
    let l4: usize = hex_to_bytes("0880", buf)
    if pb_decode_rpc(buf, 0usize, l4, val64, lens, om, ob, or_b, omet, ounk) == ERR_PROTO_VARINT_TRUNC { passed = passed + 1i32 }

    // 5. Reject overlong varint (>10 bytes / 10th byte > 1)
    let l5: usize = hex_to_bytes("08ffffffffffffffffff02", buf)
    if pb_decode_rpc(buf, 0usize, l5, val64, lens, om, ob, or_b, omet, ounk) == ERR_PROTO_VARINT_OVERLONG { passed = passed + 1i32 }

    // 6. Reject wire-type mismatch (field 1 expects varint 0, given fixed32 5 => tag 0x0d)
    let l6: usize = hex_to_bytes("0d01020304", buf)
    if pb_decode_rpc(buf, 0usize, l6, val64, lens, om, ob, or_b, omet, ounk) == ERR_PROTO_WIRE_TYPE { passed = passed + 1i32 }

    // 7. Reject field number 0
    let l7: usize = hex_to_bytes("0001", buf)
    if pb_decode_rpc(buf, 0usize, l7, val64, lens, om, ob, or_b, omet, ounk) == ERR_PROTO_FIELD_ZERO { passed = passed + 1i32 }

    // 8. Reject truncated length-delimited field
    let l8: usize = hex_to_bytes("2a056162", buf)
    if pb_decode_rpc(buf, 0usize, l8, val64, lens, om, ob, or_b, omet, ounk) == ERR_PROTO_TRUNCATED { passed = passed + 1i32 }

    // 9. RFC 7541 Appendix C.4.1 Huffman exact vector ("www.example.com" -> f1e3c2e5f23a6ba0ab90f4ff)
    let sl9: usize = fill_str_buf(buf, "www.example.com")
    let hl9: i64 = huff_encode(buf, 0usize, sl9, codes, bits, out, 0usize)
    let mut exp9 = alloc<u8>(16usize) in sr
    let el9: usize = hex_to_bytes("f1e3c2e5f23a6ba0ab90f4ff", exp9)
    let dl9: i64 = huff_decode(out, 0usize, hl9 as usize, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, mb, 0usize)
    if hl9 == (el9 as i64) && bytes_eq(out, 0usize, exp9, 0usize, el9) && dl9 == (sl9 as i64) && bytes_eq(mb, 0usize, buf, 0usize, sl9) {
      passed = passed + 1i32
    }
    h = fnv1a_bytes(h, out, 0usize, el9)

    // 10. Reject bad Huffman padding (non-1 padding bits)
    let l10: usize = hex_to_bytes("f1e3c2e5f23a6ba0ab90f4fe", buf)
    if huff_decode(buf, 0usize, l10, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, out, 0usize) == (ERR_HPACK_HUFFMAN as i64) {
      passed = passed + 1i32
    }

    // 11. Reject >7 bits Huffman padding (extra 0xff byte)
    let l11: usize = hex_to_bytes("f1e3c2e5f23a6ba0ab90f4ffff", buf)
    if huff_decode(buf, 0usize, l11, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, out, 0usize) == (ERR_HPACK_HUFFMAN as i64) {
      passed = passed + 1i32
    }

    // 12. HPACK dynamic table roundtrip + eviction + size update
    let mut d_meta = alloc<usize>(5usize) in sr
    d_meta[0usize] = 0usize; d_meta[1usize] = 0usize; d_meta[2usize] = 4096usize; d_meta[3usize] = 4096usize; d_meta[4usize] = 0usize
    let mut d_names = alloc<u8>(HPACK_MAX_DYN_ENTRIES * HPACK_ENTRY_STRIDE) in sr
    let mut d_vals = alloc<u8>(HPACK_MAX_DYN_ENTRIES * HPACK_ENTRY_STRIDE) in sr
    let mut d_nlens = alloc<usize>(HPACK_MAX_DYN_ENTRIES) in sr
    let mut d_vlens = alloc<usize>(HPACK_MAX_DYN_ENTRIES) in sr
    let mut hst = alloc<usize>(2usize) in sr; hst[0usize] = 0usize; hst[1usize] = 0usize
    let mut gst = alloc<i32>(1usize) in sr; gst[0usize] = -1i32
    let mut hdig = alloc<u64>(1usize) in sr; hdig[0usize] = FNV_OFFSET
    // RFC 7541 C.4.1 block: :method GET (82), :scheme http (86), :path / (84), :authority www.example.com (41 8c f1e3c2e5f23a6ba0ab90f4ff)
    let l12: usize = hex_to_bytes("828684418cf1e3c2e5f23a6ba0ab90f4ff", buf)
    let rc12: i32 = hpack_decode_block(buf, 0usize, l12, st_names, st_nlens, st_vals, st_vlens, d_meta, d_names, d_nlens, d_vals, d_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, hst, gst, hdig)
    if rc12 == GRPC_OK && hst[0usize] == 4usize && d_meta[0usize] == 1usize && d_meta[1usize] == 57usize {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, hdig[0usize])

    // 13. Reject bad HPACK index 0 (0x80) and out-of-range index (0xfe 0x7f)
    let l13a: usize = hex_to_bytes("80", buf)
    let l13b: usize = hex_to_bytes("fe7f", out)
    if hpack_decode_block(buf, 0usize, l13a, st_names, st_nlens, st_vals, st_vlens, d_meta, d_names, d_nlens, d_vals, d_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, hst, gst, hdig) == ERR_HPACK_INDEX &&
       hpack_decode_block(out, 0usize, l13b, st_names, st_nlens, st_vals, st_vlens, d_meta, d_names, d_nlens, d_vals, d_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, hst, gst, hdig) == ERR_HPACK_INDEX {
      passed = passed + 1i32
    }

    // 14. Reject HTTP/2 DATA on stream 0
    let l14: usize = hex_to_bytes("000001000000000000aa", buf)
    if h2_process_wire(buf, l14, false, st_names, st_nlens, st_vals, st_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, lens, val64) == ERR_H2_STREAM_ZERO {
      passed = passed + 1i32
    }

    // 15. Reject HTTP/2 SETTINGS on stream != 0
    let l15: usize = hex_to_bytes("000000040100000001", buf)
    if h2_process_wire(buf, l15, false, st_names, st_nlens, st_vals, st_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, lens, val64) == ERR_H2_STREAM_ZERO {
      passed = passed + 1i32
    }

    // 16. Reject HTTP/2 invalid frame length (PING len != 8)
    let l16: usize = hex_to_bytes("00000406000000000001020304", buf)
    if h2_process_wire(buf, l16, false, st_names, st_nlens, st_vals, st_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, lens, val64) == ERR_H2_FRAME_SIZE {
      passed = passed + 1i32
    }

    // 17. Reject HTTP/2 WINDOW_UPDATE with increment 0
    let l17: usize = hex_to_bytes("00000408000000000000000000", buf)
    if h2_process_wire(buf, l17, false, st_names, st_nlens, st_vals, st_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, lens, val64) == ERR_H2_FLOW_CONTROL {
      passed = passed + 1i32
    }

    // 18. Reject HTTP/2 flow-control window underflow (> 65535 bytes on stream 1)
    let mut big_wire = alloc<u8>(90000usize) in sr
    let mut bp: usize = 0usize
    let mut bnp: i64 = h2_write_frame_hdr(big_wire, bp, 1usize, H2_HEADERS, FLAG_END_HEADERS, 1u32); bp = bnp as usize
    big_wire[bp] = 0x83u8; bp = bp + 1usize // :method POST
    // 5 DATA frames of 16384 bytes = 81920 > 65535 -> must fail on 4th/5th frame with ERR_H2_FLOW_CONTROL
    for k in 0usize..5usize {
      bnp = h2_write_frame_hdr(big_wire, bp, 16384usize, H2_DATA, 0u8, 1u32); bp = bnp as usize
      bp = bp + 16384usize
    }
    if h2_process_wire(big_wire, bp, false, st_names, st_nlens, st_vals, st_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, lens, val64) == ERR_H2_FLOW_CONTROL {
      passed = passed + 1i32
    }

    // 19. Reject HTTP/2 DATA on IDLE stream & invalid gRPC compression flag
    let l19a: usize = hex_to_bytes("000001000000000001aa", buf)
    let rc19a: i32 = h2_process_wire(buf, l19a, false, st_names, st_nlens, st_vals, st_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, lens, val64)
    // Open stream 1 with HEADERS then send DATA with gRPC compression flag=2 (invalid)
    let l19b: usize = hex_to_bytes("000001010400000001830000050001000000010200000000", out)
    let rc19b: i32 = h2_process_wire(out, l19b, true, st_names, st_nlens, st_vals, st_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, lens, val64)
    if rc19a == ERR_H2_STREAM_STATE && rc19b == ERR_GRPC_FRAME { passed = passed + 1i32 }

    // 20. Full end-to-end 4-stream multiplexed HTTP/2 + HPACK + gRPC + Protobuf v3 roundtrip
    let wlen20: i64 = build_mux_batch_wire(0usize, st_names, st_nlens, st_vals, st_vlens, tbuf, toff, tlen, codes, bits, buf)
    let rc20: i32 = h2_process_wire(buf, wlen20 as usize, true, st_names, st_nlens, st_vals, st_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, lens, val64)
    if wlen20 > 0i64 && rc20 == GRPC_OK && lens[1usize] == 4usize && lens[6usize] == 4usize {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, val64[0usize])
    h = fnv1a_u64(h, passed as u64)

    out_digest[0usize] = h
    passed
  }
}

// ============================================================================
// 8. Matched-Core Benchmark Shards (1c & 15c `par for`)
// ============================================================================

fn run_bench_shard(
  s_idx: usize, b0: usize, b1: usize,
  st_names: &[u8], st_nlens: &[u8], st_vals: &[u8], st_vlens: &[u8],
  tbuf: &[u8], toff: &[usize], tlen: &[usize],
  codes: &[u32], bits: &[u8],
  fast_sym: &[u8], fast_len: &[u8], first_code: &[u32], base_idx: &[u16], len_cnt: &[u16], sym_order: &[u8]
) -> u64
  requires st_nlens.len() >= 62usize && st_vlens.len() >= 62usize
  requires toff.len() >= 24usize && tlen.len() >= 24usize
  requires codes.len() >= 256usize && bits.len() >= 256usize
  requires fast_sym.len() >= 256usize && fast_len.len() >= 256usize
  requires first_code.len() >= 31usize && base_idx.len() >= 31usize && len_cnt.len() >= 31usize && sym_order.len() >= 256usize
{
  region br {
    let mut wire = alloc<u8>(4096usize) in br
    let mut d_meta = alloc<usize>(5usize) in br
    let mut d_names = alloc<u8>(HPACK_MAX_DYN_ENTRIES * HPACK_ENTRY_STRIDE) in br
    let mut d_vals = alloc<u8>(HPACK_MAX_DYN_ENTRIES * HPACK_ENTRY_STRIDE) in br
    let mut d_nlens = alloc<usize>(HPACK_MAX_DYN_ENTRIES) in br
    let mut d_vlens = alloc<usize>(HPACK_MAX_DYN_ENTRIES) in br
    let mut sbuf = alloc<u8>(MAX_STREAMS * STREAM_BUF_CAP) in br
    let mut sids = alloc<u32>(MAX_STREAMS) in br
    let mut sstate = alloc<u8>(MAX_STREAMS) in br
    let mut swin = alloc<i64>(MAX_STREAMS) in br
    let mut slen = alloc<usize>(MAX_STREAMS) in br
    let mut sstatus = alloc<i32>(MAX_STREAMS) in br
    let mut scnt = alloc<usize>(1usize) in br
    let mut h_stats = alloc<usize>(2usize) in br
    let mut gstat = alloc<i32>(1usize) in br
    let mut hdig = alloc<u64>(1usize) in br
    let mut env = alloc<u8>(4usize * 512usize) in br
    let mut env_len = alloc<usize>(4usize) in br
    let mut mb = alloc<u8>(64usize) in br
    let mut bb = alloc<u8>(256usize) in br
    let mut rb = alloc<u8>(32usize) in br
    let mut mets = alloc<i32>(8usize) in br
    let mut unkb = alloc<u8>(32usize) in br
    let mut pb = alloc<u8>(480usize) in br
    let mut hblk = alloc<u8>(512usize) in br
    let mut h_nb = alloc<u8>(256usize) in br
    let mut h_vb = alloc<u8>(256usize) in br
    let mut h_iv = alloc<usize>(1usize) in br
    let mut h_nl = alloc<usize>(1usize) in br
    let mut h_vl = alloc<usize>(1usize) in br
    let mut h_sv = alloc<u64>(1usize) in br
    let mut out_u64 = alloc<u64>(8usize) in br
    let mut out_lens = alloc<usize>(4usize) in br
    let mut out_m = alloc<u8>(128usize) in br
    let mut out_b = alloc<u8>(512usize) in br
    let mut out_r = alloc<u8>(64usize) in br
    let mut out_met = alloc<i32>(32usize) in br
    let mut out_unk = alloc<u8>(128usize) in br
    let mut reenc = alloc<u8>(1024usize) in br
    let mut summ = alloc<usize>(7usize) in br
    let mut dig = alloc<u64>(1usize) in br
    let mut h: u64 = fnv1a_u64(FNV_OFFSET, s_idx as u64)
    let mut b: usize = b0
    while b < b1 {
      let wlen: i64 = build_mux_batch_wire_with_buf(b, st_names, st_nlens, st_vals, st_vlens, tbuf, toff, tlen, codes, bits, d_meta, d_names, d_vals, d_nlens, d_vlens, env, env_len, mb, bb, rb, mets, unkb, pb, hblk, wire)
      if wlen <= 0i64 { return 0u64 }
      let rc: i32 = h2_process_wire_with_buf(wire, wlen as usize, true, st_names, st_nlens, st_vals, st_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, d_names, d_vals, sbuf, d_meta, d_nlens, d_vlens, sids, sstate, swin, slen, sstatus, scnt, h_stats, gstat, hdig, h_nb, h_vb, h_iv, h_nl, h_vl, h_sv, out_u64, out_lens, out_m, out_b, out_r, out_met, out_unk, reenc, summ, dig)
      if rc != GRPC_OK || summ[6usize] != 4usize { return 0u64 }
      h = fnv1a_u64(h, dig[0usize])
      b = b + 1usize
    }
    h
  }
}

#tile(64)
fn run_bench_par(
  n_batches: usize, n_shards: usize,
  st_names: &[u8], st_nlens: &[u8], st_vals: &[u8], st_vlens: &[u8],
  tbuf: &[u8], toff: &[usize], tlen: &[usize],
  codes: &[u32], bits: &[u8],
  fast_sym: &[u8], fast_len: &[u8], first_code: &[u32], base_idx: &[u16], len_cnt: &[u16], sym_order: &[u8],
  s_dig: &mut [u64]
) -> ()
  requires st_nlens.len() >= 62usize && st_vlens.len() >= 62usize
  requires toff.len() >= 24usize && tlen.len() >= 24usize
  requires codes.len() >= 256usize && bits.len() >= 256usize
  requires fast_sym.len() >= 256usize && fast_len.len() >= 256usize
  requires first_code.len() >= 31usize && base_idx.len() >= 31usize && len_cnt.len() >= 31usize && sym_order.len() >= 256usize
  requires s_dig.len() >= n_shards
{
  let total_slots: usize = if n_shards >= 64usize { n_shards } else { 64usize }
  par for s in 0usize..total_slots {
    if s < n_shards {
      let b0: usize = (s * n_batches) / n_shards
      let b1: usize = ((s + 1usize) * n_batches) / n_shards
      s_dig[s] = run_bench_shard(s, b0, b1, st_names, st_nlens, st_vals, st_vlens, tbuf, toff, tlen, codes, bits, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order)
    }
  }
}

// ============================================================================
// 9. Pure-Phase 1600x900 RGBA8 DEFLATE PNG Renderer (palette)
// ============================================================================

fn crc32_range(buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 0xffffffffu32
  let mut i: usize = start
  while i < end {
    c = c ^ (buf[i] as u32)
    let mut b: usize = 0usize
    while b < 8usize {
      if (c & 1u32) != 0u32 { c = 0xedb88320u32 ^ (c >> 1u32) } else { c = c >> 1u32 }
      b = b + 1usize
    }
    i = i + 1usize
  }
  c ^ 0xffffffffu32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    s1 = (s1 + (buf[i] as u32)) % 65521u32
    s2 = (s2 + s1) % 65521u32
    i = i + 1usize
  }
  (s2 << 16u32) | s1
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], bits: u32, cnt: u32) -> () {
  acc[0usize] = acc[0usize] | ((bits as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + cnt
  while nbits[0usize] >= 8u32 {
    out[pos[0usize]] = (acc[0usize] & 255u64) as u8
    pos[0usize] = pos[0usize] + 1usize
    acc[0usize] = acc[0usize] >> 8u64
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, cnt: u32) -> () {
  let mut rev: u32 = 0u32
  let mut i: u32 = 0u32
  while i < cnt {
    rev = (rev << 1u32) | ((code >> i) & 1u32)
    i = i + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, cnt)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> () {
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> () {
  let mut li: usize = 0usize
  let mut lb: usize = 3usize
  let mut leb: u32 = 0u32
  if mlen == 258usize { li = 28usize; lb = 258usize }
  else if mlen <= 10usize { li = mlen - 3usize; lb = mlen }
  else {
    let mut b: usize = 11usize; let mut eb: u32 = 1u32; let mut idx: usize = 8usize
    while idx < 28usize {
      let step: usize = 1usize << (eb as usize)
      if mlen < b + step { li = idx; lb = b; leb = eb; break }
      b = b + step; idx = idx + 1usize
      if (idx % 4usize) == 0usize { eb = eb + 1u32 }
    }
  }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if leb > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - lb) as u32, leb) }
  bw_put_msb(out, pos, acc, nbits, (dist - 1usize) as u32, 5u32)
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  region _r {
    let row_bytes: usize = w * 4usize
    let row_raw: usize = 1usize + row_bytes
    let raw_len: usize = row_raw * h
    if w * h * 4usize > rgba.len || out.len < raw_len + 65536usize { return -1i64 }
    region pr {
      let mut fbuf = alloc<u8>(raw_len) in pr
      for y in 0usize..h {
        let srow: usize = y * row_bytes
        let drow: usize = y * row_raw
        fbuf[drow] = 0u8
        copy_bytes(fbuf, drow + 1usize, rgba, srow, row_bytes)
      }
      let adler: u32 = png_adler32(fbuf, raw_len)

      out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
      out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
      let mut p: usize = 8usize

      // IHDR
      write_u32_be(out, p, 13u32); p = p + 4usize
      let ihdr_s: usize = p
      out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
      write_u32_be(out, p, w as u32); p = p + 4usize
      write_u32_be(out, p, h as u32); p = p + 4usize
      out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
      write_u32_be(out, p, crc32_range(out, ihdr_s, p)); p = p + 4usize

      // IDAT
      let idat_len_pos: usize = p; p = p + 4usize
      let idat_crc_s: usize = p
      out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
      let zlib_s: usize = p
      out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

      let mut pos = alloc<usize>(1usize) in _r; pos[0usize] = p
      let mut acc = alloc<u64>(1usize) in _r; acc[0usize] = 0u64
      let mut nbits = alloc<u32>(1usize) in _r; nbits[0usize] = 0u32
      bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

      let mut i: usize = 0usize
      while i < raw_len {
        let mut best_len: usize = 0usize
        let mut best_dist: usize = 0usize
        let mut max_m: usize = raw_len - i
        if max_m > 258usize { max_m = 258usize }
        if max_m >= 3usize && i >= 1usize {
          let dists = [1usize, 4usize]
          for di in 0usize..2usize {
            let d: usize = dists[di]
            if i >= d && d <= 32768usize {
              let mut m: usize = 0usize
              while m < max_m && fbuf[i + m] == fbuf[i - d + m] { m = m + 1usize }
              if m >= 3usize && m > best_len { best_len = m; best_dist = d }
            }
          }
        }
        if best_len >= 3usize {
          deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
          i = i + best_len
        } else {
          deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32)
          i = i + 1usize
        }
      }
      deflate_emit_lit(out, pos, acc, nbits, 256u32)
      if nbits[0usize] > 0u32 { bw_put_lsb(out, pos, acc, nbits, 0u32, 8u32 - nbits[0usize]) }
      p = pos[0usize]
      write_u32_be(out, p, adler); p = p + 4usize
      write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
      write_u32_be(out, p, crc32_range(out, idat_crc_s, p)); p = p + 4usize

      let _ = hex_to_bytes("0000000049454e44ae426082", fbuf)
      copy_bytes(out, p, fbuf, 0usize, 12usize); p = p + 12usize
      p as i64
    }
  }
}

fn fill_rect(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, rgb: u32) -> () {
  let r: u8 = ((rgb >> 16u32) & 255u32) as u8
  let g: u8 = ((rgb >> 8u32) & 255u32) as u8
  let b: u8 = (rgb & 255u32) as u8
  for dy in 0usize..rh {
    let y: usize = y0 + dy
    if y >= h { break }
    let row_off: usize = y * w
    for dx in 0usize..rw {
      let x: usize = x0 + dx
      if x >= w { break }
      let off: usize = (row_off + x) * 4usize
      buf[off] = r; buf[off + 1usize] = g; buf[off + 2usize] = b; buf[off + 3usize] = 255u8
    }
  }
}

fn draw_box(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, t: usize, fill: u32, brd: u32) -> () {
  for dy in 0usize..rh {
    let y: usize = y0 + dy
    if y >= h { break }
    let on_y: bool = dy < t || dy + t >= rh
    let row_off: usize = y * w
    for dx in 0usize..rw {
      let x: usize = x0 + dx
      if x >= w { break }
      let rgb: u32 = if on_y || dx < t || dx + t >= rw { brd } else { fill }
      let off: usize = (row_off + x) * 4usize
      buf[off] = ((rgb >> 16u32) & 255u32) as u8
      buf[off + 1usize] = ((rgb >> 8u32) & 255u32) as u8
      buf[off + 2usize] = (rgb & 255u32) as u8
      buf[off + 3usize] = 255u8
    }
  }
}

fn font_row(ch: u8, row: usize) -> u8 {
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  let keys: str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.:/*=+>_ |()%,"
  let mut idx: usize = 45usize
  let mut i: usize = 0usize
  while i < 51usize {
    if str_byte(keys, i) == c { idx = i; break }
    i = i + 1usize
  }
  let tbl: str = "NQQ_QQQ^QQ^QQ^NQPPPQN^QQQQQ^_PP^PP__PP^PPPNQPWQQOQQQ_QQQNDDDDDNGBBBRRLQRTXTRQPPPPPP_Q[UUQQQQYUSQQQNQQQQQN^QQ^PPPNQQQURM^QQ^TRQOPPNAA^_DDDDDDQQQQQQNQQQQQJDQQQUU[QQQJDJQQQQJDDDD_ABDHP_NQSUYQNDLDDDDNNQAFHP_^AANAA^BFJR_BB_P^AAQNNP^QQQN_ABDHHHNQQNQQNNQQOAAN@@@_@@@@@@@@LL@LL@LL@ABBDHHP@UN_NU@@@_@_@@@DD_DD@PHDBDHP@@@@@@_@@@@@@@DDDDDDDBDHHHDBHDBBBDHYYBDHSS@@@@@DH"
  str_byte(tbl, idx * 7usize + row) - 64u8
}

fn draw_text(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, s: str, rgb: u32) -> () {
  let slen: usize = s.len()
  let mut i: usize = 0usize
  while i < slen {
    let gx: usize = x0 + i * 6usize * scale
    let ch: u8 = str_byte(s, i)
    let mut row: usize = 0usize
    while row < 7usize {
      let mask: u8 = font_row(ch, row)
      if mask != 0u8 {
        let mut col: usize = 0usize
        while col < 5usize {
          if ((mask >> (4u8 - (col as u8))) & 1u8) != 0u8 {
            fill_rect(buf, w, h, gx + col * scale, y0 + row * scale, scale, scale, rgb)
          }
          col = col + 1usize
        }
      }
      row = row + 1usize
    }
    i = i + 1usize
  }
}

fn render_grpc_png(out_path: &[u8], out_path_len: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region gr {
    let mut img = alloc<u8>(w * h * 4usize) in gr
    fill_rect(img, w, h, 0usize, 0usize, w, h, 0x070913u32)
    fill_rect(img, w, h, 0usize, 0usize, 533usize, 4usize, 0x2563ebu32)
    fill_rect(img, w, h, 533usize, 0usize, 534usize, 4usize, 0x22d3eeu32)
    fill_rect(img, w, h, 1067usize, 0usize, 533usize, 4usize, 0x7c3aedu32)

    // Header
    fill_rect(img, w, h, 0usize, 4usize, w, 78usize, 0x0b0f20u32)
    fill_rect(img, w, h, 0usize, 82usize, w, 2usize, 0x2563ebu32)
    draw_text(img, w, h, 36usize, 20usize, 3usize, "PHASE GRPC // PROTOBUF V3 + HTTP/2 + HPACK", 0x38bdf8u32)
    draw_text(img, w, h, 36usize, 52usize, 2usize, "PURE SAFE PHASE | ZERO UNSAFE | RFC 9113 MUX | RFC 7541 HUFFMAN | GRPC FRAMING", 0x94a3b8u32)
    draw_box(img, w, h, 1220usize, 22usize, 344usize, 42usize, 2usize, 0x0e2a44u32, 0x22d3eeu32)
    draw_text(img, w, h, 1242usize, 36usize, 2usize, "3-WAY PARITY | 20/20", 0x22d3eeu32)

    // Panel 1 (Top-Left): Interleaved HTTP/2 Stream Multiplexer & Flow-Control Lanes
    draw_box(img, w, h, 36usize, 104usize, 980usize, 376usize, 2usize, 0x0c1022u32, 0x2563ebu32)
    draw_text(img, w, h, 56usize, 122usize, 2usize, "RFC 9113 HTTP/2 INTERLEAVED STREAM LANES + FLOW CONTROL", 0x38bdf8u32)

    // Stream 0 control lane
    draw_box(img, w, h, 56usize, 158usize, 940usize, 44usize, 1usize, 0x101730u32, 0x38bdf8u32)
    draw_text(img, w, h, 68usize, 173usize, 2usize, "S0 CTRL", 0x38bdf8u32)
    fill_rect(img, w, h, 180usize, 165usize, 130usize, 30usize, 0x1e3a8au32)
    draw_text(img, w, h, 192usize, 173usize, 2usize, "SETTINGS", 0xe2e8f0u32)
    fill_rect(img, w, h, 540usize, 165usize, 146usize, 30usize, 0x0e4f68u32)
    draw_text(img, w, h, 552usize, 173usize, 2usize, "WIN +256B", 0x22d3eeu32)
    fill_rect(img, w, h, 704usize, 165usize, 112usize, 30usize, 0x3b1d72u32)
    draw_text(img, w, h, 718usize, 173usize, 2usize, "PING 8B", 0xd8b4feu32)
    draw_text(img, w, h, 834usize, 173usize, 1usize, "CONN WIN 65017", 0x22d3eeu32)

    // 4 Interleaved RPC Stream Lanes (1, 3, 5, 7)
    let snames = ["S1 INVOKE", "S3 STREAM", "S5 VERIFY", "S7 COMMIT"]
    let scols = [0x22d3eeu32, 0x38bdf8u32, 0xa855f7u32, 0x7c3aedu32]
    let d1xs = [326usize, 378usize, 430usize, 482usize]
    let d2xs = [698usize, 738usize, 778usize, 818usize]
    let mut si: usize = 0usize
    while si < 4usize {
      let y: usize = 212usize + si * 54usize
      draw_box(img, w, h, 56usize, y, 940usize, 44usize, 1usize, 0x0f152au32, 0x2563ebu32)
      draw_text(img, w, h, 68usize, y + 15usize, 2usize, snames[si], scols[si])
      // HEADERS block
      fill_rect(img, w, h, 196usize + si * 28usize, y + 7usize, 98usize, 30usize, 0x1e3a8au32)
      draw_text(img, w, h, 204usize + si * 28usize, y + 15usize, 2usize, "HDR", 0x38bdf8u32)
      // Interleaved DATA chunk 1
      fill_rect(img, w, h, d1xs[si], y + 7usize, 44usize, 30usize, scols[si])
      draw_text(img, w, h, d1xs[si] + 6usize, y + 15usize, 2usize, "D1", 0x070913u32)
      // Interleaved DATA chunk 2
      fill_rect(img, w, h, d2xs[si], y + 7usize, 34usize, 30usize, scols[si])
      draw_text(img, w, h, d2xs[si] + 4usize, y + 15usize, 2usize, "D2", 0x070913u32)
      // TRAILERS END_STREAM
      fill_rect(img, w, h, 864usize, y + 7usize, 122usize, 30usize, 0x3b1d72u32)
      draw_text(img, w, h, 874usize, y + 15usize, 2usize, "TRL OK=0", 0xd8b4feu32)
      si = si + 1usize
    }

    // Flow-control window bar footer inside Panel 1
    draw_text(img, w, h, 56usize, 436usize, 2usize, "FLOW WINDOW 65535 -> 64761 -> +256 -> 65017 B", 0x22d3eeu32)
    fill_rect(img, w, h, 630usize, 436usize, 366usize, 18usize, 0x162040u32)
    fill_rect(img, w, h, 630usize, 436usize, 354usize, 18usize, 0x22d3eeu32)

    // Panel 2 (Top-Right): RFC 7541 HPACK Compression Ratio & Fail-Closed Gates
    draw_box(img, w, h, 1040usize, 104usize, 524usize, 376usize, 2usize, 0x0e0e22u32, 0x7c3aedu32)
    draw_text(img, w, h, 1060usize, 122usize, 2usize, "RFC 7541 HPACK RATIO + GATES", 0xa855f7u32)

    let h_labels = [
      "RAW HEADERS (4 STREAMS | 714 B)",
      "HPACK WIRE  (HUFF+DYN  | 240 B)",
      "SAVINGS     (67% SMALLER | 33%)",
      "WIRE TOTAL  (19 FRAMES | 1209 B)"
    ]
    let h_widths = [480usize, 161usize, 319usize, 420usize]
    let h_cols = [0x2563ebu32, 0x22d3eeu32, 0x38bdf8u32, 0xa855f7u32]
    let mut hi: usize = 0usize
    while hi < 4usize {
      let y: usize = 158usize + hi * 46usize
      draw_text(img, w, h, 1060usize, y, 2usize, h_labels[hi], 0xe2e8f0u32)
      fill_rect(img, w, h, 1060usize, y + 19usize, 480usize, 16usize, 0x161230u32)
      fill_rect(img, w, h, 1060usize, y + 19usize, h_widths[hi], 16usize, h_cols[hi])
      hi = hi + 1usize
    }
    // Fail-closed gate badges (2 columns x 3 rows)
    let g_names = ["VARINT OVERLONG", "WIRE MISMATCH", "STREAM 0 RULE", "FLOW UNDERFLOW", "HPACK BAD IDX", "HUFFMAN PAD"]
    let mut gi: usize = 0usize
    while gi < 6usize {
      let gx: usize = if (gi & 1usize) == 0usize { 1060usize } else { 1308usize }
      let gy: usize = 352usize + (gi >> 1usize) * 38usize
      draw_box(img, w, h, gx, gy, 234usize, 30usize, 1usize, 0x1d1338u32, 0x7c3aedu32)
      draw_text(img, w, h, gx + 10usize, gy + 8usize, 2usize, g_names[gi], 0xd8b4feu32)
      gi = gi + 1usize
    }

    // Panel 3 (Bottom-Left): Protobuf v3 TLV & gRPC Envelope Layout Map
    draw_box(img, w, h, 36usize, 500usize, 780usize, 364usize, 2usize, 0x0c1022u32, 0x2563ebu32)
    draw_text(img, w, h, 56usize, 518usize, 2usize, "GRPC ENVELOPE + PROTOBUF V3 CANONICAL TLV MAP", 0x38bdf8u32)

    let tx = [56usize,188usize,326usize,484usize,642usize,56usize,242usize,466usize,646usize]
    let ty = [556usize,556usize,556usize,556usize,556usize,628usize,628usize,628usize,628usize]
    let tw = [122usize,128usize,148usize,148usize,152usize,176usize,214usize,170usize,148usize]
    let tf = [0x0a2e3eu32,0x0a2e3eu32,0x142a5cu32,0x142a5cu32,0x142a5cu32,0x142a5cu32,0x22184eu32,0x142a5cu32,0x22184eu32]
    let tb = [0x22d3eeu32,0x22d3eeu32,0x38bdf8u32,0x38bdf8u32,0x38bdf8u32,0x22d3eeu32,0xa855f7u32,0x38bdf8u32,0xa855f7u32]
    let t1 = ["FLAG 1B","LEN 4B","F1 VARINT","F2 ZIGZAG","F3/4 FIX","F5/6 STR","F7 PACKED","F8 NESTED","F15/19 UNK"]
    let t2 = ["GRPC COMP","BE PAYLOAD","SEQ U64","SINT64","4B + 8B LE","METHOD+BODY","SINT32 ARR","TRACEMETA","PRESERVED"]
    let mut ti: usize = 0usize
    while ti < 9usize {
      draw_box(img, w, h, tx[ti], ty[ti], tw[ti], 58usize, 1usize, tf[ti], tb[ti])
      draw_text(img, w, h, tx[ti] + 10usize, ty[ti] + 12usize, 2usize, t1[ti], tb[ti])
      draw_text(img, w, h, tx[ti] + 10usize, ty[ti] + 36usize, 1usize, t2[ti], 0xe2e8f0u32)
      ti = ti + 1usize
    }
    let notes = [
      "HTTP/2 9B HDR: LEN(24) TYPE(8) FLAGS(8) R+SID(32)",
      "PROTOBUF V3  : ASCENDING TAGS + UNKNOWN PRESERVED",
      "HPACK HUFFMAN: ALL 256 RFC 7541 SYMS + STRICT PAD",
      "FAIL-CLOSED  : RC=1 STDERR / STDOUT=0B ON VIOLATION"
    ]
    let mut ni: usize = 0usize
    while ni < 4usize {
      draw_text(img, w, h, 56usize, 712usize + ni * 34usize, 2usize, notes[ni], if ni < 2usize { 0x94a3b8u32 } else { 0x38bdf8u32 })
      ni = ni + 1usize
    }

    // Panel 4
    draw_box(img, w, h, 840usize, 500usize, 724usize, 364usize, 2usize, 0x0c1022u32, 0x2563ebu32)
    draw_text(img, w, h, 860usize, 518usize, 2usize, "4. CHECK IT YOURSELF", 0x22d3eeu32)
    draw_text(img, w, h, 860usize, 566usize, 2usize, "BUILD THIS FILE, THEN RUN IT WITH SELFTEST", 0x94a3b8u32)
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in gr
    let plen: i64 = encode_png_rgba8(img, w, h, png_out)
    if plen <= 0i64 { return false }
    write_file_all(out_path, out_path_len, png_out, plen as usize)
  }
}

// ============================================================================
// 10. CLI Entry Point
// ============================================================================

fn arg_is(idx: usize, s: str) -> bool {
  region _r {
    let mut b = alloc<u8>(256usize) in _r
    let n: i64 = cli_arg_bytes(idx as u64, b)
    if n < 0i64 { return false }
    str_eq_bytes(s, b, 0usize, n as usize)
  }
}

fn arg_get(idx: usize, out: &mut [u8]) -> usize {
  let n: i64 = cli_arg_bytes(idx as u64, out)
  if n < 0i64 { 0usize } else { n as usize }
}

fn emit_ansi_line(no_color: bool, rgb_seq: str, msg: &[u8], mlen: usize) -> () {
  region lr {
    let mut b = alloc<u8>(mlen + 48usize) in lr
    let mut p: usize = 0usize
    if !no_color { p = append_esc(b, p, rgb_seq) }
    copy_bytes(b, p, msg, 0usize, mlen); p = p + mlen
    if !no_color { p = append_esc(b, p, "[0m") }
    b[p] = 10u8; p = p + 1usize
    emit_out(b, p)
  }
}

fn parse_hex_arg(hex_buf: &[u8], hl: usize, out: &mut [u8]) -> i64 {
  if hl == 0usize || (hl % 2usize) != 0usize { return -1i64 }
  let blen: usize = hl / 2usize
  if blen > out.len { return -1i64 }
  for k in 0usize..blen {
    let hi: i32 = parse_hex_val(hex_buf[k * 2usize])
    let lo: i32 = parse_hex_val(hex_buf[k * 2usize + 1usize])
    if hi < 0i32 || lo < 0i32 { return -1i64 }
    out[k] = ((hi << 4i32) | lo) as u8
  }
  blen as i64
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let n_args: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut no_color: bool = check_no_color_env()
    for i in 1usize..n_args {
      if arg_is(i, "--no-color") { no_color = true }
    }
    if n_args < 2usize || arg_is(1usize, "--help") || arg_is(1usize, "-h") {
      let mut u = alloc<u8>(180usize) in mr
      let up: usize = append_str(u, 0usize, "phase_grpc <selftest|demo|inspect-wire|proto-check|hpack-check|h2-check|render-png|bench> [opts]")
      emit_ansi_line(no_color, "[38;2;56;189;248m", u, up)
      return 0i32
    }

    let mut ob = alloc<u8>(256usize) in mr
    let mut dig = alloc<u64>(1usize) in mr
    let mut v = alloc<u64>(1usize) in mr
    let mut pbuf = alloc<u8>(512usize) in mr

    let mut codes = alloc<u32>(256usize) in mr
    let mut bits = alloc<u8>(256usize) in mr
    let mut fast_sym = alloc<u8>(256usize) in mr
    let mut fast_len = alloc<u8>(256usize) in mr
    let mut first_code = alloc<u32>(31usize) in mr
    let mut base_idx = alloc<u16>(31usize) in mr
    let mut len_cnt = alloc<u16>(31usize) in mr
    let mut sym_order = alloc<u8>(256usize) in mr
    huff_build_tables(codes, bits, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order)
    let mut st_names = alloc<u8>(62usize * HPACK_STATIC_STRIDE) in mr
    let mut st_nlens = alloc<u8>(62usize) in mr
    let mut st_vals = alloc<u8>(62usize * HPACK_STATIC_STRIDE) in mr
    let mut st_vlens = alloc<u8>(62usize) in mr
    hpack_build_static_table(st_names, st_nlens, st_vals, st_vlens)
    let mut tbuf = alloc<u8>(512usize) in mr
    let mut toff = alloc<usize>(24usize) in mr
    let mut tlen = alloc<usize>(24usize) in mr
    build_tpl_strs(tbuf, toff, tlen)

    if arg_is(1usize, "selftest") {
      for i in 2usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_GRPC_FRAME, "unknown flag"); return 2i32 }
      }
      let passed: i32 = run_selftest(dig)
      let mut p: usize = append_str(ob, 0usize, if passed == 20i32 { "selftest PASS (" } else { "selftest FAIL (" })
      p = append_u64_dec(ob, p, passed as u64)
      p = append_str(ob, p, "/20) digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return if passed == 20i32 { 0i32 } else { 1i32 }
    }

    if arg_is(1usize, "demo") {
      let mut dw_i: usize = 0usize
      let mut i: usize = 2usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--dump-wire") && i + 1usize < n_args { dw_i = i + 1usize; i = i + 2usize }
        else { emit_err_msg(ERR_GRPC_FRAME, "unknown flag"); return 2i32 }
      }
      let mut wire = alloc<u8>(4096usize) in mr
      let wlen: i64 = build_mux_batch_wire(0usize, st_names, st_nlens, st_vals, st_vlens, tbuf, toff, tlen, codes, bits, wire)
      if wlen <= 0i64 { emit_err_msg(wlen as i32, "demo build failed"); return 1i32 }
      if dw_i > 0usize {
        let pl: usize = arg_get(dw_i, pbuf)
        if !write_file_all(pbuf, pl, wire, wlen as usize) { emit_err_msg(ERR_IO, "write wire failed"); return 1i32 }
      }
      let mut summ = alloc<usize>(7usize) in mr
      let rc: i32 = h2_process_wire(wire, wlen as usize, true, st_names, st_nlens, st_vals, st_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, summ, dig)
      if rc != GRPC_OK { emit_err_msg(rc, "demo decode failed"); return 1i32 }
      let ratio_pct: u64 = if summ[3usize] > 0usize { ((summ[4usize] as u64) * 100u64) / (summ[3usize] as u64) } else { 100u64 }
      let mut p: usize = append_str(ob, 0usize, "demo PASS streams=")
      p = append_u64_dec(ob, p, summ[1usize] as u64)
      p = append_str(ob, p, " frames=")
      p = append_u64_dec(ob, p, summ[0usize] as u64)
      p = append_str(ob, p, " hpack_raw=")
      p = append_u64_dec(ob, p, summ[3usize] as u64)
      p = append_str(ob, p, " hpack_wire=")
      p = append_u64_dec(ob, p, summ[4usize] as u64)
      p = append_str(ob, p, " ratio=")
      p = append_u64_dec(ob, p, ratio_pct)
      p = append_str(ob, p, "% bytes=")
      p = append_u64_dec(ob, p, wlen as u64)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "inspect-wire") {
      if n_args < 3usize { emit_err_msg(ERR_IO, "missing wire path"); return 2i32 }
      for i in 3usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_GRPC_FRAME, "unknown flag"); return 2i32 }
      }
      let pl: usize = arg_get(2usize, pbuf)
      let mut wbuf = alloc<u8>(65536usize) in mr
      let fsz: i64 = read_file_all(pbuf, pl, wbuf, 65536usize)
      if fsz <= 0i64 { emit_err_msg(ERR_IO, "cannot read wire file"); return 1i32 }
      let mut summ = alloc<usize>(7usize) in mr
      let rc: i32 = h2_process_wire(wbuf, fsz as usize, true, st_names, st_nlens, st_vals, st_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, summ, dig)
      if rc != GRPC_OK { emit_err_msg(rc, "wire inspection failed"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "inspect-wire OK frames=")
      p = append_u64_dec(ob, p, summ[0usize] as u64)
      p = append_str(ob, p, " streams=")
      p = append_u64_dec(ob, p, summ[1usize] as u64)
      p = append_str(ob, p, " grpc_msgs=")
      p = append_u64_dec(ob, p, summ[6usize] as u64)
      p = append_str(ob, p, " win=")
      p = append_u64_dec(ob, p, summ[5usize] as u64)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "proto-check") || arg_is(1usize, "hpack-check") || arg_is(1usize, "h2-check") {
      let mut hx_i: usize = 0usize
      let mut i: usize = 2usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--hex") && i + 1usize < n_args { hx_i = i + 1usize; i = i + 2usize }
        else { emit_err_msg(ERR_GRPC_FRAME, "unknown flag"); return 2i32 }
      }
      if hx_i == 0usize { emit_err_msg(ERR_GRPC_FRAME, "missing --hex"); return 2i32 }
      let mut hbuf = alloc<u8>(8192usize) in mr
      let hl: usize = arg_get(hx_i, hbuf)
      let mut raw = alloc<u8>(4096usize) in mr
      let bl_i: i64 = parse_hex_arg(hbuf, hl, raw)
      if bl_i <= 0i64 { emit_err_msg(ERR_PROTO_TRUNCATED, "invalid hex"); return 1i32 }
      let blen: usize = bl_i as usize

      if arg_is(1usize, "proto-check") {
        let mut o64 = alloc<u64>(8usize) in mr; let mut ol = alloc<usize>(4usize) in mr
        let mut om = alloc<u8>(128usize) in mr; let mut ob2 = alloc<u8>(512usize) in mr
        let mut or2 = alloc<u8>(64usize) in mr; let mut omet = alloc<i32>(32usize) in mr
        let mut ounk = alloc<u8>(256usize) in mr
        let rc: i32 = pb_decode_rpc(raw, 0usize, blen, o64, ol, om, ob2, or2, omet, ounk)
        if rc != GRPC_OK { emit_err_msg(rc, "protobuf check failed"); return 1i32 }
        let mut p: usize = append_str(ob, 0usize, "proto-check OK bytes=")
        p = append_u64_dec(ob, p, blen as u64)
        p = append_str(ob, p, " unk_bytes=")
        p = append_u64_dec(ob, p, ol[3usize] as u64)
        emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
        return 0i32
      } else if arg_is(1usize, "hpack-check") {
        let mut dm = alloc<usize>(5usize) in mr
        dm[0usize] = 0usize; dm[1usize] = 0usize; dm[2usize] = HPACK_DEFAULT_TABLE_SIZE; dm[3usize] = HPACK_DEFAULT_TABLE_SIZE; dm[4usize] = 0usize
        let mut dn = alloc<u8>(HPACK_MAX_DYN_ENTRIES * HPACK_ENTRY_STRIDE) in mr
        let mut dv = alloc<u8>(HPACK_MAX_DYN_ENTRIES * HPACK_ENTRY_STRIDE) in mr
        let mut dnl = alloc<usize>(HPACK_MAX_DYN_ENTRIES) in mr
        let mut dvl = alloc<usize>(HPACK_MAX_DYN_ENTRIES) in mr
        let mut hst = alloc<usize>(2usize) in mr; hst[0usize] = 0usize; hst[1usize] = 0usize
        let mut gst = alloc<i32>(1usize) in mr; gst[0usize] = -1i32
        dig[0usize] = FNV_OFFSET
        let rc: i32 = hpack_decode_block(raw, 0usize, blen, st_names, st_nlens, st_vals, st_vlens, dm, dn, dnl, dv, dvl, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, hst, gst, dig)
        if rc != GRPC_OK { emit_err_msg(rc, "hpack check failed"); return 1i32 }
        let mut p: usize = append_str(ob, 0usize, "hpack-check OK headers=")
        p = append_u64_dec(ob, p, hst[0usize] as u64)
        p = append_str(ob, p, " dyn_entries=")
        p = append_u64_dec(ob, p, dm[0usize] as u64)
        emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
        return 0i32
      } else {
        let mut summ = alloc<usize>(7usize) in mr
        let rc: i32 = h2_process_wire(raw, blen, false, st_names, st_nlens, st_vals, st_vlens, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, summ, dig)
        if rc != GRPC_OK { emit_err_msg(rc, "h2 check failed"); return 1i32 }
        let mut p: usize = append_str(ob, 0usize, "h2-check OK frames=")
        p = append_u64_dec(ob, p, summ[0usize] as u64)
        p = append_str(ob, p, " win=")
        p = append_u64_dec(ob, p, summ[5usize] as u64)
        emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
        return 0i32
      }
    }

    if arg_is(1usize, "render-png") {
      if n_args < 3usize { emit_err_msg(ERR_IO, "missing PNG path"); return 2i32 }
      for i in 3usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_GRPC_FRAME, "unknown flag"); return 2i32 }
      }
      let pl: usize = arg_get(2usize, pbuf)
      if !render_grpc_png(pbuf, pl) { emit_err_msg(ERR_IO, "PNG write failed"); return 1i32 }
      let p: usize = append_str(ob, 0usize, "render-png OK 1600x900 RGBA8 DEFLATE")
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "bench") {
      let mut n_batches: usize = 12000usize
      let mut jobs: usize = 1usize
      let mut i: usize = 2usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--batches") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_GRPC_FRAME, "bad --batches"); return 2i32 }
          n_batches = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_GRPC_FRAME, "bad --jobs"); return 2i32 }
          jobs = v[0usize] as usize; i = i + 2usize
        } else { emit_err_msg(ERR_GRPC_FRAME, "unknown flag"); return 2i32 }
      }
      let n_shards: usize = 60usize
      let mut s_dig = alloc<u64>(n_shards) in mr
      let t0: u64 = now_ns()
      if jobs <= 1usize {
        for s in 0usize..n_shards {
          let b0: usize = (s * n_batches) / n_shards
          let b1: usize = ((s + 1usize) * n_batches) / n_shards
          s_dig[s] = run_bench_shard(s, b0, b1, st_names, st_nlens, st_vals, st_vlens, tbuf, toff, tlen, codes, bits, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order)
        }
      } else {
        run_bench_par(n_batches, n_shards, st_names, st_nlens, st_vals, st_vlens, tbuf, toff, tlen, codes, bits, fast_sym, fast_len, first_code, base_idx, len_cnt, sym_order, s_dig)
      }
      let t1: u64 = now_ns()
      let mut d: u64 = FNV_OFFSET
      for s in 0usize..n_shards { d = fnv1a_u64(d, s_dig[s]) }
      let el_ns: u64 = t1 - t0
      let mut p: usize = append_str(ob, 0usize, "bench batches=")
      p = append_u64_dec(ob, p, n_batches as u64)
      p = append_str(ob, p, " jobs=")
      p = append_u64_dec(ob, p, jobs as u64)
      p = append_str(ob, p, " inner_ms=")
      p = append_u64_dec(ob, p, el_ns / 1000000u64)
      p = append_str(ob, p, ".")
      let frac: u64 = (el_ns % 1000000u64) / 10000u64
      if frac < 10u64 { p = append_str(ob, p, "0") }
      p = append_u64_dec(ob, p, frac)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, d)
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    emit_err_msg(ERR_GRPC_FRAME, "unknown command")
    2i32
  }
}
