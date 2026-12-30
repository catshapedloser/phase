// phase_pcap.ph - Pure-Phase Zero-Unsafe PCAP v2.4 (LE/BE, usec/nsec) & PCAPNG
// (SHB/IDB/EPB/SPB) Network Packet Capture Parser, L2-L7 Dissector (Ethernet II,
// 802.1Q VLAN, IPv4, IPv6 + Ext Headers, TCP, UDP, ICMP/ICMPv6, Loop-Safe DNS
// Compression, TLS ClientHello SNI), Flow Table, and SYN-Flood / Port-Scan
// Anomaly Detector.
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.
//
// Still leans on:
//   - phasec compiler + clang native ARM64 linker + minimal phase_rt runtime
//   - macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close, getenv, strlen)

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_end, read_fd_range, write_fd_range, close_fd};

// Container Format IDs
const FMT_PCAP_LE_US: u32 = 1u32
const FMT_PCAP_BE_US: u32 = 2u32
const FMT_PCAP_LE_NS: u32 = 3u32
const FMT_PCAP_BE_NS: u32 = 4u32
const FMT_PCAPNG: u32 = 5u32

// Link-layer types
const LINK_ETHERNET: u32 = 1u32
const LINK_RAW: u32 = 101u32

// Strict Fail-Closed Bounds & Table Capacities
const MAX_FILE_BYTES: usize = 536870912usize   // 512 MiB
const MAX_SNAPLEN: u32 = 262144u32             // 256 KiB
const MAX_PKTS: usize = 4000000usize           // 4M packets
const MAX_IFACES: usize = 64usize

// Per-shard and global hash table capacities (power of 2)
const SHARD_FLOW_CAP_1C: usize = 262144usize
const SHARD_FLOW_CAP_MC: usize = 65536usize
const GLOBAL_FLOW_CAP: usize = 262144usize
const GLOBAL_FLOW_MASK: usize = 262143usize

const SHARD_SRC_CAP: usize = 8192usize
const SHARD_SRC_MASK: usize = 8191usize
const GLOBAL_SRC_CAP: usize = 32768usize
const GLOBAL_SRC_MASK: usize = 32767usize

// Parser Error Codes (non-zero -> fail-closed rc=3 on stderr)
const PARSE_OK: i32 = 0i32
const ERR_TRUNC_HDR: i32 = -1i32
const ERR_BAD_MAGIC: i32 = -2i32
const ERR_BAD_VERSION: i32 = -3i32
const ERR_BAD_SNAPLEN: i32 = -4i32
const ERR_BAD_LINKTYPE: i32 = -5i32
const ERR_TRUNC_REC_HDR: i32 = -6i32
const ERR_BAD_TS_SUBSEC: i32 = -7i32
const ERR_BAD_CAPLEN: i32 = -8i32
const ERR_TRUNC_PKT: i32 = -9i32
const ERR_BAD_BLOCK_LEN: i32 = -10i32
const ERR_BLOCK_TRAILER: i32 = -11i32
const ERR_BAD_ENDIAN: i32 = -12i32
const ERR_BAD_IFACE: i32 = -13i32
const ERR_BAD_BLOCK_TYPE: i32 = -14i32
const ERR_BAD_OPT: i32 = -15i32
const ERR_CAP_EXCEEDED: i32 = -16i32

// ============================================================================
// 1. Low-Level I/O, ANSI Color (--no-color / NO_COLOR), Endian & Hash Helpers
// ============================================================================

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  if val == 0u64 {
    if off < buf.len() { buf[off] = 48u8 }
    return 1usize
  }
  let mut tmp_v: u64 = val
  let mut n: usize = 0usize
  while tmp_v > 0u64 {
    n = n + 1usize
    tmp_v = tmp_v / 10u64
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

fn stderr_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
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

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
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

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn cstr_len(path_z: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < path_z.len() && path_z[i] != 0u8 { i = i + 1usize }
  i
}

fn get_file_size(path_z: &[u8]) -> i64
  requires path_z.len() >= 1usize
{
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _c: i32 = close_fd(fd)
  sz
}

fn read_file_exact(path_z: &[u8], out: &mut [u8], need: usize) -> i64
  requires path_z.len() >= 1usize
  requires need <= out.len()
{
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut got: usize = 0usize
  while got < need {
    let n: i64 = read_fd_range(fd, &mut out[got..need], need - got)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if got != need { return -2i64 }
  got as i64
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i64
  requires path_z.len() >= 1usize
  requires len <= data.len()
{
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { return -1i64 }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return -1i64 }
  let mut sent: usize = 0usize
  while sent < len {
    let n: i64 = write_fd_range(fd, &data[sent..len], len - sent)
    if n <= 0i64 { let _c: i32 = close_fd(fd); return -2i64 }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  sent as i64
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() || len > buf.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_u64_ascii(buf: &[u8], off: usize, len: usize) -> i64 {
  if len == 0usize || off + len > buf.len() { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if v > 1844674407370955161u64 { return -1i64 }
    v = v * 10u64 + d
  }
  v as i64
}

fn ascii_lower(c: u8) -> u8 {
  if c >= 65u8 && c <= 90u8 { return c + 32u8 }
  c
}

// Endian readers/writers
fn rd_u16_be(b: &[u8], off: usize) -> u16
  requires off + 2usize <= b.len()
{
  (((b[off] as u16) << 8u16) | (b[off + 1usize] as u16))
}

fn rd_u16_le(b: &[u8], off: usize) -> u16
  requires off + 2usize <= b.len()
{
  ((b[off] as u16) | ((b[off + 1usize] as u16) << 8u16))
}

fn rd_u16_end(b: &[u8], off: usize, is_be: bool) -> u16
  requires off + 2usize <= b.len()
{
  if is_be { rd_u16_be(b, off) } else { rd_u16_le(b, off) }
}

fn rd_u32_be(b: &[u8], off: usize) -> u32
  requires off + 4usize <= b.len()
{
  load_be32(b, off)
}

fn rd_u32_le(b: &[u8], off: usize) -> u32
  requires off + 4usize <= b.len()
{
  load_le32(b, off)
}

fn rd_u32_end(b: &[u8], off: usize, is_be: bool) -> u32
  requires off + 4usize <= b.len()
{
  if is_be { load_be32(b, off) } else { load_le32(b, off) }
}

fn rd_u64_be(b: &[u8], off: usize) -> u64
  requires off + 8usize <= b.len()
{
  (((load_be32(b, off) as u64) << 32u64) | (load_be32(b, off + 4usize) as u64))
}

fn wr_u16_be(b: &mut [u8], off: usize, v: u16) -> () {
  let o1: usize = off + 1usize
  if off < b.len() && o1 < b.len() {
    b[off] = ((v >> 8u16) & 255u16) as u8
    b[o1] = (v & 255u16) as u8
  }
}

fn wr_u16_le(b: &mut [u8], off: usize, v: u16) -> () {
  let o1: usize = off + 1usize
  if off < b.len() && o1 < b.len() {
    b[off] = (v & 255u16) as u8
    b[o1] = ((v >> 8u16) & 255u16) as u8
  }
}

fn wr_u16_end(b: &mut [u8], off: usize, v: u16, is_be: bool) -> () {
  if is_be { wr_u16_be(b, off, v) } else { wr_u16_le(b, off, v) }
}

fn wr_u32_be(b: &mut [u8], off: usize, v: u32) -> () {
  let o1: usize = off + 1usize
  let o2: usize = off + 2usize
  let o3: usize = off + 3usize
  if off < b.len() && o1 < b.len() && o2 < b.len() && o3 < b.len() {
    b[off] = ((v >> 24u32) & 255u32) as u8
    b[o1] = ((v >> 16u32) & 255u32) as u8
    b[o2] = ((v >> 8u32) & 255u32) as u8
    b[o3] = (v & 255u32) as u8
  }
}

fn wr_u32_le(b: &mut [u8], off: usize, v: u32) -> () {
  let o1: usize = off + 1usize
  let o2: usize = off + 2usize
  let o3: usize = off + 3usize
  if off < b.len() && o1 < b.len() && o2 < b.len() && o3 < b.len() {
    b[off] = (v & 255u32) as u8
    b[o1] = ((v >> 8u32) & 255u32) as u8
    b[o2] = ((v >> 16u32) & 255u32) as u8
    b[o3] = ((v >> 24u32) & 255u32) as u8
  }
}

fn wr_u32_end(b: &mut [u8], off: usize, v: u32, is_be: bool) -> () {
  if is_be { wr_u32_be(b, off, v) } else { wr_u32_le(b, off, v) }
}

fn wr_u64_end(b: &mut [u8], off: usize, v: u64, is_be: bool) -> () {
  if is_be {
    wr_u32_be(b, off, (v >> 32u64) as u32)
    wr_u32_be(b, off + 4usize, (v & 4294967295u64) as u32)
  } else {
    wr_u32_le(b, off, (v & 4294967295u64) as u32)
    wr_u32_le(b, off + 4usize, (v >> 32u64) as u32)
  }
}

// Deterministic Hash & Bitcount Primitives (identical across Phase/C++20/Python)
fn splitmix64(x: u64) -> u64 {
  let mut z: u64 = wrapping_add(x, 11400714819323198485u64)
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn fnv1a_init() -> u64 { 14695981039346656037u64 }

fn fnv1a_byte(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), 1099511628211u64)
}

fn fnv1a_u16(h: u64, v: u16) -> u64 {
  let h1: u64 = fnv1a_byte(h, ((v >> 8u16) & 255u16) as u8)
  fnv1a_byte(h1, (v & 255u16) as u8)
}

fn fnv1a_u32(h: u64, v: u32) -> u64 {
  let h1: u64 = fnv1a_byte(h, ((v >> 24u32) & 255u32) as u8)
  let h2: u64 = fnv1a_byte(h1, ((v >> 16u32) & 255u32) as u8)
  let h3: u64 = fnv1a_byte(h2, ((v >> 8u32) & 255u32) as u8)
  fnv1a_byte(h3, (v & 255u32) as u8)
}

fn fnv1a_u64(h: u64, v: u64) -> u64 {
  let h1: u64 = fnv1a_u32(h, (v >> 32u64) as u32)
  fnv1a_u32(h1, (v & 4294967295u64) as u32)
}

// Precomputed FNV-1a zero-byte multipliers: P^k mod 2^64 (exact mathematical equivalence)
const FNV_P4: u64 = 11527715348014283921u64
const FNV_P8: u64 = 2232315406967589409u64
const FNV_P10: u64 = 1775861927039214153u64
const FNV_P12: u64 = 17673114087473428657u64
// Precomputed FNV-1a prefixes for common non-VLAN packets
const FNV_V4_TCP_NO_VLAN: u64 = 16198434423265035751u64
const FNV_V4_UDP_NO_VLAN: u64 = 4830709690277633814u64
const FNV_V4_ICMP_NO_VLAN: u64 = 5665599114720395206u64
const FNV_V6_TCP_NO_VLAN: u64 = 4695284563500503765u64
const FNV_V6_UDP_NO_VLAN: u64 = 8786227579468820856u64
const FNV_V6_ICMP6_NO_VLAN: u64 = 4138856908116386497u64

fn combine_digest(sum: u64, xor_v: u64) -> u64 {
  splitmix64(sum ^ (wrapping_mul(xor_v, 13787848793156543929u64)))
}

fn err_str(code: i32) -> str {
  if code == ERR_TRUNC_HDR { return "truncated global/section header" }
  if code == ERR_BAD_MAGIC { return "invalid capture magic number" }
  if code == ERR_BAD_VERSION { return "unsupported format version" }
  if code == ERR_BAD_SNAPLEN { return "invalid or bogus snaplen" }
  if code == ERR_BAD_LINKTYPE { return "unsupported link-layer type" }
  if code == ERR_TRUNC_REC_HDR { return "truncated packet record header" }
  if code == ERR_BAD_TS_SUBSEC { return "timestamp subsecond out of range" }
  if code == ERR_BAD_CAPLEN { return "bogus caplen (zero, >origlen, or >snaplen)" }
  if code == ERR_TRUNC_PKT { return "truncated packet payload" }
  if code == ERR_BAD_BLOCK_LEN { return "invalid or unaligned PCAPNG block length" }
  if code == ERR_BLOCK_TRAILER { return "mismatched PCAPNG trailing block length" }
  if code == ERR_BAD_ENDIAN { return "invalid PCAPNG byte-order magic" }
  if code == ERR_BAD_IFACE { return "unknown or missing PCAPNG interface ID" }
  if code == ERR_BAD_BLOCK_TYPE { return "unsupported or invalid PCAPNG block type" }
  if code == ERR_BAD_OPT { return "malformed PCAPNG option TLV" }
  if code == ERR_CAP_EXCEEDED { return "capture packet or table capacity exceeded" }
  "unknown parse error"
}

fn fmt_str(fmt: u32) -> str {
  if fmt == FMT_PCAP_LE_US { return "pcap-v2.4-le-usec" }
  if fmt == FMT_PCAP_BE_US { return "pcap-v2.4-be-usec" }
  if fmt == FMT_PCAP_LE_NS { return "pcap-v2.4-le-nsec" }
  if fmt == FMT_PCAP_BE_NS { return "pcap-v2.4-be-nsec" }
  if fmt == FMT_PCAPNG { return "pcapng-v1.0" }
  "unknown"
}

// ============================================================================
// 2. Strict Fail-Closed PCAP v2.4 & PCAPNG Container Parser (Stage 1)
// ============================================================================
// Populates packet index arrays: pkt_off[i], pkt_cap[i], pkt_orig[i], pkt_link[i].
// out_meta[0] = pkt_count, out_meta[1] = format_id, out_meta[2] = total_orig_bytes.
// Returns PARSE_OK (0) or negative ERR_* code (fail-closed, zero silent drops).

fn parse_pcap_container(
  data: &[u8],
  dlen: usize,
  pkt_off: &mut [u32],
  pkt_cap: &mut [u32],
  pkt_orig: &mut [u32],
  pkt_link: &mut [u8],
  max_pkts: usize,
  out_meta: &mut [u64]
) -> i32
  requires pkt_off.len() >= max_pkts
  requires pkt_cap.len() >= max_pkts
  requires pkt_orig.len() >= max_pkts
  requires pkt_link.len() >= max_pkts
  requires out_meta.len() >= 3usize
{
  if dlen > data.len() { return ERR_TRUNC_HDR }
  if dlen < 4usize { return ERR_TRUNC_HDR }
  let m0: u8 = data[0usize]
  let m1: u8 = data[1usize]
  let m2: u8 = data[2usize]
  let m3: u8 = data[3usize]

  // Check PCAPNG Section Header Block magic: 0x0A0D0D0A
  if m0 == 10u8 && m1 == 13u8 && m2 == 13u8 && m3 == 10u8 {
    return parse_pcapng_container(data, dlen, pkt_off, pkt_cap, pkt_orig, pkt_link, max_pkts, out_meta)
  }

  // Otherwise must be PCAP v2.4 (24-byte global header)
  if dlen < 24usize { return ERR_TRUNC_HDR }

  let mut is_be: bool = false
  let mut is_ns: bool = false
  let mut fmt: u32 = 0u32

  if m0 == 212u8 && m1 == 195u8 && m2 == 178u8 && m3 == 161u8 {
    // d4 c3 b2 a1 -> LE microsecond
    is_be = false; is_ns = false; fmt = FMT_PCAP_LE_US
  } else if m0 == 161u8 && m1 == 178u8 && m2 == 195u8 && m3 == 212u8 {
    // a1 b2 c3 d4 -> BE microsecond
    is_be = true; is_ns = false; fmt = FMT_PCAP_BE_US
  } else if m0 == 77u8 && m1 == 60u8 && m2 == 178u8 && m3 == 161u8 {
    // 4d 3c b2 a1 -> LE nanosecond
    is_be = false; is_ns = true; fmt = FMT_PCAP_LE_NS
  } else if m0 == 161u8 && m1 == 178u8 && m2 == 60u8 && m3 == 77u8 {
    // a1 b2 3c 4d -> BE nanosecond
    is_be = true; is_ns = true; fmt = FMT_PCAP_BE_NS
  } else {
    return ERR_BAD_MAGIC
  }

  let v_maj: u16 = rd_u16_end(data, 4usize, is_be)
  let v_min: u16 = rd_u16_end(data, 6usize, is_be)
  if v_maj != 2u16 || v_min != 4u16 { return ERR_BAD_VERSION }

  let snaplen: u32 = rd_u32_end(data, 16usize, is_be)
  if snaplen == 0u32 || snaplen > MAX_SNAPLEN { return ERR_BAD_SNAPLEN }

  let linktype: u32 = rd_u32_end(data, 20usize, is_be)
  if linktype != LINK_ETHERNET && linktype != LINK_RAW { return ERR_BAD_LINKTYPE }
  let link_b: u8 = linktype as u8

  let max_subsec: u32 = if is_ns { 1000000000u32 } else { 1000000u32 }
  let mut pos: usize = 24usize
  let mut cnt: usize = 0usize
  let mut tot_orig: u64 = 0u64

  if !is_be {
    while pos < dlen {
      if dlen - pos < 16usize { return ERR_TRUNC_REC_HDR }
      let ts_sub: u32 = load_le32(data, pos + 4usize)
      let cap_len: u32 = load_le32(data, pos + 8usize)
      let orig_len: u32 = load_le32(data, pos + 12usize)

      if ts_sub >= max_subsec { return ERR_BAD_TS_SUBSEC }
      if cap_len == 0u32 || orig_len == 0u32 || cap_len > orig_len || cap_len > snaplen {
        return ERR_BAD_CAPLEN
      }
      let pay_off: usize = pos + 16usize
      let cap_u: usize = cap_len as usize
      if cap_u > dlen - pay_off { return ERR_TRUNC_PKT }
      if cnt >= max_pkts { return ERR_CAP_EXCEEDED }

      pkt_off[cnt] = pay_off as u32
      pkt_cap[cnt] = cap_len
      pkt_orig[cnt] = orig_len
      pkt_link[cnt] = link_b
      cnt = cnt + 1usize
      tot_orig = tot_orig + (orig_len as u64)
      pos = pay_off + cap_u
    }
  } else {
    while pos < dlen {
      if dlen - pos < 16usize { return ERR_TRUNC_REC_HDR }
      if pos + 12usize + 4usize > data.len() { return ERR_TRUNC_REC_HDR }
      let ts_sub: u32 = if pos + 4usize + 4usize <= data.len() { rd_u32_be(data, pos + 4usize) } else { return ERR_TRUNC_REC_HDR }
      let cap_len: u32 = if pos + 8usize + 4usize <= data.len() { rd_u32_be(data, pos + 8usize) } else { return ERR_TRUNC_REC_HDR }
      let orig_len: u32 = rd_u32_be(data, pos + 12usize)

      if ts_sub >= max_subsec { return ERR_BAD_TS_SUBSEC }
      if cap_len == 0u32 || orig_len == 0u32 || cap_len > orig_len || cap_len > snaplen {
        return ERR_BAD_CAPLEN
      }
      let pay_off: usize = pos + 16usize
      let cap_u: usize = cap_len as usize
      if cap_u > dlen - pay_off { return ERR_TRUNC_PKT }
      if cnt >= max_pkts { return ERR_CAP_EXCEEDED }

      pkt_off[cnt] = pay_off as u32
      pkt_cap[cnt] = cap_len
      pkt_orig[cnt] = orig_len
      pkt_link[cnt] = link_b
      cnt = cnt + 1usize
      tot_orig = tot_orig + (orig_len as u64)
      pos = pay_off + cap_u
    }
  }

  out_meta[0usize] = cnt as u64
  out_meta[1usize] = fmt as u64
  out_meta[2usize] = tot_orig
  PARSE_OK
}

fn validate_pcapng_opts(data: &[u8], start: usize, end: usize, is_be: bool) -> i32
  requires end <= data.len()
{
  let mut p: usize = start
  while p < end {
    if end - p < 4usize { return ERR_BAD_OPT }
    if p + 2usize > data.len() { return ERR_BAD_OPT }
    if p + 2usize + 2usize > data.len() { return ERR_BAD_OPT }
    let code: u16 = rd_u16_end(data, p, is_be)
    let olen: u16 = rd_u16_end(data, p + 2usize, is_be)
    p = p + 4usize
    if code == 0u16 {
      if olen != 0u16 { return ERR_BAD_OPT }
      return PARSE_OK
    }
    let pad_len: usize = ((olen as usize) + 3usize) & 4294967292usize
    if pad_len > end - p { return ERR_BAD_OPT }
    p = p + pad_len
  }
  PARSE_OK
}

fn parse_pcapng_container(
  data: &[u8],
  dlen: usize,
  pkt_off: &mut [u32],
  pkt_cap: &mut [u32],
  pkt_orig: &mut [u32],
  pkt_link: &mut [u8],
  max_pkts: usize,
  out_meta: &mut [u64]
) -> i32
  requires pkt_off.len() >= max_pkts
  requires pkt_cap.len() >= max_pkts
  requires pkt_orig.len() >= max_pkts
  requires pkt_link.len() >= max_pkts
  requires out_meta.len() >= 3usize
{
  if dlen > data.len() { return ERR_TRUNC_HDR }
  region pr {
    let mut iface_link = alloc<u8>(MAX_IFACES) in pr
    let mut iface_snap = alloc<u32>(MAX_IFACES) in pr
    let mut n_ifaces: usize = 0usize
    let mut has_shb: bool = false
    let mut is_be: bool = false

    let mut pos: usize = 0usize
    let mut cnt: usize = 0usize
    let mut tot_orig: u64 = 0u64

    while pos < dlen {
      if dlen - pos < 12usize { return ERR_TRUNC_HDR }

      // Peek SHB magic (palindromic 0x0A0D0D0A)
      let is_shb: bool =
        data[pos] == 10u8 && data[pos + 1usize] == 13u8 &&
        data[pos + 2usize] == 13u8 && data[pos + 3usize] == 10u8

      if is_shb {
        if dlen - pos < 28usize { return ERR_TRUNC_HDR }
        let b0: u8 = data[pos + 8usize]
        let b1: u8 = data[pos + 9usize]
        let b2: u8 = data[pos + 10usize]
        let b3: u8 = data[pos + 11usize]
        if b0 == 77u8 && b1 == 60u8 && b2 == 43u8 && b3 == 26u8 {
          is_be = false
        } else if b0 == 26u8 && b1 == 43u8 && b2 == 60u8 && b3 == 77u8 {
          is_be = true
        } else {
          return ERR_BAD_ENDIAN
        }
        if pos + 4usize + 4usize > data.len() { return ERR_TRUNC_HDR }
        let blen: u32 = rd_u32_end(data, pos + 4usize, is_be)
        if blen < 28u32 || (blen & 3u32) != 0u32 { return ERR_BAD_BLOCK_LEN }
        let blen_u: usize = blen as usize
        if blen_u > dlen - pos { return ERR_BAD_BLOCK_LEN }
        if pos + blen_u - 4usize + 4usize > data.len() { return ERR_BAD_BLOCK_LEN }
        let trail: u32 = rd_u32_end(data, pos + blen_u - 4usize, is_be)
        if trail != blen { return ERR_BLOCK_TRAILER }

        if pos + 12usize + 2usize > data.len() { return ERR_TRUNC_HDR }
        if pos + 14usize + 2usize > data.len() { return ERR_TRUNC_HDR }
        let v_maj: u16 = rd_u16_end(data, pos + 12usize, is_be)
        let v_min: u16 = rd_u16_end(data, pos + 14usize, is_be)
        if v_maj != 1u16 || v_min != 0u16 { return ERR_BAD_VERSION }

        if blen_u > 28usize {
          if pos + blen_u - 4usize > data.len() { return ERR_BAD_BLOCK_LEN }
          let or: i32 = validate_pcapng_opts(data, pos + 24usize, pos + blen_u - 4usize, is_be)
          if or != PARSE_OK { return or }
        }
        has_shb = true
        n_ifaces = 0usize
        pos = pos + blen_u
        continue
      }

      if !has_shb { return ERR_BAD_MAGIC }

      if pos + 4usize > data.len() { return ERR_TRUNC_HDR }
      if pos + 4usize + 4usize > data.len() { return ERR_TRUNC_HDR }
      let btype: u32 = rd_u32_end(data, pos, is_be)
      let blen: u32 = rd_u32_end(data, pos + 4usize, is_be)
      if blen < 12u32 || (blen & 3u32) != 0u32 { return ERR_BAD_BLOCK_LEN }
      let blen_u: usize = blen as usize
      if blen_u > dlen - pos { return ERR_BAD_BLOCK_LEN }
      if pos + blen_u - 4usize + 4usize > data.len() { return ERR_BAD_BLOCK_LEN }
      let trail: u32 = rd_u32_end(data, pos + blen_u - 4usize, is_be)
      if trail != blen { return ERR_BLOCK_TRAILER }

      if btype == 1u32 {
        // IDB: Interface Description Block
        if blen_u < 20usize { return ERR_BAD_BLOCK_LEN }
        if pos + 8usize + 2usize > data.len() { return ERR_BAD_BLOCK_LEN }
        if pos + 12usize + 4usize > data.len() { return ERR_BAD_BLOCK_LEN }
        let linktype: u16 = rd_u16_end(data, pos + 8usize, is_be)
        let snaplen: u32 = rd_u32_end(data, pos + 12usize, is_be)
        if (linktype as u32) != LINK_ETHERNET && (linktype as u32) != LINK_RAW {
          return ERR_BAD_LINKTYPE
        }
        if snaplen == 0u32 || snaplen > MAX_SNAPLEN { return ERR_BAD_SNAPLEN }
        if blen_u > 20usize {
          if pos + blen_u - 4usize > data.len() { return ERR_BAD_BLOCK_LEN }
          let or: i32 = validate_pcapng_opts(data, pos + 16usize, pos + blen_u - 4usize, is_be)
          if or != PARSE_OK { return or }
        }
        if n_ifaces >= MAX_IFACES { return ERR_CAP_EXCEEDED }
        iface_link[n_ifaces] = linktype as u8
        iface_snap[n_ifaces] = snaplen
        n_ifaces = n_ifaces + 1usize
      } else if btype == 6u32 {
        // EPB: Enhanced Packet Block
        if blen_u < 32usize { return ERR_BAD_BLOCK_LEN }
        if pos + 8usize + 4usize > data.len() { return ERR_BAD_BLOCK_LEN }
        if pos + 20usize + 4usize > data.len() { return ERR_BAD_BLOCK_LEN }
        if pos + 24usize + 4usize > data.len() { return ERR_BAD_BLOCK_LEN }
        let if_id: u32 = rd_u32_end(data, pos + 8usize, is_be)
        if (if_id as usize) >= n_ifaces { return ERR_BAD_IFACE }
        let cap_len: u32 = rd_u32_end(data, pos + 20usize, is_be)
        let orig_len: u32 = rd_u32_end(data, pos + 24usize, is_be)
        let snap: u32 = iface_snap[if_id as usize]
        if cap_len == 0u32 || orig_len == 0u32 || cap_len > orig_len || cap_len > snap {
          return ERR_BAD_CAPLEN
        }
        let pad_cap: usize = ((cap_len as usize) + 3usize) & 4294967292usize
        if 32usize + pad_cap > blen_u { return ERR_TRUNC_PKT }
        if 32usize + pad_cap < blen_u {
          if pos + blen_u - 4usize > data.len() { return ERR_BAD_BLOCK_LEN }
          let or: i32 = validate_pcapng_opts(data, pos + 28usize + pad_cap, pos + blen_u - 4usize, is_be)
          if or != PARSE_OK { return or }
        }
        if cnt >= max_pkts { return ERR_CAP_EXCEEDED }
        pkt_off[cnt] = (pos + 28usize) as u32
        pkt_cap[cnt] = cap_len
        pkt_orig[cnt] = orig_len
        pkt_link[cnt] = iface_link[if_id as usize]
        cnt = cnt + 1usize
        tot_orig = tot_orig + (orig_len as u64)
      } else if btype == 3u32 {
        // SPB: Simple Packet Block (always interface 0)
        if blen_u < 16usize { return ERR_BAD_BLOCK_LEN }
        if n_ifaces == 0usize { return ERR_BAD_IFACE }
        if pos + 8usize + 4usize > data.len() { return ERR_BAD_BLOCK_LEN }
        let orig_len: u32 = rd_u32_end(data, pos + 8usize, is_be)
        if orig_len == 0u32 { return ERR_BAD_CAPLEN }
        let snap: u32 = iface_snap[0usize]
        let cap_len: u32 = if orig_len < snap { orig_len } else { snap }
        let pad_cap: usize = ((cap_len as usize) + 3usize) & 4294967292usize
        if 16usize + pad_cap != blen_u { return ERR_TRUNC_PKT }
        if cnt >= max_pkts { return ERR_CAP_EXCEEDED }
        pkt_off[cnt] = (pos + 12usize) as u32
        pkt_cap[cnt] = cap_len
        pkt_orig[cnt] = orig_len
        pkt_link[cnt] = iface_link[0usize]
        cnt = cnt + 1usize
        tot_orig = tot_orig + (orig_len as u64)
      } else if btype == 5u32 {
        // ISB: Interface Statistics Block (optional metadata, validate length/trailer)
        if blen_u < 24usize { return ERR_BAD_BLOCK_LEN }
        if pos + 8usize + 4usize > data.len() { return ERR_BAD_BLOCK_LEN }
        let if_id: u32 = rd_u32_end(data, pos + 8usize, is_be)
        if (if_id as usize) >= n_ifaces { return ERR_BAD_IFACE }
      } else {
        return ERR_BAD_BLOCK_TYPE
      }

      pos = pos + blen_u
    }

    out_meta[0usize] = cnt as u64
    out_meta[1usize] = FMT_PCAPNG as u64
    out_meta[2usize] = tot_orig
    return PARSE_OK
  }
}

// ============================================================================
// 3. L7 Dissectors: Loop-Safe DNS QNAME (RFC 1035) & TLS ClientHello SNI (RFC 8446)
// ============================================================================

// Returns: 1 = valid DNS query hashed into out_hash[0], 0 = not a query (qdcount==0), -1 = malformed/loop
fn dissect_dns_query(data: &[u8], off: usize, len: usize, out_hash: &mut [u64]) -> i32
  requires out_hash.len() >= 1usize
{
  if off > data.len() || len > data.len() - off { return -1i32 }
  if len < 12usize { return -1i32 }
  if off + 4usize + 2usize > data.len() { return -1i32 }
  let qdcount: u16 = rd_u16_be(data, off + 4usize)
  if qdcount == 0u16 { return 0i32 }

  let mut cur: usize = 12usize
  let mut end_after_name: usize = 0usize
  let mut jumped: bool = false
  let mut jumps: usize = 0usize
  let mut total_chars: usize = 0usize
  let mut h: u64 = fnv1a_init()

  // Loop-detection table of up to 8 visited pointer targets
  let mut seen0: usize = 65535usize
  let mut seen1: usize = 65535usize
  let mut seen2: usize = 65535usize
  let mut seen3: usize = 65535usize
  let mut seen4: usize = 65535usize
  let mut seen5: usize = 65535usize
  let mut seen6: usize = 65535usize
  let mut seen7: usize = 65535usize

  let mut steps: usize = 0usize
  while steps < 256usize {
    steps = steps + 1usize
    if cur >= len { return -1i32 }
    let tag: u8 = data[off + cur]
    if tag == 0u8 {
      if !jumped { end_after_name = cur + 1usize }
      break
    }
    let kind: u8 = tag & 192u8
    if kind == 192u8 {
      // Compression pointer (RFC 1035 section 4.1.4)
      if cur + 1usize >= len { return -1i32 }
      let ptr: usize = ((((tag & 63u8) as usize) << 8usize) | (data[off + cur + 1usize] as usize))
      if ptr >= len || ptr < 12usize || ptr == cur { return -1i32 }
      if jumps >= 8usize { return -1i32 }
      // Check against visited pointer targets to block any cycle
      if ptr == seen0 || ptr == seen1 || ptr == seen2 || ptr == seen3 ||
         ptr == seen4 || ptr == seen5 || ptr == seen6 || ptr == seen7 {
        return -1i32
      }
      if jumps == 0usize { seen0 = ptr }
      else if jumps == 1usize { seen1 = ptr }
      else if jumps == 2usize { seen2 = ptr }
      else if jumps == 3usize { seen3 = ptr }
      else if jumps == 4usize { seen4 = ptr }
      else if jumps == 5usize { seen5 = ptr }
      else if jumps == 6usize { seen6 = ptr }
      else { seen7 = ptr }

      if !jumped {
        end_after_name = cur + 2usize
        jumped = true
      }
      jumps = jumps + 1usize
      cur = ptr
      continue
    }
    if kind != 0u8 {
      // Reserved label bits (0x40 or 0x80)
      return -1i32
    }
    let llen: usize = tag as usize
    if llen > 63usize || cur + 1usize + llen >= len { return -1i32 }
    if total_chars > 0usize {
      h = fnv1a_byte(h, 46u8) // '.'
      total_chars = total_chars + 1usize
    }
    if total_chars + llen > 253usize { return -1i32 }
    for k in 0usize..llen {
      h = fnv1a_byte(h, ascii_lower(data[off + cur + 1usize + k]))
    }
    total_chars = total_chars + llen
    cur = cur + 1usize + llen
  }
  if steps >= 256usize { return -1i32 }
  if end_after_name + 4usize > len { return -1i32 }
  if off + end_after_name + 2usize > data.len() { return -1i32 }
  if off + end_after_name + 2usize + 2usize > data.len() { return -1i32 }
  let qtype: u16 = rd_u16_be(data, off + end_after_name)
  let qclass: u16 = rd_u16_be(data, off + end_after_name + 2usize)
  h = fnv1a_u16(h, qtype)
  h = fnv1a_u16(h, qclass)
  out_hash[0usize] = splitmix64(h)
  1i32
}

// Returns: 1 = valid TLS ClientHello SNI hashed into out_hash[0], 0 = not ClientHello / no SNI
fn dissect_tls_sni(data: &[u8], off: usize, len: usize, out_hash: &mut [u64]) -> i32
  requires out_hash.len() >= 1usize
{
  if off > data.len() || len > data.len() - off { return 0i32 }
  if len < 43usize { return 0i32 }
  // TLS Record Header: 0x16 (Handshake), version 0x03 0x00..0x04
  if data[off] != 22u8 || data[off + 1usize] != 3u8 || data[off + 2usize] > 4u8 { return 0i32 }
  if off + 3usize + 2usize > data.len() { return 0i32 }
  let rec_len: usize = rd_u16_be(data, off + 3usize) as usize
  let rec_end: usize = if 5usize + rec_len <= len { 5usize + rec_len } else { len }
  if rec_end < 43usize { return 0i32 }

  // Handshake Header: 0x01 (ClientHello)
  if data[off + 5usize] != 1u8 { return 0i32 }
  let hs_len: usize =
    (((data[off + 6usize] as usize) << 16usize) |
     ((data[off + 7usize] as usize) << 8usize) |
     (data[off + 8usize] as usize))
  let hs_end: usize = if 9usize + hs_len <= rec_end { 9usize + hs_len } else { rec_end }

  // Skip legacy_version (2) + random (32) = 34 bytes -> pos = 43
  let mut p: usize = 43usize
  if p + 1usize > hs_end { return 0i32 }
  let sid_len: usize = data[off + p] as usize
  p = p + 1usize + sid_len
  if p + 2usize > hs_end { return 0i32 }
  if off + p + 2usize > data.len() { return 0i32 }
  let cs_len: usize = rd_u16_be(data, off + p) as usize
  p = p + 2usize + cs_len
  if p + 1usize > hs_end { return 0i32 }
  let comp_len: usize = data[off + p] as usize
  p = p + 1usize + comp_len
  if p + 2usize > hs_end { return 0i32 }
  if off + p + 2usize > data.len() { return 0i32 }
  let exts_len: usize = rd_u16_be(data, off + p) as usize
  p = p + 2usize
  let exts_end: usize = if p + exts_len <= hs_end { p + exts_len } else { hs_end }

  while p + 4usize <= exts_end {
    if off + p + 2usize > data.len() { return 0i32 }
    if off + p + 2usize + 2usize > data.len() { return 0i32 }
    let etype: u16 = rd_u16_be(data, off + p)
    let elen: usize = rd_u16_be(data, off + p + 2usize) as usize
    p = p + 4usize
    if elen > exts_end - p { return 0i32 }
    if etype == 0u16 {
      // SNI Extension (RFC 6066)
      if elen < 5usize { return 0i32 }
      if off + p + 2usize > data.len() { return 0i32 }
      let list_len: usize = rd_u16_be(data, off + p) as usize
      if list_len + 2usize > elen { return 0i32 }
      let mut sp: usize = p + 2usize
      let send: usize = p + 2usize + list_len
      while sp + 3usize <= send {
        let ntype: u8 = data[off + sp]
        if off + sp + 1usize + 2usize > data.len() { return 0i32 }
        let nlen: usize = rd_u16_be(data, off + sp + 1usize) as usize
        sp = sp + 3usize
        if nlen > send - sp { return 0i32 }
        if ntype == 0u8 && nlen > 0usize && nlen <= 253usize {
          let mut h: u64 = fnv1a_init()
          for k in 0usize..nlen {
            h = fnv1a_byte(h, ascii_lower(data[off + sp + k]))
          }
          out_hash[0usize] = splitmix64(h)
          return 1i32
        }
        sp = sp + nlen
      }
      return 0i32
    }
    p = p + elen
  }
  0i32
}

// ============================================================================
// 4. Open-Addressing Flow & Source-IP Anomaly Tables (Deterministic Merge)
// ============================================================================

fn flow_hash(meta: u64, sh: u64, sl: u64, dh: u64, dl: u64) -> usize {
  let h: u64 = splitmix64(meta ^ splitmix64(sh ^ (wrapping_mul(sl, 13787848793156543929u64))) ^ splitmix64(dh ^ (wrapping_mul(dl, 10723151780598845931u64))))
  h as usize
}

fn src_hash(ver: u8, sh: u64, sl: u64) -> usize {
  let h: u64 = splitmix64(((ver as u64) << 56u64) ^ sh ^ splitmix64(sl))
  h as usize
}

// Packed 64-byte cache-line AoS flow slot (8 u64s per slot, base = idx << 3):
//   +0: meta (bits 0..47 = ver|proto|sp|dp, bits 56..63 = merge bucket id)
//   +1: sh, +2: sl, +3: dh, +4: dl, +5: pkts, +6: bytes
//   +7: (syn as u64) | ((ack as u64) << 32)
// Side array f_rf[idx]: (rst as u64) | ((fin as u64) << 32), touched only on insert or rst|fin != 0.
fn flow_upsert_aos(
  cap: usize,
  mask: usize,
  ftbl: &mut [u64],
  f_rf: &mut [u64],
  n_bkts: usize,
  occ_idx: &mut [u32],
  occ_cnt: &mut [usize],
  meta_raw: u64,
  sh: u64,
  sl: u64,
  dh: u64,
  dl: u64,
  pkts: u64,
  bytes: u64,
  sa_add: u64,
  rf_add: u64
) -> i32
  requires occ_cnt.len() >= 1usize
{
  let fh_full: usize = flow_hash(meta_raw, sh, sl, dh, dl)
  let bkt_u64: u64 = if n_bkts <= 1usize { 0u64 } else { (fh_full % n_bkts) as u64 }
  let meta: u64 = meta_raw | (bkt_u64 << 56u64)
  let mut idx: usize = fh_full & mask
  let mut probes: usize = 0usize
  while probes < cap {
    let b0: usize = idx << 3usize
    let b1: usize = b0 + 1usize
    let b2: usize = b0 + 2usize
    let b3: usize = b0 + 3usize
    let b4: usize = b0 + 4usize
    let b5: usize = b0 + 5usize
    let b6: usize = b0 + 6usize
    let b7: usize = b0 + 7usize
    if b0 >= ftbl.len() || b1 >= ftbl.len() || b2 >= ftbl.len() || b3 >= ftbl.len() ||
       b4 >= ftbl.len() || b5 >= ftbl.len() || b6 >= ftbl.len() || b7 >= ftbl.len() ||
       idx >= f_rf.len() { return ERR_CAP_EXCEEDED }
    let cur_m: u64 = ftbl[b0]
    if cur_m == 0u64 {
      let oc: usize = occ_cnt[0usize]
      if oc >= occ_idx.len() { return ERR_CAP_EXCEEDED }
      ftbl[b0] = meta
      ftbl[b1] = sh
      ftbl[b2] = sl
      ftbl[b3] = dh
      ftbl[b4] = dl
      ftbl[b5] = pkts
      ftbl[b6] = bytes
      ftbl[b7] = sa_add
      f_rf[idx] = rf_add
      occ_idx[oc] = ((bkt_u64 as u32) << 24u32) | (idx as u32)
      occ_cnt[0usize] = oc + 1usize
      return 0i32
    }
    if cur_m == meta && ftbl[b1] == sh && ftbl[b2] == sl &&
       ftbl[b3] == dh && ftbl[b4] == dl {
      ftbl[b5] = ftbl[b5] + pkts
      ftbl[b6] = ftbl[b6] + bytes
      ftbl[b7] = ftbl[b7] + sa_add
      if rf_add != 0u64 {
        f_rf[idx] = f_rf[idx] + rf_add
      }
      return 0i32
    }
    idx = (idx + 1usize) & mask
    probes = probes + 1usize
  }
  ERR_CAP_EXCEEDED
}

// Packed 64-byte cache-line AoS source-IP slot (8 u64s per slot, base = idx << 3):
//   +0: ((ver as u64) << 56) | syn_c   (0 iff empty, since ver is 4 or 6)
//   +1: sh, +2: sl, +3: ack_c, +4: p0, +5: p1, +6: p2, +7: p3
fn src_upsert_aos(
  cap: usize,
  mask: usize,
  stbl: &mut [u64],
  occ_idx: &mut [u32],
  occ_cnt: &mut [usize],
  ver: u8,
  sh: u64,
  sl: u64,
  syn_c: u64,
  ack_c: u64,
  p0: u64,
  p1: u64,
  p2: u64,
  p3: u64
) -> i32
  requires occ_cnt.len() >= 1usize
{
  let ver_tag: u64 = (ver as u64) << 56u64
  let mut idx: usize = src_hash(ver, sh, sl) & mask
  let mut probes: usize = 0usize
  while probes < cap {
    let b0: usize = idx << 3usize
    let b1: usize = b0 + 1usize
    let b2: usize = b0 + 2usize
    let b3: usize = b0 + 3usize
    let b4: usize = b0 + 4usize
    let b5: usize = b0 + 5usize
    let b6: usize = b0 + 6usize
    let b7: usize = b0 + 7usize
    if b0 >= stbl.len() || b1 >= stbl.len() || b2 >= stbl.len() || b3 >= stbl.len() ||
       b4 >= stbl.len() || b5 >= stbl.len() || b6 >= stbl.len() || b7 >= stbl.len() { return ERR_CAP_EXCEEDED }
    let cv_syn: u64 = stbl[b0]
    if cv_syn == 0u64 {
      let oc: usize = occ_cnt[0usize]
      if oc >= occ_idx.len() { return ERR_CAP_EXCEEDED }
      stbl[b0] = ver_tag | syn_c
      stbl[b1] = sh
      stbl[b2] = sl
      stbl[b3] = ack_c
      stbl[b4] = p0
      stbl[b5] = p1
      stbl[b6] = p2
      stbl[b7] = p3
      occ_idx[oc] = idx as u32
      occ_cnt[0usize] = oc + 1usize
      return 0i32
    }
    if (cv_syn & 18374686479671623680u64) == ver_tag && stbl[b1] == sh && stbl[b2] == sl {
      stbl[b0] = cv_syn + syn_c
      stbl[b3] = stbl[b3] + ack_c
      if (p0 | p1 | p2 | p3) != 0u64 {
        stbl[b4] = stbl[b4] | p0
        stbl[b5] = stbl[b5] | p1
        stbl[b6] = stbl[b6] | p2
        stbl[b7] = stbl[b7] | p3
      }
      return 0i32
    }
    idx = (idx + 1usize) & mask
    probes = probes + 1usize
  }
  ERR_CAP_EXCEEDED
}

// ============================================================================
// 5. L2-L7 Dissection Worker (Runs per Shard in 1c or 15c par for)
// ============================================================================
// stats_out (16 u64s):
//   0: vlan_pkts, 1: ipv4_pkts, 2: ipv6_pkts, 3: ipv6_ext_hdrs,
//   4: tcp_pkts, 5: udp_pkts, 6: icmp_pkts, 7: icmpv6_pkts,
//   8: dns_queries, 9: dns_malformed, 10: tls_snis, 11: l3_malformed,
//   12: pkt_sum, 13: pkt_xor, 14: dns_sum, 15: dns_xor,
//   16: tls_sum, 17: tls_xor

fn dissect_range_shard(
  data: &[u8],
  pkt_off: &[u32],
  pkt_cap: &[u32],
  pkt_orig: &[u32],
  pkt_link: &[u8],
  start_i: usize,
  end_i: usize,
  flow_cap: usize,
  n_bkts: usize,
  ftbl: &mut [u64],
  f_rf: &mut [u64],
  f_occ: &mut [u32],
  f_occ_cnt: &mut [usize],
  stbl: &mut [u64],
  s_occ: &mut [u32],
  s_occ_cnt: &mut [usize],
  stats_out: &mut [u64]
) -> i32
  requires f_occ_cnt.len() >= 1usize
  requires s_occ_cnt.len() >= 1usize
{
  if stats_out.len() < 18usize { return ERR_CAP_EXCEEDED }
  let mut vlan_pkts: u64 = 0u64
  let mut ipv4_pkts: u64 = 0u64
  let mut ipv6_pkts: u64 = 0u64
  let mut ipv6_ext: u64 = 0u64
  let mut tcp_pkts: u64 = 0u64
  let mut udp_pkts: u64 = 0u64
  let mut icmp_pkts: u64 = 0u64
  let mut icmpv6_pkts: u64 = 0u64
  let mut dns_q: u64 = 0u64
  let mut dns_bad: u64 = 0u64
  let mut tls_sni: u64 = 0u64
  let mut l3_bad: u64 = 0u64

  let mut pkt_sum: u64 = 0u64
  let mut pkt_xor: u64 = 0u64
  let mut dns_sum: u64 = 0u64
  let mut dns_xor: u64 = 0u64
  let mut tls_sum: u64 = 0u64
  let mut tls_xor: u64 = 0u64

  let flow_mask: usize = flow_cap - 1usize
  for z in 0usize..flow_cap { ftbl[z << 3usize] = 0u64 }
  for z in 0usize..SHARD_SRC_CAP { stbl[z << 3usize] = 0u64 }

  region sr {
    let mut htmp = alloc<u64>(1usize) in sr

    for i in start_i..end_i {
      let poff: usize = pkt_off[i] as usize
      let cap: usize = pkt_cap[i] as usize
      let orig: u32 = pkt_orig[i]
      let link: u8 = pkt_link[i]
      if poff > data.len() || cap > data.len() - poff {
        l3_bad = l3_bad + 1u64
        continue
      }

      let mut ethertype: u16 = 0u16
      let mut l3_off: usize = 0usize
      let mut vlan_id: u16 = 0u16

      if link == 1u8 {
        if cap < 14usize {
          l3_bad = l3_bad + 1u64
          continue
        }
        ethertype = if poff + 12usize + 2usize <= data.len() { rd_u16_be(data, poff + 12usize) } else { l3_bad = l3_bad + 1u64; continue }
        l3_off = 14usize
        if ethertype == 33024u16 || ethertype == 34984u16 {
          let mut vtags: usize = 0usize
          let mut vlan_trunc: bool = false
          while (ethertype == 33024u16 || ethertype == 34984u16) && vtags < 4usize {
            if l3_off + 4usize > cap {
              vlan_trunc = true
              break
            }
            if poff + l3_off + 2usize <= data.len() && poff + l3_off + 2usize + 2usize <= data.len() {
              vlan_id = rd_u16_be(data, poff + l3_off) & 4095u16
              ethertype = rd_u16_be(data, poff + l3_off + 2usize)
            } else {
              vlan_trunc = true
              break
            }
            l3_off = l3_off + 4usize
            vtags = vtags + 1usize
          }
          if vtags > 0usize { vlan_pkts = vlan_pkts + 1u64 }
          if vlan_trunc {
            l3_bad = l3_bad + 1u64
            continue
          }
        }
      } else {
        // LINK_RAW (101)
        if cap < 1usize {
          l3_bad = l3_bad + 1u64
          continue
        }
        let vn: u8 = data[poff] >> 4u8
        if vn == 4u8 { ethertype = 2048u16 }
        else if vn == 6u8 { ethertype = 34525u16 }
        l3_off = 0usize
      }

      let mut ip_ver: u8 = 0u8
      let mut proto: u8 = 0u8
      let mut src_hi: u64 = 0u64
      let mut src_lo: u64 = 0u64
      let mut dst_hi: u64 = 0u64
      let mut dst_lo: u64 = 0u64
      let mut l4_off: usize = 0usize
      let mut ip_end: usize = cap

      if ethertype == 2048u16 {
        // IPv4
        if l3_off + 20usize > cap {
          l3_bad = l3_bad + 1u64
          continue
        }
        let vihl: u8 = data[poff + l3_off]
        if (vihl >> 4u8) != 4u8 {
          l3_bad = l3_bad + 1u64
          continue
        }
        let ihl: usize = ((vihl & 15u8) as usize) * 4usize
        if ihl < 20usize || l3_off + ihl > cap {
          l3_bad = l3_bad + 1u64
          continue
        }
        let tot_len: usize = if poff + l3_off + 2usize + 2usize <= data.len() { rd_u16_be(data, poff + l3_off + 2usize) as usize } else { l3_bad = l3_bad + 1u64; continue }
        if tot_len < ihl {
          l3_bad = l3_bad + 1u64
          continue
        }
        ip_end = if l3_off + tot_len < cap { l3_off + tot_len } else { cap }
        ip_ver = 4u8
        proto = data[poff + l3_off + 9usize]
        src_lo = load_be32(data, poff + l3_off + 12usize) as u64
        dst_lo = load_be32(data, poff + l3_off + 16usize) as u64
        l4_off = l3_off + ihl
        ipv4_pkts = ipv4_pkts + 1u64
      } else if ethertype == 34525u16 {
        // IPv6
        if l3_off + 40usize > cap {
          l3_bad = l3_bad + 1u64
          continue
        }
        if (data[poff + l3_off] >> 4u8) != 6u8 {
          l3_bad = l3_bad + 1u64
          continue
        }
        let pay_len: usize = if poff + l3_off + 4usize + 2usize <= data.len() { rd_u16_be(data, poff + l3_off + 4usize) as usize } else { l3_bad = l3_bad + 1u64; continue }
        let mut nh: u8 = data[poff + l3_off + 6usize]
        src_hi = if poff + l3_off + 8usize + 8usize <= data.len() { rd_u64_be(data, poff + l3_off + 8usize) } else { l3_bad = l3_bad + 1u64; continue }
        src_lo = if poff + l3_off + 16usize + 8usize <= data.len() { rd_u64_be(data, poff + l3_off + 16usize) } else { l3_bad = l3_bad + 1u64; continue }
        dst_hi = if poff + l3_off + 24usize + 8usize <= data.len() { rd_u64_be(data, poff + l3_off + 24usize) } else { l3_bad = l3_bad + 1u64; continue }
        dst_lo = if poff + l3_off + 32usize + 8usize <= data.len() { rd_u64_be(data, poff + l3_off + 32usize) } else { l3_bad = l3_bad + 1u64; continue }
        l4_off = l3_off + 40usize
        ip_end = if l4_off + pay_len < cap { l4_off + pay_len } else { cap }
        ip_ver = 6u8
        ipv6_pkts = ipv6_pkts + 1u64

        // Walk IPv6 extension headers (max 8)
        let mut ext_steps: usize = 0usize
        let mut ext_bad: bool = false
        while ext_steps < 8usize {
          if nh == 0u8 || nh == 43u8 || nh == 60u8 {
            if l4_off + 2usize > ip_end { ext_bad = true; break }
            let next_nh: u8 = data[poff + l4_off]
            let elen: usize = ((data[poff + l4_off + 1usize] as usize) + 1usize) * 8usize
            if l4_off + elen > ip_end { ext_bad = true; break }
            nh = next_nh
            l4_off = l4_off + elen
            ipv6_ext = ipv6_ext + 1u64
            ext_steps = ext_steps + 1usize
          } else if nh == 44u8 {
            if l4_off + 8usize > ip_end { ext_bad = true; break }
            nh = data[poff + l4_off]
            l4_off = l4_off + 8usize
            ipv6_ext = ipv6_ext + 1u64
            ext_steps = ext_steps + 1usize
          } else if nh == 51u8 {
            if l4_off + 2usize > ip_end { ext_bad = true; break }
            let next_nh: u8 = data[poff + l4_off]
            let elen: usize = ((data[poff + l4_off + 1usize] as usize) + 2usize) * 4usize
            if l4_off + elen > ip_end { ext_bad = true; break }
            nh = next_nh
            l4_off = l4_off + elen
            ipv6_ext = ipv6_ext + 1u64
            ext_steps = ext_steps + 1usize
          } else {
            break
          }
        }
        if ext_steps >= 8usize && (nh == 0u8 || nh == 43u8 || nh == 44u8 || nh == 51u8 || nh == 60u8) {
          ext_bad = true
        }
        if ext_bad {
          l3_bad = l3_bad + 1u64
          continue
        }
        proto = nh
      }

      let mut src_port: u16 = 0u16
      let mut dst_port: u16 = 0u16
      let mut tcp_flags: u8 = 0u8

      if ip_ver != 0u8 {
        if proto == 6u8 {
          // TCP
          if l4_off + 20usize <= ip_end {
            let ports: u32 = load_be32(data, poff + l4_off)
            src_port = (ports >> 16u32) as u16
            dst_port = (ports & 65535u32) as u16
            let doff: usize = ((data[poff + l4_off + 12usize] >> 4u8) as usize) * 4usize
            tcp_flags = data[poff + l4_off + 13usize]
            tcp_pkts = tcp_pkts + 1u64
            if doff >= 20usize && l4_off + doff < ip_end {
              let l7_off: usize = poff + l4_off + doff
              let l7_len: usize = ip_end - (l4_off + doff)
              if l7_len >= 43usize && data[l7_off] == 22u8 {
                let tr: i32 = dissect_tls_sni(data, l7_off, l7_len, htmp)
                if tr == 1i32 {
                  tls_sni = tls_sni + 1u64
                  tls_sum = wrapping_add(tls_sum, htmp[0usize])
                  tls_xor = tls_xor ^ htmp[0usize]
                }
              }
            }
          }
        } else if proto == 17u8 {
          // UDP
          if l4_off + 8usize <= ip_end {
            let ports: u32 = load_be32(data, poff + l4_off)
            src_port = (ports >> 16u32) as u16
            dst_port = (ports & 65535u32) as u16
            let ulen: usize = if poff + l4_off + 4usize + 2usize <= data.len() { rd_u16_be(data, poff + l4_off + 4usize) as usize } else { continue }
            udp_pkts = udp_pkts + 1u64
            if ulen >= 8usize {
              let l7_end: usize = if l4_off + ulen < ip_end { l4_off + ulen } else { ip_end }
              if l7_end > l4_off + 8usize {
                let l7_off: usize = poff + l4_off + 8usize
                let l7_len: usize = l7_end - (l4_off + 8usize)
                if src_port == 53u16 || dst_port == 53u16 {
                  let dr: i32 = dissect_dns_query(data, l7_off, l7_len, htmp)
                  if dr == 1i32 {
                    dns_q = dns_q + 1u64
                    dns_sum = wrapping_add(dns_sum, htmp[0usize])
                    dns_xor = dns_xor ^ htmp[0usize]
                  } else if dr < 0i32 {
                    dns_bad = dns_bad + 1u64
                  }
                }
              }
            }
          }
        } else if proto == 1u8 && ip_ver == 4u8 {
          // ICMP
          if l4_off + 4usize <= ip_end {
            src_port = data[poff + l4_off] as u16
            dst_port = data[poff + l4_off + 1usize] as u16
            icmp_pkts = icmp_pkts + 1u64
          }
        } else if proto == 58u8 && ip_ver == 6u8 {
          // ICMPv6
          if l4_off + 4usize <= ip_end {
            src_port = data[poff + l4_off] as u16
            dst_port = data[poff + l4_off + 1usize] as u16
            icmpv6_pkts = icmpv6_pkts + 1u64
          }
        }

        // Update flow table (packed 64B cache-line AoS)
        let fmeta: u64 =
          (((ip_ver as u64) << 40u64) |
           ((proto as u64) << 32u64) |
           ((src_port as u64) << 16u64) |
           (dst_port as u64))
        let mut sa_add: u64 = 0u64
        let mut rf_add: u64 = 0u64
        if proto == 6u8 {
          if (tcp_flags & 2u8) != 0u8 { sa_add = sa_add + 1u64 }
          if (tcp_flags & 16u8) != 0u8 { sa_add = sa_add + 4294967296u64 }
          if (tcp_flags & 5u8) != 0u8 {
            if (tcp_flags & 4u8) != 0u8 { rf_add = rf_add + 1u64 }
            if (tcp_flags & 1u8) != 0u8 { rf_add = rf_add + 4294967296u64 }
          }
        }

        let fr: i32 = flow_upsert_aos(
          flow_cap, flow_mask,
          ftbl, f_rf, n_bkts,
          f_occ, f_occ_cnt,
          fmeta, src_hi, src_lo, dst_hi, dst_lo,
          1u64, orig as u64, sa_add, rf_add
        )
        if fr != 0i32 { return fr }

        // Update source-IP anomaly table (TCP SYN-only / ACK; (tcp_flags & 18) != 0)
        if proto == 6u8 && (tcp_flags & 18u8) != 0u8 {
          let is_ack: bool = (tcp_flags & 16u8) != 0u8
          let is_syn_only: bool = !is_ack
          let mut p0: u64 = 0u64
          let mut p1: u64 = 0u64
          let mut p2: u64 = 0u64
          let mut p3: u64 = 0u64
          if is_syn_only {
            let bit: u64 = splitmix64(dst_port as u64) & 255u64
            let word: u64 = bit >> 6u64
            let mask_b: u64 = 1u64 << (bit & 63u64)
            if word == 0u64 { p0 = mask_b }
            else if word == 1u64 { p1 = mask_b }
            else if word == 2u64 { p2 = mask_b }
            else { p3 = mask_b }
          }
          let sr_rc: i32 = src_upsert_aos(
            SHARD_SRC_CAP, SHARD_SRC_MASK,
            stbl,
            s_occ, s_occ_cnt,
            ip_ver, src_hi, src_lo,
            if is_syn_only { 1u64 } else { 0u64 },
            if is_ack { 1u64 } else { 0u64 },
            p0, p1, p2, p3
          )
          if sr_rc != 0i32 { return sr_rc }
        }
      }

      // Per-packet commutative digest (with exact FNV-1a zero-byte folding)
      let mut hp: u64 = fnv1a_init()
      if ip_ver == 4u8 {
        if vlan_id == 0u16 {
          if proto == 6u8 { hp = FNV_V4_TCP_NO_VLAN }
          else if proto == 17u8 { hp = FNV_V4_UDP_NO_VLAN }
          else if proto == 1u8 { hp = FNV_V4_ICMP_NO_VLAN }
          else { hp = wrapping_mul(fnv1a_byte(fnv1a_byte(hp, 4u8), proto), FNV_P10) }
        } else {
          hp = wrapping_mul(fnv1a_u16(fnv1a_byte(fnv1a_byte(hp, 4u8), proto), vlan_id), FNV_P8)
        }
        hp = fnv1a_u32(wrapping_mul(hp, FNV_P4), src_lo as u32)
        hp = fnv1a_u32(wrapping_mul(hp, FNV_P12), dst_lo as u32)
      } else if ip_ver == 6u8 {
        if vlan_id == 0u16 {
          if proto == 6u8 { hp = FNV_V6_TCP_NO_VLAN }
          else if proto == 17u8 { hp = FNV_V6_UDP_NO_VLAN }
          else if proto == 58u8 { hp = FNV_V6_ICMP6_NO_VLAN }
          else { hp = fnv1a_u16(fnv1a_byte(fnv1a_byte(hp, 6u8), proto), 0u16) }
        } else {
          hp = fnv1a_u16(fnv1a_byte(fnv1a_byte(hp, 6u8), proto), vlan_id)
        }
        hp = fnv1a_u64(hp, src_hi)
        hp = fnv1a_u64(hp, src_lo)
        hp = fnv1a_u64(hp, dst_hi)
        hp = fnv1a_u64(hp, dst_lo)
      } else {
        hp = fnv1a_u16(fnv1a_byte(fnv1a_byte(hp, ip_ver), proto), vlan_id)
        hp = fnv1a_u64(hp, src_hi)
        hp = fnv1a_u64(hp, src_lo)
        hp = fnv1a_u64(hp, dst_hi)
        hp = fnv1a_u64(hp, dst_lo)
      }
      hp = fnv1a_u16(hp, src_port)
      hp = fnv1a_u16(hp, dst_port)
      hp = fnv1a_byte(hp, tcp_flags)
      hp = fnv1a_u32(hp, cap as u32)
      hp = fnv1a_u32(hp, orig)
      let hpm: u64 = splitmix64(hp)
      pkt_sum = wrapping_add(pkt_sum, hpm)
      pkt_xor = pkt_xor ^ hpm
    }
  }

  stats_out[0usize] = vlan_pkts
  stats_out[1usize] = ipv4_pkts
  stats_out[2usize] = ipv6_pkts
  stats_out[3usize] = ipv6_ext
  stats_out[4usize] = tcp_pkts
  stats_out[5usize] = udp_pkts
  stats_out[6usize] = icmp_pkts
  stats_out[7usize] = icmpv6_pkts
  stats_out[8usize] = dns_q
  stats_out[9usize] = dns_bad
  stats_out[10usize] = tls_sni
  stats_out[11usize] = l3_bad
  stats_out[12usize] = pkt_sum
  stats_out[13usize] = pkt_xor
  stats_out[14usize] = dns_sum
  stats_out[15usize] = dns_xor
  stats_out[16usize] = tls_sum
  stats_out[17usize] = tls_xor
  0i32
}

// ============================================================================
// 6. Full Analysis Orchestrator (Stage 1 Parse -> Stage 2 par for -> Stage 3 Merge)
// ============================================================================
// out_res (24 u64s):
//   0: pkts, 1: fmt, 2: orig_bytes,
//   3: vlan, 4: ipv4, 5: ipv6, 6: ipv6_ext, 7: tcp, 8: udp, 9: icmp, 10: icmpv6,
//   11: dns_q, 12: dns_bad, 13: tls_sni, 14: l3_bad,
//   15: unique_flows, 16: syn_flood_alerts, 17: port_scan_alerts,
//   18: pkt_digest, 19: dns_digest, 20: tls_digest, 21: flow_digest, 22: alert_digest, 23: total_digest
// out_times (3 u64s): 0: parse_ns, 1: dissect_ns, 2: total_ns

#tile(15, 15)
fn run_analysis(
  data: &[u8],
  dlen: usize,
  jobs: usize,
  syn_thresh: u64,
  scan_thresh: u64,
  out_res: &mut [u64],
  out_times: &mut [u64]
) -> i32
  requires out_res.len() >= 24usize
  requires out_times.len() >= 3usize
{
  let t0: u64 = now_ns()
  // Upper bound on packet count from file length (min record is 16B)
  let est_cap: usize = if (dlen / 16usize) + 16usize < MAX_PKTS { (dlen / 16usize) + 16usize } else { MAX_PKTS }

  region ar {
    let mut pkt_off = alloc<u32>(est_cap) in ar
    let mut pkt_cap = alloc<u32>(est_cap) in ar
    let mut pkt_orig = alloc<u32>(est_cap) in ar
    let mut pkt_link = alloc<u8>(est_cap) in ar
    let mut meta = alloc<u64>(4usize) in ar

    let prc: i32 = parse_pcap_container(data, dlen, pkt_off, pkt_cap, pkt_orig, pkt_link, est_cap, meta)
    if prc != PARSE_OK { return prc }
    let t1: u64 = now_ns()

    let n_pkts: usize = meta[0usize] as usize
    let fmt: u64 = meta[1usize]
    let tot_orig: u64 = meta[2usize]

    let n_shards: usize = if jobs <= 1usize || n_pkts < 256usize { 1usize } else { jobs }
    let s_fcap: usize = if n_shards == 1usize { SHARD_FLOW_CAP_1C } else { SHARD_FLOW_CAP_MC }

    // Allocate flat packed 64B cache-line per-shard tables
    let sf_tot: usize = n_shards * s_fcap
    let ss_tot: usize = n_shards * SHARD_SRC_CAP

    let mut ftbl = alloc<u64>(sf_tot * 8usize) in ar
    let mut f_rf = alloc<u64>(sf_tot) in ar
    let mut f_occ = alloc<u32>(sf_tot) in ar
    let mut f_occ_cnt = alloc<usize>(n_shards) in ar

    let mut stbl = alloc<u64>(ss_tot * 8usize) in ar
    let mut s_occ = alloc<u32>(ss_tot) in ar
    let mut s_occ_cnt = alloc<usize>(n_shards) in ar

    let mut shard_stats = alloc<u64>(n_shards * 18usize) in ar
    let mut shard_err = alloc<i32>(n_shards) in ar

    if n_shards == 1usize {
      let mut fo_c = alloc<usize>(1usize) in ar
      let mut so_c = alloc<usize>(1usize) in ar
      fo_c[0usize] = 0usize
      so_c[0usize] = 0usize
      let er: i32 = dissect_range_shard(
        data, pkt_off, pkt_cap, pkt_orig, pkt_link,
        0usize, n_pkts, s_fcap, 1usize,
        &mut ftbl[0usize..(s_fcap * 8usize)],
        &mut f_rf[0usize..s_fcap],
        &mut f_occ[0usize..s_fcap],
        fo_c,
        &mut stbl[0usize..(SHARD_SRC_CAP * 8usize)],
        &mut s_occ[0usize..SHARD_SRC_CAP],
        so_c,
        &mut shard_stats[0usize..18usize]
      )
      f_occ_cnt[0usize] = fo_c[0usize]
      s_occ_cnt[0usize] = so_c[0usize]
      shard_err[0usize] = er
    } else {
      let s_fcap8: usize = s_fcap * 8usize
      let src_cap8: usize = SHARD_SRC_CAP * 8usize
      par for s in 0usize..n_shards {
        let s_start: usize = (s * n_pkts) / n_shards
        let s_end: usize = ((s + 1usize) * n_pkts) / n_shards
        let f0: usize = s * s_fcap
        let f1: usize = f0 + s_fcap
        let f0_8: usize = s * s_fcap8
        let f1_8: usize = f0_8 + s_fcap8
        let r0: usize = s * SHARD_SRC_CAP
        let r1: usize = r0 + SHARD_SRC_CAP
        let r0_8: usize = s * src_cap8
        let r1_8: usize = r0_8 + src_cap8
        let st0: usize = s * 18usize
        let st1: usize = st0 + 18usize
        for _w in 0usize..1usize {
          region tr {
            let mut fo_c = alloc<usize>(1usize) in tr
            let mut so_c = alloc<usize>(1usize) in tr
            fo_c[0usize] = 0usize
            so_c[0usize] = 0usize
            let er: i32 = dissect_range_shard(
              data, pkt_off, pkt_cap, pkt_orig, pkt_link,
              s_start, s_end, s_fcap, n_shards,
              &mut ftbl[f0_8..f1_8],
              &mut f_rf[f0..f1],
              &mut f_occ[f0..f1],
              fo_c,
              &mut stbl[r0_8..r1_8],
              &mut s_occ[r0..r1],
              so_c,
              &mut shard_stats[st0..st1]
            )
            f_occ_cnt[s] = fo_c[0usize]
            s_occ_cnt[s] = so_c[0usize]
            shard_err[s] = er
          }
        }
      }
    }

    // Check shard errors
    for s in 0usize..n_shards {
      if shard_err[s] != 0i32 { return shard_err[s] }
    }

    // Merge scalar counters & commutative digests
    let mut tot_st = alloc<u64>(18usize) in ar
    for k in 0usize..18usize { tot_st[k] = 0u64 }
    for s in 0usize..n_shards {
      let base: usize = s * 18usize
      for k in 0usize..12usize { tot_st[k] = tot_st[k] + shard_stats[base + k] }
      tot_st[12usize] = wrapping_add(tot_st[12usize], shard_stats[base + 12usize])
      tot_st[13usize] = tot_st[13usize] ^ shard_stats[base + 13usize]
      tot_st[14usize] = wrapping_add(tot_st[14usize], shard_stats[base + 14usize])
      tot_st[15usize] = tot_st[15usize] ^ shard_stats[base + 15usize]
      tot_st[16usize] = wrapping_add(tot_st[16usize], shard_stats[base + 16usize])
      tot_st[17usize] = tot_st[17usize] ^ shard_stats[base + 17usize]
    }

    // Stage 3: Deterministic Global Flow Table & Source-IP Anomaly Merge
    let mut unique_flows: u64 = 0u64
    let mut flow_sum: u64 = 0u64
    let mut flow_xor: u64 = 0u64
    let mut syn_alerts: u64 = 0u64
    let mut scan_alerts: u64 = 0u64
    let mut alert_sum: u64 = 0u64
    let mut alert_xor: u64 = 0u64

    if n_shards == 1usize {
      let fc: usize = f_occ_cnt[0usize]
      unique_flows = fc as u64
      for k in 0usize..fc {
        let idx: usize = (f_occ[k] & 16777215u32) as usize
        let fb: usize = idx << 3usize
        let sa: u64 = ftbl[fb + 7usize]
        let rf: u64 = f_rf[idx]
        let mut hf: u64 = fnv1a_init()
        hf = fnv1a_u64(hf, ftbl[fb] & 281474976710655u64)
        hf = fnv1a_u64(hf, ftbl[fb + 1usize])
        hf = fnv1a_u64(hf, ftbl[fb + 2usize])
        hf = fnv1a_u64(hf, ftbl[fb + 3usize])
        hf = fnv1a_u64(hf, ftbl[fb + 4usize])
        hf = fnv1a_u64(hf, ftbl[fb + 5usize])
        hf = fnv1a_u64(hf, ftbl[fb + 6usize])
        hf = fnv1a_u32(hf, (sa & 4294967295u64) as u32)
        hf = fnv1a_u32(hf, (sa >> 32u64) as u32)
        hf = fnv1a_u32(hf, (rf & 4294967295u64) as u32)
        hf = fnv1a_u32(hf, (rf >> 32u64) as u32)
        let hfm: u64 = splitmix64(hf)
        flow_sum = wrapping_add(flow_sum, hfm)
        flow_xor = flow_xor ^ hfm
      }

      let sc: usize = s_occ_cnt[0usize]
      for k in 0usize..sc {
        let idx: usize = s_occ[k] as usize
        let sb: usize = idx << 3usize
        let vs: u64 = stbl[sb]
        let sver: u8 = (vs >> 56u64) as u8
        let syn_c: u64 = vs & 72057594037927935u64
        let ssh: u64 = stbl[sb + 1usize]
        let ssl: u64 = stbl[sb + 2usize]
        let ack_c: u64 = stbl[sb + 3usize]
        let ppop: u64 = popcnt64(stbl[sb + 4usize]) + popcnt64(stbl[sb + 5usize]) + popcnt64(stbl[sb + 6usize]) + popcnt64(stbl[sb + 7usize])
        if syn_c >= syn_thresh && syn_c > 3u64 * ack_c {
          syn_alerts = syn_alerts + 1u64
          let mut ha: u64 = fnv1a_init()
          ha = fnv1a_byte(ha, 1u8)
          ha = fnv1a_byte(ha, sver)
          ha = fnv1a_u64(ha, ssh)
          ha = fnv1a_u64(ha, ssl)
          ha = fnv1a_u64(ha, syn_c)
          ha = fnv1a_u64(ha, ack_c)
          let ham: u64 = splitmix64(ha)
          alert_sum = wrapping_add(alert_sum, ham)
          alert_xor = alert_xor ^ ham
        }
        if ppop >= scan_thresh && syn_c >= scan_thresh {
          scan_alerts = scan_alerts + 1u64
          let mut ha: u64 = fnv1a_init()
          ha = fnv1a_byte(ha, 2u8)
          ha = fnv1a_byte(ha, sver)
          ha = fnv1a_u64(ha, ssh)
          ha = fnv1a_u64(ha, ssl)
          ha = fnv1a_u64(ha, ppop)
          ha = fnv1a_u64(ha, syn_c)
          let ham: u64 = splitmix64(ha)
          alert_sum = wrapping_add(alert_sum, ham)
          alert_xor = alert_xor ^ ham
        }
      }
    } else {
      // Merge all shards in parallel across hash-partitioned buckets (zero contention)
      region mr {
        let mut bkt_flows = alloc<u64>(n_shards) in mr
        let mut bkt_fsum = alloc<u64>(n_shards) in mr
        let mut bkt_fxor = alloc<u64>(n_shards) in mr
        let mut bkt_err = alloc<i32>(n_shards) in mr

        let bcap: usize = if n_shards <= 2usize { 65536usize } else if n_shards <= 4usize { 32768usize } else { 16384usize }
        let bcap8: usize = bcap * 8usize
        let bmask: usize = bcap - 1usize
        let mut g_ftbl_all = alloc<u64>(n_shards * bcap8) in mr
        let mut g_frf_all = alloc<u64>(n_shards * bcap) in mr
        let mut g_focc_all = alloc<u32>(n_shards * bcap) in mr

        par for b in 0usize..n_shards {
          let b_u32: u32 = b as u32
          let gb0: usize = b * bcap
          let gb1: usize = gb0 + bcap
          let gb0_8: usize = b * bcap8
          let gb1_8: usize = gb0_8 + bcap8
          for _w in 0usize..1usize {
            let g_ftbl = &mut g_ftbl_all[gb0_8..gb1_8]
            let g_frf = &mut g_frf_all[gb0..gb1]
            let g_focc = &mut g_focc_all[gb0..gb1]
            for z in 0usize..bcap { g_ftbl[z << 3usize] = 0u64 }

            region br {
              let mut g_fcnt = alloc<usize>(1usize) in br
              g_fcnt[0usize] = 0usize
              let mut loc_err: i32 = 0i32
              for s in 0usize..n_shards {
                let fbase: usize = s * s_fcap
                let fc: usize = f_occ_cnt[s]
                for k in 0usize..fc {
                  let entry: u32 = f_occ[fbase + k]
                  if (entry >> 24u32) == b_u32 {
                    let idx: usize = fbase + ((entry & 16777215u32) as usize)
                    let fb: usize = idx << 3usize
                    let raw_m: u64 = ftbl[fb]
                    let mr_rc: i32 = flow_upsert_aos(
                      bcap, bmask,
                      g_ftbl, g_frf, 1usize,
                      g_focc, g_fcnt,
                      raw_m & 281474976710655u64,
                      ftbl[fb + 1usize], ftbl[fb + 2usize], ftbl[fb + 3usize], ftbl[fb + 4usize],
                      ftbl[fb + 5usize], ftbl[fb + 6usize], ftbl[fb + 7usize], f_rf[idx]
                    )
                    if mr_rc != 0i32 { loc_err = mr_rc }
                  }
                }
              }

              let tot_fc: usize = g_fcnt[0usize]
              let mut lsum: u64 = 0u64
              let mut lxor: u64 = 0u64
              for k in 0usize..tot_fc {
                let idx: usize = (g_focc[k] & 16777215u32) as usize
                let fb: usize = idx << 3usize
                let sa: u64 = g_ftbl[fb + 7usize]
                let rf: u64 = g_frf[idx]
                let mut hf: u64 = fnv1a_init()
                hf = fnv1a_u64(hf, g_ftbl[fb] & 281474976710655u64)
                hf = fnv1a_u64(hf, g_ftbl[fb + 1usize])
                hf = fnv1a_u64(hf, g_ftbl[fb + 2usize])
                hf = fnv1a_u64(hf, g_ftbl[fb + 3usize])
                hf = fnv1a_u64(hf, g_ftbl[fb + 4usize])
                hf = fnv1a_u64(hf, g_ftbl[fb + 5usize])
                hf = fnv1a_u64(hf, g_ftbl[fb + 6usize])
                hf = fnv1a_u32(hf, (sa & 4294967295u64) as u32)
                hf = fnv1a_u32(hf, (sa >> 32u64) as u32)
                hf = fnv1a_u32(hf, (rf & 4294967295u64) as u32)
                hf = fnv1a_u32(hf, (rf >> 32u64) as u32)
                let hfm: u64 = splitmix64(hf)
                lsum = wrapping_add(lsum, hfm)
                lxor = lxor ^ hfm
              }
              bkt_flows[b] = tot_fc as u64
              bkt_fsum[b] = lsum
              bkt_fxor[b] = lxor
              bkt_err[b] = loc_err
            }
          }
        }

        for b in 0usize..n_shards {
          if bkt_err[b] != 0i32 { return bkt_err[b] }
          unique_flows = unique_flows + bkt_flows[b]
          flow_sum = wrapping_add(flow_sum, bkt_fsum[b])
          flow_xor = flow_xor ^ bkt_fxor[b]
        }

        let mut g_stbl = alloc<u64>(GLOBAL_SRC_CAP * 8usize) in mr
        let mut g_socc = alloc<u32>(GLOBAL_SRC_CAP) in mr
        let mut g_scnt = alloc<usize>(1usize) in mr
        g_scnt[0usize] = 0usize
        for z in 0usize..GLOBAL_SRC_CAP { g_stbl[z << 3usize] = 0u64 }

        for s in 0usize..n_shards {
          let rbase: usize = s * SHARD_SRC_CAP
          let sc: usize = s_occ_cnt[s]
          for k in 0usize..sc {
            let idx: usize = rbase + (s_occ[rbase + k] as usize)
            let sb: usize = idx << 3usize
            let vs: u64 = stbl[sb]
            let sr_rc: i32 = src_upsert_aos(
              GLOBAL_SRC_CAP, GLOBAL_SRC_MASK,
              g_stbl,
              g_socc, g_scnt,
              (vs >> 56u64) as u8, stbl[sb + 1usize], stbl[sb + 2usize],
              vs & 72057594037927935u64, stbl[sb + 3usize],
              stbl[sb + 4usize], stbl[sb + 5usize], stbl[sb + 6usize], stbl[sb + 7usize]
            )
            if sr_rc != 0i32 { return sr_rc }
          }
        }

        let tot_sc: usize = g_scnt[0usize]
        for k in 0usize..tot_sc {
          let idx: usize = g_socc[k] as usize
          let sb: usize = idx << 3usize
          let vs: u64 = g_stbl[sb]
          let sver: u8 = (vs >> 56u64) as u8
          let syn_c: u64 = vs & 72057594037927935u64
          let ssh: u64 = g_stbl[sb + 1usize]
          let ssl: u64 = g_stbl[sb + 2usize]
          let ack_c: u64 = g_stbl[sb + 3usize]
          let ppop: u64 = popcnt64(g_stbl[sb + 4usize]) + popcnt64(g_stbl[sb + 5usize]) + popcnt64(g_stbl[sb + 6usize]) + popcnt64(g_stbl[sb + 7usize])
          if syn_c >= syn_thresh && syn_c > 3u64 * ack_c {
            syn_alerts = syn_alerts + 1u64
            let mut ha: u64 = fnv1a_init()
            ha = fnv1a_byte(ha, 1u8)
            ha = fnv1a_byte(ha, sver)
            ha = fnv1a_u64(ha, ssh)
            ha = fnv1a_u64(ha, ssl)
            ha = fnv1a_u64(ha, syn_c)
            ha = fnv1a_u64(ha, ack_c)
            let ham: u64 = splitmix64(ha)
            alert_sum = wrapping_add(alert_sum, ham)
            alert_xor = alert_xor ^ ham
          }
          if ppop >= scan_thresh && syn_c >= scan_thresh {
            scan_alerts = scan_alerts + 1u64
            let mut ha: u64 = fnv1a_init()
            ha = fnv1a_byte(ha, 2u8)
            ha = fnv1a_byte(ha, sver)
            ha = fnv1a_u64(ha, ssh)
            ha = fnv1a_u64(ha, ssl)
            ha = fnv1a_u64(ha, ppop)
            ha = fnv1a_u64(ha, syn_c)
            let ham: u64 = splitmix64(ha)
            alert_sum = wrapping_add(alert_sum, ham)
            alert_xor = alert_xor ^ ham
          }
        }
      }
    }

    let t2: u64 = now_ns()

    let pkt_d: u64 = if n_pkts == 0usize { 0u64 } else { combine_digest(tot_st[12usize], tot_st[13usize]) }
    let dns_d: u64 = if tot_st[8usize] == 0u64 { 0u64 } else { combine_digest(tot_st[14usize], tot_st[15usize]) }
    let tls_d: u64 = if tot_st[10usize] == 0u64 { 0u64 } else { combine_digest(tot_st[16usize], tot_st[17usize]) }
    let flw_d: u64 = if unique_flows == 0u64 { 0u64 } else { combine_digest(flow_sum, flow_xor) }
    let alt_d: u64 = if (syn_alerts + scan_alerts) == 0u64 { 0u64 } else { combine_digest(alert_sum, alert_xor) }
    let tot_d: u64 = splitmix64(
      pkt_d ^
      splitmix64(dns_d) ^
      splitmix64(wrapping_mul(tls_d, 3u64)) ^
      splitmix64(wrapping_mul(flw_d, 5u64)) ^
      splitmix64(wrapping_mul(alt_d, 7u64))
    )

    out_res[0usize] = n_pkts as u64
    out_res[1usize] = fmt
    out_res[2usize] = tot_orig
    for k in 0usize..12usize { out_res[3usize + k] = tot_st[k] }
    out_res[15usize] = unique_flows
    out_res[16usize] = syn_alerts
    out_res[17usize] = scan_alerts
    out_res[18usize] = pkt_d
    out_res[19usize] = dns_d
    out_res[20usize] = tls_d
    out_res[21usize] = flw_d
    out_res[22usize] = alt_d
    out_res[23usize] = tot_d

    out_times[0usize] = if t1 > t0 { t1 - t0 } else { 1u64 }
    out_times[1usize] = if t2 > t1 { t2 - t1 } else { 1u64 }
    out_times[2usize] = if t2 > t0 { t2 - t0 } else { 1u64 }
    return PARSE_OK
  }
}

// ============================================================================
// 7. Deterministic Synthetic Mixed-Traffic Capture Generator (PCAP & PCAPNG)
// ============================================================================

fn ipv4_hdr_checksum(buf: &[u8], off: usize) -> u16 {
  let mut sum: u32 = 0u32
  for i in 0usize..10usize {
    if i == 5usize { continue }
    if off + i * 2usize + 2usize <= buf.len() {
      sum = sum + (rd_u16_be(buf, off + i * 2usize) as u32)
    } else {
      break
    }
  }
  while (sum >> 16u32) != 0u32 {
    sum = (sum & 65535u32) + (sum >> 16u32)
  }
  ((sum ^ 65535u32) & 65535u32) as u16
}

fn write_eth(buf: &mut [u8], off: usize, ethertype: u16, idx: u64) -> usize {
  let o0: usize = off; let o1: usize = off + 1usize; let o2: usize = off + 2usize
  let o3: usize = off + 3usize; let o4: usize = off + 4usize; let o5: usize = off + 5usize
  let o6: usize = off + 6usize; let o7: usize = off + 7usize; let o8: usize = off + 8usize
  let o9: usize = off + 9usize; let o10: usize = off + 10usize; let o11: usize = off + 11usize
  if o11 >= buf.len() || o0 >= buf.len() || o1 >= buf.len() || o2 >= buf.len() ||
     o3 >= buf.len() || o4 >= buf.len() || o5 >= buf.len() || o6 >= buf.len() ||
     o7 >= buf.len() || o8 >= buf.len() || o9 >= buf.len() || o10 >= buf.len() { return 0usize }
  buf[o0] = 2u8; buf[o1] = 0u8; buf[o2] = 94u8
  buf[o3] = 0u8; buf[o4] = 1u8; buf[o5] = ((idx & 255u64) as u8)
  buf[o6] = 2u8; buf[o7] = 0u8; buf[o8] = 94u8
  buf[o9] = 0u8; buf[o10] = 2u8; buf[o11] = (((idx >> 8u64) & 255u64) as u8)
  wr_u16_be(buf, off + 12usize, ethertype)
  14usize
}

fn write_ipv4(buf: &mut [u8], off: usize, tot_len: u16, proto: u8, src: u32, dst: u32, id: u16) -> usize {
  let o0: usize = off; let o1: usize = off + 1usize; let o8: usize = off + 8usize; let o9: usize = off + 9usize
  if o0 >= buf.len() || o1 >= buf.len() || o8 >= buf.len() || o9 >= buf.len() { return 0usize }
  buf[o0] = 69u8  // ver=4, ihl=5
  buf[o1] = 0u8
  wr_u16_be(buf, off + 2usize, tot_len)
  wr_u16_be(buf, off + 4usize, id)
  wr_u16_be(buf, off + 6usize, 16384u16) // DF
  buf[o8] = 64u8
  buf[o9] = proto
  wr_u16_be(buf, off + 10usize, 0u16)
  wr_u32_be(buf, off + 12usize, src)
  wr_u32_be(buf, off + 16usize, dst)
  let csum: u16 = ipv4_hdr_checksum(buf, off)
  wr_u16_be(buf, off + 10usize, csum)
  20usize
}

fn write_ipv6(buf: &mut [u8], off: usize, pay_len: u16, nh: u8, s_lo: u32, d_lo: u32) -> usize {
  let o6: usize = off + 6usize; let o7: usize = off + 7usize
  if o6 >= buf.len() || o7 >= buf.len() { return 0usize }
  wr_u32_be(buf, off + 0usize, 1610612736u32) // ver=6
  wr_u16_be(buf, off + 4usize, pay_len)
  buf[o6] = nh
  buf[o7] = 64u8
  // 2001:db8::s_lo
  wr_u32_be(buf, off + 8usize, 536939960u32)
  wr_u32_be(buf, off + 12usize, 0u32)
  wr_u32_be(buf, off + 16usize, 0u32)
  wr_u32_be(buf, off + 20usize, s_lo)
  // 2001:db8:1::d_lo
  wr_u32_be(buf, off + 24usize, 536939960u32)
  wr_u32_be(buf, off + 28usize, 1u32)
  wr_u32_be(buf, off + 32usize, 0u32)
  wr_u32_be(buf, off + 36usize, d_lo)
  40usize
}

fn write_tcp(buf: &mut [u8], off: usize, sp: u16, dp: u16, flags: u8, seq: u32) -> usize {
  let o12: usize = off + 12usize; let o13: usize = off + 13usize
  if o12 >= buf.len() || o13 >= buf.len() { return 0usize }
  wr_u16_be(buf, off + 0usize, sp)
  wr_u16_be(buf, off + 2usize, dp)
  wr_u32_be(buf, off + 4usize, seq)
  wr_u32_be(buf, off + 8usize, 0u32)
  buf[o12] = 80u8 // data_off = 5 (20B)
  buf[o13] = flags
  wr_u16_be(buf, off + 14usize, 65535u16)
  wr_u16_be(buf, off + 16usize, 0u16)
  wr_u16_be(buf, off + 18usize, 0u16)
  20usize
}

fn write_udp(buf: &mut [u8], off: usize, sp: u16, dp: u16, ulen: u16) -> usize {
  wr_u16_be(buf, off + 0usize, sp)
  wr_u16_be(buf, off + 2usize, dp)
  wr_u16_be(buf, off + 4usize, ulen)
  wr_u16_be(buf, off + 6usize, 0u16)
  8usize
}

fn write_str_bytes(buf: &mut [u8], off: usize, s: str) -> usize {
  let n: usize = s.len()
  for i in 0usize..n {
    let idx: usize = off + i
    if idx < buf.len() { buf[idx] = str_byte(s, i) }
  }
  n
}

fn sni_host(idx: u64) -> str {
  let m: u64 = idx & 7u64
  if m == 0u64 { return "api.ph.example.org" }
  if m == 1u64 { return "cdn.example.net" }
  if m == 2u64 { return "auth.cloud.io" }
  if m == 3u64 { return "telemetry.edge.dev" }
  if m == 4u64 { return "metrics.mesh.local" }
  if m == 5u64 { return "store.assets.org" }
  if m == 6u64 { return "rpc.cluster.internal" }
  "gateway.zero-trust.net"
}

fn write_tls_client_hello(buf: &mut [u8], off: usize, host: str) -> usize {
  let hlen: usize = host.len()
  let sni_ext_body: usize = 2usize + 3usize + hlen
  let exts_total: usize = 4usize + sni_ext_body
  // ClientHello body: ver(2) + rand(32) + sid(1) + cs(4) + comp(2) + extlen(2) + exts
  let ch_body: usize = 43usize + exts_total
  let rec_len: usize = 4usize + ch_body

  // Record header
  let o0: usize = off; let o1: usize = off + 1usize; let o2: usize = off + 2usize
  let o5: usize = off + 5usize; let o6: usize = off + 6usize; let o7: usize = off + 7usize
  let o8: usize = off + 8usize; let o9: usize = off + 9usize; let o10: usize = off + 10usize
  if o0 >= buf.len() || o1 >= buf.len() || o2 >= buf.len() || o5 >= buf.len() || o6 >= buf.len() ||
     o7 >= buf.len() || o8 >= buf.len() || o9 >= buf.len() || o10 >= buf.len() { return 0usize }
  buf[o0] = 22u8
  buf[o1] = 3u8
  buf[o2] = 1u8
  wr_u16_be(buf, off + 3usize, rec_len as u16)
  // Handshake header
  buf[o5] = 1u8
  buf[o6] = 0u8
  buf[o7] = ((ch_body >> 8usize) & 255usize) as u8
  buf[o8] = (ch_body & 255usize) as u8
  // ClientHello version 0x0303 + 32-byte random
  buf[o9] = 3u8
  buf[o10] = 3u8
  for k in 0usize..32usize {
    let idx: usize = off + 11usize + k
    if idx < buf.len() { buf[idx] = (k as u8) + 1u8 }
  }
  let mut p: usize = off + 43usize
  if p < buf.len() { buf[p] = 0u8 }
  p = p + 1usize               // session_id_len = 0
  wr_u16_be(buf, p, 2u16); p = p + 2usize    // cipher_suites_len = 2
  wr_u16_be(buf, p, 4865u16); p = p + 2usize // TLS_AES_128_GCM_SHA256
  let p1: usize = p + 1usize
  if p < buf.len() && p1 < buf.len() { buf[p] = 1u8; buf[p1] = 0u8 }
  p = p + 2usize // compression_methods
  wr_u16_be(buf, p, exts_total as u16); p = p + 2usize
  // SNI extension
  wr_u16_be(buf, p, 0u16); p = p + 2usize
  wr_u16_be(buf, p, sni_ext_body as u16); p = p + 2usize
  wr_u16_be(buf, p, (3usize + hlen) as u16); p = p + 2usize
  if p < buf.len() { buf[p] = 0u8 }
  p = p + 1usize
  wr_u16_be(buf, p, hlen as u16); p = p + 2usize
  let _w: usize = write_str_bytes(buf, p, host)
  5usize + rec_len
}

fn write_dns_query_pkt(buf: &mut [u8], off: usize, idx: u64) -> usize {
  // 12-byte DNS header
  wr_u16_be(buf, off + 0usize, (idx & 65535u64) as u16)
  wr_u16_be(buf, off + 2usize, 256u16) // standard query RD=1
  wr_u16_be(buf, off + 4usize, 1u16)   // qdcount=1
  wr_u16_be(buf, off + 6usize, 0u16)
  wr_u16_be(buf, off + 8usize, 0u16)
  wr_u16_be(buf, off + 10usize, 0u16)
  let mut p: usize = off + 12usize
  // Label 1: "svc0".."svc7"
  let p1: usize = p + 1usize; let p2: usize = p + 2usize; let p3: usize = p + 3usize; let p4: usize = p + 4usize
  if p >= buf.len() || p1 >= buf.len() || p2 >= buf.len() || p3 >= buf.len() || p4 >= buf.len() { return 0usize }
  buf[p] = 4u8; buf[p1] = 115u8; buf[p2] = 118u8; buf[p3] = 99u8
  buf[p4] = (48u64 + (idx & 7u64)) as u8
  p = p + 5usize
  // Label 2: "phase"
  if p < buf.len() { buf[p] = 5u8 }
  let _w1: usize = write_str_bytes(buf, p + 1usize, "phase"); p = p + 6usize
  // Label 3: "org"
  if p < buf.len() { buf[p] = 3u8 }
  let _w2: usize = write_str_bytes(buf, p + 1usize, "org"); p = p + 4usize
  if p < buf.len() { buf[p] = 0u8 }
  p = p + 1usize
  // QTYPE=A(1) or AAAA(28), QCLASS=IN(1)
  let qt: u16 = if (idx & 1u64) == 0u64 { 1u16 } else { 28u16 }
  wr_u16_be(buf, p, qt); p = p + 2usize
  wr_u16_be(buf, p, 1u16); p = p + 2usize
  p - off
}

fn build_synthetic_packet(pkt: &mut [u8], i: usize, seed: u64) -> usize {
  let r: u64 = splitmix64(seed + (wrapping_mul(i as u64, 11400714819323198485u64)))
  let kind: u64 = r % 20u64

  if kind < 6u64 {
    // 30%: IPv4 TCP TLS ClientHello with SNI
    let _e: usize = write_eth(pkt, 0usize, 2048u16, r)
    let host: str = sni_host(r >> 8u64)
    let tls_len: usize = write_tls_client_hello(pkt, 54usize, host)
    let ip_tot: u16 = (20usize + 20usize + tls_len) as u16
    let src: u32 = 167772161u32 + ((r >> 16u64) & 63u64) as u32 // 10.0.0.1..64
    let dst: u32 = 1569325057u32 + ((r >> 24u64) & 7u64) as u32 // 93.138.0.1..8
    let _ip: usize = write_ipv4(pkt, 14usize, ip_tot, 6u8, src, dst, (i & 65535usize) as u16)
    let sp: u16 = (40000u64 + ((r >> 32u64) & 31u64)) as u16
    let _tc: usize = write_tcp(pkt, 34usize, sp, 443u16, 24u8, (i as u32) + 1u32) // PSH|ACK
    return 54usize + tls_len
  } else if kind < 11u64 {
    // 25%: IPv4 UDP DNS query
    let _e: usize = write_eth(pkt, 0usize, 2048u16, r)
    let dlen: usize = write_dns_query_pkt(pkt, 42usize, r >> 8u64)
    let ulen: u16 = (8usize + dlen) as u16
    let ip_tot: u16 = (20usize + (ulen as usize)) as u16
    let src: u32 = 167772161u32 + ((r >> 16u64) & 63u64) as u32
    let dst: u32 = 134744072u32 // 8.8.8.8
    let _ip: usize = write_ipv4(pkt, 14usize, ip_tot, 17u8, src, dst, (i & 65535usize) as u16)
    let sp: u16 = (50000u64 + ((r >> 32u64) & 31u64)) as u16
    let _ud: usize = write_udp(pkt, 34usize, sp, 53u16, ulen)
    return 42usize + dlen
  } else if kind < 14u64 {
    // 15%: 802.1Q VLAN-tagged IPv4 TCP ACK
    let _e: usize = write_eth(pkt, 0usize, 33024u16, r)
    let vid: u16 = (10u64 + (((r >> 8u64) & 3u64) * 10u64)) as u16
    wr_u16_be(pkt, 14usize, vid)
    wr_u16_be(pkt, 16usize, 2048u16)
    let src: u32 = 3232235777u32 + ((r >> 16u64) & 31u64) as u32 // 192.168.1.1..32
    let dst: u32 = 3232236033u32 + ((r >> 24u64) & 7u64) as u32  // 192.168.2.1..8
    let _ip: usize = write_ipv4(pkt, 18usize, 48u16, 6u8, src, dst, (i & 65535usize) as u16)
    let sp: u16 = (30000u64 + ((r >> 32u64) & 31u64)) as u16
    let _tc: usize = write_tcp(pkt, 38usize, sp, 8080u16, 16u8, (i as u32) + 1u32) // ACK
    for k in 0usize..8usize { pkt[58usize + k] = (k as u8) + 65u8 }
    return 66usize
  } else if kind < 17u64 {
    // 15%: IPv6 (with Hop-by-Hop ext header on half) + TCP/UDP/ICMPv6
    let _e: usize = write_eth(pkt, 0usize, 34525u16, r)
    let with_ext: bool = ((r >> 8u64) & 1u64) == 1u64
    let sub: u64 = (r >> 9u64) % 3u64
    let s_lo: u32 = 1u32 + (((r >> 16u64) & 31u64) as u32)
    let d_lo: u32 = 100u32 + (((r >> 24u64) & 7u64) as u32)
    let mut l4_p: usize = 54usize
    if sub == 0u64 {
      // IPv6 + optional HBH(8B) + TCP(20B)
      let pay_l: u16 = if with_ext { 28u16 } else { 20u16 }
      let nh0: u8 = if with_ext { 0u8 } else { 6u8 }
      let _v6: usize = write_ipv6(pkt, 14usize, pay_l, nh0, s_lo, d_lo)
      if with_ext {
        pkt[54usize] = 6u8; pkt[55usize] = 0u8
        for k in 2usize..8usize { pkt[54usize + k] = 0u8 }
        l4_p = 62usize
      }
      let _tc: usize = write_tcp(pkt, l4_p, 44321u16, 443u16, 16u8, (i as u32) + 1u32)
      return l4_p + 20usize
    } else if sub == 1u64 {
      // IPv6 + optional HBH(8B) + UDP(8B) + DNS
      let ext_l: usize = if with_ext { 8usize } else { 0usize }
      let dlen: usize = write_dns_query_pkt(pkt, 54usize + ext_l + 8usize, r >> 12u64)
      let ulen: u16 = (8usize + dlen) as u16
      let pay_l: u16 = (ext_l + (ulen as usize)) as u16
      let nh0: u8 = if with_ext { 0u8 } else { 17u8 }
      let _v6: usize = write_ipv6(pkt, 14usize, pay_l, nh0, s_lo, d_lo)
      if with_ext {
        pkt[54usize] = 17u8; pkt[55usize] = 0u8
        for k in 2usize..8usize { pkt[54usize + k] = 0u8 }
        l4_p = 62usize
      }
      let _ud: usize = write_udp(pkt, l4_p, 53530u16, 53u16, ulen)
      return l4_p + 8usize + dlen
    } else {
      // IPv6 ICMPv6 Echo Request
      let _v6: usize = write_ipv6(pkt, 14usize, 8u16, 58u8, s_lo, d_lo)
      pkt[54usize] = 128u8; pkt[55usize] = 0u8
      wr_u16_be(pkt, 56usize, 0u16)
      wr_u16_be(pkt, 58usize, (i & 65535usize) as u16)
      wr_u16_be(pkt, 60usize, 1u16)
      return 62usize
    }
  } else if kind == 17u64 {
    // 5%: IPv4 ICMP Echo Request
    let _e: usize = write_eth(pkt, 0usize, 2048u16, r)
    let src: u32 = 167772161u32 + ((r >> 16u64) & 15u64) as u32
    let dst: u32 = 167772417u32
    let _ip: usize = write_ipv4(pkt, 14usize, 28u16, 1u8, src, dst, (i & 65535usize) as u16)
    pkt[34usize] = 8u8; pkt[35usize] = 0u8
    wr_u16_be(pkt, 36usize, 0u16)
    wr_u16_be(pkt, 38usize, (i & 65535usize) as u16)
    wr_u16_be(pkt, 40usize, 1u16)
    return 42usize
  } else if kind == 18u64 {
    // 5%: SYN-flood attacker (198.51.100.1..3 -> 10.0.1.10:80)
    let _e: usize = write_eth(pkt, 0usize, 2048u16, r)
    let src: u32 = 3325256705u32 + (((r >> 8u64) % 3u64) as u32) // 198.51.100.1..3
    let dst: u32 = 167772426u32 // 10.0.1.10
    let _ip: usize = write_ipv4(pkt, 14usize, 40u16, 6u8, src, dst, (i & 65535usize) as u16)
    let sp: u16 = (20000u64 + ((r >> 16u64) & 511u64)) as u16
    let _tc: usize = write_tcp(pkt, 34usize, sp, 80u16, 2u8, (i as u32) + 1u32) // SYN only
    return 54usize
  } else {
    // 5%: Port-scan attacker (203.0.113.1..3 -> 10.0.1.20:1000..1063)
    let _e: usize = write_eth(pkt, 0usize, 2048u16, r)
    let src: u32 = 3405803777u32 + (((r >> 8u64) % 3u64) as u32) // 203.0.113.1..3
    let dst: u32 = 167772436u32 // 10.0.1.20
    let _ip: usize = write_ipv4(pkt, 14usize, 40u16, 6u8, src, dst, (i & 65535usize) as u16)
    let dp: u16 = (1000u64 + ((r >> 16u64) & 63u64)) as u16
    let _tc: usize = write_tcp(pkt, 34usize, 45000u16, dp, 2u8, (i as u32) + 1u32) // SYN only
    return 54usize
  }
}

// fmt_mode: 0=pcap-le-us, 1=pcap-be-us, 2=pcap-le-ns, 3=pcap-be-ns, 4=pcapng-le, 5=pcapng-be
fn generate_capture(out: &mut [u8], cap: usize, n_pkts: usize, seed: u64, fmt_mode: u32) -> i64 {
  let is_ng: bool = fmt_mode == 4u32 || fmt_mode == 5u32
  let is_be: bool = fmt_mode == 1u32 || fmt_mode == 3u32 || fmt_mode == 5u32
  let is_ns: bool = fmt_mode == 2u32 || fmt_mode == 3u32
  let mut pos: usize = 0usize

  if !is_ng {
    if cap < 24usize { return -1i64 }
    let magic: u32 = if is_ns { 2712812621u32 } else { 2712847316u32 } // 0xa1b23c4d / 0xa1b2c3d4
    wr_u32_end(out, 0usize, magic, is_be)
    wr_u16_end(out, 4usize, 2u16, is_be)
    wr_u16_end(out, 6usize, 4u16, is_be)
    wr_u32_end(out, 8usize, 0u32, is_be)
    wr_u32_end(out, 12usize, 0u32, is_be)
    wr_u32_end(out, 16usize, 65535u32, is_be)
    wr_u32_end(out, 20usize, LINK_ETHERNET, is_be)
    pos = 24usize
  } else {
    if cap < 48usize { return -1i64 }
    // SHB (28 bytes)
    out[0usize] = 10u8; out[1usize] = 13u8; out[2usize] = 13u8; out[3usize] = 10u8
    wr_u32_end(out, 4usize, 28u32, is_be)
    wr_u32_end(out, 8usize, 439041101u32, is_be) // 0x1A2B3C4D
    wr_u16_end(out, 12usize, 1u16, is_be)
    wr_u16_end(out, 14usize, 0u16, is_be)
    wr_u64_end(out, 16usize, 18446744073709551615u64, is_be)
    wr_u32_end(out, 24usize, 28u32, is_be)
    // IDB (20 bytes)
    wr_u32_end(out, 28usize, 1u32, is_be)
    wr_u32_end(out, 32usize, 20u32, is_be)
    wr_u16_end(out, 36usize, 1u16, is_be) // Ethernet
    wr_u16_end(out, 38usize, 0u16, is_be)
    wr_u32_end(out, 40usize, 65535u32, is_be)
    wr_u32_end(out, 44usize, 20u32, is_be)
    pos = 48usize
  }

  region gr {
    let mut pkt = alloc<u8>(256usize) in gr
    for i in 0usize..n_pkts {
      let plen: usize = build_synthetic_packet(pkt, i, seed)
      let ts_sec: u32 = 1735140000u32 + ((i / 1000usize) as u32)
      let ts_sub: u32 = ((i % 1000usize) * (if is_ns { 1000000usize } else { 1000usize })) as u32

      if !is_ng {
        if pos + 16usize + plen > cap { return -1i64 }
        wr_u32_end(out, pos + 0usize, ts_sec, is_be)
        wr_u32_end(out, pos + 4usize, ts_sub, is_be)
        wr_u32_end(out, pos + 8usize, plen as u32, is_be)
        wr_u32_end(out, pos + 12usize, plen as u32, is_be)
        for k in 0usize..plen { out[pos + 16usize + k] = pkt[k] }
        pos = pos + 16usize + plen
      } else {
        // Alternate EPB (most) and SPB (every 16th packet) to exercise both PCAPNG block types
        let pad_len: usize = (plen + 3usize) & 4294967292usize
        if (i & 15usize) == 15usize {
          let blen: usize = 16usize + pad_len
          if pos + blen > cap { return -1i64 }
          wr_u32_end(out, pos + 0usize, 3u32, is_be)
          wr_u32_end(out, pos + 4usize, blen as u32, is_be)
          wr_u32_end(out, pos + 8usize, plen as u32, is_be)
          for k in 0usize..plen { out[pos + 12usize + k] = pkt[k] }
          for k in plen..pad_len { out[pos + 12usize + k] = 0u8 }
          wr_u32_end(out, pos + blen - 4usize, blen as u32, is_be)
          pos = pos + blen
        } else {
          let blen: usize = 32usize + pad_len
          if pos + blen > cap { return -1i64 }
          let ts64: u64 = ((ts_sec as u64) * 1000000u64) + ((ts_sub as u64) / (if is_ns { 1000u64 } else { 1u64 }))
          wr_u32_end(out, pos + 0usize, 6u32, is_be)
          wr_u32_end(out, pos + 4usize, blen as u32, is_be)
          wr_u32_end(out, pos + 8usize, 0u32, is_be)
          wr_u32_end(out, pos + 12usize, (ts64 >> 32u64) as u32, is_be)
          wr_u32_end(out, pos + 16usize, (ts64 & 4294967295u64) as u32, is_be)
          wr_u32_end(out, pos + 20usize, plen as u32, is_be)
          wr_u32_end(out, pos + 24usize, plen as u32, is_be)
          for k in 0usize..plen { out[pos + 28usize + k] = pkt[k] }
          for k in plen..pad_len { out[pos + 28usize + k] = 0u8 }
          wr_u32_end(out, pos + blen - 4usize, blen as u32, is_be)
          pos = pos + blen
        }
      }
    }
  }
  pos as i64
}

// ============================================================================
// 8. Built-In Self-Tests (Format Parity, L2-L7, DNS Loops, TLS SNI, Fail-Closed)
// ============================================================================

fn run_selftest(color: bool) -> i32 {
  let mut passed: u64 = 0u64
  let total: u64 = 8u64

  region tr {
    let buf_cap: usize = 1048576usize
    let mut buf = alloc<u8>(buf_cap) in tr
    let mut res0 = alloc<u64>(24usize) in tr
    let mut res1 = alloc<u64>(24usize) in tr
    let mut tms = alloc<u64>(3usize) in tr

    // Test 1: 6-format container parity (PCAP LE/BE us/ns + PCAPNG LE/BE EPB+SPB)
    let len0: i64 = generate_capture(buf, buf_cap, 2000usize, 42u64, 0u32)
    if len0 <= 0i64 { stderr_str("selftest[1]: gen failed\n"); return 1i32 }
    let rc0: i32 = run_analysis(buf, len0 as usize, 1usize, 20u64, 16u64, res0, tms)
    if rc0 != PARSE_OK || res0[0usize] != 2000u64 { stderr_str("selftest[1]: pcap-le failed\n"); return 1i32 }

    let mut fmt_ok: bool = true
    for fm_u in 1usize..6usize {
      let l: i64 = generate_capture(buf, buf_cap, 2000usize, 42u64, fm_u as u32)
      if l <= 0i64 { fmt_ok = false; break }
      let rc: i32 = run_analysis(buf, l as usize, 1usize, 20u64, 16u64, res1, tms)
      if rc != PARSE_OK || res1[23usize] != res0[23usize] || res1[0usize] != res0[0usize] {
        fmt_ok = false; break
      }
    }
    if !fmt_ok { stderr_str("selftest[1]: 6-format parity mismatch\n"); return 1i32 }
    passed = passed + 1u64

    // Test 2: 1-core vs 15-core bit-identical parity
    let len_par: i64 = generate_capture(buf, buf_cap, 4000usize, 99u64, 0u32)
    let r1c: i32 = run_analysis(buf, len_par as usize, 1usize, 25u64, 16u64, res0, tms)
    let r15c: i32 = run_analysis(buf, len_par as usize, 15usize, 25u64, 16u64, res1, tms)
    if r1c != PARSE_OK || r15c != PARSE_OK ||
       res0[18usize] != res1[18usize] || res0[19usize] != res1[19usize] ||
       res0[20usize] != res1[20usize] || res0[21usize] != res1[21usize] ||
       res0[22usize] != res1[22usize] || res0[23usize] != res1[23usize] {
      stderr_str("selftest[2]: 1c vs 15c parity mismatch\n"); return 1i32
    }
    passed = passed + 1u64

    // Test 3: L2-L7 protocol coverage + SYN-flood (3) & Port-scan (3) alerts
    if res0[3usize] == 0u64 || res0[4usize] == 0u64 || res0[5usize] == 0u64 ||
       res0[6usize] == 0u64 || res0[7usize] == 0u64 || res0[8usize] == 0u64 ||
       res0[9usize] == 0u64 || res0[10usize] == 0u64 || res0[11usize] == 0u64 ||
       res0[13usize] == 0u64 || res0[16usize] < 3u64 || res0[17usize] < 3u64 {
      stderr_str("selftest[3]: missing L2-L7 protocol or alert coverage\n"); return 1i32
    }
    passed = passed + 1u64

    // Test 4: DNS RFC 1035 compression pointer valid + loop-defense (self-loop & 2-cycle)
    let mut dns_b = alloc<u8>(64usize) in tr
    let mut h_out = alloc<u64>(1usize) in tr
    // Self-loop at offset 12 -> 0xC0 0x0C
    for k in 0usize..24usize { dns_b[k] = 0u8 }
    dns_b[5usize] = 1u8 // qdcount=1
    dns_b[12usize] = 192u8; dns_b[13usize] = 12u8
    let dl1: i32 = dissect_dns_query(dns_b, 0usize, 20usize, h_out)
    // 2-node cycle: 12 -> 14, 14 -> 12
    dns_b[12usize] = 192u8; dns_b[13usize] = 14u8
    dns_b[14usize] = 192u8; dns_b[15usize] = 12u8
    let dl2: i32 = dissect_dns_query(dns_b, 0usize, 20usize, h_out)
    // Valid compressed name: offset 12 has 0xC0 0x14 (ptr to 20), offset 20 has "\x03org\x00"
    dns_b[12usize] = 192u8; dns_b[13usize] = 20u8
    dns_b[14usize] = 0u8; dns_b[15usize] = 1u8; dns_b[16usize] = 0u8; dns_b[17usize] = 1u8
    dns_b[20usize] = 3u8; dns_b[21usize] = 111u8; dns_b[22usize] = 114u8; dns_b[23usize] = 103u8; dns_b[24usize] = 0u8
    let dl3: i32 = dissect_dns_query(dns_b, 0usize, 26usize, h_out)
    if dl1 >= 0i32 || dl2 >= 0i32 || dl3 != 1i32 {
      stderr_str("selftest[4]: DNS loop defense failed\n"); return 1i32
    }
    passed = passed + 1u64

    // Test 5: TLS ClientHello SNI extraction & truncation safety
    let mut tls_b = alloc<u8>(128usize) in tr
    let tlen: usize = write_tls_client_hello(tls_b, 0usize, "Phase.Test.ORG")
    let tr1: i32 = dissect_tls_sni(tls_b, 0usize, tlen, h_out)
    let h_upper: u64 = h_out[0usize]
    let tlen2: usize = write_tls_client_hello(tls_b, 0usize, "phase.test.org")
    let tr2: i32 = dissect_tls_sni(tls_b, 0usize, tlen2, h_out)
    let tr_trunc: i32 = dissect_tls_sni(tls_b, 0usize, 20usize, h_out)
    if tr1 != 1i32 || tr2 != 1i32 || h_upper != h_out[0usize] || tr_trunc != 0i32 {
      stderr_str("selftest[5]: TLS SNI failed\n"); return 1i32
    }
    passed = passed + 1u64

    // Test 6: Fail-closed PCAP v2.4 torture (truncated hdr, bad magic, bogus snaplen, caplen>origlen, trunc pkt)
    let mut bad = alloc<u8>(512usize) in tr
    let g1: i64 = generate_capture(bad, 512usize, 1usize, 1u64, 0u32)
    if g1 <= 24i64 { stderr_str("selftest[6]: gen1 failed\n"); return 1i32 }
    let e_trunc_h: i32 = run_analysis(bad, 12usize, 1usize, 50u64, 16u64, res1, tms)
    let e_trunc_p: i32 = run_analysis(bad, (g1 as usize) - 3usize, 1usize, 50u64, 16u64, res1, tms)
    // Corrupt magic
    let saved0: u8 = bad[0usize]
    bad[0usize] = 255u8
    let e_magic: i32 = run_analysis(bad, g1 as usize, 1usize, 50u64, 16u64, res1, tms)
    bad[0usize] = saved0
    // Bogus snaplen = 0
    wr_u32_le(bad, 16usize, 0u32)
    let e_snap: i32 = run_analysis(bad, g1 as usize, 1usize, 50u64, 16u64, res1, tms)
    wr_u32_le(bad, 16usize, 65535u32)
    // Bogus caplen > origlen
    wr_u32_le(bad, 32usize, 999u32)
    let e_cap: i32 = run_analysis(bad, g1 as usize, 1usize, 50u64, 16u64, res1, tms)
    if e_trunc_h == 0i32 || e_trunc_p == 0i32 || e_magic == 0i32 || e_snap == 0i32 || e_cap == 0i32 {
      stderr_str("selftest[6]: PCAP fail-closed missed corruption\n"); return 1i32
    }
    passed = passed + 1u64

    // Test 7: Fail-closed PCAPNG torture (bad endian, mismatched trailer, unaligned block, bad iface)
    let g2: i64 = generate_capture(bad, 512usize, 1usize, 1u64, 4u32)
    if g2 <= 48i64 { stderr_str("selftest[7]: gen2 failed\n"); return 1i32 }
    // Bad endian magic
    bad[8usize] = 0u8
    let ng_end: i32 = run_analysis(bad, g2 as usize, 1usize, 50u64, 16u64, res1, tms)
    bad[8usize] = 77u8
    // Mismatched SHB trailer
    wr_u32_le(bad, 24usize, 32u32)
    let ng_trl: i32 = run_analysis(bad, g2 as usize, 1usize, 50u64, 16u64, res1, tms)
    wr_u32_le(bad, 24usize, 28u32)
    // Unknown interface_id=9 in EPB at offset 48+8=56
    wr_u32_le(bad, 56usize, 9u32)
    let ng_if: i32 = run_analysis(bad, g2 as usize, 1usize, 50u64, 16u64, res1, tms)
    if ng_end == 0i32 || ng_trl == 0i32 || ng_if == 0i32 {
      stderr_str("selftest[7]: PCAPNG fail-closed missed corruption\n"); return 1i32
    }
    passed = passed + 1u64

    // Test 8: Empty capture (0 packets, valid header)
    let g0: i64 = generate_capture(bad, 512usize, 0usize, 1u64, 0u32)
    let r0p: i32 = run_analysis(bad, g0 as usize, 1usize, 50u64, 16u64, res1, tms)
    if r0p != PARSE_OK || res1[0usize] != 0u64 || res1[23usize] != splitmix64(0u64) {
      stderr_str("selftest[8]: empty capture failed\n"); return 1i32
    }
    passed = passed + 1u64
  }

  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;197;94m")
  stdout_str("PHASE_PCAP SELFTEST PASS"); stdout_esc(color, "[0m")
  stdout_str(" "); stdout_u64(passed); stdout_str("/"); stdout_u64(total); stdout_str("\n")
  0i32
}

// ============================================================================
// 9. Output Formatting & CLI Entrypoint
// ============================================================================

fn print_analysis_report(label: str, jobs: usize, res: &[u64], tms: &[u64], color: bool) -> ()
  requires res.len() >= 24usize
  requires tms.len() >= 3usize
{
  let parse_100: u64 = (tms[0usize] + 5000u64) / 10000u64
  let dis_100: u64 = (tms[1usize] + 5000u64) / 10000u64
  let tot_100: u64 = (tms[2usize] + 5000u64) / 10000u64
  let dt_ns: u64 = if tms[2usize] > 0u64 { tms[2usize] } else { 1u64 }
  let pps: u64 = (res[0usize] * 1000000000u64) / dt_ns

  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
  stdout_str(label); stdout_esc(color, "[0m")
  stdout_str(" format="); stdout_str(fmt_str(res[1usize] as u32))
  stdout_str(" jobs="); stdout_u64(jobs as u64)
  stdout_str(" pkts="); stdout_u64(res[0usize])
  stdout_str(" orig_bytes="); stdout_u64(res[2usize])
  stdout_str(" inner_ms="); stdout_fixed2(tot_100)
  stdout_str(" parse_ms="); stdout_fixed2(parse_100)
  stdout_str(" dissect_ms="); stdout_fixed2(dis_100)
  stdout_str(" pps="); stdout_u64(pps)
  stdout_str("\n")

  stdout_str("  l2_l4: vlan="); stdout_u64(res[3usize])
  stdout_str(" ipv4="); stdout_u64(res[4usize])
  stdout_str(" ipv6="); stdout_u64(res[5usize])
  stdout_str(" ipv6_ext="); stdout_u64(res[6usize])
  stdout_str(" tcp="); stdout_u64(res[7usize])
  stdout_str(" udp="); stdout_u64(res[8usize])
  stdout_str(" icmp="); stdout_u64(res[9usize])
  stdout_str(" icmpv6="); stdout_u64(res[10usize])
  stdout_str(" l3_bad="); stdout_u64(res[14usize])
  stdout_str("\n")

  stdout_str("  l7_flow: dns_q="); stdout_u64(res[11usize])
  stdout_str(" dns_bad="); stdout_u64(res[12usize])
  stdout_str(" tls_sni="); stdout_u64(res[13usize])
  stdout_str(" flows="); stdout_u64(res[15usize])
  stdout_str(" syn_flood="); stdout_u64(res[16usize])
  stdout_str(" port_scan="); stdout_u64(res[17usize])
  stdout_str("\n")

  stdout_str("  digests: pkt="); stdout_hex_u64(res[18usize])
  stdout_str(" dns="); stdout_hex_u64(res[19usize])
  stdout_str(" tls="); stdout_hex_u64(res[20usize])
  stdout_str(" flow="); stdout_hex_u64(res[21usize])
  stdout_str(" alert="); stdout_hex_u64(res[22usize])
  stdout_str(" total="); stdout_hex_u64(res[23usize])
  stdout_str("\n")
}

fn print_usage_err(msg: str) -> i32 {
  stderr_str("phase_pcap: "); stderr_str(msg); stderr_str("\n")
  stderr_str("usage: phase_pcap <selftest|gen|analyze|bench> [options]\n")
  2i32
}

fn main() -> i32 {
  let argc: usize = cli_arg_count() as usize
  if argc < 2usize {
    return print_usage_err("missing command")
  }

  let mut color: bool = !has_no_color_env()

  region mr {
    let mut cmd_b = alloc<u8>(64usize) in mr
    let clen: usize = cli_arg_bytes(1u64, cmd_b) as usize
    let mut abuf = alloc<u8>(256usize) in mr
    let mut path_b = alloc<u8>(512usize) in mr
    let mut path_len: usize = 0usize

    let mut jobs: usize = 1usize
    let mut n_pkts: usize = 1000000usize
    let mut seed: u64 = 42u64
    let mut fmt_mode: u32 = 0u32
    let mut syn_thresh: u64 = 50u64
    let mut scan_thresh: u64 = 16u64

    let is_selftest: bool = arg_eq(cmd_b, clen, "selftest")
    let is_gen: bool = arg_eq(cmd_b, clen, "gen")
    let is_analyze: bool = arg_eq(cmd_b, clen, "analyze")
    let is_bench: bool = arg_eq(cmd_b, clen, "bench")

    if !is_selftest && !is_gen && !is_analyze && !is_bench {
      return print_usage_err("unknown command")
    }

    let mut ai: usize = 2usize
    while ai < argc {
      let alen: usize = cli_arg_bytes(ai as u64, abuf) as usize
      if arg_eq(abuf, alen, "--no-color") {
        color = false
        ai = ai + 1usize
      } else if arg_eq(abuf, alen, "--jobs") {
        if ai + 1usize >= argc { return print_usage_err("missing value for --jobs") }
        let vlen: usize = cli_arg_bytes((ai + 1usize) as u64, abuf) as usize
        let v: i64 = parse_u64_ascii(abuf, 0usize, vlen)
        if v < 1i64 || v > 64i64 { return print_usage_err("--jobs must be 1..64") }
        jobs = v as usize
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--packets") {
        if ai + 1usize >= argc { return print_usage_err("missing value for --packets") }
        let vlen: usize = cli_arg_bytes((ai + 1usize) as u64, abuf) as usize
        let v: i64 = parse_u64_ascii(abuf, 0usize, vlen)
        if v < 0i64 || (v as usize) > MAX_PKTS { return print_usage_err("--packets out of range") }
        n_pkts = v as usize
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--seed") {
        if ai + 1usize >= argc { return print_usage_err("missing value for --seed") }
        let vlen: usize = cli_arg_bytes((ai + 1usize) as u64, abuf) as usize
        let v: i64 = parse_u64_ascii(abuf, 0usize, vlen)
        if v < 0i64 { return print_usage_err("invalid --seed") }
        seed = v as u64
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--syn-thresh") {
        if ai + 1usize >= argc { return print_usage_err("missing value for --syn-thresh") }
        let vlen: usize = cli_arg_bytes((ai + 1usize) as u64, abuf) as usize
        let v: i64 = parse_u64_ascii(abuf, 0usize, vlen)
        if v < 1i64 { return print_usage_err("invalid --syn-thresh") }
        syn_thresh = v as u64
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--scan-thresh") {
        if ai + 1usize >= argc { return print_usage_err("missing value for --scan-thresh") }
        let vlen: usize = cli_arg_bytes((ai + 1usize) as u64, abuf) as usize
        let v: i64 = parse_u64_ascii(abuf, 0usize, vlen)
        if v < 1i64 || v > 256i64 { return print_usage_err("invalid --scan-thresh") }
        scan_thresh = v as u64
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--format") {
        if ai + 1usize >= argc { return print_usage_err("missing value for --format") }
        let vlen: usize = cli_arg_bytes((ai + 1usize) as u64, abuf) as usize
        if arg_eq(abuf, vlen, "pcap-le") { fmt_mode = 0u32 }
        else if arg_eq(abuf, vlen, "pcap-be") { fmt_mode = 1u32 }
        else if arg_eq(abuf, vlen, "pcap-nsec-le") { fmt_mode = 2u32 }
        else if arg_eq(abuf, vlen, "pcap-nsec-be") { fmt_mode = 3u32 }
        else if arg_eq(abuf, vlen, "pcapng-le") { fmt_mode = 4u32 }
        else if arg_eq(abuf, vlen, "pcapng-be") { fmt_mode = 5u32 }
        else { return print_usage_err("unknown --format") }
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--out") || arg_eq(abuf, alen, "--file") {
        if ai + 1usize >= argc { return print_usage_err("missing path value") }
        path_len = cli_arg_bytes((ai + 1usize) as u64, path_b) as usize
        if path_len == 0usize || path_len >= 511usize { return print_usage_err("invalid path") }
        path_b[path_len] = 0u8
        ai = ai + 2usize
      } else if alen > 0usize && abuf[0usize] == 45u8 {
        return print_usage_err("unknown flag")
      } else {
        // Positional file argument for analyze/bench
        if path_len != 0usize { return print_usage_err("unexpected extra positional argument") }
        path_len = cli_arg_bytes(ai as u64, path_b) as usize
        if path_len == 0usize || path_len >= 511usize { return print_usage_err("invalid path") }
        path_b[path_len] = 0u8
        ai = ai + 1usize
      }
    }

    if is_selftest {
      return run_selftest(color)
    }

    if is_gen {
      if path_len == 0usize { return print_usage_err("gen requires --out <path>") }
      let cap: usize = 64usize + (n_pkts * 192usize)
      if cap > MAX_FILE_BYTES {
        stderr_str("phase_pcap gen: output exceeds max buffer cap\n")
        return 1i32
      }
      region gr {
        let mut out_b = alloc<u8>(cap) in gr
        let wlen: i64 = generate_capture(out_b, cap, n_pkts, seed, fmt_mode)
        if wlen < 0i64 {
          stderr_str("phase_pcap gen: generation buffer overflow\n")
          return 1i32
        }
        if (wlen as usize) > out_b.len() {
          stderr_str("phase_pcap gen: generation buffer overflow\n")
          return 1i32
        }
        let wr: i64 = write_file_all(path_b, out_b, wlen as usize)
        if wr < 0i64 {
          stderr_str("phase_pcap gen: failed to write output file\n")
          return 1i32
        }
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
        stdout_str("PHASE_PCAP GEN"); stdout_esc(color, "[0m")
        stdout_str(" packets="); stdout_u64(n_pkts as u64)
        stdout_str(" bytes="); stdout_u64(wlen as u64)
        stdout_str("\n")
      }
      return 0i32
    }

    if is_analyze || (is_bench && path_len > 0usize) {
      if path_len == 0usize { return print_usage_err("analyze requires <file>") }
      let fsz: i64 = get_file_size(path_b)
      if fsz < 0i64 {
        stderr_str("phase_pcap: cannot open capture file\n")
        return 1i32
      }
      let flen: usize = fsz as usize
      if flen > MAX_FILE_BYTES {
        stderr_str("phase_pcap: file exceeds 512 MiB cap\n")
        return 1i32
      }
      region fr {
        let alloc_sz: usize = if flen > 0usize { flen } else { 1usize }
        let mut fbuf = alloc<u8>(alloc_sz) in fr
        if flen > 0usize && flen <= fbuf.len() {
          let rr: i64 = read_file_exact(path_b, fbuf, flen)
          if rr < 0i64 {
            stderr_str("phase_pcap: failed reading capture file\n")
            return 1i32
          }
        }
        let mut res = alloc<u64>(24usize) in fr
        let mut tms = alloc<u64>(3usize) in fr
        let rc: i32 = run_analysis(fbuf, flen, jobs, syn_thresh, scan_thresh, res, tms)
        if rc != PARSE_OK {
          if rc == ERR_CAP_EXCEEDED {
            stderr_str("phase_pcap: capacity exceeded (ERR_CAP_EXCEEDED)\n")
          } else {
            stderr_str("phase_pcap: corrupt capture ("); stderr_str(err_str(rc)); stderr_str(")\n")
          }
          return 3i32
        }
        let lbl: str = if is_bench { "PHASE_PCAP BENCH" } else { "PHASE_PCAP ANALYZE" }
        print_analysis_report(lbl, jobs, res, tms, color)
      }
      return 0i32
    }

    // In-memory bench (when no --file is given)
    let cap: usize = 64usize + (n_pkts * 192usize)
    if cap > MAX_FILE_BYTES {
      stderr_str("phase_pcap bench: exceeds 512 MiB buffer cap\n")
      return 1i32
    }
    region br {
      let mut fbuf = alloc<u8>(cap) in br
      let wlen: i64 = generate_capture(fbuf, cap, n_pkts, seed, fmt_mode)
      if wlen < 0i64 {
        stderr_str("phase_pcap bench: generation failed\n")
        return 1i32
      }
      let mut res = alloc<u64>(24usize) in br
      let mut tms = alloc<u64>(3usize) in br
      let rc: i32 = run_analysis(fbuf, wlen as usize, jobs, syn_thresh, scan_thresh, res, tms)
      if rc != PARSE_OK {
        if rc == ERR_CAP_EXCEEDED {
          stderr_str("phase_pcap bench: capacity exceeded (ERR_CAP_EXCEEDED)\n")
        } else {
          stderr_str("phase_pcap bench: parse error ("); stderr_str(err_str(rc)); stderr_str(")\n")
        }
        return 3i32
      }
      print_analysis_report("PHASE_PCAP BENCH", jobs, res, tms, color)
    }
    return 0i32
  }
}
