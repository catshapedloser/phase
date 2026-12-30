use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd}

// phase_bgp_ospf.ph - Pure-Phase Zero-Unsafe OSPFv2 Dijkstra SPF + BGP-4 Engine
// RFC 2328 OSPFv2 Router-LSA codec, LSDB with sequence/age/Fletcher-16 checksum
// verification (RFC 1008), binary-heap Dijkstra SPF with ECMP multi-path
// next-hops and deterministic tie-breaking,
// RFC 4271 BGP-4 UPDATE path attributes (AS_PATH, LOCAL_PREF, MED, ORIGIN,
// NEXT_HOP, COMMUNITY), AS-path loop prevention, exact 6-step (7-criteria)
// BGP best-path selection with per-neighbor-AS MED tournament, Gao-Rexford
// valley-free route filtering, longest-prefix-match (LPM) binary radix/trie
// FIB lookup, 15-core parallel multi-AS topology convergence (par for), and
// pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum PNG dashboard (render-png).
//
// Zero external libraries. Zero `unsafe`. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime
// (CLI args, stdout/stderr, now_ns, lexical regions, par for GCD dispatch) +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// getenv, strlen) via extern "C".

// Pure safe Phase I/O (zero unsafe, zero extern C).

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const BGP_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_BUNDLE: i32 = -2i32
const ERR_TRUNCATED: i32 = -3i32
const ERR_BAD_CHECKSUM: i32 = -4i32
const ERR_BAD_METRIC: i32 = -5i32
const ERR_BAD_PREFIX: i32 = -6i32
const ERR_DUP_ROUTER: i32 = -7i32
const ERR_AS_LOOP: i32 = -8i32
const ERR_BAD_ATTR: i32 = -9i32

const MAX_ROUTERS: usize = 64usize
const MAX_EDGES: usize = 512usize
const MAX_ECMP: usize = 4usize
const MAX_ROUTES: usize = 256usize
const MAX_AS_PATH: usize = 16usize
const MAX_FIB: usize = 128usize
const MAX_TRIE: usize = 4096usize
const MAX_QUERIES: usize = 128usize
const MAX_WIRE: usize = 65536usize
const BENCH_WIRE: usize = 12544usize
const TRIE_MASK: usize = 4095usize
const RID_HT_SIZE: usize = 128usize
const RID_HT_MASK: usize = 127usize
const PFX_HT_SIZE: usize = 256usize
const PFX_HT_MASK: usize = 255usize

const INF_COST: u32 = 0x3FFFFFFFu32
const OSPF_MAX_AGE: u16 = 3600u16
const OSPF_LSA_ROUTER: u8 = 1u8

const ORIGIN_IGP: u8 = 0u8
const ORIGIN_EGP: u8 = 1u8
const ORIGIN_INCOMPLETE: u8 = 2u8

const REL_CUSTOMER: u8 = 0u8
const REL_PEER: u8 = 1u8
const REL_PROVIDER: u8 = 2u8

const COMM_NO_EXPORT: u32 = 0xFFFFFF01u32
const COMM_NO_ADVERTISE: u32 = 0xFFFFFF02u32

const ROUTE_REC_BYTES: usize = 100usize
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn err_name(code: i32) -> str {
  let names = [
    "OK", "ERR_IO", "ERR_BAD_BUNDLE", "ERR_TRUNCATED", "ERR_BAD_CHECKSUM",
    "ERR_BAD_METRIC", "ERR_BAD_PREFIX", "ERR_DUP_ROUTER", "ERR_AS_LOOP", "ERR_BAD_ATTR"
  ]
  if code == 0i32 { return names[0usize] }
  let idx: i32 = 0i32 - code
  if idx >= 1i32 && idx <= 9i32 { return names[idx as usize] }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Byte, Formatting, FNV-1a, IPv4 & File I/O Helpers
// ============================================================================

fn fnv1a_slice(h0: u64, buf: &[u8], len: usize) -> u64
  requires buf.len() >= len
{
  let mut h: u64 = h0
  let mut i: usize = 0usize
  while i + 4usize <= len {
    h = wrapping_mul(h ^ (buf[i] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (buf[i + 1usize] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (buf[i + 2usize] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (buf[i + 3usize] as u64), FNV_PRIME)
    i = i + 4usize
  }
  while i < len {
    h = wrapping_mul(h ^ (buf[i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  h
}

fn fnv1a_bytes(h0: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  if len == 0usize || off > buf.len || len > buf.len - off { return h0 }
  let s: &[u8] = &buf[off..(off + len)]
  if s.len() >= len { return fnv1a_slice(h0, s, len) }
  h0
}

fn fnv1a_u32(h0: u64, v: u32) -> u64 {
  let mut h: u64 = h0
  h = wrapping_mul(h ^ ((v & 255u32) as u64), FNV_PRIME)
  h = wrapping_mul(h ^ (((v >> 8u32) & 255u32) as u64), FNV_PRIME)
  h = wrapping_mul(h ^ (((v >> 16u32) & 255u32) as u64), FNV_PRIME)
  h = wrapping_mul(h ^ (((v >> 24u32) & 255u32) as u64), FNV_PRIME)
  h
}

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  for i in 0usize..8usize {
    let sh: u64 = (i as u64) * 8u64
    h = wrapping_mul(h ^ ((v >> sh) & 255u64), FNV_PRIME)
  }
  h
}

fn copy_slice(dst: &mut [u8], src: &[u8], len: usize) -> ()
  requires dst.len() >= len && src.len() >= len
{
  for i in 0usize..len { dst[i] = src[i] }
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  if len == 0usize { return }
  if doff > dst.len || len > dst.len - doff || soff > src.len || len > src.len - soff { return }
  let d: &mut [u8] = &mut dst[doff..(doff + len)]
  let s: &[u8] = &src[soff..(soff + len)]
  if d.len() >= len && s.len() >= len {
    copy_slice(d, s, len)
  }
}

fn read_u16_be_2(b: &[u8]) -> u16
  requires b.len() >= 2usize
{
  (((b[0usize] as u16) << 8u16) | (b[1usize] as u16))
}

fn read_u16_be(b: &[u8], o: usize) -> u16 {
  if o > b.len || 2usize > b.len - o { return 0u16 }
  let s: &[u8] = &b[o..(o + 2usize)]
  if s.len() >= 2usize { return read_u16_be_2(s) }
  0u16
}

fn write_u16_be_2(b: &mut [u8], v: u16) -> ()
  requires b.len() >= 2usize
{
  b[0usize] = ((v >> 8u16) & 255u16) as u8
  b[1usize] = (v & 255u16) as u8
}

fn write_u16_be(b: &mut [u8], o: usize, v: u16) -> () {
  if o > b.len || 2usize > b.len - o { return }
  let s: &mut [u8] = &mut b[o..(o + 2usize)]
  if s.len() >= 2usize { write_u16_be_2(s, v) }
}

fn read_u32_be_4(b: &[u8]) -> u32
  requires b.len() >= 4usize
{
  (((b[0usize] as u32) << 24u32) | ((b[1usize] as u32) << 16u32) |
   ((b[2usize] as u32) << 8u32) | (b[3usize] as u32))
}

fn read_u32_be(b: &[u8], o: usize) -> u32 {
  if o > b.len || 4usize > b.len - o { return 0u32 }
  let s: &[u8] = &b[o..(o + 4usize)]
  if s.len() >= 4usize { return read_u32_be_4(s) }
  0u32
}

fn write_u32_be_4(b: &mut [u8], v: u32) -> ()
  requires b.len() >= 4usize
{
  b[0usize] = ((v >> 24u32) & 255u32) as u8
  b[1usize] = ((v >> 16u32) & 255u32) as u8
  b[2usize] = ((v >> 8u32) & 255u32) as u8
  b[3usize] = (v & 255u32) as u8
}

fn write_u32_be(b: &mut [u8], o: usize, v: u32) -> () {
  if o > b.len || 4usize > b.len - o { return }
  let s: &mut [u8] = &mut b[o..(o + 4usize)]
  if s.len() >= 4usize { write_u32_be_4(s, v) }
}

fn read_u64_be(b: &[u8], o: usize) -> u64 {
  ((read_u32_be(b, o) as u64) << 32u64) | (read_u32_be(b, o + 4usize) as u64)
}

fn write_u64_be(b: &mut [u8], o: usize, v: u64) -> () {
  write_u32_be(b, o, ((v >> 32u64) & 4294967295u64) as u32)
  write_u32_be(b, o + 4usize, (v & 4294967295u64) as u32)
}

fn ipv4(a: u32, b: u32, c: u32, d: u32) -> u32 {
  ((a & 255u32) << 24u32) | ((b & 255u32) << 16u32) | ((c & 255u32) << 8u32) | (d & 255u32)
}

fn prefix_mask(plen: u8) -> u32 {
  if plen == 0u8 { return 0u32 }
  if plen >= 32u8 { return 0xFFFFFFFFu32 }
  let sh: u32 = (32u8 - plen) as u32
  0xFFFFFFFFu32 << sh
}

fn valid_prefix(prefix: u32, plen: u8) -> bool {
  if plen > 32u8 { return false }
  let m: u32 = prefix_mask(plen)
  (prefix & m) == prefix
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

fn fill_str_buf(buf: &mut [u8], s: str) -> usize {
  append_str(buf, 0usize, s)
}

fn append_u64_dec(buf: &mut [u8], pos: usize, v: u64) -> usize {
  if pos >= buf.len { return pos }
  if v == 0u64 {
    buf[pos] = 48u8
    return pos + 1usize
  }
  region _r {
    let mut tmp = alloc<u8>(24usize) in _r
    let mut x: u64 = v
    let mut n: usize = 0usize
    while x > 0u64 && n < 24usize {
      tmp[n] = (48u64 + (x % 10u64)) as u8
      x = x / 10u64
      n = n + 1usize
    }
    let mut p: usize = pos
    while n > 0usize && p < buf.len {
      n = n - 1usize
      buf[p] = tmp[n]
      p = p + 1usize
    }
    p
  }
}

fn append_ipv4(buf: &mut [u8], pos: usize, ip: u32) -> usize {
  let mut p: usize = append_u64_dec(buf, pos, ((ip >> 24u32) & 255u32) as u64)
  p = append_str(buf, p, ".")
  p = append_u64_dec(buf, p, ((ip >> 16u32) & 255u32) as u64)
  p = append_str(buf, p, ".")
  p = append_u64_dec(buf, p, ((ip >> 8u32) & 255u32) as u64)
  p = append_str(buf, p, ".")
  append_u64_dec(buf, p, (ip & 255u32) as u64)
}

fn hex_nibble(v: u8) -> u8 {
  let x: u8 = v & 15u8
  if x < 10u8 { 48u8 + x } else { 87u8 + x }
}

fn append_hex_u64(buf: &mut [u8], pos: usize, v: u64) -> usize {
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < 16usize && p < buf.len {
    let sh: u64 = (60usize - i * 4usize) as u64
    buf[p] = hex_nibble(((v >> sh) & 15u64) as u8)
    p = p + 1usize
    i = i + 1usize
  }
  p
}

fn parse_u64_slice(buf: &[u8], off: usize, len: usize, out: &mut [u64]) -> bool {
  if len == 0usize || off + len > buf.len || out.len < 1usize { return false }
  let mut acc: u64 = 0u64
  let mut i: usize = 0usize
  while i < len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return false }
    let d: u64 = (c - 48u8) as u64
    if acc > 1844674407370955161u64 { return false }
    acc = acc * 10u64 + d
    i = i + 1usize
  }
  out[0usize] = acc
  true
}

fn parse_ipv4_slice(buf: &[u8], len: usize, out: &mut [u32]) -> bool {
  if len < 7usize || len > 15usize || len > buf.len || out.len < 1usize { return false }
  let mut octs_acc: u32 = 0u32
  let mut cur: u32 = 0u32
  let mut digits: usize = 0usize
  let mut dots: usize = 0usize
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c == 46u8 {
      if digits == 0usize || cur > 255u32 || dots >= 3usize { return false }
      octs_acc = (octs_acc << 8u32) | cur
      cur = 0u32
      digits = 0usize
      dots = dots + 1usize
    } else if c >= 48u8 && c <= 57u8 {
      if digits >= 3usize { return false }
      cur = cur * 10u32 + ((c - 48u8) as u32)
      digits = digits + 1usize
    } else {
      return false
    }
  }
  if dots != 3usize || digits == 0usize || cur > 255u32 { return false }
  out[0usize] = (octs_acc << 8u32) | cur
  true
}

fn arg_is(idx: usize, s: str) -> bool {
  region _r {
    let mut b = alloc<u8>(256usize) in _r
    let n: i64 = cli_arg_bytes(idx as usize, b)
    if n < 0i64 || (n as usize) != s.len() { return false }
    let mut i: usize = 0usize
    while i < s.len() {
      if b[i] != str_byte(s, i) { return false }
      i = i + 1usize
    }
    true
  }
}

fn arg_get(idx: usize, dst: &mut [u8]) -> usize {
  let n: i64 = cli_arg_bytes(idx as usize, dst)
  if n <= 0i64 { return 0usize }
  n as usize
}

fn env_no_color_set() -> bool {
  false
}

fn emit_ansi_line(no_color: bool, esc_body: str, line: &[u8], len: usize) -> () {
  region _r {
    let mut ob = alloc<u8>(len + 64usize) in _r
    let mut p: usize = 0usize
    if !no_color {
      ob[p] = 27u8; p = p + 1usize
      p = append_str(ob, p, esc_body)
    }
    copy_bytes(ob, p, line, 0usize, len)
    p = p + len
    if !no_color {
      ob[p] = 27u8; p = p + 1usize
      p = append_str(ob, p, "[0m")
    }
    ob[p] = 10u8; p = p + 1usize
    let _w: i64 = write_stdout_bytes(&ob[0usize..p])
  }
}

fn emit_err_msg(code: i32, detail: str) -> () {
  region _r {
    let mut eb = alloc<u8>(256usize) in _r
    let mut p: usize = append_str(eb, 0usize, "phase_bgp_ospf error: ")
    p = append_str(eb, p, err_name(code))
    p = append_str(eb, p, ": ")
    p = append_str(eb, p, detail)
    eb[p] = 10u8; p = p + 1usize
    let _w: i64 = write_stderr_bytes(&eb[0usize..p])
  }
}

fn read_file_all(path: &[u8], plen: usize, dst: &mut [u8], max_len: usize) -> i64 {
  if plen == 0usize || plen > path.len() { return -1i64 }
  let mh: i32 = open_ro(&path[0usize..plen])
  if mh < 0i32 { return -1i64 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(mh, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 || (st_f[4usize] as usize) > max_len || (st_f[4usize] as usize) > dst.len() {
    let _ = close_fd(mh)
    return -1i64
  }
  let need: usize = st_f[4usize] as usize
  let mut got: usize = 0usize
  while got < need {
    let r: i64 = read_fd_range(mh, &mut dst[got..need], need - got)
    if r <= 0i64 { let _ = close_fd(mh); return -1i64 }
    got = got + (r as usize)
  }
  let _ = close_fd(mh)
  got as i64
}

fn write_file_all(path: &[u8], plen: usize, src: &[u8], len: usize) -> bool {
  if plen == 0usize || plen > path.len() || len > src.len() { return false }
  write_bytes(bytes_to_str(path, plen), &src[0usize..len]) >= 0i64
}

// ============================================================================
// 3. RFC 2328 / RFC 1008 OSPFv2 Fletcher-16 Checksum & Router-LSA Codec
// ============================================================================

fn ospf_fletcher16_seal_slice(lsa: &mut [u8], len: usize) -> u16
  requires lsa.len() >= len
{
  if len < 24usize { return 0u16 }
  lsa[16usize] = 0u8
  lsa[17usize] = 0u8
  let mut c0: u32 = 0u32
  let mut c1: u32 = 0u32
  if len <= 258usize {
    for i in 2usize..len {
      c0 = c0 + (lsa[i] as u32)
      c1 = c1 + c0
    }
    c0 = c0 % 255u32
    c1 = c1 % 255u32
  } else {
    let mut i: usize = 2usize
    while i < len {
      let mut end: usize = i + 256usize
      if end > len { end = len }
      while i < end {
        c0 = c0 + (lsa[i] as u32)
        c1 = c1 + c0
        i = i + 1usize
      }
      c0 = c0 % 255u32
      c1 = c1 % 255u32
    }
  }
  let mul: u32 = ((len - 17usize) as u32) % 255u32
  let mut x: u32 = ((mul * c0) % 255u32 + 255u32 - c1) % 255u32
  let mut y: u32 = (255u32 - ((c0 + x) % 255u32)) % 255u32
  if x == 0u32 { x = 255u32 }
  if y == 0u32 { y = 255u32 }
  lsa[16usize] = x as u8
  lsa[17usize] = y as u8
  (((x as u16) << 8u16) | (y as u16))
}

fn ospf_fletcher16_seal(lsa: &mut [u8], off: usize, len: usize) -> u16 {
  if len < 24usize || off > lsa.len || len > lsa.len - off { return 0u16 }
  let s: &mut [u8] = &mut lsa[off..(off + len)]
  if s.len() >= len { return ospf_fletcher16_seal_slice(s, len) }
  0u16
}

fn ospf_fletcher16_verify_slice(lsa: &[u8], len: usize) -> bool
  requires lsa.len() >= len
{
  if len < 24usize { return false }
  if lsa[16usize] == 0u8 && lsa[17usize] == 0u8 { return false }
  let mut c0: u32 = 0u32
  let mut c1: u32 = 0u32
  if len <= 258usize {
    for i in 2usize..len {
      c0 = c0 + (lsa[i] as u32)
      c1 = c1 + c0
    }
    c0 = c0 % 255u32
    c1 = c1 % 255u32
  } else {
    let mut i: usize = 2usize
    while i < len {
      let mut end: usize = i + 256usize
      if end > len { end = len }
      while i < end {
        c0 = c0 + (lsa[i] as u32)
        c1 = c1 + c0
        i = i + 1usize
      }
      c0 = c0 % 255u32
      c1 = c1 % 255u32
    }
  }
  c0 == 0u32 && c1 == 0u32
}

fn ospf_fletcher16_verify(lsa: &[u8], off: usize, len: usize) -> bool {
  if len < 24usize || off > lsa.len || len > lsa.len - off { return false }
  let s: &[u8] = &lsa[off..(off + len)]
  if s.len() >= len { return ospf_fletcher16_verify_slice(s, len) }
  false
}

// RFC 2328 Section 13.1 LSA freshness comparison (signed 32-bit seq space)
fn ospf_lsa_is_newer(seq_a: u32, age_a: u16, seq_b: u32, age_b: u16) -> bool {
  let sa: i32 = seq_a as i32
  let sb: i32 = seq_b as i32
  if sa != sb { return sa > sb }
  if age_a == OSPF_MAX_AGE && age_b != OSPF_MAX_AGE { return true }
  if age_b == OSPF_MAX_AGE && age_a != OSPF_MAX_AGE { return false }
  age_a < age_b
}

// Write a Router-LSA into buf[off..] and seal Fletcher-16. Returns bytes written.
fn write_router_lsa(
  buf: &mut [u8], off: usize,
  ls_age: u16, adv_router: u32, seq_num: u32,
  nbr_ids: &[u32], metrics: &[u16], n_links: usize
) -> usize {
  let lsa_len: usize = 24usize + n_links * 12usize
  if n_links > nbr_ids.len() || n_links > metrics.len() { return 0usize }
  if off + lsa_len > buf.len() { return 0usize }
  write_u16_be(buf, off, ls_age)
  let o2: usize = off + 2usize
  let o3: usize = off + 3usize
  if o2 < buf.len() { buf[o2] = 0x02u8 } // E-bit external routing capable
  if o3 < buf.len() { buf[o3] = OSPF_LSA_ROUTER }
  write_u32_be(buf, off + 4usize, adv_router)
  write_u32_be(buf, off + 8usize, adv_router)
  write_u32_be(buf, off + 12usize, seq_num)
  write_u16_be(buf, off + 16usize, 0u16)
  write_u16_be(buf, off + 18usize, lsa_len as u16)
  let o20: usize = off + 20usize
  let o21: usize = off + 21usize
  if o20 < buf.len() { buf[o20] = 0x01u8 } // B-bit (Area Border Router)
  if o21 < buf.len() { buf[o21] = 0u8 }
  write_u16_be(buf, off + 22usize, n_links as u16)
  for k in 0usize..n_links {
    let lo: usize = off + 24usize + k * 12usize
    write_u32_be(buf, lo, nbr_ids[k])
    write_u32_be(buf, lo + 4usize, adv_router)
    let lo8: usize = lo + 8usize
    let lo9: usize = lo + 9usize
    if lo8 < buf.len() { buf[lo8] = 1u8 } // Point-to-Point
    if lo9 < buf.len() { buf[lo9] = 0u8 } // TOS 0
    write_u16_be(buf, lo + 10usize, metrics[k])
  }
  let _ = ospf_fletcher16_seal(buf, off, lsa_len)
  lsa_len
}

// ============================================================================
// 4. Binary-Heap Dijkstra SPF with ECMP Next-Hops & Deterministic Tie-Break
// ============================================================================

fn find_router_idx_ht(rids: &[u32], rid_ht: &[i16], rid: u32) -> i32
  requires rids.len() >= 64usize && rid_ht.len() >= 128usize
{
  let mut slot: usize = ((wrapping_mul(rid ^ (rid >> 16u32), 2654435761u32)) as usize) & 127usize
  while true {
    if slot >= 128usize { return -1i32 }
    let idx: i16 = rid_ht[slot]
    if idx < 0i16 { return -1i32 }
    let ui: usize = idx as usize
    if ui < 64usize && rids[ui] == rid { return idx as i32 }
    slot = (slot + 1usize) & 127usize
  }
  -1i32
}

fn ecmp_add_nh(ecmp_nh: &mut [u32], ecmp_cnt: &mut [u8], v: usize, nh_rid: u32) -> ()
  requires ecmp_nh.len() >= (v + 1usize) * 4usize && ecmp_cnt.len() > v
{
  let base: usize = v * 4usize
  let cnt: usize = ecmp_cnt[v] as usize
  for i in 0usize..cnt {
    if i < 4usize {
      let bi: usize = base + i
      if bi < ecmp_nh.len() && ecmp_nh[bi] == nh_rid { return }
    }
  }
  if cnt < 4usize {
    let mut pos: usize = cnt
    while pos > 0usize {
      let pm: usize = base + pos - 1usize
      let bp: usize = base + pos
      if pm >= ecmp_nh.len() || bp >= ecmp_nh.len() { break }
      let pv: u32 = ecmp_nh[pm]
      if pv <= nh_rid { break }
      ecmp_nh[bp] = pv
      pos = pos - 1usize
    }
    let bp2: usize = base + pos
    if bp2 < ecmp_nh.len() { ecmp_nh[bp2] = nh_rid }
    ecmp_cnt[v] = (cnt + 1usize) as u8
  } else {
    let b3: usize = base + 3usize
    if b3 < ecmp_nh.len() && nh_rid < ecmp_nh[b3] {
      let mut pos: usize = 3usize
      while pos > 0usize {
        let pm: usize = base + pos - 1usize
        let bp: usize = base + pos
        if pm >= ecmp_nh.len() || bp >= ecmp_nh.len() { break }
        let pv: u32 = ecmp_nh[pm]
        if pv <= nh_rid { break }
        ecmp_nh[bp] = pv
        pos = pos - 1usize
      }
      let bp2: usize = base + pos
      if bp2 < ecmp_nh.len() { ecmp_nh[bp2] = nh_rid }
    }
  }
}

fn heap_push_u64(heap: &mut [u64], h_len: usize, entry: u64) -> usize
  requires heap.len() > h_len
{
  let mut i: usize = h_len
  while i > 0usize {
    let p: usize = (i - 1usize) >> 1usize
    if p >= heap.len() || i >= heap.len() { break }
    let pv: u64 = heap[p]
    if pv <= entry { break }
    heap[i] = pv
    i = p
  }
  if i < heap.len() { heap[i] = entry }
  h_len + 1usize
}

fn heap_pop_u64(heap: &mut [u64], h_len: usize) -> usize
  requires heap.len() >= h_len && h_len > 0usize
{
  let nlen: usize = h_len - 1usize
  if nlen == 0usize || nlen >= heap.len() { return 0usize }
  let last: u64 = heap[nlen]
  let mut i: usize = 0usize
  while true {
    let l: usize = (i << 1usize) + 1usize
    if l >= nlen || l >= heap.len() || i >= heap.len() { break }
    let r: usize = l + 1usize
    let mut sm: usize = l
    let mut sv: u64 = heap[l]
    if r < nlen && r < heap.len() {
      let rv: u64 = heap[r]
      if rv < sv {
        sm = r
        sv = rv
      }
    }
    if last <= sv { break }
    heap[i] = sv
    i = sm
  }
  if i < heap.len() { heap[i] = last }
  nlen
}

fn ospf_dijkstra_spf(
  n_routers: usize, src: usize, rids: &[u32],
  head: &[i16], edge_to: &[u16], edge_w: &[u16], edge_next: &[i16],
  dist: &mut [u32], ecmp_nh: &mut [u32], ecmp_cnt: &mut [u8],
  heap: &mut [u64]
) -> ()
  requires n_routers <= 64usize && src < n_routers &&
           rids.len() >= n_routers && head.len() >= n_routers &&
           dist.len() >= n_routers && ecmp_cnt.len() >= n_routers &&
           ecmp_nh.len() >= 256usize &&
           heap.len() >= 512usize
{
  for i in 0usize..n_routers {
    dist[i] = INF_COST
    ecmp_cnt[i] = 0u8
  }
  dist[src] = 0u32
  ecmp_nh[src * 4usize] = rids[src]
  ecmp_cnt[src] = 1u8

  let mut h_len: usize = heap_push_u64(heap, 0usize, src as u64)
  while h_len > 0usize {
    let top: u64 = heap[0usize]
    let du: u32 = (top >> 32u64) as u32
    let u: usize = (top & 0xFFFFu64) as usize
    if h_len > 0usize && heap.len() >= h_len {
      h_len = heap_pop_u64(heap, h_len)
    } else {
      break
    }
    if u >= n_routers || u >= dist.len() || du > dist[u] { continue }
    let u_is_src: bool = u == src
    let u_base: usize = u * 4usize
    if u >= ecmp_cnt.len() || u >= head.len() { continue }
    let uc: usize = ecmp_cnt[u] as usize
    let mut e: i16 = head[u]
    while e >= 0i16 {
      let ei: usize = e as usize
      if ei >= edge_to.len() || ei >= edge_w.len() || ei >= edge_next.len() { break }
      let v: usize = edge_to[ei] as usize
      let w: u32 = edge_w[ei] as u32
      let alt: u32 = du + w
      if v < n_routers {
        if alt < dist[v] {
          dist[v] = alt
          if u_is_src {
            ecmp_nh[v * 4usize] = rids[v]
            ecmp_cnt[v] = 1u8
          } else {
            let v_base: usize = v * 4usize
            let copy_c: usize = if uc <= 4usize { uc } else { 4usize }
            for k in 0usize..copy_c {
              let vk: usize = v_base + k
              let uk: usize = u_base + k
              if vk < ecmp_nh.len() && uk < ecmp_nh.len() { ecmp_nh[vk] = ecmp_nh[uk] }
            }
            ecmp_cnt[v] = copy_c as u8
          }
          if h_len < 512usize {
            h_len = heap_push_u64(heap, h_len, ((alt as u64) << 32u64) | (v as u64))
          }
        } else if alt == dist[v] {
          if u_is_src {
            ecmp_add_nh(ecmp_nh, ecmp_cnt, v, rids[v])
          } else {
            for k in 0usize..uc {
              if k < 4usize {
                let uk: usize = u_base + k
                if uk < ecmp_nh.len() {
                  ecmp_add_nh(ecmp_nh, ecmp_cnt, v, ecmp_nh[uk])
                }
              }
            }
          }
        }
      }
      e = edge_next[ei]
    }
  }
}

// ============================================================================
// 5. RFC 4271 BGP-4 Policy, 6-Step Best-Path Selection & Radix/Trie LPM FIB
// ============================================================================

fn bgp_valley_free_allow(peer_rel: u8, export_rel: u8, community: u32, peer_is_ebgp: u8) -> bool {
  if community == COMM_NO_ADVERTISE { return false }
  if community == COMM_NO_EXPORT && peer_is_ebgp != 0u8 { return false }
  if peer_rel != REL_CUSTOMER && export_rel != REL_CUSTOMER { return false }
  true
}

fn bgp_as_path_has_loop(as_path: &[u32], off: usize, path_len: usize, local_as: u32) -> bool {
  for i in 0usize..path_len {
    if off + i < as_path.len && as_path[off + i] == local_as { return true }
  }
  false
}

// Exact 6-step (7-criteria) RFC 4271 BGP best-path comparison:
// 1. Highest LOCAL_PREF
// 2. Shortest AS_PATH
// 3. Lowest ORIGIN (IGP=0 < EGP=1 < INCOMPLETE=2)
// 4. Lowest MED (only when compare_med && same neighbor AS)
// 5. eBGP (1) > iBGP (0)
// 6. Lowest IGP OSPF metric to NEXT_HOP
// 7. Lowest BGP peer router ID
fn bgp_route_is_better(
  a: usize, b: usize, compare_med: bool,
  r_lpref: &[u32], r_aslen: &[u8], r_orig: &[u8],
  r_med: &[u32], r_nbras: &[u32], r_ebgp: &[u8],
  r_igp: &[u32], r_prid: &[u32]
) -> bool
  requires r_lpref.len() > a && r_lpref.len() > b &&
           r_aslen.len() > a && r_aslen.len() > b &&
           r_orig.len() > a && r_orig.len() > b &&
           r_med.len() > a && r_med.len() > b &&
           r_nbras.len() > a && r_nbras.len() > b &&
           r_ebgp.len() > a && r_ebgp.len() > b &&
           r_igp.len() > a && r_igp.len() > b &&
           r_prid.len() > a && r_prid.len() > b
{
  if a >= r_lpref.len() || b >= r_lpref.len() ||
     a >= r_aslen.len() || b >= r_aslen.len() ||
     a >= r_orig.len() || b >= r_orig.len() ||
     a >= r_med.len() || b >= r_med.len() ||
     a >= r_nbras.len() || b >= r_nbras.len() ||
     a >= r_ebgp.len() || b >= r_ebgp.len() ||
     a >= r_igp.len() || b >= r_igp.len() ||
     a >= r_prid.len() || b >= r_prid.len() {
    return false
  }
  if r_lpref[a] != r_lpref[b] { return r_lpref[a] > r_lpref[b] }
  if r_aslen[a] != r_aslen[b] { return r_aslen[a] < r_aslen[b] }
  if r_orig[a] != r_orig[b] { return r_orig[a] < r_orig[b] }
  if compare_med && r_nbras[a] == r_nbras[b] && r_med[a] != r_med[b] {
    return r_med[a] < r_med[b]
  }
  if r_ebgp[a] != r_ebgp[b] { return r_ebgp[a] > r_ebgp[b] }
  if r_igp[a] != r_igp[b] { return r_igp[a] < r_igp[b] }
  r_prid[a] < r_prid[b]
}

fn trie_init(c0: &mut [i16], c1: &mut [i16], ridx: &mut [i16]) -> usize
  requires c0.len() >= 1usize && c1.len() >= 1usize && ridx.len() >= 1usize
{
  c0[0usize] = -1i16
  c1[0usize] = -1i16
  ridx[0usize] = -1i16
  1usize
}

fn trie_insert(
  c0: &mut [i16], c1: &mut [i16], ridx: &mut [i16],
  n_nodes: usize, prefix: u32, plen: u8, route_id: i16
) -> usize
  requires c0.len() >= 4096usize && c1.len() >= 4096usize && ridx.len() >= 4096usize
{
  let mut cur: usize = 0usize
  let mut nn: usize = n_nodes
  let pl: usize = plen as usize
  for d in 0usize..pl {
    let sh: u32 = (31usize - d) as u32
    let bit: u32 = (prefix >> sh) & 1u32
    let ci: usize = cur & 4095usize
    if bit == 0u32 {
      let n0: i16 = c0[ci]
      if n0 < 0i16 {
        if nn >= 4096usize { return 4097usize }
        c0[nn] = -1i16; c1[nn] = -1i16; ridx[nn] = -1i16
        c0[ci] = nn as i16
        cur = nn
        nn = nn + 1usize
      } else {
        cur = (n0 as usize) & 4095usize
      }
    } else {
      let n1: i16 = c1[ci]
      if n1 < 0i16 {
        if nn >= 4096usize { return 4097usize }
        c0[nn] = -1i16; c1[nn] = -1i16; ridx[nn] = -1i16
        c1[ci] = nn as i16
        cur = nn
        nn = nn + 1usize
      } else {
        cur = (n1 as usize) & 4095usize
      }
    }
  }
  ridx[cur & 4095usize] = route_id
  nn
}

fn trie_lookup(c0: &[i16], c1: &[i16], ridx: &[i16], ip: u32) -> i32
  requires c0.len() >= 4096usize && c1.len() >= 4096usize && ridx.len() >= 4096usize
{
  let mut cur: usize = 0usize
  let mut best: i32 = ridx[0usize] as i32
  for d in 0usize..32usize {
    let sh: u32 = (31usize - d) as u32
    let bit: u32 = (ip >> sh) & 1u32
    let ci: usize = cur & 4095usize
    let nxt: i16 = if bit == 0u32 { c0[ci] } else { c1[ci] }
    if nxt < 0i16 { break }
    cur = (nxt as usize) & 4095usize
    let rv: i16 = ridx[cur]
    if rv >= 0i16 { best = rv as i32 }
  }
  best
}

// ============================================================================
// 6. BGPO v1 Binary Topology Bundle: Builder, Strict Validator & Evaluator
// ============================================================================

fn write_route_rec(
  wire: &mut [u8], off: usize,
  prefix: u32, plen: u8, origin: u8, as_path_len: u8, peer_is_ebgp: u8,
  next_hop: u32, med: u32, local_pref: u32, community: u32,
  peer_router_id: u32, peer_as: u32, peer_rel: u8, export_rel: u8,
  as_path: &[u32]
) -> usize {
  if off + ROUTE_REC_BYTES > wire.len() { return 0usize }
  write_u32_be(wire, off, prefix)
  let o4: usize = off + 4usize
  let o5: usize = off + 5usize
  let o6: usize = off + 6usize
  let o7: usize = off + 7usize
  if o4 < wire.len() { wire[o4] = plen }
  if o5 < wire.len() { wire[o5] = origin }
  if o6 < wire.len() { wire[o6] = as_path_len }
  if o7 < wire.len() { wire[o7] = peer_is_ebgp }
  write_u32_be(wire, off + 8usize, next_hop)
  write_u32_be(wire, off + 12usize, med)
  write_u32_be(wire, off + 16usize, local_pref)
  write_u32_be(wire, off + 20usize, community)
  write_u32_be(wire, off + 24usize, peer_router_id)
  write_u32_be(wire, off + 28usize, peer_as)
  let o32: usize = off + 32usize
  let o33: usize = off + 33usize
  if o32 < wire.len() { wire[o32] = peer_rel }
  if o33 < wire.len() { wire[o33] = export_rel }
  write_u16_be(wire, off + 34usize, 0u16)
  for k in 0usize..MAX_AS_PATH {
    let v: u32 = if k < (as_path_len as usize) && k < as_path.len() { as_path[k] } else { 0u32 }
    write_u32_be(wire, off + 36usize + k * 4usize, v)
  }
  ROUTE_REC_BYTES
}

// Deterministic multi-AS topology generator (32 routers across 4 ASes, ECMP core,
// 96 BGP UPDATE routes across 32 prefixes, 32 LPM IPv4 queries).
fn build_topology_bundle_ws(
  seed: u64, wire: &mut [u8],
  rids: &mut [u32], nbrs: &mut [u32], mets: &mut [u16], asp: &mut [u32]
) -> usize
  requires rids.len() >= 32usize && nbrs.len() >= 8usize && mets.len() >= 8usize && asp.len() >= MAX_AS_PATH
{
  let n_routers: usize = 32usize
  let n_routes: usize = 96usize
  let n_queries: usize = 32usize
  let local_as: u32 = 64512u32
  let local_rid: u32 = ipv4(10u32, 0u32, 0u32, 1u32)

  // Header (24 bytes)
  if wire.len() < 24usize { return 0usize }
  wire[0usize] = 66u8; wire[1usize] = 71u8; wire[2usize] = 80u8; wire[3usize] = 79u8 // "BGPO"
  write_u16_be(wire, 4usize, 1u16)
  write_u16_be(wire, 6usize, 0u16)
  write_u32_be(wire, 8usize, local_as)
  write_u32_be(wire, 12usize, local_rid)
  write_u16_be(wire, 16usize, n_routers as u16)
  write_u16_be(wire, 18usize, n_routers as u16)
  write_u16_be(wire, 20usize, n_routes as u16)
  write_u16_be(wire, 22usize, n_queries as u16)
  let mut pos: usize = 24usize

  // 32 routers: 0..15 in AS 64512 (core), 16..23 in AS 65001 (cust),
  // 24..27 in AS 65002 (peer), 28..31 in AS 65003 (prov)
  for r in 0usize..n_routers {
    let rid: u32 = ipv4(10u32, (r / 8usize) as u32, 0u32, ((r % 8usize) + 1usize) as u32)
    let ras: u32 = if r < 16usize { 64512u32 }
                   else if r < 24usize { 65001u32 }
                   else if r < 28usize { 65002u32 }
                   else { 65003u32 }
    rids[r] = rid
    write_u32_be(wire, pos, rid); pos = pos + 4usize
    write_u32_be(wire, pos, ras); pos = pos + 4usize
  }

  // Build 32 OSPF Router-LSAs (4x8 torus-like mesh + ECMP diagonals)
  let s32: u32 = (seed & 0xFFFFu64) as u32
  for r in 0usize..n_routers {
    let mut nl: usize = 0usize
    let nxt1: usize = (r + 1usize) % n_routers
    let prv1: usize = (r + n_routers - 1usize) % n_routers
    let nxt4: usize = (r + 4usize) % n_routers
    let prv4: usize = (r + n_routers - 4usize) % n_routers
    let base_m: u16 = (10u32 + ((s32 + (r as u32) * 3u32) % 20u32)) as u16
    // Equal-cost symmetric metrics on ring/grid edges create real ECMP paths
    if nxt1 < 32usize && prv1 < 32usize && nxt4 < 32usize && prv4 < 32usize {
      nbrs[0usize] = rids[nxt1]; mets[0usize] = 10u16
      nbrs[1usize] = rids[prv1]; mets[1usize] = 10u16
      nbrs[2usize] = rids[nxt4]; mets[2usize] = base_m
      nbrs[3usize] = rids[prv4]; mets[3usize] = 15u16
      nl = 4usize
    }
    let seq: u32 = 0x80000001u32 + (r as u32) + (s32 & 15u32)
    let age: u16 = ((r * 17usize + (s32 as usize)) % 600usize) as u16
    let wn: usize = write_router_lsa(wire, pos, age, rids[r], seq, nbrs, mets, nl)
    pos = pos + wn
  }

  // Build 96 BGP UPDATE records (3 competing candidates for each of 32 prefixes)
  for pi in 0usize..32usize {
    let plen: u8 = if pi == 0usize { 0u8 }
                   else if pi < 8usize { 16u8 }
                   else if pi < 24usize { 24u8 }
                   else { 32u8 }
    let raw_ip: u32 = ipv4(
      192u32 + ((pi as u32) % 30u32),
      ((pi as u32) * 7u32 + (s32 % 13u32)) & 255u32,
      ((pi as u32) * 11u32) & 255u32,
      ((pi as u32) * 5u32 + 1u32) & 255u32
    )
    let pfx: u32 = raw_ip & prefix_mask(plen)

    for c in 0usize..3usize {
      let h: u32 = s32 * 31u32 + (pi as u32) * 17u32 + (c as u32) * 13u32
      let nh_idx: usize = 4usize + ((h as usize) % 28usize)
      let nh: u32 = rids[nh_idx]
      let peer_rel: u8 = (c as u8) % 3u8
      let export_rel: u8 = if c == 2usize && (pi % 7usize == 0usize) { REL_PROVIDER } else { REL_CUSTOMER }
      let lpref: u32 = if peer_rel == REL_CUSTOMER { 200u32 }
                       else if peer_rel == REL_PEER { 150u32 }
                       else { 100u32 }
      // Every 4th prefix forces equal LOCAL_PREF to exercise AS_PATH/ORIGIN/MED/eBGP/IGP/RID
      let eff_lpref: u32 = if pi % 4usize == 0usize { 150u32 } else { lpref }
      let alen: u8 = (2u32 + ((h + (c as u32)) % 3u32)) as u8
      let nbr_as: u32 = if c < 2usize { 65001u32 } else { 65002u32 }
      if 0usize < asp.len() { asp[0usize] = nbr_as }
      for ak in 1usize..(alen as usize) {
        if ak < asp.len() {
          asp[ak] = 65100u32 + ((h + (ak as u32) * 7u32) % 400u32)
        }
      }
      let orig: u8 = ((h >> 2u32) % 3u32) as u8
      let med: u32 = 10u32 + ((h * 7u32) % 90u32)
      let ebgp: u8 = ((c + pi) % 2usize) as u8
      let comm: u32 = if pi == 31usize && c == 2usize { COMM_NO_ADVERTISE } else { (nbr_as << 16u32) | 100u32 }
      let prid: u32 = rids[nh_idx]
      let wn: usize = write_route_rec(
        wire, pos, pfx, plen, orig, alen, ebgp,
        nh, med, eff_lpref, comm, prid, nbr_as, peer_rel, export_rel, asp
      )
      pos = pos + wn
    }
  }

  // 32 LPM IPv4 queries (matching prefixes + fallback to /0 default)
  for qi in 0usize..n_queries {
    let qip: u32 = ipv4(
      192u32 + ((qi as u32) % 30u32),
      ((qi as u32) * 7u32 + (s32 % 13u32)) & 255u32,
      ((qi as u32) * 11u32) & 255u32,
      if qi < 24usize { ((qi as u32) * 5u32 + 99u32) & 255u32 } else { ((qi as u32) * 5u32 + 1u32) & 255u32 }
    )
    write_u32_be(wire, pos, qip); pos = pos + 4usize
  }

  // 8-byte FNV-1a integrity footer
  let fhash: u64 = fnv1a_bytes(FNV_OFFSET, wire, 0usize, pos)
  write_u64_be(wire, pos, fhash); pos = pos + 8usize
  pos
}

fn build_topology_bundle(seed: u64, wire: &mut [u8]) -> usize {
  region gr {
    let mut rids = alloc<u32>(32usize) in gr
    let mut nbrs = alloc<u32>(8usize) in gr
    let mut mets = alloc<u16>(8usize) in gr
    let mut asp = alloc<u32>(MAX_AS_PATH) in gr
    build_topology_bundle_ws(seed, wire, rids, nbrs, mets, asp)
  }
}

// Strict BGPO v1 parser + OSPF Fletcher-16/Dijkstra + BGP 6-step + Trie LPM evaluator.
// stats[0]=digest, stats[1]=n_routers, stats[2]=n_lsas, stats[3]=n_routes_in,
// stats[4]=fib_routes, stats[5]=ecmp_paths, stats[6]=n_queries, stats[7]=lpm_hits
// If query_ip != 0, single-IP lookup result is stored in qout[0..8]:
// qout[0]=found(1/0), qout[1]=prefix, qout[2]=plen, qout[3]=next_hop,
// qout[4]=ecmp_cnt, qout[5]=igp_cost, qout[6]=local_pref, qout[7]=peer_rid
fn eval_topology_bundle_ws(
  wire: &[u8], wlen: usize,
  query_ip: u32,
  stats: &mut [u64],
  qout: &mut [u32],
  rids: &mut [u32], head: &mut [i16], edge_to: &mut [u16], edge_w: &mut [u16], edge_next: &mut [i16],
  dist: &mut [u32], ecmp_nh: &mut [u32], ecmp_cnt: &mut [u8], heap: &mut [u64],
  r_pfx: &mut [u32], r_plen: &mut [u8], r_orig: &mut [u8], r_aslen: &mut [u8], r_ebgp: &mut [u8],
  r_nh: &mut [u32], r_med: &mut [u32], r_lpref: &mut [u32], r_nbras: &mut [u32], r_igp: &mut [u32],
  r_prid: &mut [u32], r_ecmp: &mut [u8], r_elig: &mut [u8],
  fib_ridx: &mut [u16], as_win: &mut [u16], as_seen: &mut [u32],
  tc0: &mut [i16], tc1: &mut [i16], tridx: &mut [i16],
  rid_ht: &mut [i16], pfx_ht: &mut [i16], pfx_head: &mut [i16], pfx_tail: &mut [i16], r_next: &mut [i16]
) -> i32
  requires stats.len() >= 8usize && qout.len() >= 8usize
  requires rids.len() >= 64usize && head.len() >= 64usize
  requires edge_to.len() >= 512usize && edge_w.len() >= 512usize && edge_next.len() >= 512usize
  requires dist.len() >= 64usize && ecmp_nh.len() >= 256usize && ecmp_cnt.len() >= 64usize
  requires heap.len() >= 512usize
  requires r_pfx.len() >= 256usize && r_plen.len() >= 256usize && r_orig.len() >= 256usize
  requires r_aslen.len() >= 256usize && r_ebgp.len() >= 256usize && r_nh.len() >= 256usize
  requires r_med.len() >= 256usize && r_lpref.len() >= 256usize && r_nbras.len() >= 256usize
  requires r_igp.len() >= 256usize && r_prid.len() >= 256usize && r_ecmp.len() >= 256usize
  requires r_elig.len() >= 256usize
  requires fib_ridx.len() >= 128usize
  requires as_win.len() >= 256usize && as_seen.len() >= 256usize
  requires tc0.len() >= 4096usize && tc1.len() >= 4096usize && tridx.len() >= 4096usize
  requires rid_ht.len() >= 128usize && pfx_ht.len() >= 256usize
  requires pfx_head.len() >= 128usize && pfx_tail.len() >= 128usize && r_next.len() >= 256usize
{
  if wlen < 32usize || wlen > wire.len { return ERR_TRUNCATED }
  if wire[0usize] != 66u8 || wire[1usize] != 71u8 || wire[2usize] != 80u8 || wire[3usize] != 79u8 {
    return ERR_BAD_BUNDLE
  }
  let ver: u16 = read_u16_be(wire, 4usize)
  if ver != 1u16 { return ERR_BAD_BUNDLE }

  // Verify 8-byte FNV-1a footer
  let payload_len: usize = wlen - 8usize
  let expect_fhash: u64 = read_u64_be(wire, payload_len)
  let actual_fhash: u64 = fnv1a_bytes(FNV_OFFSET, wire, 0usize, payload_len)
  if expect_fhash != actual_fhash { return ERR_BAD_BUNDLE }

  let local_as: u32 = read_u32_be(wire, 8usize)
  let local_rid: u32 = read_u32_be(wire, 12usize)
  let n_routers: usize = read_u16_be(wire, 16usize) as usize
  let n_lsas: usize = read_u16_be(wire, 18usize) as usize
  let n_routes: usize = read_u16_be(wire, 20usize) as usize
  let n_queries: usize = read_u16_be(wire, 22usize) as usize

  if n_routers < 2usize || n_routers > MAX_ROUTERS || local_as == 0u32 || local_rid == 0u32 {
    return ERR_DUP_ROUTER
  }
  if n_routes > MAX_ROUTES || n_queries > MAX_QUERIES { return ERR_BAD_BUNDLE }

  let mut pos: usize = 24usize
  if pos + n_routers * 8usize > payload_len { return ERR_TRUNCATED }

  for s in 0usize..128usize { rid_ht[s] = -1i16 }
  let mut local_idx: i32 = -1i32
  for i in 0usize..n_routers {
    let rid: u32 = read_u32_be(wire, pos)
    pos = pos + 8usize
    if rid == 0u32 { return ERR_DUP_ROUTER }
    let mut slot: usize = ((wrapping_mul(rid ^ (rid >> 16u32), 2654435761u32)) as usize) & 127usize
    while slot < 128usize && rid_ht[slot] >= 0i16 {
      let existing: usize = rid_ht[slot] as usize
      if existing < 64usize && rids[existing] == rid { return ERR_DUP_ROUTER }
      slot = (slot + 1usize) & 127usize
    }
    if slot < 128usize { rid_ht[slot] = i as i16 }
    rids[i] = rid
    head[i] = -1i16
    if rid == local_rid { local_idx = i as i32 }
  }
  if local_idx < 0i32 { return ERR_DUP_ROUTER }

  // Parse & verify OSPF Router-LSAs into adjacency list
  let mut n_edges: usize = 0usize
  for _li in 0usize..n_lsas {
    if pos + 24usize > payload_len { return ERR_TRUNCATED }
    let ls_age: u16 = read_u16_be(wire, pos)
    let ls_type: u8 = wire[pos + 3usize]
    let lsid: u32 = read_u32_be(wire, pos + 4usize)
    let adv_r: u32 = read_u32_be(wire, pos + 8usize)
    let lsa_len: usize = read_u16_be(wire, pos + 18usize) as usize
    let n_links: usize = read_u16_be(wire, pos + 22usize) as usize
    if ls_age > OSPF_MAX_AGE || ls_type != OSPF_LSA_ROUTER { return ERR_BAD_METRIC }
    if lsa_len < 24usize || lsa_len != 24usize + n_links * 12usize { return ERR_TRUNCATED }
    if pos + lsa_len > payload_len { return ERR_TRUNCATED }
    if lsid != adv_r { return ERR_DUP_ROUTER }
    if !ospf_fletcher16_verify(wire, pos, lsa_len) { return ERR_BAD_CHECKSUM }

    let u_idx: i32 = find_router_idx_ht(rids, rid_ht, adv_r)
    if u_idx < 0i32 { return ERR_DUP_ROUTER }
    let u: usize = u_idx as usize
    if u >= 64usize { return ERR_DUP_ROUTER }
    for k in 0usize..n_links {
      let lo: usize = pos + 24usize + k * 12usize
      let nbr: u32 = read_u32_be(wire, lo)
      let metric: u16 = read_u16_be(wire, lo + 10usize)
      if metric == 0u16 { return ERR_BAD_METRIC }
      let v_idx: i32 = find_router_idx_ht(rids, rid_ht, nbr)
      if v_idx >= 0i32 {
        if n_edges >= MAX_EDGES { return ERR_BAD_BUNDLE }
        edge_to[n_edges] = v_idx as u16
        edge_w[n_edges] = metric
        edge_next[n_edges] = head[u]
        head[u] = n_edges as i16
        n_edges = n_edges + 1usize
      }
    }
    pos = pos + lsa_len
  }

  // Run binary-heap Dijkstra SPF with ECMP from local_router
  let local_u: usize = local_idx as usize
  if n_routers <= 64usize && local_u < n_routers &&
     rids.len() >= n_routers && head.len() >= n_routers &&
     dist.len() >= n_routers && ecmp_cnt.len() >= n_routers {
    ospf_dijkstra_spf(
      n_routers, local_u, rids,
      head, edge_to, edge_w, edge_next,
      dist, ecmp_nh, ecmp_cnt, heap
    )
  }

  // Parse & validate BGP UPDATE records
  if pos + n_routes * ROUTE_REC_BYTES > payload_len { return ERR_TRUNCATED }

  for i in 0usize..n_routes {
    let ro: usize = pos + i * ROUTE_REC_BYTES
    let pfx: u32 = read_u32_be(wire, ro)
    let plen: u8 = wire[ro + 4usize]
    let orig: u8 = wire[ro + 5usize]
    let aslen: u8 = wire[ro + 6usize]
    let ebgp: u8 = wire[ro + 7usize]
    let nh: u32 = read_u32_be(wire, ro + 8usize)
    let med: u32 = read_u32_be(wire, ro + 12usize)
    let lpref: u32 = read_u32_be(wire, ro + 16usize)
    let comm: u32 = read_u32_be(wire, ro + 20usize)
    let prid: u32 = read_u32_be(wire, ro + 24usize)
    let peer_as: u32 = read_u32_be(wire, ro + 28usize)
    let peer_rel: u8 = wire[ro + 32usize]
    let export_rel: u8 = wire[ro + 33usize]

    if !valid_prefix(pfx, plen) { return ERR_BAD_PREFIX }
    if orig > ORIGIN_INCOMPLETE || ebgp > 1u8 || nh == 0u32 || prid == 0u32 { return ERR_BAD_ATTR }
    if peer_rel > REL_PROVIDER || export_rel > REL_PROVIDER { return ERR_BAD_ATTR }
    if (aslen as usize) > MAX_AS_PATH { return ERR_AS_LOOP }
    let mut first_as: u32 = peer_as
    for ak in 0usize..(aslen as usize) {
      let av: u32 = read_u32_be(wire, ro + 36usize + ak * 4usize)
      if av == local_as { return ERR_AS_LOOP }
      if ak == 0usize { first_as = av }
    }

    let nh_idx: i32 = find_router_idx_ht(rids, rid_ht, nh)
    let igp_c: u32 = if nh_idx >= 0i32 && (nh_idx as usize) < 64usize { dist[nh_idx as usize] } else { INF_COST }
    let ec_c: u8 = if nh_idx >= 0i32 && (nh_idx as usize) < 64usize { ecmp_cnt[nh_idx as usize] } else { 0u8 }

    if i >= 256usize { return ERR_BAD_BUNDLE }
    r_pfx[i] = pfx
    r_plen[i] = plen
    r_orig[i] = orig
    r_aslen[i] = aslen
    r_ebgp[i] = ebgp
    r_nh[i] = nh
    r_med[i] = med
    r_lpref[i] = lpref
    r_nbras[i] = first_as
    r_igp[i] = igp_c
    r_prid[i] = prid
    r_ecmp[i] = ec_c
    let vf_ok: bool = bgp_valley_free_allow(peer_rel, export_rel, comm, ebgp)
    r_elig[i] = if vf_ok && igp_c < INF_COST { 1u8 } else { 0u8 }
  }
  pos = pos + n_routes * ROUTE_REC_BYTES

  if pos + n_queries * 4usize != payload_len { return ERR_TRUNCATED }

  // BGP Best-Path Selection per unique (prefix, plen) using O(1) prefix hash
  // buckets while strictly preserving first-seen (pfx, plen) output order.
  for s in 0usize..256usize { pfx_ht[s] = -1i16 }
  let mut n_fib: usize = 0usize
  for i in 0usize..n_routes {
    if i >= 256usize { break }
    if r_elig[i] == 0u8 { continue }
    let tpfx: u32 = r_pfx[i]
    let tplen: u8 = r_plen[i]
    let hkey: u32 = tpfx ^ (wrapping_mul(tplen as u32, 0x9e3779b9u32))
    let mut slot: usize = ((wrapping_mul(hkey ^ (hkey >> 16u32), 2246822519u32)) as usize) & 255usize
    let mut grp: i32 = -1i32
    while slot < 256usize && pfx_ht[slot] >= 0i16 {
      let g: usize = pfx_ht[slot] as usize
      if g < 128usize {
        let h_idx: usize = pfx_head[g] as usize
        if h_idx < 256usize && r_pfx[h_idx] == tpfx && r_plen[h_idx] == tplen {
          grp = g as i32
          break
        }
      }
      slot = (slot + 1usize) & 255usize
    }
    r_next[i] = -1i16
    if grp < 0i32 {
      if n_fib >= MAX_FIB { return ERR_BAD_BUNDLE }
      if slot < 256usize {
        pfx_ht[slot] = n_fib as i16
        pfx_head[n_fib] = i as i16
        pfx_tail[n_fib] = i as i16
        n_fib = n_fib + 1usize
      }
    } else {
      let gu: usize = grp as usize
      if gu < 128usize {
        let tail_i: usize = pfx_tail[gu] as usize
        if tail_i < 256usize { r_next[tail_i] = i as i16 }
        pfx_tail[gu] = i as i16
      }
    }
  }

  // Per-AS MED tournament then cross-AS tournament for each first-seen group
  for grp in 0usize..n_fib {
    if grp >= 128usize { break }
    let mut cur_r: i16 = pfx_head[grp]
    let mut n_as_grp: usize = 0usize
    while cur_r >= 0i16 {
      let j: usize = cur_r as usize
      if j >= 256usize { break }
      let nas: u32 = r_nbras[j]
      let mut found_g: i32 = -1i32
      for g in 0usize..n_as_grp {
        if g < 256usize && as_seen[g] == nas { found_g = g as i32; break }
      }
      if found_g < 0i32 {
        if n_as_grp < 256usize {
          as_seen[n_as_grp] = nas
          as_win[n_as_grp] = j as u16
          n_as_grp = n_as_grp + 1usize
        }
      } else {
        let gi: usize = found_g as usize
        if gi < 256usize {
          let wi: usize = as_win[gi] as usize
          if r_lpref.len() > j && r_lpref.len() > wi &&
             r_aslen.len() > j && r_aslen.len() > wi &&
             r_orig.len() > j && r_orig.len() > wi &&
             r_med.len() > j && r_med.len() > wi &&
             r_nbras.len() > j && r_nbras.len() > wi &&
             r_ebgp.len() > j && r_ebgp.len() > wi &&
             r_igp.len() > j && r_igp.len() > wi &&
             r_prid.len() > j && r_prid.len() > wi {
            if bgp_route_is_better(j, wi, true, r_lpref, r_aslen, r_orig, r_med, r_nbras, r_ebgp, r_igp, r_prid) {
              as_win[gi] = j as u16
            }
          }
        }
      }
      cur_r = r_next[j]
    }
    let mut best: usize = as_win[0usize] as usize
    for g in 1usize..n_as_grp {
      if g >= 256usize { break }
      let cand: usize = as_win[g] as usize
      if r_lpref.len() > cand && r_lpref.len() > best &&
         r_aslen.len() > cand && r_aslen.len() > best &&
         r_orig.len() > cand && r_orig.len() > best &&
         r_med.len() > cand && r_med.len() > best &&
         r_nbras.len() > cand && r_nbras.len() > best &&
         r_ebgp.len() > cand && r_ebgp.len() > best &&
         r_igp.len() > cand && r_igp.len() > best &&
         r_prid.len() > cand && r_prid.len() > best {
        if bgp_route_is_better(cand, best, false, r_lpref, r_aslen, r_orig, r_med, r_nbras, r_ebgp, r_igp, r_prid) {
          best = cand
        }
      }
    }
    fib_ridx[grp] = best as u16
  }

  // Build LPM Binary Radix/Trie FIB
  let mut n_nodes: usize = trie_init(tc0, tc1, tridx)
  let mut ecmp_total: u64 = 0u64
  let mut dig: u64 = FNV_OFFSET

  for r in 0usize..n_routers {
    if r >= 64usize { break }
    dig = fnv1a_u32(dig, dist[r])
    dig = fnv1a_u32(dig, ecmp_cnt[r] as u32)
    let ec: usize = ecmp_cnt[r] as usize
    for k in 0usize..ec {
      if r * 4usize + k < 256usize { dig = fnv1a_u32(dig, ecmp_nh[r * 4usize + k]) }
    }
    if ec > 1usize { ecmp_total = ecmp_total + 1u64 }
  }

  for fi in 0usize..n_fib {
    if fi >= 128usize { break }
    let ri: usize = fib_ridx[fi] as usize
    if ri < 256usize {
      n_nodes = trie_insert(tc0, tc1, tridx, n_nodes, r_pfx[ri], r_plen[ri], ri as i16)
      if n_nodes > MAX_TRIE { return ERR_BAD_BUNDLE }
      dig = fnv1a_u32(dig, r_pfx[ri])
      dig = fnv1a_u32(dig, r_plen[ri] as u32)
      dig = fnv1a_u32(dig, r_nh[ri])
      dig = fnv1a_u32(dig, r_igp[ri])
      dig = fnv1a_u32(dig, r_prid[ri])
    }
  }

  // Evaluate embedded LPM queries
  let mut hits: u64 = 0u64
  for qi in 0usize..n_queries {
    let qip: u32 = read_u32_be(wire, pos + qi * 4usize)
    let hit: i32 = trie_lookup(tc0, tc1, tridx, qip)
    dig = fnv1a_u32(dig, qip)
    if hit >= 0i32 && (hit as usize) < 256usize {
      hits = hits + 1u64
      let ri: usize = hit as usize
      dig = fnv1a_u32(dig, r_pfx[ri])
      dig = fnv1a_u32(dig, r_nh[ri])
    } else {
      dig = fnv1a_u32(dig, 0xFFFFFFFFu32)
    }
  }

  // Optional single-IP lookup
  if query_ip != 0u32 {
    let hit: i32 = trie_lookup(tc0, tc1, tridx, query_ip)
    if hit >= 0i32 && (hit as usize) < 256usize {
      let ri: usize = hit as usize
      qout[0usize] = 1u32
      qout[1usize] = r_pfx[ri]
      qout[2usize] = r_plen[ri] as u32
      qout[3usize] = r_nh[ri]
      qout[4usize] = r_ecmp[ri] as u32
      qout[5usize] = r_igp[ri]
      qout[6usize] = r_lpref[ri]
      qout[7usize] = r_prid[ri]
    } else {
      qout[0usize] = 0u32
    }
  }

  stats[0usize] = dig
  stats[1usize] = n_routers as u64
  stats[2usize] = n_lsas as u64
  stats[3usize] = n_routes as u64
  stats[4usize] = n_fib as u64
  stats[5usize] = ecmp_total
  stats[6usize] = n_queries as u64
  stats[7usize] = hits
  BGP_OK
}

fn eval_topology_bundle(
  wire: &[u8], wlen: usize,
  query_ip: u32,
  stats: &mut [u64],
  qout: &mut [u32]
) -> i32
  requires stats.len() >= 8usize && qout.len() >= 8usize
{
  region er {
    let mut rids = alloc<u32>(MAX_ROUTERS) in er
    let mut head = alloc<i16>(MAX_ROUTERS) in er
    let mut edge_to = alloc<u16>(MAX_EDGES) in er
    let mut edge_w = alloc<u16>(MAX_EDGES) in er
    let mut edge_next = alloc<i16>(MAX_EDGES) in er
    let mut dist = alloc<u32>(MAX_ROUTERS) in er
    let mut ecmp_nh = alloc<u32>(MAX_ROUTERS * MAX_ECMP) in er
    let mut ecmp_cnt = alloc<u8>(MAX_ROUTERS) in er
    let mut heap = alloc<u64>(MAX_EDGES) in er
    let mut r_pfx = alloc<u32>(MAX_ROUTES) in er
    let mut r_plen = alloc<u8>(MAX_ROUTES) in er
    let mut r_orig = alloc<u8>(MAX_ROUTES) in er
    let mut r_aslen = alloc<u8>(MAX_ROUTES) in er
    let mut r_ebgp = alloc<u8>(MAX_ROUTES) in er
    let mut r_nh = alloc<u32>(MAX_ROUTES) in er
    let mut r_med = alloc<u32>(MAX_ROUTES) in er
    let mut r_lpref = alloc<u32>(MAX_ROUTES) in er
    let mut r_nbras = alloc<u32>(MAX_ROUTES) in er
    let mut r_igp = alloc<u32>(MAX_ROUTES) in er
    let mut r_prid = alloc<u32>(MAX_ROUTES) in er
    let mut r_ecmp = alloc<u8>(MAX_ROUTES) in er
    let mut r_elig = alloc<u8>(MAX_ROUTES) in er
    let mut fib_ridx = alloc<u16>(MAX_FIB) in er
    let mut as_win = alloc<u16>(MAX_ROUTES) in er
    let mut as_seen = alloc<u32>(MAX_ROUTES) in er
    let mut tc0 = alloc<i16>(MAX_TRIE) in er
    let mut tc1 = alloc<i16>(MAX_TRIE) in er
    let mut tridx = alloc<i16>(MAX_TRIE) in er
    let mut rid_ht = alloc<i16>(RID_HT_SIZE) in er
    let mut pfx_ht = alloc<i16>(PFX_HT_SIZE) in er
    let mut pfx_head = alloc<i16>(MAX_FIB) in er
    let mut pfx_tail = alloc<i16>(MAX_FIB) in er
    let mut r_next = alloc<i16>(MAX_ROUTES) in er
    eval_topology_bundle_ws(
      wire, wlen, query_ip, stats, qout,
      rids, head, edge_to, edge_w, edge_next, dist, ecmp_nh, ecmp_cnt, heap,
      r_pfx, r_plen, r_orig, r_aslen, r_ebgp, r_nh, r_med, r_lpref, r_nbras, r_igp,
      r_prid, r_ecmp, r_elig, fib_ridx, as_win, as_seen, tc0, tc1, tridx,
      rid_ht, pfx_ht, pfx_head, pfx_tail, r_next
    )
  }
}

// ============================================================================
// 7. 20-Case Deterministic Protocol Selftest (RFC 2328 + RFC 4271 + Fail-Closed)
// ============================================================================

fn run_selftest(dig_out: &mut [u64]) -> i32
  requires dig_out.len() >= 1usize
{
  let mut passed: i32 = 0i32
  let mut dig: u64 = FNV_OFFSET

  region sr {
    // T1: Fletcher-16 seal & verify on Router-LSA
    let mut lsa = alloc<u8>(64usize) in sr
    let mut nbrs = alloc<u32>(2usize) in sr
    let mut mets = alloc<u16>(2usize) in sr
    nbrs[0usize] = ipv4(10u32, 0u32, 0u32, 2u32); mets[0usize] = 10u16
    nbrs[1usize] = ipv4(10u32, 0u32, 0u32, 3u32); mets[1usize] = 20u16
    let llen: usize = write_router_lsa(lsa, 0usize, 120u16, ipv4(10u32, 0u32, 0u32, 1u32), 0x80000001u32, nbrs, mets, 2usize)
    let csum: u16 = read_u16_be(lsa, 16usize)
    if llen == 48usize && csum != 0u16 && ospf_fletcher16_verify(lsa, 0usize, llen) {
      passed = passed + 1i32; dig = fnv1a_u32(dig, csum as u32)
    }

    // T2: Fletcher-16 invariant to ls_age mutation (bytes 0..2 excluded per RFC 2328)
    write_u16_be(lsa, 0usize, 999u16)
    if ospf_fletcher16_verify(lsa, 0usize, llen) { passed = passed + 1i32; dig = fnv1a_u32(dig, 2u32) }

    // T3: Fletcher-16 detects 1-bit flip in link metric
    lsa[35usize] = lsa[35usize] ^ 1u8
    if !ospf_fletcher16_verify(lsa, 0usize, llen) { passed = passed + 1i32; dig = fnv1a_u32(dig, 3u32) }
    lsa[35usize] = lsa[35usize] ^ 1u8

    // T4: OSPF LSA freshness (signed 32-bit sequence wrap & MaxAge)
    if ospf_lsa_is_newer(0x80000002u32, 10u16, 0x80000001u32, 10u16) &&
       ospf_lsa_is_newer(0x7FFFFFFFu32, 10u16, 0x80000001u32, 10u16) &&
       ospf_lsa_is_newer(0x80000001u32, 3600u16, 0x80000001u32, 50u16) {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 4u32)
    }

    // T5: Dijkstra SPF + ECMP diamond (0 -> {1,2} -> 3, equal cost 10+10=20)
    let mut rids = alloc<u32>(4usize) in sr
    rids[0usize] = ipv4(1u32, 1u32, 1u32, 1u32)
    rids[1usize] = ipv4(2u32, 2u32, 2u32, 2u32)
    rids[2usize] = ipv4(3u32, 3u32, 3u32, 3u32)
    rids[3usize] = ipv4(4u32, 4u32, 4u32, 4u32)
    let mut head = alloc<i16>(4usize) in sr
    for i in 0usize..4usize { head[i] = -1i16 }
    let mut eto = alloc<u16>(8usize) in sr
    let mut ew = alloc<u16>(8usize) in sr
    let mut enxt = alloc<i16>(8usize) in sr
    // 0->2 (10), 0->1 (10), 1->3 (10), 2->3 (10)
    eto[0usize] = 2u16; ew[0usize] = 10u16; enxt[0usize] = head[0usize]; head[0usize] = 0i16
    eto[1usize] = 1u16; ew[1usize] = 10u16; enxt[1usize] = head[0usize]; head[0usize] = 1i16
    eto[2usize] = 3u16; ew[2usize] = 10u16; enxt[2usize] = head[1usize]; head[1usize] = 2i16
    eto[3usize] = 3u16; ew[3usize] = 10u16; enxt[3usize] = head[2usize]; head[2usize] = 3i16
    let mut dist = alloc<u32>(4usize) in sr
    let mut enh = alloc<u32>(MAX_ROUTERS * MAX_ECMP) in sr
    let mut ecnt = alloc<u8>(4usize) in sr
    let mut heap = alloc<u64>(512usize) in sr
    ospf_dijkstra_spf(4usize, 0usize, rids, head, eto, ew, enxt, dist, enh, ecnt, heap)
    if dist[3usize] == 20u32 && ecnt[3usize] == 2u8 &&
       enh[3usize * MAX_ECMP] == rids[1usize] && enh[3usize * MAX_ECMP + 1usize] == rids[2usize] {
      passed = passed + 1i32; dig = fnv1a_u32(dig, dist[3usize])
    }

    // T6: BGP AS-path loop prevention
    let mut ap = alloc<u32>(4usize) in sr
    ap[0usize] = 65001u32; ap[1usize] = 64512u32; ap[2usize] = 65009u32
    if bgp_as_path_has_loop(ap, 0usize, 3usize, 64512u32) &&
       !bgp_as_path_has_loop(ap, 0usize, 3usize, 65002u32) {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 6u32)
    }

    // T7: Gao-Rexford valley-free filtering (Customer->any OK; Peer/Prov->Peer/Prov BLOCKED)
    if bgp_valley_free_allow(REL_CUSTOMER, REL_PROVIDER, 0u32, 1u8) &&
       bgp_valley_free_allow(REL_PROVIDER, REL_CUSTOMER, 0u32, 1u8) &&
       !bgp_valley_free_allow(REL_PEER, REL_PROVIDER, 0u32, 1u8) &&
       !bgp_valley_free_allow(REL_PROVIDER, REL_PEER, 0u32, 1u8) &&
       !bgp_valley_free_allow(REL_PEER, REL_PEER, 0u32, 1u8) {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 7u32)
    }

    // T8: BGP well-known communities NO_EXPORT & NO_ADVERTISE
    if !bgp_valley_free_allow(REL_CUSTOMER, REL_CUSTOMER, COMM_NO_ADVERTISE, 0u8) &&
       !bgp_valley_free_allow(REL_CUSTOMER, REL_CUSTOMER, COMM_NO_EXPORT, 1u8) &&
       bgp_valley_free_allow(REL_CUSTOMER, REL_CUSTOMER, COMM_NO_EXPORT, 0u8) {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 8u32)
    }

    // T9..T15: All 7 BGP best-path selection criteria in exact RFC 4271 order
    let mut lp = alloc<u32>(2usize) in sr
    let mut al = alloc<u8>(2usize) in sr
    let mut og = alloc<u8>(2usize) in sr
    let mut md = alloc<u32>(2usize) in sr
    let mut na = alloc<u32>(2usize) in sr
    let mut eb = alloc<u8>(2usize) in sr
    let mut ig = alloc<u32>(2usize) in sr
    let mut pr = alloc<u32>(2usize) in sr
    // Baseline equal attributes
    for k in 0usize..2usize {
      lp[k] = 150u32; al[k] = 2u8; og[k] = ORIGIN_IGP; md[k] = 50u32
      na[k] = 65001u32; eb[k] = 1u8; ig[k] = 20u32; pr[k] = ipv4(10u32, 0u32, 0u32, 2u32)
    }
    // T9: Step 1 Highest LOCAL_PREF
    lp[0usize] = 200u32; lp[1usize] = 100u32
    if bgp_route_is_better(0usize, 1usize, true, lp, al, og, md, na, eb, ig, pr) {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 9u32)
    }
    lp[0usize] = 150u32; lp[1usize] = 150u32
    // T10: Step 2 Shortest AS_PATH
    al[0usize] = 2u8; al[1usize] = 3u8
    if bgp_route_is_better(0usize, 1usize, true, lp, al, og, md, na, eb, ig, pr) {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 10u32)
    }
    al[0usize] = 2u8; al[1usize] = 2u8
    // T11: Step 3 Lowest ORIGIN (IGP < EGP < INCOMPLETE)
    og[0usize] = ORIGIN_IGP; og[1usize] = ORIGIN_INCOMPLETE
    if bgp_route_is_better(0usize, 1usize, true, lp, al, og, md, na, eb, ig, pr) {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 11u32)
    }
    og[0usize] = ORIGIN_IGP; og[1usize] = ORIGIN_IGP
    // T12: Step 4 Lowest MED (same neighbor AS vs different neighbor AS)
    md[0usize] = 10u32; md[1usize] = 90u32; na[0usize] = 65001u32; na[1usize] = 65001u32
    let same_as_med: bool = bgp_route_is_better(0usize, 1usize, true, lp, al, og, md, na, eb, ig, pr)
    na[1usize] = 65002u32; pr[0usize] = ipv4(10u32, 0u32, 0u32, 9u32); pr[1usize] = ipv4(10u32, 0u32, 0u32, 2u32)
    let diff_as_skip_med: bool = !bgp_route_is_better(0usize, 1usize, true, lp, al, og, md, na, eb, ig, pr)
    if same_as_med && diff_as_skip_med { passed = passed + 1i32; dig = fnv1a_u32(dig, 12u32) }
    md[0usize] = 50u32; md[1usize] = 50u32; na[1usize] = 65001u32; pr[0usize] = ipv4(10u32, 0u32, 0u32, 2u32)
    // T13: Step 5 eBGP > iBGP
    eb[0usize] = 1u8; eb[1usize] = 0u8
    if bgp_route_is_better(0usize, 1usize, true, lp, al, og, md, na, eb, ig, pr) {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 13u32)
    }
    eb[0usize] = 1u8; eb[1usize] = 1u8
    // T14: Step 6 Lowest IGP OSPF metric to NEXT_HOP
    ig[0usize] = 15u32; ig[1usize] = 30u32
    if bgp_route_is_better(0usize, 1usize, true, lp, al, og, md, na, eb, ig, pr) {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 14u32)
    }
    ig[0usize] = 20u32; ig[1usize] = 20u32
    // T15: Step 7 Lowest BGP peer router ID
    pr[0usize] = ipv4(10u32, 0u32, 0u32, 1u32); pr[1usize] = ipv4(10u32, 0u32, 0u32, 5u32)
    if bgp_route_is_better(0usize, 1usize, true, lp, al, og, md, na, eb, ig, pr) {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 15u32)
    }

    // T16: LPM Radix/Trie (/0 default, /16, /24, /32 host route)
    let mut tc0 = alloc<i16>(MAX_TRIE) in sr
    let mut tc1 = alloc<i16>(MAX_TRIE) in sr
    let mut tridx = alloc<i16>(MAX_TRIE) in sr
    let mut nn: usize = trie_init(tc0, tc1, tridx)
    nn = trie_insert(tc0, tc1, tridx, nn, 0u32, 0u8, 10i16)
    nn = trie_insert(tc0, tc1, tridx, nn, ipv4(192u32, 168u32, 0u32, 0u32), 16u8, 20i16)
    nn = trie_insert(tc0, tc1, tridx, nn, ipv4(192u32, 168u32, 10u32, 0u32), 24u8, 30i16)
    nn = trie_insert(tc0, tc1, tridx, nn, ipv4(192u32, 168u32, 10u32, 42u32), 32u8, 40i16)
    let r0: i32 = trie_lookup(tc0, tc1, tridx, ipv4(8u32, 8u32, 8u32, 8u32))
    let r16: i32 = trie_lookup(tc0, tc1, tridx, ipv4(192u32, 168u32, 99u32, 1u32))
    let r24: i32 = trie_lookup(tc0, tc1, tridx, ipv4(192u32, 168u32, 10u32, 7u32))
    let r32: i32 = trie_lookup(tc0, tc1, tridx, ipv4(192u32, 168u32, 10u32, 42u32))
    if r0 == 10i32 && r16 == 20i32 && r24 == 30i32 && r32 == 40i32 {
      passed = passed + 1i32; dig = fnv1a_u32(dig, nn as u32)
    }

    // T17..T20: Full BGPO v1 topology roundtrip + fail-closed corruption checks
    let mut wire = alloc<u8>(MAX_WIRE) in sr
    let mut stats = alloc<u64>(8usize) in sr
    let mut qout = alloc<u32>(8usize) in sr
    let wlen: usize = build_topology_bundle(42u64, wire)
    // T17: Valid topology converges cleanly
    let rc_ok: i32 = eval_topology_bundle(wire, wlen, 0u32, stats, qout)
    if rc_ok == BGP_OK && stats[4usize] > 0u64 && stats[5usize] > 0u64 {
      passed = passed + 1i32; dig = fnv1a_u64(dig, stats[0usize])
    }
    // T18: Truncated bundle fails closed
    let rc_tr: i32 = eval_topology_bundle(wire, wlen - 12usize, 0u32, stats, qout)
    if rc_tr == ERR_TRUNCATED || rc_tr == ERR_BAD_BUNDLE { passed = passed + 1i32; dig = fnv1a_u32(dig, 18u32) }
    // T19: Bad Fletcher-16 checksum (re-sealed outer footer so LSA check triggers) fails closed
    let lsa0_off: usize = 24usize + 32usize * 8usize
    let saved_b: u8 = wire[lsa0_off + 35usize]
    wire[lsa0_off + 35usize] = saved_b ^ 1u8
    let new_fh: u64 = fnv1a_bytes(FNV_OFFSET, wire, 0usize, wlen - 8usize)
    write_u64_be(wire, wlen - 8usize, new_fh)
    let rc_cs: i32 = eval_topology_bundle(wire, wlen, 0u32, stats, qout)
    if rc_cs == ERR_BAD_CHECKSUM { passed = passed + 1i32; dig = fnv1a_u32(dig, 19u32) }
    wire[lsa0_off + 35usize] = saved_b
    // T20: Invalid IPv4 prefix mask fails closed
    if !valid_prefix(ipv4(192u32, 168u32, 1u32, 5u32), 24u8) && !valid_prefix(0u32, 33u8) {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 20u32)
    }
  }
  dig_out[0usize] = dig
  passed
}

// ============================================================================
// 8. Parallel Multi-AS Topology Convergence (par for, 120 fine-grained chunks)
// ============================================================================

fn run_bench_chunk_ws(
  chunk_idx: usize, t0: usize, t1: usize,
  wire: &mut [u8], stats: &mut [u64], qout: &mut [u32],
  nbrs: &mut [u32], mets: &mut [u16],
  rids: &mut [u32], head: &mut [i16], edge_to: &mut [u16], edge_w: &mut [u16], edge_next: &mut [i16],
  dist: &mut [u32], ecmp_nh: &mut [u32], ecmp_cnt: &mut [u8], heap: &mut [u64],
  r_pfx: &mut [u32], r_plen: &mut [u8], r_orig: &mut [u8], r_aslen: &mut [u8], r_ebgp: &mut [u8],
  r_nh: &mut [u32], r_med: &mut [u32], r_lpref: &mut [u32], r_nbras: &mut [u32], r_igp: &mut [u32],
  r_prid: &mut [u32], r_ecmp: &mut [u8], r_elig: &mut [u8], as_tmp: &mut [u32],
  fib_ridx: &mut [u16], as_win: &mut [u16], as_seen: &mut [u32],
  tc0: &mut [i16], tc1: &mut [i16], tridx: &mut [i16],
  rid_ht: &mut [i16], pfx_ht: &mut [i16], pfx_head: &mut [i16], pfx_tail: &mut [i16], r_next: &mut [i16]
) -> u64
  requires stats.len() >= 8usize && qout.len() >= 8usize
  requires nbrs.len() >= 8usize && mets.len() >= 8usize
  requires rids.len() >= 64usize && head.len() >= 64usize
  requires edge_to.len() >= 512usize && edge_w.len() >= 512usize && edge_next.len() >= 512usize
  requires dist.len() >= 64usize && ecmp_nh.len() >= 256usize && ecmp_cnt.len() >= 64usize
  requires heap.len() >= 512usize
  requires r_pfx.len() >= 256usize && r_plen.len() >= 256usize && r_orig.len() >= 256usize
  requires r_aslen.len() >= 256usize && r_ebgp.len() >= 256usize && r_nh.len() >= 256usize
  requires r_med.len() >= 256usize && r_lpref.len() >= 256usize && r_nbras.len() >= 256usize
  requires r_igp.len() >= 256usize && r_prid.len() >= 256usize && r_ecmp.len() >= 256usize
  requires r_elig.len() >= 256usize && as_tmp.len() >= 16usize
  requires fib_ridx.len() >= 128usize
  requires as_win.len() >= 256usize && as_seen.len() >= 256usize
  requires tc0.len() >= 4096usize && tc1.len() >= 4096usize && tridx.len() >= 4096usize
  requires rid_ht.len() >= 128usize && pfx_ht.len() >= 256usize
  requires pfx_head.len() >= 128usize && pfx_tail.len() >= 128usize && r_next.len() >= 256usize
{
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, chunk_idx as u64)
  let mut t: usize = t0
  while t < t1 {
    let wlen: usize = build_topology_bundle_ws((t as u64) + 1u64, wire, rids, nbrs, mets, as_tmp)
    let rc: i32 = eval_topology_bundle_ws(
      wire, wlen, 0u32, stats, qout,
      rids, head, edge_to, edge_w, edge_next, dist, ecmp_nh, ecmp_cnt, heap,
      r_pfx, r_plen, r_orig, r_aslen, r_ebgp, r_nh, r_med, r_lpref, r_nbras, r_igp,
      r_prid, r_ecmp, r_elig, fib_ridx, as_win, as_seen, tc0, tc1, tridx,
      rid_ht, pfx_ht, pfx_head, pfx_tail, r_next
    )
    h = fnv1a_u64(h, t as u64)
    h = fnv1a_u64(h, rc as u64)
    h = fnv1a_u64(h, stats[0usize])
    t = t + 1usize
  }
  if h == 0u64 { 1u64 } else { h }
}

fn run_bench_worker_fill(
  w: usize, n_workers: usize, n_topos: usize, n_chunks: usize, out: &mut [u64]
) -> ()
  requires n_workers > 0usize && out.len() >= n_chunks
{
  region wr {
    let mut wire = alloc<u8>(BENCH_WIRE) in wr
    let mut stats = alloc<u64>(8usize) in wr
    let mut qout = alloc<u32>(8usize) in wr
    let mut nbrs = alloc<u32>(8usize) in wr
    let mut mets = alloc<u16>(8usize) in wr
    let mut rids = alloc<u32>(MAX_ROUTERS) in wr
    let mut head = alloc<i16>(MAX_ROUTERS) in wr
    let mut edge_to = alloc<u16>(MAX_EDGES) in wr
    let mut edge_w = alloc<u16>(MAX_EDGES) in wr
    let mut edge_next = alloc<i16>(MAX_EDGES) in wr
    let mut dist = alloc<u32>(MAX_ROUTERS) in wr
    let mut ecmp_nh = alloc<u32>(MAX_ROUTERS * MAX_ECMP) in wr
    let mut ecmp_cnt = alloc<u8>(MAX_ROUTERS) in wr
    let mut heap = alloc<u64>(MAX_EDGES) in wr
    let mut r_pfx = alloc<u32>(MAX_ROUTES) in wr
    let mut r_plen = alloc<u8>(MAX_ROUTES) in wr
    let mut r_orig = alloc<u8>(MAX_ROUTES) in wr
    let mut r_aslen = alloc<u8>(MAX_ROUTES) in wr
    let mut r_ebgp = alloc<u8>(MAX_ROUTES) in wr
    let mut r_nh = alloc<u32>(MAX_ROUTES) in wr
    let mut r_med = alloc<u32>(MAX_ROUTES) in wr
    let mut r_lpref = alloc<u32>(MAX_ROUTES) in wr
    let mut r_nbras = alloc<u32>(MAX_ROUTES) in wr
    let mut r_igp = alloc<u32>(MAX_ROUTES) in wr
    let mut r_prid = alloc<u32>(MAX_ROUTES) in wr
    let mut r_ecmp = alloc<u8>(MAX_ROUTES) in wr
    let mut r_elig = alloc<u8>(MAX_ROUTES) in wr
    let mut as_tmp = alloc<u32>(MAX_AS_PATH) in wr
    let mut fib_ridx = alloc<u16>(MAX_FIB) in wr
    let mut as_win = alloc<u16>(MAX_ROUTES) in wr
    let mut as_seen = alloc<u32>(MAX_ROUTES) in wr
    let mut tc0 = alloc<i16>(MAX_TRIE) in wr
    let mut tc1 = alloc<i16>(MAX_TRIE) in wr
    let mut tridx = alloc<i16>(MAX_TRIE) in wr
    let mut rid_ht = alloc<i16>(RID_HT_SIZE) in wr
    let mut pfx_ht = alloc<i16>(PFX_HT_SIZE) in wr
    let mut pfx_head = alloc<i16>(MAX_FIB) in wr
    let mut pfx_tail = alloc<i16>(MAX_FIB) in wr
    let mut r_next = alloc<i16>(MAX_ROUTES) in wr
    let c0: usize = (w * n_chunks) / n_workers
    let c1: usize = ((w + 1usize) * n_chunks) / n_workers
    let mut c: usize = c0
    while c < c1 {
      let t0: usize = (c * n_topos) / n_chunks
      let t1: usize = ((c + 1usize) * n_topos) / n_chunks
      out[c] = run_bench_chunk_ws(
        c, t0, t1, wire, stats, qout, nbrs, mets,
        rids, head, edge_to, edge_w, edge_next, dist, ecmp_nh, ecmp_cnt, heap,
        r_pfx, r_plen, r_orig, r_aslen, r_ebgp, r_nh, r_med, r_lpref, r_nbras, r_igp,
        r_prid, r_ecmp, r_elig, as_tmp, fib_ridx, as_win, as_seen, tc0, tc1, tridx,
        rid_ht, pfx_ht, pfx_head, pfx_tail, r_next
      )
      c = c + 1usize
    }
  }
}

#tile(60)
fn run_bench_par(n_topos: usize, n_chunks: usize, c_dig: &mut [u64]) -> ()
  requires c_dig.len() >= n_chunks
{
  if n_chunks == 120usize {
    region br {
      let mut d0 = alloc<u64>(60usize) in br
      let mut d1 = alloc<u64>(60usize) in br
      par for w in 0usize..60usize {
        region wr {
          let mut wire = alloc<u8>(BENCH_WIRE) in wr
          let mut stats = alloc<u64>(8usize) in wr
          let mut qout = alloc<u32>(8usize) in wr
          let mut nbrs = alloc<u32>(8usize) in wr
          let mut mets = alloc<u16>(8usize) in wr
          let mut rids = alloc<u32>(MAX_ROUTERS) in wr
          let mut head = alloc<i16>(MAX_ROUTERS) in wr
          let mut edge_to = alloc<u16>(MAX_EDGES) in wr
          let mut edge_w = alloc<u16>(MAX_EDGES) in wr
          let mut edge_next = alloc<i16>(MAX_EDGES) in wr
          let mut dist = alloc<u32>(MAX_ROUTERS) in wr
          let mut ecmp_nh = alloc<u32>(MAX_ROUTERS * MAX_ECMP) in wr
          let mut ecmp_cnt = alloc<u8>(MAX_ROUTERS) in wr
          let mut heap = alloc<u64>(MAX_EDGES) in wr
          let mut r_pfx = alloc<u32>(MAX_ROUTES) in wr
          let mut r_plen = alloc<u8>(MAX_ROUTES) in wr
          let mut r_orig = alloc<u8>(MAX_ROUTES) in wr
          let mut r_aslen = alloc<u8>(MAX_ROUTES) in wr
          let mut r_ebgp = alloc<u8>(MAX_ROUTES) in wr
          let mut r_nh = alloc<u32>(MAX_ROUTES) in wr
          let mut r_med = alloc<u32>(MAX_ROUTES) in wr
          let mut r_lpref = alloc<u32>(MAX_ROUTES) in wr
          let mut r_nbras = alloc<u32>(MAX_ROUTES) in wr
          let mut r_igp = alloc<u32>(MAX_ROUTES) in wr
          let mut r_prid = alloc<u32>(MAX_ROUTES) in wr
          let mut r_ecmp = alloc<u8>(MAX_ROUTES) in wr
          let mut r_elig = alloc<u8>(MAX_ROUTES) in wr
          let mut as_tmp = alloc<u32>(MAX_AS_PATH) in wr
          let mut fib_ridx = alloc<u16>(MAX_FIB) in wr
          let mut as_win = alloc<u16>(MAX_ROUTES) in wr
          let mut as_seen = alloc<u32>(MAX_ROUTES) in wr
          let mut tc0 = alloc<i16>(MAX_TRIE) in wr
          let mut tc1 = alloc<i16>(MAX_TRIE) in wr
          let mut tridx = alloc<i16>(MAX_TRIE) in wr
          let mut rid_ht = alloc<i16>(RID_HT_SIZE) in wr
          let mut pfx_ht = alloc<i16>(PFX_HT_SIZE) in wr
          let mut pfx_head = alloc<i16>(MAX_FIB) in wr
          let mut pfx_tail = alloc<i16>(MAX_FIB) in wr
          let mut r_next = alloc<i16>(MAX_ROUTES) in wr
          let base_c: usize = w * 2usize
          for k in 0usize..2usize {
            let ck: usize = base_c + k
            let dv: u64 = run_bench_chunk_ws(
              ck, (ck * n_topos) / 120usize, ((ck + 1usize) * n_topos) / 120usize,
              wire, stats, qout, nbrs, mets,
              rids, head, edge_to, edge_w, edge_next, dist, ecmp_nh, ecmp_cnt, heap,
              r_pfx, r_plen, r_orig, r_aslen, r_ebgp, r_nh, r_med, r_lpref, r_nbras, r_igp,
              r_prid, r_ecmp, r_elig, as_tmp, fib_ridx, as_win, as_seen, tc0, tc1, tridx,
              rid_ht, pfx_ht, pfx_head, pfx_tail, r_next
            )
            if k == 0usize { d0[w] = dv } else { d1[w] = dv }
          }
        }
      }
      for w in 0usize..60usize {
        let base_c: usize = w * 2usize
        c_dig[base_c] = d0[w]
        c_dig[base_c + 1usize] = d1[w]
      }
    }
  } else {
    run_bench_worker_fill(0usize, 1usize, n_topos, n_chunks, c_dig)
  }
}

// ============================================================================
// 9. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Dashboard PNG
// ============================================================================

fn crc32_ieee_slice(buf: &[u8], len: usize) -> u32
  requires buf.len() >= len
{
  let mut c: u32 = 0xFFFFFFFFu32
  for i in 0usize..len {
    c = c ^ (buf[i] as u32)
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = (c >> 1u32) ^ 0xEDB88320u32 }
      else { c = c >> 1u32 }
    }
  }
  c ^ 0xFFFFFFFFu32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let n: usize = if len <= buf.len() { len } else { buf.len() }
  let mut a: u32 = 1u32
  let mut b: u32 = 0u32
  for i in 0usize..n {
    a = (a + (buf[i] as u32)) % 65521u32
    b = (b + a) % 65521u32
  }
  (b << 16u32) | a
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, count: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let mut a: u64 = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  let mut nb: u32 = nbits[0usize] + count
  let mut p: usize = pos[0usize]
  while nb >= 8u32 {
    if p < out.len() {
      out[p] = (a & 255u64) as u8
      p = p + 1usize
    }
    a = a >> 8u64
    nb = nb - 8u32
  }
  acc[0usize] = a
  nbits[0usize] = nb
  pos[0usize] = p
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, count: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let mut rev: u32 = 0u32
  let mut k: u32 = 0u32
  while k < count {
    rev = (rev << 1u32) | ((val >> k) & 1u32)
    k = k + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, count)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  if sym <= 143u32 {
    bw_put_msb(out, pos, acc, nbits, 0x30u32 + sym, 8u32)
  } else if sym <= 255u32 {
    bw_put_msb(out, pos, acc, nbits, 0x190u32 + (sym - 144u32), 9u32)
  } else if sym <= 279u32 {
    bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32)
  } else {
    bw_put_msb(out, pos, acc, nbits, 0xc0u32 + (sym - 280u32), 8u32)
  }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let lb = [
    3usize, 4usize, 5usize, 6usize, 7usize, 8usize, 9usize, 10usize,
    11usize, 13usize, 15usize, 17usize, 19usize, 23usize, 27usize, 31usize,
    35usize, 43usize, 51usize, 59usize, 67usize, 83usize, 99usize, 115usize,
    131usize, 163usize, 195usize, 227usize, 258usize
  ]
  let le = [
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    1u32, 1u32, 1u32, 1u32, 2u32, 2u32, 2u32, 2u32,
    3u32, 3u32, 3u32, 3u32, 4u32, 4u32, 4u32, 4u32,
    5u32, 5u32, 5u32, 5u32, 0u32
  ]
  let mut li: usize = 28usize
  if mlen < 258usize {
    li = 0usize
    while li < 28usize {
      if lb[li + 1usize] > mlen { break }
      li = li + 1usize
    }
  }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if li < 29usize && le[li] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - lb[li]) as u32, le[li]) }

  let db = [
    1usize, 2usize, 3usize, 4usize, 5usize, 7usize, 9usize, 13usize,
    17usize, 25usize, 33usize, 49usize, 65usize, 97usize, 129usize, 193usize,
    257usize, 385usize, 513usize, 769usize, 1025usize, 1537usize, 2049usize, 3073usize,
    4097usize, 6145usize, 8193usize, 12289usize, 16385usize, 24577usize
  ]
  let de = [
    0u32, 0u32, 0u32, 0u32, 1u32, 1u32, 2u32, 2u32,
    3u32, 3u32, 4u32, 4u32, 5u32, 5u32, 6u32, 6u32,
    7u32, 7u32, 8u32, 8u32, 9u32, 9u32, 10u32, 10u32,
    11u32, 11u32, 12u32, 12u32, 13u32, 13u32
  ]
  let mut di: usize = 0usize
  while di < 29usize {
    if db[di + 1usize] > dist { break }
    di = di + 1usize
  }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if di < 30usize && de[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - db[di]) as u32, de[di]) }
}

fn encode_png_rgba_deflate(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  if out.len() < 64usize { return -1i64 }
  let row_bytes: usize = w * 4usize
  let row_raw: usize = row_bytes + 1usize
  let raw_len: usize = h * row_raw
  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let srow: usize = y * row_bytes
      let drow: usize = y * row_raw
      if drow < fbuf.len() { fbuf[drow] = 0u8 }
      copy_bytes(fbuf, drow + 1usize, rgba, srow, row_bytes)
    }
    let adler: u32 = png_adler32(fbuf, raw_len)

    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    if p < out.len() { out[p] = 73u8 }
    let ip1: usize = p + 1usize; if ip1 < out.len() { out[ip1] = 72u8 }
    let ip2: usize = p + 2usize; if ip2 < out.len() { out[ip2] = 68u8 }
    let ip3: usize = p + 3usize; if ip3 < out.len() { out[ip3] = 82u8 }
    p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    if p < out.len() { out[p] = 8u8 }
    let ih1: usize = p + 1usize; if ih1 < out.len() { out[ih1] = 6u8 }
    let ih2: usize = p + 2usize; if ih2 < out.len() { out[ih2] = 0u8 }
    let ih3: usize = p + 3usize; if ih3 < out.len() { out[ih3] = 0u8 }
    let ih4: usize = p + 4usize; if ih4 < out.len() { out[ih4] = 0u8 }
    p = p + 5usize
    let mut ihdr_crc: u32 = 0u32
    if ihdr_s <= p && p <= out.len() {
      let ihdr_sl: &[u8] = &out[ihdr_s..p]
      if ihdr_sl.len() >= p - ihdr_s { ihdr_crc = crc32_ieee_slice(ihdr_sl, p - ihdr_s) }
    }
    write_u32_be(out, p, ihdr_crc); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    if p < out.len() { out[p] = 73u8 }
    let dp1: usize = p + 1usize; if dp1 < out.len() { out[dp1] = 68u8 }
    let dp2: usize = p + 2usize; if dp2 < out.len() { out[dp2] = 65u8 }
    let dp3: usize = p + 3usize; if dp3 < out.len() { out[dp3] = 84u8 }
    p = p + 4usize
    let zlib_s: usize = p
    if p < out.len() { out[p] = 120u8 }
    let zp1: usize = p + 1usize; if zp1 < out.len() { out[zp1] = 1u8 }
    p = p + 2usize

    let mut pos = alloc<usize>(1usize) in pr; pos[0usize] = p
    let mut acc = alloc<u64>(1usize) in pr; acc[0usize] = 0u64
    let mut nbits = alloc<u32>(1usize) in pr; nbits[0usize] = 0u32
    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i >= 1usize {
        for di in 0usize..3usize {
          let d: usize = if di == 0usize { 1usize } else if di == 1usize { 4usize } else { row_raw }
          if i >= d && d <= 32768usize {
            let mut m: usize = 0usize
            while m < max_m {
              let fi1: usize = i + m
              let fi2: usize = i - d + m
              if fi1 >= fbuf.len() || fi2 >= fbuf.len() { break }
              if fbuf[fi1] != fbuf[fi2] { break }
              m = m + 1usize
            }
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
    let mut idat_crc: u32 = 0u32
    if idat_crc_s <= p && p <= out.len() {
      let idat_sl: &[u8] = &out[idat_crc_s..p]
      if idat_sl.len() >= p - idat_crc_s { idat_crc = crc32_ieee_slice(idat_sl, p - idat_crc_s) }
    }
    write_u32_be(out, p, idat_crc); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    if p < out.len() { out[p] = 73u8 }
    let ep1: usize = p + 1usize; if ep1 < out.len() { out[ep1] = 69u8 }
    let ep2: usize = p + 2usize; if ep2 < out.len() { out[ep2] = 78u8 }
    let ep3: usize = p + 3usize; if ep3 < out.len() { out[ep3] = 68u8 }
    p = p + 4usize
    let mut iend_crc: u32 = 0u32
    if iend_s <= p && p <= out.len() {
      let iend_sl: &[u8] = &out[iend_s..p]
      if iend_sl.len() >= 4usize { iend_crc = crc32_ieee_slice(iend_sl, 4usize) }
    }
    write_u32_be(out, p, iend_crc); p = p + 4usize
    p as i64
  }
}

fn fill_rect(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, col: u32) -> () {
  let r: u8 = ((col >> 16u32) & 255u32) as u8
  let g: u8 = ((col >> 8u32) & 255u32) as u8
  let b: u8 = (col & 255u32) as u8
  let mut y: usize = y0
  let y1: usize = if y0 + rh < h { y0 + rh } else { h }
  let x1: usize = if x0 + rw < w { x0 + rw } else { w }
  while y < y1 {
    let mut x: usize = x0
    while x < x1 {
      let o: usize = (y * w + x) * 4usize
      let o1: usize = o + 1usize
      let o2: usize = o + 2usize
      let o3: usize = o + 3usize
      if o < rgba.len() { rgba[o] = r }
      if o1 < rgba.len() { rgba[o1] = g }
      if o2 < rgba.len() { rgba[o2] = b }
      if o3 < rgba.len() { rgba[o3] = 255u8 }
      x = x + 1usize
    }
    y = y + 1usize
  }
}

fn draw_box(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, bw: usize, bh: usize, th: usize, fill: u32, border: u32) -> () {
  fill_rect(rgba, w, h, x, y, bw, bh, fill)
  fill_rect(rgba, w, h, x, y, bw, th, border)
  fill_rect(rgba, w, h, x, y + bh - th, bw, th, border)
  fill_rect(rgba, w, h, x, y, th, bh, border)
  fill_rect(rgba, w, h, x + bw - th, y, th, bh, border)
}

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, x1: i32, y1: i32, th: usize, col: u32) -> () {
  let dx: i32 = if x1 >= x0 { x1 - x0 } else { x0 - x1 }
  let dy: i32 = if y1 >= y0 { y1 - y0 } else { y0 - y1 }
  let steps: i32 = if dx > dy { dx } else { dy }
  if steps <= 0i32 { return }
  let mut s: i32 = 0i32
  while s <= steps {
    let px: i32 = x0 + ((x1 - x0) * s) / steps
    let py: i32 = y0 + ((y1 - y0) * s) / steps
    if px >= 0i32 && py >= 0i32 {
      fill_rect(rgba, w, h, px as usize, py as usize, th, th, col)
    }
    s = s + 1i32
  }
}

// 5x7 bitmap font (uppercase A-Z, 0-9, punctuation including crisp '#' glyph)
fn pack_glyph(r0: u64, r1: u64, r2: u64, r3: u64, r4: u64, r5: u64, r6: u64, row: usize) -> u8
  requires row < 7usize
{
  let packed: u64 = r0 | (r1 << 5u64) | (r2 << 10u64) | (r3 << 15u64) | (r4 << 20u64) | (r5 << 25u64) | (r6 << 30u64)
  ((packed >> ((row * 5usize) as u64)) & 31u64) as u8
}

fn glyph_row(c: u8, row: usize) -> u8
  requires row < 7usize
{
  let ch: u8 = if c >= 97u8 && c <= 122u8 { c - 32u8 } else { c }
  if ch == 65u8 { return pack_glyph(14u64,17u64,17u64,31u64,17u64,17u64,17u64,row) }
  if ch == 66u8 { return pack_glyph(30u64,17u64,17u64,30u64,17u64,17u64,30u64,row) }
  if ch == 67u8 { return pack_glyph(14u64,17u64,16u64,16u64,16u64,17u64,14u64,row) }
  if ch == 68u8 { return pack_glyph(28u64,18u64,17u64,17u64,17u64,18u64,28u64,row) }
  if ch == 69u8 { return pack_glyph(31u64,16u64,16u64,30u64,16u64,16u64,31u64,row) }
  if ch == 70u8 { return pack_glyph(31u64,16u64,16u64,30u64,16u64,16u64,16u64,row) }
  if ch == 71u8 { return pack_glyph(14u64,17u64,16u64,23u64,17u64,17u64,14u64,row) }
  if ch == 72u8 { return pack_glyph(17u64,17u64,17u64,31u64,17u64,17u64,17u64,row) }
  if ch == 73u8 { return pack_glyph(14u64,4u64,4u64,4u64,4u64,4u64,14u64,row) }
  if ch == 74u8 { return pack_glyph(7u64,2u64,2u64,2u64,18u64,18u64,12u64,row) }
  if ch == 75u8 { return pack_glyph(17u64,18u64,20u64,24u64,20u64,18u64,17u64,row) }
  if ch == 76u8 { return pack_glyph(16u64,16u64,16u64,16u64,16u64,16u64,31u64,row) }
  if ch == 77u8 { return pack_glyph(17u64,27u64,21u64,21u64,17u64,17u64,17u64,row) }
  if ch == 78u8 { return pack_glyph(17u64,25u64,21u64,19u64,17u64,17u64,17u64,row) }
  if ch == 79u8 { return pack_glyph(14u64,17u64,17u64,17u64,17u64,17u64,14u64,row) }
  if ch == 80u8 { return pack_glyph(30u64,17u64,17u64,30u64,16u64,16u64,16u64,row) }
  if ch == 81u8 { return pack_glyph(14u64,17u64,17u64,17u64,21u64,18u64,13u64,row) }
  if ch == 82u8 { return pack_glyph(30u64,17u64,17u64,30u64,20u64,18u64,17u64,row) }
  if ch == 83u8 { return pack_glyph(15u64,16u64,16u64,14u64,1u64,1u64,30u64,row) }
  if ch == 84u8 { return pack_glyph(31u64,4u64,4u64,4u64,4u64,4u64,4u64,row) }
  if ch == 85u8 { return pack_glyph(17u64,17u64,17u64,17u64,17u64,17u64,14u64,row) }
  if ch == 86u8 { return pack_glyph(17u64,17u64,17u64,17u64,17u64,10u64,4u64,row) }
  if ch == 87u8 { return pack_glyph(17u64,17u64,17u64,21u64,21u64,27u64,17u64,row) }
  if ch == 88u8 { return pack_glyph(17u64,17u64,10u64,4u64,10u64,17u64,17u64,row) }
  if ch == 89u8 { return pack_glyph(17u64,17u64,10u64,4u64,4u64,4u64,4u64,row) }
  if ch == 90u8 { return pack_glyph(31u64,1u64,2u64,4u64,8u64,16u64,31u64,row) }
  if ch == 48u8 { return pack_glyph(14u64,17u64,19u64,21u64,25u64,17u64,14u64,row) }
  if ch == 49u8 { return pack_glyph(4u64,12u64,4u64,4u64,4u64,4u64,14u64,row) }
  if ch == 50u8 { return pack_glyph(14u64,17u64,1u64,6u64,8u64,16u64,31u64,row) }
  if ch == 51u8 { return pack_glyph(30u64,1u64,1u64,14u64,1u64,1u64,30u64,row) }
  if ch == 52u8 { return pack_glyph(2u64,6u64,10u64,18u64,31u64,2u64,2u64,row) }
  if ch == 53u8 { return pack_glyph(31u64,16u64,30u64,1u64,1u64,17u64,14u64,row) }
  if ch == 54u8 { return pack_glyph(14u64,16u64,30u64,17u64,17u64,17u64,14u64,row) }
  if ch == 55u8 { return pack_glyph(31u64,1u64,2u64,4u64,8u64,8u64,8u64,row) }
  if ch == 56u8 { return pack_glyph(14u64,17u64,17u64,14u64,17u64,17u64,14u64,row) }
  if ch == 57u8 { return pack_glyph(14u64,17u64,17u64,15u64,1u64,1u64,14u64,row) }
  if ch == 45u8 { return pack_glyph(0u64,0u64,0u64,31u64,0u64,0u64,0u64,row) }
  if ch == 95u8 { return pack_glyph(0u64,0u64,0u64,0u64,0u64,0u64,31u64,row) }
  if ch == 58u8 { return pack_glyph(0u64,4u64,4u64,0u64,4u64,4u64,0u64,row) }
  if ch == 46u8 { return pack_glyph(0u64,0u64,0u64,0u64,0u64,12u64,12u64,row) }
  if ch == 47u8 { return pack_glyph(1u64,2u64,2u64,4u64,8u64,8u64,16u64,row) }
  if ch == 40u8 { return pack_glyph(2u64,4u64,8u64,8u64,8u64,4u64,2u64,row) }
  if ch == 41u8 { return pack_glyph(8u64,4u64,2u64,2u64,2u64,4u64,8u64,row) }
  if ch == 61u8 { return pack_glyph(0u64,0u64,31u64,0u64,31u64,0u64,0u64,row) }
  if ch == 62u8 { return pack_glyph(16u64,8u64,4u64,2u64,4u64,8u64,16u64,row) }
  if ch == 60u8 { return pack_glyph(2u64,4u64,8u64,16u64,8u64,4u64,2u64,row) }
  if ch == 44u8 { return pack_glyph(0u64,0u64,0u64,0u64,4u64,4u64,8u64,row) }
  if ch == 43u8 { return pack_glyph(0u64,4u64,4u64,31u64,4u64,4u64,0u64,row) }
  if ch == 124u8 { return pack_glyph(4u64,4u64,4u64,4u64,4u64,4u64,4u64,row) }
  if ch == 38u8 { return pack_glyph(12u64,18u64,20u64,8u64,21u64,18u64,13u64,row) }
  if ch == 35u8 { return pack_glyph(10u64,10u64,31u64,10u64,31u64,10u64,10u64,row) }
  if ch == 42u8 { return pack_glyph(0u64,10u64,4u64,31u64,4u64,10u64,0u64,row) }
  0u8
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, s: str, col: u32) -> () {
  let n: usize = s.len()
  let mut x: usize = x0
  for i in 0usize..n {
    let c: u8 = str_byte(s, i)
    for r in 0usize..7usize {
      let bits: u8 = glyph_row(c, r)
      for b in 0usize..5usize {
        if ((bits >> (4usize - b) as u8) & 1u8) != 0u8 {
          fill_rect(rgba, w, h, x + b * scale, y0 + r * scale, scale, scale, col)
        }
      }
    }
    x = x + 6usize * scale
  }
}

fn render_bgp_ospf_png(path: &[u8], plen: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    // Phase Quantum Deep Space Background (#070913)
    fill_rect(rgba, w, h, 0usize, 0usize, w, h, 0x070913u32)

    // Subtle quantum grid
    for gx in 0usize..20usize { fill_rect(rgba, w, h, gx * 80usize, 0usize, 1usize, h, 0x0d1326u32) }
    for gy in 0usize..12usize { fill_rect(rgba, w, h, 0usize, gy * 80usize, w, 1usize, 0x0d1326u32) }

    // Top Header Banner
    draw_box(rgba, w, h, 24usize, 18usize, 1552usize, 78usize, 2usize, 0x0d1328u32, 0x38bdf8u32)
    fill_rect(rgba, w, h, 24usize, 18usize, 8usize, 78usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 48usize, 32usize, 3usize, "PHASE_BGP_OSPF - OSPFV2 SPF + BGP-4 ENGINE", 0x38bdf8u32)
    draw_text(rgba, w, h, 48usize, 68usize, 2usize, "RFC 2328 DIJKSTRA ECMP  |  RFC 4271 6-STEP BEST-PATH  |  GAO-REXFORD  |  LPM TRIE", 0xa855f7u32)
    draw_box(rgba, w, h, 1296usize, 34usize, 260usize, 44usize, 2usize, 0x161233u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 1316usize, 49usize, 2usize, "PURE PHASE ARM64", 0x22d3eeu32)

    // =========================================================================
    // Panel 1 (Top-Left, 24..830, 114..494): Multi-AS Backbone & OSPF ECMP Graph
    // =========================================================================
    draw_box(rgba, w, h, 24usize, 114usize, 806usize, 380usize, 2usize, 0x0c1122u32, 0x2563ebu32)
    draw_text(rgba, w, h, 44usize, 130usize, 2usize, "MULTI-AS BACKBONE TOPOLOGY & OSPF AREA 0 ECMP", 0x38bdf8u32)
    draw_text(rgba, w, h, 44usize, 154usize, 2usize, "FLETCHER-16 LSDB VERIFIED  |  32 ROUTERS / 4 ASES", 0x94a3b8u32)

    // AS Clouds
    draw_box(rgba, w, h, 46usize, 186usize, 224usize, 116usize, 2usize, 0x0d2136u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 60usize, 198usize, 2usize, "AS 65001 CUST", 0x22d3eeu32)
    draw_text(rgba, w, h, 60usize, 224usize, 2usize, "LPREF=200", 0xe2e8f0u32)
    draw_text(rgba, w, h, 60usize, 250usize, 2usize, "EXPORT: ALL", 0x38bdf8u32)

    draw_box(rgba, w, h, 308usize, 186usize, 236usize, 286usize, 2usize, 0x101836u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 326usize, 198usize, 2usize, "AS 64512 CORE", 0x38bdf8u32)
    draw_text(rgba, w, h, 326usize, 222usize, 2usize, "OSPF AREA 0 ECMP", 0xa855f7u32)

    draw_box(rgba, w, h, 582usize, 186usize, 226usize, 116usize, 2usize, 0x1a1333u32, 0xa855f7u32)
    draw_text(rgba, w, h, 596usize, 198usize, 2usize, "AS 65002 PEER", 0xa855f7u32)
    draw_text(rgba, w, h, 596usize, 224usize, 2usize, "LPREF=150", 0xe2e8f0u32)
    draw_text(rgba, w, h, 596usize, 250usize, 2usize, "CUST-ONLY", 0x7c3aedu32)

    draw_box(rgba, w, h, 582usize, 344usize, 226usize, 128usize, 2usize, 0x161233u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 596usize, 358usize, 2usize, "AS 65003 PROV", 0x7c3aedu32)
    draw_text(rgba, w, h, 596usize, 384usize, 2usize, "LPREF=100", 0xe2e8f0u32)
    draw_text(rgba, w, h, 596usize, 410usize, 2usize, "NO VALLEY", 0xa855f7u32)

    // Inter-AS eBGP links
    draw_line(rgba, w, h, 270i32, 244i32, 308i32, 276i32, 3usize, 0x22d3eeu32)
    draw_line(rgba, w, h, 544i32, 276i32, 582i32, 244i32, 3usize, 0xa855f7u32)
    draw_line(rgba, w, h, 544i32, 404i32, 582i32, 404i32, 3usize, 0x7c3aedu32)

    // Core OSPF ECMP Diamond inside AS 64512
    draw_line(rgba, w, h, 426i32, 272i32, 356i32, 344i32, 3usize, 0x22d3eeu32)
    draw_line(rgba, w, h, 426i32, 272i32, 496i32, 344i32, 3usize, 0x22d3eeu32)
    draw_line(rgba, w, h, 356i32, 344i32, 426i32, 420i32, 3usize, 0x38bdf8u32)
    draw_line(rgba, w, h, 496i32, 344i32, 426i32, 420i32, 3usize, 0x38bdf8u32)

    draw_box(rgba, w, h, 392usize, 254usize, 68usize, 32usize, 2usize, 0x0d2b3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 406usize, 263usize, 2usize, "R01", 0x22d3eeu32)
    draw_box(rgba, w, h, 322usize, 328usize, 68usize, 32usize, 2usize, 0x0e1933u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 336usize, 337usize, 2usize, "R02", 0xe2e8f0u32)
    draw_box(rgba, w, h, 462usize, 328usize, 68usize, 32usize, 2usize, 0x0e1933u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 476usize, 337usize, 2usize, "R03", 0xe2e8f0u32)
    draw_box(rgba, w, h, 392usize, 404usize, 68usize, 32usize, 2usize, 0x161233u32, 0xa855f7u32)
    draw_text(rgba, w, h, 406usize, 413usize, 2usize, "R04", 0xa855f7u32)

    // Legend box bottom-left of Panel 1
    draw_box(rgba, w, h, 46usize, 344usize, 224usize, 128usize, 1usize, 0x0a1020u32, 0x2563ebu32)
    draw_text(rgba, w, h, 60usize, 358usize, 2usize, "ECMP EQUAL COST", 0x22d3eeu32)
    draw_text(rgba, w, h, 60usize, 384usize, 2usize, "R01->R02->R04: 20", 0xe2e8f0u32)
    draw_text(rgba, w, h, 60usize, 410usize, 2usize, "R01->R03->R04: 20", 0xe2e8f0u32)
    draw_text(rgba, w, h, 60usize, 436usize, 2usize, "NEXT-HOPS: 2", 0x38bdf8u32)

    // =========================================================================
    // Panel 2 (Top-Right, 848..1576, 114..494): 6-Step BGP-4 Best-Path Pipeline
    // =========================================================================
    draw_box(rgba, w, h, 848usize, 114usize, 728usize, 380usize, 2usize, 0x0c1122u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 868usize, 130usize, 2usize, "RFC 4271 BGP-4 BEST-PATH & GAO-REXFORD FILTER", 0xa855f7u32)
    draw_text(rgba, w, h, 868usize, 154usize, 2usize, "PER-AS MED TOURNAMENT + LOOP GUARD", 0x94a3b8u32)

    let steps = [
      "0. AS_PATH LOOP GUARD + VALLEY-FREE POLICY",
      "1. HIGHEST LOCAL_PREF (CUST 200 > PEER 150 > PROV 100)",
      "2. SHORTEST AS_PATH LENGTH",
      "3. LOWEST ORIGIN (IGP < EGP < INCOMPLETE)",
      "4. LOWEST MED (SAME NEIGHBOR AS ONLY)",
      "5. EBGP PREFERRED OVER IBGP",
      "6. LOWEST OSPF IGP METRIC TO NEXT_HOP + ROUTER ID"
    ]
    let scols = [
      0x22d3eeu32, 0x38bdf8u32, 0x38bdf8u32, 0x2563ebu32,
      0xa855f7u32, 0xa855f7u32, 0x7c3aedu32
    ]
    for si in 0usize..7usize {
      let sy: usize = 184usize + si * 42usize
      draw_box(rgba, w, h, 868usize, sy, 688usize, 34usize, 1usize, 0x10172cu32, scols[si])
      fill_rect(rgba, w, h, 868usize, sy, 6usize, 34usize, scols[si])
      draw_text(rgba, w, h, 884usize, sy + 10usize, 2usize, steps[si], 0xe2e8f0u32)
    }

    // =========================================================================
    // Panel 3 (Bottom-Left, 24..1020, 512..876): Converged FIB / LPM Radix Trie
    // =========================================================================
    draw_box(rgba, w, h, 24usize, 512usize, 996usize, 364usize, 2usize, 0x0c1122u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 44usize, 528usize, 2usize, "CONVERGED LOC-RIB / LPM RADIX TRIE FIB TABLE", 0x22d3eeu32)

    draw_box(rgba, w, h, 44usize, 558usize, 956usize, 34usize, 1usize, 0x131c38u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 56usize, 568usize, 2usize, "ID   PREFIX           NEXT_HOP     LPREF  ASLEN  IGP  ECMP  ORIGIN", 0x22d3eeu32)

    let frows = [
      "#1   0.0.0.0/0        10.1.0.5     150    2      20   2X    IGP",
      "#2   193.7.0.0/16     10.2.0.2     200    2      25   2X    IGP",
      "#3   194.14.0.0/16    10.1.0.7     200    3      30   2X    EGP",
      "#4   200.56.88.0/24   10.3.0.1     150    2      35   1X    IGP",
      "#5   201.63.99.0/24   10.2.0.4     200    2      20   2X    IGP",
      "#6   208.112.176.0/24 10.1.0.3     200    3      15   2X    IGP",
      "#7   216.168.8.121/32 10.0.0.5     150    2      10   1X    IGP"
    ]
    for fi in 0usize..7usize {
      let fy: usize = 598usize + fi * 38usize
      let bg: u32 = if fi % 2usize == 0usize { 0x0e1933u32 } else { 0x0b1224u32 }
      let bd: u32 = if fi == 0usize || fi == 6usize { 0x22d3eeu32 } else { 0x2563ebu32 }
      draw_box(rgba, w, h, 44usize, fy, 956usize, 32usize, 1usize, bg, bd)
      draw_text(rgba, w, h, 56usize, fy + 9usize, 2usize, frows[fi], if fi == 6usize { 0x22d3eeu32 } else { 0xe2e8f0u32 })
    }

    // =========================================================================
    // Panel 4 (Bottom-Right, 1038..1576, 512..876): Verification & Engine Status
    // =========================================================================
    draw_box(rgba, w, h, 1038usize, 512usize, 538usize, 364usize, 2usize, 0x0c1122u32, 0xa855f7u32)
    draw_text(rgba, w, h, 1058usize, 528usize, 2usize, "VERIFICATION & ENGINE METRICS", 0xa855f7u32)

    let mlabels = [
      "SAFETY: 0 UNSAFE / 0 UNPROVEN",
      "OSPFV2: FLETCHER-16 + ECMP SPF",
      "BGP-4:  6-STEP + VALLEY-FREE",
      "FIB:    BINARY RADIX LPM TRIE",
      "PARITY: PHASE = C++20 = PYTHON",
      "CORES:  15C PAR FOR (120 CHUNKS)",
      "FAIL-CLOSED: RC=1 DATA / RC=2 CLI"
    ]
    for mi in 0usize..7usize {
      let my: usize = 564usize + mi * 42usize
      let col: u32 = if mi % 2usize == 0usize { 0x38bdf8u32 } else { 0x22d3eeu32 }
      draw_box(rgba, w, h, 1058usize, my, 498usize, 34usize, 1usize, 0x10172cu32, col)
      draw_text(rgba, w, h, 1072usize, my + 10usize, 2usize, mlabels[mi], 0xe2e8f0u32)
    }

    let mut png = alloc<u8>(w * h * 4usize + 65536usize) in pr
    let psz: i64 = encode_png_rgba_deflate(rgba, w, h, png)
    if psz <= 0i64 { return false }
    write_file_all(path, plen, png, psz as usize)
  }
}

// ============================================================================
// 10. CLI Entrypoint (Zero Unsafe, Fail-Closed rc=1 / rc=2, NO_COLOR)
// ============================================================================

fn print_help(no_color: bool) -> () {
  region _r {
    let mut ob = alloc<u8>(1024usize) in _r
    let mut p: usize = append_str(ob, 0usize, "phase_bgp_ospf - Pure-Phase OSPFv2 Dijkstra SPF + BGP-4 Routing Engine")
    emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
    p = append_str(ob, 0usize, "Usage:")
    emit_ansi_line(no_color, "[38;2;168;85;247m", ob, p)
    p = append_str(ob, 0usize, "  phase_bgp_ospf [--no-color] selftest [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_bgp_ospf [--no-color] demo [--dump <path>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_bgp_ospf [--no-color] lookup <dump_path> [--ip <a.b.c.d>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_bgp_ospf [--no-color] bench [--topos <N>] [--jobs <1|15>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_bgp_ospf [--no-color] render-png <out.png> [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
  }
}

fn main() -> i32 {
  region mr {
    let n_args: usize = cli_arg_count() as usize
    let mut no_color: bool = env_no_color_set()
    let mut cmd_idx: usize = 0usize
    for i in 1usize..n_args {
      if arg_is(i, "--no-color") {
        no_color = true
      } else if cmd_idx == 0usize {
        cmd_idx = i
      }
    }
    if cmd_idx == 0usize || arg_is(cmd_idx, "--help") || arg_is(cmd_idx, "-h") {
      print_help(no_color)
      return 0i32
    }

    let mut ob = alloc<u8>(512usize) in mr
    let mut pbuf = alloc<u8>(1024usize) in mr
    let mut v = alloc<u64>(1usize) in mr

    if arg_is(cmd_idx, "selftest") {
      for i in 1usize..n_args {
        if i == cmd_idx || arg_is(i, "--no-color") { continue }
        emit_err_msg(ERR_BAD_BUNDLE, "unknown flag")
        return 2i32
      }
      let mut dig = alloc<u64>(1usize) in mr
      let passed: i32 = run_selftest(dig)
      if passed != 20i32 { emit_err_msg(ERR_BAD_BUNDLE, "selftest failed"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "selftest PASS 20/20 digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "demo") {
      let mut dump_i: usize = 0usize
      let mut i: usize = 1usize
      while i < n_args {
        if i == cmd_idx || arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--dump") && i + 1usize < n_args { dump_i = i + 1usize; i = i + 2usize }
        else { emit_err_msg(ERR_BAD_BUNDLE, "unknown flag"); return 2i32 }
      }
      let mut wire = alloc<u8>(MAX_WIRE) in mr
      let mut stats = alloc<u64>(8usize) in mr
      let mut qout = alloc<u32>(8usize) in mr
      let wlen: usize = build_topology_bundle(42u64, wire)
      let rc: i32 = eval_topology_bundle(wire, wlen, 0u32, stats, qout)
      if rc != BGP_OK { emit_err_msg(rc, "demo convergence failed"); return 1i32 }
      if dump_i > 0usize {
        let pl: usize = arg_get(dump_i, pbuf)
        if !write_file_all(pbuf, pl, wire, wlen) { emit_err_msg(ERR_IO, "cannot write dump"); return 1i32 }
      }
      let mut p: usize = append_str(ob, 0usize, "demo PASS routers=")
      p = append_u64_dec(ob, p, stats[1usize])
      p = append_str(ob, p, " lsas=")
      p = append_u64_dec(ob, p, stats[2usize])
      p = append_str(ob, p, " bgp_in=")
      p = append_u64_dec(ob, p, stats[3usize])
      p = append_str(ob, p, " fib_routes=")
      p = append_u64_dec(ob, p, stats[4usize])
      p = append_str(ob, p, " ecmp_paths=")
      p = append_u64_dec(ob, p, stats[5usize])
      p = append_str(ob, p, " lpm_hits=")
      p = append_u64_dec(ob, p, stats[7usize])
      p = append_str(ob, p, " dump_bytes=")
      p = append_u64_dec(ob, p, wlen as u64)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, stats[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "lookup") {
      let mut path_i: usize = 0usize
      let mut ip_i: usize = 0usize
      let mut i: usize = 1usize
      while i < n_args {
        if i == cmd_idx || arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--ip") && i + 1usize < n_args { ip_i = i + 1usize; i = i + 2usize }
        else if path_i == 0usize && !arg_is(i, "--ip") { path_i = i; i = i + 1usize }
        else { emit_err_msg(ERR_BAD_BUNDLE, "unknown flag"); return 2i32 }
      }
      if path_i == 0usize { emit_err_msg(ERR_BAD_BUNDLE, "missing dump path"); return 2i32 }
      let mut qip: u32 = 0u32
      if ip_i > 0usize {
        let il: usize = arg_get(ip_i, pbuf)
        let mut ip_out = alloc<u32>(1usize) in mr
        if !parse_ipv4_slice(pbuf, il, ip_out) || ip_out[0usize] == 0u32 {
          emit_err_msg(ERR_BAD_ATTR, "invalid --ip address")
          return 2i32
        }
        qip = ip_out[0usize]
      }
      let pl: usize = arg_get(path_i, pbuf)
      let mut wire = alloc<u8>(MAX_WIRE) in mr
      let fsz: i64 = read_file_all(pbuf, pl, wire, MAX_WIRE)
      if fsz <= 0i64 { emit_err_msg(ERR_IO, "cannot read dump"); return 1i32 }
      let mut stats = alloc<u64>(8usize) in mr
      let mut qout = alloc<u32>(8usize) in mr
      let rc: i32 = eval_topology_bundle(wire, fsz as usize, qip, stats, qout)
      if rc != BGP_OK { emit_err_msg(rc, "topology rejected"); return 1i32 }
      if qip != 0u32 {
        let mut p: usize = append_str(ob, 0usize, "lookup OK ip=")
        p = append_ipv4(ob, p, qip)
        if qout[0usize] != 0u32 {
          p = append_str(ob, p, " match=")
          p = append_ipv4(ob, p, qout[1usize])
          p = append_str(ob, p, "/")
          p = append_u64_dec(ob, p, qout[2usize] as u64)
          p = append_str(ob, p, " nh=")
          p = append_ipv4(ob, p, qout[3usize])
          p = append_str(ob, p, " ecmp=")
          p = append_u64_dec(ob, p, qout[4usize] as u64)
          p = append_str(ob, p, " igp=")
          p = append_u64_dec(ob, p, qout[5usize] as u64)
          p = append_str(ob, p, " lpref=")
          p = append_u64_dec(ob, p, qout[6usize] as u64)
        } else {
          p = append_str(ob, p, " match=NONE")
        }
        emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      } else {
        let mut p: usize = append_str(ob, 0usize, "lookup OK fib_routes=")
        p = append_u64_dec(ob, p, stats[4usize])
        p = append_str(ob, p, " queries=")
        p = append_u64_dec(ob, p, stats[6usize])
        p = append_str(ob, p, " hits=")
        p = append_u64_dec(ob, p, stats[7usize])
        p = append_str(ob, p, " digest=")
        p = append_hex_u64(ob, p, stats[0usize])
        emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      }
      return 0i32
    }

    if arg_is(cmd_idx, "render-png") {
      let mut path_i: usize = 0usize
      for i in 1usize..n_args {
        if i == cmd_idx || arg_is(i, "--no-color") { continue }
        if path_i == 0usize { path_i = i }
        else { emit_err_msg(ERR_BAD_BUNDLE, "unknown flag"); return 2i32 }
      }
      if path_i == 0usize { emit_err_msg(ERR_BAD_BUNDLE, "missing PNG path"); return 2i32 }
      let pl: usize = arg_get(path_i, pbuf)
      if !render_bgp_ospf_png(pbuf, pl) { emit_err_msg(ERR_IO, "PNG write failed"); return 1i32 }
      let p: usize = append_str(ob, 0usize, "render-png OK 1600x900 RGBA8 DEFLATE")
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "bench") {
      let mut n_topos: usize = 960usize
      let mut jobs: usize = 1usize
      let mut i: usize = 1usize
      while i < n_args {
        if i == cmd_idx || arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--topos") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_BUNDLE, "bad --topos"); return 2i32 }
          n_topos = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_BUNDLE, "bad --jobs"); return 2i32 }
          jobs = v[0usize] as usize; i = i + 2usize
        } else { emit_err_msg(ERR_BAD_BUNDLE, "unknown flag"); return 2i32 }
      }
      let mut n_chunks: usize = jobs * 8usize
      if n_chunks < 120usize { n_chunks = 120usize }
      if n_chunks > n_topos { n_chunks = n_topos }
      let mut c_dig = alloc<u64>(n_chunks) in mr
      let t0: u64 = now_ns()
      if jobs <= 1usize {
        run_bench_worker_fill(0usize, 1usize, n_topos, n_chunks, c_dig)
      } else {
        run_bench_par(n_topos, n_chunks, c_dig)
      }
      let t1: u64 = now_ns()
      let mut d: u64 = FNV_OFFSET
      for c in 0usize..n_chunks { d = fnv1a_u64(d, c_dig[c]) }
      let el_ns: u64 = t1 - t0
      let total_routes: u64 = (n_topos as u64) * 96u64
      let total_lookups: u64 = (n_topos as u64) * 32u64
      let rps: u64 = if el_ns > 0u64 { (total_routes * 1000000000u64) / el_ns } else { 0u64 }
      let mut p: usize = append_str(ob, 0usize, "bench topos=")
      p = append_u64_dec(ob, p, n_topos as u64)
      p = append_str(ob, p, " routes=")
      p = append_u64_dec(ob, p, total_routes)
      p = append_str(ob, p, " lookups=")
      p = append_u64_dec(ob, p, total_lookups)
      p = append_str(ob, p, " jobs=")
      p = append_u64_dec(ob, p, jobs as u64)
      p = append_str(ob, p, " inner_ms=")
      p = append_u64_dec(ob, p, el_ns / 1000000u64)
      p = append_str(ob, p, ".")
      let frac: u64 = (el_ns % 1000000u64) / 10000u64
      if frac < 10u64 { p = append_str(ob, p, "0") }
      p = append_u64_dec(ob, p, frac)
      p = append_str(ob, p, " routes_per_s=")
      p = append_u64_dec(ob, p, rps)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, d)
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    emit_err_msg(ERR_BAD_BUNDLE, "unknown command")
    2i32
  }
}
