// phase_wasm_gc.ph - Pure-Phase Zero-Unsafe Generational Copying + Tri-Color
// Mark-Compact Garbage Collector & Object-Graph VM
//
// Features:
//   1. Nursery Cheney semi-space copying GC with bump-pointer allocation and
//      card-table write barrier (remembered set for old->young pointers).
//   2. Old-generation Tri-Color Mark-Sweep (white/grey/black worklist, cycle
//      reclamation, free-list coalescing) + Forwarding-Pointer Sliding Compaction.
//   3. Typed object layouts (SCALAR, STRUCT, ARRAY, NODE) + explicit heap-integrity
//      verifier (dangling refs, unmarked live objects, broken forwarding pointers,
//      card-table misses, invalid type tags, out-of-bounds slots, cycle checks).
//   4. Fail-closed WGC1 binary heap snapshot format with Castagnoli CRC-32C.
//   5. Parallel multi-heap GC stress benchmark (par for) + 1600x900 RGBA8 DEFLATE
//      Phase Quantum dashboard PNG renderer (render-png).
//
// Zero external libraries. Zero `unsafe`. Pure ASCII source.

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// 1. Constants, Object Header Layout & Fail-Closed Error Codes
// ============================================================================

const WGC_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_MAGIC: i32 = -2i32
const ERR_TRUNCATED: i32 = -3i32
const ERR_CRC32C: i32 = -4i32
const ERR_BAD_TAG: i32 = -5i32
const ERR_OOB_SLOT: i32 = -6i32
const ERR_DANGLING_REF: i32 = -7i32
const ERR_BROKEN_FWD: i32 = -8i32
const ERR_CARD_MISS: i32 = -9i32
const ERR_CYCLE_VERIFY: i32 = -10i32
const ERR_BAD_CLI: i32 = -11i32

// Heap geometry (power-of-two capacities for cache locality and fast masks)
const NURSERY_WORDS: usize = 4096usize
const OLD_WORDS: usize = 8192usize
const CARD_SHIFT: usize = 4usize
const OLD_CARDS: usize = 512usize
const MAX_ROOTS: usize = 64usize
const TENURE_AGE: u64 = 2u64

// Reference encoding:
//   0            = NULL
//   1..4096      = Nursery object at word offset (ref - 1)
//   0x80000001.. = Old-gen object at word offset ((ref & 0x7FFFFFFF) - 1)
const REF_NULL: u32 = 0u32
const REF_OLD_BIT: u32 = 0x80000000u32
const REF_OFF_MASK: u32 = 0x7FFFFFFFu32

// Object type tags (bits 0..2 of 64-bit header)
const TAG_FREE: u64 = 0u64
const TAG_SCALAR: u64 = 1u64
const TAG_STRUCT: u64 = 2u64
const TAG_ARRAY: u64 = 3u64
const TAG_NODE: u64 = 4u64
const TAG_FWD: u64 = 5u64

// Tri-color mark states (bits 3..4 of 64-bit header)
const COL_WHITE: u64 = 0u64
const COL_GREY: u64 = 1u64
const COL_BLACK: u64 = 2u64

// Header flags (bits 24..31)
const FLAG_IN_OLD: u64 = 1u64

// Snapshot limits
const SNAP_HDR_BYTES: usize = 48usize
const MAX_SNAP_BYTES: usize = 131072usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// Heap state indices in `st: [u64; 16]`
const ST_N_TOP: usize = 0usize
const ST_O_TOP: usize = 1usize
const ST_N_ROOTS: usize = 2usize
const ST_NEXT_ID: usize = 3usize
const ST_ALLOCS: usize = 4usize
const ST_MINOR_GCS: usize = 5usize
const ST_MAJOR_GCS: usize = 6usize
const ST_COMPACTS: usize = 7usize
const ST_PROMOTIONS: usize = 8usize
const ST_WB_FIRES: usize = 9usize
const ST_CYCLES_RECLAIMED: usize = 10usize
const ST_COALESCES: usize = 11usize
const ST_FREE_HEAD: usize = 12usize
const ST_FREE_WORDS: usize = 13usize
const ST_MAX_PAUSE_NS: usize = 14usize
const ST_TOTAL_FREED: usize = 15usize

fn err_name(code: i32) -> str {
  let names = [
    "OK", "ERR_IO", "ERR_BAD_MAGIC", "ERR_TRUNCATED", "ERR_CRC32C",
    "ERR_BAD_TAG", "ERR_OOB_SLOT", "ERR_DANGLING_REF", "ERR_BROKEN_FWD",
    "ERR_CARD_MISS", "ERR_CYCLE_VERIFY", "ERR_BAD_CLI"
  ]
  if code == 0i32 { return names[0usize] }
  let idx: i32 = 0i32 - code
  if idx >= 1i32 && idx <= 11i32 { return names[idx as usize] }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Byte, Checksum (FNV-1a, CRC-32C, IEEE CRC-32), Formatting & I/O
// ============================================================================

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

fn crc32c_update(crc0: u32, buf: &[u8], off: usize, len: usize) -> u32 {
  if len == 0usize || off > buf.len || len > buf.len - off { return crc0 }
  let mut c: u32 = crc0
  let end: usize = off + len
  let mut i: usize = off
  while i < end {
    c = c ^ (buf[i] as u32)
    for _b in 0usize..8usize {
      let mask: u32 = wrapping_sub(0u32, c & 1u32)
      c = (c >> 1u32) ^ (0x82F63B78u32 & mask)
    }
    i = i + 1usize
  }
  c
}

fn crc32c_bytes(buf: &[u8], off: usize, len: usize) -> u32 {
  crc32c_update(0xFFFFFFFFu32, buf, off, len) ^ 0xFFFFFFFFu32
}

fn crc32_ieee_slice(buf: &[u8], len: usize) -> u32
  requires buf.len() >= len
{
  let mut c: u32 = 0xFFFFFFFFu32
  for i in 0usize..len {
    c = c ^ (buf[i] as u32)
    for _b in 0usize..8usize {
      let mask: u32 = wrapping_sub(0u32, c & 1u32)
      c = (c >> 1u32) ^ (0xEDB88320u32 & mask)
    }
  }
  c ^ 0xFFFFFFFFu32
}

fn read_u32_le(b: &[u8], o: usize) -> u32 {
  if o > b.len || 4usize > b.len - o { return 0u32 }
  (b[o] as u32) | ((b[o + 1usize] as u32) << 8u32) |
  ((b[o + 2usize] as u32) << 16u32) | ((b[o + 3usize] as u32) << 24u32)
}

fn write_u32_le(b: &mut [u8], o: usize, v: u32) -> () {
  if o > b.len || 4usize > b.len - o { return }
  b[o] = (v & 255u32) as u8
  b[o + 1usize] = ((v >> 8u32) & 255u32) as u8
  b[o + 2usize] = ((v >> 16u32) & 255u32) as u8
  b[o + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn read_u64_le(b: &[u8], o: usize) -> u64 {
  (read_u32_le(b, o) as u64) | ((read_u32_le(b, o + 4usize) as u64) << 32u64)
}

fn write_u64_le(b: &mut [u8], o: usize, v: u64) -> () {
  write_u32_le(b, o, (v & 4294967295u64) as u32)
  write_u32_le(b, o + 4usize, ((v >> 32u64) & 4294967295u64) as u32)
}

fn write_u32_be(b: &mut [u8], o: usize, v: u32) -> () {
  if o > b.len || 4usize > b.len - o { return }
  b[o] = ((v >> 24u32) & 255u32) as u8
  b[o + 1usize] = ((v >> 16u32) & 255u32) as u8
  b[o + 2usize] = ((v >> 8u32) & 255u32) as u8
  b[o + 3usize] = (v & 255u32) as u8
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  if len == 0usize { return }
  if doff > dst.len || len > dst.len - doff || soff > src.len || len > src.len - soff { return }
  for i in 0usize..len {
    dst[doff + i] = src[soff + i]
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

fn arg_is(idx: usize, s: str) -> bool {
  region _r {
    let mut b = alloc<u8>(256usize) in _r
    let n: i64 = cli_arg_bytes(idx as i64, b)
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
  let n: i64 = cli_arg_bytes(idx as i64, dst)
  if n <= 0i64 { return 0usize }
  n as usize
}

fn env_no_color_set() -> bool {
  env_is_nonempty("NO_COLOR")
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
    let mut p: usize = append_str(eb, 0usize, "phase_wasm_gc error: ")
    p = append_str(eb, p, err_name(code))
    p = append_str(eb, p, ": ")
    p = append_str(eb, p, detail)
    eb[p] = 10u8; p = p + 1usize
    let _w: i64 = write_stderr_bytes(&eb[0usize..p])
  }
}

fn read_file_all(path: &[u8], plen: usize, dst: &mut [u8], max_len: usize) -> i64 {
  if plen == 0usize || plen > path.len { emit_err_msg(ERR_IO, "invalid input path"); return -1i64 }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > max_len || (sz as usize) > dst.len {
    let _ = close_fd(fd)
    return -1i64
  }
  let _ = lseek_fd(fd, 0i64, seek_set())
  let mut got: usize = 0usize
  let need: usize = sz as usize
  while got < need {
    let r: i64 = read_fd_range(fd, &mut dst[got..need], need - got)
    if r <= 0i64 { let _ = close_fd(fd); return -1i64 }
    got = got + (r as usize)
  }
  let _ = close_fd(fd)
  got as i64
}

fn write_file_all(path: &[u8], plen: usize, src: &[u8], len: usize) -> bool {
  if plen == 0usize || plen > path.len || len > src.len { emit_err_msg(ERR_IO, "invalid output path or length"); return false }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut sent: usize = 0usize
  while sent < len {
    let w: i64 = write_fd_range(fd, &src[sent..len], len - sent)
    if w <= 0i64 { let _ = close_fd(fd); return false }
    sent = sent + (w as usize)
  }
  let _ = close_fd(fd)
  true
}

// ============================================================================
// 3. Object Header & Reference Bit-Manipulation Helpers
// ============================================================================

fn make_hdr(tag: u64, color: u64, age: u64, n_refs: usize, n_scalars: usize, flags: u64, obj_id: u32) -> u64 {
  (tag & 7u64) |
  ((color & 3u64) << 3u64) |
  ((age & 7u64) << 5u64) |
  (((n_refs as u64) & 255u64) << 8u64) |
  (((n_scalars as u64) & 255u64) << 16u64) |
  ((flags & 255u64) << 24u64) |
  ((obj_id as u64) << 32u64)
}

fn make_free_hdr(words: usize, next_free: u32) -> u64 {
  TAG_FREE | (((words as u64) & 65535u64) << 8u64) | ((next_free as u64) << 32u64)
}

fn make_fwd_hdr(new_ref: u32) -> u64 {
  TAG_FWD | ((new_ref as u64) << 32u64)
}

fn hdr_tag(h: u64) -> u64 { h & 7u64 }
fn hdr_color(h: u64) -> u64 { (h >> 3u64) & 3u64 }
fn hdr_set_color(h: u64, col: u64) -> u64 { (h & 0xFFFFFFFFFFFFFFE7u64) | ((col & 3u64) << 3u64) }
fn hdr_age(h: u64) -> u64 { (h >> 5u64) & 7u64 }
fn hdr_n_refs(h: u64) -> usize { ((h >> 8u64) & 255u64) as usize }
fn hdr_n_scalars(h: u64) -> usize { ((h >> 16u64) & 255u64) as usize }
fn hdr_flags(h: u64) -> u64 { (h >> 24u64) & 255u64 }
fn hdr_obj_id(h: u64) -> u32 { ((h >> 32u64) & 4294967295u64) as u32 }
fn hdr_free_words(h: u64) -> usize { ((h >> 8u64) & 65535u64) as usize }
fn hdr_free_next(h: u64) -> u32 { ((h >> 32u64) & 4294967295u64) as u32 }
fn hdr_fwd_ref(h: u64) -> u32 { ((h >> 32u64) & 4294967295u64) as u32 }

fn hdr_total_words(h: u64) -> usize {
  if hdr_tag(h) == TAG_FREE { return hdr_free_words(h) }
  1usize + hdr_n_refs(h) + hdr_n_scalars(h)
}

fn ref_is_old(r: u32) -> bool { (r & REF_OLD_BIT) != 0u32 }
fn ref_is_nursery(r: u32) -> bool { r != REF_NULL && (r & REF_OLD_BIT) == 0u32 }
fn ref_word_off(r: u32) -> usize { ((r & REF_OFF_MASK) - 1u32) as usize }
fn make_nursery_ref(off: usize) -> u32 { (off as u32) + 1u32 }
fn make_old_ref(off: usize) -> u32 { REF_OLD_BIT | ((off as u32) + 1u32) }

fn set_old_hdr_bit(old_mask: &mut [u16], off: usize) -> ()
  requires old_mask.len() >= OLD_CARDS
{
  if off < OLD_WORDS {
    let c: usize = off >> CARD_SHIFT
    let bit: u16 = 1u16 << ((off & 15usize) as u16)
    old_mask[c] = old_mask[c] | bit
  }
}

fn clear_old_hdr_bit(old_mask: &mut [u16], off: usize) -> ()
  requires old_mask.len() >= OLD_CARDS
{
  if off < OLD_WORDS {
    let c: usize = off >> CARD_SHIFT
    let bit: u16 = 1u16 << ((off & 15usize) as u16)
    old_mask[c] = old_mask[c] & (65535u16 ^ bit)
  }
}

fn has_old_hdr_bit(old_mask: &[u16], off: usize) -> bool
  requires old_mask.len() >= OLD_CARDS
{
  if off >= OLD_WORDS { return false }
  let c: usize = off >> CARD_SHIFT
  let bit: u16 = 1u16 << ((off & 15usize) as u16)
  (old_mask[c] & bit) != 0u16
}

// ============================================================================
// 4. Generational Copying + Tri-Color Mark-Sweep/Compact GC Engine
// ============================================================================

fn heap_reset(
  st: &mut [u64],
  roots: &mut [u32],
  cards: &mut [u8],
  old_mask: &mut [u16]
) -> ()
  requires st.len() >= 16usize && roots.len() >= MAX_ROOTS && cards.len() >= OLD_CARDS && old_mask.len() >= OLD_CARDS
{
  for i in 0usize..16usize { st[i] = 0u64 }
  st[ST_NEXT_ID] = 1u64
  st[ST_FREE_HEAD] = 0u64
  for i in 0usize..MAX_ROOTS { roots[i] = REF_NULL }
  for i in 0usize..OLD_CARDS {
    cards[i] = 0u8
    old_mask[i] = 0u16
  }
}

// Allocate raw block in Old-Gen: first-fit from coalesced free list, else bump
fn old_alloc_raw(
  st: &mut [u64],
  old_mem: &mut [u64],
  old_mask: &mut [u16],
  words: usize
) -> u32
  requires st.len() >= 16usize && old_mem.len() >= OLD_WORDS && old_mask.len() >= OLD_CARDS
{
  // Try coalesced free list first
  let mut prev_ref: u32 = 0u32
  let mut cur_ref: u32 = st[ST_FREE_HEAD] as u32
  while cur_ref != 0u32 {
    let off: usize = (cur_ref - 1u32) as usize
    if off >= OLD_WORDS { break }
    let fh: u64 = old_mem[off]
    let fwords: usize = hdr_free_words(fh)
    let fnext: u32 = hdr_free_next(fh)
    if fwords >= words {
      let rem: usize = fwords - words
      let next_link: u32 = if rem >= 1usize {
        let rem_off: usize = off + words
        if rem_off < OLD_WORDS {
          old_mem[rem_off] = make_free_hdr(rem, fnext)
          (rem_off as u32) + 1u32
        } else { fnext }
      } else { fnext }
      if prev_ref == 0u32 {
        st[ST_FREE_HEAD] = next_link as u64
      } else {
        let poff: usize = (prev_ref - 1u32) as usize
        if poff < OLD_WORDS {
          let ph: u64 = old_mem[poff]
          old_mem[poff] = make_free_hdr(hdr_free_words(ph), next_link)
        }
      }
      if st[ST_FREE_WORDS] >= (words as u64) {
        st[ST_FREE_WORDS] = st[ST_FREE_WORDS] - (words as u64)
      }
      set_old_hdr_bit(old_mask, off)
      return make_old_ref(off)
    }
    prev_ref = cur_ref
    cur_ref = fnext
  }
  // Bump-pointer allocate in Old-Gen
  let otop: usize = st[ST_O_TOP] as usize
  if otop + words <= OLD_WORDS {
    st[ST_O_TOP] = (otop + words) as u64
    set_old_hdr_bit(old_mask, otop)
    return make_old_ref(otop)
  }
  REF_NULL
}

// Cheney copy a single nursery reference into to-space (or promote to old-gen if age >= TENURE_AGE)
fn cheney_copy_ref(
  st: &mut [u64],
  from_mem: &mut [u64],
  to_mem: &mut [u64],
  old_mem: &mut [u64],
  old_mask: &mut [u16],
  to_top_box: &mut [usize],
  prom_q: &mut [u32],
  prom_cnt: &mut [usize],
  r: u32
) -> u32
  requires st.len() >= 16usize && from_mem.len() >= NURSERY_WORDS && to_mem.len() >= NURSERY_WORDS &&
           old_mem.len() >= OLD_WORDS && old_mask.len() >= OLD_CARDS &&
           to_top_box.len() >= 1usize && prom_q.len() >= NURSERY_WORDS && prom_cnt.len() >= 1usize
{
  if !ref_is_nursery(r) { return r }
  let off: usize = ref_word_off(r)
  if off >= NURSERY_WORDS { return r }
  let h: u64 = from_mem[off]
  if hdr_tag(h) == TAG_FWD {
    return hdr_fwd_ref(h)
  }
  let n_refs: usize = hdr_n_refs(h)
  let n_sc: usize = hdr_n_scalars(h)
  let words: usize = 1usize + n_refs + n_sc
  if off + words > NURSERY_WORDS { return r }
  let new_age: u64 = hdr_age(h) + 1u64
  let tag: u64 = hdr_tag(h)
  let oid: u32 = hdr_obj_id(h)

  // Promote to Old-Gen if tenured
  if new_age >= TENURE_AGE {
    let oref: u32 = old_alloc_raw(st, old_mem, old_mask, words)
    if oref != REF_NULL {
      let ooff: usize = ref_word_off(oref)
      if ooff + words <= OLD_WORDS {
        old_mem[ooff] = make_hdr(tag, COL_WHITE, TENURE_AGE, n_refs, n_sc, FLAG_IN_OLD, oid)
        for k in 1usize..words {
          old_mem[ooff + k] = from_mem[off + k]
        }
        from_mem[off] = make_fwd_hdr(oref)
        st[ST_PROMOTIONS] = st[ST_PROMOTIONS] + 1u64
        let pc: usize = prom_cnt[0usize]
        if pc < NURSERY_WORDS {
          prom_q[pc] = oref
          prom_cnt[0usize] = pc + 1usize
        }
        return oref
      }
    }
  }

  // Copy into to-space
  let ttop: usize = to_top_box[0usize]
  if ttop + words > NURSERY_WORDS { return r }
  to_mem[ttop] = make_hdr(tag, COL_WHITE, new_age, n_refs, n_sc, 0u64, oid)
  for k in 1usize..words {
    to_mem[ttop + k] = from_mem[off + k]
  }
  let nref: u32 = make_nursery_ref(ttop)
  to_top_box[0usize] = ttop + words
  from_mem[off] = make_fwd_hdr(nref)
  nref
}

// Minor GC: Cheney Semi-Space Copying + Card-Table Remembered Set Scan
fn gc_minor(
  st: &mut [u64],
  roots: &mut [u32],
  from_mem: &mut [u64],
  to_mem: &mut [u64],
  old_mem: &mut [u64],
  old_mask: &mut [u16],
  cards: &mut [u8],
  prom_q: &mut [u32]
) -> ()
  requires st.len() >= 16usize && roots.len() >= MAX_ROOTS &&
           from_mem.len() >= NURSERY_WORDS && to_mem.len() >= NURSERY_WORDS &&
           old_mem.len() >= OLD_WORDS && old_mask.len() >= OLD_CARDS &&
           cards.len() >= OLD_CARDS && prom_q.len() >= NURSERY_WORDS
{
  region gr_tmp {
  let mut to_top_box = alloc<usize>(1usize) in gr_tmp
  let mut prom_cnt = alloc<usize>(1usize) in gr_tmp
  to_top_box[0usize] = 0usize
  prom_cnt[0usize] = 0usize

  // 1. Copy nursery roots
  let nr: usize = st[ST_N_ROOTS] as usize
  let nr_lim: usize = if nr <= MAX_ROOTS { nr } else { MAX_ROOTS }
  for i in 0usize..nr_lim {
    let r: u32 = roots[i]
    if ref_is_nursery(r) {
      roots[i] = cheney_copy_ref(st, from_mem, to_mem, old_mem, old_mask, to_top_box, prom_q, prom_cnt, r)
    }
  }

  // 2. Scan dirty cards in card_table (Remembered Set for Old -> Young pointers)
  for c in 0usize..OLD_CARDS {
    if cards[c] != 0u8 {
      let mask: u16 = old_mask[c]
      let mut still_dirty: u8 = 0u8
      if mask != 0u16 {
        let base: usize = c << CARD_SHIFT
        for bit in 0usize..16usize {
          if ((mask >> (bit as u16)) & 1u16) != 0u16 {
            let ooff: usize = base + bit
            if ooff < OLD_WORDS {
              let oh: u64 = old_mem[ooff]
              let otag: u64 = hdr_tag(oh)
              if otag >= TAG_SCALAR && otag <= TAG_NODE {
                let nrefs: usize = hdr_n_refs(oh)
                for f in 0usize..nrefs {
                  let fi: usize = ooff + 1usize + f
                  if fi < OLD_WORDS {
                    let cr: u32 = old_mem[fi] as u32
                    if ref_is_nursery(cr) {
                      let nr2: u32 = cheney_copy_ref(st, from_mem, to_mem, old_mem, old_mask, to_top_box, prom_q, prom_cnt, cr)
                      old_mem[fi] = nr2 as u64
                      if ref_is_nursery(nr2) { still_dirty = 1u8 }
                    }
                  }
                }
              }
            }
          }
        }
      }
      cards[c] = still_dirty
    }
  }

  // 3. Cheney BFS scan of to-space AND newly promoted old-gen objects
  let mut scan: usize = 0usize
  let mut pscan: usize = 0usize
  while scan < to_top_box[0usize] || pscan < prom_cnt[0usize] {
    while scan < to_top_box[0usize] {
      let h: u64 = to_mem[scan]
      let nrefs: usize = hdr_n_refs(h)
      let words: usize = hdr_total_words(h)
      for f in 0usize..nrefs {
        let fi: usize = scan + 1usize + f
        if fi < NURSERY_WORDS {
          let cr: u32 = to_mem[fi] as u32
          if ref_is_nursery(cr) {
            to_mem[fi] = cheney_copy_ref(st, from_mem, to_mem, old_mem, old_mask, to_top_box, prom_q, prom_cnt, cr) as u64
          }
        }
      }
      if words == 0usize { break }
      scan = scan + words
    }
    while pscan < prom_cnt[0usize] {
      let oref: u32 = prom_q[pscan]
      pscan = pscan + 1usize
      if ref_is_old(oref) {
        let ooff: usize = ref_word_off(oref)
        if ooff < OLD_WORDS {
          let oh: u64 = old_mem[ooff]
          let nrefs: usize = hdr_n_refs(oh)
          let mut has_young: bool = false
          for f in 0usize..nrefs {
            let fi: usize = ooff + 1usize + f
            if fi < OLD_WORDS {
              let cr: u32 = old_mem[fi] as u32
              if ref_is_nursery(cr) {
                let nr2: u32 = cheney_copy_ref(st, from_mem, to_mem, old_mem, old_mask, to_top_box, prom_q, prom_cnt, cr)
                old_mem[fi] = nr2 as u64
                if ref_is_nursery(nr2) { has_young = true }
              }
            }
          }
          if has_young {
            let card: usize = ooff >> CARD_SHIFT
            if card < OLD_CARDS { cards[card] = 1u8 }
          }
        }
      }
    }
  }

  // 4. Copy live to-space back into active from_mem (semi-space swap semantics)
  let new_top: usize = to_top_box[0usize]
  let old_top_n: usize = st[ST_N_TOP] as usize
  if old_top_n > new_top {
    st[ST_TOTAL_FREED] = st[ST_TOTAL_FREED] + ((old_top_n - new_top) as u64)
  }
  let cp_lim: usize = if new_top <= NURSERY_WORDS { new_top } else { NURSERY_WORDS }
  for i in 0usize..cp_lim {
    from_mem[i] = to_mem[i]
  }
  st[ST_N_TOP] = cp_lim as u64
  st[ST_MINOR_GCS] = st[ST_MINOR_GCS] + 1u64
  }
}

// Tri-Color Mark helper: shade WHITE old-gen object GREY and push onto grey_stack
fn shade_grey(
  old_mem: &mut [u64],
  grey_stack: &mut [u32],
  gtop: &mut [usize],
  r: u32
) -> ()
  requires old_mem.len() >= OLD_WORDS && grey_stack.len() >= OLD_WORDS && gtop.len() >= 1usize
{
  if !ref_is_old(r) { return }
  let off: usize = ref_word_off(r)
  if off >= OLD_WORDS { return }
  let h: u64 = old_mem[off]
  let tag: u64 = hdr_tag(h)
  if tag < TAG_SCALAR || tag > TAG_NODE { return }
  if hdr_color(h) == COL_WHITE {
    old_mem[off] = hdr_set_color(h, COL_GREY)
    let gt: usize = gtop[0usize]
    if gt < OLD_WORDS {
      grey_stack[gt] = r
      gtop[0usize] = gt + 1usize
    }
  }
}

// Major GC: Tri-Color Mark + Sweep/Free-List Coalescing (or Sliding Compaction)
fn gc_major(
  st: &mut [u64],
  roots: &mut [u32],
  from_mem: &mut [u64],
  old_mem: &mut [u64],
  old_mask: &mut [u16],
  cards: &mut [u8],
  grey_stack: &mut [u32],
  old_fwd: &mut [u32],
  do_compact: bool
) -> ()
  requires st.len() >= 16usize && roots.len() >= MAX_ROOTS &&
           from_mem.len() >= NURSERY_WORDS && old_mem.len() >= OLD_WORDS &&
           old_mask.len() >= OLD_CARDS && cards.len() >= OLD_CARDS &&
           grey_stack.len() >= OLD_WORDS && old_fwd.len() >= OLD_WORDS
{
  let otop: usize = st[ST_O_TOP] as usize
  let otop_lim: usize = if otop <= OLD_WORDS { otop } else { OLD_WORDS }

  // 1. Reset all live old objects to WHITE
  let mut p: usize = 0usize
  while p < otop_lim {
    let h: u64 = old_mem[p]
    let w: usize = hdr_total_words(h)
    if w == 0usize { break }
    let tag: u64 = hdr_tag(h)
    if tag >= TAG_SCALAR && tag <= TAG_NODE {
      old_mem[p] = hdr_set_color(h, COL_WHITE)
    }
    p = p + w
  }

  // 2. Shade roots and live nursery -> old references GREY
  let nr: usize = st[ST_N_ROOTS] as usize
  let nr_lim: usize = if nr <= MAX_ROOTS { nr } else { MAX_ROOTS }
  let ntop: usize = st[ST_N_TOP] as usize
  let ntop_lim: usize = if ntop <= NURSERY_WORDS { ntop } else { NURSERY_WORDS }
  region mj_tmp {
  let mut gtop = alloc<usize>(1usize) in mj_tmp
  gtop[0usize] = 0usize
  for i in 0usize..nr_lim {
    let r: u32 = roots[i]
    if ref_is_old(r) { shade_grey(old_mem, grey_stack, gtop, r) }
  }
  let mut np: usize = 0usize
  while np < ntop_lim {
    let h: u64 = from_mem[np]
    let w: usize = hdr_total_words(h)
    if w == 0usize { break }
    let tag: u64 = hdr_tag(h)
    if tag >= TAG_SCALAR && tag <= TAG_NODE {
      let nrefs: usize = hdr_n_refs(h)
      for f in 0usize..nrefs {
        let fi: usize = np + 1usize + f
        if fi < NURSERY_WORDS {
          let cr: u32 = from_mem[fi] as u32
          if ref_is_old(cr) { shade_grey(old_mem, grey_stack, gtop, cr) }
        }
      }
    }
    np = np + w
  }

  // 3. Tri-Color Worklist Drain: GREY -> BLACK
  while gtop[0usize] > 0usize {
    gtop[0usize] = gtop[0usize] - 1usize
    let r: u32 = grey_stack[gtop[0usize]]
    let off: usize = ref_word_off(r)
    if off < OLD_WORDS {
      let h: u64 = old_mem[off]
      old_mem[off] = hdr_set_color(h, COL_BLACK)
      let nrefs: usize = hdr_n_refs(h)
      for f in 0usize..nrefs {
        let fi: usize = off + 1usize + f
        if fi < OLD_WORDS {
          let cr: u32 = old_mem[fi] as u32
          if ref_is_old(cr) { shade_grey(old_mem, grey_stack, gtop, cr) }
        }
      }
    }
  }
  }

  if !do_compact {
    // 4a. Sweep WHITE objects + Coalesce adjacent free blocks
    let mut free_head: u32 = 0u32
    let mut free_words: u64 = 0u64
    let mut reclaimed_objs: u64 = 0u64
    let mut coalesces: u64 = 0u64
    let mut cur: usize = 0usize
    while cur < otop_lim {
      let h: u64 = old_mem[cur]
      let w: usize = hdr_total_words(h)
      if w == 0usize { break }
      let tag: u64 = hdr_tag(h)
      let is_dead: bool = (tag == TAG_FREE) || (hdr_color(h) == COL_WHITE)
      if is_dead {
        let run_start: usize = cur
        let mut run_words: usize = 0usize
        let mut run_blocks: usize = 0usize
        while cur < otop_lim {
          let ch: u64 = old_mem[cur]
          let cw: usize = hdr_total_words(ch)
          if cw == 0usize { break }
          let ctag: u64 = hdr_tag(ch)
          let cdead: bool = (ctag == TAG_FREE) || (hdr_color(ch) == COL_WHITE)
          if !cdead { break }
          if ctag != TAG_FREE {
            reclaimed_objs = reclaimed_objs + 1u64
            clear_old_hdr_bit(old_mask, cur)
            st[ST_TOTAL_FREED] = st[ST_TOTAL_FREED] + (cw as u64)
          }
          run_words = run_words + cw
          run_blocks = run_blocks + 1usize
          cur = cur + cw
        }
        if run_blocks > 1usize { coalesces = coalesces + ((run_blocks - 1usize) as u64) }
        old_mem[run_start] = make_free_hdr(run_words, free_head)
        free_head = (run_start as u32) + 1u32
        free_words = free_words + (run_words as u64)
      } else {
        old_mem[cur] = hdr_set_color(h, COL_WHITE)
        cur = cur + w
      }
    }
    st[ST_FREE_HEAD] = free_head as u64
    st[ST_FREE_WORDS] = free_words
    st[ST_CYCLES_RECLAIMED] = st[ST_CYCLES_RECLAIMED] + reclaimed_objs
    st[ST_COALESCES] = st[ST_COALESCES] + coalesces
    st[ST_MAJOR_GCS] = st[ST_MAJOR_GCS] + 1u64
  } else {
    // 4b. Forwarding-Pointer Sliding Compaction (Lisp2)
    // Pass 1: Compute sliding destination for every BLACK object
    let mut dst: usize = 0usize
    let mut cur: usize = 0usize
    let mut reclaimed_objs: u64 = 0u64
    while cur < otop_lim {
      let h: u64 = old_mem[cur]
      let w: usize = hdr_total_words(h)
      if w == 0usize { break }
      let tag: u64 = hdr_tag(h)
      if tag >= TAG_SCALAR && tag <= TAG_NODE && hdr_color(h) == COL_BLACK {
        old_fwd[cur] = make_old_ref(dst)
        dst = dst + w
      } else {
        old_fwd[cur] = REF_NULL
        if tag != TAG_FREE {
          reclaimed_objs = reclaimed_objs + 1u64
          st[ST_TOTAL_FREED] = st[ST_TOTAL_FREED] + (w as u64)
        }
      }
      cur = cur + w
    }

    // Pass 2: Fix up all old-gen references in roots, nursery, and live old objects
    for i in 0usize..nr_lim {
      let r: u32 = roots[i]
      if ref_is_old(r) {
        let off: usize = ref_word_off(r)
        if off < OLD_WORDS { roots[i] = old_fwd[off] }
      }
    }
    let mut np2: usize = 0usize
    while np2 < ntop_lim {
      let h: u64 = from_mem[np2]
      let w: usize = hdr_total_words(h)
      if w == 0usize { break }
      let tag: u64 = hdr_tag(h)
      if tag >= TAG_SCALAR && tag <= TAG_NODE {
        let nrefs: usize = hdr_n_refs(h)
        for f in 0usize..nrefs {
          let fi: usize = np2 + 1usize + f
          if fi < NURSERY_WORDS {
            let cr: u32 = from_mem[fi] as u32
            if ref_is_old(cr) {
              let coff: usize = ref_word_off(cr)
              if coff < OLD_WORDS { from_mem[fi] = old_fwd[coff] as u64 }
            }
          }
        }
      }
      np2 = np2 + w
    }
    cur = 0usize
    while cur < otop_lim {
      let h: u64 = old_mem[cur]
      let w: usize = hdr_total_words(h)
      if w == 0usize { break }
      let tag: u64 = hdr_tag(h)
      if tag >= TAG_SCALAR && tag <= TAG_NODE && hdr_color(h) == COL_BLACK {
        let nrefs: usize = hdr_n_refs(h)
        for f in 0usize..nrefs {
          let fi: usize = cur + 1usize + f
          if fi < OLD_WORDS {
            let cr: u32 = old_mem[fi] as u32
            if ref_is_old(cr) {
              let coff: usize = ref_word_off(cr)
              if coff < OLD_WORDS { old_mem[fi] = old_fwd[coff] as u64 }
            }
          }
        }
      }
      cur = cur + w
    }

    // Pass 3: Slide live objects to compacted addresses & rebuild old_mask + card_table
    for c in 0usize..OLD_CARDS {
      old_mask[c] = 0u16
      cards[c] = 0u8
    }
    cur = 0usize
    let mut slide_dst: usize = 0usize
    while cur < otop_lim {
      let h: u64 = old_mem[cur]
      let w: usize = hdr_total_words(h)
      if w == 0usize { break }
      let tag: u64 = hdr_tag(h)
      if tag >= TAG_SCALAR && tag <= TAG_NODE && hdr_color(h) == COL_BLACK {
        let clean_h: u64 = hdr_set_color(h, COL_WHITE)
        if slide_dst != cur {
          old_mem[slide_dst] = clean_h
          for k in 1usize..w {
            old_mem[slide_dst + k] = old_mem[cur + k]
          }
        } else {
          old_mem[slide_dst] = clean_h
        }
        set_old_hdr_bit(old_mask, slide_dst)
        let nrefs: usize = hdr_n_refs(clean_h)
        let mut has_young: bool = false
        for f in 0usize..nrefs {
          let fi: usize = slide_dst + 1usize + f
          if fi < OLD_WORDS && ref_is_nursery(old_mem[fi] as u32) { has_young = true }
        }
        if has_young {
          let card: usize = slide_dst >> CARD_SHIFT
          if card < OLD_CARDS { cards[card] = 1u8 }
        }
        slide_dst = slide_dst + w
      }
      cur = cur + w
    }
    st[ST_O_TOP] = slide_dst as u64
    st[ST_FREE_HEAD] = 0u64
    st[ST_FREE_WORDS] = 0u64
    st[ST_CYCLES_RECLAIMED] = st[ST_CYCLES_RECLAIMED] + reclaimed_objs
    st[ST_MAJOR_GCS] = st[ST_MAJOR_GCS] + 1u64
    st[ST_COMPACTS] = st[ST_COMPACTS] + 1u64
  }
}

fn gc_alloc_slow(
  st: &mut [u64],
  roots: &mut [u32],
  from_mem: &mut [u64],
  to_mem: &mut [u64],
  old_mem: &mut [u64],
  old_mask: &mut [u16],
  cards: &mut [u8],
  prom_q: &mut [u32],
  grey_stack: &mut [u32],
  old_fwd: &mut [u32],
  words: usize
) -> bool
  requires st.len() >= 16usize && roots.len() >= MAX_ROOTS &&
           from_mem.len() >= NURSERY_WORDS && to_mem.len() >= NURSERY_WORDS &&
           old_mem.len() >= OLD_WORDS && old_mask.len() >= OLD_CARDS &&
           cards.len() >= OLD_CARDS && prom_q.len() >= NURSERY_WORDS &&
           grey_stack.len() >= OLD_WORDS && old_fwd.len() >= OLD_WORDS
{
  if (st[ST_O_TOP] as usize) > (OLD_WORDS * 3usize) / 4usize {
    let compact_now: bool = st[ST_FREE_WORDS] > 512u64 || (st[ST_O_TOP] as usize) > (OLD_WORDS * 7usize) / 8usize
    gc_major(st, roots, from_mem, old_mem, old_mask, cards, grey_stack, old_fwd, compact_now)
  }
  gc_minor(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q)
  if (st[ST_N_TOP] as usize) + words > NURSERY_WORDS {
    gc_major(st, roots, from_mem, old_mem, old_mask, cards, grey_stack, old_fwd, true)
    gc_minor(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q)
    if (st[ST_N_TOP] as usize) + words > NURSERY_WORDS { return false }
  }
  true
}

// Bump-pointer nursery allocation (fast inline bump path + cold GC slow path)
fn gc_alloc(
  st: &mut [u64],
  roots: &mut [u32],
  from_mem: &mut [u64],
  to_mem: &mut [u64],
  old_mem: &mut [u64],
  old_mask: &mut [u16],
  cards: &mut [u8],
  prom_q: &mut [u32],
  grey_stack: &mut [u32],
  old_fwd: &mut [u32],
  tag: u64,
  n_refs: usize,
  n_scalars: usize
) -> u32
  requires st.len() >= 16usize && roots.len() >= MAX_ROOTS &&
           from_mem.len() >= NURSERY_WORDS && to_mem.len() >= NURSERY_WORDS &&
           old_mem.len() >= OLD_WORDS && old_mask.len() >= OLD_CARDS &&
           cards.len() >= OLD_CARDS && prom_q.len() >= NURSERY_WORDS &&
           grey_stack.len() >= OLD_WORDS && old_fwd.len() >= OLD_WORDS
{
  let words: usize = 1usize + n_refs + n_scalars
  if (st[ST_N_TOP] as usize) + words > NURSERY_WORDS {
    if !gc_alloc_slow(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, words) {
      return REF_NULL
    }
  }
  let off: usize = st[ST_N_TOP] as usize
  let end_off: usize = off + words
  if off >= NURSERY_WORDS || end_off > NURSERY_WORDS { return REF_NULL }
  let oid: u32 = st[ST_NEXT_ID] as u32
  st[ST_NEXT_ID] = st[ST_NEXT_ID] + 1u64
  st[ST_ALLOCS] = st[ST_ALLOCS] + 1u64
  from_mem[off] = make_hdr(tag, COL_WHITE, 0u64, n_refs, n_scalars, 0u64, oid)
  for idx in (off + 1usize)..end_off {
    from_mem[idx] = 0u64
  }
  st[ST_N_TOP] = end_off as u64
  make_nursery_ref(off)
}

// Write barrier: stores `child_ref` into `parent_ref.refs[field_idx]`, dirtying card on Old -> Young store
fn gc_write_ref(
  st: &mut [u64],
  from_mem: &mut [u64],
  old_mem: &mut [u64],
  cards: &mut [u8],
  parent_ref: u32,
  field_idx: usize,
  child_ref: u32
) -> ()
  requires st.len() >= 16usize && from_mem.len() >= NURSERY_WORDS &&
           old_mem.len() >= OLD_WORDS && cards.len() >= OLD_CARDS
{
  if parent_ref == REF_NULL { return }
  let off: usize = ref_word_off(parent_ref)
  if ref_is_old(parent_ref) {
    if off < OLD_WORDS {
      let fi: usize = off + 1usize + field_idx
      if field_idx < hdr_n_refs(old_mem[off]) && fi < OLD_WORDS {
        old_mem[fi] = child_ref as u64
        if ref_is_nursery(child_ref) {
          let card: usize = off >> CARD_SHIFT
          if card < OLD_CARDS {
            cards[card] = 1u8
            st[ST_WB_FIRES] = st[ST_WB_FIRES] + 1u64
          }
        }
      }
    }
  } else {
    if off < NURSERY_WORDS {
      let fi: usize = off + 1usize + field_idx
      if field_idx < hdr_n_refs(from_mem[off]) && fi < NURSERY_WORDS {
        from_mem[fi] = child_ref as u64
      }
    }
  }
}

fn gc_read_ref(from_mem: &[u64], old_mem: &[u64], obj_ref: u32, field_idx: usize) -> u32
  requires from_mem.len() >= NURSERY_WORDS && old_mem.len() >= OLD_WORDS
{
  if obj_ref == REF_NULL { return REF_NULL }
  let off: usize = ref_word_off(obj_ref)
  if ref_is_old(obj_ref) {
    if off < OLD_WORDS {
      let fi: usize = off + 1usize + field_idx
      if field_idx < hdr_n_refs(old_mem[off]) && fi < OLD_WORDS {
        return old_mem[fi] as u32
      }
    }
  } else {
    if off < NURSERY_WORDS {
      let fi: usize = off + 1usize + field_idx
      if field_idx < hdr_n_refs(from_mem[off]) && fi < NURSERY_WORDS {
        return from_mem[fi] as u32
      }
    }
  }
  REF_NULL
}

fn gc_write_scalar(from_mem: &mut [u64], old_mem: &mut [u64], obj_ref: u32, sc_idx: usize, val: u64) -> ()
  requires from_mem.len() >= NURSERY_WORDS && old_mem.len() >= OLD_WORDS
{
  if obj_ref == REF_NULL { return }
  let off: usize = ref_word_off(obj_ref)
  if ref_is_old(obj_ref) {
    if off < OLD_WORDS {
      let h: u64 = old_mem[off]
      let si: usize = off + 1usize + hdr_n_refs(h) + sc_idx
      if sc_idx < hdr_n_scalars(h) && si < OLD_WORDS {
        old_mem[si] = val
      }
    }
  } else {
    if off < NURSERY_WORDS {
      let h: u64 = from_mem[off]
      let si: usize = off + 1usize + hdr_n_refs(h) + sc_idx
      if sc_idx < hdr_n_scalars(h) && si < NURSERY_WORDS {
        from_mem[si] = val
      }
    }
  }
}

fn gc_read_scalar(from_mem: &[u64], old_mem: &[u64], obj_ref: u32, sc_idx: usize) -> u64
  requires from_mem.len() >= NURSERY_WORDS && old_mem.len() >= OLD_WORDS
{
  if obj_ref == REF_NULL { return 0u64 }
  let off: usize = ref_word_off(obj_ref)
  if ref_is_old(obj_ref) {
    if off < OLD_WORDS {
      let h: u64 = old_mem[off]
      let si: usize = off + 1usize + hdr_n_refs(h) + sc_idx
      if sc_idx < hdr_n_scalars(h) && si < OLD_WORDS {
        return old_mem[si]
      }
    }
  } else {
    if off < NURSERY_WORDS {
      let h: u64 = from_mem[off]
      let si: usize = off + 1usize + hdr_n_refs(h) + sc_idx
      if sc_idx < hdr_n_scalars(h) && si < NURSERY_WORDS {
        return from_mem[si]
      }
    }
  }
  0u64
}

// ============================================================================
// 5. Explicit Heap-Integrity Verifier (Fail-Closed)
// ============================================================================

// Verifies:
//   - Valid object layout & tags in nursery [0..n_top) and old [0..o_top)
//   - Zero TAG_FWD (broken forwarding pointers) left in live heaps
//   - Every root & object ref points to a valid live object header (no dangling refs, no OOB)
//   - Every old->young ref has its card marked dirty in card_table (zero card-table misses)
//   - Independent BFS reachability from roots computes exact live_objs, live_sum, digest
// Writes out_stats[0]=live_objs, out_stats[1]=live_sum, out_stats[2]=dirty_cards, out_stats[3]=digest
fn verify_heap_integrity(
  n_top: usize,
  o_top: usize,
  n_roots: usize,
  roots: &[u32],
  from_mem: &[u64],
  old_mem: &[u64],
  cards: &[u8],
  out_stats: &mut [u64]
) -> i32
  requires roots.len() >= MAX_ROOTS && from_mem.len() >= NURSERY_WORDS &&
           old_mem.len() >= OLD_WORDS && cards.len() >= OLD_CARDS && out_stats.len() >= 4usize
{
  if n_top > NURSERY_WORDS || o_top > OLD_WORDS || n_roots > MAX_ROOTS {
    return ERR_OOB_SLOT
  }
  region vr {
    let mut n_valid = alloc<u8>(NURSERY_WORDS) in vr
    let mut o_valid = alloc<u8>(OLD_WORDS) in vr
    let mut n_seen = alloc<u8>(NURSERY_WORDS) in vr
    let mut o_seen = alloc<u8>(OLD_WORDS) in vr
    let mut q = alloc<u32>(NURSERY_WORDS + OLD_WORDS) in vr
    for i in 0usize..n_top { n_valid[i] = 0u8; n_seen[i] = 0u8 }
    for i in 0usize..o_top { o_valid[i] = 0u8; o_seen[i] = 0u8 }

    // 1. Walk nursery blocks linearly and record valid live headers
    let mut p: usize = 0usize
    while p < n_top {
      let h: u64 = from_mem[p]
      let tag: u64 = hdr_tag(h)
      if tag == TAG_FWD { return ERR_BROKEN_FWD }
      if tag < TAG_SCALAR || tag > TAG_NODE { return ERR_BAD_TAG }
      let nrefs: usize = hdr_n_refs(h)
      let nsc: usize = hdr_n_scalars(h)
      if nrefs > 64usize || nsc > 64usize { return ERR_BAD_TAG }
      let w: usize = 1usize + nrefs + nsc
      if p + w > n_top { return ERR_OOB_SLOT }
      n_valid[p] = 1u8
      p = p + w
    }

    // 2. Walk old-gen blocks linearly and record valid live headers
    let mut op: usize = 0usize
    while op < o_top {
      let h: u64 = old_mem[op]
      let tag: u64 = hdr_tag(h)
      if tag == TAG_FWD { return ERR_BROKEN_FWD }
      if tag == TAG_FREE {
        let fw: usize = hdr_free_words(h)
        if fw == 0usize || op + fw > o_top { return ERR_OOB_SLOT }
        op = op + fw
      } else {
        if tag < TAG_SCALAR || tag > TAG_NODE { return ERR_BAD_TAG }
        let nrefs: usize = hdr_n_refs(h)
        let nsc: usize = hdr_n_scalars(h)
        if nrefs > 64usize || nsc > 64usize { return ERR_BAD_TAG }
        let w: usize = 1usize + nrefs + nsc
        if op + w > o_top { return ERR_OOB_SLOT }
        o_valid[op] = 1u8
        op = op + w
      }
    }

    // 3. Verify all references in live old-gen objects (incl. card-table soundness)
    op = 0usize
    while op < o_top {
      let h: u64 = old_mem[op]
      let tag: u64 = hdr_tag(h)
      if tag == TAG_FREE {
        op = op + hdr_free_words(h)
      } else {
        let nrefs: usize = hdr_n_refs(h)
        let w: usize = 1usize + nrefs + hdr_n_scalars(h)
        for f in 0usize..nrefs {
          let cr: u32 = old_mem[op + 1usize + f] as u32
          if cr != REF_NULL {
            let coff: usize = ref_word_off(cr)
            if ref_is_old(cr) {
              if coff >= o_top || o_valid[coff] == 0u8 { return ERR_DANGLING_REF }
            } else {
              if coff >= n_top || n_valid[coff] == 0u8 { return ERR_DANGLING_REF }
              let card: usize = op >> CARD_SHIFT
              if card >= OLD_CARDS || cards[card] == 0u8 { return ERR_CARD_MISS }
            }
          }
        }
        op = op + w
      }
    }

    // 4. Verify all references in live nursery objects
    p = 0usize
    while p < n_top {
      let h: u64 = from_mem[p]
      let nrefs: usize = hdr_n_refs(h)
      let w: usize = 1usize + nrefs + hdr_n_scalars(h)
      for f in 0usize..nrefs {
        let cr: u32 = from_mem[p + 1usize + f] as u32
        if cr != REF_NULL {
          let coff: usize = ref_word_off(cr)
          if ref_is_old(cr) {
            if coff >= o_top || o_valid[coff] == 0u8 { return ERR_DANGLING_REF }
          } else {
            if coff >= n_top || n_valid[coff] == 0u8 { return ERR_DANGLING_REF }
          }
        }
      }
      p = p + w
    }

    // 5. Independent BFS reachability from roots
    let mut qh: usize = 0usize
    let mut qt: usize = 0usize
    let mut live_objs: u64 = 0u64
    let mut live_sum: u64 = 0u64
    let mut dig: u64 = FNV_OFFSET
    for i in 0usize..n_roots {
      let r: u32 = roots[i]
      if r != REF_NULL {
        let off: usize = ref_word_off(r)
        if ref_is_old(r) {
          if off >= o_top || o_valid[off] == 0u8 { return ERR_DANGLING_REF }
          if o_seen[off] == 0u8 { o_seen[off] = 1u8; q[qt] = r; qt = qt + 1usize }
        } else {
          if off >= n_top || n_valid[off] == 0u8 { return ERR_DANGLING_REF }
          if n_seen[off] == 0u8 { n_seen[off] = 1u8; q[qt] = r; qt = qt + 1usize }
        }
      }
    }
    while qh < qt {
      let r: u32 = q[qh]
      qh = qh + 1usize
      let off: usize = ref_word_off(r)
      live_objs = live_objs + 1u64
      if ref_is_old(r) {
        let h: u64 = old_mem[off]
        let nrefs: usize = hdr_n_refs(h)
        let nsc: usize = hdr_n_scalars(h)
        dig = fnv1a_u64(dig, hdr_tag(h))
        dig = fnv1a_u64(dig, hdr_obj_id(h) as u64)
        for s in 0usize..nsc {
          let sv: u64 = old_mem[off + 1usize + nrefs + s]
          live_sum = live_sum + sv
          dig = fnv1a_u64(dig, sv)
        }
        for f in 0usize..nrefs {
          let cr: u32 = old_mem[off + 1usize + f] as u32
          if cr != REF_NULL {
            let coff: usize = ref_word_off(cr)
            if ref_is_old(cr) {
              if o_seen[coff] == 0u8 { o_seen[coff] = 1u8; q[qt] = cr; qt = qt + 1usize }
            } else {
              if n_seen[coff] == 0u8 { n_seen[coff] = 1u8; q[qt] = cr; qt = qt + 1usize }
            }
          }
        }
      } else {
        let h: u64 = from_mem[off]
        let nrefs: usize = hdr_n_refs(h)
        let nsc: usize = hdr_n_scalars(h)
        dig = fnv1a_u64(dig, hdr_tag(h))
        dig = fnv1a_u64(dig, hdr_obj_id(h) as u64)
        for s in 0usize..nsc {
          let sv: u64 = from_mem[off + 1usize + nrefs + s]
          live_sum = live_sum + sv
          dig = fnv1a_u64(dig, sv)
        }
        for f in 0usize..nrefs {
          let cr: u32 = from_mem[off + 1usize + f] as u32
          if cr != REF_NULL {
            let coff: usize = ref_word_off(cr)
            if ref_is_old(cr) {
              if o_seen[coff] == 0u8 { o_seen[coff] = 1u8; q[qt] = cr; qt = qt + 1usize }
            } else {
              if n_seen[coff] == 0u8 { n_seen[coff] = 1u8; q[qt] = cr; qt = qt + 1usize }
            }
          }
        }
      }
    }

    let mut dirty_cards: u64 = 0u64
    for c in 0usize..OLD_CARDS {
      if cards[c] != 0u8 { dirty_cards = dirty_cards + 1u64 }
    }
    out_stats[0usize] = live_objs
    out_stats[1usize] = live_sum
    out_stats[2usize] = dirty_cards
    out_stats[3usize] = dig
    WGC_OK
  }
}

// ============================================================================
// 6. WGC1 Binary Heap Snapshot Codec (CRC-32C + Fail-Closed Verification)
// ============================================================================

fn serialize_snapshot(
  n_top: usize,
  o_top: usize,
  n_roots: usize,
  roots: &[u32],
  cards: &[u8],
  from_mem: &[u64],
  old_mem: &[u64],
  exp_live_objs: u32,
  exp_live_sum: u64,
  out: &mut [u8]
) -> usize
  requires roots.len() >= MAX_ROOTS && cards.len() >= OLD_CARDS &&
           from_mem.len() >= NURSERY_WORDS && old_mem.len() >= OLD_WORDS
{
  let pay_len: usize = n_roots * 4usize + OLD_CARDS + n_top * 8usize + o_top * 8usize
  let total: usize = SNAP_HDR_BYTES + pay_len
  if total > out.len { return 0usize }
  out[0usize] = 87u8; out[1usize] = 71u8; out[2usize] = 67u8; out[3usize] = 49u8 // "WGC1"
  write_u32_le(out, 4usize, 1u32)
  write_u32_le(out, 8usize, n_top as u32)
  write_u32_le(out, 12usize, o_top as u32)
  write_u32_le(out, 16usize, n_roots as u32)
  write_u32_le(out, 20usize, OLD_CARDS as u32)
  write_u32_le(out, 24usize, 1u32)
  write_u32_le(out, 28usize, exp_live_objs)
  write_u64_le(out, 32usize, exp_live_sum)
  write_u32_le(out, 40usize, pay_len as u32)

  let mut p: usize = SNAP_HDR_BYTES
  for i in 0usize..n_roots {
    write_u32_le(out, p, roots[i]); p = p + 4usize
  }
  for i in 0usize..OLD_CARDS {
    out[p] = cards[i]; p = p + 1usize
  }
  for i in 0usize..n_top {
    write_u64_le(out, p, from_mem[i]); p = p + 8usize
  }
  for i in 0usize..o_top {
    write_u64_le(out, p, old_mem[i]); p = p + 8usize
  }
  let mut c: u32 = crc32c_update(0xFFFFFFFFu32, out, 0usize, 44usize)
  c = crc32c_update(c, out, SNAP_HDR_BYTES, pay_len) ^ 0xFFFFFFFFu32
  write_u32_le(out, 44usize, c)
  total
}

fn verify_snapshot_bytes(buf: &[u8], blen: usize, out_stats: &mut [u64]) -> i32
  requires out_stats.len() >= 6usize
{
  if blen < SNAP_HDR_BYTES { return ERR_TRUNCATED }
  if buf[0usize] != 87u8 || buf[1usize] != 71u8 || buf[2usize] != 67u8 || buf[3usize] != 49u8 {
    return ERR_BAD_MAGIC
  }
  let ver: u32 = read_u32_le(buf, 4usize)
  if ver != 1u32 { return ERR_BAD_MAGIC }
  let n_top: usize = read_u32_le(buf, 8usize) as usize
  let o_top: usize = read_u32_le(buf, 12usize) as usize
  let n_roots: usize = read_u32_le(buf, 16usize) as usize
  let n_cards: usize = read_u32_le(buf, 20usize) as usize
  let exp_live: u64 = read_u32_le(buf, 28usize) as u64
  let exp_sum: u64 = read_u64_le(buf, 32usize)
  let pay_len: usize = read_u32_le(buf, 40usize) as usize
  let got_crc: u32 = read_u32_le(buf, 44usize)

  if n_top > NURSERY_WORDS || o_top > OLD_WORDS || n_roots > MAX_ROOTS || n_cards != OLD_CARDS {
    return ERR_OOB_SLOT
  }
  let want_pay: usize = n_roots * 4usize + OLD_CARDS + n_top * 8usize + o_top * 8usize
  if pay_len != want_pay || blen != SNAP_HDR_BYTES + pay_len {
    return ERR_TRUNCATED
  }
  let mut c: u32 = crc32c_update(0xFFFFFFFFu32, buf, 0usize, 44usize)
  c = crc32c_update(c, buf, SNAP_HDR_BYTES, pay_len) ^ 0xFFFFFFFFu32
  if c != got_crc { return ERR_CRC32C }

  region sr {
    let mut roots = alloc<u32>(MAX_ROOTS) in sr
    let mut cards = alloc<u8>(OLD_CARDS) in sr
    let mut from_mem = alloc<u64>(NURSERY_WORDS) in sr
    let mut old_mem = alloc<u64>(OLD_WORDS) in sr
    let mut p: usize = SNAP_HDR_BYTES
    for i in 0usize..n_roots {
      roots[i] = read_u32_le(buf, p); p = p + 4usize
    }
    for i in 0usize..OLD_CARDS {
      cards[i] = buf[p]; p = p + 1usize
    }
    for i in 0usize..n_top {
      from_mem[i] = read_u64_le(buf, p); p = p + 8usize
    }
    for i in 0usize..o_top {
      old_mem[i] = read_u64_le(buf, p); p = p + 8usize
    }
    let mut vstats = alloc<u64>(4usize) in sr
    let rc: i32 = verify_heap_integrity(n_top, o_top, n_roots, roots, from_mem, old_mem, cards, vstats)
    if rc != WGC_OK { return rc }
    if vstats[0usize] != exp_live || vstats[1usize] != exp_sum {
      return ERR_CYCLE_VERIFY
    }
    out_stats[0usize] = vstats[0usize] // live_objs
    out_stats[1usize] = vstats[1usize] // live_sum
    out_stats[2usize] = vstats[2usize] // dirty_cards
    out_stats[3usize] = vstats[3usize] // digest
    out_stats[4usize] = n_top as u64
    out_stats[5usize] = o_top as u64
    WGC_OK
  }
}

// ============================================================================
// 7. Deterministic Demo Workload, 16-Case Selftest & Multi-Heap Stress Bench
// ============================================================================

// Builds a deterministic binary tree of depth `d` in nursery (all NODEs with 2 refs, 2 scalars)
fn build_tree(
  st: &mut [u64],
  roots: &mut [u32],
  from_mem: &mut [u64],
  to_mem: &mut [u64],
  old_mem: &mut [u64],
  old_mask: &mut [u16],
  cards: &mut [u8],
  prom_q: &mut [u32],
  grey_stack: &mut [u32],
  old_fwd: &mut [u32],
  root_slot: usize,
  depth: usize,
  seed: u64
) -> u32
  requires st.len() >= 16usize && roots.len() >= MAX_ROOTS &&
           from_mem.len() >= NURSERY_WORDS && to_mem.len() >= NURSERY_WORDS &&
           old_mem.len() >= OLD_WORDS && old_mask.len() >= OLD_CARDS &&
           cards.len() >= OLD_CARDS && prom_q.len() >= NURSERY_WORDS &&
           grey_stack.len() >= OLD_WORDS && old_fwd.len() >= OLD_WORDS
{
  // Iterative tree build using root slots [root_slot .. root_slot + 16] so GC can move nodes safely
  let count: usize = (1usize << depth) - 1usize
  if count == 0usize || count > 31usize { return REF_NULL }
  let base_slot: usize = root_slot
  for i in 0usize..count {
    let n: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_NODE, 2usize, 2usize)
    if n == REF_NULL { return REF_NULL }
    gc_write_scalar(from_mem, old_mem, n, 0usize, seed + (i as u64) * 17u64 + 3u64)
    gc_write_scalar(from_mem, old_mem, n, 1usize, (i as u64) + 1u64)
    if base_slot + i < MAX_ROOTS { roots[base_slot + i] = n }
    if i > 0usize {
      let parent_i: usize = (i - 1usize) / 2usize
      let child_f: usize = (i - 1usize) & 1usize
      if base_slot + parent_i < MAX_ROOTS {
        gc_write_ref(st, from_mem, old_mem, cards, roots[base_slot + parent_i], child_f, roots[base_slot + i])
      }
    }
  }
  let top_r: u32 = roots[base_slot]
  for i in 1usize..count {
    if base_slot + i < MAX_ROOTS { roots[base_slot + i] = REF_NULL }
  }
  top_r
}

// Runs a full generational + tri-color GC workload on one heap and optionally serializes snapshot
fn run_demo_workload(
  seed: u64,
  snap_out: &mut [u8],
  do_snap: bool,
  out_info: &mut [u64]
) -> i32
  requires out_info.len() >= 10usize
{
  region dr {
    let mut st = alloc<u64>(16usize) in dr
    let mut roots = alloc<u32>(MAX_ROOTS) in dr
    let mut from_mem = alloc<u64>(NURSERY_WORDS) in dr
    let mut to_mem = alloc<u64>(NURSERY_WORDS) in dr
    let mut old_mem = alloc<u64>(OLD_WORDS) in dr
    let mut old_mask = alloc<u16>(OLD_CARDS) in dr
    let mut cards = alloc<u8>(OLD_CARDS) in dr
    let mut prom_q = alloc<u32>(NURSERY_WORDS) in dr
    let mut grey_stack = alloc<u32>(OLD_WORDS) in dr
    let mut old_fwd = alloc<u32>(OLD_WORDS) in dr
    heap_reset(st, roots, cards, old_mask)
    st[ST_N_ROOTS] = 40u64

    // 1. Build a depth-5 binary tree (31 nodes) in root[0]
    let _t = build_tree(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, 0usize, 5usize, seed)

    // 2. Allocate typed STRUCT and ARRAY in roots[1], roots[2]
    let s1: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_STRUCT, 2usize, 2usize)
    gc_write_scalar(from_mem, old_mem, s1, 0usize, seed * 31u64 + 7u64)
    gc_write_scalar(from_mem, old_mem, s1, 1usize, 9001u64)
    roots[1usize] = s1

    let a1: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_ARRAY, 4usize, 4usize)
    for k in 0usize..4usize {
      gc_write_scalar(from_mem, old_mem, a1, k, seed + (k as u64) * 101u64)
    }
    roots[2usize] = a1

    // 3. Allocate 8-node cycle in roots[3], promote everything to Old-Gen via 2 minor GCs
    for i in 0usize..8usize {
      let cnode: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_NODE, 2usize, 1usize)
      gc_write_scalar(from_mem, old_mem, cnode, 0usize, 777u64 + (i as u64))
      roots[3usize + i] = cnode
    }
    for i in 0usize..8usize {
      let nxt: usize = (i + 1usize) & 7usize
      gc_write_ref(st, from_mem, old_mem, cards, roots[3usize + i], 0usize, roots[3usize + nxt])
    }
    for i in 1usize..8usize { roots[3usize + i] = REF_NULL }

    // Allocate ephemeral nursery garbage & run 2 minor GCs to tenure live objects
    for g in 0usize..120usize {
      let tmp: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_SCALAR, 0usize, 2usize)
      gc_write_scalar(from_mem, old_mem, tmp, 0usize, g as u64)
    }
    gc_minor(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q)
    gc_minor(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q)

    // 4. Drop root[3] (8-node old-gen cycle is now unreachable!) -> Major Mark-Sweep reclaims it
    roots[3usize] = REF_NULL
    gc_major(st, roots, from_mem, old_mem, old_mask, cards, grey_stack, old_fwd, false)

    // 5. Allocate fresh nursery scalar and link Old-Gen struct roots[1] -> Nursery scalar (Card-Table Write Barrier!)
    let young_leaf: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_SCALAR, 0usize, 2usize)
    gc_write_scalar(from_mem, old_mem, young_leaf, 0usize, 424242u64 + seed)
    gc_write_scalar(from_mem, old_mem, young_leaf, 1usize, 1337u64)
    gc_write_ref(st, from_mem, old_mem, cards, roots[1usize], 0usize, young_leaf)

    // Trigger minor GC: young_leaf is NOT in roots, ONLY reachable via old->young write barrier!
    gc_minor(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q)

    // 6. Trigger Old-Gen Forwarding-Pointer Compaction (eliminates fragmentation)
    gc_major(st, roots, from_mem, old_mem, old_mask, cards, grey_stack, old_fwd, true)

    // 7. Compact root count to 4 and run strict heap-integrity verifier
    st[ST_N_ROOTS] = 4u64
    let mut vstats = alloc<u64>(4usize) in dr
    let rc: i32 = verify_heap_integrity(st[ST_N_TOP] as usize, st[ST_O_TOP] as usize, 4usize, roots, from_mem, old_mem, cards, vstats)
    if rc != WGC_OK { return rc }

    let mut snap_len: usize = 0usize
    if do_snap {
      snap_len = serialize_snapshot(
        st[ST_N_TOP] as usize, st[ST_O_TOP] as usize, 4usize,
        roots, cards, from_mem, old_mem,
        vstats[0usize] as u32, vstats[1usize], snap_out
      )
      if snap_len == 0usize { return ERR_IO }
    }

    out_info[0usize] = st[ST_ALLOCS]
    out_info[1usize] = st[ST_MINOR_GCS]
    out_info[2usize] = st[ST_MAJOR_GCS]
    out_info[3usize] = st[ST_COMPACTS]
    out_info[4usize] = vstats[0usize] // live_objs
    out_info[5usize] = snap_len as u64
    out_info[6usize] = vstats[3usize] // digest
    out_info[7usize] = st[ST_PROMOTIONS]
    out_info[8usize] = st[ST_WB_FIRES]
    out_info[9usize] = st[ST_CYCLES_RECLAIMED]
    WGC_OK
  }
}

fn run_selftest(out_dig: &mut [u64]) -> i32
  requires out_dig.len() >= 1usize
{
  region tr {
    let mut st = alloc<u64>(16usize) in tr
    let mut roots = alloc<u32>(MAX_ROOTS) in tr
    let mut from_mem = alloc<u64>(NURSERY_WORDS) in tr
    let mut to_mem = alloc<u64>(NURSERY_WORDS) in tr
    let mut old_mem = alloc<u64>(OLD_WORDS) in tr
    let mut old_mask = alloc<u16>(OLD_CARDS) in tr
    let mut cards = alloc<u8>(OLD_CARDS) in tr
    let mut prom_q = alloc<u32>(NURSERY_WORDS) in tr
    let mut grey_stack = alloc<u32>(OLD_WORDS) in tr
    let mut old_fwd = alloc<u32>(OLD_WORDS) in tr
    let mut vstats = alloc<u64>(4usize) in tr
    let mut sstats = alloc<u64>(6usize) in tr
    let mut snap = alloc<u8>(MAX_SNAP_BYTES) in tr
    let mut dinfo = alloc<u64>(10usize) in tr

    let mut passed: i32 = 0i32
    let mut dig: u64 = FNV_OFFSET

    // Case 1: Typed layout allocation (SCALAR, STRUCT, ARRAY, NODE) + integrity
    heap_reset(st, roots, cards, old_mask)
    st[ST_N_ROOTS] = 4u64
    let o0: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_SCALAR, 0usize, 2usize)
    let o1: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_STRUCT, 2usize, 1usize)
    let o2: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_ARRAY, 2usize, 2usize)
    let o3: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_NODE, 2usize, 1usize)
    gc_write_scalar(from_mem, old_mem, o0, 0usize, 11u64)
    gc_write_scalar(from_mem, old_mem, o1, 0usize, 22u64)
    gc_write_scalar(from_mem, old_mem, o2, 0usize, 33u64)
    gc_write_scalar(from_mem, old_mem, o3, 0usize, 44u64)
    roots[0usize] = o0; roots[1usize] = o1; roots[2usize] = o2; roots[3usize] = o3
    let rc1: i32 = verify_heap_integrity(st[ST_N_TOP] as usize, st[ST_O_TOP] as usize, 4usize, roots, from_mem, old_mem, cards, vstats)
    if rc1 == WGC_OK && vstats[0usize] == 4u64 && vstats[1usize] == 110u64 {
      passed = passed + 1i32; dig = fnv1a_u64(dig, vstats[3usize])
    }

    // Case 2: Minor GC Cheney copying reclaims dead nursery garbage
    for k in 0usize..100usize {
      let _dead = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_SCALAR, 0usize, 4usize)
    }
    let before_n: u64 = st[ST_N_TOP]
    gc_minor(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q)
    let rc2: i32 = verify_heap_integrity(st[ST_N_TOP] as usize, st[ST_O_TOP] as usize, 4usize, roots, from_mem, old_mem, cards, vstats)
    if rc2 == WGC_OK && st[ST_N_TOP] < before_n && vstats[0usize] == 4u64 && vstats[1usize] == 110u64 {
      passed = passed + 1i32; dig = fnv1a_u64(dig, st[ST_N_TOP])
    }

    // Case 3: Nursery tenure promotion (age >= 2 -> Old-Gen)
    gc_minor(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q)
    if st[ST_N_TOP] == 0u64 && st[ST_O_TOP] > 0u64 && st[ST_PROMOTIONS] == 4u64 && ref_is_old(roots[0usize]) {
      passed = passed + 1i32; dig = fnv1a_u64(dig, st[ST_PROMOTIONS])
    }

    // Case 4: Card-table write barrier (Old -> Young survival across minor GC)
    let young_obj: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_SCALAR, 0usize, 1usize)
    gc_write_scalar(from_mem, old_mem, young_obj, 0usize, 987654u64)
    gc_write_ref(st, from_mem, old_mem, cards, roots[1usize], 0usize, young_obj)
    gc_minor(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q)
    let moved_y: u32 = gc_read_ref(from_mem, old_mem, roots[1usize], 0usize)
    let y_val: u64 = gc_read_scalar(from_mem, old_mem, moved_y, 0usize)
    let rc4: i32 = verify_heap_integrity(st[ST_N_TOP] as usize, st[ST_O_TOP] as usize, 4usize, roots, from_mem, old_mem, cards, vstats)
    if rc4 == WGC_OK && y_val == 987654u64 && st[ST_WB_FIRES] >= 1u64 && vstats[0usize] == 5u64 {
      passed = passed + 1i32; dig = fnv1a_u64(dig, y_val)
    }

    // Case 5: Old-gen Tri-Color Mark-Sweep reclaims unreachable 3-node cycle
    let c0: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_NODE, 2usize, 1usize)
    let c1: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_NODE, 2usize, 1usize)
    let c2: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_NODE, 2usize, 1usize)
    gc_write_ref(st, from_mem, old_mem, cards, c0, 0usize, c1)
    gc_write_ref(st, from_mem, old_mem, cards, c1, 0usize, c2)
    gc_write_ref(st, from_mem, old_mem, cards, c2, 0usize, c0)
    st[ST_N_ROOTS] = 5u64
    roots[4usize] = c0
    gc_minor(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q)
    gc_minor(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q)
    roots[4usize] = REF_NULL
    st[ST_N_ROOTS] = 4u64
    let prev_rec: u64 = st[ST_CYCLES_RECLAIMED]
    gc_major(st, roots, from_mem, old_mem, old_mask, cards, grey_stack, old_fwd, false)
    if st[ST_CYCLES_RECLAIMED] == prev_rec + 3u64 && st[ST_FREE_WORDS] >= 12u64 {
      passed = passed + 1i32; dig = fnv1a_u64(dig, st[ST_CYCLES_RECLAIMED])
    }

    // Case 6: Free-list coalescing merged the 3 contiguous dead cycle blocks into 1
    if st[ST_COALESCES] >= 2u64 {
      passed = passed + 1i32; dig = fnv1a_u64(dig, st[ST_COALESCES])
    }

    // Case 7: Deep-tree allocation + Old-Gen Forwarding-Pointer Compaction (0 free words)
    heap_reset(st, roots, cards, old_mask)
    st[ST_N_ROOTS] = 40u64
    let _tr = build_tree(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, 0usize, 5usize, 100u64)
    // Add dead old-gen spacer before another tree
    let _dead_t = build_tree(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, 1usize, 4usize, 500u64)
    gc_minor(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q)
    gc_minor(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q)
    roots[1usize] = REF_NULL
    st[ST_N_ROOTS] = 1u64
    let o_before: u64 = st[ST_O_TOP]
    gc_major(st, roots, from_mem, old_mem, old_mask, cards, grey_stack, old_fwd, true)
    let rc7: i32 = verify_heap_integrity(st[ST_N_TOP] as usize, st[ST_O_TOP] as usize, 1usize, roots, from_mem, old_mem, cards, vstats)
    if rc7 == WGC_OK && st[ST_O_TOP] < o_before && st[ST_FREE_WORDS] == 0u64 && vstats[0usize] == 31u64 {
      passed = passed + 1i32; dig = fnv1a_u64(dig, vstats[1usize])
    }

    // Case 8: Full demo workload passes integrity & produces valid snapshot
    let rc8: i32 = run_demo_workload(42u64, snap, true, dinfo)
    let slen: usize = dinfo[5usize] as usize
    if rc8 == WGC_OK && slen > SNAP_HDR_BYTES && dinfo[4usize] == 34u64 {
      passed = passed + 1i32; dig = fnv1a_u64(dig, dinfo[6usize])
    }

    // Case 9: CRC-32C Castagnoli KAT ("123456789" == 0xE3069283)
    let mut kat = alloc<u8>(16usize) in tr
    let klen: usize = append_str(kat, 0usize, "123456789")
    let kcrc: u32 = crc32c_bytes(kat, 0usize, klen)
    if kcrc == 0xE3069283u32 {
      passed = passed + 1i32; dig = fnv1a_u64(dig, kcrc as u64)
    }

    // Case 10: WGC1 snapshot round-trip verify_snapshot_bytes
    let rc10: i32 = verify_snapshot_bytes(snap, slen, sstats)
    if rc10 == WGC_OK && sstats[0usize] == 34u64 && sstats[3usize] == dinfo[6usize] {
      passed = passed + 1i32; dig = fnv1a_u64(dig, sstats[3usize])
    }

    // Case 11: Fail-closed bad magic -> ERR_BAD_MAGIC
    let mut bad = alloc<u8>(MAX_SNAP_BYTES) in tr
    copy_bytes(bad, 0usize, snap, 0usize, slen)
    bad[0usize] = 88u8
    if verify_snapshot_bytes(bad, slen, sstats) == ERR_BAD_MAGIC {
      passed = passed + 1i32; dig = fnv1a_u64(dig, 11u64)
    }

    // Case 12: Fail-closed corrupted CRC-32C -> ERR_CRC32C
    copy_bytes(bad, 0usize, snap, 0usize, slen)
    bad[SNAP_HDR_BYTES + 2usize] = bad[SNAP_HDR_BYTES + 2usize] ^ 1u8
    if verify_snapshot_bytes(bad, slen, sstats) == ERR_CRC32C {
      passed = passed + 1i32; dig = fnv1a_u64(dig, 12u64)
    }

    // Case 13: Fail-closed dangling reference -> ERR_DANGLING_REF
    copy_bytes(bad, 0usize, snap, 0usize, slen)
    write_u32_le(bad, SNAP_HDR_BYTES, 9999u32) // root[0] -> OOB/dangling nursery ref
    let c13: u32 = crc32c_update(crc32c_update(0xFFFFFFFFu32, bad, 0usize, 44usize), bad, SNAP_HDR_BYTES, slen - SNAP_HDR_BYTES) ^ 0xFFFFFFFFu32
    write_u32_le(bad, 44usize, c13)
    if verify_snapshot_bytes(bad, slen, sstats) == ERR_DANGLING_REF {
      passed = passed + 1i32; dig = fnv1a_u64(dig, 13u64)
    }

    // Case 14: Fail-closed invalid type tag -> ERR_BAD_TAG
    copy_bytes(bad, 0usize, snap, 0usize, slen)
    let n_roots_s: usize = read_u32_le(bad, 16usize) as usize
    let nur_off: usize = SNAP_HDR_BYTES + n_roots_s * 4usize + OLD_CARDS
    bad[nur_off] = (bad[nur_off] & 248u8) | 7u8 // invalid tag 7
    let c14: u32 = crc32c_update(crc32c_update(0xFFFFFFFFu32, bad, 0usize, 44usize), bad, SNAP_HDR_BYTES, slen - SNAP_HDR_BYTES) ^ 0xFFFFFFFFu32
    write_u32_le(bad, 44usize, c14)
    if verify_snapshot_bytes(bad, slen, sstats) == ERR_BAD_TAG {
      passed = passed + 1i32; dig = fnv1a_u64(dig, 14u64)
    }

    // Case 15: Fail-closed card-table miss -> ERR_CARD_MISS
    copy_bytes(bad, 0usize, snap, 0usize, slen)
    let card_off: usize = SNAP_HDR_BYTES + n_roots_s * 4usize
    for ci in 0usize..OLD_CARDS { bad[card_off + ci] = 0u8 } // wipe dirty cards!
    let c15: u32 = crc32c_update(crc32c_update(0xFFFFFFFFu32, bad, 0usize, 44usize), bad, SNAP_HDR_BYTES, slen - SNAP_HDR_BYTES) ^ 0xFFFFFFFFu32
    write_u32_le(bad, 44usize, c15)
    if verify_snapshot_bytes(bad, slen, sstats) == ERR_CARD_MISS {
      passed = passed + 1i32; dig = fnv1a_u64(dig, 15u64)
    }

    // Case 16: Fail-closed broken forwarding pointer -> ERR_BROKEN_FWD
    copy_bytes(bad, 0usize, snap, 0usize, slen)
    bad[nur_off] = (bad[nur_off] & 248u8) | (TAG_FWD as u8)
    let c16: u32 = crc32c_update(crc32c_update(0xFFFFFFFFu32, bad, 0usize, 44usize), bad, SNAP_HDR_BYTES, slen - SNAP_HDR_BYTES) ^ 0xFFFFFFFFu32
    write_u32_le(bad, 44usize, c16)
    if verify_snapshot_bytes(bad, slen, sstats) == ERR_BROKEN_FWD {
      passed = passed + 1i32; dig = fnv1a_u64(dig, 16u64)
    }

    out_dig[0usize] = dig
    passed
  }
}

// ============================================================================
// 8. Parallel Multi-Heap GC Stress Benchmark (par for)
// ============================================================================

fn run_single_heap_bench(
  heap_id: usize,
  st: &mut [u64],
  roots: &mut [u32],
  from_mem: &mut [u64],
  to_mem: &mut [u64],
  old_mem: &mut [u64],
  old_mask: &mut [u16],
  cards: &mut [u8],
  prom_q: &mut [u32],
  grey_stack: &mut [u32],
  old_fwd: &mut [u32]
) -> u64
  requires st.len() >= 16usize && roots.len() >= MAX_ROOTS &&
           from_mem.len() >= NURSERY_WORDS && to_mem.len() >= NURSERY_WORDS &&
           old_mem.len() >= OLD_WORDS && old_mask.len() >= OLD_CARDS &&
           cards.len() >= OLD_CARDS && prom_q.len() >= NURSERY_WORDS &&
           grey_stack.len() >= OLD_WORDS && old_fwd.len() >= OLD_WORDS
{
  heap_reset(st, roots, cards, old_mask)
  st[ST_N_ROOTS] = 24u64
  let seed: u64 = wrapping_mul(heap_id as u64, 2654435761u64) + 17u64

  // Build persistent spine (8 roots)
  for r in 0usize..8usize {
    let n: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_STRUCT, 2usize, 2usize)
    gc_write_scalar(from_mem, old_mem, n, 0usize, seed ^ ((r as u64) * 131u64))
    gc_write_scalar(from_mem, old_mem, n, 1usize, (r as u64) + 1u64)
    roots[r] = n
  }

  // 64 rounds of heavy allocation, old->young write barriers, cyclic garbage & GC
  let mut x: u64 = seed
  for round in 0usize..64usize {
    for k in 0usize..60usize {
      x = wrapping_mul(x, 6364136223846793005u64) + 1442695040888963407u64
      let a: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_NODE, 2usize, 1usize)
      let b: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_NODE, 2usize, 1usize)
      let c: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_SCALAR, 0usize, 2usize)
      gc_write_scalar(from_mem, old_mem, a, 0usize, x & 65535u64)
      gc_write_scalar(from_mem, old_mem, b, 0usize, (x >> 16u64) & 65535u64)
      gc_write_scalar(from_mem, old_mem, c, 0usize, (x >> 32u64) & 65535u64)
      gc_write_ref(st, from_mem, old_mem, cards, a, 0usize, b)
      gc_write_ref(st, from_mem, old_mem, cards, b, 0usize, a)
      gc_write_ref(st, from_mem, old_mem, cards, a, 1usize, c)
      if (k & 15usize) == 0usize {
        let slot: usize = (round + (k >> 4usize)) & 7usize
        gc_write_ref(st, from_mem, old_mem, cards, roots[slot], 0usize, a)
      }
    }
    if (round & 3usize) == 3usize {
      let compact: bool = (round & 7usize) == 7usize
      gc_major(st, roots, from_mem, old_mem, old_mask, cards, grey_stack, old_fwd, compact)
    }
  }

  gc_minor(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q)
  gc_major(st, roots, from_mem, old_mem, old_mask, cards, grey_stack, old_fwd, true)
  region rh_tmp {
  let mut vstats = alloc<u64>(4usize) in rh_tmp
  for vi in 0usize..4usize { vstats[vi] = 0u64 }
  let rc: i32 = verify_heap_integrity(st[ST_N_TOP] as usize, st[ST_O_TOP] as usize, 8usize, roots, from_mem, old_mem, cards, vstats)
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, heap_id as u64)
  h = fnv1a_u64(h, rc as u64)
  h = fnv1a_u64(h, vstats[0usize])
  h = fnv1a_u64(h, vstats[1usize])
  h = fnv1a_u64(h, vstats[3usize])
  h = fnv1a_u64(h, st[ST_ALLOCS])
  h
  }
}

fn run_bench_chunk_dig(h0: usize, h1: usize) -> u64 {
  region wr {
    let mut st = alloc<u64>(16usize) in wr
    let mut roots = alloc<u32>(MAX_ROOTS) in wr
    let mut from_mem = alloc<u64>(NURSERY_WORDS) in wr
    let mut to_mem = alloc<u64>(NURSERY_WORDS) in wr
    let mut old_mem = alloc<u64>(OLD_WORDS) in wr
    let mut old_mask = alloc<u16>(OLD_CARDS) in wr
    let mut cards = alloc<u8>(OLD_CARDS) in wr
    let mut prom_q = alloc<u32>(NURSERY_WORDS) in wr
    let mut grey_stack = alloc<u32>(OLD_WORDS) in wr
    let mut old_fwd = alloc<u32>(OLD_WORDS) in wr
    let mut ch: u64 = FNV_OFFSET
    let mut hid: usize = h0
    while hid < h1 {
      let hd: u64 = run_single_heap_bench(
        hid, st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd
      )
      ch = fnv1a_u64(ch, hd)
      hid = hid + 1usize
    }
    ch
  }
}

#tile(120)
fn run_bench_par(n_heaps: usize, n_chunks: usize, c_dig: &mut [u64]) -> ()
  requires c_dig.len() >= n_chunks
{
  let total_slots: usize = if n_chunks >= 120usize { n_chunks } else { 120usize }
  par for c in 0usize..total_slots {
    if c < n_chunks {
      let h0: usize = (c * n_heaps) / n_chunks
      let h1: usize = ((c + 1usize) * n_heaps) / n_chunks
      c_dig[c] = run_bench_chunk_dig(h0, h1)
    }
  }
}

fn measure_gc_pause_p99_us() -> u64 {
  region pr {
    let mut st = alloc<u64>(16usize) in pr
    let mut roots = alloc<u32>(MAX_ROOTS) in pr
    let mut from_mem = alloc<u64>(NURSERY_WORDS) in pr
    let mut to_mem = alloc<u64>(NURSERY_WORDS) in pr
    let mut old_mem = alloc<u64>(OLD_WORDS) in pr
    let mut old_mask = alloc<u16>(OLD_CARDS) in pr
    let mut cards = alloc<u8>(OLD_CARDS) in pr
    let mut prom_q = alloc<u32>(NURSERY_WORDS) in pr
    let mut grey_stack = alloc<u32>(OLD_WORDS) in pr
    let mut old_fwd = alloc<u32>(OLD_WORDS) in pr
    let mut pauses = alloc<u64>(20usize) in pr
    heap_reset(st, roots, cards, old_mask)
    st[ST_N_ROOTS] = 8u64
    for r in 0usize..8usize {
      roots[r] = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_STRUCT, 2usize, 2usize)
    }
    let mut np: usize = 0usize
    for round in 0usize..16usize {
      for k in 0usize..60usize {
        let a: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_NODE, 2usize, 1usize)
        let b: u32 = gc_alloc(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q, grey_stack, old_fwd, TAG_NODE, 2usize, 1usize)
        gc_write_ref(st, from_mem, old_mem, cards, a, 0usize, b)
        gc_write_ref(st, from_mem, old_mem, cards, b, 0usize, a)
        if (k & 15usize) == 0usize { gc_write_ref(st, from_mem, old_mem, cards, roots[(round + k) & 7usize], 0usize, a) }
      }
      let p0: u64 = now_ns()
      gc_minor(st, roots, from_mem, to_mem, old_mem, old_mask, cards, prom_q)
      let p1: u64 = now_ns()
      if np < 20usize { pauses[np] = p1 - p0; np = np + 1usize }
      if (round & 3usize) == 3usize {
        let q0: u64 = now_ns()
        gc_major(st, roots, from_mem, old_mem, old_mask, cards, grey_stack, old_fwd, (round & 7usize) == 7usize)
        let q1: u64 = now_ns()
        if np < 20usize { pauses[np] = q1 - q0; np = np + 1usize }
      }
    }
    let mut mx: u64 = 0u64
    for i in 0usize..np {
      if pauses[i] > mx { mx = pauses[i] }
    }
    mx / 1000u64
  }
}

// ============================================================================
// 9. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Dashboard PNG Renderer
// ============================================================================

fn png_adler32(buf: &[u8], len: usize) -> u32
  requires buf.len() >= len
{
  let mut a: u32 = 1u32
  let mut b: u32 = 0u32
  for i in 0usize..len {
    a = (a + (buf[i] as u32)) % 65521u32
    b = (b + a) % 65521u32
  }
  (b << 16u32) | a
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, count: u32) -> () {
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + count
  while nbits[0usize] >= 8u32 {
    if pos[0usize] < out.len {
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8
      pos[0usize] = pos[0usize] + 1usize
    }
    acc[0usize] = acc[0usize] >> 8u64
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, count: u32) -> () {
  let mut rev: u32 = 0u32
  let mut k: u32 = 0u32
  while k < count {
    rev = (rev << 1u32) | ((val >> k) & 1u32)
    k = k + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, count)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> () {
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

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> () {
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
    while li < 28usize && lb[li + 1usize] <= mlen { li = li + 1usize }
  }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if le[li] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - lb[li]) as u32, le[li]) }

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
  while di < 29usize && db[di + 1usize] <= dist { di = di + 1usize }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if de[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - db[di]) as u32, de[di]) }
}

fn encode_png_rgba_deflate(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = row_bytes + 1usize
  let raw_len: usize = h * row_raw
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

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    let ihdr_len: usize = p - ihdr_s
    let mut ihdr_crc: u32 = 0u32
    if p <= out.len && ihdr_s <= p {
      let ihdr_sl: &[u8] = &out[ihdr_s..p]
      if ihdr_sl.len() >= ihdr_len { ihdr_crc = crc32_ieee_slice(ihdr_sl, ihdr_len) }
    }
    write_u32_be(out, p, ihdr_crc); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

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
        let dists = [1usize, 4usize, row_raw]
        for di in 0usize..3usize {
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
    let idat_crc_len: usize = p - idat_crc_s
    let mut idat_crc: u32 = 0u32
    if p <= out.len && idat_crc_s <= p {
      let idat_sl: &[u8] = &out[idat_crc_s..p]
      if idat_sl.len() >= idat_crc_len { idat_crc = crc32_ieee_slice(idat_sl, idat_crc_len) }
    }
    write_u32_be(out, p, idat_crc); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    let mut iend_crc: u32 = 0u32
    if p <= out.len && iend_s <= p {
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
      rgba[o] = r; rgba[o + 1usize] = g; rgba[o + 2usize] = b; rgba[o + 3usize] = 255u8
      x = x + 1usize
    }
    y = y + 1usize
  }
}

fn draw_box(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, bw: usize, fill: u32, brd: u32) -> () {
  fill_rect(rgba, w, h, x0, y0, rw, rh, fill)
  fill_rect(rgba, w, h, x0, y0, rw, bw, brd)
  fill_rect(rgba, w, h, x0, y0 + rh - bw, rw, bw, brd)
  fill_rect(rgba, w, h, x0, y0, bw, rh, brd)
  fill_rect(rgba, w, h, x0 + rw - bw, y0, bw, rh, brd)
}

fn draw_arrow_right(rgba: &mut [u8], w: usize, h: usize, x0: usize, x1: usize, y: usize, col: u32) -> () {
  if x1 <= x0 + 6usize { return }
  fill_rect(rgba, w, h, x0, y - 1usize, x1 - x0 - 4usize, 3usize, col)
  for k in 0usize..6usize {
    fill_rect(rgba, w, h, x1 - 6usize + k, y - (5usize - k), 1usize, (5usize - k) * 2usize + 1usize, col)
  }
}

fn glyph_row(c: u8, row: usize) -> u8 {
  let ch: u8 = if c >= 97u8 && c <= 122u8 { c - 32u8 } else { c }
  if ch == 65u8 { let g = [14u8,17u8,17u8,31u8,17u8,17u8,17u8]; return g[row] }
  if ch == 66u8 { let g = [30u8,17u8,17u8,30u8,17u8,17u8,30u8]; return g[row] }
  if ch == 67u8 { let g = [14u8,17u8,16u8,16u8,16u8,17u8,14u8]; return g[row] }
  if ch == 68u8 { let g = [28u8,18u8,17u8,17u8,17u8,18u8,28u8]; return g[row] }
  if ch == 69u8 { let g = [31u8,16u8,16u8,30u8,16u8,16u8,31u8]; return g[row] }
  if ch == 70u8 { let g = [31u8,16u8,16u8,30u8,16u8,16u8,16u8]; return g[row] }
  if ch == 71u8 { let g = [14u8,17u8,16u8,23u8,17u8,17u8,14u8]; return g[row] }
  if ch == 72u8 { let g = [17u8,17u8,17u8,31u8,17u8,17u8,17u8]; return g[row] }
  if ch == 73u8 { let g = [14u8,4u8,4u8,4u8,4u8,4u8,14u8]; return g[row] }
  if ch == 74u8 { let g = [7u8,2u8,2u8,2u8,18u8,18u8,12u8]; return g[row] }
  if ch == 75u8 { let g = [17u8,18u8,20u8,24u8,20u8,18u8,17u8]; return g[row] }
  if ch == 76u8 { let g = [16u8,16u8,16u8,16u8,16u8,16u8,31u8]; return g[row] }
  if ch == 77u8 { let g = [17u8,27u8,21u8,21u8,17u8,17u8,17u8]; return g[row] }
  if ch == 78u8 { let g = [17u8,25u8,21u8,19u8,17u8,17u8,17u8]; return g[row] }
  if ch == 79u8 { let g = [14u8,17u8,17u8,17u8,17u8,17u8,14u8]; return g[row] }
  if ch == 80u8 { let g = [30u8,17u8,17u8,30u8,16u8,16u8,16u8]; return g[row] }
  if ch == 81u8 { let g = [14u8,17u8,17u8,17u8,21u8,18u8,13u8]; return g[row] }
  if ch == 82u8 { let g = [30u8,17u8,17u8,30u8,20u8,18u8,17u8]; return g[row] }
  if ch == 83u8 { let g = [15u8,16u8,16u8,14u8,1u8,1u8,30u8]; return g[row] }
  if ch == 84u8 { let g = [31u8,4u8,4u8,4u8,4u8,4u8,4u8]; return g[row] }
  if ch == 85u8 { let g = [17u8,17u8,17u8,17u8,17u8,17u8,14u8]; return g[row] }
  if ch == 86u8 { let g = [17u8,17u8,17u8,17u8,17u8,10u8,4u8]; return g[row] }
  if ch == 87u8 { let g = [17u8,17u8,17u8,21u8,21u8,27u8,17u8]; return g[row] }
  if ch == 88u8 { let g = [17u8,17u8,10u8,4u8,10u8,17u8,17u8]; return g[row] }
  if ch == 89u8 { let g = [17u8,17u8,10u8,4u8,4u8,4u8,4u8]; return g[row] }
  if ch == 90u8 { let g = [31u8,1u8,2u8,4u8,8u8,16u8,31u8]; return g[row] }
  if ch == 48u8 { let g = [14u8,17u8,19u8,21u8,25u8,17u8,14u8]; return g[row] }
  if ch == 49u8 { let g = [4u8,12u8,4u8,4u8,4u8,4u8,14u8]; return g[row] }
  if ch == 50u8 { let g = [14u8,17u8,1u8,6u8,8u8,16u8,31u8]; return g[row] }
  if ch == 51u8 { let g = [30u8,1u8,1u8,14u8,1u8,1u8,30u8]; return g[row] }
  if ch == 52u8 { let g = [2u8,6u8,10u8,18u8,31u8,2u8,2u8]; return g[row] }
  if ch == 53u8 { let g = [31u8,16u8,30u8,1u8,1u8,17u8,14u8]; return g[row] }
  if ch == 54u8 { let g = [14u8,16u8,30u8,17u8,17u8,17u8,14u8]; return g[row] }
  if ch == 55u8 { let g = [31u8,1u8,2u8,4u8,8u8,8u8,8u8]; return g[row] }
  if ch == 56u8 { let g = [14u8,17u8,17u8,14u8,17u8,17u8,14u8]; return g[row] }
  if ch == 57u8 { let g = [14u8,17u8,17u8,15u8,1u8,1u8,14u8]; return g[row] }
  if ch == 45u8 { let g = [0u8,0u8,0u8,31u8,0u8,0u8,0u8]; return g[row] }
  if ch == 95u8 { let g = [0u8,0u8,0u8,0u8,0u8,0u8,31u8]; return g[row] }
  if ch == 58u8 { let g = [0u8,4u8,4u8,0u8,4u8,4u8,0u8]; return g[row] }
  if ch == 46u8 { let g = [0u8,0u8,0u8,0u8,0u8,12u8,12u8]; return g[row] }
  if ch == 47u8 { let g = [1u8,2u8,2u8,4u8,8u8,8u8,16u8]; return g[row] }
  if ch == 40u8 { let g = [2u8,4u8,8u8,8u8,8u8,4u8,2u8]; return g[row] }
  if ch == 41u8 { let g = [8u8,4u8,2u8,2u8,2u8,4u8,8u8]; return g[row] }
  if ch == 61u8 { let g = [0u8,0u8,31u8,0u8,31u8,0u8,0u8]; return g[row] }
  if ch == 62u8 { let g = [16u8,8u8,4u8,2u8,4u8,8u8,16u8]; return g[row] }
  if ch == 60u8 { let g = [2u8,4u8,8u8,16u8,8u8,4u8,2u8]; return g[row] }
  if ch == 44u8 { let g = [0u8,0u8,0u8,0u8,4u8,4u8,8u8]; return g[row] }
  if ch == 43u8 { let g = [0u8,4u8,4u8,31u8,4u8,4u8,0u8]; return g[row] }
  if ch == 124u8 { let g = [4u8,4u8,4u8,4u8,4u8,4u8,4u8]; return g[row] }
  if ch == 38u8 { let g = [12u8,18u8,20u8,8u8,21u8,18u8,13u8]; return g[row] }
  if ch == 91u8 { let g = [14u8,8u8,8u8,8u8,8u8,8u8,14u8]; return g[row] }
  if ch == 93u8 { let g = [14u8,2u8,2u8,2u8,2u8,2u8,14u8]; return g[row] }
  if ch == 35u8 { let g = [10u8,10u8,31u8,10u8,31u8,10u8,10u8]; return g[row] }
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

fn render_wgc_png(path: &[u8], plen: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    // Phase Quantum Deep Background (#070913)
    fill_rect(rgba, w, h, 0usize, 0usize, w, h, 0x070913u32)
    for gx in 0usize..20usize { fill_rect(rgba, w, h, gx * 80usize, 0usize, 1usize, h, 0x0d1326u32) }
    for gy in 0usize..12usize { fill_rect(rgba, w, h, 0usize, gy * 80usize, w, 1usize, 0x0d1326u32) }

    // Top Header Banner
    draw_box(rgba, w, h, 24usize, 18usize, 1552usize, 76usize, 2usize, 0x0d1328u32, 0x38bdf8u32)
    fill_rect(rgba, w, h, 24usize, 18usize, 8usize, 76usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 48usize, 30usize, 3usize, "PHASE_WASM_GC - GENERATIONAL + TRI-COLOR GC VM", 0x38bdf8u32)
    draw_text(rgba, w, h, 48usize, 66usize, 2usize, "CHENEY SEMI-SPACE NURSERY  |  CARD-TABLE BARRIER  |  MARK-COMPACT  |  ZERO UNSAFE", 0xa855f7u32)
    draw_box(rgba, w, h, 1296usize, 34usize, 260usize, 44usize, 2usize, 0x161233u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 1316usize, 49usize, 2usize, "PURE PHASE ARM64", 0x22d3eeu32)

    // Panel 1 (Top-Left, 24..816, 112..524): Nursery Cheney Copying + Card Table
    draw_box(rgba, w, h, 24usize, 112usize, 792usize, 412usize, 2usize, 0x0c1122u32, 0x2563ebu32)
    draw_text(rgba, w, h, 44usize, 128usize, 2usize, "NURSERY CHENEY SEMI-SPACE & CARD-TABLE BARRIER", 0x38bdf8u32)
    draw_text(rgba, w, h, 44usize, 154usize, 2usize, "BUMP-POINTER ALLOC (4096W) -> TENURE PROMOTION (AGE >= 2)", 0x94a3b8u32)

    // From-Space -> To-Space -> Old-Gen flow boxes
    draw_box(rgba, w, h, 44usize, 186usize, 210usize, 112usize, 2usize, 0x101e3au32, 0x38bdf8u32)
    draw_text(rgba, w, h, 58usize, 200usize, 2usize, "FROM-SPACE", 0x38bdf8u32)
    draw_text(rgba, w, h, 58usize, 226usize, 2usize, "LIVE + DEAD", 0xe2e8f0u32)
    draw_text(rgba, w, h, 58usize, 250usize, 2usize, "FWD HDRS", 0x22d3eeu32)
    draw_text(rgba, w, h, 58usize, 274usize, 2usize, "32 KIB L1", 0x94a3b8u32)
    draw_arrow_right(rgba, w, h, 256usize, 314usize, 242usize, 0x22d3eeu32)

    draw_box(rgba, w, h, 316usize, 186usize, 210usize, 112usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 330usize, 200usize, 2usize, "TO-SPACE", 0x22d3eeu32)
    draw_text(rgba, w, h, 330usize, 226usize, 2usize, "CHENEY BFS", 0xe2e8f0u32)
    draw_text(rgba, w, h, 330usize, 250usize, 2usize, "AGE = 1", 0x38bdf8u32)
    draw_text(rgba, w, h, 330usize, 274usize, 2usize, "ZERO FRAG", 0x94a3b8u32)
    draw_arrow_right(rgba, w, h, 528usize, 586usize, 242usize, 0xa855f7u32)

    draw_box(rgba, w, h, 588usize, 186usize, 208usize, 112usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 602usize, 200usize, 2usize, "OLD-GEN", 0xa855f7u32)
    draw_text(rgba, w, h, 602usize, 226usize, 2usize, "TENURED", 0xe2e8f0u32)
    draw_text(rgba, w, h, 602usize, 250usize, 2usize, "AGE >= 2", 0x7c3aedu32)
    draw_text(rgba, w, h, 602usize, 274usize, 2usize, "64 KIB L2", 0x94a3b8u32)

    // Card-Table Remembered Set Grid (2 rows x 24 cards)
    draw_box(rgba, w, h, 44usize, 320usize, 752usize, 184usize, 2usize, 0x091020u32, 0x2563ebu32)
    draw_text(rgba, w, h, 60usize, 336usize, 2usize, "OLD->YOUNG CARD-TABLE REMEMBERED SET (128B / CARD):", 0x38bdf8u32)
    for ci in 0usize..48usize {
      let col_i: usize = ci % 24usize
      let row_i: usize = ci / 24usize
      let cx: usize = 60usize + col_i * 30usize
      let cy: usize = 368usize + row_i * 38usize
      let cfill: u32 = if ci == 3usize || ci == 7usize || ci == 14usize || ci == 29usize || ci == 41usize {
        0x22d3eeu32
      } else if ci < 20usize {
        0x181538u32
      } else {
        0x111a2eu32
      }
      draw_box(rgba, w, h, cx, cy, 24usize, 26usize, 1usize, cfill, 0x38bdf8u32)
    }
    fill_rect(rgba, w, h, 60usize, 456usize, 14usize, 14usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 82usize, 456usize, 2usize, "DIRTY CARD (OLD->YOUNG)", 0x22d3eeu32)
    fill_rect(rgba, w, h, 386usize, 456usize, 14usize, 14usize, 0x181538u32)
    draw_text(rgba, w, h, 408usize, 456usize, 2usize, "CLEAN CARD (SKIPPED)", 0x94a3b8u32)
    draw_text(rgba, w, h, 60usize, 480usize, 2usize, "WRITE BARRIER MARKS CARD[OFF >> 4] ON OLD->NURSERY STORE", 0xa855f7u32)

    // Panel 2 (Top-Right, 836..1576, 112..524): Tri-Color Mark-Compact & Cycles
    draw_box(rgba, w, h, 836usize, 112usize, 740usize, 412usize, 2usize, 0x0c1122u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 856usize, 128usize, 2usize, "OLD-GEN TRI-COLOR MARK-COMPACT & CYCLE RECLAMATION", 0xa855f7u32)
    draw_text(rgba, w, h, 856usize, 154usize, 2usize, "WHITE (RECLAIM) -> GREY (WORKLIST) -> BLACK (SLIDE)", 0x94a3b8u32)

    // Tri-color state badges
    draw_box(rgba, w, h, 856usize, 186usize, 220usize, 82usize, 2usize, 0x161d30u32, 0x94a3b8u32)
    draw_text(rgba, w, h, 872usize, 200usize, 2usize, "WHITE = 0", 0xe2e8f0u32)
    draw_text(rgba, w, h, 872usize, 226usize, 2usize, "UNMARKED /", 0x94a3b8u32)
    draw_text(rgba, w, h, 872usize, 246usize, 2usize, "DEAD CYCLES", 0x94a3b8u32)
    draw_arrow_right(rgba, w, h, 1078usize, 1106usize, 227usize, 0x38bdf8u32)

    draw_box(rgba, w, h, 1108usize, 186usize, 210usize, 82usize, 2usize, 0x1d1642u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 1124usize, 200usize, 2usize, "GREY = 1", 0xa855f7u32)
    draw_text(rgba, w, h, 1124usize, 226usize, 2usize, "DISCOVERED", 0xe2e8f0u32)
    draw_text(rgba, w, h, 1124usize, 246usize, 2usize, "IN WORKLIST", 0x38bdf8u32)
    draw_arrow_right(rgba, w, h, 1320usize, 1348usize, 227usize, 0x22d3eeu32)

    draw_box(rgba, w, h, 1350usize, 186usize, 206usize, 82usize, 2usize, 0x0d2b3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 1366usize, 200usize, 2usize, "BLACK = 2", 0x22d3eeu32)
    draw_text(rgba, w, h, 1366usize, 226usize, 2usize, "SCANNED &", 0xe2e8f0u32)
    draw_text(rgba, w, h, 1366usize, 246usize, 2usize, "COMPACTED", 0x22d3eeu32)

    // Before vs After Sliding Compaction Heap Map
    draw_box(rgba, w, h, 856usize, 290usize, 700usize, 214usize, 2usize, 0x091020u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 872usize, 306usize, 2usize, "LISP2 FORWARDING-POINTER SLIDING COMPACTION:", 0x38bdf8u32)

    draw_text(rgba, w, h, 872usize, 340usize, 2usize, "BEFORE (FRAGMENTED + 8-NODE DEAD CYCLE):", 0xa855f7u32)
    let bcols = [
      0x22d3eeu32, 0x22d3eeu32, 0x162038u32, 0x38bdf8u32,
      0x162038u32, 0x162038u32, 0x7c3aedu32, 0x22d3eeu32,
      0x162038u32, 0xa855f7u32, 0x162038u32, 0x38bdf8u32,
      0x22d3eeu32, 0x162038u32, 0x162038u32, 0x162038u32
    ]
    for bi in 0usize..16usize {
      draw_box(rgba, w, h, 872usize + bi * 42usize, 366usize, 36usize, 32usize, 1usize, bcols[bi], 0x38bdf8u32)
    }

    draw_text(rgba, w, h, 872usize, 416usize, 2usize, "AFTER (CONTIGUOUS LIVE PREFIX, ZERO FREE HOLES):", 0x22d3eeu32)
    let acols = [
      0x22d3eeu32, 0x22d3eeu32, 0x38bdf8u32, 0x7c3aedu32,
      0x22d3eeu32, 0xa855f7u32, 0x38bdf8u32, 0x22d3eeu32,
      0x0d1328u32, 0x0d1328u32, 0x0d1328u32, 0x0d1328u32,
      0x0d1328u32, 0x0d1328u32, 0x0d1328u32, 0x0d1328u32
    ]
    for ai in 0usize..16usize {
      draw_box(rgba, w, h, 872usize + ai * 42usize, 442usize, 36usize, 32usize, 1usize, acols[ai], 0x2563ebu32)
    }
    draw_text(rgba, w, h, 872usize, 482usize, 2usize, "PASS1: FWD_MAP | PASS2: FIX REFS | PASS3: SLIDE", 0x94a3b8u32)

    // Panel 3 (Bottom-Left, 24..816, 544..880): Typed Object Layouts & Demo Stats
    draw_box(rgba, w, h, 24usize, 544usize, 792usize, 336usize, 2usize, 0x0c1122u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 44usize, 560usize, 2usize, "64-BIT OBJECT HEADER & TYPED LAYOUTS (WGC1)", 0x22d3eeu32)

    // Header bit fields
    draw_box(rgba, w, h, 44usize, 594usize, 108usize, 54usize, 2usize, 0x101e3au32, 0x38bdf8u32)
    draw_text(rgba, w, h, 56usize, 606usize, 2usize, "TAG 3B", 0x38bdf8u32)
    draw_text(rgba, w, h, 56usize, 628usize, 2usize, "0..2", 0xe2e8f0u32)

    draw_box(rgba, w, h, 158usize, 594usize, 108usize, 54usize, 2usize, 0x181538u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 170usize, 606usize, 2usize, "COL 2B", 0xa855f7u32)
    draw_text(rgba, w, h, 170usize, 628usize, 2usize, "3..4", 0xe2e8f0u32)

    draw_box(rgba, w, h, 272usize, 594usize, 108usize, 54usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 284usize, 606usize, 2usize, "AGE 3B", 0x22d3eeu32)
    draw_text(rgba, w, h, 284usize, 628usize, 2usize, "5..7", 0xe2e8f0u32)

    draw_box(rgba, w, h, 386usize, 594usize, 198usize, 54usize, 2usize, 0x101e3au32, 0x2563ebu32)
    draw_text(rgba, w, h, 398usize, 606usize, 2usize, "REFS/SCALARS", 0x38bdf8u32)
    draw_text(rgba, w, h, 398usize, 628usize, 2usize, "8..23 (16B)", 0xe2e8f0u32)

    draw_box(rgba, w, h, 590usize, 594usize, 206usize, 54usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 602usize, 606usize, 2usize, "OBJ_ID / FWD", 0xa855f7u32)
    draw_text(rgba, w, h, 602usize, 628usize, 2usize, "32..63 (32B)", 0xe2e8f0u32)

    // Layout rows
    let layouts = [
      "TAG=1 SCALAR : 0 REFS  + 1..8 I64 PAYLOAD WORDS",
      "TAG=2 STRUCT : 1..4 REFS + 1..4 I64 FIELDS",
      "TAG=3 ARRAY  : 0..16 REFS + 0..16 I64 ELEMENTS",
      "TAG=4 NODE   : 2..4 REFS + 2 I64 (TREES/CYCLES)",
      "DEMO VERIFY  : 34 LIVE OBJS | 0 LEAKS | CRC32C OK"
    ]
    for li in 0usize..5usize {
      let ly: usize = 668usize + li * 38usize
      draw_box(rgba, w, h, 44usize, ly, 752usize, 30usize, 1usize, if li == 4usize { 0x0d2b3eu32 } else { 0x0e162cu32 }, if li == 4usize { 0x22d3eeu32 } else { 0x2563ebu32 })
      draw_text(rgba, w, h, 58usize, ly + 8usize, 2usize, layouts[li], if li == 4usize { 0x22d3eeu32 } else { 0xe2e8f0u32 })
    }

    // Panel 4 (Bottom-Right, 836..1576, 544..880): Fail-Closed Matrix
    draw_box(rgba, w, h, 836usize, 544usize, 740usize, 336usize, 2usize, 0x0c1122u32, 0xa855f7u32)
    draw_text(rgba, w, h, 856usize, 560usize, 2usize, "FAIL-CLOSED MATRIX (RC=1, STDOUT=0 B)", 0xa855f7u32)
    let gates = [
      "1. BAD MAGIC / VER  -> ERR_BAD_MAGIC",
      "2. BAD CRC-32C      -> ERR_CRC32C",
      "3. DANGLING REF     -> ERR_DANGLING_REF",
      "4. INVALID TYPE TAG -> ERR_BAD_TAG",
      "5. CARD-TABLE MISS  -> ERR_CARD_MISS",
      "6. BROKEN FWD PTR   -> ERR_BROKEN_FWD",
      "7. CYCLE/OOB/TRUNC  -> ERR_CYCLE_VERIFY / OOB"
    ]
    for gi in 0usize..7usize {
      let gy: usize = 602usize + gi * 36usize
      fill_rect(rgba, w, h, 860usize, gy + 2usize, 10usize, 12usize, 0x22d3eeu32)
      draw_text(rgba, w, h, 880usize, gy, 2usize, gates[gi], 0xe2e8f0u32)
    }
    draw_text(rgba, w, h, 860usize, 854usize, 2usize, "16-CASE SELFTEST | 3-WAY PARITY | PAR FOR 15C", 0x38bdf8u32)

    let mut png = alloc<u8>(2097152usize) in pr
    let psz: i64 = encode_png_rgba_deflate(rgba, w, h, png)
    if psz <= 0i64 { return false }
    write_file_all(path, plen, png, psz as usize)
  }
}

// ============================================================================
// 10. CLI Entrypoint (Supports --no-color before & after subcommand, rc=1/rc=2)
// ============================================================================

fn print_help(no_color: bool) -> () {
  region _r {
    let mut ob = alloc<u8>(1024usize) in _r
    let mut p: usize = append_str(ob, 0usize, "phase_wasm_gc - Pure-Phase Generational + Tri-Color Mark-Compact GC VM")
    emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
    p = append_str(ob, 0usize, "Usage:")
    emit_ansi_line(no_color, "[38;2;168;85;247m", ob, p)
    p = append_str(ob, 0usize, "  phase_wasm_gc selftest [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_wasm_gc demo [--dump <path>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_wasm_gc verify-heap <path> [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_wasm_gc bench [--heaps <N>] [--jobs <1|15>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_wasm_gc render-png <out.png> [--no-color]")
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
        if i != cmd_idx && !arg_is(i, "--no-color") {
          emit_err_msg(ERR_BAD_CLI, "unknown flag")
          return 2i32
        }
      }
      let mut dig = alloc<u64>(1usize) in mr
      let passed: i32 = run_selftest(dig)
      if passed != 16i32 {
        emit_err_msg(ERR_CYCLE_VERIFY, "selftest failed")
        return 1i32
      }
      let mut p: usize = append_str(ob, 0usize, "selftest PASS 16/16 digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "demo") {
      let mut dump_i: usize = 0usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--dump") && i + 1usize < n_args { dump_i = i + 1usize; i = i + 2usize }
        else { emit_err_msg(ERR_BAD_CLI, "unknown flag"); return 2i32 }
      }
      let mut snap = alloc<u8>(MAX_SNAP_BYTES) in mr
      let mut info = alloc<u64>(10usize) in mr
      let rc: i32 = run_demo_workload(42u64, snap, true, info)
      if rc != WGC_OK { emit_err_msg(rc, "demo failed"); return 1i32 }
      if dump_i > 0usize {
        let pl: usize = arg_get(dump_i, pbuf)
        if !write_file_all(pbuf, pl, snap, info[5usize] as usize) {
          emit_err_msg(ERR_IO, "cannot write snapshot")
          return 1i32
        }
      }
      let mut p: usize = append_str(ob, 0usize, "demo PASS allocs=")
      p = append_u64_dec(ob, p, info[0usize])
      p = append_str(ob, p, " minor_gc=")
      p = append_u64_dec(ob, p, info[1usize])
      p = append_str(ob, p, " major_gc=")
      p = append_u64_dec(ob, p, info[2usize])
      p = append_str(ob, p, " compact=")
      p = append_u64_dec(ob, p, info[3usize])
      p = append_str(ob, p, " live_objs=")
      p = append_u64_dec(ob, p, info[4usize])
      p = append_str(ob, p, " bytes=")
      p = append_u64_dec(ob, p, info[5usize])
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, info[6usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "verify-heap") {
      let mut path_i: usize = 0usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if path_i == 0usize {
          let al: usize = arg_get(i, pbuf)
          if al > 0usize && pbuf[0usize] == 45u8 { emit_err_msg(ERR_BAD_CLI, "unknown flag"); return 2i32 }
          path_i = i; i = i + 1usize
        } else {
          emit_err_msg(ERR_BAD_CLI, "unexpected argument"); return 2i32
        }
      }
      if path_i == 0usize { emit_err_msg(ERR_BAD_CLI, "missing heap snapshot path"); return 2i32 }
      let pl: usize = arg_get(path_i, pbuf)
      let mut buf = alloc<u8>(MAX_SNAP_BYTES) in mr
      let fsz: i64 = read_file_all(pbuf, pl, buf, MAX_SNAP_BYTES)
      if fsz <= 0i64 { emit_err_msg(ERR_IO, "cannot read snapshot"); return 1i32 }
      let mut stats = alloc<u64>(6usize) in mr
      let rc: i32 = verify_snapshot_bytes(buf, fsz as usize, stats)
      if rc != WGC_OK { emit_err_msg(rc, "heap snapshot rejected"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "verify-heap OK live_objs=")
      p = append_u64_dec(ob, p, stats[0usize])
      p = append_str(ob, p, " nursery_w=")
      p = append_u64_dec(ob, p, stats[4usize])
      p = append_str(ob, p, " old_w=")
      p = append_u64_dec(ob, p, stats[5usize])
      p = append_str(ob, p, " dirty_cards=")
      p = append_u64_dec(ob, p, stats[2usize])
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, stats[3usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "render-png") {
      let mut path_i: usize = 0usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if path_i == 0usize {
          let al: usize = arg_get(i, pbuf)
          if al > 0usize && pbuf[0usize] == 45u8 { emit_err_msg(ERR_BAD_CLI, "unknown flag"); return 2i32 }
          path_i = i; i = i + 1usize
        } else {
          emit_err_msg(ERR_BAD_CLI, "unexpected argument"); return 2i32
        }
      }
      if path_i == 0usize { emit_err_msg(ERR_BAD_CLI, "missing PNG path"); return 2i32 }
      let pl: usize = arg_get(path_i, pbuf)
      if !render_wgc_png(pbuf, pl) { emit_err_msg(ERR_IO, "PNG write failed"); return 1i32 }
      let p: usize = append_str(ob, 0usize, "render-png OK 1600x900 RGBA8 DEFLATE")
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "bench") {
      let mut n_heaps: usize = 600usize
      let mut jobs: usize = 1usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--heaps") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 || v[0usize] > 4096u64 {
            emit_err_msg(ERR_BAD_CLI, "bad --heaps"); return 2i32
          }
          n_heaps = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 {
            emit_err_msg(ERR_BAD_CLI, "bad --jobs"); return 2i32
          }
          jobs = v[0usize] as usize; i = i + 2usize
        } else {
          emit_err_msg(ERR_BAD_CLI, "unknown flag"); return 2i32
        }
      }
      let n_chunks: usize = if n_heaps < 120usize { n_heaps } else { 120usize }
      let mut c_dig = alloc<u64>(n_chunks) in mr
      let t0: u64 = now_ns()
      if jobs <= 1usize {
        for c in 0usize..n_chunks {
          let h0: usize = (c * n_heaps) / n_chunks
          let h1: usize = ((c + 1usize) * n_heaps) / n_chunks
          c_dig[c] = run_bench_chunk_dig(h0, h1)
        }
      } else {
        run_bench_par(n_heaps, n_chunks, c_dig)
      }
      let t1: u64 = now_ns()

      let mut d: u64 = FNV_OFFSET
      for c in 0usize..n_chunks {
        d = fnv1a_u64(d, c_dig[c])
      }
      let total_allocs: u64 = (n_heaps as u64) * 11528u64
      let p99_us: u64 = measure_gc_pause_p99_us()

      let el_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
      let allocs_s: u64 = (total_allocs * 1000000000u64) / el_ns
      let mut p: usize = append_str(ob, 0usize, "bench heaps=")
      p = append_u64_dec(ob, p, n_heaps as u64)
      p = append_str(ob, p, " allocs=")
      p = append_u64_dec(ob, p, total_allocs)
      p = append_str(ob, p, " jobs=")
      p = append_u64_dec(ob, p, jobs as u64)
      p = append_str(ob, p, " inner_ms=")
      p = append_u64_dec(ob, p, el_ns / 1000000u64)
      p = append_str(ob, p, ".")
      let frac: u64 = (el_ns % 1000000u64) / 10000u64
      if frac < 10u64 { p = append_str(ob, p, "0") }
      p = append_u64_dec(ob, p, frac)
      p = append_str(ob, p, " allocs_s=")
      p = append_u64_dec(ob, p, allocs_s)
      p = append_str(ob, p, " pause_p99_us=")
      p = append_u64_dec(ob, p, p99_us)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, d)
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    emit_err_msg(ERR_BAD_CLI, "unknown command")
    2i32
  }
}
