// phase_ical.ph - Pure-Phase Zero-Unsafe RFC 5545 iCalendar Parser, Serializer,
// and Full RRULE Recurrence Expander.
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 link + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, lseek, read, close, getenv, strlen)
// and GCD dispatch_apply_f for `par for`.

use std::env::{env_get_bytes};
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd};
// Zero extern "C", zero unsafe: pure safe Phase runtime builtins + std::env.

// ============================================================================
// 1. Constants & Error Codes
// ============================================================================

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const OK: i32 = 0i32
const ERR_SYNTAX: i32 = -1i32
const ERR_UNCLOSED_COMPONENT: i32 = -2i32
const ERR_MISMATCHED_END: i32 = -3i32
const ERR_NO_VCALENDAR: i32 = -4i32
const ERR_UNCLOSED_QUOTE: i32 = -5i32
const ERR_BAD_ESCAPE: i32 = -6i32
const ERR_INVALID_DATE: i32 = -7i32
const ERR_INVALID_TIME: i32 = -8i32
const ERR_INVALID_DURATION: i32 = -9i32
const ERR_DTEND_AND_DURATION: i32 = -10i32
const ERR_DTEND_BEFORE_DTSTART: i32 = -11i32
const ERR_RRULE_SYNTAX: i32 = -12i32
const ERR_RRULE_FREQ: i32 = -13i32
const ERR_RRULE_INTERVAL: i32 = -14i32
const ERR_RRULE_COUNT: i32 = -15i32
const ERR_RRULE_COUNT_UNTIL: i32 = -16i32
const ERR_RRULE_UNTIL_TYPE: i32 = -17i32
const ERR_RRULE_WKST: i32 = -18i32
const ERR_RRULE_BYMONTH: i32 = -19i32
const ERR_RRULE_BYMONTHDAY: i32 = -20i32
const ERR_RRULE_BYDAY: i32 = -21i32
const ERR_RRULE_BYSETPOS: i32 = -22i32
const ERR_RRULE_DUP_KEY: i32 = -23i32
const ERR_RRULE_NO_DTSTART: i32 = -24i32
const ERR_CAPACITY: i32 = -25i32
const ERR_NESTING: i32 = -26i32

// Component kinds
const COMP_VCALENDAR: u8 = 1u8
const COMP_VEVENT: u8 = 2u8
const COMP_VTODO: u8 = 3u8
const COMP_VALARM: u8 = 4u8

// Date/time kinds
const DT_NONE: u8 = 0u8
const DT_DATE: u8 = 1u8
const DT_FLOATING: u8 = 2u8
const DT_UTC: u8 = 3u8

// RRULE frequencies
const FREQ_NONE: u8 = 0u8
const FREQ_DAILY: u8 = 1u8
const FREQ_WEEKLY: u8 = 2u8
const FREQ_MONTHLY: u8 = 3u8
const FREQ_YEARLY: u8 = 4u8

// Arena capacities per parse/expand worker
const MAX_UNFOLD_BUF: usize = 65536usize
const MAX_STR_BUF: usize = 65536usize
const MAX_COMPS: usize = 128usize
const MAX_PROPS: usize = 1024usize
const MAX_PARAMS: usize = 1024usize
const MAX_DATES: usize = 256usize
const MAX_BY_LIST: usize = 64usize
const MAX_OCC: usize = 4096usize
const MAX_OUT_BUF: usize = 65536usize

const SECS_PER_DAY: i64 = 86400i64

// ============================================================================
// 2. Low-level Helpers, I/O & Hashing
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_SYNTAX { return "ERR_SYNTAX" }
  if rc == ERR_UNCLOSED_COMPONENT { return "ERR_UNCLOSED_COMPONENT" }
  if rc == ERR_MISMATCHED_END { return "ERR_MISMATCHED_END" }
  if rc == ERR_NO_VCALENDAR { return "ERR_NO_VCALENDAR" }
  if rc == ERR_UNCLOSED_QUOTE { return "ERR_UNCLOSED_QUOTE" }
  if rc == ERR_BAD_ESCAPE { return "ERR_BAD_ESCAPE" }
  if rc == ERR_INVALID_DATE { return "ERR_INVALID_DATE" }
  if rc == ERR_INVALID_TIME { return "ERR_INVALID_TIME" }
  if rc == ERR_INVALID_DURATION { return "ERR_INVALID_DURATION" }
  if rc == ERR_DTEND_AND_DURATION { return "ERR_DTEND_AND_DURATION" }
  if rc == ERR_DTEND_BEFORE_DTSTART { return "ERR_DTEND_BEFORE_DTSTART" }
  if rc == ERR_RRULE_SYNTAX { return "ERR_RRULE_SYNTAX" }
  if rc == ERR_RRULE_FREQ { return "ERR_RRULE_FREQ" }
  if rc == ERR_RRULE_INTERVAL { return "ERR_RRULE_INTERVAL" }
  if rc == ERR_RRULE_COUNT { return "ERR_RRULE_COUNT" }
  if rc == ERR_RRULE_COUNT_UNTIL { return "ERR_RRULE_COUNT_UNTIL" }
  if rc == ERR_RRULE_UNTIL_TYPE { return "ERR_RRULE_UNTIL_TYPE" }
  if rc == ERR_RRULE_WKST { return "ERR_RRULE_WKST" }
  if rc == ERR_RRULE_BYMONTH { return "ERR_RRULE_BYMONTH" }
  if rc == ERR_RRULE_BYMONTHDAY { return "ERR_RRULE_BYMONTHDAY" }
  if rc == ERR_RRULE_BYDAY { return "ERR_RRULE_BYDAY" }
  if rc == ERR_RRULE_BYSETPOS { return "ERR_RRULE_BYSETPOS" }
  if rc == ERR_RRULE_DUP_KEY { return "ERR_RRULE_DUP_KEY" }
  if rc == ERR_RRULE_NO_DTSTART { return "ERR_RRULE_NO_DTSTART" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_NESTING { return "ERR_NESTING" }
  "ERR_UNKNOWN"
}

fn fnv_byte(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), FNV_PRIME)
}

fn fnv_u64(h: u64, v: u64) -> u64 {
  let mut x: u64 = h
  x = wrapping_mul(x ^ (v & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 8u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 16u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 24u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 32u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 40u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 48u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 56u64) & 255u64), FNV_PRIME)
  x
}

fn fnv_slice(h: u64, buf: &[u8], off: usize, len: usize) -> u64
  requires off + len <= buf.len()
{
  let mut x: u64 = h
  let end: usize = off + len
  let mut i: usize = off
  while i < end {
    x = wrapping_mul(x ^ (buf[i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  x
}

fn ascii_upper(b: u8) -> u8 {
  if b >= 97u8 && b <= 122u8 { b - 32u8 } else { b }
}

fn is_digit(b: u8) -> bool {
  b >= 48u8 && b <= 57u8
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> usize
  requires doff + n <= dst.len() && soff + n <= src.len()
{
  let mut i: usize = 0usize
  while i < n {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
  n
}

fn copy_str(dst: &mut [u8], doff: usize, s: str) -> usize
  requires doff + s.len() <= dst.len()
{
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n {
    dst[doff + i] = str_byte(s, i)
    i = i + 1usize
  }
  n
}

#pure
fn slice_eq_ci_str(buf: &[u8], off: usize, len: usize, s: str) -> bool
  requires off + len <= buf.len()
{
  let sn: usize = s.len()
  if len != sn { return false }
  let mut i: usize = 0usize
  while i < len {
    if ascii_upper(buf[off + i]) != ascii_upper(str_byte(s, i)) { return false }
    i = i + 1usize
  }
  true
}

fn arg_eq(buf: &[u8], len: usize, s: str) -> bool
  requires len <= buf.len()
{
  let sn: usize = s.len()
  if len != sn { return false }
  let mut i: usize = 0usize
  while i < len {
    if buf[i] != str_byte(s, i) { return false }
    i = i + 1usize
  }
  true
}

fn write_u64_dec(dst: &mut [u8], off: usize, val: u64) -> usize
  requires off + 20usize <= dst.len()
{
  if val == 0u64 {
    dst[off] = 48u8
    return 1usize
  }
  let mut v: u64 = val
  let mut n: usize = 0usize
  while v > 0u64 && n < 20usize {
    n = n + 1usize
    v = v / 10u64
  }
  let mut idx: usize = n
  let mut tmp: u64 = val
  while idx > 0usize {
    idx = idx - 1usize
    dst[off + idx] = (48u64 + (tmp % 10u64)) as u8
    tmp = tmp / 10u64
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

fn stdout_slice(buf: &[u8], off: usize, len: usize) -> ()
  requires off + len <= buf.len()
{
  if len == 0usize { return }
  let _w: i64 = write_stdout_bytes(&buf[off..(off + len)])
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
  region er {
    let mut v = alloc<u8>(64usize) in er
    return env_get_bytes("NO_COLOR", v) > 0i64
  }
}

fn read_file_all(path_z: &[u8], out: &mut [u8], cap: usize) -> i64
  requires path_z.len() >= 1usize && cap <= out.len()
{
  let mut plen: usize = 0usize
  while plen < path_z.len() && path_z[plen] != 0u8 {
    plen = plen + 1usize
  }
  if plen == 0usize { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
    let _c: i32 = close_fd(fd)
    return -2i64
  }
  let need: usize = st_f[4usize] as usize
  if need > cap || need > out.len() { let _c: i32 = close_fd(fd); return -3i64 }
  let mut got: usize = 0usize
  while got < need {
    let rem: usize = need - got
    let r: i64 = read_fd_range(fd, &mut out[got..need], rem)
    if r <= 0i64 { let _c: i32 = close_fd(fd); return -4i64 }
    got = got + (r as usize)
  }
  let _c: i32 = close_fd(fd)
  got as i64
}

fn parse_u64_arg(buf: &[u8], len: usize) -> i64
  requires len <= buf.len()
{
  if len == 0usize || len > 18usize { return -1i64 }
  let mut v: i64 = 0i64
  let mut i: usize = 0usize
  while i < len {
    let b: u8 = buf[i]
    if !is_digit(b) { return -1i64 }
    v = v * 10i64 + ((b - 48u8) as i64)
    i = i + 1usize
  }
  v
}

// ============================================================================
// 3. Proleptic Gregorian Date & Time Arithmetic (Howard Hinnant)
// ============================================================================

fn is_leap_year(y: i64) -> bool {
  if (y % 4i64) != 0i64 { return false }
  if (y % 100i64) != 0i64 { return true }
  (y % 400i64) == 0i64
}

fn days_in_month(y: i64, m: i64) -> i64 {
  if m == 1i64 || m == 3i64 || m == 5i64 || m == 7i64 || m == 8i64 || m == 10i64 || m == 12i64 {
    return 31i64
  }
  if m == 4i64 || m == 6i64 || m == 9i64 || m == 11i64 {
    return 30i64
  }
  if m == 2i64 {
    return if is_leap_year(y) { 29i64 } else { 28i64 }
  }
  0i64
}

// Days since 1970-01-01 (can be negative for dates before 1970)
fn days_from_civil(y_in: i64, m: i64, d: i64) -> i64 {
  let y: i64 = if m <= 2i64 { y_in - 1i64 } else { y_in }
  let era: i64 = if y >= 0i64 { y / 400i64 } else { (y - 399i64) / 400i64 }
  let yoe: i64 = y - era * 400i64
  let mp: i64 = if m > 2i64 { m - 3i64 } else { m + 9i64 }
  let doy: i64 = (153i64 * mp + 2i64) / 5i64 + d - 1i64
  let doe: i64 = yoe * 365i64 + yoe / 4i64 - yoe / 100i64 + doy
  era * 146097i64 + doe - 719468i64
}

// Writes y, m, d into out[0..3]
fn civil_from_days(z_in: i64, out: &mut [i64]) -> ()
  requires out.len() >= 3usize
{
  let z: i64 = z_in + 719468i64
  let era: i64 = if z >= 0i64 { z / 146097i64 } else { (z - 146096i64) / 146097i64 }
  let doe: i64 = z - era * 146097i64
  let yoe: i64 = (doe - doe / 1460i64 + doe / 36524i64 - doe / 146096i64) / 365i64
  let y0: i64 = yoe + era * 400i64
  let doy: i64 = doe - (365i64 * yoe + yoe / 4i64 - yoe / 100i64)
  let mp: i64 = (5i64 * doy + 2i64) / 153i64
  let d: i64 = doy - (153i64 * mp + 2i64) / 5i64 + 1i64
  let m: i64 = if mp < 10i64 { mp + 3i64 } else { mp - 9i64 }
  let y: i64 = if m <= 2i64 { y0 + 1i64 } else { y0 }
  out[0usize] = y
  out[1usize] = m
  out[2usize] = d
}

// 0=MO, 1=TU, 2=WE, 3=TH, 4=FR, 5=SA, 6=SU (1970-01-01 = day 0 = Thursday = 3)
fn weekday_from_days(days: i64) -> i64 {
  let r: i64 = (days + 3i64) % 7i64
  if r < 0i64 { r + 7i64 } else { r }
}

fn floor_div_day(ts: i64) -> i64 {
  if ts >= 0i64 { ts / SECS_PER_DAY } else { (ts - SECS_PER_DAY + 1i64) / SECS_PER_DAY }
}

fn format_ts(ts: i64, kind: u8, dst: &mut [u8], off: usize, ymd: &mut [i64]) -> usize
  requires ymd.len() >= 3usize
{
  let days: i64 = floor_div_day(ts)
  let tod: i64 = ts - days * SECS_PER_DAY
  civil_from_days(days, ymd)
  let y: i64 = ymd[0usize]
  let m: i64 = ymd[1usize]
  let d: i64 = ymd[2usize]
  dst[off + 0usize] = (48i64 + (y / 1000i64) % 10i64) as u8
  dst[off + 1usize] = (48i64 + (y / 100i64) % 10i64) as u8
  dst[off + 2usize] = (48i64 + (y / 10i64) % 10i64) as u8
  dst[off + 3usize] = (48i64 + (y % 10i64)) as u8
  dst[off + 4usize] = (48i64 + (m / 10i64)) as u8
  dst[off + 5usize] = (48i64 + (m % 10i64)) as u8
  dst[off + 6usize] = (48i64 + (d / 10i64)) as u8
  dst[off + 7usize] = (48i64 + (d % 10i64)) as u8
  if kind == DT_DATE {
    return 8usize
  }
  let hh: i64 = tod / 3600i64
  let mm: i64 = (tod % 3600i64) / 60i64
  let ss: i64 = tod % 60i64
  dst[off + 8usize] = 84u8 // 'T'
  dst[off + 9usize] = (48i64 + (hh / 10i64)) as u8
  dst[off + 10usize] = (48i64 + (hh % 10i64)) as u8
  dst[off + 11usize] = (48i64 + (mm / 10i64)) as u8
  dst[off + 12usize] = (48i64 + (mm % 10i64)) as u8
  dst[off + 13usize] = (48i64 + (ss / 10i64)) as u8
  dst[off + 14usize] = (48i64 + (ss % 10i64)) as u8
  if kind == DT_UTC {
    dst[off + 15usize] = 90u8 // 'Z'
    return 16usize
  }
  15usize
}

// ============================================================================
// 4. Date/Time & Duration Parsers (Strict Fail-Closed)
// ============================================================================

fn parse_2d(buf: &[u8], off: usize) -> i64 {
  if off + 2usize > buf.len() { return -1i64 }
  let o1: usize = off + 1usize
  if o1 >= buf.len() { return -1i64 }
  let a: u8 = buf[off]
  let b: u8 = buf[o1]
  if !is_digit(a) || !is_digit(b) { return -1i64 }
  ((a - 48u8) as i64) * 10i64 + ((b - 48u8) as i64)
}

fn parse_4d(buf: &[u8], off: usize) -> i64 {
  if off + 4usize > buf.len() { return -1i64 }
  let hi: i64 = parse_2d(buf, off)
  let lo: i64 = parse_2d(buf, off + 2usize)
  if hi < 0i64 || lo < 0i64 { return -1i64 }
  hi * 100i64 + lo
}

// Parses YYYYMMDD, YYYYMMDDTHHMMSS, or YYYYMMDDTHHMMSSZ
// Writes ts to out_ts[0], kind to out_kind[0]. Returns OK or ERR_INVALID_DATE/TIME.
fn parse_datetime(buf: &[u8], off: usize, len: usize, out_ts: &mut [i64], out_kind: &mut [u8]) -> i32 {
  if len != 8usize && len != 15usize && len != 16usize {
    return ERR_INVALID_DATE
  }
  if off + len > buf.len() || out_ts.len() < 1usize || out_kind.len() < 1usize {
    return ERR_INVALID_DATE
  }
  let y: i64 = parse_4d(buf, off)
  let m: i64 = parse_2d(buf, off + 4usize)
  let d: i64 = parse_2d(buf, off + 6usize)
  if y < 1i64 || y > 9999i64 || m < 1i64 || m > 12i64 {
    return ERR_INVALID_DATE
  }
  let dim: i64 = days_in_month(y, m)
  if d < 1i64 || d > dim {
    return ERR_INVALID_DATE
  }
  let days: i64 = days_from_civil(y, m, d)
  if len == 8usize {
    out_ts[0usize] = days * SECS_PER_DAY
    out_kind[0usize] = DT_DATE
    return OK
  }
  if buf[off + 8usize] != 84u8 { // 'T'
    return ERR_INVALID_TIME
  }
  let hh: i64 = parse_2d(buf, off + 9usize)
  let mm: i64 = parse_2d(buf, off + 11usize)
  let ss: i64 = parse_2d(buf, off + 13usize)
  if hh < 0i64 || hh > 23i64 || mm < 0i64 || mm > 59i64 || ss < 0i64 || ss > 59i64 {
    return ERR_INVALID_TIME
  }
  if len == 16usize {
    if buf[off + 15usize] != 90u8 { // 'Z'
      return ERR_INVALID_TIME
    }
    out_kind[0usize] = DT_UTC
  } else {
    out_kind[0usize] = DT_FLOATING
  }
  out_ts[0usize] = days * SECS_PER_DAY + hh * 3600i64 + mm * 60i64 + ss
  OK
}

// Parses RFC 5545 DURATION: [+-]P(nW | [nD][T[nH][nM][nS]] | T[nH][nM][nS])
fn parse_duration(buf: &[u8], off: usize, len: usize, out_secs: &mut [i64]) -> i32 {
  if len < 2usize { return ERR_INVALID_DURATION }
  if off + len > buf.len() || out_secs.len() < 1usize { return ERR_INVALID_DURATION }
  let end: usize = off + len
  if end > buf.len() { return ERR_RRULE_SYNTAX }
  let mut p: usize = off
  let mut neg: bool = false
  if buf[p] == 43u8 { // '+'
    p = p + 1usize
  } else if buf[p] == 45u8 { // '-'
    neg = true
    p = p + 1usize
  }
  if p >= end || buf[p] != 80u8 { // 'P'
    return ERR_INVALID_DURATION
  }
  p = p + 1usize
  if p >= end { return ERR_INVALID_DURATION }

  let mut total: i64 = 0i64
  let mut in_time: bool = false
  let mut saw_any: bool = false
  let mut saw_w: bool = false
  let mut saw_d: bool = false
  let mut saw_h: bool = false
  let mut saw_m: bool = false
  let mut saw_s: bool = false

  while p < end {
    let b: u8 = buf[p]
    if b == 84u8 { // 'T'
      if in_time || saw_w { return ERR_INVALID_DURATION }
      in_time = true
      p = p + 1usize
      if p >= end { return ERR_INVALID_DURATION }
      continue
    }
    if !is_digit(b) { return ERR_INVALID_DURATION }
    let mut num: i64 = 0i64
    let mut nd: usize = 0usize
    while p < end && is_digit(buf[p]) {
      if nd >= 10usize { return ERR_INVALID_DURATION }
      num = num * 10i64 + ((buf[p] - 48u8) as i64)
      p = p + 1usize
      nd = nd + 1usize
    }
    if p >= end { return ERR_INVALID_DURATION }
    let unit: u8 = buf[p]
    p = p + 1usize
    if !in_time {
      if unit == 87u8 { // 'W'
        if saw_any { return ERR_INVALID_DURATION }
        saw_w = true
        saw_any = true
        total = total + num * 7i64 * SECS_PER_DAY
        if p != end { return ERR_INVALID_DURATION }
      } else if unit == 68u8 { // 'D'
        if saw_d || saw_w { return ERR_INVALID_DURATION }
        saw_d = true
        saw_any = true
        total = total + num * SECS_PER_DAY
      } else {
        return ERR_INVALID_DURATION
      }
    } else {
      if unit == 72u8 { // 'H'
        if saw_h || saw_m || saw_s { return ERR_INVALID_DURATION }
        saw_h = true
        saw_any = true
        total = total + num * 3600i64
      } else if unit == 77u8 { // 'M'
        if saw_m || saw_s { return ERR_INVALID_DURATION }
        saw_m = true
        saw_any = true
        total = total + num * 60i64
      } else if unit == 83u8 { // 'S'
        if saw_s { return ERR_INVALID_DURATION }
        saw_s = true
        saw_any = true
        total = total + num
      } else {
        return ERR_INVALID_DURATION
      }
    }
  }
  if !saw_any { return ERR_INVALID_DURATION }
  out_secs[0usize] = if neg { -total } else { total }
  OK
}

// ============================================================================
// 5. RFC 5545 Unfolding & Text Escaping / Unescaping
// ============================================================================

// Unfolds CRLF+SP/HTAB and LF+SP/HTAB into dst, normalizing line endings to LF (10u8).
// Returns unfolded length or ERR_CAPACITY (< 0).
fn unfold_ics(src: &[u8], slen: usize, dst: &mut [u8], cap: usize) -> i32
  requires slen <= src.len() && cap <= dst.len()
{
  let mut i: usize = 0usize
  let mut out: usize = 0usize
  while i < slen {
    let b: u8 = src[i]
    let i1: usize = i + 1usize
    let i2: usize = i + 2usize
    if b == 13u8 { // '\r'
      if i1 < slen && src[i1] == 10u8 { // '\r\n'
        if i2 < slen && (src[i2] == 32u8 || src[i2] == 9u8) {
          // Folded CRLF + SP/HTAB -> skip all 3
          i = i + 3usize
          continue
        }
        if out >= cap { return ERR_CAPACITY }
        dst[out] = 10u8
        out = out + 1usize
        i = i2
        continue
      }
      // Bare CR -> normalize to LF (unless followed by SP/HTAB)
      if i1 < slen && (src[i1] == 32u8 || src[i1] == 9u8) {
        i = i2
        continue
      }
      if out >= cap { return ERR_CAPACITY }
      dst[out] = 10u8
      out = out + 1usize
      i = i1
      continue
    }
    if b == 10u8 { // '\n'
      if i1 < slen && (src[i1] == 32u8 || src[i1] == 9u8) {
        // Folded LF + SP/HTAB -> skip both
        i = i2
        continue
      }
      if out >= cap { return ERR_CAPACITY }
      dst[out] = 10u8
      out = out + 1usize
      i = i1
      continue
    }
    if out >= cap { return ERR_CAPACITY }
    dst[out] = b
    out = out + 1usize
    i = i1
  }
  out as i32
}

// Strict RFC 5545 TEXT unescape: \n \N \, \; \\
fn unescape_text(src: &[u8], soff: usize, slen: usize, dst: &mut [u8], doff: usize, cap: usize, out_len: &mut [usize]) -> i32 {
  if soff + slen > src.len() || cap > dst.len() || out_len.len() < 1usize { return ERR_CAPACITY }
  let send: usize = soff + slen
  let mut i: usize = soff
  let mut o: usize = doff
  while i < send {
    let b: u8 = src[i]
    if b == 92u8 { // '\\'
      let i1: usize = i + 1usize
      if i1 >= send { return ERR_BAD_ESCAPE }
      let nx: u8 = src[i1]
      if o >= cap { return ERR_CAPACITY }
      if nx == 110u8 || nx == 78u8 { // 'n' or 'N'
        dst[o] = 10u8
      } else if nx == 44u8 || nx == 59u8 || nx == 92u8 { // ',' ';' '\\'
        dst[o] = nx
      } else {
        return ERR_BAD_ESCAPE
      }
      o = o + 1usize
      i = i + 2usize
    } else {
      if o >= cap { return ERR_CAPACITY }
      dst[o] = b
      o = o + 1usize
      i = i + 1usize
    }
  }
  out_len[0usize] = o - doff
  OK
}

fn is_text_prop(buf: &[u8], off: usize, len: usize) -> bool
  requires off + len <= buf.len()
{
  slice_eq_ci_str(buf, off, len, "SUMMARY") ||
  slice_eq_ci_str(buf, off, len, "DESCRIPTION") ||
  slice_eq_ci_str(buf, off, len, "LOCATION") ||
  slice_eq_ci_str(buf, off, len, "COMMENT") ||
  slice_eq_ci_str(buf, off, len, "CATEGORIES")
}

// ============================================================================
// 6. RRULE Parser (Strict Fail-Closed)
// ============================================================================

fn parse_weekday_2(buf: &[u8], off: usize) -> i32 {
  if off + 2usize > buf.len() { return -1i32 }
  let o1: usize = off + 1usize
  if o1 >= buf.len() { return -1i32 }
  let a: u8 = ascii_upper(buf[off])
  let b: u8 = ascii_upper(buf[o1])
  if a == 77u8 && b == 79u8 { return 0i32 } // MO
  if a == 84u8 && b == 85u8 { return 1i32 } // TU
  if a == 87u8 && b == 69u8 { return 2i32 } // WE
  if a == 84u8 && b == 72u8 { return 3i32 } // TH
  if a == 70u8 && b == 82u8 { return 4i32 } // FR
  if a == 83u8 && b == 65u8 { return 5i32 } // SA
  if a == 83u8 && b == 85u8 { return 6i32 } // SU
  -1i32
}

fn parse_signed_i32(buf: &[u8], off: usize, len: usize, ok_out: &mut [u8]) -> i32
  requires ok_out.len() >= 1usize
{
  ok_out[0usize] = 0u8
  if len == 0usize || len > 10usize || off + len > buf.len() { return 0i32 }
  let end: usize = off + len
  if end > buf.len() { return ERR_RRULE_SYNTAX }
  let mut p: usize = off
  let mut neg: bool = false
  if buf[p] == 45u8 {
    neg = true
    p = p + 1usize
  } else if buf[p] == 43u8 {
    p = p + 1usize
  }
  if p >= end { return 0i32 }
  let mut v: i64 = 0i64
  while p < end {
    let b: u8 = buf[p]
    if !is_digit(b) { return 0i32 }
    v = v * 10i64 + ((b - 48u8) as i64)
    if v > 1000000000i64 { return 0i32 }
    p = p + 1usize
  }
  ok_out[0usize] = 1u8
  if neg { -(v as i32) } else { v as i32 }
}

// Rule fields stored in flat slices:
// r_i64: [0]=freq, [1]=interval, [2]=has_count, [3]=count, [4]=has_until, [5]=until_ts, [6]=until_kind, [7]=wkst, [8]=has_bymonth, [9]=bymonth_mask, [10]=bmd_len, [11]=bday_len, [12]=bpos_len
fn parse_rrule(
  buf: &[u8], off: usize, len: usize,
  dt_kind: u8,
  r_i64: &mut [i64],
  bmd: &mut [i32],
  bday_ord: &mut [i32],
  bday_wd: &mut [u8],
  bpos: &mut [i32]
) -> i32
  requires off + len <= buf.len()
    && r_i64.len() >= 13usize
    && bmd.len() >= MAX_BY_LIST
    && bday_ord.len() >= MAX_BY_LIST
    && bday_wd.len() >= MAX_BY_LIST
    && bpos.len() >= MAX_BY_LIST
{
  if len == 0usize { return ERR_RRULE_SYNTAX }
  for i in 0usize..13usize { r_i64[i] = 0i64 }
  r_i64[1usize] = 1i64 // default INTERVAL = 1
  r_i64[7usize] = 0i64 // default WKST = MO

  let mut seen_mask: u32 = 0u32
  let mut has_ord_byday: bool = false
  region rr {
  let mut tmp_ts = alloc<i64>(1usize) in rr
  let mut tmp_k = alloc<u8>(1usize) in rr
  let mut ok_flag = alloc<u8>(1usize) in rr

  let end: usize = off + len
  if end > buf.len() { return ERR_RRULE_SYNTAX }
  let mut p: usize = off
  while p < end {
    let part_start: usize = p
    while p < end && buf[p] != 59u8 { // ';'
      p = p + 1usize
    }
    let part_end: usize = p
    let part_len: usize = part_end - part_start
    if part_len == 0usize { return ERR_RRULE_SYNTAX }

    // Find '='
    let mut eq_pos: usize = part_start
    let mut found_eq: bool = false
    while eq_pos < part_end {
      if buf[eq_pos] == 61u8 {
        found_eq = true
        break
      }
      eq_pos = eq_pos + 1usize
    }
    if !found_eq || eq_pos == part_start || eq_pos + 1usize >= part_end {
      return ERR_RRULE_SYNTAX
    }
    let koff: usize = part_start
    let klen: usize = eq_pos - part_start
    let voff: usize = eq_pos + 1usize
    let vlen: usize = part_end - voff
    if koff + klen > buf.len() || voff + vlen > buf.len() {
      return ERR_RRULE_SYNTAX
    }

    if slice_eq_ci_str(buf, koff, klen, "FREQ") {
      if (seen_mask & 1u32) != 0u32 { return ERR_RRULE_DUP_KEY }
      seen_mask = seen_mask | 1u32
      if slice_eq_ci_str(buf, voff, vlen, "DAILY") { r_i64[0usize] = FREQ_DAILY as i64 }
      else if slice_eq_ci_str(buf, voff, vlen, "WEEKLY") { r_i64[0usize] = FREQ_WEEKLY as i64 }
      else if slice_eq_ci_str(buf, voff, vlen, "MONTHLY") { r_i64[0usize] = FREQ_MONTHLY as i64 }
      else if slice_eq_ci_str(buf, voff, vlen, "YEARLY") { r_i64[0usize] = FREQ_YEARLY as i64 }
      else { return ERR_RRULE_FREQ }
    } else if slice_eq_ci_str(buf, koff, klen, "INTERVAL") {
      if (seen_mask & 2u32) != 0u32 { return ERR_RRULE_DUP_KEY }
      seen_mask = seen_mask | 2u32
      let iv: i32 = parse_signed_i32(buf, voff, vlen, ok_flag)
      if ok_flag[0usize] == 0u8 || iv <= 0i32 { return ERR_RRULE_INTERVAL }
      r_i64[1usize] = iv as i64
    } else if slice_eq_ci_str(buf, koff, klen, "COUNT") {
      if (seen_mask & 4u32) != 0u32 { return ERR_RRULE_DUP_KEY }
      seen_mask = seen_mask | 4u32
      let cv: i32 = parse_signed_i32(buf, voff, vlen, ok_flag)
      if ok_flag[0usize] == 0u8 || cv <= 0i32 { return ERR_RRULE_COUNT }
      r_i64[2usize] = 1i64
      r_i64[3usize] = cv as i64
    } else if slice_eq_ci_str(buf, koff, klen, "UNTIL") {
      if (seen_mask & 8u32) != 0u32 { return ERR_RRULE_DUP_KEY }
      seen_mask = seen_mask | 8u32
      let rc: i32 = parse_datetime(buf, voff, vlen, &mut tmp_ts, &mut tmp_k)
      if rc != OK { return rc }
      r_i64[4usize] = 1i64
      r_i64[5usize] = tmp_ts[0usize]
      r_i64[6usize] = tmp_k[0usize] as i64
    } else if slice_eq_ci_str(buf, koff, klen, "WKST") {
      if (seen_mask & 16u32) != 0u32 { return ERR_RRULE_DUP_KEY }
      seen_mask = seen_mask | 16u32
      if vlen != 2usize { return ERR_RRULE_WKST }
      let wd: i32 = parse_weekday_2(buf, voff)
      if wd < 0i32 { return ERR_RRULE_WKST }
      r_i64[7usize] = wd as i64
    } else if slice_eq_ci_str(buf, koff, klen, "BYMONTH") {
      if (seen_mask & 32u32) != 0u32 { return ERR_RRULE_DUP_KEY }
      seen_mask = seen_mask | 32u32
      r_i64[8usize] = 1i64
      let mut mask: i64 = 0i64
      let mut q: usize = voff
      while q < part_end {
        let qs: usize = q
        while q < part_end && buf[q] != 44u8 { q = q + 1usize }
        let ql: usize = q - qs
        let mv: i32 = parse_signed_i32(buf, qs, ql, ok_flag)
        if ok_flag[0usize] == 0u8 || mv < 1i32 || mv > 12i32 { return ERR_RRULE_BYMONTH }
        mask = mask | (1i64 << (mv as u64))
        if q < part_end {
          q = q + 1usize
          if q == part_end { return ERR_RRULE_BYMONTH }
        }
      }
      r_i64[9usize] = mask
    } else if slice_eq_ci_str(buf, koff, klen, "BYMONTHDAY") {
      if (seen_mask & 64u32) != 0u32 { return ERR_RRULE_DUP_KEY }
      seen_mask = seen_mask | 64u32
      let mut cnt: usize = 0usize
      let mut q: usize = voff
      while q < part_end {
        let qs: usize = q
        while q < part_end && buf[q] != 44u8 { q = q + 1usize }
        let ql: usize = q - qs
        let dv: i32 = parse_signed_i32(buf, qs, ql, ok_flag)
        if ok_flag[0usize] == 0u8 || dv == 0i32 || dv < -31i32 || dv > 31i32 {
          return ERR_RRULE_BYMONTHDAY
        }
        if cnt >= MAX_BY_LIST { return ERR_CAPACITY }
        bmd[cnt] = dv
        cnt = cnt + 1usize
        if q < part_end {
          q = q + 1usize
          if q == part_end { return ERR_RRULE_BYMONTHDAY }
        }
      }
      r_i64[10usize] = cnt as i64
    } else if slice_eq_ci_str(buf, koff, klen, "BYDAY") {
      if (seen_mask & 128u32) != 0u32 { return ERR_RRULE_DUP_KEY }
      seen_mask = seen_mask | 128u32
      let mut cnt: usize = 0usize
      let mut q: usize = voff
      while q < part_end {
        let qs: usize = q
        while q < part_end && buf[q] != 44u8 { q = q + 1usize }
        let ql: usize = q - qs
        if ql < 2usize { return ERR_RRULE_BYDAY }
        let wd_off: usize = q - 2usize
        if wd_off + 2usize > buf.len() { return ERR_RRULE_BYDAY }
        let wd: i32 = parse_weekday_2(buf, wd_off)
        if wd < 0i32 { return ERR_RRULE_BYDAY }
        let mut ord: i32 = 0i32
        if ql > 2usize {
          ord = parse_signed_i32(buf, qs, ql - 2usize, ok_flag)
          if ok_flag[0usize] == 0u8 || ord == 0i32 || ord < -53i32 || ord > 53i32 {
            return ERR_RRULE_BYDAY
          }
          has_ord_byday = true
        }
        if cnt >= MAX_BY_LIST { return ERR_CAPACITY }
        bday_ord[cnt] = ord
        bday_wd[cnt] = wd as u8
        cnt = cnt + 1usize
        if q < part_end {
          q = q + 1usize
          if q == part_end { return ERR_RRULE_BYDAY }
        }
      }
      r_i64[11usize] = cnt as i64
    } else if slice_eq_ci_str(buf, koff, klen, "BYSETPOS") {
      if (seen_mask & 256u32) != 0u32 { return ERR_RRULE_DUP_KEY }
      seen_mask = seen_mask | 256u32
      let mut cnt: usize = 0usize
      let mut q: usize = voff
      while q < part_end {
        let qs: usize = q
        while q < part_end && buf[q] != 44u8 { q = q + 1usize }
        let ql: usize = q - qs
        let pv: i32 = parse_signed_i32(buf, qs, ql, ok_flag)
        if ok_flag[0usize] == 0u8 || pv == 0i32 || pv < -366i32 || pv > 366i32 {
          return ERR_RRULE_BYSETPOS
        }
        if cnt >= MAX_BY_LIST { return ERR_CAPACITY }
        bpos[cnt] = pv
        cnt = cnt + 1usize
        if q < part_end {
          q = q + 1usize
          if q == part_end { return ERR_RRULE_BYSETPOS }
        }
      }
      r_i64[12usize] = cnt as i64
    } else {
      return ERR_RRULE_SYNTAX
    }

    if p < end {
      p = p + 1usize
      if p == end { return ERR_RRULE_SYNTAX }
    }
  }

  if r_i64[0usize] == (FREQ_NONE as i64) { return ERR_RRULE_FREQ }
  if r_i64[2usize] != 0i64 && r_i64[4usize] != 0i64 { return ERR_RRULE_COUNT_UNTIL }
  if r_i64[4usize] != 0i64 && (r_i64[6usize] as u8) != dt_kind {
    return ERR_RRULE_UNTIL_TYPE
  }
  if has_ord_byday && (r_i64[0usize] == (FREQ_DAILY as i64) || r_i64[0usize] == (FREQ_WEEKLY as i64)) {
    return ERR_RRULE_BYDAY
  }
  OK
  }
}

// ============================================================================
// 7. RRULE Recurrence Expander (Exact RFC 5545 + Leap/Century Rules)
// ============================================================================

fn match_bymonthday(dom: i64, dim: i64, bmd: &[i32], bmd_len: usize) -> bool
  requires bmd_len <= bmd.len()
{
  let mut i: usize = 0usize
  while i < bmd_len {
    let v: i64 = bmd[i] as i64
    let target: i64 = if v > 0i64 { v } else { dim + 1i64 + v }
    if target == dom { return true }
    i = i + 1usize
  }
  false
}

fn match_byday_month(dom: i64, dim: i64, wd: i64, bday_ord: &[i32], bday_wd: &[u8], bday_len: usize) -> bool
  requires bday_len <= bday_ord.len() && bday_len <= bday_wd.len()
{
  let mut i: usize = 0usize
  while i < bday_len {
    if (bday_wd[i] as i64) == wd {
      let ord: i64 = bday_ord[i] as i64
      if ord == 0i64 { return true }
      if ord > 0i64 {
        if dom >= (ord - 1i64) * 7i64 + 1i64 && dom <= ord * 7i64 { return true }
      } else {
        let rem: i64 = dim - dom
        let neg: i64 = -ord
        if rem >= (neg - 1i64) * 7i64 && rem < neg * 7i64 { return true }
      }
    }
    i = i + 1usize
  }
  false
}

fn match_byday_year(k: i64, diy: i64, wd: i64, bday_ord: &[i32], bday_wd: &[u8], bday_len: usize) -> bool
  requires bday_len <= bday_ord.len() && bday_len <= bday_wd.len()
{
  let mut i: usize = 0usize
  while i < bday_len {
    if (bday_wd[i] as i64) == wd {
      let ord: i64 = bday_ord[i] as i64
      if ord == 0i64 { return true }
      if ord > 0i64 {
        if k >= (ord - 1i64) * 7i64 && k < ord * 7i64 { return true }
      } else {
        let rem: i64 = diy - 1i64 - k
        let neg: i64 = -ord
        if rem >= (neg - 1i64) * 7i64 && rem < neg * 7i64 { return true }
      }
    }
    i = i + 1usize
  }
  false
}

fn match_byday_wd_only(wd: i64, bday_wd: &[u8], bday_len: usize) -> bool
  requires bday_len <= bday_wd.len()
{
  let mut i: usize = 0usize
  while i < bday_len {
    if (bday_wd[i] as i64) == wd { return true }
    i = i + 1usize
  }
  false
}

// Appends candidate days for a single (y, m) into cand[nc..]
fn gen_month_cands(
  y: i64, m: i64, d0: i64,
  bmd: &[i32], bmd_len: usize,
  bday_ord: &[i32], bday_wd: &[u8], bday_len: usize,
  cand: &mut [i64], nc_in: usize
) -> usize
  requires bmd_len <= bmd.len() && bday_len <= bday_ord.len() && bday_len <= bday_wd.len() && cand.len() >= 366usize
{
  let dim: i64 = days_in_month(y, m)
  let m_start: i64 = days_from_civil(y, m, 1i64)
  let mut nc: usize = nc_in
  if bmd_len == 0usize && bday_len == 0usize {
    if d0 <= dim && nc < 366usize {
      cand[nc] = m_start + d0 - 1i64
      nc = nc + 1usize
    }
    return nc
  }
  let mut wd_mask: u64 = 0u64
  if bday_len > 0usize {
    let mut bi: usize = 0usize
    while bi < bday_len {
      wd_mask = wd_mask | (1u64 << (bday_wd[bi] as u64))
      bi = bi + 1usize
    }
  }
  let mut wd: i64 = weekday_from_days(m_start)
  let mut dom: i64 = 1i64
  while dom <= dim {
    let mut keep: bool = true
    if bday_len > 0usize {
      if ((wd_mask >> (wd as u64)) & 1u64) == 0u64 {
        keep = false
      } else if !match_byday_month(dom, dim, wd, bday_ord, bday_wd, bday_len) {
        keep = false
      }
    }
    if keep && bmd_len > 0usize {
      if !match_bymonthday(dom, dim, bmd, bmd_len) { keep = false }
    }
    if keep && nc < 366usize {
      cand[nc] = m_start + dom - 1i64
      nc = nc + 1usize
    }
    dom = dom + 1i64
    wd = if wd == 6i64 { 0i64 } else { wd + 1i64 }
  }
  nc
}

// Emits selected candidates (applying BYSETPOS if bpos_len > 0) into out_occ[occ_n..],
// respecting dtstart_ts, UNTIL, COUNT, and max_occ.
// Returns: 0 = continue, 1 = done (reached COUNT/UNTIL or unbounded limit), -1 = ERR_CAPACITY (finite rule overflow)
fn emit_period_cands(
  cand: &[i64], nc: usize,
  bpos: &[i32], bpos_len: usize,
  sel: &mut [u8],
  dtstart_ts: i64, tod: i64,
  has_count: bool, count_lim: i64,
  has_until: bool, until_ts: i64,
  max_occ: usize,
  out_occ: &mut [i64],
  state: &mut [i64] // [0]=occ_n, [1]=emitted_count
) -> i32
  requires nc <= cand.len() && nc <= sel.len() && bpos_len <= bpos.len() && max_occ <= out_occ.len() && state.len() >= 2usize
{
  if nc == 0usize { return 0i32 }
  if bpos_len > 0usize {
    let mut i: usize = 0usize
    while i < nc { sel[i] = 0u8; i = i + 1usize }
    let mut j: usize = 0usize
    while j < bpos_len {
      let pv: i64 = bpos[j] as i64
      let idx: i64 = if pv > 0i64 { pv - 1i64 } else { (nc as i64) + pv }
      if idx >= 0i64 && idx < (nc as i64) {
        sel[idx as usize] = 1u8
      }
      j = j + 1usize
    }
  }
  let is_finite: bool = has_count || has_until
  let mut i: usize = 0usize
  while i < nc {
    if bpos_len == 0usize || sel[i] != 0u8 {
      let ts: i64 = cand[i] * SECS_PER_DAY + tod
      if ts >= dtstart_ts {
        if has_until && ts > until_ts {
          return 1i32
        }
        let occ_n: usize = state[0usize] as usize
        if occ_n >= max_occ {
          return if is_finite { -1i32 } else { 1i32 }
        }
        out_occ[occ_n] = ts
        state[0usize] = (occ_n + 1usize) as i64
        state[1usize] = state[1usize] + 1i64
        if has_count && state[1usize] >= count_lim {
          return 1i32
        }
      }
    }
    i = i + 1usize
  }
  0i32
}

// Returns count (>= 0) or ERR_CAPACITY (< 0) if a finite RRULE overflows cap.
fn expand_rrule(
  dtstart_ts: i64,
  r_i64: &[i64],
  bmd: &[i32],
  bday_ord: &[i32],
  bday_wd: &[u8],
  bpos: &[i32],
  unbounded_limit: usize,
  explicit_limit: bool,
  out_occ: &mut [i64],
  cand: &mut [i64],
  sel: &mut [u8],
  ymd: &mut [i64]
) -> i32
  requires r_i64.len() >= 13usize && cand.len() >= 366usize && sel.len() >= 366usize && ymd.len() >= 4usize
{
  let freq: u8 = r_i64[0usize] as u8
  let interval: i64 = r_i64[1usize]
  let has_count: bool = r_i64[2usize] != 0i64
  let count_lim: i64 = r_i64[3usize]
  let has_until: bool = r_i64[4usize] != 0i64
  let until_ts: i64 = r_i64[5usize]
  let wkst: i64 = r_i64[7usize]
  let has_bymonth: bool = r_i64[8usize] != 0i64
  let bymonth_mask: i64 = r_i64[9usize]
  let bmd_len: usize = r_i64[10usize] as usize
  let bday_len: usize = r_i64[11usize] as usize
  let bpos_len: usize = r_i64[12usize] as usize
  if bmd_len > bmd.len() || bday_len > bday_ord.len() || bday_len > bday_wd.len() || bpos_len > bpos.len() {
    return ERR_CAPACITY
  }

  let is_finite: bool = has_count || has_until
  let max_occ: usize = if is_finite {
    if explicit_limit && unbounded_limit < MAX_OCC { unbounded_limit } else { MAX_OCC }
  } else {
    if unbounded_limit < MAX_OCC { unbounded_limit } else { MAX_OCC }
  }
  if max_occ > out_occ.len() { return ERR_CAPACITY }

  let dtstart_day: i64 = floor_div_day(dtstart_ts)
  let tod: i64 = dtstart_ts - dtstart_day * SECS_PER_DAY
  civil_from_days(dtstart_day, ymd)
  let y0: i64 = ymd[0usize]
  let m0: i64 = ymd[1usize]
  let d0: i64 = ymd[2usize]

  region er {
  let mut state = alloc<i64>(2usize) in er
  state[0usize] = 0i64
  state[1usize] = 0i64
  let mut empty_streak: i64 = 0i64

  if freq == FREQ_DAILY {
    let mut cur_day: i64 = dtstart_day
    while true {
      if has_until && (cur_day * SECS_PER_DAY + tod) > until_ts { break }
      civil_from_days(cur_day, ymd)
      let y: i64 = ymd[0usize]
      let m: i64 = ymd[1usize]
      let dom: i64 = ymd[2usize]
      if y > 9999i64 { break }
      let mut ok: bool = true
      if has_bymonth && ((bymonth_mask >> (m as u64)) & 1i64) == 0i64 { ok = false }
      if ok && bmd_len > 0usize {
        if !match_bymonthday(dom, days_in_month(y, m), bmd, bmd_len) { ok = false }
      }
      if ok && bday_len > 0usize {
        if !match_byday_wd_only(weekday_from_days(cur_day), bday_wd, bday_len) { ok = false }
      }
      if ok {
        cand[0usize] = cur_day
        let prev_n: i64 = state[0usize]
        if state.len() < 2usize { return ERR_CAPACITY }
        let done: i32 = emit_period_cands(cand, 1usize, bpos, bpos_len, sel, dtstart_ts, tod, has_count, count_lim, has_until, until_ts, max_occ, out_occ, &mut state)
        if done < 0i32 { return ERR_CAPACITY }
        if state[0usize] > prev_n { empty_streak = 0i64 } else { empty_streak = empty_streak + 1i64 }
        if done != 0i32 { break }
      } else {
        empty_streak = empty_streak + 1i64
      }
      if empty_streak > 40000i64 { break }
      cur_day = cur_day + interval
    }
    return state[0usize] as i32
  }

  if freq == FREQ_WEEKLY {
    let wd0: i64 = weekday_from_days(dtstart_day)
    let off0: i64 = (wd0 - wkst + 7i64) % 7i64
    let mut w_start: i64 = dtstart_day - off0
    let step_days: i64 = interval * 7i64
    while true {
      if has_until && (w_start * SECS_PER_DAY + tod) > until_ts { break }
      civil_from_days(w_start, ymd)
      if ymd[0usize] > 9999i64 { break }
      let mut nc: usize = 0usize
      if bday_len > 0usize {
        let mut o: i64 = 0i64
        while o < 7i64 {
          let d: i64 = w_start + o
          let wd: i64 = weekday_from_days(d)
          if match_byday_wd_only(wd, bday_wd, bday_len) {
            let mut ok: bool = true
            if has_bymonth || bmd_len > 0usize {
              civil_from_days(d, ymd)
              if has_bymonth && ((bymonth_mask >> (ymd[1usize] as u64)) & 1i64) == 0i64 { ok = false }
              if ok && bmd_len > 0usize {
                if !match_bymonthday(ymd[2usize], days_in_month(ymd[0usize], ymd[1usize]), bmd, bmd_len) { ok = false }
              }
            }
            if ok {
              cand[nc] = d
              nc = nc + 1usize
            }
          }
          o = o + 1i64
        }
      } else {
        let d: i64 = w_start + off0
        let mut ok: bool = true
        if has_bymonth || bmd_len > 0usize {
          civil_from_days(d, ymd)
          if has_bymonth && ((bymonth_mask >> (ymd[1usize] as u64)) & 1i64) == 0i64 { ok = false }
          if ok && bmd_len > 0usize {
            if !match_bymonthday(ymd[2usize], days_in_month(ymd[0usize], ymd[1usize]), bmd, bmd_len) { ok = false }
          }
        }
        if ok {
          cand[0usize] = d
          nc = 1usize
        }
      }
      let prev_n: i64 = state[0usize]
      if nc > cand.len() || nc > sel.len() || state.len() < 2usize { return ERR_CAPACITY }
      let done: i32 = emit_period_cands(cand, nc, bpos, bpos_len, sel, dtstart_ts, tod, has_count, count_lim, has_until, until_ts, max_occ, out_occ, &mut state)
      if done < 0i32 { return ERR_CAPACITY }
      if state[0usize] > prev_n { empty_streak = 0i64 } else { empty_streak = empty_streak + 1i64 }
      if done != 0i32 || empty_streak > 6000i64 { break }
      w_start = w_start + step_days
    }
    return state[0usize] as i32
  }

  if freq == FREQ_MONTHLY {
    let mut total_m: i64 = y0 * 12i64 + (m0 - 1i64)
    while true {
      let y: i64 = total_m / 12i64
      let m: i64 = (total_m % 12i64) + 1i64
      if y > 9999i64 { break }
      let m_first: i64 = days_from_civil(y, m, 1i64)
      if has_until && (m_first * SECS_PER_DAY + tod) > until_ts { break }
      let mut nc: usize = 0usize
      if !has_bymonth || ((bymonth_mask >> (m as u64)) & 1i64) != 0i64 {
        nc = gen_month_cands(y, m, d0, bmd, bmd_len, bday_ord, bday_wd, bday_len, cand, 0usize)
      }
      let prev_n: i64 = state[0usize]
      if nc > cand.len() || nc > sel.len() || state.len() < 2usize { return ERR_CAPACITY }
      let done: i32 = emit_period_cands(cand, nc, bpos, bpos_len, sel, dtstart_ts, tod, has_count, count_lim, has_until, until_ts, max_occ, out_occ, &mut state)
      if done < 0i32 { return ERR_CAPACITY }
      if state[0usize] > prev_n { empty_streak = 0i64 } else { empty_streak = empty_streak + 1i64 }
      if done != 0i32 || empty_streak > 1500i64 { break }
      total_m = total_m + interval
    }
    return state[0usize] as i32
  }

  // FREQ_YEARLY
  let mut yr_wd_mask: u64 = 0u64
  if bday_len > 0usize && !has_bymonth && bmd_len == 0usize && bday_len <= bday_wd.len() {
    let mut bi: usize = 0usize
    while bi < bday_len {
      yr_wd_mask = yr_wd_mask | (1u64 << (bday_wd[bi] as u64))
      bi = bi + 1usize
    }
  }
  let mut y: i64 = y0
  while y <= 9999i64 {
    let y_first: i64 = days_from_civil(y, 1i64, 1i64)
    if has_until && (y_first * SECS_PER_DAY + tod) > until_ts { break }
    let mut nc: usize = 0usize
    if bday_len > 0usize && !has_bymonth && bmd_len == 0usize {
      let diy: i64 = if is_leap_year(y) { 366i64 } else { 365i64 }
      let mut wd: i64 = weekday_from_days(y_first)
      let mut k: i64 = 0i64
      while k < diy {
        if ((yr_wd_mask >> (wd as u64)) & 1u64) != 0u64 {
          if match_byday_year(k, diy, wd, bday_ord, bday_wd, bday_len) && nc < 366usize {
            cand[nc] = y_first + k
            nc = nc + 1usize
          }
        }
        k = k + 1i64
        wd = if wd == 6i64 { 0i64 } else { wd + 1i64 }
      }
    } else if has_bymonth {
      let mut m: i64 = 1i64
      while m <= 12i64 {
        if ((bymonth_mask >> (m as u64)) & 1i64) != 0i64 {
          nc = gen_month_cands(y, m, d0, bmd, bmd_len, bday_ord, bday_wd, bday_len, cand, nc)
        }
        m = m + 1i64
      }
    } else {
      nc = gen_month_cands(y, m0, d0, bmd, bmd_len, bday_ord, bday_wd, bday_len, cand, 0usize)
    }
    let prev_n: i64 = state[0usize]
    if nc > cand.len() || nc > sel.len() || state.len() < 2usize { return ERR_CAPACITY }
    let done: i32 = emit_period_cands(cand, nc, bpos, bpos_len, sel, dtstart_ts, tod, has_count, count_lim, has_until, until_ts, max_occ, out_occ, &mut state)
    if done < 0i32 { return ERR_CAPACITY }
    if state[0usize] > prev_n { empty_streak = 0i64 } else { empty_streak = empty_streak + 1i64 }
    if done != 0i32 || empty_streak > 400i64 { break }
    y = y + interval
  }
  state[0usize] as i32
  }
}

// ============================================================================
// 8. Sorting, Dedup & EXDATE/RDATE Merging
// ============================================================================

fn sort_i64(arr: &mut [i64], n: usize) -> ()
  requires n <= arr.len()
{
  // Shell sort (in-place, O(n log^2 n), zero recursion, fast for n <= 4096)
  let mut gap: usize = n / 2usize
  while gap > 0usize {
    let mut i: usize = gap
    while i < n {
      let key: i64 = arr[i]
      let mut j: usize = i
      while j >= gap {
        let jg: usize = j - gap
        if arr[jg] <= key { break }
        arr[j] = arr[jg]
        j = jg
      }
      arr[j] = key
      i = i + 1usize
    }
    gap = gap / 2usize
  }
}

fn dedup_sorted_i64(arr: &mut [i64], n: usize) -> usize
  requires n <= arr.len()
{
  if n <= 1usize { return n }
  let mut w: usize = 1usize
  let mut r: usize = 1usize
  while r < n {
    if arr[r] != arr[w - 1usize] {
      arr[w] = arr[r]
      w = w + 1usize
    }
    r = r + 1usize
  }
  w
}

fn subtract_exdates(arr: &mut [i64], n: usize, ex: &[i64], ex_n: usize) -> usize
  requires n <= arr.len() && ex_n <= ex.len()
{
  if ex_n == 0usize || n == 0usize { return n }
  let mut w: usize = 0usize
  let mut r: usize = 0usize
  while r < n {
    let v: i64 = arr[r]
    let mut excluded: bool = false
    let mut j: usize = 0usize
    while j < ex_n {
      if ex[j] == v { excluded = true; break }
      j = j + 1usize
    }
    if !excluded {
      arr[w] = v
      w = w + 1usize
    }
    r = r + 1usize
  }
  w
}

// ============================================================================
// 9. RFC 5545 Parser & Serializer
// ============================================================================

fn comp_kind_from_slice(buf: &[u8], off: usize, len: usize) -> u8
  requires off + len <= buf.len()
{
  if slice_eq_ci_str(buf, off, len, "VCALENDAR") { return COMP_VCALENDAR }
  if slice_eq_ci_str(buf, off, len, "VEVENT") { return COMP_VEVENT }
  if slice_eq_ci_str(buf, off, len, "VTODO") { return COMP_VTODO }
  if slice_eq_ci_str(buf, off, len, "VALARM") { return COMP_VALARM }
  0u8
}

fn comp_kind_name(k: u8) -> str {
  if k == COMP_VCALENDAR { return "VCALENDAR" }
  if k == COMP_VEVENT { return "VEVENT" }
  if k == COMP_VTODO { return "VTODO" }
  if k == COMP_VALARM { return "VALARM" }
  "UNKNOWN"
}

// Parses comma-separated date/datetime list into dst[cnt..]
fn parse_date_list(
  buf: &[u8], off: usize, len: usize,
  dst: &mut [i64], cnt_in: usize, cap: usize
) -> i32
  requires off + len <= buf.len() && cap <= dst.len()
{
  if len == 0usize { return ERR_INVALID_DATE }
  let end: usize = off + len
  let mut cnt: usize = cnt_in
  let mut p: usize = off
  let mut tmp_ts: [i64; 1] = [0i64]
  let mut tmp_k: [u8; 1] = [0u8]
  while p < end {
    let s: usize = p
    while p < end && buf[p] != 44u8 { p = p + 1usize }
    let sl: usize = p - s
    let rc: i32 = parse_datetime(buf, s, sl, &mut tmp_ts, &mut tmp_k)
    if rc != OK { return rc }
    if cnt >= cap { return ERR_CAPACITY }
    dst[cnt] = tmp_ts[0usize]
    cnt = cnt + 1usize
    if p < end {
      p = p + 1usize
      if p == end { return ERR_INVALID_DATE }
    }
  }
  cnt as i32
}

// Parses an unfolded .ics document into flat component/property/param tables.
// Also validates every component, property, date/time, duration, and RRULE fail-closed!
// meta_out: [0]=n_comps, [1]=n_events, [2]=n_todos, [3]=n_alarms, [4]=n_props, [5]=n_params, [6]=parse_digest
fn parse_ics(
  raw: &[u8], raw_len: usize,
  unfold_buf: &mut [u8],
  sbuf: &mut [u8],
  c_kind: &mut [u8], c_parent: &mut [i32],
  c_pstart: &mut [usize], c_plen: &mut [usize],
  p_comp: &mut [usize], p_noff: &mut [usize], p_nlen: &mut [usize],
  p_voff: &mut [usize], p_vlen: &mut [usize],
  p_par_s: &mut [usize], p_par_n: &mut [usize], p_is_text: &mut [u8],
  par_koff: &mut [usize], par_klen: &mut [usize],
  par_voff: &mut [usize], par_vlen: &mut [usize],
  r_i64: &mut [i64], bmd: &mut [i32], bday_ord: &mut [i32], bday_wd: &mut [u8], bpos: &mut [i32],
  stack: &mut [usize], tmp_list: &mut [i64],
  meta_out: &mut [u64]
) -> i32
  requires raw_len <= raw.len()
    && unfold_buf.len() >= MAX_UNFOLD_BUF
    && sbuf.len() >= MAX_STR_BUF
    && c_kind.len() >= MAX_COMPS && c_parent.len() >= MAX_COMPS
    && c_pstart.len() >= MAX_COMPS && c_plen.len() >= MAX_COMPS
    && p_comp.len() >= MAX_PROPS && p_noff.len() >= MAX_PROPS && p_nlen.len() >= MAX_PROPS
    && p_voff.len() >= MAX_PROPS && p_vlen.len() >= MAX_PROPS
    && p_par_s.len() >= MAX_PROPS && p_par_n.len() >= MAX_PROPS && p_is_text.len() >= MAX_PROPS
    && par_koff.len() >= MAX_PARAMS && par_klen.len() >= MAX_PARAMS
    && par_voff.len() >= MAX_PARAMS && par_vlen.len() >= MAX_PARAMS
    && r_i64.len() >= 13usize && bmd.len() >= MAX_BY_LIST
    && bday_ord.len() >= MAX_BY_LIST && bday_wd.len() >= MAX_BY_LIST && bpos.len() >= MAX_BY_LIST
    && stack.len() >= 16usize && tmp_list.len() >= MAX_DATES && meta_out.len() >= 7usize
{
  if raw_len > raw.len() || MAX_UNFOLD_BUF > unfold_buf.len() { return ERR_CAPACITY }
  let ulen_i: i32 = unfold_ics(raw, raw_len, unfold_buf, MAX_UNFOLD_BUF)
  if ulen_i < 0i32 { return ulen_i }
  let ulen: usize = ulen_i as usize
  if ulen > unfold_buf.len() { return ERR_CAPACITY }

  let mut n_comps: usize = 0usize
  let mut n_events: usize = 0usize
  let mut n_todos: usize = 0usize
  let mut n_alarms: usize = 0usize
  let mut n_props: usize = 0usize
  let mut n_params: usize = 0usize
  let mut s_pos: usize = 0usize

  let mut depth: usize = 0usize
  let mut saw_vcal: bool = false
  let mut digest: u64 = FNV_OFFSET

  let mut pos: usize = 0usize
  while pos < ulen {
    let line_start: usize = pos
    while pos < ulen && unfold_buf[pos] != 10u8 {
      pos = pos + 1usize
    }
    let line_end: usize = pos
    let line_len: usize = line_end - line_start
    if pos < ulen && unfold_buf[pos] == 10u8 {
      pos = pos + 1usize
    }
    if line_len == 0usize { continue }

    // Find unquoted ':' separating name/params from value
    let mut colon_pos: usize = line_start
    let mut in_q: bool = false
    let mut found_colon: bool = false
    while colon_pos < line_end {
      let ch: u8 = unfold_buf[colon_pos]
      if ch == 34u8 { // '"'
        in_q = !in_q
      } else if ch == 58u8 && !in_q { // ':'
        found_colon = true
        break
      }
      colon_pos = colon_pos + 1usize
    }
    if in_q { return ERR_UNCLOSED_QUOTE }
    if !found_colon || colon_pos == line_start { return ERR_SYNTAX }

    // Extract property name up to first ';' (before colon)
    let mut name_end_pos: usize = line_start
    while name_end_pos < colon_pos && unfold_buf[name_end_pos] != 59u8 {
      name_end_pos = name_end_pos + 1usize
    }
    if name_end_pos == line_start { return ERR_SYNTAX }
    let name_end: usize = name_end_pos - line_start

    let val_off: usize = colon_pos + 1usize
    let val_len: usize = line_end - val_off
    if line_start + name_end > unfold_buf.len() || val_off + val_len > unfold_buf.len() {
      return ERR_SYNTAX
    }

    // Handle BEGIN / END structural lines
    if slice_eq_ci_str(unfold_buf, line_start, name_end, "BEGIN") {
      if name_end_pos != colon_pos { return ERR_SYNTAX } // params not allowed on BEGIN
      let ck: u8 = comp_kind_from_slice(unfold_buf, val_off, val_len)
      if ck == 0u8 { return ERR_SYNTAX }
      if ck == COMP_VCALENDAR {
        if depth != 0usize { return ERR_NESTING }
        saw_vcal = true
      } else if ck == COMP_VEVENT || ck == COMP_VTODO {
        let s0: usize = stack[0usize]
        if depth != 1usize || s0 >= c_kind.len() || c_kind[s0] != COMP_VCALENDAR { return ERR_NESTING }
      } else if ck == COMP_VALARM {
        let s1: usize = stack[1usize]
        if depth != 2usize || s1 >= c_kind.len() || (c_kind[s1] != COMP_VEVENT && c_kind[s1] != COMP_VTODO) {
          return ERR_NESTING
        }
      }
      if n_comps >= MAX_COMPS || depth >= 16usize { return ERR_CAPACITY }
      let cid: usize = n_comps
      if cid >= c_kind.len() || cid >= c_parent.len() || cid >= c_pstart.len() || cid >= c_plen.len() { return ERR_CAPACITY }
      n_comps = n_comps + 1usize
      c_kind[cid] = ck
      if depth == 0usize {
        c_parent[cid] = -1i32
      } else {
        let dm1: usize = depth - 1usize
        if dm1 >= stack.len() { return ERR_CAPACITY }
        c_parent[cid] = stack[dm1] as i32
      }
      c_pstart[cid] = n_props
      c_plen[cid] = 0usize
      stack[depth] = cid
      depth = depth + 1usize
      if ck == COMP_VEVENT { n_events = n_events + 1usize }
      else if ck == COMP_VTODO { n_todos = n_todos + 1usize }
      else if ck == COMP_VALARM { n_alarms = n_alarms + 1usize }
      digest = fnv_byte(digest, 66u8) // 'B'
      digest = fnv_byte(digest, ck)
      continue
    }

    if slice_eq_ci_str(unfold_buf, line_start, name_end, "END") {
      if name_end_pos != colon_pos { return ERR_SYNTAX }
      if depth == 0usize { return ERR_MISMATCHED_END }
      let ck: u8 = comp_kind_from_slice(unfold_buf, val_off, val_len)
      let dm1: usize = depth - 1usize
      if dm1 >= stack.len() { return ERR_CAPACITY }
      let top_cid: usize = stack[dm1]
      if ck == 0u8 || top_cid >= c_kind.len() || ck != c_kind[top_cid] { return ERR_MISMATCHED_END }
      depth = dm1
      digest = fnv_byte(digest, 69u8) // 'E'
      digest = fnv_byte(digest, ck)
      continue
    }

    if depth == 0usize { return ERR_NO_VCALENDAR }
    if n_props >= MAX_PROPS { return ERR_CAPACITY }
    let dcur: usize = depth - 1usize
    if dcur >= stack.len() { return ERR_CAPACITY }

    let cur_cid: usize = stack[dcur]
    let pid: usize = n_props
    if pid >= p_comp.len() || pid >= p_noff.len() || pid >= p_nlen.len()
       || pid >= p_voff.len() || pid >= p_vlen.len() || pid >= p_par_s.len()
       || pid >= p_par_n.len() || pid >= p_is_text.len() {
      return ERR_CAPACITY
    }
    n_props = n_props + 1usize
    p_comp[pid] = cur_cid

    // Copy uppercased property name into sbuf
    if s_pos + name_end > MAX_STR_BUF { return ERR_CAPACITY }
    p_noff[pid] = s_pos
    p_nlen[pid] = name_end
    for k in 0usize..name_end {
      let ui: usize = line_start + k
      let si: usize = s_pos + k
      if ui >= MAX_UNFOLD_BUF || si >= MAX_STR_BUF { return ERR_CAPACITY }
      let ub: u8 = ascii_upper(unfold_buf[ui])
      sbuf[si] = ub
      digest = fnv_byte(digest, ub)
    }
    s_pos = s_pos + name_end
    digest = fnv_byte(digest, 59u8)

    // Parse parameters (;KEY=VAL)
    let par_start: usize = n_params
    let mut pp_pos: usize = name_end_pos
    while pp_pos < colon_pos {
      if unfold_buf[pp_pos] != 59u8 { return ERR_SYNTAX }
      pp_pos = pp_pos + 1usize
      let pk_start_pos: usize = pp_pos
      while pp_pos < colon_pos && unfold_buf[pp_pos] != 61u8 && unfold_buf[pp_pos] != 59u8 {
        pp_pos = pp_pos + 1usize
      }
      if pp_pos >= colon_pos || unfold_buf[pp_pos] != 61u8 || pp_pos == pk_start_pos {
        return ERR_SYNTAX
      }
      let pk_len: usize = pp_pos - pk_start_pos
      pp_pos = pp_pos + 1usize // skip '='

      // Parameter value (may contain quoted segments)
      if n_params >= MAX_PARAMS { return ERR_CAPACITY }
      if s_pos + pk_len > MAX_STR_BUF { return ERR_CAPACITY }
      par_koff[n_params] = s_pos
      par_klen[n_params] = pk_len
      for k in 0usize..pk_len {
        let ui: usize = pk_start_pos + k
        let si: usize = s_pos + k
        if ui >= MAX_UNFOLD_BUF || si >= MAX_STR_BUF { return ERR_CAPACITY }
        let ub: u8 = ascii_upper(unfold_buf[ui])
        sbuf[si] = ub
        digest = fnv_byte(digest, ub)
      }
      s_pos = s_pos + pk_len
      digest = fnv_byte(digest, 61u8)

      let pv_spos: usize = s_pos
      let mut pv_len: usize = 0usize
      let mut q_state: bool = false
      while pp_pos < colon_pos {
        let ch: u8 = unfold_buf[pp_pos]
        if ch == 34u8 {
          q_state = !q_state
          pp_pos = pp_pos + 1usize
          continue
        }
        if ch == 59u8 && !q_state {
          break
        }
        if s_pos >= MAX_STR_BUF { return ERR_CAPACITY }
        sbuf[s_pos] = ch
        s_pos = s_pos + 1usize
        pv_len = pv_len + 1usize
        digest = fnv_byte(digest, ch)
        pp_pos = pp_pos + 1usize
      }
      if q_state { return ERR_UNCLOSED_QUOTE }
      par_voff[n_params] = pv_spos
      par_vlen[n_params] = pv_len
      n_params = n_params + 1usize
      digest = fnv_byte(digest, 59u8)
    }
    p_par_s[pid] = par_start
    p_par_n[pid] = n_params - par_start

    // Store property value (unescape TEXT properties strictly)
    let pn_off: usize = p_noff[pid]
    let pn_len: usize = p_nlen[pid]
    if pn_off + pn_len > sbuf.len() { return ERR_CAPACITY }
    let is_txt: bool = is_text_prop(sbuf, pn_off, pn_len)
    p_is_text[pid] = if is_txt { 1u8 } else { 0u8 }
    p_voff[pid] = s_pos
    if is_txt {
      let mut u_out: [usize; 1] = [0usize]
      let urc: i32 = unescape_text(unfold_buf, val_off, val_len, sbuf, s_pos, MAX_STR_BUF, &mut u_out)
      if urc != OK { return urc }
      let ul: usize = u_out[0usize]
      if s_pos + ul > sbuf.len() { return ERR_CAPACITY }
      p_vlen[pid] = ul
      digest = fnv_slice(digest, sbuf, s_pos, ul)
      s_pos = s_pos + ul
    } else {
      if s_pos + val_len > MAX_STR_BUF { return ERR_CAPACITY }
      let _cp: usize = copy_bytes(sbuf, s_pos, unfold_buf, val_off, val_len)
      p_vlen[pid] = val_len
      digest = fnv_slice(digest, sbuf, s_pos, val_len)
      s_pos = s_pos + val_len
    }
    digest = fnv_byte(digest, 10u8)
  }

  if depth != 0usize { return ERR_UNCLOSED_COMPONENT }
  if !saw_vcal { return ERR_NO_VCALENDAR }

  // Per-component semantic validation (DTSTART, DTEND, DURATION, EXDATE, RDATE, RRULE)
  let mut tmp_ts: [i64; 1] = [0i64]
  let mut tmp_k: [u8; 1] = [0u8]
  let mut tmp_dur: [i64; 1] = [0i64]

  let mut cid: usize = 0usize
  while cid < n_comps {
    let ck: u8 = c_kind[cid]
    if ck == COMP_VEVENT || ck == COMP_VTODO {
      let mut has_dtstart: bool = false
      let mut dtstart_ts: i64 = 0i64
      let mut dtstart_k: u8 = DT_NONE
      let mut has_dtend: bool = false
      let mut dtend_ts: i64 = 0i64
      let mut has_dur: bool = false
      let mut rrule_pid: i32 = -1i32

      let mut pid: usize = 0usize
      while pid < n_props {
        if p_comp[pid] == cid {
          let noff: usize = p_noff[pid]
          let nlen: usize = p_nlen[pid]
          let voff: usize = p_voff[pid]
          let vlen: usize = p_vlen[pid]
          if noff + nlen > sbuf.len() || voff + vlen > sbuf.len() { return ERR_CAPACITY }
          if slice_eq_ci_str(sbuf, noff, nlen, "DTSTART") {
            let rc: i32 = parse_datetime(sbuf, voff, vlen, &mut tmp_ts, &mut tmp_k)
            if rc != OK { return rc }
            has_dtstart = true
            dtstart_ts = tmp_ts[0usize]
            dtstart_k = tmp_k[0usize]
          } else if slice_eq_ci_str(sbuf, noff, nlen, "DTEND") || slice_eq_ci_str(sbuf, noff, nlen, "DUE") {
            let rc: i32 = parse_datetime(sbuf, voff, vlen, &mut tmp_ts, &mut tmp_k)
            if rc != OK { return rc }
            has_dtend = true
            dtend_ts = tmp_ts[0usize]
          } else if slice_eq_ci_str(sbuf, noff, nlen, "DURATION") {
            let rc: i32 = parse_duration(sbuf, voff, vlen, &mut tmp_dur)
            if rc != OK { return rc }
            if tmp_dur[0usize] < 0i64 { return ERR_INVALID_DURATION }
            has_dur = true
          } else if slice_eq_ci_str(sbuf, noff, nlen, "EXDATE") || slice_eq_ci_str(sbuf, noff, nlen, "RDATE") {
            let rc: i32 = parse_date_list(sbuf, voff, vlen, tmp_list, 0usize, MAX_DATES)
            if rc < 0i32 { return rc }
          } else if slice_eq_ci_str(sbuf, noff, nlen, "RRULE") {
            rrule_pid = pid as i32
          }
        }
        pid = pid + 1usize
      }

      if has_dtend && has_dur { return ERR_DTEND_AND_DURATION }
      if has_dtstart && has_dtend && dtend_ts < dtstart_ts { return ERR_DTEND_BEFORE_DTSTART }
      if rrule_pid >= 0i32 {
        if !has_dtstart { return ERR_RRULE_NO_DTSTART }
        let rp: usize = rrule_pid as usize
        if rp >= MAX_PROPS { return ERR_CAPACITY }
        let r_voff: usize = p_voff[rp]
        let r_vlen: usize = p_vlen[rp]
        if r_voff + r_vlen > sbuf.len() { return ERR_CAPACITY }
        let rc: i32 = parse_rrule(sbuf, r_voff, r_vlen, dtstart_k, r_i64, bmd, bday_ord, bday_wd, bpos)
        if rc != OK { return rc }
      }
    } else if ck == COMP_VALARM {
      let mut pid: usize = 0usize
      while pid < n_props {
        if p_comp[pid] == cid {
          let noff: usize = p_noff[pid]
          let nlen: usize = p_nlen[pid]
          if noff + nlen > sbuf.len() { return ERR_CAPACITY }
          if slice_eq_ci_str(sbuf, noff, nlen, "TRIGGER") ||
             slice_eq_ci_str(sbuf, noff, nlen, "DURATION") {
            let rc: i32 = parse_duration(sbuf, p_voff[pid], p_vlen[pid], &mut tmp_dur)
            if rc != OK { return rc }
          }
        }
        pid = pid + 1usize
      }
    }
    cid = cid + 1usize
  }
  // Note: ensure n_comps/n_props bounded for callers
  if n_comps > MAX_COMPS || n_props > MAX_PROPS { return ERR_CAPACITY }

  meta_out[0usize] = n_comps as u64
  meta_out[1usize] = n_events as u64
  meta_out[2usize] = n_todos as u64
  meta_out[3usize] = n_alarms as u64
  meta_out[4usize] = n_props as u64
  meta_out[5usize] = n_params as u64
  meta_out[6usize] = digest
  OK
}

// Helper to append a folded RFC 5545 line (75-octet max per physical line, CRLF)
fn append_folded_line(
  line: &[u8], llen: usize,
  dst: &mut [u8], pos_in: usize, cap: usize
) -> i32 {
  if llen > line.len() || cap > dst.len() { return ERR_CAPACITY }
  let mut pos: usize = pos_in
  let mut col: usize = 0usize
  let mut i: usize = 0usize
  while i < llen {
    if col >= 75usize {
      if pos + 3usize > cap { return ERR_CAPACITY }
      dst[pos] = 13u8
      let p1: usize = pos + 1usize
      let p2: usize = pos + 2usize
      if p1 >= dst.len() || p2 >= dst.len() { return ERR_CAPACITY }
      dst[p1] = 10u8
      dst[p2] = 32u8
      pos = pos + 3usize
      col = 1usize
    }
    if pos >= cap { return ERR_CAPACITY }
    dst[pos] = line[i]
    pos = pos + 1usize
    col = col + 1usize
    i = i + 1usize
  }
  if pos + 2usize > cap { return ERR_CAPACITY }
  let pe: usize = pos + 1usize
  if pe >= dst.len() { return ERR_CAPACITY }
  dst[pos] = 13u8
  dst[pe] = 10u8
  (pos + 2usize) as i32
}

fn serialize_comp(
  cid: usize, n_comps: usize, n_props: usize,
  sbuf: &[u8],
  c_kind: &[u8], c_parent: &[i32],
  p_comp: &[usize], p_noff: &[usize], p_nlen: &[usize],
  p_voff: &[usize], p_vlen: &[usize],
  p_par_s: &[usize], p_par_n: &[usize], p_is_text: &[u8],
  par_koff: &[usize], par_klen: &[usize],
  par_voff: &[usize], par_vlen: &[usize],
  line_buf: &mut [u8],
  dst: &mut [u8], pos_in: usize, cap: usize
) -> i32
  requires cid < n_comps && n_comps <= c_kind.len() && n_comps <= c_parent.len()
    && n_props <= p_comp.len() && n_props <= p_noff.len() && n_props <= p_nlen.len()
    && n_props <= p_voff.len() && n_props <= p_vlen.len()
    && n_props <= p_par_s.len() && n_props <= p_par_n.len() && n_props <= p_is_text.len()
    && par_koff.len() >= MAX_PARAMS && par_klen.len() >= MAX_PARAMS
    && par_voff.len() >= MAX_PARAMS && par_vlen.len() >= MAX_PARAMS
    && sbuf.len() >= MAX_STR_BUF && line_buf.len() >= 4096usize && cap <= dst.len()
{
  let mut pos: usize = pos_in
  // BEGIN:<COMP>
  let b_str: str = "BEGIN:"
  if b_str.len() > line_buf.len() { return ERR_CAPACITY }
  let mut lp: usize = copy_str(line_buf, 0usize, b_str)
  let cn0: str = comp_kind_name(c_kind[cid])
  if lp + cn0.len() > line_buf.len() { return ERR_CAPACITY }
  lp = lp + copy_str(line_buf, lp, cn0)
  let r0: i32 = append_folded_line(line_buf, lp, dst, pos, cap)
  if r0 < 0i32 { return r0 }
  pos = r0 as usize

  // Direct properties
  let mut pid: usize = 0usize
  while pid < n_props {
    if p_comp[pid] == cid {
      lp = 0usize
      let nlen: usize = p_nlen[pid]
      let noff: usize = p_noff[pid]
      if lp + nlen > 4096usize || noff + nlen > sbuf.len() { return ERR_CAPACITY }
      lp = lp + copy_bytes(line_buf, lp, sbuf, noff, nlen)

      let ps: usize = p_par_s[pid]
      let pn: usize = p_par_n[pid]
      let mut j: usize = 0usize
      while j < pn {
        let pj: usize = ps + j
        if pj >= MAX_PARAMS { return ERR_CAPACITY }
        let kl: usize = par_klen[pj]
        let ko: usize = par_koff[pj]
        let vl: usize = par_vlen[pj]
        let vo: usize = par_voff[pj]
        if ko + kl > sbuf.len() || vo + vl > sbuf.len() { return ERR_CAPACITY }
        let mut need_q: bool = false
        for q in 0usize..vl {
          let si: usize = vo + q
          if si >= MAX_STR_BUF { return ERR_CAPACITY }
          let ch: u8 = sbuf[si]
          if ch == 58u8 || ch == 59u8 || ch == 44u8 { need_q = true }
        }
        if lp + kl + vl + 4usize > line_buf.len() { return ERR_CAPACITY }
        line_buf[lp] = 59u8; lp = lp + 1usize
        if lp + kl > line_buf.len() { return ERR_CAPACITY }
        lp = lp + copy_bytes(line_buf, lp, sbuf, ko, kl)
        if lp >= line_buf.len() { return ERR_CAPACITY }
        line_buf[lp] = 61u8; lp = lp + 1usize
        if need_q {
          if lp >= line_buf.len() { return ERR_CAPACITY }
          line_buf[lp] = 34u8; lp = lp + 1usize
        }
        if lp + vl > line_buf.len() { return ERR_CAPACITY }
        lp = lp + copy_bytes(line_buf, lp, sbuf, vo, vl)
        if need_q {
          if lp >= line_buf.len() { return ERR_CAPACITY }
          line_buf[lp] = 34u8; lp = lp + 1usize
        }
        j = j + 1usize
      }
      if lp + 1usize > line_buf.len() { return ERR_CAPACITY }
      line_buf[lp] = 58u8; lp = lp + 1usize

      let voff: usize = p_voff[pid]
      let vlen: usize = p_vlen[pid]
      if voff + vlen > sbuf.len() { return ERR_CAPACITY }
      if p_is_text[pid] != 0u8 {
        for q in 0usize..vlen {
          let si: usize = voff + q
          if si >= MAX_STR_BUF { return ERR_CAPACITY }
          let ch: u8 = sbuf[si]
          if lp + 2usize > line_buf.len() { return ERR_CAPACITY }
          let lp1: usize = lp + 1usize
          if lp1 >= line_buf.len() { return ERR_CAPACITY }
          if ch == 10u8 {
            line_buf[lp] = 92u8; line_buf[lp1] = 110u8; lp = lp + 2usize
          } else if ch == 92u8 || ch == 59u8 || ch == 44u8 {
            line_buf[lp] = 92u8; line_buf[lp1] = ch; lp = lp + 2usize
          } else {
            line_buf[lp] = ch; lp = lp + 1usize
          }
        }
      } else {
        if lp + vlen > line_buf.len() { return ERR_CAPACITY }
        lp = lp + copy_bytes(line_buf, lp, sbuf, voff, vlen)
      }
      let rp: i32 = append_folded_line(line_buf, lp, dst, pos, cap)
      if rp < 0i32 { return rp }
      pos = rp as usize
    }
    pid = pid + 1usize
  }

  // Child components
  let mut ch: usize = 0usize
  while ch < n_comps {
    if c_parent[ch] == (cid as i32) {
      let rc: i32 = serialize_comp(
        ch, n_comps, n_props, sbuf, c_kind, c_parent,
        p_comp, p_noff, p_nlen, p_voff, p_vlen, p_par_s, p_par_n, p_is_text,
        par_koff, par_klen, par_voff, par_vlen, line_buf, dst, pos, cap
      )
      if rc < 0i32 { return rc }
      pos = rc as usize
    }
    ch = ch + 1usize
  }

  // END:<COMP>
  let e_str: str = "END:"
  if e_str.len() > line_buf.len() { return ERR_CAPACITY }
  lp = copy_str(line_buf, 0usize, e_str)
  let cn1: str = comp_kind_name(c_kind[cid])
  if lp + cn1.len() > line_buf.len() { return ERR_CAPACITY }
  lp = lp + copy_str(line_buf, lp, cn1)
  append_folded_line(line_buf, lp, dst, pos, cap)
}

// ============================================================================
// 10. Calendar Expansion Pipeline (All VEVENT/VTODO -> Occurrences + Digest)
// ============================================================================

// Pure expansion (zero I/O, safe for `par for`!):
// Writes total_occ to out_stats[0], occ_digest to out_stats[1].
fn expand_calendar_pure(
  n_comps: usize, n_props: usize,
  sbuf: &[u8], c_kind: &[u8],
  p_comp: &[usize], p_noff: &[usize], p_nlen: &[usize],
  p_voff: &[usize], p_vlen: &[usize],
  r_i64: &mut [i64], bmd: &mut [i32], bday_ord: &mut [i32], bday_wd: &mut [u8], bpos: &mut [i32],
  occ_buf: &mut [i64], ex_buf: &mut [i64], rd_buf: &mut [i64],
  cand: &mut [i64], sel: &mut [u8], ymd: &mut [i64],
  max_per_event: usize, explicit_limit: bool,
  has_from: bool, from_ts: i64,
  has_to: bool, to_ts: i64,
  out_stats: &mut [u64]
) -> i32
  requires n_comps <= c_kind.len()
    && n_props <= p_comp.len() && n_props <= p_noff.len() && n_props <= p_nlen.len()
    && n_props <= p_voff.len() && n_props <= p_vlen.len()
    && sbuf.len() >= MAX_STR_BUF
    && r_i64.len() >= 13usize && bmd.len() >= MAX_BY_LIST
    && bday_ord.len() >= MAX_BY_LIST && bday_wd.len() >= MAX_BY_LIST && bpos.len() >= MAX_BY_LIST
    && occ_buf.len() >= MAX_OCC && ex_buf.len() >= MAX_DATES && rd_buf.len() >= MAX_DATES
    && cand.len() >= 366usize && sel.len() >= 366usize && ymd.len() >= 4usize
    && out_stats.len() >= 2usize
{
  let mut total_occ: u64 = 0u64
  let mut digest: u64 = FNV_OFFSET
  let mut tmp_ts: [i64; 1] = [0i64]
  let mut tmp_k: [u8; 1] = [0u8]
  let mut tmp_dur: [i64; 1] = [0i64]

  let mut cid: usize = 0usize
  while cid < n_comps {
    let ck: u8 = c_kind[cid]
    if ck == COMP_VEVENT || ck == COMP_VTODO {
      let mut has_dtstart: bool = false
      let mut dtstart_ts: i64 = 0i64
      let mut dtstart_k: u8 = DT_NONE
      let mut has_dtend: bool = false
      let mut dtend_ts: i64 = 0i64
      let mut dur_secs: i64 = 0i64
      let mut has_rrule: bool = false
      let mut rrule_pid: usize = 0usize
      let mut ex_n: usize = 0usize
      let mut rd_n: usize = 0usize

      let mut pid: usize = 0usize
      while pid < n_props {
        if p_comp[pid] == cid {
          let noff: usize = p_noff[pid]
          let nlen: usize = p_nlen[pid]
          let voff: usize = p_voff[pid]
          let vlen: usize = p_vlen[pid]
          if noff + nlen > sbuf.len() || voff + vlen > sbuf.len() { return ERR_CAPACITY }
          if slice_eq_ci_str(sbuf, noff, nlen, "DTSTART") {
            let _rc: i32 = parse_datetime(sbuf, voff, vlen, &mut tmp_ts, &mut tmp_k)
            has_dtstart = true
            dtstart_ts = tmp_ts[0usize]
            dtstart_k = tmp_k[0usize]
          } else if slice_eq_ci_str(sbuf, noff, nlen, "DTEND") || slice_eq_ci_str(sbuf, noff, nlen, "DUE") {
            let _rc: i32 = parse_datetime(sbuf, voff, vlen, &mut tmp_ts, &mut tmp_k)
            has_dtend = true
            dtend_ts = tmp_ts[0usize]
          } else if slice_eq_ci_str(sbuf, noff, nlen, "DURATION") {
            let _rc: i32 = parse_duration(sbuf, voff, vlen, &mut tmp_dur)
            dur_secs = tmp_dur[0usize]
          } else if slice_eq_ci_str(sbuf, noff, nlen, "EXDATE") {
            let rc: i32 = parse_date_list(sbuf, voff, vlen, ex_buf, ex_n, MAX_DATES)
            if rc < 0i32 { return rc }
            ex_n = rc as usize
          } else if slice_eq_ci_str(sbuf, noff, nlen, "RDATE") {
            let rc: i32 = parse_date_list(sbuf, voff, vlen, rd_buf, rd_n, MAX_DATES)
            if rc < 0i32 { return rc }
            rd_n = rc as usize
          } else if slice_eq_ci_str(sbuf, noff, nlen, "RRULE") {
            has_rrule = true
            rrule_pid = pid
          }
        }
        pid = pid + 1usize
      }

      if has_dtstart {
        if has_dtend { dur_secs = dtend_ts - dtstart_ts }
        let mut n_occ: usize = 0usize
        if has_rrule {
          if rrule_pid >= p_voff.len() || rrule_pid >= p_vlen.len() { return ERR_CAPACITY }
          let rv_off: usize = p_voff[rrule_pid]
          let rv_len: usize = p_vlen[rrule_pid]
          if rv_off + rv_len > sbuf.len() { return ERR_CAPACITY }
          let rc: i32 = parse_rrule(sbuf, rv_off, rv_len, dtstart_k, r_i64, bmd, bday_ord, bday_wd, bpos)
          if rc != OK { return rc }
          let rc_e: i32 = expand_rrule(dtstart_ts, r_i64, bmd, bday_ord, bday_wd, bpos, max_per_event, explicit_limit, occ_buf, cand, sel, ymd)
          if rc_e < 0i32 { return rc_e }
          n_occ = rc_e as usize
        } else {
          if occ_buf.len() < 1usize { return ERR_CAPACITY }
          occ_buf[0usize] = dtstart_ts
          n_occ = 1usize
        }

        if rd_n > 0usize {
          if n_occ + rd_n > MAX_OCC { return ERR_CAPACITY }
          let mut j: usize = 0usize
          while j < rd_n {
            if n_occ >= occ_buf.len() || j >= rd_buf.len() { return ERR_CAPACITY }
            occ_buf[n_occ] = rd_buf[j]
            n_occ = n_occ + 1usize
            j = j + 1usize
          }
          if n_occ > occ_buf.len() { return ERR_CAPACITY }
          sort_i64(occ_buf, n_occ)
          n_occ = dedup_sorted_i64(occ_buf, n_occ)
        }

        if ex_n > 0usize {
          if n_occ > occ_buf.len() || ex_n > ex_buf.len() { return ERR_CAPACITY }
          n_occ = subtract_exdates(occ_buf, n_occ, ex_buf, ex_n)
        }

        if n_occ > occ_buf.len() { return ERR_CAPACITY }
        let mut k: usize = 0usize
        while k < n_occ {
          let st: i64 = occ_buf[k]
          if (!has_from || st >= from_ts) && (!has_to || st <= to_ts) {
            let en: i64 = st + dur_secs
            digest = fnv_u64(digest, st as u64)
            digest = fnv_u64(digest, en as u64)
            digest = fnv_byte(digest, dtstart_k)
            total_occ = total_occ + 1u64
          }
          k = k + 1usize
        }
      }
    }
    cid = cid + 1usize
  }

  out_stats[0usize] = total_occ
  out_stats[1usize] = digest
  OK
}

// Expands all VEVENT/VTODO components and optionally prints each occurrence line.
// Pre-validates via expand_calendar_pure when emitting so errors never write partial stdout.
fn expand_calendar(
  n_comps: usize, n_props: usize,
  sbuf: &[u8], c_kind: &[u8],
  p_comp: &[usize], p_noff: &[usize], p_nlen: &[usize],
  p_voff: &[usize], p_vlen: &[usize],
  r_i64: &mut [i64], bmd: &mut [i32], bday_ord: &mut [i32], bday_wd: &mut [u8], bpos: &mut [i32],
  occ_buf: &mut [i64], ex_buf: &mut [i64], rd_buf: &mut [i64],
  cand: &mut [i64], sel: &mut [u8], ymd: &mut [i64], fmt_b: &mut [u8],
  max_per_event: usize, explicit_limit: bool,
  has_from: bool, from_ts: i64,
  has_to: bool, to_ts: i64,
  emit_stdout: bool,
  out_stats: &mut [u64]
) -> i32
  requires n_comps <= c_kind.len()
    && n_props <= p_comp.len() && n_props <= p_noff.len() && n_props <= p_nlen.len()
    && n_props <= p_voff.len() && n_props <= p_vlen.len()
    && sbuf.len() >= MAX_STR_BUF
    && r_i64.len() >= 13usize && bmd.len() >= MAX_BY_LIST
    && bday_ord.len() >= MAX_BY_LIST && bday_wd.len() >= MAX_BY_LIST && bpos.len() >= MAX_BY_LIST
    && occ_buf.len() >= MAX_OCC && ex_buf.len() >= MAX_DATES && rd_buf.len() >= MAX_DATES
    && cand.len() >= 366usize && sel.len() >= 366usize && ymd.len() >= 4usize
    && fmt_b.len() >= 34usize && out_stats.len() >= 2usize
{
  let prc: i32 = expand_calendar_pure(
    n_comps, n_props, sbuf, c_kind, p_comp, p_noff, p_nlen, p_voff, p_vlen,
    r_i64, bmd, bday_ord, bday_wd, bpos, occ_buf, ex_buf, rd_buf, cand, sel, ymd,
    max_per_event, explicit_limit, has_from, from_ts, has_to, to_ts, out_stats
  )
  if prc != OK || !emit_stdout { return prc }

  let mut tmp_ts: [i64; 1] = [0i64]
  let mut tmp_k: [u8; 1] = [0u8]
  let mut tmp_dur: [i64; 1] = [0i64]

  let mut cid: usize = 0usize
  while cid < n_comps {
    let ck: u8 = c_kind[cid]
    if ck == COMP_VEVENT || ck == COMP_VTODO {
      let mut has_dtstart: bool = false
      let mut dtstart_ts: i64 = 0i64
      let mut dtstart_k: u8 = DT_NONE
      let mut has_dtend: bool = false
      let mut dtend_ts: i64 = 0i64
      let mut dur_secs: i64 = 0i64
      let mut has_rrule: bool = false
      let mut rrule_pid: usize = 0usize
      let mut ex_n: usize = 0usize
      let mut rd_n: usize = 0usize

      let mut pid: usize = 0usize
      while pid < n_props {
        if p_comp[pid] == cid {
          let noff: usize = p_noff[pid]
          let nlen: usize = p_nlen[pid]
          let voff: usize = p_voff[pid]
          let vlen: usize = p_vlen[pid]
          if noff + nlen > sbuf.len() || voff + vlen > sbuf.len() { return ERR_CAPACITY }
          if slice_eq_ci_str(sbuf, noff, nlen, "DTSTART") {
            let _rc: i32 = parse_datetime(sbuf, voff, vlen, &mut tmp_ts, &mut tmp_k)
            has_dtstart = true
            dtstart_ts = tmp_ts[0usize]
            dtstart_k = tmp_k[0usize]
          } else if slice_eq_ci_str(sbuf, noff, nlen, "DTEND") || slice_eq_ci_str(sbuf, noff, nlen, "DUE") {
            let _rc: i32 = parse_datetime(sbuf, voff, vlen, &mut tmp_ts, &mut tmp_k)
            has_dtend = true
            dtend_ts = tmp_ts[0usize]
          } else if slice_eq_ci_str(sbuf, noff, nlen, "DURATION") {
            let _rc: i32 = parse_duration(sbuf, voff, vlen, &mut tmp_dur)
            dur_secs = tmp_dur[0usize]
          } else if slice_eq_ci_str(sbuf, noff, nlen, "EXDATE") {
            let rc: i32 = parse_date_list(sbuf, voff, vlen, ex_buf, ex_n, MAX_DATES)
            if rc < 0i32 { return rc }
            ex_n = rc as usize
          } else if slice_eq_ci_str(sbuf, noff, nlen, "RDATE") {
            let rc: i32 = parse_date_list(sbuf, voff, vlen, rd_buf, rd_n, MAX_DATES)
            if rc < 0i32 { return rc }
            rd_n = rc as usize
          } else if slice_eq_ci_str(sbuf, noff, nlen, "RRULE") {
            has_rrule = true
            rrule_pid = pid
          }
        }
        pid = pid + 1usize
      }

      if has_dtstart {
        if has_dtend { dur_secs = dtend_ts - dtstart_ts }
        let mut n_occ: usize = 0usize
        if has_rrule {
          if rrule_pid >= p_voff.len() || rrule_pid >= p_vlen.len() { return ERR_CAPACITY }
          let rv_off: usize = p_voff[rrule_pid]
          let rv_len: usize = p_vlen[rrule_pid]
          if rv_off + rv_len > sbuf.len() { return ERR_CAPACITY }
          let rc: i32 = parse_rrule(sbuf, rv_off, rv_len, dtstart_k, r_i64, bmd, bday_ord, bday_wd, bpos)
          if rc != OK { return rc }
          let rc_e: i32 = expand_rrule(dtstart_ts, r_i64, bmd, bday_ord, bday_wd, bpos, max_per_event, explicit_limit, occ_buf, cand, sel, ymd)
          if rc_e < 0i32 { return rc_e }
          n_occ = rc_e as usize
        } else {
          if occ_buf.len() < 1usize { return ERR_CAPACITY }
          occ_buf[0usize] = dtstart_ts
          n_occ = 1usize
        }

        if rd_n > 0usize {
          if n_occ + rd_n > MAX_OCC { return ERR_CAPACITY }
          let mut j: usize = 0usize
          while j < rd_n {
            if n_occ >= occ_buf.len() || j >= rd_buf.len() { return ERR_CAPACITY }
            occ_buf[n_occ] = rd_buf[j]
            n_occ = n_occ + 1usize
            j = j + 1usize
          }
          if n_occ > occ_buf.len() { return ERR_CAPACITY }
          sort_i64(occ_buf, n_occ)
          n_occ = dedup_sorted_i64(occ_buf, n_occ)
        }

        if ex_n > 0usize {
          if n_occ > occ_buf.len() || ex_n > ex_buf.len() { return ERR_CAPACITY }
          n_occ = subtract_exdates(occ_buf, n_occ, ex_buf, ex_n)
        }

        if n_occ > occ_buf.len() { return ERR_CAPACITY }
        let mut k: usize = 0usize
        while k < n_occ {
          let st: i64 = occ_buf[k]
          if (!has_from || st >= from_ts) && (!has_to || st <= to_ts) {
            let en: i64 = st + dur_secs
            let l1: usize = format_ts(st, dtstart_k, fmt_b, 0usize, ymd)
            if l1 + 18usize > fmt_b.len() { return ERR_CAPACITY }
            fmt_b[l1] = 47u8 // '/'
            let l2: usize = format_ts(en, dtstart_k, fmt_b, l1 + 1usize, ymd)
            let nl_pos: usize = l1 + 1usize + l2
            let out_len: usize = nl_pos + 1usize
            if out_len > fmt_b.len() { return ERR_CAPACITY }
            fmt_b[nl_pos] = 10u8
            stdout_slice(fmt_b, 0usize, out_len)
          }
          k = k + 1usize
        }
      }
    }
    cid = cid + 1usize
  }
  OK
}

// ============================================================================
// 11. Built-in 38-Case RFC 5545 Parity Suite (22 Valid + 16 Fail-Closed)
// ============================================================================

fn parity_case_src(idx: usize) -> str {
  if idx == 0usize {
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Phase//ICAL//EN\r\nBEGIN:VEVENT\r\nUID:e1@phase\r\nDTSTART:20260315T090000Z\r\nDTEND:20260315T103000Z\r\nSUMMARY:Launch Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 1usize {
    // CRLF + space/tab folding & LF + space folding
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\nBEGIN:VEVENT\r\nDTSTART:20260401T120000Z\r\nSUM\r\n MARY:Folded\r\n\tTitle\n Part2\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 2usize {
    // Quoted params with : ; , and escaped TEXT (\n \N \, \; \\)
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260501T080000Z\r\nATTENDEE;CN=\"Doe, Jane: Lead; Ops\";ROLE=REQ-PARTICIPANT:mailto:jane@example.com\r\nSUMMARY:Q2\\, Review\\; Core\\\\Net\r\nDESCRIPTION:Line1\\nLine2\\NLine3\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 3usize {
    // DURATION + VTODO + VALARM
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260601T090000Z\r\nDURATION:P1DT2H3M4S\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nDESCRIPTION:Reminder\r\nEND:VALARM\r\nEND:VEVENT\r\nBEGIN:VTODO\r\nDTSTART:20260602T100000Z\r\nDURATION:P2W\r\nSUMMARY:Ship RFC 5545\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
  }
  if idx == 4usize {
    // DATE, floating, and UTC
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20260704\r\nDURATION:P1D\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nDTSTART:20260705T143000\r\nDURATION:PT45M\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nDTSTART:20260706T143000Z\r\nDURATION:PT1H\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 5usize {
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260101T090000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=DAILY;INTERVAL=3;COUNT=10\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 6usize {
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260101T090000Z\r\nDURATION:PT30M\r\nRRULE:FREQ=DAILY;UNTIL=20260115T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 7usize {
    // WEEKLY INTERVAL=2 WKST=SU
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:19970805T090000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY;INTERVAL=2;COUNT=6;BYDAY=TU,SU;WKST=SU\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 8usize {
    // WEEKLY INTERVAL=2 WKST=MO (RFC 5545 WKST test!)
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:19970805T090000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY;INTERVAL=2;COUNT=6;BYDAY=TU,SU;WKST=MO\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 9usize {
    // MONTHLY BYMONTHDAY positive & negative (-1 last day)
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20240101\r\nRRULE:FREQ=MONTHLY;BYMONTHDAY=1,15,-1;COUNT=12\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 10usize {
    // MONTHLY BYMONTHDAY=-2 across 2024 leap Feb (28) and 2025 non-leap Feb (27)
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20240130\r\nRRULE:FREQ=MONTHLY;BYMONTHDAY=-2;COUNT=15\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 11usize {
    // MONTHLY BYDAY ordinals 1MO,-1FR
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260105T100000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=MONTHLY;BYDAY=1MO,-1FR;COUNT=8\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 12usize {
    // MONTHLY BYDAY=2TU;INTERVAL=2
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260113T150000Z\r\nDURATION:PT30M\r\nRRULE:FREQ=MONTHLY;INTERVAL=2;BYDAY=2TU;COUNT=6\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 13usize {
    // MONTHLY last weekday via BYSETPOS=-1
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20260130\r\nRRULE:FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=6\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 14usize {
    // MONTHLY first and last weekday via BYSETPOS=1,-1
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20260101\r\nRRULE:FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=1,-1;COUNT=8\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 15usize {
    // MONTHLY Jan 31 skips months with <31 days
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20240131\r\nRRULE:FREQ=MONTHLY;COUNT=6\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 16usize {
    // Friday the 13th (BYMONTHDAY=13 + BYDAY=FR intersection)
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20260101\r\nRRULE:FREQ=MONTHLY;BYMONTHDAY=13;BYDAY=FR;COUNT=5\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 17usize {
    // Century non-leap 1900 skipped! (1896, 1904, 1908, 1912, 1916, 1920)
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:18960229\r\nRRULE:FREQ=YEARLY;COUNT=6\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 18usize {
    // Century leap 2000 & 2024 included! (1996, 2000, 2004, ..., 2024)
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:19960229\r\nRRULE:FREQ=YEARLY;COUNT=8\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 19usize {
    // YEARLY BYMONTH=11;BYDAY=4TH (US Thanksgiving)
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20241128\r\nRRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=4TH;COUNT=5\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 20usize {
    // YEARLY without BYMONTH: yearly-scoped ordinals 1MO,-1FR
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20240101\r\nRRULE:FREQ=YEARLY;BYDAY=1MO,-1FR;COUNT=6\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 21usize {
    // EXDATE + RDATE combined with RRULE (dedup & exclude)
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260101T090000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=DAILY;COUNT=6\r\nEXDATE:20260102T090000Z,20260104T090000Z\r\nEXDATE:20260106T090000Z\r\nRDATE:20260103T090000Z,20260110T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  // --- Fail-Closed Invalid Cases (22..37) ---
  if idx == 22usize {
    // COUNT + UNTIL both present -> ERR_RRULE_COUNT_UNTIL
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260101T090000Z\r\nRRULE:FREQ=DAILY;COUNT=5;UNTIL=20260110T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 23usize {
    // INTERVAL=0 -> ERR_RRULE_INTERVAL
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260101T090000Z\r\nRRULE:FREQ=DAILY;INTERVAL=0;COUNT=5\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 24usize {
    // INTERVAL=-2 -> ERR_RRULE_INTERVAL
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260101T090000Z\r\nRRULE:FREQ=DAILY;INTERVAL=-2;COUNT=5\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 25usize {
    // Invalid non-leap date 2026-02-29 -> ERR_INVALID_DATE
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20260229\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 26usize {
    // Invalid century non-leap date 1900-02-29 -> ERR_INVALID_DATE
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:19000229\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 27usize {
    // Invalid time 24:00:00 -> ERR_INVALID_TIME
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260301T240000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 28usize {
    // Bad BYDAY=XX -> ERR_RRULE_BYDAY
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260101T090000Z\r\nRRULE:FREQ=WEEKLY;BYDAY=XX;COUNT=3\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 29usize {
    // Numeric BYDAY on WEEKLY -> ERR_RRULE_BYDAY
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260101T090000Z\r\nRRULE:FREQ=WEEKLY;BYDAY=1MO;COUNT=3\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 30usize {
    // BYMONTHDAY=0 -> ERR_RRULE_BYMONTHDAY
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260101T090000Z\r\nRRULE:FREQ=MONTHLY;BYMONTHDAY=0;COUNT=3\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 31usize {
    // BYSETPOS=0 -> ERR_RRULE_BYSETPOS
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260101T090000Z\r\nRRULE:FREQ=MONTHLY;BYDAY=MO;BYSETPOS=0;COUNT=3\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 32usize {
    // Unclosed BEGIN:VEVENT at EOF -> ERR_UNCLOSED_COMPONENT
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260101T090000Z\r\nSUMMARY:Unclosed\r\n"
  }
  if idx == 33usize {
    // Mismatched END:VTODO -> ERR_MISMATCHED_END
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260101T090000Z\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
  }
  if idx == 34usize {
    // Both DTEND and DURATION -> ERR_DTEND_AND_DURATION
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260101T090000Z\r\nDTEND:20260101T100000Z\r\nDURATION:PT1H\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 35usize {
    // DTEND < DTSTART -> ERR_DTEND_BEFORE_DTSTART
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260101T100000Z\r\nDTEND:20260101T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if idx == 36usize {
    // Unclosed quoted param -> ERR_UNCLOSED_QUOTE
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260101T090000Z\r\nATTENDEE;CN=\"Broken:mailto:a@b\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  // idx == 37: Bad escape sequence \q -> ERR_BAD_ESCAPE
  "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260101T090000Z\r\nSUMMARY:Bad\\qEscape\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
}

fn parity_case_expected_rc(idx: usize) -> i32 {
  if idx < 22usize { return OK }
  if idx == 22usize { return ERR_RRULE_COUNT_UNTIL }
  if idx == 23usize { return ERR_RRULE_INTERVAL }
  if idx == 24usize { return ERR_RRULE_INTERVAL }
  if idx == 25usize { return ERR_INVALID_DATE }
  if idx == 26usize { return ERR_INVALID_DATE }
  if idx == 27usize { return ERR_INVALID_TIME }
  if idx == 28usize { return ERR_RRULE_BYDAY }
  if idx == 29usize { return ERR_RRULE_BYDAY }
  if idx == 30usize { return ERR_RRULE_BYMONTHDAY }
  if idx == 31usize { return ERR_RRULE_BYSETPOS }
  if idx == 32usize { return ERR_UNCLOSED_COMPONENT }
  if idx == 33usize { return ERR_MISMATCHED_END }
  if idx == 34usize { return ERR_DTEND_AND_DURATION }
  if idx == 35usize { return ERR_DTEND_BEFORE_DTSTART }
  if idx == 36usize { return ERR_UNCLOSED_QUOTE }
  ERR_BAD_ESCAPE
}

fn run_parity(color: bool, dump: bool) -> i32 {
  region pr {
    let mut raw = alloc<u8>(4096usize) in pr
    let mut unfold_buf = alloc<u8>(MAX_UNFOLD_BUF) in pr
    let mut sbuf = alloc<u8>(MAX_STR_BUF) in pr
    let mut c_kind = alloc<u8>(MAX_COMPS) in pr
    let mut c_parent = alloc<i32>(MAX_COMPS) in pr
    let mut c_pstart = alloc<usize>(MAX_COMPS) in pr
    let mut c_plen = alloc<usize>(MAX_COMPS) in pr
    let mut p_comp = alloc<usize>(MAX_PROPS) in pr
    let mut p_noff = alloc<usize>(MAX_PROPS) in pr
    let mut p_nlen = alloc<usize>(MAX_PROPS) in pr
    let mut p_voff = alloc<usize>(MAX_PROPS) in pr
    let mut p_vlen = alloc<usize>(MAX_PROPS) in pr
    let mut p_par_s = alloc<usize>(MAX_PROPS) in pr
    let mut p_par_n = alloc<usize>(MAX_PROPS) in pr
    let mut p_is_text = alloc<u8>(MAX_PROPS) in pr
    let mut par_koff = alloc<usize>(MAX_PARAMS) in pr
    let mut par_klen = alloc<usize>(MAX_PARAMS) in pr
    let mut par_voff = alloc<usize>(MAX_PARAMS) in pr
    let mut par_vlen = alloc<usize>(MAX_PARAMS) in pr
    let mut r_i64 = alloc<i64>(16usize) in pr
    let mut bmd = alloc<i32>(MAX_BY_LIST) in pr
    let mut bday_ord = alloc<i32>(MAX_BY_LIST) in pr
    let mut bday_wd = alloc<u8>(MAX_BY_LIST) in pr
    let mut bpos = alloc<i32>(MAX_BY_LIST) in pr
    let mut occ_buf = alloc<i64>(MAX_OCC) in pr
    let mut ex_buf = alloc<i64>(MAX_DATES) in pr
    let mut rd_buf = alloc<i64>(MAX_DATES) in pr
    let mut cand = alloc<i64>(384usize) in pr
    let mut sel = alloc<u8>(384usize) in pr
    let mut ymd = alloc<i64>(4usize) in pr
    let mut line_buf = alloc<u8>(4096usize) in pr
    let mut out_buf = alloc<u8>(MAX_OUT_BUF) in pr
    let mut stack = alloc<usize>(16usize) in pr
    let mut fmt_b = alloc<u8>(64usize) in pr
    let mut meta = alloc<u64>(8usize) in pr
    let mut meta2 = alloc<u64>(8usize) in pr
    let mut stats = alloc<u64>(4usize) in pr

    let n_cases: usize = 38usize
    let mut pass_cnt: usize = 0usize
    let mut overall_dig: u64 = FNV_OFFSET

    let mut i: usize = 0usize
    while i < n_cases {
      let src_s: str = parity_case_src(i)
      if src_s.len() > raw.len() { return 1i32 }
      let slen: usize = copy_str(raw, 0usize, src_s)
      if slen > raw.len() { return 1i32 }
      let exp_rc: i32 = parity_case_expected_rc(i)
      let rc: i32 = parse_ics(
        raw, slen, unfold_buf, sbuf,
        c_kind, c_parent, c_pstart, c_plen,
        p_comp, p_noff, p_nlen, p_voff, p_vlen, p_par_s, p_par_n, p_is_text,
        par_koff, par_klen, par_voff, par_vlen,
        r_i64, bmd, bday_ord, bday_wd, bpos, stack, ex_buf, meta
      )
      if rc != exp_rc {
        stderr_str("phase_ical parity FAIL case=")
        stderr_str(err_name(rc))
        stderr_str(" expected=")
        stderr_str(err_name(exp_rc))
        stderr_str("\n")
        return 1i32
      }

      let mut case_dig: u64 = FNV_OFFSET
      let mut occ_cnt: u64 = 0u64
      if rc == OK {
        let nc: usize = meta[0usize] as usize
        let np: usize = meta[4usize] as usize
        if nc < 1usize || nc > c_kind.len() || nc > c_parent.len()
           || np > p_comp.len() || np > p_noff.len() || np > p_nlen.len()
           || np > p_voff.len() || np > p_vlen.len() || np > p_par_s.len()
           || np > p_par_n.len() || np > p_is_text.len() {
          stderr_str("phase_ical parity FAIL meta bounds\n")
          return 1i32
        }
        let erc: i32 = expand_calendar(
          nc, np,
          sbuf, c_kind, p_comp, p_noff, p_nlen, p_voff, p_vlen,
          r_i64, bmd, bday_ord, bday_wd, bpos,
          occ_buf, ex_buf, rd_buf, cand, sel, ymd, fmt_b,
          MAX_OCC, false, false, 0i64, false, 0i64, false, stats
        )
        if erc != OK {
          stderr_str("phase_ical parity FAIL expand\n")
          return 1i32
        }
        occ_cnt = stats[0usize]
        case_dig = fnv_u64(meta[6usize], stats[1usize])
        case_dig = fnv_u64(case_dig, occ_cnt)

        // Serializer round-trip verification on valid cases
        let ser_len: i32 = serialize_comp(
          0usize, nc, np,
          sbuf, c_kind, c_parent, p_comp, p_noff, p_nlen, p_voff, p_vlen,
          p_par_s, p_par_n, p_is_text, par_koff, par_klen, par_voff, par_vlen,
          line_buf, out_buf, 0usize, MAX_OUT_BUF
        )
        if ser_len < 0i32 {
          stderr_str("phase_ical parity FAIL serialize\n")
          return 1i32
        }
        let ser_len_u: usize = ser_len as usize
        if ser_len_u > out_buf.len() {
          stderr_str("phase_ical parity FAIL serialize\n")
          return 1i32
        }
        let rc2: i32 = parse_ics(
          out_buf, ser_len_u, unfold_buf, sbuf,
          c_kind, c_parent, c_pstart, c_plen,
          p_comp, p_noff, p_nlen, p_voff, p_vlen, p_par_s, p_par_n, p_is_text,
          par_koff, par_klen, par_voff, par_vlen,
          r_i64, bmd, bday_ord, bday_wd, bpos, stack, ex_buf, meta2
        )
        if rc2 != OK || meta2[6usize] != meta[6usize] {
          stderr_str("phase_ical parity FAIL roundtrip\n")
          return 1i32
        }
      } else {
        case_dig = fnv_u64(FNV_OFFSET, (rc as i64) as u64)
      }

      overall_dig = fnv_u64(overall_dig, case_dig)
      pass_cnt = pass_cnt + 1usize
      if dump {
        stdout_str("case="); stdout_u64(i as u64)
        stdout_str(" rc="); stdout_str(err_name(rc))
        stdout_str(" occ="); stdout_u64(occ_cnt)
        stdout_str(" dig="); stdout_hex_u64(case_dig)
        stdout_str("\n")
      }
      i = i + 1usize
    }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("PARITY OK"); stdout_esc(color, "[0m")
    stdout_str(" cases="); stdout_u64(n_cases as u64)
    stdout_str(" pass="); stdout_u64(pass_cnt as u64)
    stdout_str(" digest="); stdout_hex_u64(overall_dig)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 12. Benchmark Workload (1,000,000 Occurrences Across Realistic Calendars)
// ============================================================================

// 4 realistic calendar templates, each expanding to exactly 2,500 occurrences:
// 400 calendars = 1,000,000 occurrences!
fn bench_cal_src(tid: usize) -> str {
  if tid == 0usize {
    // 1000 DAILY + 1000 WEEKLY(BYDAY,WKST=SU) + 500 MONTHLY(BYMONTHDAY=-1,15) = 2500
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Phase//Bench0//EN\r\nBEGIN:VEVENT\r\nUID:b0-1@phase\r\nDTSTART:20260101T090000Z\r\nDURATION:PT45M\r\nSUMMARY:Daily\\, Standup\\; Core\r\nRRULE:FREQ=DAILY;INTERVAL=1;COUNT=1000\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT10M\r\nEND:VALARM\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:b0-2@phase\r\nDTSTART:20260105T140000Z\r\nDURATION:PT1H\r\nATTENDEE;CN=\"Ops, Team: On-Call\":mailto:ops@example.com\r\nRRULE:FREQ=WEEKLY;INTERVAL=1;BYDAY=MO,WE,FR;WKST=SU;COUNT=1000\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:b0-3@phase\r\nDTSTART;VALUE=DATE:20260115\r\nDURATION:P1D\r\nRRULE:FREQ=MONTHLY;BYMONTHDAY=15,-1;COUNT=500\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if tid == 1usize {
    // 1000 MONTHLY(BYDAY=1MO,-1FR) + 1000 MONTHLY(BYSETPOS=-1 weekdays) + 500 YEARLY(BYMONTH=11;BYDAY=4TH) = 2500
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Phase//Bench1//EN\r\nBEGIN:VEVENT\r\nUID:b1-1@phase\r\nDTSTART:20260105T100000Z\r\nDURATION:PT1H30M\r\nSUM\r\n MARY:Monthly\\, Leadership Sync\r\nRRULE:FREQ=MONTHLY;BYDAY=1MO,-1FR;COUNT=1000\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:b1-2@phase\r\nDTSTART;VALUE=DATE:20260130\r\nRRULE:FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=1000\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:b1-3@phase\r\nDTSTART;VALUE=DATE:20261126\r\nRRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=4TH;COUNT=500\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
  }
  if tid == 2usize {
    // 1500 WEEKLY(INTERVAL=2,BYDAY=TU,TH,SU,WKST=MO) + 500 MONTHLY(BYDAY=2TU) + 500 YEARLY(BYDAY=1MO,-1FR) = 2500
    return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Phase//Bench2//EN\r\nBEGIN:VEVENT\r\nUID:b2-1@phase\r\nDTSTART:20260106T160000Z\r\nDURATION:PT30M\r\nRRULE:FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,TH,SU;WKST=MO;COUNT=1500\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:b2-2@phase\r\nDTSTART:20260113T110000Z\r\nDURATION:PT2H\r\nRRULE:FREQ=MONTHLY;BYDAY=2TU;COUNT=500\r\nEND:VEVENT\r\nBEGIN:VTODO\r\nUID:b2-3@phase\r\nDTSTART;VALUE=DATE:20260105\r\nRRULE:FREQ=YEARLY;BYDAY=1MO,-1FR;COUNT=500\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
  }
  // tid == 3: 1000 DAILY(INTERVAL=2) + 1000 MONTHLY(BYMONTHDAY=1,-1) + 500 YEARLY(Feb 29 leap century!) = 2500
  "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Phase//Bench3//EN\r\nBEGIN:VEVENT\r\nUID:b3-1@phase\r\nDTSTART:20260101T080000Z\r\nDURATION:PT15M\r\nRRULE:FREQ=DAILY;INTERVAL=2;COUNT=1001\r\nEXDATE:20260103T080000Z,20260105T080000Z\r\nRDATE:20260102T080000Z\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:b3-2@phase\r\nDTSTART;VALUE=DATE:20260101\r\nRRULE:FREQ=MONTHLY;BYMONTHDAY=1,-1;COUNT=1000\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:b3-3@phase\r\nDTSTART;VALUE=DATE:18960229\r\nRRULE:FREQ=YEARLY;COUNT=500\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
}

fn run_bench_chunk(
  start_c: usize, end_c: usize,
  bank: &[u8], boff: &[usize], blen: &[usize]
) -> u64 {
  // Single worker region allocated ONCE per chunk -> zero inner allocator contention!
  region cr {
    let mut unfold_buf = alloc<u8>(MAX_UNFOLD_BUF) in cr
    let mut sbuf = alloc<u8>(MAX_STR_BUF) in cr
    let mut c_kind = alloc<u8>(MAX_COMPS) in cr
    let mut c_parent = alloc<i32>(MAX_COMPS) in cr
    let mut c_pstart = alloc<usize>(MAX_COMPS) in cr
    let mut c_plen = alloc<usize>(MAX_COMPS) in cr
    let mut p_comp = alloc<usize>(MAX_PROPS) in cr
    let mut p_noff = alloc<usize>(MAX_PROPS) in cr
    let mut p_nlen = alloc<usize>(MAX_PROPS) in cr
    let mut p_voff = alloc<usize>(MAX_PROPS) in cr
    let mut p_vlen = alloc<usize>(MAX_PROPS) in cr
    let mut p_par_s = alloc<usize>(MAX_PROPS) in cr
    let mut p_par_n = alloc<usize>(MAX_PROPS) in cr
    let mut p_is_text = alloc<u8>(MAX_PROPS) in cr
    let mut par_koff = alloc<usize>(MAX_PARAMS) in cr
    let mut par_klen = alloc<usize>(MAX_PARAMS) in cr
    let mut par_voff = alloc<usize>(MAX_PARAMS) in cr
    let mut par_vlen = alloc<usize>(MAX_PARAMS) in cr
    let mut r_i64 = alloc<i64>(16usize) in cr
    let mut bmd = alloc<i32>(MAX_BY_LIST) in cr
    let mut bday_ord = alloc<i32>(MAX_BY_LIST) in cr
    let mut bday_wd = alloc<u8>(MAX_BY_LIST) in cr
    let mut bpos = alloc<i32>(MAX_BY_LIST) in cr
    let mut occ_buf = alloc<i64>(MAX_OCC) in cr
    let mut ex_buf = alloc<i64>(MAX_DATES) in cr
    let mut rd_buf = alloc<i64>(MAX_DATES) in cr
    let mut cand = alloc<i64>(384usize) in cr
    let mut sel = alloc<u8>(384usize) in cr
    let mut ymd = alloc<i64>(4usize) in cr
    let mut stack = alloc<usize>(16usize) in cr
    let mut meta = alloc<u64>(8usize) in cr
    let mut stats = alloc<u64>(4usize) in cr

    let mut acc: u64 = 0u64
    let mut err: i32 = OK
    let mut i: usize = start_c
    while i < end_c {
      let tid: usize = i & 3usize
      if tid >= boff.len() || tid >= blen.len() { err = ERR_CAPACITY; break }
      let off: usize = boff[tid]
      let ln: usize = blen[tid]
      if off + ln > bank.len() { err = ERR_CAPACITY; break }
      let bslice = &bank[off..(off + ln)]
      if ln <= bslice.len() {
        let rc: i32 = parse_ics(
          bslice, ln, unfold_buf, sbuf,
          c_kind, c_parent, c_pstart, c_plen,
          p_comp, p_noff, p_nlen, p_voff, p_vlen, p_par_s, p_par_n, p_is_text,
          par_koff, par_klen, par_voff, par_vlen,
          r_i64, bmd, bday_ord, bday_wd, bpos, stack, ex_buf, meta
        )
        if rc != OK { err = rc; break }
        let nc: usize = meta[0usize] as usize
        let np: usize = meta[4usize] as usize
        if nc <= c_kind.len() && np <= p_comp.len() && np <= p_noff.len() && np <= p_nlen.len() && np <= p_voff.len() && np <= p_vlen.len() {
          let erc: i32 = expand_calendar_pure(
            nc, np,
            sbuf, c_kind, p_comp, p_noff, p_nlen, p_voff, p_vlen,
            r_i64, bmd, bday_ord, bday_wd, bpos,
            occ_buf, ex_buf, rd_buf, cand, sel, ymd,
            MAX_OCC, false, false, 0i64, false, 0i64, stats
          )
          if erc != OK || stats[0usize] != 2500u64 { err = ERR_SYNTAX; break }
        } else {
          err = ERR_CAPACITY
          break
        }
      } else {
        err = ERR_CAPACITY
        break
      }
      let h: u64 = fnv_u64(meta[6usize], stats[1usize])
      acc = acc ^ (h + wrapping_mul(i as u64, 2654435761u64))
      i = i + 1usize
    }
    if err != OK { return 0u64 }
    acc
  }
}

fn run_bench(calendars: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut bank = alloc<u8>(8192usize) in br
    let mut boff = alloc<usize>(4usize) in br
    let mut blen = alloc<usize>(4usize) in br
    let mut bp: usize = 0usize
    for i in 0usize..4usize {
      let s: str = bench_cal_src(i)
      if bp + s.len() > bank.len() {
        stderr_str("phase_ical bench: template buffer overflow\n")
        return 1i32
      }
      boff[i] = bp
      let ln: usize = copy_str(bank, bp, s)
      blen[i] = ln
      bp = bp + ln
    }

    let n_chunks: usize = if jobs <= 1usize { 1usize } else { 64usize }
    let mut c_dig = alloc<u64>(n_chunks) in br
    for c in 0usize..n_chunks { c_dig[c] = 0u64 }

    let t0: u64 = now_ns()
    if n_chunks == 1usize {
      c_dig[0usize] = run_bench_chunk(0usize, calendars, bank, boff, blen)
    } else {
      #tile(64)
      par for c in 0usize..n_chunks {
        let s: usize = (calendars * c) / n_chunks
        let e: usize = (calendars * (c + 1usize)) / n_chunks
        c_dig[c] = run_bench_chunk(s, e, bank, boff, blen)
      }
    }
    let t1: u64 = now_ns()

    let mut digest: u64 = 0u64
    for c in 0usize..n_chunks {
      if c_dig[c] == 0u64 {
        stderr_str("phase_ical bench: internal error\n")
        return 1i32
      }
      digest = digest ^ c_dig[c]
    }
    let total_occ: u64 = (calendars as u64) * 2500u64
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let occ_s: u64 = (total_occ * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH OK"); stdout_esc(color, "[0m")
    stdout_str(" calendars="); stdout_u64(calendars as u64)
    stdout_str(" occurrences="); stdout_u64(total_occ)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" ms="); stdout_fixed2(ms_100)
    stdout_str(" occ_s="); stdout_u64(occ_s)
    stdout_str(" digest="); stdout_hex_u64(digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 13. CLI Entry Point
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("phase_ical"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase RFC 5545 iCalendar Parser, Serializer & RRULE Expander\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_ical parse  [--no-color] <file.ics>\n")
  stdout_str("  phase_ical format [--no-color] <file.ics>\n")
  stdout_str("  phase_ical expand [--limit N] [--from YYYYMMDD] [--to YYYYMMDD] [--quiet] [--no-color] <file.ics>\n")
  stdout_str("  phase_ical parity [--dump] [--no-color]\n")
  stdout_str("  phase_ical bench  [--calendars 400] [--jobs 1|15] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let mut color: bool = !has_no_color_env()
    let mut want_help: bool = false
    let mut dump: bool = false
    let mut quiet: bool = false
    let mut calendars: usize = 400usize
    let mut jobs: usize = 1usize
    let mut limit: usize = 1000usize
    let mut explicit_limit: bool = false
    let mut has_from: bool = false
    let mut from_ts: i64 = 0i64
    let mut has_to: bool = false
    let mut to_ts: i64 = 0i64

    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos_arg = alloc<u8>(4096usize) in mr
    let mut pos_len: usize = 0usize
    let mut has_pos: bool = false
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut dt_ts: [i64; 1] = [0i64]
    let mut dt_k: [u8; 1] = [0u8]

    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut ai: usize = 1usize
    while ai < argc {
      let nr: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if nr < 0i64 { 0usize } else { nr as usize }
      if n > tmp.len() { stderr_str("phase_ical: arg too long\n"); return 2i32 }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--dump") {
        dump = true
      } else if arg_eq(tmp, n, "--quiet") {
        quiet = true
      } else if arg_eq(tmp, n, "--calendars") {
        if ai + 1usize >= argc { stderr_str("phase_ical: --calendars requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if vnu > tmp.len() { stderr_str("phase_ical: invalid --calendars\n"); return 2i32 }
        let pv: i64 = parse_u64_arg(tmp, vnu)
        if pv < 1i64 { stderr_str("phase_ical: invalid --calendars\n"); return 2i32 }
        calendars = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_ical: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if vnu > tmp.len() { stderr_str("phase_ical: invalid --jobs\n"); return 2i32 }
        let pv: i64 = parse_u64_arg(tmp, vnu)
        if pv < 1i64 { stderr_str("phase_ical: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if arg_eq(tmp, n, "--limit") {
        if ai + 1usize >= argc { stderr_str("phase_ical: --limit requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if vnu > tmp.len() { stderr_str("phase_ical: invalid --limit\n"); return 2i32 }
        let pv: i64 = parse_u64_arg(tmp, vnu)
        if pv < 1i64 || pv > (MAX_OCC as i64) { stderr_str("phase_ical: invalid --limit\n"); return 2i32 }
        limit = pv as usize
        explicit_limit = true
      } else if arg_eq(tmp, n, "--from") {
        if ai + 1usize >= argc { stderr_str("phase_ical: --from requires YYYYMMDD\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if parse_datetime(tmp, 0usize, vnu, &mut dt_ts, &mut dt_k) != OK {
          stderr_str("phase_ical: invalid --from date\n"); return 2i32
        }
        has_from = true
        from_ts = dt_ts[0usize]
      } else if arg_eq(tmp, n, "--to") {
        if ai + 1usize >= argc { stderr_str("phase_ical: --to requires YYYYMMDD\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if parse_datetime(tmp, 0usize, vnu, &mut dt_ts, &mut dt_k) != OK {
          stderr_str("phase_ical: invalid --to date\n"); return 2i32
        }
        has_to = true
        to_ts = if dt_k[0usize] == DT_DATE { dt_ts[0usize] + SECS_PER_DAY - 1i64 } else { dt_ts[0usize] }
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_ical: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_ical: unknown command\n"); return 2i32 }
        cmd_len = copy_bytes(cmd, 0usize, tmp, 0usize, n)
      } else if !has_pos {
        if n >= 4095usize { stderr_str("phase_ical: path too long\n"); return 2i32 }
        pos_len = copy_bytes(pos_arg, 0usize, tmp, 0usize, n)
        if pos_len >= pos_arg.len() { stderr_str("phase_ical: path too long\n"); return 2i32 }
        pos_arg[pos_len] = 0u8
        has_pos = true
      } else {
        stderr_str("phase_ical: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }
    if cmd_len > cmd.len() { stderr_str("phase_ical: unknown command\n"); return 2i32 }
    if arg_eq(cmd, cmd_len, "parity") || arg_eq(cmd, cmd_len, "selftest") {
      return run_parity(color, dump)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      return run_bench(calendars, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "parse") || arg_eq(cmd, cmd_len, "format") || arg_eq(cmd, cmd_len, "expand") {
      if !has_pos { stderr_str("phase_ical: file path required\n"); return 2i32 }
      let mut in_buf = alloc<u8>(MAX_UNFOLD_BUF) in mr
      let rl: i64 = read_file_all(pos_arg, in_buf, MAX_UNFOLD_BUF)
      if rl < 0i64 { stderr_str("phase_ical: failed to read file\n"); return 1i32 }
      let rl_u: usize = rl as usize
      if rl_u > in_buf.len() { stderr_str("phase_ical: failed to read file\n"); return 1i32 }

      let mut unfold_buf = alloc<u8>(MAX_UNFOLD_BUF) in mr
      let mut sbuf = alloc<u8>(MAX_STR_BUF) in mr
      let mut c_kind = alloc<u8>(MAX_COMPS) in mr
      let mut c_parent = alloc<i32>(MAX_COMPS) in mr
      let mut c_pstart = alloc<usize>(MAX_COMPS) in mr
      let mut c_plen = alloc<usize>(MAX_COMPS) in mr
      let mut p_comp = alloc<usize>(MAX_PROPS) in mr
      let mut p_noff = alloc<usize>(MAX_PROPS) in mr
      let mut p_nlen = alloc<usize>(MAX_PROPS) in mr
      let mut p_voff = alloc<usize>(MAX_PROPS) in mr
      let mut p_vlen = alloc<usize>(MAX_PROPS) in mr
      let mut p_par_s = alloc<usize>(MAX_PROPS) in mr
      let mut p_par_n = alloc<usize>(MAX_PROPS) in mr
      let mut p_is_text = alloc<u8>(MAX_PROPS) in mr
      let mut par_koff = alloc<usize>(MAX_PARAMS) in mr
      let mut par_klen = alloc<usize>(MAX_PARAMS) in mr
      let mut par_voff = alloc<usize>(MAX_PARAMS) in mr
      let mut par_vlen = alloc<usize>(MAX_PARAMS) in mr
      let mut r_i64 = alloc<i64>(16usize) in mr
      let mut bmd = alloc<i32>(MAX_BY_LIST) in mr
      let mut bday_ord = alloc<i32>(MAX_BY_LIST) in mr
      let mut bday_wd = alloc<u8>(MAX_BY_LIST) in mr
      let mut bpos = alloc<i32>(MAX_BY_LIST) in mr
      let mut stack = alloc<usize>(16usize) in mr
      let mut ex_buf = alloc<i64>(MAX_DATES) in mr
      let mut meta = alloc<u64>(8usize) in mr

      let rc: i32 = parse_ics(
        in_buf, rl_u, unfold_buf, sbuf,
        c_kind, c_parent, c_pstart, c_plen,
        p_comp, p_noff, p_nlen, p_voff, p_vlen, p_par_s, p_par_n, p_is_text,
        par_koff, par_klen, par_voff, par_vlen,
        r_i64, bmd, bday_ord, bday_wd, bpos, stack, ex_buf, meta
      )
      if rc != OK {
        stderr_str("phase_ical: REJECTED ")
        stderr_str(err_name(rc))
        stderr_str("\n")
        return 1i32
      }

      if arg_eq(cmd, cmd_len, "parse") {
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("PARSE OK"); stdout_esc(color, "[0m")
        stdout_str(" components="); stdout_u64(meta[0usize])
        stdout_str(" events="); stdout_u64(meta[1usize])
        stdout_str(" todos="); stdout_u64(meta[2usize])
        stdout_str(" alarms="); stdout_u64(meta[3usize])
        stdout_str(" digest="); stdout_hex_u64(meta[6usize])
        stdout_str("\n")
        return 0i32
      }

      if arg_eq(cmd, cmd_len, "format") {
        let mut line_buf = alloc<u8>(4096usize) in mr
        let mut out_buf = alloc<u8>(MAX_OUT_BUF) in mr
        let nc: usize = meta[0usize] as usize
        let np: usize = meta[4usize] as usize
        if nc < 1usize || nc > c_kind.len() || nc > c_parent.len()
           || np > p_comp.len() || np > p_noff.len() || np > p_nlen.len()
           || np > p_voff.len() || np > p_vlen.len() || np > p_par_s.len()
           || np > p_par_n.len() || np > p_is_text.len() {
          stderr_str("phase_ical: serialize error\n")
          return 1i32
        }
        let slen: i32 = serialize_comp(
          0usize, nc, np,
          sbuf, c_kind, c_parent, p_comp, p_noff, p_nlen, p_voff, p_vlen,
          p_par_s, p_par_n, p_is_text, par_koff, par_klen, par_voff, par_vlen,
          line_buf, out_buf, 0usize, MAX_OUT_BUF
        )
        if slen < 0i32 {
          stderr_str("phase_ical: serialize error\n")
          return 1i32
        }
        let slen_u: usize = slen as usize
        if slen_u > out_buf.len() {
          stderr_str("phase_ical: serialize error\n")
          return 1i32
        }
        stdout_slice(out_buf, 0usize, slen_u)
        return 0i32
      }

      // expand
      let mut occ_buf = alloc<i64>(MAX_OCC) in mr
      let mut rd_buf = alloc<i64>(MAX_DATES) in mr
      let mut cand = alloc<i64>(384usize) in mr
      let mut sel = alloc<u8>(384usize) in mr
      let mut ymd = alloc<i64>(4usize) in mr
      let mut fmt_b = alloc<u8>(64usize) in mr
      let mut stats = alloc<u64>(4usize) in mr
      let nc_e: usize = meta[0usize] as usize
      let np_e: usize = meta[4usize] as usize
      if nc_e > c_kind.len() || np_e > p_comp.len() || np_e > p_noff.len() || np_e > p_nlen.len() || np_e > p_voff.len() || np_e > p_vlen.len() {
        stderr_str("phase_ical: expand error ERR_CAPACITY\n")
        return 1i32
      }
      let erc: i32 = expand_calendar(
        nc_e, np_e,
        sbuf, c_kind, p_comp, p_noff, p_nlen, p_voff, p_vlen,
        r_i64, bmd, bday_ord, bday_wd, bpos,
        occ_buf, ex_buf, rd_buf, cand, sel, ymd, fmt_b,
        limit, explicit_limit, has_from, from_ts, has_to, to_ts, !quiet, stats
      )
      if erc != OK {
        stderr_str("phase_ical: expand error ")
        stderr_str(err_name(erc))
        stderr_str("\n")
        return 1i32
      }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("EXPAND OK"); stdout_esc(color, "[0m")
      stdout_str(" occurrences="); stdout_u64(stats[0usize])
      stdout_str(" digest="); stdout_hex_u64(stats[1usize])
      stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_ical: unknown command (try --help)\n")
    2i32
  }
}
