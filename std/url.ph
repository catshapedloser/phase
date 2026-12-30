// std/url.ph: Pure safe Phase RFC 3986 URL parser (zero unsafe, zero external deps).
use std::bytes::{find_str, find_byte, is_digit, lower_byte};
use std::text::slice_copy;
use std::text_err::{ParseErr, url_check};

pub struct Url {
  pub scheme: tensor<u8>[0],
  pub host: tensor<u8>[0],
  pub port: i64,
  pub path: tensor<u8>[0],
  pub query: tensor<u8>[0],
  pub ok: bool,
}

fn __phase_std_url_bad() -> Url {
  Url(tensor<u8>[0](0), tensor<u8>[0](0), 0, tensor<u8>[0](0), tensor<u8>[0](0), false)
}

fn __phase_std_url_lower(s: &[u8], lo: usize, hi: usize) -> tensor<u8>[0] {
  let mut out = slice_copy(s, lo, hi)
  for i in 0..out.len { out[i] = lower_byte(out[i]) }
  out
}

// Where the first of the bytes `/`, `?` or `#` is, or the end.
fn __phase_std_url_site_end(s: &[u8], from: usize) -> usize {
  let mut i = from
  while i < s.len {
    let c = s[i]
    if c == ('/' as u8) || c == ('?' as u8) || c == ('#' as u8) { return i }
    i += 1
  }
  s.len
}

/// Splits a web address. `host` is the site it really goes to: any `name:password@` in front is
/// dropped, `[::1]` loses its brackets, and capitals become small, as in Python's urlparse.
/// The part after `#` never leaves the browser, so it is in neither `path` nor `query`.
/// `ok` is false, and everything else empty, when the address can't be read one clear way.
pub fn parse_url(s: &[u8]) -> Url {
  let p = find_str(s, "://")
  if p <= 0 { return __phase_std_url_bad() }
  let start = p as usize + 3
  let end = __phase_std_url_site_end(s, start)

  // The site part: [who@]host[:port]
  let mut at = start
  for i in start..end {
    let c = s[i]
    // Programs disagree on where these end the site, so a check on one could be fooled by another.
    if c <= 32 || c == 127 || c == ('\\' as u8) { return __phase_std_url_bad() }
    if c == ('@' as u8) { at = i + 1 }
  }
  let mut lo = at
  let mut hi = at
  let mut after = at
  if at < end && s[at] == ('[' as u8) {
    lo = at + 1
    hi = lo
    while hi < end && s[hi] != (']' as u8) { hi += 1 }
    if hi >= end { return __phase_std_url_bad() }
    after = hi + 1
  } else {
    while hi < end && s[hi] != (':' as u8) { hi += 1 }
    after = hi
  }
  let mut port = 0
  if after < end {
    if s[after] != (':' as u8) || end - after > 6 { return __phase_std_url_bad() }
    for i in after + 1..end {
      if !is_digit(s[i]) { return __phase_std_url_bad() }
      port = port * 10 + (s[i] - ('0' as u8)) as i64
    }
    if port > 65535 { return __phase_std_url_bad() }
  }

  let rest = slice_copy(s, end, s.len)
  let hash = find_byte(rest.as_flat(), '#' as u8)
  let stop = if hash >= 0 { hash as usize } else { rest.len }
  let shown = slice_copy(rest.as_flat(), 0, stop)
  let q = find_byte(shown.as_flat(), '?' as u8)
  let path_end = if q >= 0 { q as usize } else { stop }
  let query_at = if q >= 0 { path_end + 1 } else { stop }
  Url(
    __phase_std_url_lower(s, 0, p as usize),
    __phase_std_url_lower(s, lo, hi),
    port,
    slice_copy(shown.as_flat(), 0, path_end),
    slice_copy(shown.as_flat(), query_at, stop),
    true,
  )
}

pub fn parse_url_err(s: &[u8]) -> ParseErr {
  url_check(s)
}
