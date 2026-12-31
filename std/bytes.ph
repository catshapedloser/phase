// std/bytes.ph: Pure safe Phase ASCII byte classification and byte-slice helpers.

pub fn is_space(b: u8) -> bool {
  b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' || b == 11 || b == 12
}

pub fn is_digit(b: u8) -> bool {
  b >= b'0' && b <= b'9'
}

pub fn is_lower(b: u8) -> bool {
  b >= b'a' && b <= b'z'
}

pub fn is_upper(b: u8) -> bool {
  b >= b'A' && b <= b'Z'
}

pub fn is_alpha(b: u8) -> bool {
  is_lower(b) || is_upper(b)
}

pub fn is_alnum(b: u8) -> bool {
  is_alpha(b) || is_digit(b)
}

pub fn lower_byte(b: u8) -> u8 {
  if b >= b'A' && b <= b'Z' {
    return b + 32
  }
  b
}

pub fn upper_byte(b: u8) -> u8 {
  if b >= b'a' && b <= b'z' {
    return b - 32
  }
  b
}

pub fn hex_val(b: u8) -> i64 {
  if b >= b'0' && b <= b'9' {
    return (b - b'0') as i64
  }
  if b >= b'a' && b <= b'z' {
    return 10 + (b - b'a') as i64
  }
  if b >= b'A' && b <= b'Z' {
    return 10 + (b - b'A') as i64
  }
  -1
}

pub fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
  if a.len != b.len {
    return false
  }
  for i in 0..a.len {
    if a[i] != b[i] {
      return false
    }
  }
  true
}

pub fn cmp_bytes(a: &[u8], b: &[u8]) -> i64 {
  let n = if a.len < b.len { a.len } else { b.len }
  for i in 0..n {
    if a[i] < b[i] {
      return -1
    }
    if a[i] > b[i] {
      return 1
    }
  }
  if a.len < b.len {
    return -1
  }
  if a.len > b.len {
    return 1
  }
  0
}

pub fn eq_lit(a: &[u8], lit: str) -> bool {
  let n = lit.len
  if a.len != n {
    return false
  }
  for i in 0..n {
    if a[i] != str_byte(lit, i) {
      return false
    }
  }
  true
}

pub fn starts_with_lit(a: &[u8], lit: str) -> bool {
  let n = lit.len
  if a.len < n {
    return false
  }
  for i in 0..n {
    if a[i] != str_byte(lit, i) {
      return false
    }
  }
  true
}

pub fn ends_with_lit(a: &[u8], lit: str) -> bool {
  let n = lit.len
  if a.len < n {
    return false
  }
  let off = a.len - n
  for i in 0..n {
    if a[off + i] != str_byte(lit, i) {
      return false
    }
  }
  true
}

// How common a byte is in code and prose, higher for more common. Only used to search faster.
pub fn byte_commonness(b: u8) -> u32 {
  if b == ' ' as u8 { return 1000 }
  if b == 9u8 { return 900 }
  if b == 10u8 { return 850 }
  if b >= 'a' as u8 && b <= 'z' as u8 {
    // From e, the most common, to z.
    let order = "zjqxwkvybhgmfpuldc_oarsnite"
    return 180 + (index_str(b, order) as u32) * 20
  }
  if b == '_' as u8 { return 600 }
  if is_upper(b) { return 250 }
  320
}

// Where the least common byte of `part` is, leaving out the spot `but`. Looks at the first 64.
pub fn rare_spot(part: &[u8], but: usize) -> usize {
  let mut best: usize = 0
  let mut least: u32 = 4000
  for i in 0..min(part.len, 64usize) {
    let now = byte_commonness(part[i])
    if i != but && now < least {
      least = now
      best = i
    }
  }
  best
}

// How many places the search looks at with one count.
const FIND_BLOCK: usize = 256

// How many of the next 256 places have `x` at `p` and `y` at `q`. A plain loop: the compiler turns it into
// vector instructions.
fn pairs_ahead(a: &[u8], p: usize, q: usize, x: u8, y: u8) -> u32 {
  let mut hits: u32 = 0
  for k in 0usize..FIND_BLOCK {
    if a[p + k] == x && a[q + k] == y { hits += 1 }
  }
  hits
}

fn part_at(a: &[u8], part: &[u8], at: usize) -> bool {
  for j in 0..part.len {
    if a[at + j] != part[j] { return false }
  }
  true
}

// The first place from `from` up to `to` where `part` stands, or `to`. Eight places at a time.
fn part_near(a: &[u8], part: &[u8], from: usize, to: usize, i: usize, j: usize) -> usize {
  let ones: u64 = 0x0101010101010101
  let highs: u64 = 0x8080808080808080
  let (x, y) = ((part[i] as u64) * ones, (part[j] as u64) * ones)
  let mut at = from
  while at + 8 <= to {
    let (u, v) = (load_le64(a, at + i) ^ x, load_le64(a, at + j) ^ y)
    // A high bit is left wherever both bytes are the ones we want, and now and then above such a spot.
    let mut hit = wrapping_sub(u, ones) & wrapping_sub(v, ones) & ~(u | v) & highs
    while hit != 0 {
      let spot = at + (hit.trailing_zeros() as usize) / 8
      if part_at(a, part, spot) { return spot }
      hit = hit & (hit - 1)
    }
    at += 8
  }
  while at < to {
    if part_at(a, part, at) { return at }
    at += 1
  }
  to
}

// Like `find_part`, for many searches with one `part`: `rare` is its rarest spot, from `rare_spot`. Any spot
// gives the right answer.
pub fn find_part_by(a: &[u8], part: &[u8], from: usize, rare: usize) -> i64 {
  let n = part.len
  if from > a.len || a.len - from < n { return -1 }
  if n == 0 { return from as i64 }
  let limit = a.len - n + 1
  let mut at = from
  // The next match is often close by, so look near first. Far away, count whole blocks.
  let mut near: usize = 64
  // The second byte to look at. Far away the second rarest is worth finding.
  let mut also = if rare == 0 { n - 1 } else { 0 }
  let mut picked = false
  while at < limit {
    let to = min(limit, at + near)
    let spot = part_near(a, part, at, to, rare, also)
    if spot < to { return spot as i64 }
    at = to
    if !picked && limit - at >= FIND_BLOCK {
      also = rare_spot(part, rare)
      picked = true
    }
    let before = at
    while limit - at >= FIND_BLOCK && pairs_ahead(a, at + rare, at + also, part[rare], part[also]) == 0 {
      at += FIND_BLOCK
    }
    // Blocks that keep having the pair in them are not worth counting first.
    near = if at == before { min(near * 2, 4096usize) } else { FIND_BLOCK }
  }
  -1
}

// Where `part` first stands in `a`, looking from `from`, or -1.
pub fn find_part(a: &[u8], part: &[u8], from: usize) -> i64 {
  let n = part.len
  if n == 0 || from > a.len || a.len - from < n { return find_part_by(a, part, from, 0) }
  // Close by, looking at each spot is quicker than getting ready to search.
  let limit = a.len - n + 1
  let near = min(limit, from + 32)
  let first = part[0]
  for i in from..near {
    if a[i] == first && part_at(a, part, i) { return i as i64 }
  }
  if near == limit { return -1 }
  find_part_by(a, part, near, rare_spot(part, n))
}

pub fn find_byte(a: &[u8], target: u8) -> i64 {
  find_byte_from(a, target, 0)
}

pub fn find_byte_from(a: &[u8], target: u8, from: usize) -> i64 {
  if from >= a.len { return -1 }
  let near = min(a.len, from + 32)
  for i in from..near {
    if a[i] == target { return i as i64 }
  }
  find_part_by(a, &[target], near, 0)
}

pub fn find_str_from(a: &[u8], needle: str, from: usize) -> i64 {
  find_part(a, needle.as_bytes(), from)
}

pub fn find_str(a: &[u8], needle: str) -> i64 {
  find_str_from(a, needle, 0)
}

pub fn rfind_byte(a: &[u8], target: u8) -> i64 {
  let mut i = a.len
  while i > 0 {
    i -= 1
    if a[i] == target {
      return i as i64
    }
  }
  -1
}

pub fn last_dot(a: &[u8]) -> i64 {
  rfind_byte(a, '.' as u8)
}

pub fn contains_byte(a: &[u8], target: u8) -> bool {
  find_byte(a, target) >= 0
}

pub fn index_str(b: u8, chars: str) -> i64 {
  for i in 0..chars.len {
    if str_byte(chars, i) == b {
      return i as i64
    }
  }
  -1
}

pub fn in_str(b: u8, chars: str) -> bool {
  index_str(b, chars) >= 0
}

pub fn eq_buf(a: &tensor<u8>[0], b: &tensor<u8>[0]) -> bool {
  bytes_eq(a.as_flat(), b.as_flat())
}

// Copy `len` bytes from src[off] on to dst[at] on. Quick for short pieces too.
#inline
pub fn copy_part(dst: &mut [u8], at: usize, src: &[u8], off: usize, len: usize)
  requires at <= dst.len()
  requires len <= dst.len() - at
  requires off <= src.len()
  requires len <= src.len() - off
{
  if len > 16 {
    let to: &mut [u8] = &mut dst[at..at + len]
    to.copy_from(&src[off..off + len])
  } else if len >= 8 {
    // Two pieces of eight, overlapping when there are fewer than 16.
    let head = load_le64(src, off)
    let tail = load_le64(src, off + (len - 8))
    store_le64(dst, at, head)
    store_le64(dst, at + (len - 8), tail)
  } else {
    for i in 0..len {
      dst[at + i] = src[off + i]
    }
  }
}

// Where `target` is first found in a[from..end], or `end` if it isn't there. An empty range gives
// `from` back. Looking past the end of `a` stops the program, as a[i] would.
pub fn next_byte(a: &[u8], target: u8, from: usize, end: usize) -> usize {
  let mut i = from
  if end <= a.len {
    let ones: u64 = 0x0101010101010101
    let want = wrapping_mul(target as u64, ones)
    while i < end && end - i >= 8 {
      // A byte of x is 0 where the target is, and the lowest top bit left in m marks the first.
      let x: u64 = load_le64(a, i) ^ want
      let m: u64 = wrapping_sub(x, ones) & (!x) & 0x8080808080808080
      if m != 0 {
        return i + (((ctz64(m) as usize) >> 3) & 7)
      }
      i += 8
    }
  }
  while i < end {
    if a[i] == target {
      return i
    }
    i += 1
  }
  i
}
