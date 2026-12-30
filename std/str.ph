// std/str.ph: Pure safe Phase string and numeric parsing helpers.
use std::bytes::{hex_val, bytes_eq, eq_lit};
use std::text_err::{ParseErr, int_check, float_check};

pub fn str_len(s: str) -> usize {
  s.len
}

pub fn str_eq_bytes(s: str, b: &[u8]) -> bool {
  eq_lit(b, s)
}

pub fn parse_int_base(s: &[u8], base: i64) -> i64 {
  let mut i: usize = 0
  let n = s.len
  while i < n && (s[i] == ' ' || (s[i] >= '\t' && s[i] <= '\r')) {
    i += 1
  }
  let mut neg = false
  if i < n {
    if s[i] == '-' {
      neg = true
      i += 1
    } else if s[i] == '+' {
      i += 1
    }
  }
  let mut acc: i64 = 0
  while i < n {
    let d = hex_val(s[i])
    if d < 0 || d >= base {
      break
    }
    acc = acc * base + d
    i += 1
  }
  if neg { -acc } else { acc }
}

pub fn parse_int(s: &[u8]) -> i64 {
  parse_int_base(s, 10)
}

// Parse a leading decimal, preserving the existing prefix semantics (e.g.
// "2.5kg" reads as 2.5). Use is_valid_float when the whole field must match.
// Round once to binary64, nearest with ties to even. Bounds, carries and
// cached powers follow the Phase compiler's decimal reader in phasec_self.ph.
pub fn parse_float(s: &[u8]) -> f64 {
  let mut valid = false
  __phase_std_str_exact(s, false, &mut valid)
}

// Accept a complete finite decimal. No accepted prefix on bad input, no
// change to the destination on failure. Signed zero and underflow are valid.
pub fn try_float(s: &[u8], value: &mut f64) -> bool {
  let mut valid = false
  let v = __phase_std_str_exact(s, true, &mut valid)
  if !valid { return false }
  *value = v
  true
}

// Read up to 19 leading digits. If the input is longer, the two
// adjacent prefixes bound it. Accept only if both round alike.
// 24 rows cover decimal powers q from -342 to 308. With b = 28*j-342
// and k(t) = floor(log2(10^t)), each pair is the high and low words
// of floor(10^b * 2^(127-k(b))). The shift (217706*t)>>16 agrees with
// k(t) at every integer here. The remaining power of five fits in u64.
//
// For B=2^64 and x=sig<<z, p=5^(q-b)*2^(63-k(q)+k(b)+q-b),
// H=x*p*(top+(bottom+fraction)/B)/B^2 is the magnitude in units
// of 2^(k(q)+2-z). The coarse h drops less than three of these units.
// Near halfway, recover the carries into h and a second word mid.
// In that word the discarded terms are two fractional products,
// c*bottom/B^2 and x*p*fraction/B^2, together strictly below four.
// A possible carry into a tie or an exact tie uses the slow path.
fn __phase_std_str_scale(sig: u64, q: i64) -> u64 {
  // Call each typed local by value. A plain name in call position may
  // resolve to a function with the same spelling in the importing app.
  let leading = |x: u64| {
    let mut v = x
    let mut n = 0u64
    if v < (1u64 << 32u64) { v = v << 32u64; n += 32u64 }
    if v < (1u64 << 48u64) { v = v << 16u64; n += 16u64 }
    if v < (1u64 << 56u64) { v = v << 8u64; n += 8u64 }
    if v < (1u64 << 60u64) { v = v << 4u64; n += 4u64 }
    if v < (1u64 << 62u64) { v = v << 2u64; n += 2u64 }
    if v < (1u64 << 63u64) { n += 1u64 }
    if x == 0u64 { 64u64 } else { n }
  }
  let mul_lo = |x: u64, y: u64| {
    let m = 0xffffffffu64
    let p = (x & m) * (y & m)
    let cross = (((x >> 32u64) * (y & m)) & m) + (((y >> 32u64) * (x & m)) & m)
    ((((p >> 32u64) + cross) & m) << 32u64) | (p & m)
  }
  let add_lo = |x: u64, y: u64| {
    let room = 0xffffffffffffffffu64 - x
    if y > room { y - room - 1u64 } else { x + y }
  }
  let mul_hi = |x: u64, y: u64| {
    let mask = 0xffffffffu64
    let xh = x >> 32u64
    let yh = y >> 32u64
    let xl = x & mask
    let yl = y & mask
    let a = xh * yl + ((xl * yl) >> 32u64)
    let b = xl * yh + (a & mask)
    xh * yh + (a >> 32u64) + (b >> 32u64)
  }
  let row = (342+q)/28
  let mut top = 0u64
  match row {
    0 => { top = 0xeef453d6923bd65au64 },
    1 => { top = 0xf148440a256e2c76u64 },
    2 => { top = 0xf3a20279ed56d48au64 },
    3 => { top = 0xf6019da07f549b2bu64 },
    4 => { top = 0xf867241c8cc6d4c0u64 },
    5 => { top = 0xfad2a4b13d1b5d6cu64 },
    6 => { top = 0xfd442e4688bd304au64 },
    7 => { top = 0xffbbcfe994e5c61fu64 },
    8 => { top = 0x811ccc668829b887u64 },
    9 => { top = 0x825ecc24c873782fu64 },
    10 => { top = 0x83a3eeeef9153e89u64 },
    11 => { top = 0x84ec3c97da624ab4u64 },
    12 => { top = 0x8637bd05af6c69b5u64 },
    13 => { top = 0x878678326eac9000u64 },
    14 => { top = 0x88d8762bf324cd0fu64 },
    15 => { top = 0x8a2dbf142dfcc7abu64 },
    16 => { top = 0x8b865b215899f46cu64 },
    17 => { top = 0x8ce2529e2734bb1du64 },
    18 => { top = 0x8e41ade9fbebc27du64 },
    19 => { top = 0x8fa475791a569d10u64 },
    20 => { top = 0x910ab1d4db9914a0u64 },
    21 => { top = 0x92746b9be2f8552cu64 },
    22 => { top = 0x93e1ab8252f33b45u64 },
    _ => { top = 0x95527a5202df0ccbu64 }
  }
  let b = row*28-342
  let r = q-b
  let mut five = 1u64
  for i in 0..r { five *= 5u64 }
  let k = (217706*q)>>16
  let p = five << ((63-k+((217706*b)>>16)+r) as u64)
  let z = ({ leading })(sig)
  let x = sig<<z
  let a = ({ mul_hi })(x,p)
  let mut h = ({ mul_hi })(a,top)
  let e = k+2-(z as i64)
  let mut n = 11-(({ leading })(h) as i64)
  if n+e < -1074 { n = -1074-e }
  if n >= 64 { return 0u64 }
  let t = (n-1) as u64
  let half = 1u64<<t
  let mask = half|(half-1u64)
  let mut rem = h & mask
  if rem <= half && rem+2u64 >= half {
    let mut bottom = 0u64
    match row {
      0 => { bottom = 0x113faa2906a13b3fu64 },
      1 => { bottom = 0xc00670ea43ca250du64 },
      2 => { bottom = 0x6b43527578c1110fu64 },
      3 => { bottom = 0x7e2a53a146606a48u64 },
      4 => { bottom = 0xc30163d203c94b62u64 },
      5 => { bottom = 0x796b805720085f81u64 },
      6 => { bottom = 0x908f4a166d1da663u64 },
      7 => { bottom = 0xfdf17746497f7052u64 },
      8 => { bottom = 0x0806357d5a3f525fu64 },
      9 => { bottom = 0x8ed400668c0c28c8u64 },
      10 => { bottom = 0x1953cf68300424acu64 },
      11 => { bottom = 0xbd5af13bef0b113eu64 },
      12 => { bottom = 0xa63f9a49c2c1b10fu64 },
      13 => { bottom = 0x0000000000000000u64 },
      14 => { bottom = 0xa5880a69fb6ac800u64 },
      15 => { bottom = 0x6e3569326c784337u64 },
      16 => { bottom = 0xbd79e0d20082ee74u64 },
      17 => { bottom = 0x1899e4a65f58660cu64 },
      18 => { bottom = 0x14588f13be847307u64 },
      19 => { bottom = 0xf96e017d694487bcu64 },
      20 => { bottom = 0x1d9c9892400a22a2u64 },
      21 => { bottom = 0x32fd3cf5b4e49bb4u64 },
      22 => { bottom = 0xcabb90e5c942b503u64 },
      _ => { bottom = 0x0f37801e0c43ebc8u64 }
    }
    let c = ({ mul_lo })(x,p)
    let t0 = ({ mul_lo })(a, top)
    let t1 = ({ add_lo })(t0, ({ mul_hi })(c,top))
    let mid = ({ add_lo })(t1, ({ mul_hi })(a,bottom))
    if t1 < t0 { h += 1u64 }
    if mid < t1 { h += 1u64 }
    rem = h & mask
    if (rem == half-1u64 && mid > 0xfffffffffffffffcu64) || (rem == half && mid == 0u64) {
      return 0xffffffffffffffffu64
    }
    if rem == half { rem += 1u64 }
  }
  (((e+n+1074) as u64)<<52u64)+(h>>(n as u64))+(if rem>half {1u64} else {0u64})
}

// Use the decimal grammar here, even in apps with their own is_digit or is_space.
// Syntax and range errors travel separately from the numeric result.
// Prefix callers may still read infinity. Whole-field callers check valid.
fn __phase_std_str_exact(s: &[u8], whole: bool, valid: &mut bool) -> f64 {
  *valid = true
  let mut i: usize = 0
  while i < s.len && (s[i] == ' ' || (s[i] >= '\t' && s[i] <= '\r')) { i += 1 }
  let neg = i < s.len && s[i] == '-'
  if neg || (i < s.len && s[i] == '+') { i += 1 }
  let start = i
  let mut first = i
  let mut point = s.len
  let mut sig = 0u64
  let mut digits = 0i64
  while i < s.len {
    let c = s[i]
    if c == '.' && point == s.len {
      point = i
    } else if c >= '0' && c <= '9' {
      if digits == 0 && c != '0' { first = i }
      if digits != 0 || c != '0' {
        if digits < 19 { sig = sig * 10u64 + ((c - ('0' as u8)) as u64) }
        digits += 1
      }
    } else { break }
    i += 1
  }
  if whole && (i == start || (point == start && i == start + 1)) {
    *valid = false
    return 0.0
  }
  if !whole && digits == 0 { return if neg { -0.0 } else { 0.0 } }
  let stop = i
  let mut exponent = if point < i { -((i - point - 1) as i64) } else { 0i64 }
  if i < s.len && (s[i] == 'e' || s[i] == 'E') {
    i += 1
    let minus = i < s.len && s[i] == '-'
    if minus || (i < s.len && s[i] == '+') { i += 1 }
    let exp_start = i
    let mut power = 0i64
    while i < s.len && (s[i] >= '0' && s[i] <= '9') {
      // Once even a point at the far end cannot cancel the exponent,
      // ignore its magnitude. Never loop once per power of ten.
      if power > (s.len as i64) + 324 {
        if whole { while i < s.len && (s[i] >= '0' && s[i] <= '9') { i += 1 } }
        break
      }
      power = 10 * power + ((s[i] - ('0' as u8)) as i64)
      i += 1
    }
    if whole && i == exp_start { *valid = false; return 0.0 }
    if minus { exponent -= power } else { exponent += power }
  }
  if whole {
    while i < s.len && (s[i] == ' ' || (s[i] >= '\t' && s[i] <= '\r')) { i += 1 }
    if i != s.len { *valid = false; return 0.0 }
    if digits == 0 { return if neg { -0.0 } else { 0.0 } }
  }
  let order = exponent + digits - 1
  if order < -324 { return if neg { -0.0 } else { 0.0 } }
  if order > 308 {
    *valid = false
    return if neg { -1e308 * 2.0 } else { 1e308 * 2.0 }
  }
  if digits <= 16 && sig <= 9007199254740992u64 && exponent >= -22 && exponent <= 22 {
    let mut value = sig as f64
    // Clinger's fast path. Both operands are exactly representable.
    let mut scale = 1.0
    let power = if exponent < 0 { -exponent } else { exponent }
    for j in 0..power { scale *= 10.0 }
    if exponent < 0 { value /= scale } else { value *= scale }
    return if neg { -value } else { value }
  }
  let q = if digits > 19 { order - 18 } else { exponent }
  let mut bits = __phase_std_str_scale(sig, q)
  if bits == 0xffffffffffffffffu64 || (digits > 19 && __phase_std_str_scale(sig + 1u64, q) != bits) {
    // The midpoint between two binary64 numbers has at most 1,075 places
    // after the point. Keep 35 base-10^9 words for the integer part and 120
    // more for the fraction. Any remaining nonzero digit breaks an exact tie.
    // A fixed stack buffer keeps the arena runtime out of otherwise tiny apps.
    let mut a: [i64; 155] = [
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]
    let mut pos = (314 - order) as usize
    let mut sticky = false
    for i in first..stop {
      if s[i] == '.' { continue }
      let d = ((s[i] - ('0' as u8)) as i64)
      if pos >= 1395 {
        if d != 0 { sticky = true }
      } else {
        let mut v = d
        for j in (pos%9)..8usize { v *= 10 }
        a[pos/9] += v
        pos += 1
      }
    }
    let mut e = 0i64
    let mut head = (314-order) as usize / 9
    let mut tail = (pos+8)/9
    while head < 34 || a[34] > 1 {
      let mut n = 29i64
      if head == 34 {
        n = 0
        let mut upper = a[34]
        while upper > 1 { n += 1; upper = upper >> 1 }
      }
      e += n
      if e > 1023 {
        *valid = false
        return if neg { -1e308 * 2.0 } else { 1e308 * 2.0 }
      }
      let mask = (1i64<<n)-1
      let mut carry = 0i64
      let mut j = head
      while j < tail || (carry != 0 && j < 155) {
        let v = carry*1000000000 + a[j]
        a[j] = v >> n
        carry = v & mask
        j += 1
      }
      tail = j
      if carry != 0 { sticky = true }
      if head < 34 && a[head] == 0 { head += 1 }
    }
    let mut m = a[34]
    while m < 4503599627370496 && e > -1074 {
      let mut n = 29i64
      if m != 0 {
        while n > 1 && m > (9007199254740991 >> n) { n -= 1 }
      } else if a[35] != 0 {
        while n > 1 && a[35] > (1073741823 >> n) { n -= 1 }
      }
      if n > e+1074 { n = e+1074 }
      let mut carry = 0i64
      let mut j = tail
      while j > 35 {
        j -= 1
        let v = (a[j]<<n)+carry
        a[j] = v%1000000000
        carry = v/1000000000
      }
      m = (m<<n)+carry
      e -= n
    }
    if a[35] == 500000000 {
      for j in 36usize..tail { if a[j] != 0 { sticky = true; break } }
    }
    if a[35] > 500000000 || (a[35] == 500000000 && (sticky || m%2 != 0)) { m += 1 }
    bits = (m + ((e+1074)<<52)) as u64
  }

  // The significand has already been rounded to at most 53 bits. Restoring
  // its power of two is exact. Every intermediate is representable, even
  // for subnormals. The final factor can be as small as 2^-1024.
  let biased = (bits >> 52u64) as i64
  if biased >= 2047 {
    *valid = false
    return if neg { -1e308 * 2.0 } else { 1e308 * 2.0 }
  }
  let fraction = bits & 0x000fffffffffffffu64
  let mut v = if biased == 0 { fraction as f64 } else { (fraction | 0x0010000000000000u64) as f64 }
  let shift = if biased == 0 { -1074i64 } else { biased - 1075 }
  let mut n = if shift < 0 { -shift } else { shift }
  let mut scale = if shift < 0 { 0.5 } else { 2.0 }
  while n != 0 {
    if n % 2 != 0 { v *= scale }
    n = n >> 1
    if n > 0 { scale *= scale }
  }
  if neg { -v } else { v }
}

pub fn is_valid_float(s: &[u8]) -> bool {
  let mut i: usize = 0
  let n = s.len
  while i < n && (s[i] == ' ' || (s[i] >= '\t' && s[i] <= '\r')) {
    i += 1
  }
  if i >= n {
    return false
  }
  if s[i] == '-' || s[i] == '+' {
    i += 1
  }
  let mut saw_digit = false
  while i < n && (s[i] >= '0' && s[i] <= '9') {
    saw_digit = true
    i += 1
  }
  if i < n && s[i] == '.' {
    i += 1
    while i < n && (s[i] >= '0' && s[i] <= '9') {
      saw_digit = true
      i += 1
    }
  }
  if !saw_digit {
    return false
  }
  if i < n && (s[i] == 'e' || s[i] == 'E') {
    i += 1
    if i < n && (s[i] == '-' || s[i] == '+') {
      i += 1
    }
    let mut saw_exp = false
    while i < n && (s[i] >= '0' && s[i] <= '9') {
      saw_exp = true
      i += 1
    }
    if !saw_exp {
      return false
    }
  }
  while i < n && (s[i] == ' ' || (s[i] >= '\t' && s[i] <= '\r')) {
    i += 1
  }
  i == n
}

pub fn parse_f64(s: &[u8]) -> f64 {
  let mut valid = false
  __phase_std_str_exact(s, false, &mut valid)
}

// Read a fixed-point decimal directly into integer units (2 places for cents).
// Extra fractional digits are discarded toward zero. Reject malformed text and
// overflow without touching the caller's value.
pub fn parse_fixed(s: &[u8], places: usize, value: &mut i64) -> bool {
  __phase_std_str_units(s, places, true, value)
}

// Accept only a whole signed integer. No numeric prefixes, wrapped overflow
// or partly consumed fields. On failure the caller keeps its previous value.
pub fn try_int(s: &[u8], value: &mut i64) -> bool {
  __phase_std_str_units(s, 0, false, value)
}

fn __phase_std_str_units(s: &[u8], places: usize, allow_point: bool, value: &mut i64) -> bool {
  if places > 18 { return false }
  let mut i: usize = 0
  while i < s.len && (s[i] == ' ' || (s[i] >= '\t' && s[i] <= '\r')) { i += 1 }
  let neg = i < s.len && s[i] == '-'
  if neg || (i < s.len && s[i] == '+') { i += 1 }
  let limit = if neg { 0x8000000000000000u64 } else { 0x7fffffffffffffffu64 }
  let mut mag = 0u64
  let mut point = false
  let mut seen = false
  let mut fraction: usize = 0
  while i < s.len {
    let c = s[i]
    if allow_point && c == '.' && !point {
      point = true
    } else if c >= '0' && c <= '9' {
      seen = true
      if !point || fraction < places {
        let digit = (c - ('0' as u8)) as u64
        if mag > (limit - digit) / 10u64 { return false }
        mag = mag * 10u64 + digit
        if point { fraction += 1 }
      }
    } else { break }
    i += 1
  }
  while i < s.len && (s[i] == ' ' || (s[i] >= '\t' && s[i] <= '\r')) { i += 1 }
  if !seen || i != s.len { return false }
  while fraction < places {
    if mag > limit / 10u64 { return false }
    mag *= 10u64
    fraction += 1
  }
  *value = if neg && mag > 0u64 { -((mag - 1u64) as i64) - 1 } else { mag as i64 }
  true
}

// Format signed integer units without converting through a float. This works
// for the entire i64 range, including the most negative value.
pub fn format_fixed(value: i64, places: usize) -> tensor<u8>[0]
    requires places <= 18
{
  let mut mag = if value < 0 { ((-(value + 1)) as u64) + 1u64 } else { value as u64 }
  let mut tmp = mag
  let mut digits: usize = 1
  while tmp >= 10u64 {
    tmp = tmp / 10u64
    digits += 1
  }
  if digits <= places { digits = places + 1 }
  let n = digits + (if places != 0 { 1usize } else { 0usize }) + (if value < 0 { 1usize } else { 0usize })
  let mut buf = tensor<u8>[n](0)
  let mut pos = n
  for i in 0..digits {
    if i == places && i != 0 {
      pos -= 1
      buf[pos] = '.' as u8
    }
    pos -= 1
    buf[pos] = ('0' as u8) + ((mag % 10u64) as u8)
    mag = mag / 10u64
  }
  if value < 0 { buf[0] = '-' as u8 }
  buf
}

pub fn parse_int_err(s: &[u8]) -> ParseErr {
  int_check(s)
}

pub fn parse_float_err(s: &[u8]) -> ParseErr {
  float_check(s)
}
