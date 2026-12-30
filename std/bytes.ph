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

pub fn find_byte(a: &[u8], target: u8) -> i64 {
  for i in 0..a.len {
    if a[i] == target {
      return i as i64
    }
  }
  -1
}

pub fn find_byte_from(a: &[u8], target: u8, from: usize) -> i64 {
  if from >= a.len {
    return -1
  }
  for i in from..a.len {
    if a[i] == target {
      return i as i64
    }
  }
  -1
}

pub fn find_str_from(a: &[u8], needle: str, from: usize) -> i64 {
  let n = needle.len
  if n == 0 {
    return if from <= a.len { from as i64 } else { -1 }
  }
  if from >= a.len || a.len - from < n {
    return -1
  }
  let limit = a.len - n + 1
  let first = str_byte(needle, 0)
  for i in from..limit {
    if a[i] == first {
      let mut ok = true
      for j in 1..n {
        if a[i + j] != str_byte(needle, j) {
          ok = false
          break
        }
      }
      if ok {
        return i as i64
      }
    }
  }
  -1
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

