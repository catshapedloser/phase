// String literals + escapes, s.len, str_byte(s, i), slice .len, if-expressions, and assert.

pub fn hash_str(s: str) -> i64 {
  let n: usize = s.len
  let mut h: i64 = 2166136261
  for i in 0..n {
    let b: i64 = str_byte(s, i) as i64
    h = ((h ^ b) * 16777619) & 2147483647
  }
  h
}

pub fn sum_slice_len(arr: &[i64]) -> i64 {
  let n: usize = arr.len
  let mut acc: i64 = 0
  for i in 0..n {
    let v: i64 = if (i & 1) == 0 { arr[i] } else { arr[i] * 2 }
    acc += v
  }
  acc + (n as i64)
}

pub fn main() -> i64 {
  region r {
    let buf = alloc<i64>(8) in r
    for i in 0..8 {
      buf[i] = (i as i64) + 1
    }
    let s1: i64 = hash_str("phase\n\"ok\"\\")
    let s2: i64 = sum_slice_len(buf)
    let bonus: i64 = if s2 > 50 { 100 } else { 10 }
    assert bonus == 100
    assert buf.len == 8
    (s1 & 1048575) + s2 + bonus
  }
}
