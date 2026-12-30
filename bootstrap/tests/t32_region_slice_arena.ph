// Self-hosted compiler arena/slice parity test:
// exercises region, alloc<T>(N) in reg, &[i64] / &mut [i64] / &[u8] slice params,
// indexing a[i], indexed assignment a[i] = v / += / -=, break, void fn with bare return;.

pub fn fnv_word(h: i64, v: i64) -> i64 {
  let mut acc: i64 = (h ^ (v & 255)) * 16777619
  acc = acc & 2147483647
  acc = (acc ^ ((v >> 8) & 255)) * 16777619
  acc & 2147483647
}

pub fn token_checksum(tok_kind: &[i64], tok_val: &[i64], ntok: usize) -> i64 {
  let mut h: i64 = 2166136261
  for i in 0..ntok {
    h = fnv_word(h, tok_kind[i])
    h = fnv_word(h, tok_val[i])
  }
  h & 1073741823
}

pub fn span_eq_span(src: &[u8], s1: usize, l1: usize, s2: usize, l2: usize) -> i64 {
  if l1 != l2 { return 0 }
  for i in 0..l1 {
    if src[s1 + i] != src[s2 + i] {
      return 0
    }
  }
  1
}

pub fn fill_tokens(tok_kind: &mut [i64], tok_val: &mut [i64], state: &mut [i64], limit: usize) {
  for i in 0..limit {
    if i >= 12 {
      state[1] = i as i64
      break
    }
    tok_kind[i] = (i as i64) + 10
    tok_val[i] = ((i as i64) * 7 + 3) ^ 5
    state[0] += 1
  }
  if state[0] == 12 {
    return
  }
  state[0] = 999
}

pub fn main() -> i64 {
  region arena {
    let tok_kind = alloc<i64>(32) in arena
    let tok_val = alloc<i64>(32) in arena
    let state = alloc<i64>(4) in arena
    fill_tokens(tok_kind, tok_val, state, 20)

    let bytes = alloc<u8>(16) in arena
    for i in 0..4 {
      bytes[i] = (65 + i) as u8
      bytes[i + 4] = (65 + i) as u8
      bytes[i + 8] = (70 + i) as u8
    }
    let eq1: i64 = span_eq_span(bytes, 0, 4, 4, 4)
    let eq2: i64 = span_eq_span(bytes, 0, 4, 8, 4)

    tok_val[2] += 100
    tok_val[5] -= 7
    let crc: i64 = token_checksum(tok_kind, tok_val, state[0] as usize)
    (crc & 1048575) + state[0] * 100 + state[1] * 10 + eq1 * 3 + eq2
  }
}
