// Verbatim self-hosted IR emitter string/integer buffer builders (ir_push_str + ir_push_i64 + ir_fnv).

pub fn ir_push_u8(out: &mut [u8], pos: &mut [usize], cap: usize, b: u8) {
  let p = pos[0]
  if p < cap {
    out[p] = b
    pos[0] = p + 1
  }
}

pub fn ir_push_str(out: &mut [u8], pos: &mut [usize], cap: usize, s: str) {
  let n = s.len
  for i in 0..n {
    ir_push_u8(out, pos, cap, str_byte(s, i))
  }
}

pub fn ir_push_i64(out: &mut [u8], pos: &mut [usize], cap: usize, v: i64) {
  if v == 0 {
    ir_push_u8(out, pos, cap, 48u8)
    return
  }
  let mut x: i64 = v
  if x < 0 {
    ir_push_u8(out, pos, cap, 45u8)
    x = 0 - x
  }
  region d {
    let digs = alloc<u8>(24) in d
    let mut n: usize = 0
    while x > 0 {
      digs[n] = (48 + (x % 10)) as u8
      x = x / 10
      n += 1
    }
    while n > 0 {
      n -= 1
      ir_push_u8(out, pos, cap, digs[n])
    }
  }
}

pub fn ir_fnv(out: &[u8], len: usize) -> i64 {
  let mut h: i64 = 2166136261
  for i in 0..len {
    h = ((h ^ (out[i] as i64)) * 16777619) & 2147483647
  }
  h
}

pub fn main() -> i64 {
  region em {
    let out = alloc<u8>(256) in em
    let pos = alloc<usize>(2) in em
    pos[0] = 0
    ir_push_str(out, pos, 256, "define i64 @ph_main() {\nentry:\n  ret i64 ")
    ir_push_i64(out, pos, 256, -4207)
    ir_push_str(out, pos, 256, "\n}\n")
    let h: i64 = ir_fnv(out, pos[0])
    assert pos[0] == 49
    (h & 1048575) + (pos[0] as i64)
  }
}
