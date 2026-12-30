fn mod_pow(base: i64, exp: i64, modulus: i64) -> i64 {
  let mut result: i64 = 1
  let mut b: i64 = base % modulus
  let mut e: i64 = exp
  while e > 0 {
    if e % 2 == 1 {
      result = (result * b) % modulus
    }
    b = (b * b) % modulus
    e = e / 2
  }
  return result
}

fn main() -> i64 {
  return mod_pow(3, 13, 1000)
}
