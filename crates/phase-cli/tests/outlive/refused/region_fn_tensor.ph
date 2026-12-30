fn mk(v: u8) in r -> tensor<u8>[64] { tensor<u8>[64](v) }
fn main() -> i32 {
  let n = cli_arg_count() as usize
  let mut t = tensor<u8>[64](1)
  region a { t = mk((n + 64) as u8) in a }
  region b {
    let w = alloc<u8>(64 * n) in b
    for j in 0..w.len { w[j] = 90 }
    println("{t[n]} {w[1]}")
  }
  0
}
