fn triangular_sum(n: i64) -> i64 {
  let mut acc: i64 = 0
  let mut i: i64 = 1
  while i <= n {
    let mut j: i64 = 1
    while j <= i {
      acc = acc + j
      j = j + 1
    }
    i = i + 1
  }
  return acc
}

fn main() -> i64 {
  return triangular_sum(10)
}
