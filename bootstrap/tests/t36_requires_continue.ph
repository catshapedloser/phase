fn sum_filtered(n: i64, skip_mod: i64) -> i64
  requires n >= 0
  requires skip_mod > 0
{
  let mut acc: i64 = 0
  let mut i: i64 = 0
  while i < n {
    i += 1
    if (i % skip_mod) == 0 {
      continue
    }
    acc += i
  }
  for k in 0..n {
    if (k % 2) == 0 {
      continue
    }
    acc += k * 10
  }
  return acc
}

#test
fn test_sum_filtered() {
  assert sum_filtered(10, 3) == 287
  assert sum_filtered(0, 2) == 0
}

fn main() -> i64 {
  return sum_filtered(20, 3)
}
