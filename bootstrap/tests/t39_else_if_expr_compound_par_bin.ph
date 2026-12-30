// Test 39: Binary 0b literals, *= and /= compound assignments, chained else-if expressions, and par for
pub fn bucket(x: i64) -> i64 {
  let res: i64 = if x < 0 { -10 } else if x == 0 { 0 } else if x < 10 { 25 } else { 100 }
  res
}

#test
fn test_bin_compound_elseif_par() {
  assert(0b1010_0101 == 165)
  assert(0B1111 == 15)
  let mut v: i64 = 3
  v *= 14
  v /= 6
  assert(v == 7)
  assert(bucket(-5) == -10)
  assert(bucket(0) == 0)
  assert(bucket(4) == 25)
  assert(bucket(42) == 100)
}

pub fn main() -> i64 {
  let mut acc: i64 = 0b1010_0101
  acc *= 2
  acc /= 3
  // acc = 165 * 2 / 3 = 110
  region r {
    let mut a = alloc<i64>(5usize) in r
    par for i in 0usize..5usize {
      a[i] = (i as i64) + 1
    }
    par for i in 0usize..5usize {
      a[i] *= 10
      a[i] /= 2
    }
    // a = [5, 10, 15, 20, 25], sum = 75
    let mut s: i64 = 0
    for i in 0usize..5usize { s += a[i] }
    // 110 + 75 + (-10 + 0 + 25 + 100) = 185 + 115 = 300
    acc + s + bucket(-3) + bucket(0) + bucket(7) + bucket(99)
  }
}
