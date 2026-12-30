// Test 43: Fixed-size array literals [e0, e1, ...], .len, slice passing, and parameterized attributes (#tile(64))

#simd
#tile(64)
pub fn weighted_dot(xs: &[i64], ws: &[i64]) -> i64
  requires xs.len == ws.len
{
  let mut acc: i64 = 0
  for i in 0usize..xs.len {
    acc += xs[i] * ws[i]
  }
  acc
}

#test
fn test_array_lit_and_attrs() {
  let a: [i64; 5] = [10, 20, 30, 40, 50]
  let b: [i64; 5] = [1, 2, 3, 4, 5]
  assert(a.len == 5usize)
  assert(b.len == 5usize)
  // 10 + 40 + 90 + 160 + 250 = 550
  assert(weighted_dot(&a, &b) == 550)

  let mut c: [i64; 4] = [a[0] + 5, a[1] + 5, a[2] + 5, a[3] + 5]
  c[3] += 100
  // 15 + 25 + 35 + 145 = 220
  let mut s: i64 = 0
  for i in 0usize..c.len {
    s += c[i]
  }
  assert(s == 220)
}

pub fn main() -> i64 {
  let vals: [i64; 6] = [100, 200, 300, 400, 200, 137]
  let ones: [i64; 6] = [1, 1, 1, 1, 1, 1]
  // sum = 1337
  weighted_dot(&vals, &ones)
}
