// Test 46: IEEE-754 math builtins (sqrt, floor, ceil, round, fabs, abs/min/max on f64, sin/cos/exp/log) and par reduce(+, ...) / par reduce(*, ...)

pub fn dot_par(a: &[f64], b: &[f64]) -> f64
  requires a.len == b.len
{
  par reduce(+, 0.0) for i in 0..a.len {
    a[i] * b[i]
  }
}

pub fn prod_par(n: i64) -> i64
  requires n >= 1
{
  par reduce(*, 1) for i in 1..n {
    i
  }
}

#test
fn test_math_and_par_reduce() {
  assert((sqrt(81.0) as i64) == 9)
  assert((floor(7.9) as i64) == 7)
  assert((ceil(7.1) as i64) == 8)
  assert((round(7.6) as i64) == 8)
  assert((fabs(-12.5) as i64) == 12)
  assert((abs(-15.0) as i64) == 15)
  assert((min(3.5, 9.25) as i64) == 3)
  assert((max(3.5, 9.25) as i64) == 9)
  assert((cos(0.0) as i64) == 1)
  assert((exp(0.0) as i64) == 1)
  assert((log(1.0) as i64) == 0)
  assert((sin(0.0) as i64) == 0)
  assert(prod_par(6) == 120)

  region r {
    let mut a = alloc<f64>(4usize) in r
    let mut b = alloc<f64>(4usize) in r
    a[0] = 2.0; a[1] = 3.0; a[2] = 4.0; a[3] = 5.0
    b[0] = 10.0; b[1] = 20.0; b[2] = 30.0; b[3] = 40.0
    // 20 + 60 + 120 + 200 = 400
    assert((dot_par(a, b) as i64) == 400)
  }
}

pub fn main() -> i64 {
  region r {
    let mut a = alloc<f64>(4usize) in r
    let mut b = alloc<f64>(4usize) in r
    a[0] = 2.0; a[1] = 3.0; a[2] = 4.0; a[3] = 5.0
    b[0] = 10.0; b[1] = 20.0; b[2] = 30.0; b[3] = 40.0
    let d = dot_par(a, b)
    let p = prod_par(6)
    let m = sqrt(144.0) + floor(5.9) + ceil(2.1) + fabs(-3.0) + max(4.0, 10.0)
    // d=400, p=120, m=12+5+3+3+10=33 -> 553
    (d as i64) + p + (m as i64)
  }
}
