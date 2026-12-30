// Test 44: Subslice expressions &buf[start..end] and let x = region r { ...; tail } bindings

pub fn sum_slice(s: &[i64]) -> i64 {
  let mut acc: i64 = 0
  for i in 0usize..s.len {
    acc += s[i]
  }
  acc
}

#test
fn test_subslice_and_region_let() {
  let r1: i64 = region a {
    let data: [i64; 6] = [10, 20, 30, 40, 50, 60]
    let mid: &[i64] = &data[1usize..5usize]
    assert(mid.len == 4usize)
    assert(mid[0] == 20)
    assert(mid[3] == 50)
    let inner: &[i64] = &mid[1usize..3usize]
    assert(inner.len == 2usize)
    // mid sum = 140, inner sum = 70 -> 210
    sum_slice(mid) + sum_slice(inner)
  }
  assert(r1 == 210)

  let r2: i64 = region b {
    let mut buf = alloc<i64>(5usize) in b
    for i in 0usize..5usize {
      buf[i] = ((i as i64) + 1) * 100
    }
    // buf = [100, 200, 300, 400, 500]; &buf[2..5] = [300, 400, 500] -> 1200
    sum_slice(&buf[2usize..5usize])
  }
  assert(r2 == 1200)
}

pub fn main() -> i64 {
  let p1: i64 = region r1 {
    let xs: [i64; 5] = [5, 15, 25, 35, 45]
    // &xs[1..4] = [15, 25, 35] -> 75
    sum_slice(&xs[1usize..4usize])
  }
  let p2: i64 = region r2 {
    let mut ys = alloc<i64>(4usize) in r2
    ys[0] = 100; ys[1] = 200; ys[2] = 300; ys[3] = 250
    // &ys[0..4] -> 850
    sum_slice(&ys[0usize..4usize])
  }
  // 75 + 850 = 925
  p1 + p2
}
