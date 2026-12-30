// Test 40: Implicit tail-expression if / else if / else chains and nested region/match tail returns
pub fn grade(score: i64) -> i64 {
  if score >= 90 {
    4
  } else if score >= 80 {
    3
  } else if score >= 70 {
    2
  } else if score >= 60 {
    1
  } else {
    0
  }
}

pub fn region_branch(k: i64) -> i64 {
  region r {
    let mut a = alloc<i64>(3usize) in r
    a[0] = 10
    a[1] = 20
    a[2] = 30
    if k < 0 {
      a[0]
    } else if k == 0 {
      match a[1] {
        20 => 200,
        _ => 0
      }
    } else {
      a[2] * k
    }
  }
}

#test
fn test_tail_if_chains() {
  assert(grade(95) == 4)
  assert(grade(82) == 3)
  assert(grade(70) == 2)
  assert(grade(61) == 1)
  assert(grade(40) == 0)
  assert(region_branch(-1) == 10)
  assert(region_branch(0) == 200)
  assert(region_branch(5) == 150)
}

pub fn main() -> i64 {
  // (4 + 3 + 2 + 1 + 0) + (10 + 200 + 150) = 10 + 360 = 370
  grade(95) + grade(82) + grade(70) + grade(61) + grade(40) + region_branch(-1) + region_branch(0) + region_branch(5)
}
