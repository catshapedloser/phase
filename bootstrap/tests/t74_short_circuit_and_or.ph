fn bump(counter: &mut [i64]) -> bool {
  counter[0] = counter[0] + 1
  true
}

pub fn main() -> i64 {
  region r {
    let c = alloc<i64>(2) in r
    c[0] = 0
    // Short-circuit must skip bump(c)
    let a: bool = (1 == 2) && bump(c)
    let b: bool = (1 == 1) || bump(c)
    // Division-by-zero guards must short-circuit safely
    let d: i64 = 0
    let g1: bool = (d != 0) && ((100 / d) > 5)
    let g2: bool = (d == 0) || ((100 / d) > 5)
    // Nested short-circuit that SHOULD call bump(c) once
    let n1: bool = (1 == 1) && ((1 == 2) || bump(c))
    // Short-circuit inside if-expr and while loop with continue
    let mut i: i64 = 0
    let mut acc: i64 = 0
    while i < 6 {
      i += 1
      let skip: i64 = if (i == 2 || i == 4) && (i > 0) { 1 } else { 0 }
      if skip == 1 { continue }
      acc += i
    }
    // acc = 1 + 3 + 5 + 6 = 15, c[0] = 1
    if !a && b && !g1 && g2 && n1 && c[0] == 1 && acc == 15 {
      return 74
    }
    return 1
  }
}
