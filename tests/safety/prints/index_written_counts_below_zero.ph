// prints: 100 0 1 2 100 0 1 2
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  for i in 0..4 {
    a[i] = 1i64
    let j = i - 1
    if j >= 0 { print_i64(j as i64) } else { print_i64(100i64) }
  }
  region r {
    let b = alloc<i64>(8usize) in r
    for i in 0..4 {
      b[i] = 1i64
      let j = i - 1
      if j >= 0 { print_i64(j as i64) } else { print_i64(100i64) }
    }
  }
  0i32
}
