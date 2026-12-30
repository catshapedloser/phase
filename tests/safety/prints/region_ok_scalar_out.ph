// prints: 7
pub fn main() -> i32 {
  region outer {
    let first: &mut [i64] = alloc<i64>(2usize) in outer
    first[0usize] = 3i64
    let n = region r {
      let x: &mut [i64] = alloc<i64>(4usize) in r
      x[0usize] = first[0usize] + 4i64
      x[0usize]
    }
    print_i64(n)
  }
  0i32
}
