// refused: E_REGION_ESCAPE
pub fn main() -> i32 {
  region outer {
    let first: &mut [i64] = alloc<i64>(2usize) in outer
    first[0usize] = 3i64
    let k: &[i64] = region r {
      let x: &[i64] = alloc<i64>(4usize) in r
      if first[0usize] > 2i64 { x } else { first }
    }
    print_i64(k[0usize])
  }
  0i32
}
