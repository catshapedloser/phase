// refused: E_REGION_ESCAPE
pub fn main() -> i32 {
  region outer {
    let first: &mut [i64] = alloc<i64>(2usize) in outer
    first[0usize] = 3i64
    let mut kept: &mut [i64] = first
    region r {
      let x: &mut [i64] = alloc<i64>(4usize) in r
      let mut t: &mut [i64] = alloc<i64>(4usize) in r
      t = x
      kept = t
    }
    kept[0usize] = 1i64
  }
  0i32
}
