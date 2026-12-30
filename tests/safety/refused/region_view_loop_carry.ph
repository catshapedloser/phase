// refused: E_REGION_ESCAPE
pub fn main() -> i32 {
  region outer {
    let first: &[i64] = alloc<i64>(2usize) in outer
    let mut kept: &[i64] = first
    region r {
      let x: &[i64] = alloc<i64>(4usize) in r
      let mut t: &[i64] = first
      for i in 0usize..2usize {
        kept = t
        t = x
      }
    }
    print_i64(kept[0usize])
  }
  0i32
}
