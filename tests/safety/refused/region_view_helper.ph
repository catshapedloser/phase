// refused: E_REGION_ESCAPE
fn same(v: &mut [i64]) -> &mut [i64] { v }
pub fn main() -> i32 {
  region outer {
    let mut kept: &mut [i64] = alloc<i64>(1usize) in outer
    region r {
      let x = alloc<i64>(4usize) in r
      kept = same(x)
    }
    kept[0usize] = 1i64
  }
  0i32
}
