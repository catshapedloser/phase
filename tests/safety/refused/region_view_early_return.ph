// refused: E_REGION_ESCAPE
fn get() -> &[i64] {
  region r {
    let x: &[i64] = alloc<i64>(4usize) in r
    return x
  }
}
pub fn main() -> i32 { print_i64(get()[0usize]); 0i32 }
