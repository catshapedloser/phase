// refused: E_REGION_ESCAPE
fn mk() -> Option<&[i64]> {
  region r {
    let a = alloc<i64>(4) in r
    a[0] = 9i64
    return Some(a)
  }
  None
}
pub fn main() -> i32 {
  match mk() { Some(s) => print_i64(s[0usize]), None => print_i64(-1i64) }
  0i32
}
