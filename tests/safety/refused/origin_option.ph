// refused: E_REGION_ESCAPE
pub fn main() -> i32 {
  region o { let first: &mut [i64] = alloc<i64>(4usize) in o
    let mut keep = Some(first)
    region r { let x: &mut [i64] = alloc<i64>(4usize) in r
      x[0usize] = 5i64
      keep = Some(x) }
    match keep { Some(p) => print_i64(p[0usize]), None => {} } }
  0i32
}
