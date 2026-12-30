// refused: E_REGION_ESCAPE
pub fn main() -> i32 {
  region o { let first: &mut [i64] = alloc<i64>(4usize) in o
    let mut keep = Some(first)
    region r { let x: &mut [i64] = alloc<i64>(4096usize) in r
      keep = Some(x) }
    region s { let y: &mut [i64] = alloc<i64>(4096usize) in s
      y[0usize] = 7i64
      match keep { Some(p) => { p[0usize] = 9i64 }, None => {} }
      print_i64(y[0usize]) } }
  0i32
}
