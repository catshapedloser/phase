// refused: E_REGION_ESCAPE
pub fn main() -> i32 {
  region o { let mut keep: &mut [i64] = alloc<i64>(4usize) in o
    region r { let x: &mut [i64] = alloc<i64>(4usize) in r
      x[0usize] = 5i64
      let (p, k) = (x, 1i32)
      keep = p }
    print_i64(keep[0usize]) }
  0i32
}
