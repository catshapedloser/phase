// refused: E_TYPE_MISMATCH
struct H { v: Option<&mut [i32]> }
pub fn main() -> i32 {
  let mut a: [i32; 8] = [1i32; 8]
  let h = H { v: Some(&a[0usize..8usize]) }
  match h.v { Some(p) => { p[1usize] = 2i32 }, None => { } }
  print_i64(a[1usize] as i64)
  0i32
}
