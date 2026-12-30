// refused: E_TYPE_MISMATCH
fn poke(h: Option<&mut [i32]>) -> bool { match h { Some(p) => { p[1usize] = 2i32
  true }, None => false } }
pub fn main() -> i32 {
  let mut a: [i32; 8] = [1i32; 8]
  let b = [5i32; 8]
  let mut h = None
  for i in 0usize..2usize { if poke(h) { print_i64(1i64) }
    h = Some(&b[0usize..8usize]) }
  0i32
}
