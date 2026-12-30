// refused: E_TYPE_MISMATCH
fn poke(h: Option<&mut [i32]>) -> bool { match h { Some(p) => { p[1usize] = 2i32
  true }, None => false } }
pub fn main() -> i32 {
  let mut a: [i32; 8] = [1i32; 8]
  let mut h = Some(&mut a[0usize..4usize])
  let b = [2i32; 8]
  h = Some(&b[0usize..4usize])
  if poke(h) { print_i64(0i64) }
  0i32
}
