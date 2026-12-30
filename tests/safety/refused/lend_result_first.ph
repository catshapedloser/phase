// refused: E_TYPE_MISMATCH
fn poke(h: Result<&mut [i32], i64>) -> bool { match h { Ok(p) => { p[1usize] = 2i32
  true }, Err(e) => false } }
pub fn main() -> i32 {
  let mut a: [i32; 8] = [1i32; 8]
  if poke(Ok(&a[0usize..8usize])) { print_i64(0i64) }
  0i32
}
