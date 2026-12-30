// refused: E_TYPE_MISMATCH
struct S { v: Option<&[i32]>, n: i64 }
fn poke(h: Option<&mut [i32]>) -> bool { match h { Some(p) => { p[1usize] = 2i32
  true }, None => false } }
fn mid(s: &S) -> bool { poke(s.v) }
pub fn main() -> i32 {
  let mut a: [i32; 8] = [1i32; 8]
  if mid(&S { v: Some(&a), n: 1i64 }) { print_i64(0i64) }
  0i32
}
