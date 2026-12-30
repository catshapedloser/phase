// refused: E_TYPE_MISMATCH
fn poke(p: &mut [i32]) { p[1usize] = 2i32 }
fn pick(h: Option<&[i32]>) { match h { Some(p) => poke(p), None => {} } }
fn pick2(h: Result<i64, &[i32]>) { match h { Err(p) => poke(p), Ok(n) => {} } }
pub fn main() -> i32 {
  let mut a: [i32; 8] = [1i32; 8]
  pick(Some(&a))
  pick2(Err(&a))
  0i32
}
