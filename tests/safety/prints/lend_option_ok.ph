// prints: 0 1 3 2 2
fn poke(h: Option<&mut [i32]>) -> bool { match h { Some(p) => { p[1usize] = 2i32
  true }, None => false } }
fn pass(h: Option<&mut [i32]>) -> bool { poke(h) }
fn cut(v: &mut [i32]) -> Option<&mut [i32]> { if v.len > 2 { Some(&mut v[0usize..2usize]) } else { None } }
fn look(h: Option<&[i32]>) -> i64 { match h { Some(p) => p[1usize] as i64, None => 0i64 } }
pub fn main() -> i32 {
  let mut a: [i32; 8] = [1i32; 8]
  if poke(Some(&mut a[0usize..8usize])) { print_i64(0i64) }
  if pass(Some(&mut a)) { print_i64(1i64) }
  if poke(None) { print_i64(2i64) }
  if pass(cut(&mut a)) { print_i64(3i64) }
  print_i64(look(Some(&a[0usize..3usize])))
  print_i64(look(Some(&mut a[0usize..3usize])))
  0i32
}
