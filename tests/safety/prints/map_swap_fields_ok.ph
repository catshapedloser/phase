// prints: 2 1
struct T { a: &[i64], b: &[i64] }
fn turn(t: &mut T) { let x = t.a
  t.a = t.b
  t.b = x }
pub fn main() -> i32 { let c = [1i64; 4]
  let d = [2i64; 4]
  let mut t = T(&c[0usize..4usize], &d[0usize..4usize])
  turn(&mut t)
  print_i64(t.a[0])
  print_i64(t.b[0])
  0i32 }
