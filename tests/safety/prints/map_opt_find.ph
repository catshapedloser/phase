// prints: 9 5
fn find(a: &mut [i64], x: i64) -> Option<&mut i64> {
  for i in 0usize..a.len { if a[i] == x { return Some(&mut a[i]) } }
  None }
pub fn main() -> i32 { let mut a = [4i64, 5i64, 6i64]
  match find(&mut a[0usize..3usize], 5i64) { Some(p) => { *p = 9i64 }, None => {} }
  print_i64(a[1])
  a[1] = 5i64
  print_i64(a[1])
  0i32 }
