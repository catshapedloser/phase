// prints: 5
fn find(a: &[i64], x: i64) -> Option<&i64> {
  for i in 0usize..a.len { if a[i] == x { return Some(&a[i]) } }
  None }
pub fn main() -> i32 { let a = [4i64, 5i64, 6i64]
  match find(&a[0usize..3usize], 5i64) { Some(p) => print_i64(*p), None => print_i64(0i64) }
  0i32 }
