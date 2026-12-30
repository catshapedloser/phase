// prints: 5
enum E { X(i64), Y }
pub fn main() -> i32 {
  let e = E::X(5); match e { E::X(a) => print_i64(a), _ => print_i64(0) }
  0i32
}
