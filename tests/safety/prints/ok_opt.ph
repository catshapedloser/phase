// prints: 5

pub fn main() -> i32 {
  let e = Some(5); match e { Some(a) => print_i64(a), None => print_i64(0) }
  0i32
}
