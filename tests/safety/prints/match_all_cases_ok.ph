// prints: 2 3 4 5
// Every case has an arm, spread over arms that look inside each other. No `_` needed.
enum Seat { Free, Held(i64), Sold(i64, bool) }
fn f(x: Option<Seat>, b: bool) -> i64 { match (x, b) { (Some(Free), _) => 1, (Some(Held(_)), true) => 2, (Some(Held(_)), false) => 3, (Some(Sold(_, p)), _) => 4, (None, _) => 5 } }
fn main() { print_i64(f(Some(Seat::Held(1)), true))
  print_i64(f(Some(Seat::Held(1)), false))
  print_i64(f(Some(Seat::Sold(1, true)), false))
  print_i64(f(None, true)) }
