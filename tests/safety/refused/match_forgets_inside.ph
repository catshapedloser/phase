// refused: E_NON_EXHAUSTIVE_MATCH
// The forgotten case is inside another: a sold seat that isn't paid yet.
enum Seat { Free, Held(i64), Sold(i64, bool) }
fn f(x: Option<Seat>, b: bool) -> i64 { match (x, b) { (Some(Free), _) => 1, (Some(Held(_)), true) => 2, (Some(Held(_)), false) => 2, (Some(Sold(_, true)), _) => 3, (None, _) => 4 } }
fn main() { print_i64(f(None, true)) }
