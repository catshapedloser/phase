// Haskell, OCaml | a forgotten case is refused
// refused: E_NON_EXHAUSTIVE
enum Seat { Free, Held(i64), Sold(i64, i64) }
fn n(s: Seat) -> i64 { match s { Free => 0, Held(who) => who } }
println("{n(Seat::Held(4))}")
