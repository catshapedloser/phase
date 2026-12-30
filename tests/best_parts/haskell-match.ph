// Haskell, OCaml | shapes of data, matched
// prints: held by 4
enum Seat { Free, Held(i64), Sold(i64, i64) }
fn tell(s: Seat) { match s { Free => println("free"), Held(who) => println("held by {who}"), Sold(who, p) => println("sold {who} {p}") } }
tell(Seat::Held(4))
