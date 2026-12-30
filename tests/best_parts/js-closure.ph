// JavaScript | a function that keeps its own notes
// prints: 1 2
fn counter() -> Fn() -> i64 { let mut n = 0; return || { n += 1; n } }
let c = counter()
println("{c()} {c()}")
