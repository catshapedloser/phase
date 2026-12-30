// Swift, Kotlin | maybe there, maybe not, unwrapped in one line
// prints: 5 0
fn find_it(x: i64) -> i64? { if x > 2 { Some(x) } else { None } }
fn or_zero(x: i64) -> i64 { if let v = find_it(x) { v } else { 0 } }
println("{or_zero(5)} {or_zero(1)}")
