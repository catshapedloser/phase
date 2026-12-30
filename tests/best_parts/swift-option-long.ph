// Swift, Kotlin | maybe there, maybe not
// prints: 5 0
fn find_it(x: i64) -> Option<i64> { if x > 2 { Some(x) } else { None } }
fn or_zero(x: i64) -> i64 { match find_it(x) { Some(v) => v, None => 0 } }
println("{or_zero(5)} {or_zero(1)}")
