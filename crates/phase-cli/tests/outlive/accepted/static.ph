// prints: many
fn pick(n: i64) -> str { if n > 1 { "many" } else { "one" } }
fn main() -> i32 { let mut s = "none"; for i in 0..3 { s = pick(i) }; println("{s}"); 0 }
