// C | call a C library directly
// prints: 5
extern "C" { fn labs(x: i64) -> i64; }
fn main() -> i32 { let v = unsafe { labs(-5) }; println("{v}"); 0 }
