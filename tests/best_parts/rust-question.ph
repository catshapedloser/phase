// Rust | hand an error up with ?
// prints: 5 -1
enum Res { Ok(i64), Err(i64) }
fn half(x: i64) -> Result<i64, i64> { if x % 2 == 0 { Ok(x / 2) } else { Err(-1) } }
fn go(x: i64) -> Result<i64, i64> { let h = half(x)?; Ok(h) }
fn show(r: Result<i64, i64>) -> i64 { match r { Ok(v) => v, Err(e) => e } }
fn main() -> i32 { println("{show(go(10))} {show(go(9))}"); 0 }
