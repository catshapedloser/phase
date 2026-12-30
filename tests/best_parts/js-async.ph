// JavaScript, C# | wait without blocking
// prints: 3
async fn slow(x: i64) -> i64 { x + 1 }
async fn main() -> i32 { let v = await slow(2); println("{v}"); 0 }
