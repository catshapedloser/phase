// prints: 14
struct Buf { val: i64 }
fn consume(b: Buf) -> i64 { b.val }
pub fn main() -> i32 { let b = Buf { val: 7 }; let x = consume(b); let y = consume(b); print_i64(x + y); 0i32 }
