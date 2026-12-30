// prints: 7
struct Acc { bal: i64 }
impl Acc { fn has(&self, n: i64) -> bool { self.bal >= n }
 fn pay(&mut self, n: i64) requires self.has(n) { self.bal -= n } }
fn main() -> i32 { let mut a = Acc(10); a.pay(3); println("{a.bal}"); 0 }
