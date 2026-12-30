// Austral | must be used: a ticket handed over properly
// prints: 7
lin struct Ticket { seat: i64 }
fn enter(t: Ticket) -> i64 { let s = t.seat; drop(t); s }
fn main() -> i32 {
  let t = Ticket(7)
  println("{enter(t)}")
  0
}
