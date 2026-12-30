// Rust | one owner: a thing can be handed on once
// prints: seat 7
aff struct Ticket { seat: i64 }
fn enter(t: Ticket) -> i64 { t.seat }
let t = Ticket(7)
println("seat {enter(t)}")
