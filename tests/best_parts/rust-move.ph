// Rust | one owner: using it twice is refused
// refused: E_USE_AFTER_MOVE
aff struct Ticket { seat: i64 }
fn enter(t: Ticket) -> i64 { t.seat }
let t = Ticket(7)
println("seat {enter(t)}")
println("seat {enter(t)}")
