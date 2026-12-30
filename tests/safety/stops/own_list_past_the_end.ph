// stops: there is no number 1, the list has 1
struct Seat { row: i64, n: i64 }
let mut xs = []
xs.push(Seat(1, 2))
println("{xs[xs.len()].n}")
