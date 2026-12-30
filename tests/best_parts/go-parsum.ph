// Go, OpenMP | add up on every core
// prints: 499500
let total = par reduce(+, 0) for i in 0..1000 { i }
println("{total}")
