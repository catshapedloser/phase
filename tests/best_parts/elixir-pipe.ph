// Elixir, F# | data flows left to right
// prints: 21
fn double(x: i64) -> i64 { x * 2 }
fn inc(x: i64) -> i64 { x + 1 }
println("{10 |> double |> inc}")
