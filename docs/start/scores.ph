let scores = ask("Your scores? ").ints()
println("{scores.n} games, best {scores.max()}, average {scores.mean():.1}")
let good = scores.filter(|s| s >= 10)
println("10 or more: {good.len()}")
for (i, s) in scores.sorted() { println("{i + 1}. {s}") }
