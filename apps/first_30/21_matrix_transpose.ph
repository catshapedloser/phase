let ls = trimmed_lines()
if ls.n == 0 { return }
println(ls[0].words().reversed().join(" "))
for c in 0..ls[0].words()[1].int() { println(ls.from(1).map(|l| l.words()[c]).join(" ")) }
