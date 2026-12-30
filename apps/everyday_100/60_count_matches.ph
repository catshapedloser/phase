let ls = lines()
if ls.n == 0 { return }
let pat = get(&ls, 0)
let mut tot = 0
for i in 1..ls.n { tot += count_matches(get(&ls, i), pat) }
println("{tot}")
