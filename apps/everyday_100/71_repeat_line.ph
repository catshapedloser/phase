let ls = lines()
if ls.n < 2 { return }
let k = get_int(&ls, 0)
let s = get(&ls, 1)
for _ in 0..k { println("{s}") }
