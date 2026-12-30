let ls = lines()
if ls.n == 0 { return }
let k = get_int(&ls, 0)
if k <= 0 { return }
let end = min(ls.n, 1 + k as usize)
for i in 1..end { println("{get(&ls, i)}") }
