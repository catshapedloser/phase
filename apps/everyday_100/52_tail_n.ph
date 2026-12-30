let ls = lines()
if ls.n == 0 { return }
let k = get_int(&ls, 0)
if k <= 0 { return }
let start: usize = if k as usize >= ls.n - 1 { 1 } else { ls.n - k as usize }
for i in start..ls.n { println("{get(&ls, i)}") }
