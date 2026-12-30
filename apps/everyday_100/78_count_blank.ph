let ls = lines()
if ls.n == 0 { return }
let mut n = 0
for s in ls { if trim(s).len == 0 { n += 1 } }
println("{n}")
