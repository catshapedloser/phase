let ls = nonempty_lines()
let mut seen = set()
for l in ls { if seen.add(l) { println(l) } }
println("unique: {seen.len()} dropped: {ls.n - seen.len()}")
