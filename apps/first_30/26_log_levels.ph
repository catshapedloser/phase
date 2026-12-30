let ls = lines()
let levels = ls.map(|l| l.before(" "))
for level in ["DEBUG", "INFO", "WARN", "ERROR"] { println("{level}: {levels.count(level)}") }
for (i, l) in ls { if levels[i] == "ERROR" { println("! {l}") } }
