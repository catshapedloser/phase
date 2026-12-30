let s = stdin()
if s.len == 0 { return }
let t = lower(&s)
if t.len == 0 { return 1 }
println("a={count_char(t, 'a')} e={count_char(t, 'e')} i={count_char(t, 'i')} o={count_char(t, 'o')} u={count_char(t, 'u')}")
