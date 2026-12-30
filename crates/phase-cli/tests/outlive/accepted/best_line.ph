// prints: long second line
let a = lines()
let mut best = a[0]
for i in 0..2 { if a[i].len > best.len { best = a[i] } }
println("{bytes_to_str(best, best.len)}")
