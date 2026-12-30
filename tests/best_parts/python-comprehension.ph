// Python | build a list in one line
// prints: 4 16
let xs = [1, 2, 3, 4]
let ys = xs.filter(|x| x % 2 == 0).map(|x| x * x)
println("{ys[0]} {ys[1]}")
