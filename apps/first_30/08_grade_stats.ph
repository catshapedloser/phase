let xs = stdin().ints()
if xs.n == 0 { return }
let g = xs.map(|x| max(5, min(9, x / 10)))
println("count: {xs.n}\nmin: {xs.min()}\nmax: {xs.max()}\nmean: {xs.mean():.2}\nmedian: {xs.median():.2}")
println("A: {g.count(9)} B: {g.count(8)} C: {g.count(7)} D: {g.count(6)} F: {g.count(5)}")
