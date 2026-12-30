let mut cats = map()
let mut all = vec()
for l in lines().from(1) {
  let ps = l.fields(',')
  if ps.n >= 3 {
    all.push(ps[2].units(2))
    cats.add(ps[1].trim(), all.last())
  }
}
let inc = all.filter(|c| c > 0).sum()
println("income: {money(inc)}\nexpenses: {money(inc - all.sum())}\nnet: {money(all.sum())}")
for (cat, c) in cats { println("cat {cat}: {money(c)}") }
