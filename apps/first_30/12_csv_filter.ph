let mut pay = vec()
for l in lines().from(1) {
  let ps = l.fields(',').trimmed()
  if ps.n >= 3 && ps[1] == "eng" {
    pay.push(ps[2].int())
    println("{ps[0]}: {pay.last()}")
  }
}
let avg = if pay.n > 0 { pay.mean() } else { 0.0 }
println("count: {pay.n}\ntotal: {pay.sum()}\navg: {avg:.2}")
