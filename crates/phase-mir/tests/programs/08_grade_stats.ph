let mut xs = vec()
let mut total = 0
let mut g = [0, 0, 0, 0, 0]
for l in trimmed_lines() {
  let mut x = 0
  if !try_int(l, &mut x) || !add_checked(&mut total, x) {
    eprintln("Invalid grade or total too large")
    return 1
  }
  vi_push(&mut xs, x)
  g[if x >= 90 { 0 } else if x >= 80 { 1 } else if x >= 70 { 2 } else if x >= 60 { 3 } else { 4 }] += 1
}
let n = xs.n
if n == 0 { return }
sort(&mut xs)
let med = (xs.data[(n - 1) / 2] as f64 + xs.data[n / 2] as f64) / 2.0
println("count: {n}\nmin: {xs.data[0]}\nmax: {xs.data[n - 1]}\nmean: {round_to(total as f64 / n as f64, 2):.2}\nmedian: {round_to(med, 2):.2}\nA: {g[0]} B: {g[1]} C: {g[2]} D: {g[3]} F: {g[4]}")
