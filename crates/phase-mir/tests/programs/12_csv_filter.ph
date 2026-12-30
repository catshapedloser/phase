let ls = lines()
let mut names = list()
let mut pay = vec()
let mut total = 0
for i in 1..ls.n {
  let ps = fields(ls[i], ',')
  if ps.n >= 3 && trim(ps[1]) == "eng" {
    let mut sal = 0
    if !try_int(ps[2], &mut sal) || !add_checked(&mut total, sal) {
      eprintln("Invalid salary or total too large on line {i + 1}")
      return 1
    }
    sl_push(&mut names, trim(ps[0]))
    vi_push(&mut pay, sal)
  }
}
let count = pay.n
for i in 0..count { println("{names[i]}: {pay.data[i]}") }
let avg = if count > 0 { total as f64 / count as f64 } else { 0.0 }
println("count: {count}\ntotal: {total}\navg: {round_to(avg, 2):.2}")
