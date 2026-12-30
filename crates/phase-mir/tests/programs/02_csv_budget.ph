let ls = lines()
let mut inc = 0
let mut exp = 0
let mut cats = map()
for i in 1..ls.n {
  let ps = fields(ls[i], ',')
  if ps.n < 3 { continue }
  let mut cents = 0
  if !parse_fixed(ps[2], 2, &mut cents) {
    eprintln("Bad amount on line {i + 1}")
    return 1
  }
  let limit = 9223372036854775807
  if cents > limit - inc || cents < exp - limit {
    eprintln("Total too large on line {i + 1}")
    return 1
  }
  if cents >= 0 { inc += cents } else { exp -= cents }
  sm_add(&mut cats, trim(ps[1]), cents)
}
println("income: {format_fixed(inc, 2)}\nexpenses: {format_fixed(exp, 2)}\nnet: {format_fixed(inc - exp, 2)}")
for i in 0..cats.keys.n {
  println("cat {sm_key(&cats, i)}: {format_fixed(sm_val(&cats, i), 2)}")
}
