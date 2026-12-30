for l in trimmed_lines() {
  let w = l.words(); let mut out = list()
  for i in 1..=w[0].int() {
    let s = format("{w[2].repeat((i % w[1].int() == 0) as i64)}{w[4].repeat((i % w[3].int() == 0) as i64)}")
    out.push(if s.len > 0 { s } else { format("{i}") })
  }
  println(out.join(" "))
}
