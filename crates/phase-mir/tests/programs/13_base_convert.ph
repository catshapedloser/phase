for l in trimmed_lines() {
  let w = words(l)
  if w.n < 3 { continue }
  let vs = w[0]
  let src = int(w[1])
  let dst = int(w[2])
  println("{vs} (base {src}) = {to_base(parse_int_base(vs, src), dst)} (base {dst})")
}
