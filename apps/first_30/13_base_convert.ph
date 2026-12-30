for l in trimmed_lines() {
  let w = l.words()
  println("{w[0]} (base {w[1]}) = {to_base(int_base(w[0], w[1].int()), w[2].int())} (base {w[2]})")
}
