let mut gs = groups()
for w in trimmed_lines() {
  sg_add(&mut gs, w |> to_lower |> sort_bytes, w)
}
for i in 0..gs.keys.n {
  let j = sg_joined(&gs, i, " ")
  println("{sg_key(&gs, i)}: {j}")
}
