let j = stdin() |> trim_bytes |> json_parse
for i in 0..j.keys.n {
  println("{json_key(&j, i)}={json_val(&j, i)}")
}
