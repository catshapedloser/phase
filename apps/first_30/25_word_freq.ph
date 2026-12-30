let ws = stdin() |> extract_alnum_words
let c = counts(&ws)
for i in 0..c.keys.n {
  println("{sm_key(&c, i)}: {sm_val(&c, i)}")
}
