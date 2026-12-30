// 05: Word frequency top-5 (count desc, then word asc).
for (w, c) in (stdin() |> words |> counts)[..5] { println("{w} {c}") }
