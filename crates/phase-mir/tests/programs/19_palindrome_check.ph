for l in nonempty_lines() {
  let norm = l |> to_alnum_lower
  let v = if norm == reverse_bytes(norm) { "YES" } else { "NO" }
  println("{v}: {norm}")
}
