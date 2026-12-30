// Two workers would write the same spot at once. Phase won't build it.
let xs = [1, 2, 3, 4]
let mut out = [0]
par for i in 0..xs.len() {
  out[0] += xs[i]
}
println("{out[0]}")
