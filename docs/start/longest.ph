let mut longest = 0
let poem = read_lines("poem.txt")
for i in 0..poem.n {
  if poem[i].len > poem[longest].len { longest = i }
}
println("{poem.n} lines. The longest is number {longest + 1}: {poem[longest]}")
