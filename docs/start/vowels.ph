let word = "marmalade"
let vowels = "aeiou"
let mut shown = ""
for c in word.letters() {
  if vowels.contains(c) { shown = format("{shown}{c}") } else { shown = format("{shown}.") }
}
println("{word}: {shown}")
