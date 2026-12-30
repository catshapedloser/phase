let paid = ["Rex 12.50", "Mochi 8", "Rex 3.25", "Bean 20"]
let mut spent = map()
let mut names = []
for p in paid {
  let part = p.split(" ")
  if !spent.has(part[0]) { names.push(part[0]) }
  spent[part[0]] += part[1].float()
}
for (name, total) in spent.most_first() { println("{name} paid ${total:.2f}") }
println("{names.len()} people, first {names[0]}")
