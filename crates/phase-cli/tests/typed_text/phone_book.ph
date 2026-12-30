let mut book = map()
book["Rex"] = "555-0101"
for line in lines() {
  let part = line.split(",")
  book[part[0]] = part[1]
}
let mut i = 0
while i < 100 {
  book["Rex"] = format("555-{i}")
  i += 1
}
for (name, number) in book { println("{name}: {number}") }
let rex = book["Rex"]
let nobody = book["Nobody"]
println("{rex} {nobody.len()} {book.len()}")
