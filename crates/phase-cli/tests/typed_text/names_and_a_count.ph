let mut names: List<str> = []
names.push(ask("? "))
let first: str = names[0]
let mut cur = "x"
cur = first
cur = "again"
println("{cur} {first} {names[0]}")
let t = first.split(",")
let mut book = map()
book[t[0]] = 5
let who = t[0]
book[who] += 1
println("{who} {book[who]}")
