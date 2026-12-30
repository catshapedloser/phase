struct Address { street: str, city: str }
struct Contact { name: str, home: Address, ok: bool }
let mut all: List<Contact> = []
for line in lines() {
  let p = line.split(",")
  all.push(Contact(p[0], Address(format("{p[1]} Main"), "Rome"), true))
}
all[0].home.street = "Elm"
all[0].home.city = format("X{1}")
for c in all { println("{c.name}: {c.home.street}, {c.home.city}") }
let c = all[1]
let d = c
println("{c.home.street} {d.home.city} {all.len()}")
let last = all.pop()
println("{last.name} {all.len()}")
