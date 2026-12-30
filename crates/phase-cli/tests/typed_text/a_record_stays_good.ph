struct Pet { name: str, age: i64 }
fn show(p: Pet) { println("{p.name} {p.age}") }
fn older(p: Pet) -> Pet {
  let mut q = p
  q.age += 1
  q.name = format("old {q.name}")
  return q
}
fn hello(name: str) { println("hi {name}") }
fn mk(name: str, age: i64) -> Pet { return Pet(name, age) }
let name = ask("name? ")
let pet = Pet(name, 3)
println("{name} {pet.name}")
show(pet)
show(pet)
let o = older(pet)
show(o)
show(pet)
hello(pet.name)
hello(name)
hello("lit")
let n = pet.name
println("{n} {pet.name}")
let m = mk(name, 9)
let k = mk("Bo", 1)
show(m)
show(k)
let two = pet
println("{two.name} {pet.name}")
