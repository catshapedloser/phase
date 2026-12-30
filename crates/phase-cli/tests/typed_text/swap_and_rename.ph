struct Pet { name: str, kind: str, age: i64 }
fn rename(p: &mut Pet, to: str) { p.name = to }
fn birthday(p: &mut Pet) { p.age += 1 }
let mut pets = []
for line in lines() { let q = line.split(",")
  pets.push(Pet(q[0], "dog", q[1].int())) }
let t = pets[0]
pets[0] = pets[1]
pets[1] = t
println("{pets[0].name} {pets[1].name} {pets[1].kind}")
let p = if pets.len() > 5 { pets[0] } else { Pet("none", "cat", 0) }
println("{p.name}")
let mut one = pets[0]
rename(&mut one, format("zz{one.age}"))
birthday(&mut one)
rename(&mut one, "Lit")
println("{one.name} {one.age} {pets[0].name}")
let q = pets.first()
println("{q.name} {pets.any(|p| p.age > 5)}")
