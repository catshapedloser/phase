struct Contact { name: str, phone: str, calls: i64 }

let mut people = []
for line in read_lines("contacts.txt") {
  let part = line.split(", ")
  people.push(Contact(part[0], part[1], part[2].int()))
}
people.push(Contact(ask("New name? "), ask("Phone? "), 0))
people[0].calls += 1
people[0].name = format("{people[0].name} the dog")

for p in people.sorted_by(|p| p.name) { println("{p.name}: {p.phone}, {p.calls} calls") }
