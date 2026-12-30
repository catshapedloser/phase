struct Task { text: str, done: bool }
const EMPTY: str = "nothing"
struct Book { owner: str, n: i64 }
impl Book {
  fn rename(self: &mut Book, to: str) { self.owner = to }
}
let mut b = Book(EMPTY, 0)
b.rename(ask("? "))
println("{b.owner}")
let mut tasks = []
tasks.push(Task { text: "a", done: false })
tasks.push(Task { text: ask("? "), done: false })
for i in 0..tasks.len() { if tasks[i].text == "Hello There,9" { tasks[i].done = true } }
for t in tasks { let mark = if t.done { "x" } else { " " }
 println("[{mark}] {t.text}") }
let label = if tasks.len() > 5 { "many" } else { tasks[0].text }
println("{label}")
match b.owner.len() { 0 => println("0"), _ => println("some") }
