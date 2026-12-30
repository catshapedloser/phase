# Start here

Your first Phase programs, about five minutes. Each one is a whole file in [docs/start](start), and a test runs them all and checks that they say what this page says.

Get `phasec` first ([how](../README.md#get-it)). Then:

```bash
cd docs/start
phasec run hello.ph
```

## Say something

```rust hello.ph
let name = "Rex"
let age = 4
println("{name} is {age}, or {age * 7} in dog years.")
```

```text
Rex is 4, or 28 in dog years.
```

`println` shows one line. Anything inside `{ }` is worked out first, so words and numbers share a line. The first thing you give it is always text in quotes: to show a name on its own, write `println("{name}")`.

## Go through a list

```rust pets.ph
let names = ["Rex", "Mochi"]
let food = [12.5, 8.05]
let mut total = 0.0
for i in 0..names.len() {
  println("{names[i]} eats ${food[i]:.2f} a week")
  total += food[i]
}
println("Together: ${total:.2f}")
```

```text
Rex eats $12.50 a week
Mochi eats $8.05 a week
Together: $20.55
```

`:.2f` shows two places after the point. To divide a price by a count of people, make the count a number with a point first: `bill / people as f64`. `let` names something that stays the same, `let mut` something that changes.

## Ask a question

```rust guess.ph
let name = ask("Who's playing? ")
if lower(&name) == "rex" { println("A dog!") }
let secret = 37
let mut tries = 0
while tries < 5 {
  let guess = int(&ask("Your guess: "))
  tries += 1
  if guess == secret {
    println("Yes, {name}! Tries: {tries}")
    break
  }
  if guess < secret { println("Higher.") } else { println("Lower.") }
}
```

```text typed: Rex, 50, 12, 37
Who's playing? Rex
A dog!
Your guess: 50
Lower.
Your guess: 12
Higher.
Your guess: 37
Yes, Rex! Tries: 3
```

`ask` shows the question, waits, and gives back what was typed. `==` compares words. `lower` makes capitals small, and `int` turns typed digits into a number.

## Save something, and find it again next time

```rust diary.ph
let mut days = if file_exists("diary.txt") { read_lines("diary.txt") } else { list() }
for day in days { println("- {day}") }
push_str(&mut days, &ask("What happened today? "))
save_lines("diary.txt", &days)
println("Saved. {days.n} so far.")
```

```text typed: Fed the cat.
What happened today? Fed the cat.
Saved. 1 so far.
```

Run it again and it remembers:

```text typed: Snow!
- Fed the cat.
What happened today? Snow!
Saved. 2 so far.
```

## Read a file

```rust longest.ph
let mut longest = 0
let poem = read_lines("poem.txt")
for i in 0..poem.n {
  if poem[i].len > poem[longest].len { longest = i }
}
println("{poem.n} lines. The longest is number {longest + 1}: {poem[longest]}")
```

```text
4 lines. The longest is number 3: and somewhere past the kitchen window
```

The first thing in a list is number 0. `poem.n` is how many lines there are.

## Work with a list of numbers

```rust scores.ph
let scores = ask("Your scores? ").ints()
println("{scores.n} games, best {scores.max()}, average {scores.mean():.1}")
let good = scores.filter(|s| s >= 10)
println("10 or more: {good.len()}")
for (i, s) in scores.sorted() { println("{i + 1}. {s}") }
```

```text typed: 12 7 15
Your scores? 12 7 15
3 games, best 15, average 11.3
10 or more: 2
1. 7
2. 12
3. 15
```

`|s| s >= 10` is a tiny function: it gets each score as `s`, and `filter` keeps those where it says true. It can read what's around it and can't change it, so keep a total with a `for` loop. `for (i, s) in` gives you the place and the thing.

## A list that grows, and a number for each name

```rust trip.ph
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
```

```text
Bean paid $20.00
Rex paid $15.75
Mochi paid $8.00
3 people, first Rex
```

`[]` or `list()` starts an empty list, `push` adds one more, and `xs[0] = 5` or `xs[0] += 1` changes one. A list holds one kind of thing: numbers, numbers with a point, or texts.

`map()` keeps a number for each word. `spent["Rex"] = 2` sets it and `+=` adds to it, starting from 0. `spent.has("Rex")` asks if it's there. `for (name, total) in spent` goes through it in the order things went in, and `spent.most_first()` puts the biggest number first. Put texts in, as in `phone["Rex"] = "555-0101"`, and it keeps a text for each word instead.

## Keep things together

```rust contacts.ph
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
```

```text typed: Bean, 555-0142
New name? Bean
Phone? 555-0142
Bean: 555-0142, 0 calls
Mochi: 555-0199, 12 calls
Rex the dog: 555-0101, 4 calls
```

A `struct` keeps a few things under one name. `str` is any text: one you wrote, one that was typed, or one from a file. `people[0].name` is one part of one contact, and you can change it. A list of your own things sorts, filters and shrinks like any other.

## One letter at a time

```rust vowels.ph
let word = "marmalade"
let vowels = "aeiou"
let mut shown = ""
for c in word.letters() {
  if vowels.contains(c) { shown = format("{shown}{c}") } else { shown = format("{shown}.") }
}
println("{word}: {shown}")
```

```text
marmalade: .a..a.a.e
```

`word.letters()` is a list with one letter in each place, so `word.letters()[0]` is the first one. (`word[0]` is that letter's number, 109 here.)

## Take text apart and put it together

```rust order.ph
let order = "latte, 2, 4.50"
let part = order.split(", ")
let cups = part[1].int()
if cups < 1 { stop("How many? {part[1]} is not a number of cups") }
let label = format("{part[0].upper()} x{cups}")
println("{label}: ${part[2].float() * cups as f64:.2}")
```

```text
LATTE x2: $9.00
```

`format` builds text and hands it to you. `stop` prints why and ends the program there, so nothing after it runs.

## Words worth knowing

No import needed for any of these.

| Write | It gives you |
|---|---|
| `ask("Name? ")` | One typed line |
| `read_file("a.txt")` | Everything in a file |
| `save_file("a.txt", &text)` | Nothing, but the file now holds `text` |
| `read_lines("a.txt")`, `save_lines("a.txt", &list)` | The same, one line at a time |
| `file_exists("a.txt")` | true or false |
| `[]`, `xs.push(5)`, `remove(&mut xs, 0)` | An empty list, one more thing on it, one thing off it |
| `xs[0]`, `xs[0] = 5`, `xs.len()` | One thing from a list, a new thing in its place, and how many there are |
| `map()`, `m["tea"] += 1`, `m.has("tea")` | A number for each word: an empty one, one more for tea, whether tea is there |
| `for (word, n) in m`, `m.most_first()` | Go through a map, and the same map with the biggest number first |
| `text.letters()` | A list with one letter in each place |
| `words(&text)`, `lines_of(&text)` | A list of the words as typed, or the lines |
| `alnum_words(&text)` | A list of the words in small letters, without commas and full stops |
| `lower(&text)`, `upper(&text)`, `trim(&text)` | Small letters, capitals, no spaces around it |
| `format("{a}, {b}")` | New text with the values put in |
| `stop("why")` | The end of the program, with the reason on screen |
| `text.split(",")`, `text.replace("a", "b")` | The pieces as a list, or the text with every `a` swapped |
| `text.contains("cat")`, `text.find("cat")` | true or false, or where it starts (-1 if it isn't there) |
| `starts(&text, "cat")` | true if it begins with that |
| `head(&text, 3)`, `tail(&text, 3)` | `head` gives the first 3 letters, `tail` gives the rest without them |
| `int(&text)`, `float(&text)`, `ints(&text)` | The number in some text, or all of them. If something there isn't a number, the program stops and says which |
| `is_int(&text)`, `is_float(&text)` | true if that would work, so you can ask again when it wouldn't |
| `xs.sum()`, `min`, `max`, `mean`, `median` | One number about a list of numbers |
| `xs.sorted()`, `reversed`, `first`, `last` | A list in order or backwards, or one end of it |
| `xs.count(3)`, `xs.has(3)` | How many of that are in a list, or whether there is one |
| `xs.map(\|x\| x * 2)`, `xs.filter(\|x\| x > 0)` | Each thing changed, or only the ones you want |
| `xs.any(\|x\| x > 9)`, `xs.all(\|x\| x > 9)` | true if one of them fits, or if every one does |
| `counts(&list)` | A map of how often each thing is in a list, most first, and A to Z when they tie. `c.key(0)` is the top one, `c.val(0)` its count and `c.len()` how many |

The `&` is optional when you hand over text to read: `lower(name)` and `lower(&name)` are the same. It's needed with `&mut`, and in `save_lines`.

Nearly all of these work both ways: `text.trim().upper()` is `upper(&trim(&text))`, and `sum(xs)` is `xs.sum()`. `stdin.lines()` is every line typed or piped in.

To join text, write `format("{first} {last}")`. `+` is for numbers only. For very long text in a loop, start with `let mut b = buf()`, add with `sb_push_str(&mut b, "cat")`, and take it out with `sb_bytes(&b)`.

`while true { }` or `loop { }` goes round until `break`. A program can be plain lines like these, or sit inside `fn main() { }`.

In an `if`, `&&` means and, `||` means or, and `!` means not. `else if` asks a second question, and `let big = if n > 9 { 1 } else { 0 }` keeps an answer.

The `&` lends something to a function without giving it away, and `&mut` lets the function change it.

A file that can't be opened or saved stops the program and says so. So does `ask` when there's nobody left to answer.

## If something goes wrong

- A line that starts with `//` is a note to yourself. Phase skips it.
- `phasec check file.ph` finds mistakes without running anything.
- Put `#test` above a function with `assert(1 + 1 == 2)` inside, and `phasec test file.ph` runs it.
- `phasec agent-spec` prints a short sheet of the whole language for AI helpers.

Next: [thirty small programs](../apps/first_30), or [every core you have](../examples/first), or [all the docs](README.md).
