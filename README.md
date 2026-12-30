# Phase

Phase is a small programming language that reads like a script and builds to a real program. It checks your code before it runs, and it can use every core you have without you managing threads.

[![Two waves of blocks crossing after passing through openings in a wall, drawn by a Phase program](card.jpg)](https://catshapedloser.github.io/phase/)

```rust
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

**Phase is early.** It's good for trying out, learning and small programs. Don't trust it with anything that matters yet. [Known problems](docs/KNOWN_PROBLEMS.md) says what breaks and where.

## Get it

You need three things: git, [Rust](https://rustup.rs) 1.88 or newer, and clang 18 or newer.

| Your computer | Get clang |
| --- | --- |
| Ubuntu 24.04 or newer | `sudo apt install clang` |
| Mac with Apple silicon | `xcode-select --install` |

Then, in a terminal:

```sh
git clone https://github.com/catshapedloser/phase
cd phase
cargo install --locked --force --path crates/phase-cli
```

That takes a few minutes and gives you one command, `phasec`. Keep the folder: `phasec` reads its library from there. To get a newer Phase, run `git pull` there and install again. To remove it, run `cargo uninstall phase-cli` and delete the folder.

On Windows, Phase runs in Ubuntu, which Windows can install for you: [the steps](docs/WINDOWS.md). It doesn't run on Windows without Ubuntu yet.

## Your first program

Save this as `hello.ph`:

```rust
let name = ask("What's your name? ")
println("Hi {name}, that's {name.len} letters.")
```

Run it:

```sh
phasec run hello.ph
```

Turn it into a program you can keep and share:

```sh
phasec build --opt-level 2 hello.ph -o hello
./hello
```

[Start here](docs/START_HERE.md) goes on from there: questions, lists, files and a map of words, in about five minutes.

## The commands you'll use

| Command | What it does |
| --- | --- |
| `phasec run file.ph` | Builds it and runs it |
| `phasec check file.ph` | Looks for mistakes without running |
| `phasec build --opt-level 2 file.ph -o name` | Makes a program you can keep |
| `phasec test file.ph` | Runs the tests in the file |
| `phasec fmt file.ph` | Shows it neatly laid out |
| `phasec new hello` | Starts a project folder |

## What works today

- Scripts, functions, structs, enums, `match`, lists, word maps, text and files.
- `par for` and `par reduce` spread a loop over your cores. Two workers writing to the same place is an error, not a surprise. Try [primes.ph](examples/first/primes.ph) and [two_writers.ph](examples/first/two_writers.ph).
- Memory in named regions, freed when the region ends. There's no garbage collector.
- `phasec blend` turns a Phase function into something C, C++, Rust, Go, Python and Ruby can call.

[Try the browser demo](https://catshapedloser.github.io/phase/#same), where seven languages call the same Phase function.

## What doesn't yet

- Some unsafe programs still get past the checker. The ones we know of are in [tests/safety/known.txt](tests/safety/known.txt).
- The compiler is written in Rust and uses clang for the last step. [One written in Phase](bootstrap) is under way.
- `?` on errors, a built-in maybe type, async and channels are missing.

More, with ways around them: [known problems](docs/KNOWN_PROBLEMS.md).

## Find your way around

| Folder | What's in it |
| --- | --- |
| [docs](docs) | The guide, the grammar and known problems |
| [examples](examples) | Small programs to read and copy |
| [apps](apps) | Bigger programs, each with its own test |
| [std](std) | The library, written in Phase |
| [crates](crates) | The compiler |
| [runtime](runtime) | The small part every Phase program links with |
| [bootstrap](bootstrap) | The compiler written in Phase, not finished |
| [tests](tests) | Programs Phase must refuse, stop or get right |

`index.html` and the pictures beside it are the [project page](https://catshapedloser.github.io/phase/).

## With an AI helper

Paste this to it:

```text
Use the Phase language from https://github.com/catshapedloser/phase
Get the newest version, read AGENTS.md there and follow it.
```

## Help out

Found something broken? [Open an issue](https://github.com/catshapedloser/phase/issues) with the smallest program that shows it. To change the code, read [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Use Phase under the [MIT license](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), whichever you like. Notices for work we learned from are in [THIRD-PARTY.md](THIRD-PARTY.md).
