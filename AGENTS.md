# Phase, for AI helpers

Phase changes every week. Learn it from this repository only, never from memory or from another copy on the computer.

1. Get the newest: `git clone https://github.com/catshapedloser/phase`, or `git pull` in the folder you have.
2. Install it: `cargo install --locked --force --path crates/phase-cli` from that folder. It takes a few minutes and needs Rust 1.88+ and clang 18+. Do it again after every `git pull`, and leave the folder in place, because `phasec` reads its library from there.
3. Run `phasec agent-spec` (about 3 KB, the whole language) before writing Phase.

## Work loop

1. Write `file.ph`. Short scripts need no `fn main`.
2. `phasec check --format json file.ph`. If there are errors, apply the edits marked `machine_applicable`, then check again. If an edit makes things worse, take it back and read the message.
3. `phasec run file.ph`, or `phasec test file.ph` for functions marked `#test`.

## Writing Phase

- `let` never changes, `let mut` does. No semicolons at line ends.
- Put values in text with `println("{a} is {b:.2f}")` or `format("{a}{b}")`. `+` is for numbers only. No quotes inside `{ }`.
- Numbers need no suffix: write `0`, not `0usize`.
- Growing list: `let mut xs = []`, `xs.push(3)`. Word map: `let mut m = map()`, `m["tea"] += 1`.
- Lists hold numbers, text or your own structs: `pets.push(Pet("Rex", 12.5))`. In a function's first line the type is `List<i64>`, `List<str>` or `List<Pet>`, and `&mut List<Pet>` to change it. `&mut [Pet]` can't grow.
- A function that takes text says `name: &[u8]`. That accepts text in quotes, typed text and pieces of a split. `str` accepts only text written in the code.
- A struct can't hold typed or split text yet. Keep it in a list and store its place.
- `if let M::Some(v) = f()` works on your own enums. There's no `i64?`, `?`, default inputs, async or channels yet.
- A closure can read outside variables. Changing one changes a copy, so use a `for` loop for totals.
- `par for` may only write to its own place, such as `out[i]`. Use `par reduce(+, 0)` for sums.
- Scratch memory: `region r { let buf = alloc<i64>(n) in r }`. Nothing from `r` may leave it.
- Reserved words can't be names: `table`, `region`, `lin`, `aff`, `copy`, `tensor`, `contract`, `alloc`.

Good code to copy: [docs/START_HERE.md](docs/START_HERE.md), [apps/first_30](apps/first_30), [apps/everyday_100](apps/everyday_100). Avoid the traps in [docs/KNOWN_PROBLEMS.md](docs/KNOWN_PROBLEMS.md).

## Changing Phase itself

| You want to change | Look in |
| --- | --- |
| Words and symbols | `crates/phase-lexer`, `crates/phase-parser`, `grammar/phase.y` |
| Types, borrowing, safety | `crates/phase-hir` |
| Code generation | `crates/phase-codegen` |
| Commands and error messages | `crates/phase-cli`, `crates/phase-agent` |
| Library words | `std/*.ph`, everyday ones in `std/everyday.ph` and `std/lists.ph` |

`crates/phase-codegen/src/emit.rs` and `crates/phase-hir/src/lib.rs` are over 1 MB. Search them, don't open them whole.

Before you finish, run `./test.sh`. Never loosen a program in `tests/safety` to make it pass.
