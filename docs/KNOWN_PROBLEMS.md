# Known problems

Phase is early. This is what we know is broken or missing as of December 30, 2026. If you hit something that isn't here, [tell us](https://github.com/catshapedloser/phase/issues).

## Safety

The aim is that Phase refuses unsafe code, or stops the program before harm is done. It isn't there yet.

- We keep 949 small programs in [tests/safety](../tests/safety) that Phase must refuse, stop or get right. 64 of them still come out differently than they should, listed in [known.txt](../tests/safety/known.txt). In 6 of those, a program that should stop keeps running. In 4, the answer is wrong. Most of the rest are good programs that get refused, or bad ones refused for the wrong reason.
- That list only holds what we thought of. Expect holes outside it.
- Programs built for the browser (`--target wasm32`) now stop when they read past the end of a list. That check is days old, so don't run untrusted input through them yet.
- A sum of fixed numbers that gets too big wraps around quietly: `9223372036854775807 + 1` prints a negative number. The same sum on numbers known only when the program runs stops it.
- `let` doesn't protect the parts of a struct. `let p = P(1)` followed by `p.a = 5` is accepted.
- `unsafe` blocks and `extern "C"` calls aren't checked at all.

## Linux

Most of Phase was built and tested on Macs with Apple silicon. On Linux (x86-64):

- `--sanitize` needs clang's own checking library, which Ubuntu keeps apart: `sudo apt install libclang-rt-18-dev`, with your clang's number.
- Starting other programs (`std::proc`) and waiting on many connections at once (`std::net`) don't build on Linux yet. Reading, writing and listing files works.
- Two of the big quantum simulator tests in `tests` (`std_core_quantum_sv_test.ph` and `std_core_quantum_v4_test.ph`) give different numbers on Linux than they should.
- App windows and graphics (`std::window`, `std::gpu_metal`) are for Macs only.

Linux on ARM and Macs with Intel chips are untested. On Windows, Phase works in [Ubuntu](WINDOWS.md) and not without it yet.

## The language

- The maybe type (`i64?`), `?`, default inputs, channels, async and crash isolation are missing. Of 56 things we want to borrow from other languages, 44 work. Each is a small program in [tests/best_parts](../tests/best_parts), and its second line says what should happen.
- A struct can't hold text that was read or made while the program runs, only text written in the code. Keep the texts in a list of their own and put the place in the struct: `words.push(part[0])`, then `Pet(words.len() - 1, 4)`, and later `words[p.name]`.
- `check` passes a function that gives back `Vec<str>` or `[str]`, or the error points the wrong way. The type of a growing list is `List<i64>`, `List<str>` or `List<Pet>`.
- `remove(&mut xs, 0)` works on lists of text only. `{name:<10}` doesn't pad: write `use std::text::pad_right;` at the top and `pad_right(name, 10, ' ' as u8)`.
- `for k in &mut xs` doesn't let you change the items. Write `for i in 0..xs.len() { xs[i] += 1 }`.
- Reserved words (`table`, `region`, `copy`, `contract` and others) give a confusing error when used as names.

## The tools

- The compiler is written in Rust and needs clang to finish each build.
- `phasec fmt` turns a short script into a longer layout than people would write.
- `phasec migrate`, which turns C, C++, Rust or Python into Phase, handles small numeric code. Check everything it gives you.
- `phasec blend` was run from C, C++, Rust, Go, Python and Ruby. Node fails when the function multiplies whole numbers. Java, Swift and C# haven't been run.
- `phasec --version` says 0.1.0 for every build. Use the date of your copy instead.
- `phasec check` takes one file at a time, and `phasec run` wants the file's name even inside a project.
- `cargo test` runs the compiler's own tests, and some fail on Linux because they were written on a Mac or for an older Phase. Use `./test.sh` to see if your copy works.
