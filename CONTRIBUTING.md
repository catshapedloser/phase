# Helping with Phase

Thank you for looking. Phase is early, so a small, clear report helps as much as code.

## Report a problem

[Open an issue](https://github.com/catshapedloser/phase/issues) with the smallest `.ph` file that shows it, what you expected, what happened, your system, and what `clang --version` says. Check [known problems](docs/KNOWN_PROBLEMS.md) first.

A program that reads memory it shouldn't, and that Phase lets through, is the most useful report of all.

## Change something

1. Build with `cargo build --release -p phase-cli`. The command is then `target/release/phasec`.
2. Make the change, with a small program in `tests` that failed before it.
3. Run `./test.sh`. It checks the guide, the examples, the apps, the command line tools and the safety lists.
4. Open a pull request that says what was wrong and how you know it's fixed.

New library words and apps are written in Phase. A program in `tests/safety` may move to a better result, never a worse one.

What you send in is shared under the same two licenses as Phase, MIT and Apache 2.0.
