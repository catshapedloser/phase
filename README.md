# Phase

Phase is an experimental programming language for adding new functions to existing software. In the demo, seven languages call one Phase function and get the same result.

[Try the browser demo](https://catshapedloser.github.io/phase/#same) · [Read the project goals](https://catshapedloser.github.io/phase/#rules)

[![Two waves of blocks crossing after passing through openings in a wall, drawn by a Phase program](card.jpg)](https://catshapedloser.github.io/phase/)

## One function, seven languages

The demo calls the same Phase function from C, C++, JavaScript, Python, Ruby, Rust and Swift. It counts how many steps it takes to reach 1. Each step halves an even number or triples an odd number and adds 1.

| Input | Result | What to look for |
| --- | --- | --- |
| `6` | `8` steps | Follow the sequence below by hand. |
| `27` | `111` steps | Compare the result across all seven examples. |

```text
6 → 3 → 10 → 5 → 16 → 8 → 4 → 2 → 1
```

The browser runs the function through WebAssembly. The examples show how each host language calls it. Converting entire applications remains a research goal.

## Run the site locally

This repository contains the [project page](index.html) and its artwork. The compiler and toolchain are developed separately.

From the repository root, start a local server with Python 3.

```sh
python3 -m http.server 8000 --bind 127.0.0.1
```

Open [the local demo](http://127.0.0.1:8000/#same) and change the input. Press Ctrl+C in the terminal to stop the server.
