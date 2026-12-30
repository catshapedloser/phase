# Code and data we learned from

Parts of Phase follow other people's work. Their notices are here, and they travel with any copy of the parts named.

## llama.cpp and ggml

`phase_q4_k_rows` in [runtime/phase_metal_bridge.m](runtime/phase_metal_bridge.m) follows the layout of llama.cpp's
`kernel_mul_mv_ext_q4x4_f32`, as shipped in release b13656. The code was written fresh for Phase. The plan of the loop is theirs:
16 lanes to a row, each unpacking a 4 by 4 patch of weights once and using it for every token.

```
MIT License

Copyright (c) 2023-2026 The ggml authors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Brotli

[apps/phase_brotli](apps/phase_brotli) carries the word list that every Brotli reader needs, as published in RFC 7932 and the reference
library.

```
Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
```

It's shared under the same MIT text as above.

## Unicode

The letter tables in [std/case_data.ph](std/case_data.ph) and [std/text.ph](std/text.ph) come from the Unicode Character Database. Its license is
[std/UNICODE-LICENSE.txt](std/UNICODE-LICENSE.txt).

## Rust packages

The compiler is built with `clap`, `serde`, `serde_json`, `tempfile` and `thiserror`, and what those need. Cargo downloads them. They
aren't copied here. Their licenses travel with them.
