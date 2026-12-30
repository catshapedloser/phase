# The compiler written in Phase

`phasec_self.ph` is a Phase compiler written in Phase. It handles part of the language, so the compiler in [crates](../crates) is the one to use.

It targets Macs with Apple silicon and still needs clang for the last step. The programs in [tests](tests) are the ones it is checked against. Some of them are meant to be refused.

```sh
phasec check bootstrap/phasec_self.ph
```
