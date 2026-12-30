// Mini stack-VM inside a region arena with break, while, else-if, and slice indexing.

pub fn exec_mini_vm(ops: &[i64], args: &[i64], nops: usize) -> i64 {
  region vm {
    let stack = alloc<i64>(32) in vm
    let mut sp: usize = 0
    let mut pc: usize = 0
    let mut steps: i64 = 0
    while steps < 500 {
      if pc >= nops { break }
      steps += 1
      let op: i64 = ops[pc]
      let a: i64 = args[pc]
      pc += 1
      if op == 1 {
        stack[sp] = a
        sp += 1
      } else if op == 2 {
        sp -= 1
        let r: i64 = stack[sp]
        sp -= 1
        stack[sp] = stack[sp] + r
        sp += 1
      } else if op == 3 {
        sp -= 1
        let r: i64 = stack[sp]
        sp -= 1
        stack[sp] = stack[sp] * r
        sp += 1
      } else if op == 4 {
        sp -= 1
        let top: i64 = stack[sp]
        if top > 500 {
          stack[sp] = top - 17
          sp += 1
          break
        }
        stack[sp] = top + a
        sp += 1
      } else if op == 5 {
        pc = a as usize
      } else {
        break
      }
    }
    if sp > 0 {
      return stack[sp - 1] + steps
    }
    0
  }
}

pub fn main() -> i64 {
  region prog {
    let ops = alloc<i64>(16) in prog
    let args = alloc<i64>(16) in prog
    // push 7, push 3, mul (=21), loop: push 11, add, check>500 else +5, jmp 3
    ops[0] = 1; args[0] = 7
    ops[1] = 1; args[1] = 3
    ops[2] = 3; args[2] = 0
    ops[3] = 1; args[3] = 11
    ops[4] = 2; args[4] = 0
    ops[5] = 4; args[5] = 5
    ops[6] = 5; args[6] = 3
    exec_mini_vm(ops, args, 7)
  }
}
