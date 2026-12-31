//! Joins T gates that do the same job before a simulator is picked for a `qkernel`.
//!
//! One T left over sends a kernel to the dense simulator, which doubles with every qubit. Four Ts are one Z,
//! and Z is easy. Kernels without loops or whole-number parameters already get this from `optimize_circuit`.
//! This does it on the source tree, so every other kernel gets it too.
//!
//! The method is the one in `std/quantum.ph`: easy gates only change what a T is about, so each T is written
//! down as the question it asks at the start of a run of gates. Two with the same question are the same job.
//! One may move to the other only past things that don't mind the order. A run ends at anything that isn't a
//! gate on qubits we can name, or a loop of them, and then nothing moves.

use phase_ast::{
    BinOp, Block, ConstDim, ContractKind, ElseBranch, Expr, ExprKind, Literal, Pattern, PatternKind,
    QKernelDecl, Stmt, TailStmt, UnaryOp,
};
use std::collections::{HashMap, HashSet};

/// More gates than this in one run (loops written out) and the rest starts a new run.
const MOST_GATES: usize = 100_000;
/// Ts that can wait for a partner at once. Past this the oldest stays where it is, which is always safe.
const MOST_WAITING: usize = 4096;

/// A qubit: the name it's reached by, and its place when it's in a register.
type Wire = (String, Option<i128>);

/// Some qubit of a register, with the lowest and highest place it can have.
#[derive(Clone)]
struct Maybe {
    reg: String,
    low: i128,
    high: i128,
}

enum Spot {
    One(Wire),
    Some(Maybe),
}

/// What the kernel says about its names: how big its registers are, and which numbers a `requires` keeps in a range.
#[derive(Default)]
struct Known {
    size: HashMap<String, i128>,
    range: HashMap<String, (i128, i128)>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    H,
    X,
    Y,
    Z,
    S,
    Sdg,
    Cnot,
    Cz,
    Swap,
    T,
    Tdg,
    /// Any turn about X, Y or Z whose angle we don't look at.
    Turn(char),
}

struct Gate {
    kind: Kind,
    a: usize,
    b: usize,
    /// Qubits picked while running, like `q[k]`: this gate happens on one of them, and we don't know which.
    maybe: Vec<Maybe>,
    /// Which statement of the block this is. None inside a loop, where a change would happen every time round.
    home: Option<usize>,
}

/// i^turn X^x Z^z over the wires of a run.
#[derive(Clone, Default)]
struct Row {
    x: Vec<u64>,
    z: Vec<u64>,
    turn: u32,
}

impl Row {
    fn times(&mut self, o: &Row, turn: u32) {
        let mut t = self.turn + o.turn + turn;
        for i in 0..self.x.len() {
            t += 2 * (self.z[i] & o.x[i]).count_ones();
            self.x[i] ^= o.x[i];
            self.z[i] ^= o.z[i];
        }
        self.turn = t % 4;
    }
    fn negate(&mut self) {
        self.turn = (self.turn + 2) % 4;
    }
    fn clashes(&self, o: &Row) -> bool {
        let mut n = 0;
        for i in 0..self.x.len() {
            n += (self.x[i] & o.z[i]).count_ones() + (self.z[i] & o.x[i]).count_ones();
        }
        n % 2 == 1
    }
    fn same_job(&self, o: &Row) -> bool {
        self.x == o.x && self.z == o.z
    }
}

/// What "flip" (0..n) and "is it a 1" (n..2n) of every wire look like from the start of the run.
struct Table {
    n: usize,
    row: Vec<Row>,
}

impl Table {
    fn new(n: usize) -> Self {
        let words = n.div_ceil(64);
        let mut row = vec![Row { x: vec![0; words], z: vec![0; words], turn: 0 }; 2 * n];
        for q in 0..n {
            row[q].x[q / 64] = 1 << (q % 64);
            row[n + q].z[q / 64] = 1 << (q % 64);
        }
        Table { n, row }
    }
    fn times(&mut self, a: usize, b: usize, turn: u32) {
        let o = self.row[b].clone();
        self.row[a].times(&o, turn);
    }
    fn easy(&mut self, kind: Kind, a: usize, b: usize) {
        let n = self.n;
        match kind {
            Kind::H => self.row.swap(a, n + a),
            Kind::S => self.times(a, n + a, 3),
            Kind::Sdg => self.times(a, n + a, 1),
            Kind::X => self.row[n + a].negate(),
            Kind::Z => self.row[a].negate(),
            Kind::Y => {
                self.row[a].negate();
                self.row[n + a].negate();
            }
            Kind::Cnot => {
                self.times(a, b, 0);
                self.times(n + b, n + a, 0);
            }
            Kind::Cz => {
                self.times(a, n + b, 0);
                self.times(b, n + a, 0);
            }
            Kind::Swap => {
                self.row.swap(a, b);
                self.row.swap(n + a, n + b);
            }
            Kind::T | Kind::Tdg | Kind::Turn(_) => {}
        }
    }
    fn about(&self, axis: char, q: usize) -> Row {
        match axis {
            'x' => self.row[q].clone(),
            'z' => self.row[self.n + q].clone(),
            _ => {
                let mut r = self.row[q].clone();
                r.times(&self.row[self.n + q], 1);
                r
            }
        }
    }
}

fn gate_kind(name: &str) -> Option<(Kind, usize, usize)> {
    Some(match name {
        "h" => (Kind::H, 1, 1),
        "x" => (Kind::X, 1, 1),
        "y" => (Kind::Y, 1, 1),
        "z" => (Kind::Z, 1, 1),
        "s" => (Kind::S, 1, 1),
        "sdg" => (Kind::Sdg, 1, 1),
        "t" => (Kind::T, 1, 1),
        "tdg" => (Kind::Tdg, 1, 1),
        "cnot" | "cx" => (Kind::Cnot, 2, 2),
        "cz" => (Kind::Cz, 2, 2),
        "swap" => (Kind::Swap, 2, 2),
        "rx" => (Kind::Turn('x'), 1, 2),
        "ry" => (Kind::Turn('y'), 1, 2),
        "rz" => (Kind::Turn('z'), 1, 2),
        _ => return None,
    })
}

pub(crate) fn is_gate_name(name: &str) -> bool {
    gate_kind(name).is_some()
}

fn whole(e: &Expr, vars: &HashMap<String, i128>) -> Option<i128> {
    match &e.kind {
        ExprKind::Literal(Literal::Int { value, .. }) => i128::try_from(*value).ok(),
        ExprKind::Path(p) => vars.get(&p.as_joined()).copied(),
        ExprKind::Binary { op, lhs, rhs } => {
            let (a, b) = (whole(lhs, vars)?, whole(rhs, vars)?);
            match op {
                BinOp::Add => a.checked_add(b),
                BinOp::Sub => a.checked_sub(b),
                BinOp::Mul => a.checked_mul(b),
                _ => None,
            }
        }
        _ => None,
    }
}

fn spot(e: &Expr, vars: &HashMap<String, i128>, known: &Known) -> Option<Spot> {
    let ExprKind::Unary { op: UnaryOp::RefMut, expr } = &e.kind else {
        return None;
    };
    match &expr.kind {
        ExprKind::Path(p) => Some(Spot::One((p.as_joined(), None))),
        ExprKind::Index { target, indices } if indices.len() == 1 => {
            let ExprKind::Path(p) = &target.kind else {
                return None;
            };
            let reg = p.as_joined();
            if let Some(at) = whole(&indices[0], vars) {
                return Some(Spot::One((reg, Some(at))));
            }
            if !indices[0].only_reads() {
                return None;
            }
            let (low, high) = match &indices[0].kind {
                ExprKind::Path(k) => known.range.get(&k.as_joined()).copied(),
                _ => None,
            }
            .unwrap_or((0, i128::MAX));
            Some(Spot::Some(Maybe { reg, low, high }))
        }
        _ => None,
    }
}

fn call_of(e: &Expr) -> Option<(String, &Vec<phase_ast::Arg>)> {
    let ExprKind::Call { callee, args, .. } = &e.kind else {
        return None;
    };
    let ExprKind::Path(p) = &callee.kind else {
        return None;
    };
    Some((p.as_joined(), args))
}

/// The run being read: its gates and the number each qubit got.
struct Run<'k> {
    known: &'k Known,
    gates: Vec<Gate>,
    wires: HashMap<Wire, usize>,
}

impl<'k> Run<'k> {
    fn wire(&mut self, w: Wire) -> usize {
        let next = self.wires.len();
        *self.wires.entry(w).or_insert(next)
    }

    fn read_expr(&mut self, e: &Expr, vars: &HashMap<String, i128>, home: Option<usize>) -> bool {
        let Some((name, args)) = call_of(e) else {
            return false;
        };
        let Some((kind, qubits, all)) = gate_kind(&name) else {
            return false;
        };
        if args.len() != all || self.gates.len() >= MOST_GATES {
            return false;
        }
        // The angle is worked out where it stands, so it must not do anything else on the way.
        if args[qubits..].iter().any(|x| !x.value.only_reads()) {
            return false;
        }
        let mut wires = Vec::new();
        let mut maybe = Vec::new();
        for arg in &args[..qubits] {
            match spot(&arg.value, vars, self.known) {
                // A name that is a whole register once and a single qubit another time can't be numbered.
                Some(Spot::One(w))
                    if self.wires.keys().chain(&wires).all(|k| k.0 != w.0 || k.1.is_some() == w.1.is_some()) =>
                {
                    wires.push(w)
                }
                Some(Spot::Some(m)) => maybe.push(m),
                _ => return false,
            }
        }
        if wires.len() == 2 && wires[0] == wires[1] {
            return false;
        }
        if !maybe.is_empty() {
            maybe.extend(wires.iter().map(|w| {
                let at = w.1.unwrap_or(0);
                Maybe { reg: w.0.clone(), low: at, high: at }
            }));
            self.gates.push(Gate { kind, a: 0, b: 0, maybe, home: None });
            return true;
        }
        // A gate past the end of its register stops the program, so it has to stay.
        let home = home.filter(|_| match (&wires[0].1, self.known.size.get(&wires[0].0)) {
            (None, _) => true,
            (Some(at), Some(size)) => (0..*size).contains(at),
            _ => false,
        });
        let a = wires[0].clone();
        let b = wires.last().unwrap_or(&a).clone();
        let (a, b) = (self.wire(a), self.wire(b));
        self.gates.push(Gate { kind, a, b, maybe, home });
        true
    }

    /// Reads one statement if it's a gate or a loop of nothing but gates. False leaves the run as it was.
    fn read(&mut self, s: &Stmt, vars: &mut HashMap<String, i128>, home: Option<usize>) -> bool {
        match s {
            Stmt::Tail(TailStmt::Expr(e)) => self.read_expr(e, vars, home),
            Stmt::For { attrs, var, pair_var: None, iter, body, .. } if attrs.is_empty() => {
                let ExprKind::Range { inclusive, start, end } = &iter.kind else {
                    return false;
                };
                let (Some(from), Some(to)) = (whole(start, vars), whole(end, vars)) else {
                    return false;
                };
                let to = if *inclusive { to.saturating_add(1) } else { to };
                if to.saturating_sub(from) > MOST_GATES as i128 {
                    return false;
                }
                let gates = self.gates.len();
                let wires = self.wires.clone();
                let outer = vars.get(var).copied();
                let mut fine = true;
                'rounds: for v in from..to {
                    vars.insert(var.clone(), v);
                    for s in &body.stmts {
                        if !self.read(s, vars, None) {
                            fine = false;
                            break 'rounds;
                        }
                    }
                    if let Some(t) = &body.tail {
                        let TailStmt::Expr(e) = t.as_ref() else {
                            fine = false;
                            break;
                        };
                        if !self.read_expr(e, vars, None) {
                            fine = false;
                            break;
                        }
                    }
                }
                match outer {
                    Some(v) => vars.insert(var.clone(), v),
                    None => vars.remove(var),
                };
                if !fine {
                    self.gates.truncate(gates);
                    self.wires = wires;
                }
                fine
            }
            _ => false,
        }
    }

    /// What every changed statement becomes: a gate, or nothing at all.
    /// `measured` names the register that is measured whole right after this run and never used again.
    fn joined(&self, measured: Option<&str>) -> HashMap<usize, Option<&'static str>> {
        let mut changed = HashMap::new();
        if !self.gates.iter().any(|g| g.home.is_some() && matches!(g.kind, Kind::T | Kind::Tdg)) {
            return changed;
        }
        let mut table = Table::new(self.wires.len());
        let mut waiting: Vec<(usize, i32, Row)> = Vec::new();
        for g in &self.gates {
            if !g.maybe.is_empty() {
                // It may land on any of these. What waits must not mind the order with it on any of them. Then it's
                // as if the gate wasn't there, for everything still waiting.
                for (w, &q) in &self.wires {
                    if !g.maybe.iter().any(|m| m.reg == w.0 && (m.low..=m.high).contains(&w.1.unwrap_or(0))) {
                        continue;
                    }
                    let axes: &[char] = match g.kind {
                        Kind::X | Kind::Turn('x') => &['x'],
                        Kind::Y | Kind::Turn('y') => &['y'],
                        Kind::Z | Kind::S | Kind::Sdg | Kind::T | Kind::Tdg | Kind::Cz | Kind::Turn('z') => &['z'],
                        _ => &['x', 'z'],
                    };
                    for axis in axes {
                        let row = table.about(*axis, q);
                        waiting.retain(|(_, _, w)| !w.clashes(&row));
                    }
                }
                continue;
            }
            let (axis, eighths) = match g.kind {
                Kind::T => ('z', 1),
                Kind::Tdg => ('z', -1),
                Kind::Turn(axis) => (axis, 0),
                _ => {
                    table.easy(g.kind, g.a, g.b);
                    continue;
                }
            };
            let row = table.about(axis, g.a);
            waiting.retain(|(_, _, w)| !w.clashes(&row));
            let Some(home) = g.home else {
                continue;
            };
            if eighths == 0 {
                continue;
            }
            if let Some(k) = waiting.iter().position(|(_, _, w)| w.same_job(&row)) {
                let (first, before, w) = waiting.remove(k);
                let both = if w.turn == row.turn { eighths + before } else { eighths - before };
                changed.insert(first, None);
                let (name, kind) = match both.rem_euclid(8) {
                    0 => (None, None),
                    2 => (Some("s"), Some(Kind::S)),
                    6 => (Some("sdg"), Some(Kind::Sdg)),
                    _ => unreachable!("two single Ts make 0, 2 or 6 eighths"),
                };
                changed.insert(home, name);
                if let Some(kind) = kind {
                    table.easy(kind, g.a, g.a);
                }
                continue;
            }
            if waiting.len() >= MOST_WAITING {
                waiting.remove(0);
            }
            waiting.push((home, eighths, row));
        }
        if let Some(name) = measured {
            if self.wires.keys().all(|w| w.0 == name) {
                // A T that only changes what no measurement asks about can't be noticed.
                for (home, _, w) in &waiting {
                    if (0..table.n).all(|q| !w.clashes(&table.row[table.n + q])) {
                        changed.insert(*home, None);
                    }
                }
            }
        }
        changed
    }
}

fn measured_whole(t: &TailStmt) -> Option<String> {
    let e = match t {
        TailStmt::Let { init, .. } => init,
        TailStmt::Expr(e) => e,
        TailStmt::Return { value: Some(e), .. } => e,
        _ => return None,
    };
    let (name, args) = call_of(e)?;
    let [arg] = args.as_slice() else {
        return None;
    };
    match &arg.value.kind {
        ExprKind::Path(p) if name == "measure_all" => Some(p.as_joined()),
        _ => None,
    }
}

fn rename(s: &mut Stmt, to: &str) {
    if let Stmt::Tail(TailStmt::Expr(Expr { kind: ExprKind::Call { callee, .. }, .. })) = s {
        if let ExprKind::Path(p) = &mut callee.kind {
            p.segments = vec![to.to_string()];
        }
    }
}

fn fold_expr(e: &mut Expr, known: &Known) -> bool {
    match &mut e.kind {
        ExprKind::Block(b) | ExprKind::Region { body: b, .. } => fold_block(b, known),
        ExprKind::If { then_block, else_branch, .. } => {
            let a = fold_block(then_block, known);
            let b = match else_branch {
                Some(ElseBranch::Block(b)) => fold_block(b, known),
                Some(ElseBranch::If(e)) => fold_expr(e, known),
                None => false,
            };
            a || b
        }
        _ => false,
    }
}

fn fold_block(b: &mut Block, known: &Known) -> bool {
    let mut any = false;
    for s in &mut b.stmts {
        any |= match s {
            Stmt::For { body, .. } | Stmt::While { body, .. } | Stmt::Unsafe { body, .. } => {
                fold_block(body, known)
            }
            Stmt::Tail(TailStmt::Expr(e)) => fold_expr(e, known),
            _ => false,
        };
    }
    if let Some(TailStmt::Expr(e)) = b.tail.as_deref_mut() {
        any |= fold_expr(e, known);
    }
    // Every join can bring two others together, so go round until nothing changes.
    loop {
        let mut changed = HashMap::new();
        let mut at = 0;
        while at < b.stmts.len() {
            let mut run = Run { known, gates: Vec::new(), wires: HashMap::new() };
            let mut vars = HashMap::new();
            let from = at;
            while at < b.stmts.len() && run.read(&b.stmts[at], &mut vars, Some(at)) {
                at += 1;
            }
            let next = match b.stmts.get(at) {
                Some(Stmt::Tail(t)) => Some(t),
                Some(_) => None,
                None => b.tail.as_deref(),
            };
            changed.extend(run.joined(next.and_then(measured_whole).as_deref()));
            if at == from {
                at += 1;
            }
        }
        if changed.is_empty() {
            return any;
        }
        any = true;
        let mut k = 0;
        b.stmts.retain_mut(|s| {
            let what = changed.get(&k);
            k += 1;
            match what {
                Some(Some(to)) => rename(s, to),
                Some(None) => return false,
                None => {}
            }
            true
        });
    }
}

/// The kernel with its Ts joined, or None when there was nothing to join.
/// `taken` holds the names of the program's own functions: a program may have its own `t`.
pub(crate) fn fold(qk: &QKernelDecl, taken: &HashSet<&str>) -> Option<QKernelDecl> {
    // Lets a test build the same kernel both ways.
    if std::env::var_os("PHASE_KEEP_ALL_GATES").is_some() || taken.iter().any(|n| is_gate_name(n) || *n == "measure_all") {
        return None;
    }
    let known = facts(qk);
    let mut out = qk.clone();
    fold_block(&mut out.body, &known).then_some(out)
}

fn pattern_names(p: &Pattern, given: &mut HashMap<String, usize>) {
    match &p.kind {
        PatternKind::Path(p) => *given.entry(p.as_joined()).or_default() += 1,
        PatternKind::Tuple(ps) | PatternKind::VariantTuple { patterns: ps, .. } => {
            ps.iter().for_each(|p| pattern_names(p, given))
        }
        _ => {}
    }
}

/// Every name this block gives to something, and the size of the registers among them.
fn names(b: &Block, size: &mut HashMap<String, i128>, given: &mut HashMap<String, usize>) {
    fn expr(e: &Expr, size: &mut HashMap<String, i128>, given: &mut HashMap<String, usize>) {
        match &e.kind {
            ExprKind::Block(b) | ExprKind::Region { body: b, .. } => names(b, size, given),
            ExprKind::If { then_block, else_branch, .. } => {
                names(then_block, size, given);
                match else_branch {
                    Some(ElseBranch::Block(b)) => names(b, size, given),
                    Some(ElseBranch::If(e)) => expr(e, size, given),
                    None => {}
                }
            }
            _ => {}
        }
    }
    let tails = b.stmts.iter().filter_map(|s| match s {
        Stmt::Tail(t) => Some(t),
        _ => None,
    });
    for t in tails.chain(b.tail.as_deref()) {
        match t {
            TailStmt::Let { pattern, init, .. } => {
                pattern_names(pattern, given);
                if let PatternKind::Path(p) = &pattern.kind {
                    if let ExprKind::QRegNew { dim } = &init.kind {
                        if let ConstDim::Int { value, .. } = dim {
                            size.insert(p.as_joined(), i128::from(*value));
                        }
                    }
                }
                expr(init, size, given);
            }
            TailStmt::Expr(e) => expr(e, size, given),
            // A number that changes doesn't keep the range it came in with.
            TailStmt::Assign { lhs: Expr { kind: ExprKind::Path(p), .. }, .. } => {
                *given.entry(p.as_joined()).or_default() += 1;
            }
            _ => {}
        }
    }
    for s in &b.stmts {
        match s {
            Stmt::For { var, body, .. } | Stmt::ParFor { var, body, .. } => {
                if let Stmt::For { pair_var: Some((_, second, _)), .. } = s {
                    *given.entry(second.clone()).or_default() += 1;
                }
                *given.entry(var.clone()).or_default() += 1;
                names(body, size, given);
            }
            Stmt::While { body, .. } | Stmt::Unsafe { body, .. } | Stmt::ParBlock { body, .. } => {
                names(body, size, given)
            }
            Stmt::Tail(_) => {}
        }
    }
}

fn limits(e: &Expr, range: &mut HashMap<String, (i128, i128)>) {
    let ExprKind::Binary { op, lhs, rhs } = &e.kind else {
        return;
    };
    if *op == BinOp::AndAnd {
        limits(lhs, range);
        limits(rhs, range);
        return;
    }
    let none = HashMap::new();
    let (ExprKind::Path(p), Some(v)) = (&lhs.kind, whole(rhs, &none)) else {
        return;
    };
    let r = range.entry(p.as_joined()).or_insert((0, i128::MAX));
    match op {
        BinOp::Ge => r.0 = r.0.max(v),
        BinOp::Gt => r.0 = r.0.max(v + 1),
        BinOp::Le => r.1 = r.1.min(v),
        BinOp::Lt => r.1 = r.1.min(v - 1),
        _ => {}
    }
}

fn facts(qk: &QKernelDecl) -> Known {
    let mut known = Known::default();
    let mut given = HashMap::new();
    names(&qk.body, &mut known.size, &mut given);
    for c in &qk.contracts {
        if c.kind == ContractKind::Requires {
            limits(&c.expr, &mut known.range);
        }
    }
    // A name that means two things, or a number that isn't simply the one handed in, says nothing for sure.
    let handed: HashSet<&str> = qk.params.iter().map(|p| p.name.as_str()).collect();
    known.size.retain(|n, _| given.get(n) == Some(&1) && !handed.contains(n.as_str()));
    known.range.retain(|n, _| !given.contains_key(n) && handed.contains(n.as_str()));
    known
}
