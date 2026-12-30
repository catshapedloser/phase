//! Lists, maps and texts work the way people first type them.
//!
//! Runs on the whole program, library included, right after parsing. It only touches lines the
//! checker would refuse, so a program that built before means exactly what it meant:
//!
//!   let mut xs = []  /  list()  then  xs.push(3)      a list of numbers: `vec()`, or `fvec()` for 2.5
//!   let mut m = map()           then  m.set(k, 2.5)   a map to numbers with a point: `fmap()`
//!   xs[i] = v,  xs[i] += v,  m[word] += 1             `xs.set(i, v)`, `m.add(word, 1)`
//!   let mut s = ""              then  s = format(..)  text the program owns, from the start
//!   for (k, v) in m                                   also over a map to numbers with a point
//!   let mut xs = []             then  xs.push(Seat(1, 2))  a list of your own things (own_lists.rs)
//!   List<Seat>, List<i64>       the type of such a list, for an input or a field
//!   xs.map(|s| s.price)         gives numbers, numbers with a point, texts or things, whichever fits
//!   struct Pet { name: str }    then  Pet(part[0], 4)  a field that owns its text (own_texts.rs)
//!   []  and  {}  where a list or map type is expected  a new one: a field, an input, what a function gives back
//!
//! What a name holds is read from declared types and what functions say they return. When that
//! isn't enough the line stays as written, and the checker says what it always said.

use crate::own_lists::{Things, held_by, list_of, row_of};
use crate::own_texts::{Owned, case_name, fixed_shapes};
use phase_ast::*;
use phase_lexer::Span;
use std::collections::{BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) enum Holds {
    Int,
    Float,
    Bool,
    /// Text written in the program.
    Quoted,
    /// A `str` input that somewhere gets text the program made, for as long as the call takes.
    Lent,
    /// Text the program made.
    Text,
    Bytes,
    Struct(String),
    Many(Box<Holds>),
    #[default]
    Unknown,
}

/// Words that ask something of a list, with a rule between bars or not.
const LIST_WORDS: [&str; 11] =
    ["filter", "map", "sorted_by", "any", "all", "count", "first", "last", "reversed", "pop", "push"];

const LISTS_AND_MAPS: [&str; 6] = ["StrList", "VecI64", "VecF64", "StrMapI64", "StrMapF64", "StrMapStr"];

/// The library's word for a text of its own.
pub(crate) const OWN: &str = "__phase_std_own";

/// A `let`, by where it is and what it names.
pub(crate) type LetKey = (u32, String);

#[derive(Default)]
pub(crate) struct Settler {
    pub(crate) things: Things,
    returns: HashMap<String, Holds>,
    /// The name and kind of each input of a function, or field of a struct.
    pub(crate) takes: HashMap<String, Vec<(String, Holds)>>,
    /// What the function being read gives back.
    pub(crate) gives: Holds,
    /// Its name.
    pub(crate) function: String,
    pub(crate) fields: HashMap<(String, String), Holds>,
    /// Lists this pass started, by the name it gave them.
    made: HashMap<String, Holds>,
    scopes: Vec<HashMap<String, (Holds, Option<LetKey>)>>,
    /// What the program puts into each `let` later on.
    put_in: HashMap<LetKey, Vec<Holds>>,
    pub(crate) assigned: HashMap<LetKey, Vec<Holds>>,
    /// The list or map a function asks for when it gets this `let`.
    asked: HashMap<LetKey, Holds>,
    /// The places written as `str` that own their text, and what the notes for that need.
    pub(crate) owned: Owned,
    pub(crate) fixed: HashSet<String>,
    /// Texts written at the top of the program.
    names: HashMap<String, (Holds, Option<LetKey>)>,
    /// Inputs that borrow, by function and place.
    borrows: HashSet<(String, usize)>,
    /// What the last line of a block is, by where it stands.
    pub(crate) ends: HashMap<(u32, u32), Holds>,
    /// How often each `let` is read, how many loops it stands in, and how many are around us now.
    pub(crate) uses: HashMap<LetKey, u32>,
    pub(crate) uses_now: HashMap<LetKey, u32>,
    pub(crate) counted: bool,
    /// Each `let` that was only a `str` as the program was typed.
    pub(crate) looks: HashSet<LetKey>,
    pub(crate) born: HashMap<LetKey, u32>,
    pub(crate) around: u32,
    pub(crate) changed: bool,
    starts_known: bool,
    wants: BTreeSet<String>,
    fresh: u32,
}

pub(crate) fn settle(prog: &mut Program) {
    run(prog);
}

/// The library words this program would use if it had them. The one who brings the library asks.
pub(crate) fn wants(mut prog: Program) -> BTreeSet<String> {
    run(&mut prog)
}

fn run(prog: &mut Program) -> BTreeSet<String> {
    let fixed = fixed_shapes(prog);
    let mut owned = Owned::default();
    // A field that owns its text can make another one do so, so go round until none is new.
    loop {
        let mut trial = prog.clone();
        owned.apply(&mut trial);
        let mut s = Settler {
            things: Things::of(&trial),
            fixed: fixed.clone(),
            owned: owned.clone(),
            ..Settler::default()
        };
        s.whole(&mut trial);
        if s.owned == owned {
            *prog = trial;
            s.wants.extend(owned.words());
            return s.wants;
        }
        owned = s.owned;
    }
}

pub(crate) fn holds_type(ty: &TypeExpr) -> Holds {
    match &ty.base {
        BaseType::Named { path, .. } => match path.segments.last().map(String::as_str) {
            Some("i64" | "i32" | "i16" | "i8" | "u64" | "u32" | "u16" | "u8" | "usize" | "isize") => Holds::Int,
            Some("f64" | "f32") => Holds::Float,
            Some("bool") => Holds::Bool,
            Some("str") => Holds::Quoted,
            Some(name) => Holds::Struct(name.to_string()),
            None => Holds::Unknown,
        },
        BaseType::Tensor { elem, .. } if is_byte(elem) => Holds::Text,
        BaseType::Tensor { elem, .. } | BaseType::Array { elem, .. } => Holds::Many(Box::new(holds_type(elem))),
        BaseType::Ref { inner, .. } => match inner.as_ref() {
            RefInner::Slice { elem, .. } if is_byte(elem) => Holds::Bytes,
            RefInner::Slice { elem, .. } => Holds::Many(Box::new(holds_type(elem))),
            RefInner::Type(t) => holds_type(t),
        },
        _ => Holds::Unknown,
    }
}

pub(crate) fn is_byte(ty: &TypeExpr) -> bool {
    matches!(&ty.base, BaseType::Named { path, .. } if path.segments.len() == 1 && path.segments[0] == "u8")
}

fn name_of(e: &Expr) -> Option<&str> {
    match &e.kind {
        ExprKind::Path(p) if p.segments.len() == 1 => Some(&p.segments[0]),
        ExprKind::Unary { op: UnaryOp::Ref | UnaryOp::RefMut | UnaryOp::Deref, expr } => name_of(expr),
        _ => None,
    }
}

/// Reading it twice gives the same answer and runs nothing twice.
fn is_plain(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Literal(_) => true,
        ExprKind::Path(_) => true,
        ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } => is_plain(expr),
        ExprKind::FieldAccess { target, .. } => is_plain(target),
        ExprKind::Binary { lhs, rhs, .. } => is_plain(lhs) && is_plain(rhs),
        ExprKind::Index { target, indices } => is_plain(target) && indices.iter().all(is_plain),
        _ => false,
    }
}

/// `{}`
fn is_nothing(e: &Expr) -> bool {
    matches!(&e.kind, ExprKind::Block(b) if b.stmts.is_empty() && b.tail.is_none())
}

pub(crate) fn node(span: Span, kind: ExprKind) -> Expr {
    Expr { id: NodeId(0), span, kind }
}

pub(crate) fn var(span: Span, name: &str) -> Expr {
    node(span, ExprKind::Path(Path { span, segments: vec![name.to_string()] }))
}

pub(crate) fn call(span: Span, callee: Expr, args: Vec<Expr>) -> Expr {
    let args = args.into_iter().map(|value| Arg { id: NodeId(0), span: value.span, name: None, value }).collect();
    node(span, ExprKind::Call { callee: Box::new(callee), args, in_region: None })
}

pub(crate) fn method(span: Span, target: Expr, name: &str, args: Vec<Expr>) -> Expr {
    call(span, node(span, ExprKind::FieldAccess { target: Box::new(target), field: name.to_string() }), args)
}

pub(crate) fn let_stmt(span: Span, is_mut: bool, name: &str, init: Expr) -> Stmt {
    let kind = PatternKind::Path(Path { span, segments: vec![name.to_string()] });
    let pattern = Pattern { id: NodeId(0), span, kind };
    Stmt::Tail(TailStmt::Let { id: NodeId(0), span, attrs: vec![], is_mut, pattern, ty: None, init })
}


impl Settler {
    /// Text of its own, with what `e` says.
    pub(crate) fn own_text(&mut self, e: &mut Expr) {
        let span = e.span;
        let text = std::mem::replace(e, node(span, ExprKind::Unit));
        // A program may have a `format` that does something else.
        *e = if self.takes.contains_key("format") {
            self.has(OWN);
            call(span, var(span, OWN), vec![text])
        } else {
            let shape = node(span, ExprKind::Literal(Literal::Str("{}".to_string())));
            call(span, var(span, "format"), vec![shape, text])
        };
    }

    fn whole(&mut self, prog: &mut Program) {
        self.name_lists(prog);
        self.learn(prog);
        // What one list holds can hang on another, so go round until nothing changes. Only then is it
        // clear which library word `xs[i] = v` stands for, and one last round writes those.
        for round in 0..8 {
            self.starts_known = round == 7 || (round > 0 && !self.changed);
            self.changed = false;
            self.uses = std::mem::take(&mut self.uses_now);
            self.counted = round > 0;
            for item in &mut prog.items {
                if let ItemBody::Fn(f) = &mut item.body {
                    self.function(f);
                }
            }
            if self.starts_known {
                break;
            }
        }
    }

    fn function(&mut self, f: &mut FnDecl) {
        self.scopes = vec![self.names.clone(), HashMap::new()];
        self.ends.clear();
        self.function.clone_from(&f.sig.name);
        for p in &f.sig.params {
            let holds = match holds_type(&p.ty) {
                Holds::Quoted if self.owned.is_lent(&f.sig.name, &p.name) => Holds::Lent,
                other => other,
            };
            self.bind(&p.name, holds, None);
        }
        self.gives = f.sig.ret_type.as_ref().map_or(Holds::Unknown, holds_type);
        self.block(&mut f.body);
        if let Some(TailStmt::Expr(e)) = f.body.tail.as_deref_mut() {
            self.start_as(e, &self.gives.clone());
            self.give_back(e);
        }
    }

    /// `List<Seat>` is the list that holds seats, `List<i64>` the library's list of numbers.
    fn name_lists(&mut self, prog: &mut Program) {
        if self.things.has("List") {
            return;
        }
        for item in &mut prog.items {
            match &mut item.body {
                ItemBody::Fn(f) => {
                    f.sig.params.iter_mut().for_each(|p| self.name_list(&mut p.ty));
                    f.sig.ret_type.iter_mut().for_each(|t| self.name_list(t));
                }
                ItemBody::Struct(d) => d.fields.iter_mut().for_each(|f| self.name_list(&mut f.ty)),
                _ => {}
            }
        }
    }

    fn name_list(&mut self, ty: &mut TypeExpr) {
        match &mut ty.base {
            BaseType::Ref { inner, .. } => {
                let list = match inner.as_ref() {
                    RefInner::Slice { elem, .. } => self.list_for(elem),
                    RefInner::Type(_) => None,
                };
                if let Some(list) = list {
                    let path = Path { span: ty.span, segments: vec![list] };
                    let base = BaseType::Named { path, type_args: vec![] };
                    let whole = TypeExpr { id: ty.id, span: ty.span, mode: None, base, region: None };
                    **inner = RefInner::Type(Box::new(whole));
                }
                if let RefInner::Type(t) = inner.as_mut() {
                    self.name_list(t);
                }
            }
            BaseType::Array { elem, .. } if let Some(list) = self.list_for(elem) => {
                self.wants.insert(format!("{list}__new"));
                let path = Path { span: ty.span, segments: vec![list] };
                ty.base = BaseType::Named { path, type_args: vec![] };
            }
            BaseType::Named { path, type_args } if type_args.len() == 1 && path.segments == ["List"] => {
                let list = match holds_type(&type_args[0]) {
                    Holds::Int => "VecI64".to_string(),
                    Holds::Float => "VecF64".to_string(),
                    Holds::Quoted | Holds::Text => "StrList".to_string(),
                    Holds::Struct(thing) if self.things.rows(&thing).is_some() => list_of(&thing),
                    _ => return,
                };
                if held_by(&list).is_some() {
                    self.wants.insert(format!("{list}__new"));
                }
                path.segments = vec![list];
                type_args.clear();
            }
            _ => {}
        }
    }

    /// The struct a list of the program's own things holds.
    pub(crate) fn thing_in(&self, holds: &Holds) -> Option<String> {
        let Holds::Struct(list) = holds else { return None };
        held_by(list).filter(|thing| self.things.rows(thing).is_some()).map(str::to_string)
    }

    /// What one thing in this list is.
    fn one_of(&self, list: &Holds) -> Holds {
        match list {
            Holds::Many(one) => one.as_ref().clone(),
            Holds::Struct(s) if s == "VecI64" => Holds::Int,
            Holds::Struct(s) if s == "VecF64" => Holds::Float,
            Holds::Struct(s) if s == "StrList" => Holds::Bytes,
            _ => self.thing_in(list).map_or(Holds::Unknown, Holds::Struct),
        }
    }

    fn learn(&mut self, prog: &Program) {
        for item in &prog.items {
            match &item.body {
                ItemBody::Fn(f) => {
                    let ret = f.sig.ret_type.as_ref().map_or(Holds::Unknown, holds_type);
                    self.returns.insert(f.sig.name.clone(), ret);
                    let takes = f.sig.params.iter().map(|p| (p.name.clone(), holds_type(&p.ty))).collect();
                    self.takes.insert(f.sig.name.clone(), takes);
                    for (i, p) in f.sig.params.iter().enumerate() {
                        if matches!(p.ty.base, BaseType::Ref { .. }) {
                            self.borrows.insert((f.sig.name.clone(), i));
                        }
                    }
                }
                ItemBody::Struct(d) => {
                    self.returns.insert(d.name.clone(), Holds::Struct(d.name.clone()));
                    let takes = d.fields.iter().map(|f| (f.name.clone(), holds_type(&f.ty))).collect();
                    self.takes.insert(d.name.clone(), takes);
                    for f in &d.fields {
                        self.fields.insert((d.name.clone(), f.name.clone()), holds_type(&f.ty));
                    }
                }
                ItemBody::Enum(d) => {
                    for v in &d.variants {
                        let takes = v.payload.iter().enumerate().map(|(i, t)| (i.to_string(), holds_type(t))).collect();
                        let case = case_name(&d.name, &v.name);
                        self.takes.insert(case.clone(), takes);
                        for (i, t) in v.payload.iter().enumerate() {
                            self.fields.insert((case.clone(), i.to_string()), holds_type(t));
                        }
                    }
                }
                ItemBody::Const { name, ty, .. } if holds_type(ty) == Holds::Quoted => {
                    self.names.insert(name.clone(), (Holds::Quoted, None));
                }
                _ => {}
            }
        }
    }

    fn bind(&mut self, name: &str, holds: Holds, key: Option<LetKey>) {
        if let Some(top) = self.scopes.last_mut() {
            top.insert(name.to_string(), (holds, key));
        }
    }

    pub(crate) fn look(&self, name: &str) -> Option<&(Holds, Option<LetKey>)> {
        self.scopes.iter().rev().find_map(|s| s.get(name))
    }

    /// `list`, `vec` and the others are the library's own words, unless the program has its own.
    fn makes(&mut self, word: &str, what: &str) -> bool {
        self.has(word) && self.takes[word].is_empty() && self.returned(word) == Holds::Struct(what.to_string())
    }

    /// True when the word is here. Otherwise it goes on the list of words to bring.
    fn has(&mut self, word: &str) -> bool {
        let here = self.takes.contains_key(word);
        if !here {
            self.wants.insert(word.to_string());
        }
        here
    }

    fn has_all(&mut self, kind: &str, words: &[&str]) -> bool {
        words.iter().fold(true, |all, w| self.has(&format!("{kind}__{w}")) && all)
    }

    pub(crate) fn holds(&self, e: &Expr) -> Holds {
        match &e.kind {
            ExprKind::Literal(l) => match l {
                Literal::Int { .. } => Holds::Int,
                Literal::Float { .. } => Holds::Float,
                Literal::Bool(_) => Holds::Bool,
                Literal::Str(_) => Holds::Quoted,
                Literal::Char(_) => Holds::Unknown,
            },
            ExprKind::Path(p) if p.segments.len() == 1 => {
                self.look(&p.segments[0]).map_or(Holds::Unknown, |b| b.0.clone())
            }
            ExprKind::Unary { op: UnaryOp::Not, .. } => Holds::Bool,
            ExprKind::Unary { expr, .. } => self.holds(expr),
            ExprKind::Cast { ty: CastType::Path(p), .. } => match p.segments.last().map(String::as_str) {
                Some("f64" | "f32") => Holds::Float,
                Some(_) => Holds::Int,
                None => Holds::Unknown,
            },
            ExprKind::Binary { op, lhs, rhs } => match op {
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem => match self.holds(lhs) {
                    // By now `p + q` with a meaning of its own is a call.
                    Holds::Struct(_) => Holds::Unknown,
                    Holds::Unknown => self.holds(rhs),
                    known => known,
                },
                BinOp::Eq | BinOp::Neq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::OrOr | BinOp::AndAnd => {
                    Holds::Bool
                }
                _ => Holds::Unknown,
            },
            ExprKind::Array(es) => Holds::Many(Box::new(es.first().map_or(Holds::Unknown, |x| self.holds(x)))),
            ExprKind::Block(b) => self.holds_block(b),
            ExprKind::If { then_block, .. } => self.holds_block(then_block),
            ExprKind::FieldAccess { field, .. } if field == "n" || field == "len" => Holds::Int,
            ExprKind::FieldAccess { target, field } => match self.holds(target) {
                Holds::Struct(s) => self.fields.get(&(s, field.clone())).cloned().unwrap_or(Holds::Unknown),
                _ => Holds::Unknown,
            },
            ExprKind::Index { target, indices } if indices.len() == 1 => {
                if matches!(indices[0].kind, ExprKind::Range { .. }) {
                    return Holds::Unknown;
                }
                match self.holds(target) {
                    Holds::Many(one) => *one,
                    Holds::Struct(s) if s == "StrList" => Holds::Text,
                    Holds::Struct(s) => self.returned(&format!("{s}__index")),
                    Holds::Text | Holds::Quoted | Holds::Lent | Holds::Bytes => Holds::Int,
                    _ => Holds::Unknown,
                }
            }
            ExprKind::Call { callee, args, .. } => match &callee.kind {
                ExprKind::Path(p) if p.segments.len() == 1 => match p.segments[0].as_str() {
                    "format" if !self.returns.contains_key("format") => Holds::Text,
                    word if self.returns.contains_key(word) => self.returned(word),
                    word => args.first().map_or(Holds::Unknown, |a| self.answer(&self.holds(&a.value), word)),
                },
                ExprKind::FieldAccess { target, field } => self.answer(&self.holds(target), field),
                _ => Holds::Unknown,
            },
            _ => Holds::Unknown,
        }
    }

    fn holds_block(&self, b: &Block) -> Holds {
        match b.tail.as_deref() {
            Some(TailStmt::Expr(e)) if b.stmts.is_empty() => self.holds(e),
            Some(TailStmt::Expr(e)) => name_of(e).and_then(|n| self.made.get(n)).cloned().unwrap_or(Holds::Unknown),
            _ => Holds::Unknown,
        }
    }

    fn returned(&self, word: &str) -> Holds {
        self.returns.get(word).cloned().unwrap_or(Holds::Unknown)
    }

    /// What `thing.word()` gives back.
    fn answer(&self, thing: &Holds, word: &str) -> Holds {
        let family = match thing {
            Holds::Struct(s) => s.as_str(),
            Holds::Quoted | Holds::Lent | Holds::Text | Holds::Bytes => "Bytes",
            Holds::Many(one) => match one.as_ref() {
                Holds::Int => "Ints",
                Holds::Float => "Floats",
                Holds::Bool => "Bools",
                Holds::Quoted => "Strs",
                _ => "",
            },
            _ => "",
        };
        if word == "len" {
            return Holds::Int;
        }
        match self.returned(&format!("{family}__{word}")) {
            Holds::Unknown => self.returned(word),
            known => known,
        }
    }

    /// `m["tea"] = 0` where the map holds 2.5 and the like: the 0 is 0.0.
    fn with_a_point(&mut self, target: &Expr, value: &mut Expr) {
        let Holds::Struct(kind) = self.holds(target) else { return };
        if !matches!(kind.as_str(), "VecF64" | "StrMapF64") {
            return;
        }
        if let ExprKind::Literal(Literal::Int { value: whole, suffix: None, .. }) = value.kind {
            let point = Literal::Float { value: whole as f64, suffix: None, raw: format!("{whole}.0") };
            value.kind = ExprKind::Literal(point);
            self.changed = true;
        }
    }

    fn note(&mut self, target: &Expr, value: Holds, whole: bool) {
        let Some((_, Some(key))) = name_of(target).and_then(|n| self.look(n)).cloned() else { return };
        let notes = if whole { &mut self.assigned } else { &mut self.put_in };
        let seen = notes.entry(key).or_default();
        if value != Holds::Unknown && !seen.contains(&value) {
            seen.push(value);
            self.changed = true;
        }
    }

    fn block(&mut self, b: &mut Block) {
        self.scopes.push(HashMap::new());
        for s in &mut b.stmts {
            self.stmt(s);
        }
        if let Some(t) = &mut b.tail {
            self.tail(t);
            if let TailStmt::Expr(e) = t.as_mut() {
                self.copy_out(e);
                self.note_end(e);
            }
        }
        self.scopes.pop();
    }

    /// A body that can run many times over.
    fn again(&mut self, b: &mut Block) {
        self.around += 1;
        self.block(b);
        self.around -= 1;
    }

    fn stmt(&mut self, s: &mut Stmt) {
        self.map_loop(s);
        self.own_list_loop(s);
        match s {
            Stmt::Tail(t) => self.tail(t),
            Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => self.block(body),
            Stmt::While { cond, body, .. } => {
                self.around += 1;
                self.expr(cond);
                self.around -= 1;
                self.again(body);
            }
            Stmt::ParFor { var, iter, body, .. } => {
                self.expr(iter);
                self.scopes.push(HashMap::from([(var.clone(), (Holds::Int, None))]));
                self.again(body);
                self.scopes.pop();
            }
            Stmt::For { var, pair_var, iter, body, .. } => {
                self.expr(iter);
                let (place, thing) = match self.holds(iter) {
                    Holds::Struct(s) if s == "StrMapI64" => (Holds::Text, Holds::Int),
                    Holds::Struct(s) if s == "StrMapF64" => (Holds::Text, Holds::Float),
                    Holds::Struct(s) if s == "StrMapStr" => (Holds::Text, Holds::Text),
                    Holds::Struct(s) if s == "StrList" => (Holds::Int, Holds::Text),
                    Holds::Struct(s) if s == "VecI64" => (Holds::Int, Holds::Int),
                    Holds::Struct(s) if s == "VecF64" => (Holds::Int, Holds::Float),
                    Holds::Many(one) => (Holds::Int, *one),
                    own if self.thing_in(&own).is_some() => (Holds::Int, self.one_of(&own)),
                    _ if matches!(iter.kind, ExprKind::Range { .. }) => (Holds::Int, Holds::Int),
                    _ => (Holds::Unknown, Holds::Unknown),
                };
                let mut names = HashMap::new();
                match pair_var {
                    Some((_, first, _)) => {
                        names.insert(first.clone(), (place, None));
                        names.insert(var.clone(), (thing, None));
                    }
                    None => {
                        names.insert(var.clone(), (thing, None));
                    }
                }
                self.scopes.push(names);
                self.again(body);
                self.scopes.pop();
            }
        }
    }

    /// `for s in seats` over a list of the program's own things, one place at a time.
    fn own_list_loop(&mut self, s: &mut Stmt) {
        if !self.starts_known {
            return;
        }
        let Stmt::For { var: value, var_span, pair_var, iter, body, .. } = s else { return };
        if self.thing_in(&self.holds(iter)).is_none() {
            return;
        }
        self.changed = true;
        self.fresh += 1;
        let here = iter.span;
        let source = match iter.kind.clone() {
            ExprKind::Unary { op: UnaryOp::Ref, expr } => *expr,
            _ => iter.clone(),
        };
        let named = is_plain(&source);
        let all = format!("__own_{}", self.fresh);
        let list = if named { source.clone() } else { var(here, &all) };
        let at = pair_var.take().map_or_else(|| format!("__at_{}", self.fresh), |(_, first, _)| first);
        let one = ExprKind::Index { target: Box::new(list.clone()), indices: vec![var(here, &at)] };
        body.stmts.insert(0, let_stmt(*var_span, false, value, node(*var_span, one)));
        *value = at;
        let zero = Literal::Int { value: 0, suffix: None, raw: "0".to_string() };
        *iter = node(
            here,
            ExprKind::Range {
                inclusive: false,
                start: Box::new(node(here, ExprKind::Literal(zero))),
                end: Box::new(method(here, list, "len", vec![])),
            },
        );
        if !named {
            let around = s.clone();
            let b = Block { id: NodeId(0), span: here, stmts: vec![let_stmt(here, false, &all, source), around], tail: None };
            *s = Stmt::Tail(TailStmt::Expr(node(here, ExprKind::Block(b))));
        }
    }

    /// `seats[i].price` reads or changes one field where it is, and leaves the others alone.
    fn field_in_place(&mut self, e: &mut Expr) {
        if !self.starts_known {
            return;
        }
        let ExprKind::FieldAccess { target, field } = &e.kind else { return };
        let ExprKind::Index { target: list, indices } = &target.kind else { return };
        if indices.len() != 1 || !is_plain(list) || matches!(indices[0].kind, ExprKind::Range { .. }) {
            return;
        }
        let Some(thing) = self.thing_in(&self.holds(list)) else { return };
        let is_row = self.things.rows(&thing).is_some_and(|rows| rows.iter().any(|(name, _)| name == field));
        if !is_row || !self.has(&format!("{}__at", list_of(&thing))) {
            return;
        }
        let row = node(e.span, ExprKind::FieldAccess { target: list.clone(), field: row_of(field) });
        let at = method(indices[0].span, list.as_ref().clone(), "at", indices.clone());
        self.changed = true;
        e.kind = ExprKind::Index { target: Box::new(row), indices: vec![at] };
    }

    /// `println("{xs}")` where `xs` is a list: `[3, 1, 2]`.
    fn show_lists(&mut self, e: &mut Expr) {
        let ExprKind::Call { callee, args, .. } = &mut e.kind else { return };
        let Some("println" | "print" | "format") = name_of(callee) else { return };
        if !self.starts_known || !matches!(args.first().map(|a| &a.value.kind), Some(ExprKind::Literal(Literal::Str(_)))) {
            return;
        }
        for a in args.iter_mut().skip(1) {
            let family = match self.holds(&a.value) {
                Holds::Many(one) => match *one {
                    Holds::Int => "Ints",
                    Holds::Float => "Floats",
                    Holds::Quoted => "Strs",
                    _ => continue,
                },
                Holds::Struct(s) if s == "VecI64" => "VecI64",
                Holds::Struct(s) if s == "VecF64" => "VecF64",
                Holds::Struct(s) if s == "StrList" => "StrList",
                _ => continue,
            };
            if self.has(&format!("{family}__shown")) {
                let list = std::mem::replace(&mut a.value, node(a.span, ExprKind::Unit));
                a.value = method(list.span, list, "shown", vec![]);
                self.changed = true;
            }
        }
    }

    /// `p + q` for a struct of the program's own that says what `add` means for it.
    fn own_sign(&mut self, e: &mut Expr) {
        let ExprKind::Binary { op, lhs, rhs } = &e.kind else { return };
        let word = match op {
            BinOp::Add => "add",
            BinOp::Sub => "sub",
            BinOp::Mul => "mul",
            BinOp::Div => "div",
            _ => return,
        };
        let Holds::Struct(thing) = self.holds(lhs) else { return };
        if !self.things.has(&thing) || self.takes.get(&format!("{thing}__{word}")).is_none_or(|t| t.len() != 2) {
            return;
        }
        *e = method(e.span, lhs.as_ref().clone(), word, vec![rhs.as_ref().clone()]);
        self.changed = true;
    }

    /// `seats.map(|s| s.name)`: which of the list's words fits what the rule gives back.
    fn fit_rule(&mut self, e: &mut Expr) {
        let ExprKind::Call { callee, args, .. } = &mut e.kind else { return };
        // `filter(seats, ..)` is `seats.filter(..)`.
        if let ExprKind::Path(p) = &callee.kind {
            let [word] = p.segments.as_slice() else { return };
            let word = word.clone();
            let ours = LIST_WORDS.contains(&word.as_str()) && !self.takes.contains_key(&word) && self.look(&word).is_none();
            if !ours || args.is_empty() || self.thing_in(&self.holds(&args[0].value)).is_none() {
                return;
            }
            let on = args.remove(0).value;
            **callee = node(callee.span, ExprKind::FieldAccess { target: Box::new(on), field: word });
            self.changed = true;
        }
        let ExprKind::FieldAccess { target, field } = &mut callee.kind else { return };
        if !LIST_WORDS.contains(&field.as_str()) {
            return;
        }
        let on = self.holds(target);
        // A plain `[Seat(1, 2), Seat(3, 4)]` that gets asked something becomes a list.
        if let Holds::Many(one) = &on {
            if let Holds::Struct(thing) = one.as_ref() {
                if self.things.rows(thing).is_some() && !self.takes.contains_key(field.as_str()) {
                    let list = Holds::Struct(list_of(thing));
                    match target.kind {
                        ExprKind::Array(_) => self.start_as(target, &list),
                        _ => self.note_kind(target, &list),
                    }
                }
            }
            return;
        }
        let Some(thing) = self.thing_in(&on) else { return };
        if !matches!(field.as_str(), "map" | "sorted_by") {
            return;
        }
        let [Arg { value: Expr { kind: ExprKind::Closure { params, body, .. }, .. }, .. }] = args.as_mut_slice() else { return };
        let [param] = params.as_slice() else { return };
        self.scopes.push(HashMap::from([(param.name.clone(), (Holds::Struct(thing.clone()), None))]));
        let gives = self.holds(body);
        self.scopes.pop();
        let ending = match gives {
            Holds::Float => "floats".to_string(),
            Holds::Text | Holds::Quoted | Holds::Lent | Holds::Bytes => {
                if gives != Holds::Text || is_plain(body) {
                    self.own_text(body);
                }
                "texts".to_string()
            }
            Holds::Struct(other) if field == "map" && self.things.rows(&other).is_some() => list_of(&other),
            _ => return,
        };
        let better = format!("{field}_{ending}");
        self.has(&format!("{}__{better}", list_of(&thing)));
        *field = better;
        self.changed = true;
    }

    /// `for (name, x) in m` over a map to numbers with a point or to texts, one place at a time.
    fn map_loop(&mut self, s: &mut Stmt) {
        if !self.starts_known {
            return;
        }
        let Stmt::For { id, span, attrs, var_id, var: value, var_span, pair_var, iter, body } = s else { return };
        let Some((_, key, key_span)) = pair_var.clone() else { return };
        let kind = match self.holds(iter) {
            Holds::Struct(s) if s == "StrMapF64" || s == "StrMapStr" => s,
            _ => return,
        };
        if !self.has_all(&kind, &["len", "key", "val"]) {
            return;
        }
        self.changed = true;
        self.fresh += 1;
        let (at, all) = (format!("__at_{}", self.fresh), format!("__map_{}", self.fresh));
        let here = iter.span;
        let source = match iter.kind.clone() {
            ExprKind::Unary { op: UnaryOp::Ref, expr } => *expr,
            _ => iter.clone(),
        };
        let named = matches!(source.kind, ExprKind::Path(_));
        let map = if named { source.clone() } else { var(here, &all) };
        let mut inner = body.clone();
        let reads = [
            let_stmt(key_span, false, &key, method(key_span, map.clone(), "key", vec![var(here, &at)])),
            let_stmt(*var_span, false, value, method(*var_span, map.clone(), "val", vec![var(here, &at)])),
        ];
        inner.stmts.splice(0..0, reads);
        let zero = Literal::Int { value: 0, suffix: None, raw: "0".to_string() };
        let range = ExprKind::Range {
            inclusive: false,
            start: Box::new(node(here, ExprKind::Literal(zero))),
            end: Box::new(method(here, map, "len", vec![])),
        };
        let around = Stmt::For {
            id: *id,
            span: *span,
            attrs: attrs.clone(),
            var_id: *var_id,
            var: at,
            var_span: *var_span,
            pair_var: None,
            iter: node(here, range),
            body: inner,
        };
        if named {
            *s = around;
        } else {
            let span = *span;
            let stmts = vec![let_stmt(here, false, &all, source), around];
            let b = Block { id: NodeId(0), span, stmts, tail: None };
            *s = Stmt::Tail(TailStmt::Expr(node(span, ExprKind::Block(b))));
        }
    }

    fn tail(&mut self, t: &mut TailStmt) {
        match t {
            TailStmt::Let { span, is_mut, pattern, ty, init, .. } => {
                self.expr(init);
                let name = match &pattern.kind {
                    PatternKind::Path(p) if p.segments.len() == 1 => p.segments[0].clone(),
                    _ => return self.forget(pattern),
                };
                let key = (span.start, name.clone());
                if let Some(ty) = ty {
                    self.name_list(ty);
                    self.own_note(&key, ty, init);
                }
                self.copy_out(init);
                match ty {
                    Some(ty) => self.start_as(init, &holds_type(ty)),
                    None if *is_mut => self.settle_start(&key, init),
                    None => {
                        let asked = self.asked.get(&key).filter(|k| self.thing_in(k).is_some()).cloned();
                        if let Some(list) = asked.or_else(|| self.list_of_owned(init)) {
                            self.start_as(init, &list);
                        }
                    }
                }
                let holds = ty.as_ref().map_or_else(|| self.holds(init), holds_type);
                self.note_birth(&key);
                self.bind(&name, holds, Some(key));
            }
            TailStmt::Assign { span, lhs, op, rhs, .. } => {
                self.expr(rhs);
                if let ExprKind::Index { target, indices } = &mut lhs.kind {
                    self.expr(target);
                    indices.iter_mut().for_each(|i| self.expr(i));
                    let value = self.holds(rhs);
                    self.note(target, value, false);
                    self.copy_out(rhs);
                    self.with_a_point(target, rhs);
                    if let Some(better) = self.set_at(*span, target, indices, *op, rhs) {
                        self.changed = true;
                        *t = TailStmt::Expr(better);
                    }
                    return;
                }
                if let (ExprKind::FieldAccess { target, field }, AssignOp::Assign) = (&lhs.kind, *op) {
                    if let Holds::Struct(thing) = self.holds(target) {
                        let want = self.fields.get(&(thing.clone(), field.clone())).cloned().unwrap_or(Holds::Unknown);
                        self.fit_text(&thing, field, &want, rhs);
                        self.copy_out(rhs);
                    }
                }
                self.expr(lhs);
                // `seats[i].name = ..` is by now a place in the row of names.
                if let ExprKind::Index { target, indices } = &lhs.kind {
                    if let Some(better) = self.set_at(*span, target, indices, *op, rhs) {
                        self.changed = true;
                        *t = TailStmt::Expr(better);
                    }
                    return;
                }
                if name_of(lhs).is_some() && matches!(lhs.kind, ExprKind::Path(_) | ExprKind::Unary { .. }) && *op == AssignOp::Assign {
                    let value = self.holds(rhs);
                    self.note(lhs, value, true);
                    self.copy_out(rhs);
                    if self.holds(lhs) == Holds::Text && matches!(self.holds(rhs), Holds::Quoted | Holds::Lent | Holds::Bytes) {
                        self.changed = true;
                        self.own_text(rhs);
                    }
                    self.start_as(rhs, &self.holds(lhs));
                }
            }
            TailStmt::Return { value: Some(e), .. } => {
                self.expr(e);
                self.start_as(e, &self.gives.clone());
                self.copy_out(e);
                self.give_back(e);
            }
            TailStmt::Break { value: Some(e), .. } | TailStmt::Expr(e) => {
                self.expr(e)
            }
            TailStmt::Invariant { cond, .. } | TailStmt::Assert { cond, .. } => self.expr(cond),
            _ => {}
        }
    }

    fn forget(&mut self, p: &Pattern) {
        match &p.kind {
            PatternKind::Path(path) if path.segments.len() == 1 => {
                self.bind(&path.segments[0], Holds::Unknown, None);
            }
            PatternKind::VariantTuple { path, patterns } => {
                let case = path.as_joined();
                for (i, p) in patterns.iter().enumerate() {
                    match (&p.kind, self.fields.get(&(case.clone(), i.to_string())).cloned()) {
                        (PatternKind::Path(name), Some(holds)) if name.segments.len() == 1 => {
                            self.bind(&name.segments[0], holds, None);
                        }
                        _ => self.forget(p),
                    }
                }
            }
            PatternKind::Tuple(ps) => {
                ps.iter().for_each(|p| self.forget(p));
            }
            _ => {}
        }
    }

    /// Gives a list, a map or a text the start that fits what goes in later.
    fn settle_start(&mut self, key: &LetKey, init: &mut Expr) {
        if matches!(self.holds(init), Holds::Quoted | Holds::Lent) {
            let made = |a: &Vec<Holds>| a.iter().any(|h| matches!(h, Holds::Text | Holds::Lent | Holds::Bytes));
            if self.assigned.get(key).is_some_and(made) {
                self.note_look(key);
                self.own_text(init);
                self.changed = true;
            }
            return;
        }
        let put = self.put_in.get(key).cloned().unwrap_or_default();
        // `fill(&mut xs)` says what `xs` has to be.
        if let Some(kind) = self.asked.get(key).cloned() {
            return self.start_as(init, &kind);
        }
        if let Some(list) = self.list_of_owned(init) {
            return self.start_as(init, &list);
        }
        let nothing = is_nothing(init);
        let thing = put.iter().find_map(|h| match h {
            Holds::Struct(s) if self.things.rows(s).is_some() => Some(s.clone()),
            _ => None,
        });
        if let Some(thing) = thing {
            // `list()` and `vec()` are as good a start as `[]`.
            if matches!(self.holds(init), Holds::Struct(s) if s == "StrList" || s == "VecI64")
                && matches!(&init.kind, ExprKind::Call { args, .. } if args.is_empty())
            {
                init.kind = ExprKind::Array(vec![]);
            }
            if self.grows(key) {
                self.start_as(init, &Holds::Struct(list_of(&thing)));
            }
            return;
        }
        let fits = if put.iter().any(|h| matches!(h, Holds::Text | Holds::Quoted | Holds::Lent | Holds::Bytes)) {
            ("list", "StrList")
        } else if put.contains(&Holds::Float) {
            ("fvec", "VecF64")
        } else if put.contains(&Holds::Int) || (nothing && self.starts_known) {
            ("vec", "VecI64")
        } else {
            return;
        };
        if nothing {
            let what = match fits.0 {
                "fvec" => "StrMapF64",
                "list" => "StrMapStr",
                _ => "StrMapI64",
            };
            return self.start_as(init, &Holds::Struct(what.to_string()));
        }
        match &mut init.kind {
            ExprKind::Call { callee, args, .. } if args.is_empty() => {
                let Some(word) = name_of(callee).map(str::to_string) else { return };
                let (library, better) = match word.as_str() {
                    "map" if fits.0 == "fvec" => ("StrMapI64", ("fmap", "StrMapF64")),
                    "map" if fits.0 == "list" => ("StrMapI64", ("tmap", "StrMapStr")),
                    "list" => ("StrList", fits),
                    "vec" => ("VecI64", fits),
                    _ => return,
                };
                if better.0 != word && self.makes(&word, library) && self.makes(better.0, better.1) {
                    **callee = var(callee.span, better.0);
                    self.changed = true;
                }
            }
            ExprKind::Array(_) if self.grows(key) || (fits.0 == "list" && put.contains(&Holds::Text)) => self.start_as(init, &Holds::Struct(fits.1.to_string())),
            _ => {}
        }
    }

    /// `[]`, `[1, 2]` or `{}` where the library's list or map belongs.
    fn start_as(&mut self, e: &mut Expr, want: &Holds) {
        let Holds::Struct(what) = want else { return };
        let own = format!("{what}__new");
        let word = match what.as_str() {
            _ if self.thing_in(want).is_some() => own.as_str(),
            "StrList" => "list",
            "VecI64" => "vec",
            "VecF64" => "fvec",
            "StrMapI64" => "map",
            "StrMapF64" => "fmap",
            "StrMapStr" => "tmap",
            _ => return,
        };
        let span = e.span;
        if what.starts_with("StrMap") {
            // `{}` is a map in the languages many people come from, and nothing at all here.
            if is_nothing(e) && self.makes(word, what) {
                *e = call(span, var(span, word), vec![]);
                self.changed = true;
            }
            return;
        }
        let ExprKind::Array(first) = &mut e.kind else { return };
        if !self.makes(word, what) || !(first.is_empty() || self.has_all(what, &["push"])) {
            return;
        }
        self.changed = true;
        if first.is_empty() {
            *e = call(span, var(span, word), vec![]);
            return;
        }
        self.fresh += 1;
        let name = format!("__list_{}", self.fresh);
        self.made.insert(name.clone(), want.clone());
        let mut stmts = vec![let_stmt(span, true, &name, call(span, var(span, word), vec![]))];
        for x in first.drain(..) {
            stmts.push(Stmt::Tail(TailStmt::Expr(method(x.span, var(span, &name), "push", vec![x]))));
        }
        let tail = Some(Box::new(TailStmt::Expr(var(span, &name))));
        *e = node(span, ExprKind::Block(Block { id: NodeId(0), span, stmts, tail }));
    }

    /// The function `on.word(..)` runs, as far as this pass can tell.
    fn method_of(&self, on: &Expr, word: &str) -> Option<String> {
        let family = match self.holds(on) {
            Holds::Unknown => return None,
            Holds::Struct(s) => s,
            Holds::Quoted | Holds::Lent | Holds::Text | Holds::Bytes => "Bytes".to_string(),
            _ => String::new(),
        };
        let own = format!("{family}__{word}");
        Some(if self.takes.contains_key(&own) { own } else { word.to_string() })
    }

    /// `[]` and `{}` handed to a function or put in a field, `fill(&mut xs)` on a new `xs`, and
    /// text the program made where a `str` is asked for.
    fn hand_over(&mut self, word: &str, on: Option<&Expr>, args: &mut [Arg]) {
        let on_a_list = |on: &Expr| matches!(self.holds(on), Holds::Many(_) | Holds::Unknown) || self.is_list(&self.holds(on));
        if self.is_remove(word) && on.is_none_or(on_a_list) {
            return;
        }
        // `xs.fill()` where `fill` is a function of the program's own says what `xs` has to be. A
        // word that belongs to the kind `xs` has so far says nothing new.
        let first = self.takes.get(word).and_then(|t| t.first()).cloned();
        if let (Some(on), Some((_, want))) = (on, first) {
            self.note_kind(on, &want);
        }
        let known = on.map_or_else(|| Some(word.to_string()), |on| self.method_of(on, word));
        let word = known.as_deref().unwrap_or(word);
        let Some(takes) = self.takes.get(word).cloned() else { return };
        let skip = usize::from(on.is_some());
        for (i, a) in args.iter_mut().enumerate() {
            let place = match &a.name {
                Some(name) => takes.iter().position(|(n, _)| n == name),
                None => Some(i + skip),
            };
            let Some((at, (input, want))) = place.and_then(|at| Some((at, takes.get(at)?))) else { continue };
            self.start_as(&mut a.value, want);
            if known.is_some() {
                // `Sale("tea", 4)` where the name is text the program owns.
                self.fit_text(word, input, want, &mut a.value);
                if !self.borrows.contains(&(word.to_string(), at)) {
                    self.copy_out(&mut a.value);
                }
            }
            if let ExprKind::Unary { op: UnaryOp::Ref | UnaryOp::RefMut, .. } = a.value.kind {
                self.note_kind(&a.value, want);
            }
        }
    }

    /// The library's `remove`, which takes one thing off any list that grows. A program's own
    /// `remove` stays what it is, whatever it does.
    fn is_remove(&self, word: &str) -> bool {
        word == "remove" && self.takes.get(word).is_none_or(|t| matches!(t.first(), Some((from, _)) if from == "__from"))
    }

    fn is_list(&self, holds: &Holds) -> bool {
        matches!(holds, Holds::Struct(s) if matches!(s.as_str(), "StrList" | "VecI64" | "VecF64")) || self.thing_in(holds).is_some()
    }

    /// `remove(&mut xs, 0)` and `xs.remove(0)`, for whatever `xs` is a list of.
    fn take_off(&mut self, e: &mut Expr) {
        let ExprKind::Call { callee, args, .. } = &mut e.kind else { return };
        let (list, at) = match (&callee.kind, args.as_slice()) {
            (ExprKind::FieldAccess { target, field }, [at]) if self.is_remove(field) => (target.as_ref(), at),
            (ExprKind::Path(p), [list, at]) if p.segments.len() == 1 && self.is_remove(&p.segments[0]) => (&list.value, at),
            _ => return,
        };
        let list = match &list.kind {
            ExprKind::Unary { op: UnaryOp::RefMut, expr } => expr.as_ref().clone(),
            _ => list.clone(),
        };
        let at = at.value.clone();
        if let Holds::Many(one) = self.holds(&list) {
            // Only a list that grows can lose something.
            self.note(&list, *one, false);
            return self.note_growth(&list);
        }
        let holds = self.holds(&list);
        let Holds::Struct(kind) = &holds else { return };
        if self.is_list(&holds) && self.starts_known && self.has(&format!("{kind}__take_off")) {
            *e = method(e.span, list, "take_off", vec![at]);
            self.changed = true;
        }
    }

    fn note_kind(&mut self, target: &Expr, want: &Holds) {
        let list_or_map = matches!(want, Holds::Struct(s) if LISTS_AND_MAPS.contains(&s.as_str())) || self.thing_in(want).is_some();
        let Some((_, Some(key))) = name_of(target).and_then(|n| self.look(n)).cloned() else { return };
        if list_or_map && self.asked.insert(key, want.clone()).as_ref() != Some(want) {
            self.changed = true;
        }
    }

    /// `xs[i] = v` alone fits a plain `[1, 2, 3]`. Only a list that grows needs another start.
    fn grows(&self, key: &LetKey) -> bool {
        self.put_in.get(key).is_some_and(|p| p.contains(&Holds::Many(Box::new(Holds::Unknown))))
    }

    /// `xs[i] = v` for the lists and maps that change with `set`.
    fn set_at(&mut self, span: Span, target: &Expr, at: &[Expr], op: AssignOp, value: &Expr) -> Option<Expr> {
        if !self.starts_known {
            return None;
        }
        let Holds::Struct(kind) = self.holds(target) else { return None };
        let own = held_by(&kind).is_some_and(|thing| self.things.rows(thing).is_some());
        if !(own || LISTS_AND_MAPS.contains(&kind.as_str())) || at.len() != 1 || matches!(at[0].kind, ExprKind::Range { .. }) {
            return None;
        }
        let needs: &[&str] = match op {
            AssignOp::Assign => &["set"],
            _ if own || kind == "StrList" => return None,
            _ if kind == "StrMapStr" => return None,
            AssignOp::AddAssign if kind.starts_with("StrMap") => &["add"],
            _ => &["set", "index"],
        };
        if !self.has_all(&kind, needs) {
            return None;
        }
        let place = at[0].clone();
        if op == AssignOp::Assign {
            return Some(method(span, target.clone(), "set", vec![place, value.clone()]));
        }
        let (math, by) = match op {
            AssignOp::AddAssign if kind.starts_with("StrMap") => {
                return Some(method(span, target.clone(), "add", vec![place, value.clone()]));
            }
            AssignOp::AddAssign => (BinOp::Add, value.clone()),
            AssignOp::SubAssign => (BinOp::Sub, value.clone()),
            AssignOp::MulAssign => (BinOp::Mul, value.clone()),
            AssignOp::DivAssign => (BinOp::Div, value.clone()),
            AssignOp::Assign => return None,
        };
        // `pick(&mut n)[0] += 1` would pick twice, and could read one list and change another.
        if !is_plain(target) {
            return None;
        }
        let sum = |place: Expr| {
            let old = node(span, ExprKind::Index { target: Box::new(target.clone()), indices: vec![place.clone()] });
            let new = node(span, ExprKind::Binary { op: math, lhs: Box::new(old), rhs: Box::new(by.clone()) });
            method(span, target.clone(), "set", vec![place, new])
        };
        if is_plain(&place) {
            return Some(sum(place));
        }
        // Working out the place may print or count something, so it happens once.
        self.fresh += 1;
        let name = format!("__place_{}", self.fresh);
        let stmts = vec![let_stmt(place.span, false, &name, place), Stmt::Tail(TailStmt::Expr(sum(var(span, &name))))];
        Some(node(span, ExprKind::Block(Block { id: NodeId(0), span, stmts, tail: None })))
    }

    fn expr(&mut self, e: &mut Expr) {
        self.inside(e);
        self.blend(e);
        match &e.kind {
            ExprKind::Call { .. } => {
                self.fit_rule(e);
                self.take_off(e);
                self.show_lists(e);
            }
            ExprKind::Binary { .. } => self.own_sign(e),
            ExprKind::FieldAccess { .. } => {
                self.field_in_place(e);
                self.length(e);
            }
            ExprKind::Path(p) if p.segments.len() == 1 => self.note_use(&p.segments[0].clone()),
            _ => {}
        }
    }

    fn inside(&mut self, e: &mut Expr) {
        match &mut e.kind {
            ExprKind::Tuple(es) | ExprKind::Array(es) => es.iter_mut().for_each(|x| {
                self.expr(x);
                self.copy_out(x);
            }),
            ExprKind::Block(b) | ExprKind::Region { body: b, .. } => self.block(b),
            ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } => self.expr(expr),
            ExprKind::Alloc { size, .. } => self.expr(size),
            ExprKind::FieldAccess { target, .. } => self.expr(target),
            ExprKind::Binary { lhs, rhs, .. } | ExprKind::Range { start: lhs, end: rhs, .. } => {
                self.expr(lhs);
                self.expr(rhs);
            }
            ExprKind::Index { target, indices } => {
                self.expr(target);
                indices.iter_mut().for_each(|x| self.expr(x));
            }
            ExprKind::Call { callee, args, .. } => {
                match &mut callee.kind {
                    ExprKind::FieldAccess { target, .. } => self.expr(target),
                    _ => self.expr(callee),
                }
                let on = match &callee.kind {
                    ExprKind::FieldAccess { target, .. } => Some(self.holds(target)),
                    _ => args.first().map(|a| self.holds(&a.value)),
                };
                let one = on.map_or(Holds::Unknown, |list| self.one_of(&list));
                for a in args.iter_mut() {
                    match &mut a.value.kind {
                        ExprKind::Closure { params, body, .. } if params.len() == 1 => self.rule(&params[0].name, body, &one),
                        _ => self.expr(&mut a.value),
                    }
                }
                match &callee.kind {
                    ExprKind::Path(p) => self.hand_over(&p.as_joined(), None, args),
                    ExprKind::FieldAccess { target, field } => self.hand_over(field, Some(target), args),
                    _ => {}
                }
                let (word, target, rest) = match &callee.kind {
                    ExprKind::FieldAccess { target, field } => (field.as_str(), Some(target.as_ref()), &args[..]),
                    ExprKind::Path(p) if p.segments.len() == 1 && !args.is_empty() => {
                        (p.segments[0].as_str(), args.first().map(|a| &a.value), &args[1..])
                    }
                    _ => return,
                };
                let Some(target) = target.cloned() else { return };
                let value = match (word, rest) {
                    ("push" | "push_str", [v]) | ("set" | "add", [_, v]) => self.holds(&v.value),
                    _ => return,
                };
                self.note(&target, value, false);
                if word.starts_with("push") {
                    self.note_growth(&target);
                }
                if let Some(last) = args.last_mut() {
                    self.with_a_point(&target, &mut last.value);
                }
            }
            ExprKind::If { cond, then_block, else_branch } => {
                self.expr(cond);
                self.block(then_block);
                match else_branch {
                    Some(ElseBranch::Block(b)) => self.block(b),
                    Some(ElseBranch::If(x)) => self.expr(x),
                    None => {}
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                self.expr(scrutinee);
                for a in arms {
                    self.scopes.push(HashMap::new());
                    self.forget(&a.pattern);
                    self.expr(&mut a.body);
                    self.copy_out(&mut a.body);
                    self.note_end(&a.body);
                    // `Say(t) => t`: braces around it say that `t` is handed on.
                    if matches!(a.body.kind, ExprKind::Path(_)) && self.holds(&a.body) == Holds::Text {
                        let span = a.body.span;
                        let body = std::mem::replace(&mut a.body, node(span, ExprKind::Unit));
                        let tail = Some(Box::new(TailStmt::Expr(body)));
                        a.body = node(span, ExprKind::Block(Block { id: NodeId(0), span, stmts: vec![], tail }));
                    }
                    self.scopes.pop();
                }
            }
            ExprKind::ParReduce { init, var, iter, body, .. } => {
                self.expr(init);
                self.expr(iter);
                self.scopes.push(HashMap::from([(var.clone(), (Holds::Unknown, None))]));
                self.again(body);
                self.scopes.pop();
            }
            ExprKind::Closure { params, body, .. } => {
                let names = params.iter().map(|p| (p.name.clone(), (Holds::Unknown, None))).collect();
                self.scopes.push(names);
                self.around += 1;
                self.expr(body);
                self.around -= 1;
                self.scopes.pop();
            }
            _ => {}
        }
    }

    /// The part after `|s|`, where `s` is one thing from the list.
    fn rule(&mut self, name: &str, body: &mut Expr, one: &Holds) {
        self.scopes.push(HashMap::from([(name.to_string(), (one.clone(), None))]));
        self.around += 1;
        self.expr(body);
        self.around -= 1;
        self.scopes.pop();
    }

    fn note_growth(&mut self, target: &Expr) {
        self.note(target, Holds::Many(Box::new(Holds::Unknown)), false);
    }
}
