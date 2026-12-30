//! `str` holds any text, also text that was typed, read from a file or put together.
//!
//! A `str` is a look at text that lives somewhere else, which is free and all a quoted text needs.
//! Text the program makes has to live somewhere itself. So where a program puts made text in a
//! field, or gives it back, that one place owns its text from then on:
//!
//!   struct Pet { name: str }  then  Pet(part[0], 4)       the field owns its text
//!   fn first(..) -> str       then  return part[0]        what it gives back is owned
//!   let name: str = ask("? ")                             so is this
//!   fn greet(name: str)       then  greet(part[0])        lent for as long as the call takes
//!
//! A `str` can be used again after it was handed over, so an owned one is copied where it would
//! have moved, and so is a struct that could be copied before. Everywhere else `str` stays a look.
//!
//! This only decides how the program is written down. The checker still judges the result, with
//! the same rules about freed memory as for a program that spells all of it out.

use crate::own_lists::{Row, list_of};
use crate::settle::{Holds, LetKey, OWN, Settler, call, holds_type, is_byte, method, node, var};
use phase_ast::*;
use std::collections::{BTreeSet, HashMap, HashSet};

/// Which places written as `str` are given text the program made.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Owned {
    /// A struct and its field, or a case of an enum and which of its values.
    fields: BTreeSet<(String, String)>,
    /// A function, for what it gives back.
    returns: BTreeSet<String>,
    /// A function and its input. It stays a look, at text that may be gone after the call.
    lent: BTreeSet<(String, String)>,
}

/// How a field that owns its text travels among the library words a program wants.
const FIELD: &str = "own text ";

impl Owned {
    pub(crate) fn words(&self) -> impl Iterator<Item = String> + '_ {
        self.fields.iter().map(|(thing, field)| format!("{FIELD}{thing} {field}"))
    }

    pub(crate) fn from_words<'a>(words: impl IntoIterator<Item = &'a String>) -> Owned {
        let field = |w: &'a String| {
            let (thing, field) = w.strip_prefix(FIELD)?.split_once(' ')?;
            Some((thing.to_string(), field.to_string()))
        };
        Owned { fields: words.into_iter().filter_map(field).collect(), ..Owned::default() }
    }

    /// Writes the fields and answers that own their text down that way.
    pub(crate) fn apply(&self, prog: &mut Program) {
        for item in &mut prog.items {
            match &mut item.body {
                ItemBody::Struct(d) => {
                    for f in &mut d.fields {
                        if self.fields.contains(&(d.name.clone(), f.name.clone())) {
                            owned_type(&mut f.ty);
                        }
                    }
                }
                ItemBody::Enum(d) => {
                    for v in &mut d.variants {
                        let case = case_name(&d.name, &v.name);
                        for (i, ty) in v.payload.iter_mut().enumerate() {
                            if self.fields.contains(&(case.clone(), i.to_string())) {
                                owned_type(ty);
                            }
                        }
                    }
                }
                ItemBody::Fn(f) if self.returns.contains(&f.sig.name) => {
                    f.sig.ret_type.iter_mut().for_each(owned_type);
                }
                _ => {}
            }
        }
    }

    pub(crate) fn is_lent(&self, function: &str, input: &str) -> bool {
        self.lent.contains(&(function.to_string(), input.to_string()))
    }

    fn is_field(&self, thing: &str, field: &str) -> bool {
        self.fields.contains(&(thing.to_string(), field.to_string()))
    }
}

/// `Shape::Named`
pub(crate) fn case_name(of: &str, case: &str) -> String {
    format!("{of}::{case}")
}

/// `str` becomes `tensor<u8>[0]`.
fn owned_type(ty: &mut TypeExpr) {
    let byte = Path { span: ty.span, segments: vec!["u8".to_string()] };
    let elem = TypeExpr { base: BaseType::Named { path: byte, type_args: vec![] }, ..ty.clone() };
    let zero = Literal::Int { value: 0, suffix: None, raw: "0".to_string() };
    ty.base = BaseType::Tensor { elem: Box::new(elem), dims: vec![node(ty.span, ExprKind::Literal(zero))] };
}

/// Structs whose layout is promised to somebody else (C functions, `#repr`) or that have a mode of
/// their own, with every struct inside them.
pub(crate) fn fixed_shapes(prog: &Program) -> HashSet<String> {
    fn within(holds: Holds) -> Option<String> {
        match holds {
            Holds::Struct(name) => Some(name),
            Holds::Many(one) => within(*one),
            _ => None,
        }
    }
    let mut fixed = HashSet::new();
    let mut parts: HashMap<&str, Vec<String>> = HashMap::new();
    let mut left = vec![];
    for item in &prog.items {
        match &item.body {
            ItemBody::Struct(d) => {
                parts.insert(&d.name, d.fields.iter().filter_map(|f| within(holds_type(&f.ty))).collect());
                if d.mode.is_some() || !d.type_params.is_empty() || !item.attrs.is_empty() {
                    left.push(d.name.clone());
                }
            }
            ItemBody::Enum(d) => {
                let cases = d.variants.iter().map(|v| case_name(&d.name, &v.name));
                let held = d.variants.iter().flat_map(|v| &v.payload).filter_map(|t| within(holds_type(t)));
                parts.insert(&d.name, cases.chain(held).collect());
                if d.mode.is_some() || !d.type_params.is_empty() || !item.attrs.is_empty() {
                    left.push(d.name.clone());
                }
            }
            ItemBody::Extern(x) => {
                let types = x.sigs.iter().flat_map(|sig| sig.params.iter().map(|p| &p.ty).chain(&sig.ret_type));
                left.extend(types.filter_map(|t| within(holds_type(t))));
            }
            _ => {}
        }
    }
    while let Some(name) = left.pop() {
        left.extend(parts.remove(name.as_str()).into_iter().flatten());
        fixed.insert(name);
    }
    fixed
}

/// `a`, `a.b` and `a.b.c`: something with a name, that is still there after it was read.
fn is_place(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Path(p) => p.segments.len() == 1,
        ExprKind::FieldAccess { target, .. } => is_place(target),
        ExprKind::Index { target, indices } => {
            is_place(target) && indices.iter().all(|i| is_place(i) || matches!(i.kind, ExprKind::Literal(_)))
        }
        ExprKind::Unary { op: UnaryOp::Deref, expr } => is_place(expr),
        _ => false,
    }
}

/// Text that belongs to somebody else, so keeping it takes a copy.
fn is_look(h: &Holds) -> bool {
    matches!(h, Holds::Quoted | Holds::Lent | Holds::Bytes)
}

/// Text that may be gone before the program is done.
fn is_made(h: &Holds) -> bool {
    matches!(h, Holds::Text | Holds::Lent | Holds::Bytes)
}

impl Settler {
    /// Made text is put in a field of `thing`.
    pub(crate) fn note_field(&mut self, thing: &str, field: &str, value: &Expr) {
        if is_made(&self.holds(value)) && self.fields_hold(thing, field, &Holds::Quoted) && !self.fixed.contains(thing) {
            self.owned.fields.insert((thing.to_string(), field.to_string()));
        }
    }

    fn fields_hold(&self, thing: &str, field: &str, what: &Holds) -> bool {
        self.fields.get(&(thing.to_string(), field.to_string())) == Some(what)
    }

    /// A text arrives where `want` is. True when that was all there is to do.
    pub(crate) fn fit_text(&mut self, word: &str, input: &str, want: &Holds, value: &mut Expr) {
        let is_thing = word.contains("::") || self.things.has(word);
        match want {
            Holds::Quoted if is_thing => self.note_field(word, input, value),
            Holds::Quoted => {
                let has = self.holds(value);
                if !is_made(&has) || self.takes.contains_key("bytes_to_str") {
                    return;
                }
                self.owned.lent.insert((word.to_string(), input.to_string()));
                if has != Holds::Lent {
                    self.lend(value);
                }
            }
            Holds::Text if is_thing && self.owned.is_field(word, input) => self.keep(value),
            Holds::Text => self.own_ends(value),
            _ => {}
        }
    }

    /// `greet(t)` where `greet` asks for a `str`: it gets a look at `t`.
    fn lend(&mut self, e: &mut Expr) {
        let span = e.span;
        let mut text = std::mem::replace(e, node(span, ExprKind::Unit));
        if is_place(&text) && self.holds(&text) == Holds::Text {
            text = node(span, ExprKind::Unary { op: UnaryOp::Ref, expr: Box::new(text) });
        }
        // `bytes_to_str` stops at the end of the text, so this is all of it, and `t` is read once.
        let all = Literal::Int { value: i64::MAX as u128, suffix: None, raw: i64::MAX.to_string() };
        *e = call(span, var(span, "bytes_to_str"), vec![text, node(span, ExprKind::Literal(all))]);
        self.changed = true;
    }

    /// Runs `with` on everything `e` can turn out to be: both sides of an `if`, every arm of a `match`.
    fn each_end(e: &mut Expr, with: &mut dyn FnMut(&mut Expr)) {
        let of_block = |b: &mut Block, with: &mut dyn FnMut(&mut Expr)| {
            if let Some(TailStmt::Expr(e)) = b.tail.as_deref_mut() {
                Self::each_end(e, with);
            }
        };
        match &mut e.kind {
            ExprKind::Block(b) => of_block(b, with),
            ExprKind::If { then_block, else_branch, .. } => {
                of_block(then_block, with);
                match else_branch {
                    Some(ElseBranch::Block(b)) => of_block(b, with),
                    Some(ElseBranch::If(x)) => Self::each_end(x, with),
                    None => {}
                }
            }
            ExprKind::Match { arms, .. } => arms.iter_mut().for_each(|a| Self::each_end(&mut a.body, with)),
            _ => with(e),
        }
    }

    /// What the last line of a block is, noted while the names in that block are known.
    pub(crate) fn note_end(&mut self, e: &Expr) {
        let holds = self.holds(e);
        self.ends.insert((e.span.start, e.span.end), holds);
    }

    fn end(&self, e: &Expr) -> Holds {
        self.ends.get(&(e.span.start, e.span.end)).cloned().unwrap_or_else(|| self.holds(e))
    }

    /// Everything `e` can turn out to be, as text the program owns.
    fn own_ends(&mut self, e: &mut Expr) {
        Self::each_end(e, &mut |x| {
            if is_look(&self.end(x)) && !is_owned(x) {
                self.own_text(x);
                self.changed = true;
            }
        });
    }

    /// `if quiet { "" } else { pet.name }`: when one side is made text, the other becomes that too.
    pub(crate) fn blend(&mut self, e: &mut Expr) {
        if !matches!(e.kind, ExprKind::If { .. } | ExprKind::Match { .. }) {
            return;
        }
        let (mut made, mut look) = (false, false);
        Self::each_end(e, &mut |x| {
            let holds = if is_owned(x) { Holds::Text } else { self.end(x) };
            made |= holds == Holds::Text;
            look |= is_look(&holds);
        });
        if made && look {
            self.own_ends(e);
        }
    }

    /// Reading it gives the one that is there. A list hands out a new copy each time already.
    fn stays(&self, e: &Expr) -> bool {
        let from_list = |x: &Expr| match &x.kind {
            ExprKind::Index { target, .. } => !matches!(self.holds(target), Holds::Many(_)),
            _ => false,
        };
        let in_list = matches!(&e.kind, ExprKind::FieldAccess { target, .. } if from_list(target));
        is_place(e) && !from_list(e) && !in_list
    }

    /// Text or a thing that is about to move out of a place where it was only a `str` or a struct
    /// of plain values: a copy goes instead, unless nobody asks for that name again.
    pub(crate) fn copy_out(&mut self, e: &mut Expr) {
        if !self.counted || !self.stays(e) || self.last_use(e) {
            return;
        }
        let better = match self.holds(e) {
            Holds::Text if self.was_look(e) => self.copy(e, &Holds::Text),
            Holds::Text => None,
            thing => self.copy(e, &thing),
        };
        if let Some(better) = better {
            *e = better;
            self.changed = true;
        }
    }

    /// Whether a text was only a `str` as the program was typed.
    fn was_look(&self, e: &Expr) -> bool {
        match &e.kind {
            ExprKind::FieldAccess { target, field } => {
                matches!(self.holds(target), Holds::Struct(thing) if self.owned.is_field(&thing, field))
            }
            ExprKind::Path(p) => {
                matches!(self.look(&p.segments[0]), Some((_, Some(key))) if self.looks.contains(key))
            }
            _ => false,
        }
    }

    /// Text on its way into a field that owns it. The name it came from stays good.
    fn keep(&mut self, e: &mut Expr) {
        self.own_ends(e);
        if self.counted && self.stays(e) && self.holds(e) == Holds::Text && !self.last_use(e) {
            self.own_text(e);
            self.changed = true;
        }
    }

    /// A copy of a text, or of a struct that could be copied while its texts were looks.
    fn copy(&mut self, e: &Expr, holds: &Holds) -> Option<Expr> {
        match holds {
            Holds::Text => {
                let mut text = e.clone();
                self.own_text(&mut text);
                Some(text)
            }
            Holds::Struct(thing) if self.owns_text(thing) && self.was_plain(thing) => {
                let rows = self.things.rows(thing)?;
                let args = rows.into_iter().map(|(field, row)| {
                    let kind = ExprKind::FieldAccess { target: Box::new(e.clone()), field };
                    let part = node(e.span, kind);
                    match row {
                        Row::Flat { .. } => Some(part),
                        Row::Text => self.copy(&part, &Holds::Text),
                        Row::Thing(inner) => self.copy(&part, &Holds::Struct(inner)),
                    }
                });
                Some(call(e.span, var(e.span, thing), args.collect::<Option<Vec<_>>>()?))
            }
            _ => None,
        }
    }

    /// Whether a struct holds text it owns because of this pass, itself or further in.
    pub(crate) fn owns_text(&self, thing: &str) -> bool {
        self.things.rows(thing).is_some_and(|rows| {
            rows.iter().any(|(field, row)| match row {
                Row::Text => self.owned.is_field(thing, field),
                Row::Thing(inner) => self.owns_text(inner),
                Row::Flat { .. } => false,
            })
        })
    }

    /// Whether a struct could be copied before: all it owns are texts written as `str`.
    fn was_plain(&self, thing: &str) -> bool {
        self.things.rows(thing).is_some_and(|rows| {
            rows.iter().all(|(field, row)| match row {
                Row::Text => self.owned.is_field(thing, field),
                Row::Thing(inner) => self.was_plain(inner),
                Row::Flat { .. } => true,
            })
        })
    }

    /// A `let` that is read once, and not again and again in a loop, can hand over what it has.
    fn last_use(&self, e: &Expr) -> bool {
        let ExprKind::Path(p) = &e.kind else { return false };
        let Some((_, Some(key))) = self.look(&p.segments[0]) else { return false };
        self.uses.get(key) == Some(&1) && self.born.get(key) == Some(&self.around)
    }

    pub(crate) fn note_use(&mut self, name: &str) {
        if let Some((_, Some(key))) = self.look(name).cloned() {
            *self.uses_now.entry(key).or_default() += 1;
        }
    }

    pub(crate) fn note_birth(&mut self, key: &LetKey) {
        self.born.insert(key.clone(), self.around);
    }

    /// `let name: str = made` and `let mut best = ""`: these could be read again after they were handed over.
    pub(crate) fn note_look(&mut self, key: &LetKey) {
        self.looks.insert(key.clone());
    }

    /// `-> str` that gives back made text.
    pub(crate) fn give_back(&mut self, e: &mut Expr) {
        match &self.gives {
            Holds::Quoted => {
                let mut made = false;
                Self::each_end(e, &mut |x| made |= is_made(&self.end(x)));
                if made {
                    self.owned.returns.insert(self.function.clone());
                }
            }
            Holds::Text => self.own_ends(e),
            _ => {}
        }
    }

    /// `let name: str = ask("? ")`
    pub(crate) fn own_note(&mut self, key: &LetKey, ty: &mut TypeExpr, init: &mut Expr) {
        if holds_type(ty) == Holds::Quoted {
            self.note_look(key);
        }
        // Also when it starts as a quoted text and gets made text later on.
        let later = self.assigned.get(key).is_some_and(|a| a.iter().any(is_made));
        if holds_type(ty) == Holds::Quoted && (later || matches!(self.holds(init), Holds::Text | Holds::Bytes)) {
            owned_type(ty);
            self.changed = true;
        }
        if holds_type(ty) == Holds::Text {
            self.own_ends(init);
        }
    }

    /// `[Pet]` in a type, once a `Pet` owns its text: those can only be read from a list.
    pub(crate) fn list_for(&self, elem: &TypeExpr) -> Option<String> {
        match holds_type(elem) {
            _ if is_byte(elem) => None,
            Holds::Struct(thing) if self.owns_text(&thing) => Some(list_of(&thing)),
            _ => None,
        }
    }

    /// `[ask("a? "), "b"]` and `[Pet(name, 4)]`: a list, when what is in it owns its text.
    pub(crate) fn list_of_owned(&self, e: &Expr) -> Option<Holds> {
        let ExprKind::Array(xs) = &e.kind else { return None };
        let all: Vec<Holds> = xs.iter().map(|x| self.holds(x)).collect();
        if let Some(Holds::Struct(thing)) = all.first() {
            return self.owns_text(thing).then(|| Holds::Struct(list_of(thing)));
        }
        let texts = all.iter().all(|h| is_look(h) || *h == Holds::Text);
        (texts && all.iter().any(is_made)).then(|| Holds::Struct("StrList".to_string()))
    }

    /// `pets.len` on a list that was written as `[Pet(..), Pet(..)]`.
    pub(crate) fn length(&mut self, e: &mut Expr) {
        let ExprKind::FieldAccess { target, field } = &e.kind else { return };
        if field == "len" && self.thing_in(&self.holds(target)).is_some() {
            *e = method(e.span, target.as_ref().clone(), "len", vec![]);
            self.changed = true;
        }
    }
}

/// `format(..)`, or the library's word for the same.
fn is_owned(e: &Expr) -> bool {
    matches!(&e.kind, ExprKind::Call { callee, .. }
        if matches!(&callee.kind, ExprKind::Path(p) if p.segments == ["format"] || p.segments == [OWN]))
}
