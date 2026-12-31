use std::collections::HashSet;

mod match_const;
mod own_lists;
mod own_texts;
mod promises;
mod settle;

use phase_ast::*;
use phase_lexer::{Span, Token, TokenKind};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[error("[{code}] {message} at {line}:{col}", line = span.line, col = span.col)]
pub struct ParseDiag {
    pub code: String,
    pub message: String,
    pub span: Span,
}

/// The program, ready to check and build.
pub fn parse_program(tokens: &[Token]) -> Result<Program, Vec<ParseDiag>> {
    let (mut prog, const_fn_names) = parse_as_written_with_const_fns(tokens)?;
    settle::settle(&mut prog);
    promises::keep(&mut prog);
    match_const::lower(&mut prog, &const_fn_names);
    renumber_preorder(&mut prog);
    Ok(prog)
}

/// Library words the program needs for the way its lists and maps are written.
pub fn library_words_wanted(tokens: &[Token]) -> std::collections::BTreeSet<String> {
    parse_as_written(tokens).map(settle::wants).unwrap_or_default()
}

/// The Phase source for the lists of the program's own things that `wanted` asks for.
pub fn own_list_source(tokens: &[Token], wanted: &std::collections::BTreeSet<String>) -> String {
    let source = |mut prog: Program| {
        own_texts::Owned::from_words(wanted).apply(&mut prog);
        own_lists::Things::of(&prog).source(wanted)
    };
    parse_as_written(tokens).map(source).unwrap_or_default()
}

/// The program exactly as somebody typed it, for tools that write it back.
fn parse_as_written_with_const_fns(
    tokens: &[Token],
) -> Result<(Program, HashSet<String>), Vec<ParseDiag>> {
    let mut parser = Parser::new(tokens);
    let mut prog = parser.parse_program();
    if parser.diags.is_empty() {
        renumber_preorder(&mut prog);
        Ok((prog, parser.const_fn_names))
    } else {
        Err(parser.diags)
    }
}

pub fn parse_as_written(tokens: &[Token]) -> Result<Program, Vec<ParseDiag>> {
    parse_as_written_with_const_fns(tokens).map(|(prog, _)| prog)
}

#[derive(Debug, Clone)]
enum SeqPatElem {
    Wildcard,
    Bind {
        is_mut: bool,
        name: String,
        span: Span,
    },
    Tuple2 {
        a: (bool, Option<String>, Span),
        b: (bool, Option<String>, Span),
        span: Span,
    },
    OrLits(Vec<(Literal, Span)>),
}

#[derive(Debug, Clone)]
struct SeqPat {
    elems: Vec<SeqPatElem>,
    rest: Option<(Option<String>, Span)>,
    span: Span,
}

const MAX_PARSE_DEPTH: usize = 128;

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    pending_gt: Option<Span>,
    next_id: u32,
    diags: Vec<ParseDiag>,
    paren_wrapped_exprs: HashSet<NodeId>,
    struct_lit_exprs: HashSet<NodeId>,
    allow_struct_lit: bool,
    depth: usize,
    depth_exceeded: bool,
    /// The program has a variable called `stdin`.
    has_own_stdin: bool,
    seen_traits: HashSet<String>,
    /// After `#floats(f32)` a float written without its kind means `f32`, so `0.5` needs no suffix.
    /// It holds from there on, up to the next `#floats`. `#floats(any)` ends it.
    plain_floats: Option<String>,
    const_fn_names: HashSet<String>,
}

/// Where a name inside `{ }` in a text is in the file, so a message points at it and a fix changes it.
/// `raw` is the text without its escapes, `at` where the `{ }` starts in it and `inner` the place in there.
/// The whole text is the answer when it was written in a way that can't be counted back.
fn span_in_text(text: Span, raw: &str, at: Option<usize>, inner: Span) -> Span {
    let escapes = |s: &str| s.bytes().filter(|b| b"\n\t\r\0\\\"".contains(b)).count();
    let written = (text.end - text.start) as usize;
    let Some(at) = at.filter(|_| written == raw.len() + escapes(raw) + 2) else { return text };
    let shift = (1 + at + escapes(&raw[..at])) as u32;
    Span {
        start: text.start + shift + inner.start,
        end: text.start + shift + inner.end,
        line: text.line,
        col: text.col + shift + inner.start,
        ..text
    }
}

impl<'a> Parser<'a> {
    fn new(tokens: &'a [Token]) -> Self {
        Self {
            tokens,
            pos: 0,
            pending_gt: None,
            next_id: 0,
            diags: Vec::new(),
            paren_wrapped_exprs: HashSet::new(),
            struct_lit_exprs: HashSet::new(),
            allow_struct_lit: true,
            depth: 0,
            depth_exceeded: false,
            has_own_stdin: Self::has_own_stdin(tokens),
            seen_traits: HashSet::new(),
            plain_floats: None,
            const_fn_names: HashSet::new(),
        }
    }

    fn enter_depth(&mut self, span: Span) -> Result<(), ()> {
        if self.depth >= MAX_PARSE_DEPTH {
            if !self.depth_exceeded {
                self.depth_exceeded = true;
                self.err(
                    "E_PARSE_DEPTH",
                    format!("nesting depth exceeds limit of {MAX_PARSE_DEPTH}"),
                    span,
                );
            }
            return Err(());
        }
        self.depth += 1;
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn with_allow_struct_lit<T>(
        &mut self,
        allow: bool,
        f: impl FnOnce(&mut Self) -> Result<T, ()>,
    ) -> Result<T, ()> {
        let prev = self.allow_struct_lit;
        self.allow_struct_lit = allow;
        let res = f(self);
        self.allow_struct_lit = prev;
        res
    }

    fn parse_expr_no_struct(&mut self) -> Result<Expr, ()> {
        self.with_allow_struct_lit(false, Self::parse_expr)
    }

    fn alloc_id(&mut self) -> NodeId {
        let id = NodeId(self.next_id);
        self.next_id += 1;
        id
    }

    fn eof_span(&self) -> Span {
        self.tokens
            .last()
            .map(|t| Span::new(t.span.file_id, t.span.end, t.span.end, t.span.line, t.span.col))
            .unwrap_or_default()
    }

    fn cur_span(&self) -> Span {
        if let Some(s) = self.pending_gt {
            return s;
        }
        self.tokens
            .get(self.pos)
            .map(|t| t.span)
            .unwrap_or_else(|| self.eof_span())
    }

    fn prev_span(&self) -> Span {
        if self.pos > 0 {
            self.tokens[self.pos - 1].span
        } else {
            self.cur_span()
        }
    }

    fn at_eof(&self) -> bool {
        self.pending_gt.is_none() && self.pos >= self.tokens.len()
    }

    fn peek(&self) -> Option<&TokenKind> {
        if self.pending_gt.is_some() {
            return Some(&TokenKind::Gt);
        }
        self.tokens.get(self.pos).map(|t| &t.kind)
    }

    fn peek_at(&self, offset: usize) -> Option<&TokenKind> {
        if self.pending_gt.is_some() {
            if offset == 0 {
                return Some(&TokenKind::Gt);
            }
            return self.tokens.get(self.pos + offset - 1).map(|t| &t.kind);
        }
        self.tokens.get(self.pos + offset).map(|t| &t.kind)
    }

    fn is_kind(&self, expected: &TokenKind) -> bool {
        self.peek() == Some(expected)
    }

    fn advance(&mut self) -> Option<Token> {
        if let Some(s) = self.pending_gt.take() {
            return Some(Token {
                kind: TokenKind::Gt,
                span: s,
                lexeme: ">".to_string(),
                is_auto_semi: false,
            });
        }
        let tok = self.tokens.get(self.pos).cloned()?;
        self.pos += 1;
        Some(tok)
    }

    fn eat(&mut self, kind: &TokenKind) -> Option<Span> {
        if self.is_kind(kind) {
            self.advance().map(|t| t.span)
        } else {
            None
        }
    }

    fn is_pipe_op(&self) -> bool {
        self.pending_gt.is_none()
            && self
                .tokens
                .get(self.pos)
                .is_some_and(|t| t.kind == TokenKind::Pipe && t.lexeme == "|>")
    }

    fn is_single_pipe(&self) -> bool {
        self.pending_gt.is_none()
            && self
                .tokens
                .get(self.pos)
                .is_some_and(|t| t.kind == TokenKind::Pipe && t.lexeme == "|")
    }

    fn eat_pipe_op(&mut self) -> Option<Span> {
        if self.is_pipe_op() {
            self.advance().map(|t| t.span)
        } else {
            None
        }
    }

    fn eat_single_pipe(&mut self) -> Option<Span> {
        if self.is_single_pipe() {
            self.advance().map(|t| t.span)
        } else {
            None
        }
    }

    fn expect_single_pipe(&mut self) -> Result<Span, ()> {
        if self.is_single_pipe() {
            Ok(self.advance().expect("checked").span)
        } else {
            let found = if self.is_pipe_op() {
                "'|>'".to_string()
            } else {
                self.peek()
                    .map(|k| format!("{k:?}"))
                    .unwrap_or_else(|| "EOF".to_string())
            };
            self.err(
                "E_PARSE_UNEXPECTED",
                format!("expected '|', found {found}"),
                self.cur_span(),
            );
            Err(())
        }
    }

    fn err(&mut self, code: &str, message: impl Into<String>, span: Span) {
        self.diags.push(ParseDiag {
            code: code.to_string(),
            message: message.into(),
            span,
        });
    }

    fn expect(&mut self, kind: &TokenKind, expected_desc: &str) -> Result<Span, ()> {
        if self.is_kind(kind) {
            Ok(self.advance().expect("checked").span)
        } else {
            let found = self
                .peek()
                .map(|k| format!("{k:?}"))
                .unwrap_or_else(|| "EOF".to_string());
            self.err(
                "E_PARSE_UNEXPECTED",
                format!("expected {expected_desc}, found {found}"),
                self.cur_span(),
            );
            Err(())
        }
    }

    fn expect_gt(&mut self) -> Result<Span, ()> {
        if let Some(s) = self.pending_gt.take() {
            return Ok(s);
        }
        match self.peek() {
            Some(TokenKind::Gt) => Ok(self.advance().expect("checked").span),
            Some(TokenKind::RShift) => {
                let tok = self.advance().expect("checked");
                let first = Span::new(
                    tok.span.file_id,
                    tok.span.start,
                    tok.span.start + 1,
                    tok.span.line,
                    tok.span.col,
                );
                let second = Span::new(
                    tok.span.file_id,
                    tok.span.start + 1,
                    tok.span.end,
                    tok.span.line,
                    tok.span.col + 1,
                );
                self.pending_gt = Some(second);
                Ok(first)
            }
            other => {
                let found = other
                    .map(|k| format!("{k:?}"))
                    .unwrap_or_else(|| "EOF".to_string());
                self.err(
                    "E_PARSE_UNEXPECTED",
                    format!("expected '>', found {found}"),
                    self.cur_span(),
                );
                Err(())
            }
        }
    }

    fn expect_ident(&mut self) -> Result<(String, Span), ()> {
        match self.peek().cloned() {
            Some(TokenKind::Ident(name)) => {
                let tok = self.advance().expect("checked");
                Ok((name, tok.span))
            }
            other => {
                let found = other
                    .map(|k| format!("{k:?}"))
                    .unwrap_or_else(|| "EOF".to_string());
                self.err(
                    "E_PARSE_IDENT",
                    format!("expected identifier, found {found}"),
                    self.cur_span(),
                );
                Err(())
            }
        }
    }

    fn sync_top_level(&mut self) {
        self.pending_gt = None;
        while !self.at_eof() {
            if self.eat(&TokenKind::Semi).is_some() {
                return;
            }
            if matches!(
                self.peek(),
                Some(
                    TokenKind::Hash
                        | TokenKind::KwPub
                        | TokenKind::KwMod
                        | TokenKind::KwUse
                        | TokenKind::KwConst
                        | TokenKind::KwType
                        | TokenKind::KwStruct
                        | TokenKind::KwSoa
                        | TokenKind::KwEnum
                        | TokenKind::KwFn
                        | TokenKind::KwQkernel
                        | TokenKind::KwExtern
                        | TokenKind::KwLin
                        | TokenKind::KwAff
                        | TokenKind::KwCopy
                )
            ) {
                return;
            }
            self.advance();
        }
    }

    fn sync_mod_item(&mut self) {
        self.pending_gt = None;
        while !self.at_eof() {
            if self.eat(&TokenKind::Semi).is_some() {
                return;
            }
            if matches!(
                self.peek(),
                Some(
                    TokenKind::RBrace
                        | TokenKind::Hash
                        | TokenKind::KwPub
                        | TokenKind::KwMod
                        | TokenKind::KwUse
                        | TokenKind::KwConst
                        | TokenKind::KwType
                        | TokenKind::KwStruct
                        | TokenKind::KwSoa
                        | TokenKind::KwEnum
                        | TokenKind::KwFn
                        | TokenKind::KwQkernel
                        | TokenKind::KwExtern
                        | TokenKind::KwLin
                        | TokenKind::KwAff
                        | TokenKind::KwCopy
                )
            ) {
                return;
            }
            self.advance();
        }
    }

    fn sync_block_stmt(&mut self) {
        self.pending_gt = None;
        while !self.at_eof() {
            if self.eat(&TokenKind::Semi).is_some() {
                return;
            }
            if matches!(self.peek(), Some(TokenKind::RBrace)) {
                return;
            }
            self.advance();
        }
    }

    fn is_top_level_item_start(&self) -> bool {
        matches!(
            self.peek(),
            Some(
                TokenKind::KwPub
                    | TokenKind::KwMod
                    | TokenKind::KwUse
                    | TokenKind::KwConst
                    | TokenKind::KwType
                    | TokenKind::KwFn
                    | TokenKind::KwQkernel
                    | TokenKind::KwExtern
                    | TokenKind::KwLin
                    | TokenKind::KwAff
                    | TokenKind::KwCopy
                    | TokenKind::KwStruct
                    | TokenKind::KwSoa
                    | TokenKind::KwEnum
            )
        )
    }

    fn is_cross_lang_item_keyword(&self) -> bool {
        matches!(
            self.peek(),
            Some(TokenKind::Ident(s))
                if matches!(s.as_str(), "def" | "func" | "function" | "class")
        ) && matches!(self.peek_at(1), Some(TokenKind::Ident(_)))
    }

    fn is_trait_block_start(&self) -> bool {
        matches!(self.peek(), Some(TokenKind::Ident(s)) if s == "trait")
            && matches!(self.peek_at(1), Some(TokenKind::Ident(_)))
            && matches!(self.peek_at(2), Some(TokenKind::LBrace))
    }

    fn skip_trait_block(&mut self) -> Result<(), ()> {
        let _trait_span = self.advance().expect("checked").span;
        let (trait_name, name_span) = self.expect_ident()?;
        if !self.seen_traits.insert(trait_name.clone()) {
            self.diags.push(ParseDiag {
                code: "E_DUPLICATE_NAME".to_string(),
                message: format!("duplicate trait `{trait_name}`"),
                span: name_span,
            });
        }
        self.expect(&TokenKind::LBrace, "'{'")?;
        let mut depth = 1usize;
        while depth > 0 && !self.at_eof() {
            if self.eat(&TokenKind::LBrace).is_some() {
                depth += 1;
            } else if self.eat(&TokenKind::RBrace).is_some() {
                depth -= 1;
            } else {
                self.advance();
            }
        }
        if depth != 0 {
            return Err(());
        }
        Ok(())
    }

    fn is_impl_block_start(&self) -> bool {
        matches!(self.peek(), Some(TokenKind::Ident(s)) if s == "impl")
            && matches!(self.peek_at(1), Some(TokenKind::Ident(_)))
            && (matches!(self.peek_at(2), Some(TokenKind::LBrace))
                || (matches!(self.peek_at(2), Some(TokenKind::KwFor))
                    && matches!(self.peek_at(3), Some(TokenKind::Ident(_)))
                    && matches!(self.peek_at(4), Some(TokenKind::LBrace))))
    }

    fn is_seq_destructure_let(&self) -> bool {
        matches!(self.peek(), Some(TokenKind::KwLet))
            && matches!(self.peek_at(1), Some(TokenKind::LBracket))
    }

    fn parse_impl_items(&mut self, outer_attrs: Vec<Attr>) -> Result<Vec<Item>, ()> {
        let _impl_span = self.advance().expect("checked").span;
        let (mut type_name, mut type_span) = self.expect_ident()?;
        if self.eat(&TokenKind::KwFor).is_some() {
            let (target_name, target_span) = self.expect_ident()?;
            type_name = target_name;
            type_span = target_span;
        }
        self.expect(&TokenKind::LBrace, "'{'")?;
        let mut out = Vec::new();
        while !self.is_kind(&TokenKind::RBrace) && !self.at_eof() {
            while self.eat(&TokenKind::Semi).is_some() {}
            if self.is_kind(&TokenKind::RBrace) {
                break;
            }
            let item_start = self.cur_span();
            let mut attrs = outer_attrs.clone();
            attrs.extend(self.parse_opt_attrs()?);
            let is_pub = self.eat(&TokenKind::KwPub).is_some();
            let fn_decl = self.parse_impl_fn_decl(&type_name, type_span)?;
            let item_span = item_start.merge(fn_decl.body.span);
            out.push(Item {
                id: self.alloc_id(),
                span: item_span,
                attrs,
                is_pub,
                body: ItemBody::Fn(fn_decl),
            });
        }
        self.expect(&TokenKind::RBrace, "'}'")?;
        Ok(out)
    }

    fn parse_impl_fn_decl(&mut self, type_name: &str, type_span: Span) -> Result<FnDecl, ()> {
        let id = self.alloc_id();
        let start = self.expect(&TokenKind::KwFn, "'fn'")?;
        let (method_name, _) = self.expect_ident()?;
        let type_params = self.parse_opt_type_params()?;
        self.expect(&TokenKind::LParen, "'('")?;
        let mut params = Vec::new();
        let mut first = true;
        while !self.is_kind(&TokenKind::RParen) && !self.at_eof() {
            if first {
                first = false;
                if let Some(self_param) = self.try_parse_self_param(type_name, type_span)? {
                    params.push(self_param);
                    if self.eat(&TokenKind::Comma).is_none() {
                        break;
                    }
                    continue;
                }
            }
            params.push(self.parse_param()?);
            if self.eat(&TokenKind::Comma).is_none() {
                break;
            }
        }
        let mut end = self.expect(&TokenKind::RParen, "')'")?;
        let in_region = if self.eat(&TokenKind::KwIn).is_some() {
            let (r, rs) = self.expect_ident()?;
            end = rs;
            Some(r)
        } else {
            None
        };
        let ret_type = if self.eat(&TokenKind::Arrow).is_some() {
            let t = self.parse_type()?;
            end = t.span;
            Some(t)
        } else {
            None
        };
        let sig = FnSig {
            id,
            span: start.merge(end),
            name: format!("{type_name}__{method_name}"),
            type_params,
            params,
            in_region,
            ret_type,
        };
        let contracts = self.parse_opt_contracts()?;
        let body = self.parse_block()?;
        Ok(FnDecl {
            sig,
            contracts,
            body,
        })
    }

    fn try_parse_self_param(&mut self, type_name: &str, type_span: Span) -> Result<Option<Param>, ()> {
        let mk_self_named = |p: &mut Self, sp: Span| TypeExpr {
            id: p.alloc_id(),
            span: sp,
            mode: None,
            base: BaseType::Named {
                path: Path {
                    span: type_span,
                    segments: vec![type_name.to_string()],
                },
                type_args: Vec::new(),
            },
            region: None,
        };
        // `&mut self` or `&self`
        if matches!(self.peek(), Some(TokenKind::Amp)) {
            let is_mut_self = matches!(self.peek_at(1), Some(TokenKind::KwMut))
                && matches!(self.peek_at(2), Some(TokenKind::Ident(s)) if s == "self");
            let is_ref_self = matches!(self.peek_at(1), Some(TokenKind::Ident(s)) if s == "self");
            if is_mut_self || is_ref_self {
                let start = self.advance().expect("checked").span;
                let is_mut = self.eat(&TokenKind::KwMut).is_some();
                let (_, self_span) = self.expect_ident()?;
                let span = start.merge(self_span);
                let inner = mk_self_named(self, self_span);
                let ty = TypeExpr {
                    id: self.alloc_id(),
                    span,
                    mode: None,
                    base: BaseType::Ref {
                        is_mut,
                        inner: Box::new(RefInner::Type(Box::new(inner))),
                    },
                    region: None,
                };
                return Ok(Some(Param {
                    id: self.alloc_id(),
                    span,
                    is_mut: false,
                    name: "self".to_string(),
                    ty,
                }));
            }
        }
        // `mut self` (without `:`)
        if matches!(self.peek(), Some(TokenKind::KwMut))
            && matches!(self.peek_at(1), Some(TokenKind::Ident(s)) if s == "self")
            && !matches!(self.peek_at(2), Some(TokenKind::Colon))
        {
            let start = self.advance().expect("checked").span;
            let (_, self_span) = self.expect_ident()?;
            let span = start.merge(self_span);
            let ty = mk_self_named(self, self_span);
            return Ok(Some(Param {
                id: self.alloc_id(),
                span,
                is_mut: true,
                name: "self".to_string(),
                ty,
            }));
        }
        // `self` (without `:`)
        if matches!(self.peek(), Some(TokenKind::Ident(s)) if s == "self")
            && !matches!(self.peek_at(1), Some(TokenKind::Colon))
        {
            let (_, self_span) = self.expect_ident()?;
            let ty = mk_self_named(self, self_span);
            return Ok(Some(Param {
                id: self.alloc_id(),
                span: self_span,
                is_mut: false,
                name: "self".to_string(),
                ty,
            }));
        }
        Ok(None)
    }

    fn parse_seq_destructure_let(&mut self, attrs: Vec<Attr>) -> Result<Vec<Stmt>, ()> {
        let start = attrs
            .first()
            .map(|a| a.span)
            .unwrap_or_else(|| self.cur_span());
        self.expect(&TokenKind::KwLet, "'let'")?;
        self.expect(&TokenKind::LBracket, "'['")?;
        let mut bindings: Vec<(bool, Option<String>, Span)> = Vec::new();
        while !self.is_kind(&TokenKind::RBracket) && !self.at_eof() {
            let is_mut = self.eat(&TokenKind::KwMut).is_some();
            if let Some(sp) = self.eat(&TokenKind::Underscore) {
                bindings.push((is_mut, None, sp));
            } else {
                let (name, sp) = self.expect_ident()?;
                bindings.push((is_mut, Some(name), sp));
            }
            if self.eat(&TokenKind::Comma).is_none() {
                break;
            }
        }
        let rbracket = self.expect(&TokenKind::RBracket, "']'")?;
        if bindings.is_empty() {
            self.err(
                "E_PARSE_PATTERN",
                "sequence destructuring `let [...]` requires at least one binding",
                start.merge(rbracket),
            );
            return Err(());
        }
        self.expect(&TokenKind::Eq, "'='")?;
        let init = self.parse_expr()?;
        let _ = self.eat(&TokenKind::Semi);
        let init_span = init.span;

        let direct_path = match &init.kind {
            ExprKind::Path(p) if p.segments.len() == 1 => {
                let name = &p.segments[0];
                if bindings.iter().any(|(_, bn, _)| bn.as_deref() == Some(name.as_str())) {
                    None
                } else {
                    Some(name.clone())
                }
            }
            _ => None,
        };

        let mut stmts = Vec::new();
        let base_name = if let Some(existing) = direct_path {
            existing
        } else {
            let tmp_id = self.alloc_id();
            let tmp = format!("__phase_seq_{}", tmp_id.0);
            let tmp_pat = Pattern {
                id: self.alloc_id(),
                span: start.merge(rbracket),
                kind: PatternKind::Path(Path {
                    span: start.merge(rbracket),
                    segments: vec![tmp.clone()],
                }),
            };
            stmts.push(Stmt::Tail(TailStmt::Let {
                id: tmp_id,
                span: start.merge(init_span),
                attrs: attrs.clone(),
                is_mut: false,
                pattern: tmp_pat,
                ty: None,
                init,
            }));
            tmp
        };

        for (idx, (is_mut, opt_name, bspan)) in bindings.into_iter().enumerate() {
            let Some(name) = opt_name else {
                continue;
            };
            let pat = Pattern {
                id: self.alloc_id(),
                span: bspan,
                kind: PatternKind::Path(Path {
                    span: bspan,
                    segments: vec![name],
                }),
            };
            let target_expr = Expr {
                id: self.alloc_id(),
                span: bspan,
                kind: ExprKind::Path(Path {
                    span: bspan,
                    segments: vec![base_name.clone()],
                }),
            };
            let idx_expr = Expr {
                id: self.alloc_id(),
                span: bspan,
                kind: ExprKind::Literal(Literal::Int {
                    value: idx as u128,
                    suffix: Some("usize".to_string()),
                    raw: format!("{idx}usize"),
                }),
            };
            let elem_init = Expr {
                id: self.alloc_id(),
                span: bspan.merge(init_span),
                kind: ExprKind::Index {
                    target: Box::new(target_expr),
                    indices: vec![idx_expr],
                },
            };
            stmts.push(Stmt::Tail(TailStmt::Let {
                id: self.alloc_id(),
                span: bspan.merge(init_span),
                attrs: Vec::new(),
                is_mut,
                pattern: pat,
                ty: None,
                init: elem_init,
            }));
        }
        Ok(stmts)
    }

    fn is_loop_stmt_start(&self) -> bool {
        matches!(self.peek(), Some(TokenKind::Ident(s)) if s == "loop")
            && matches!(self.peek_at(1), Some(TokenKind::LBrace))
    }

    fn parse_loop_stmt(&mut self) -> Result<Stmt, ()> {
        let id = self.alloc_id();
        let start = self.advance().expect("checked").span;
        let cond = Expr {
            id: self.alloc_id(),
            span: start,
            kind: ExprKind::Literal(Literal::Bool(true)),
        };
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(Stmt::While {
            id,
            span,
            cond,
            body,
        })
    }

    fn is_top_level_stmt_start(&self) -> bool {
        matches!(
            self.peek(),
            Some(
                TokenKind::KwPar
                    | TokenKind::KwFor
                    | TokenKind::KwWhile
                    | TokenKind::KwUnsafe
                    | TokenKind::KwLet
                    | TokenKind::KwReturn
                    | TokenKind::KwBreak
                    | TokenKind::KwContinue
                    | TokenKind::KwInvariant
                    | TokenKind::KwAssert
            )
        ) || self.is_loop_stmt_start()
            || self.starts_expr()
    }

    fn parse_program(&mut self) -> Program {
        let id = self.alloc_id();
        let start_span = self.cur_span();
        let mut items = Vec::new();
        let mut top_stmts: Vec<Stmt> = Vec::new();
        while !self.at_eof() {
            while self.eat(&TokenKind::Semi).is_some() {}
            if self.at_eof() {
                break;
            }
            if self.is_kind(&TokenKind::Hash)
                && self.pending_gt.is_none()
                && self
                    .tokens
                    .get(self.pos + 1)
                    .is_some_and(|t| t.kind == TokenKind::Bang && t.lexeme == "!")
                && matches!(self.peek_at(2), Some(TokenKind::LBracket))
            {
                self.advance(); // #
                self.advance(); // !
                self.advance(); // [
                match self.expect_ident() {
                    Ok((name, sp)) => {
                        if name != "no_prelude" {
                            self.err(
                                "E_PARSE_ATTR",
                                format!("unknown inner attribute `#![{name}]` (supported: `#![no_prelude]`)"),
                                sp,
                            );
                        }
                        if self.expect(&TokenKind::RBracket, "']'").is_err() {
                            self.sync_top_level();
                        }
                    }
                    Err(()) => self.sync_top_level(),
                }
                continue;
            }
            let entry_start = self.cur_span();
            let attrs = match self.parse_opt_attrs() {
                Ok(a) => a,
                Err(()) => {
                    self.sync_top_level();
                    continue;
                }
            };
            if self.is_trait_block_start() {
                if self.skip_trait_block().is_err() {
                    self.sync_top_level();
                }
            } else if self.is_impl_block_start() {
                match self.parse_impl_items(attrs) {
                    Ok(mut impl_items) => items.append(&mut impl_items),
                    Err(()) => self.sync_top_level(),
                }
            } else if self.is_top_level_item_start() {
                match self.parse_item_with_attrs(entry_start, attrs) {
                    Ok(item) => items.push(item),
                    Err(()) => self.sync_top_level(),
                }
            } else if self.is_seq_destructure_let() {
                match self.parse_seq_destructure_let(attrs) {
                    Ok(mut seq_stmts) => top_stmts.append(&mut seq_stmts),
                    Err(()) => self.sync_top_level(),
                }
            } else if !attrs.is_empty() {
                match self.parse_top_level_stmt(attrs) {
                    Ok(stmt) => top_stmts.push(stmt),
                    Err(()) => self.sync_top_level(),
                }
            } else if self.is_cross_lang_item_keyword() {
                let found = match self.peek() {
                    Some(TokenKind::Ident(s)) => s.clone(),
                    _ => "unknown".to_string(),
                };
                self.err(
                    "E_PARSE_ITEM",
                    format!("expected top-level item, found `{found}`"),
                    self.cur_span(),
                );
                self.sync_top_level();
            } else if self.is_top_level_stmt_start() {
                match self.parse_top_level_stmt(Vec::new()) {
                    Ok(stmt) => top_stmts.push(stmt),
                    Err(()) => self.sync_top_level(),
                }
            } else {
                let found = self
                    .peek()
                    .map(|k| format!("{k:?}"))
                    .unwrap_or_else(|| "EOF".to_string());
                self.err(
                    "E_PARSE_ITEM",
                    format!("expected top-level item or statement, found {found}"),
                    self.cur_span(),
                );
                self.sync_top_level();
            }
        }

        if !top_stmts.is_empty() {
            let has_explicit_main = items
                .iter()
                .any(|it| matches!(&it.body, ItemBody::Fn(f) if f.sig.name == "main"));
            if has_explicit_main {
                let stmt_span = stmt_span(&top_stmts[0]);
                self.err(
                    "E_PARSE_TOP_LEVEL_MAIN",
                    "cannot mix top-level script statements with an explicit `fn main`; move the statements inside `fn main` or remove `fn main`",
                    stmt_span,
                );
            } else {
                let main_item = self.synthesize_script_main(top_stmts);
                items.push(main_item);
            }
        }

        let end_span = items.last().map(|i| i.span).unwrap_or(start_span);
        Program {
            id,
            span: start_span.merge(end_span),
            items,
        }
    }

    fn parse_top_level_stmt(&mut self, attrs: Vec<Attr>) -> Result<Stmt, ()> {
        if !attrs.is_empty() {
            return match self.peek() {
                Some(TokenKind::KwPar | TokenKind::KwFor) => self.parse_loop_or_par_stmt(attrs),
                Some(TokenKind::KwLet) => {
                    let ts = self.parse_let_tail(attrs)?;
                    self.finish_top_level_tail_stmt(ts)
                }
                _ => {
                    self.err(
                        "E_PARSE_ITEM",
                        "expected top-level item or statement after attribute",
                        self.cur_span(),
                    );
                    Err(())
                }
            };
        }

        match self.peek() {
            Some(TokenKind::KwPar) => {
                if self.peek_at(1) == Some(&TokenKind::KwReduce) {
                    let ts = self.parse_tail_stmt()?;
                    self.finish_top_level_tail_stmt(ts)
                } else {
                    self.parse_loop_or_par_stmt(Vec::new())
                }
            }
            Some(TokenKind::KwFor) => self.parse_loop_or_par_stmt(Vec::new()),
            Some(TokenKind::KwWhile) => {
                let id = self.alloc_id();
                let start = self.advance().expect("checked").span;
                let cond = self.parse_expr_no_struct()?;
                let body = self.parse_block()?;
                let span = start.merge(body.span);
                Ok(Stmt::While {
                    id,
                    span,
                    cond,
                    body,
                })
            }
            Some(TokenKind::Ident(s))
                if s == "loop" && matches!(self.peek_at(1), Some(TokenKind::LBrace)) =>
            {
                self.parse_loop_stmt()
            }
            Some(TokenKind::KwUnsafe) => {
                let id = self.alloc_id();
                let start = self.advance().expect("checked").span;
                let body = self.parse_block()?;
                let span = start.merge(body.span);
                Ok(Stmt::Unsafe { id, span, body })
            }
            _ => {
                let ts = self.parse_tail_stmt()?;
                self.finish_top_level_tail_stmt(ts)
            }
        }
    }

    fn finish_top_level_tail_stmt(&mut self, ts: TailStmt) -> Result<Stmt, ()> {
        if self.eat(&TokenKind::Semi).is_some() || self.at_eof() {
            Ok(Stmt::Tail(ts))
        } else {
            self.err(
                "E_PARSE_SEMI",
                "expected ';' after statement",
                self.cur_span(),
            );
            Err(())
        }
    }

    fn make_zero_i32_expr(&mut self, span: Span) -> Expr {
        Expr {
            id: self.alloc_id(),
            span,
            kind: ExprKind::Literal(Literal::Int {
                value: 0,
                suffix: Some("i32".to_string()),
                raw: "0i32".to_string(),
            }),
        }
    }

    fn rewrite_bare_returns_in_stmts(&mut self, stmts: &mut [Stmt]) {
        for s in stmts {
            self.rewrite_bare_returns_in_stmt(s);
        }
    }

    fn rewrite_bare_returns_in_block(&mut self, block: &mut Block) {
        self.rewrite_bare_returns_in_stmts(&mut block.stmts);
        if let Some(tail) = &mut block.tail {
            self.rewrite_bare_returns_in_tail(tail);
        }
    }

    fn rewrite_bare_returns_in_stmt(&mut self, stmt: &mut Stmt) {
        match stmt {
            Stmt::Tail(ts) => self.rewrite_bare_returns_in_tail(ts),
            Stmt::ParBlock { body, .. }
            | Stmt::ParFor { body, .. }
            | Stmt::For { body, .. }
            | Stmt::While { body, .. }
            | Stmt::Unsafe { body, .. } => self.rewrite_bare_returns_in_block(body),
        }
    }

    fn rewrite_bare_returns_in_tail(&mut self, ts: &mut TailStmt) {
        match ts {
            TailStmt::Return { span, value, .. } => {
                if let Some(expr) = value {
                    self.rewrite_bare_returns_in_expr(expr);
                } else {
                    *value = Some(self.make_zero_i32_expr(*span));
                }
            }
            TailStmt::Let { init, .. } => self.rewrite_bare_returns_in_expr(init),
            TailStmt::Assign { lhs, rhs, .. } => {
                self.rewrite_bare_returns_in_expr(lhs);
                self.rewrite_bare_returns_in_expr(rhs);
            }
            TailStmt::Break { value: Some(e), .. } => self.rewrite_bare_returns_in_expr(e),
            TailStmt::Invariant { cond, .. } | TailStmt::Assert { cond, .. } => {
                self.rewrite_bare_returns_in_expr(cond);
            }
            TailStmt::Expr(e) => self.rewrite_bare_returns_in_expr(e),
            TailStmt::Break { value: None, .. } | TailStmt::Continue { .. } => {}
        }
    }

    fn rewrite_bare_returns_in_expr(&mut self, expr: &mut Expr) {
        match &mut expr.kind {
            ExprKind::Closure { .. } => {}
            ExprKind::Block(b) | ExprKind::Region { body: b, .. } => {
                self.rewrite_bare_returns_in_block(b);
            }
            ExprKind::ParReduce {
                init, iter, body, ..
            } => {
                self.rewrite_bare_returns_in_expr(init);
                self.rewrite_bare_returns_in_expr(iter);
                self.rewrite_bare_returns_in_block(body);
            }
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                self.rewrite_bare_returns_in_expr(cond);
                self.rewrite_bare_returns_in_block(then_block);
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::Block(b) => self.rewrite_bare_returns_in_block(b),
                        ElseBranch::If(e) => self.rewrite_bare_returns_in_expr(e),
                    }
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                self.rewrite_bare_returns_in_expr(scrutinee);
                for arm in arms {
                    self.rewrite_bare_returns_in_expr(&mut arm.body);
                }
            }
            ExprKind::Tuple(es) | ExprKind::Array(es) => {
                for e in es {
                    self.rewrite_bare_returns_in_expr(e);
                }
            }
            ExprKind::Alloc { size, .. } => self.rewrite_bare_returns_in_expr(size),
            ExprKind::TensorNew { dims, args, .. } => {
                for d in dims {
                    self.rewrite_bare_returns_in_expr(d);
                }
                for a in args {
                    self.rewrite_bare_returns_in_expr(&mut a.value);
                }
            }
            ExprKind::MpsNew {
                length, chi, args, ..
            } => {
                self.rewrite_bare_returns_in_expr(length);
                self.rewrite_bare_returns_in_expr(chi);
                for a in args {
                    self.rewrite_bare_returns_in_expr(&mut a.value);
                }
            }
            ExprKind::Unary { expr: e, .. }
            | ExprKind::Cast { expr: e, .. }
            | ExprKind::FieldAccess { target: e, .. } => {
                self.rewrite_bare_returns_in_expr(e);
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                self.rewrite_bare_returns_in_expr(lhs);
                self.rewrite_bare_returns_in_expr(rhs);
            }
            ExprKind::Range { start, end, .. } => {
                self.rewrite_bare_returns_in_expr(start);
                self.rewrite_bare_returns_in_expr(end);
            }
            ExprKind::Index { target, indices } => {
                self.rewrite_bare_returns_in_expr(target);
                for idx in indices {
                    self.rewrite_bare_returns_in_expr(idx);
                }
            }
            ExprKind::Call { callee, args, .. } => {
                self.rewrite_bare_returns_in_expr(callee);
                for a in args {
                    self.rewrite_bare_returns_in_expr(&mut a.value);
                }
            }
            ExprKind::Literal(_)
            | ExprKind::Path(_)
            | ExprKind::Unit
            | ExprKind::QRegNew { .. }
            | ExprKind::TensorContract { .. } => {}
        }
    }

    fn synthesize_script_main(&mut self, mut stmts: Vec<Stmt>) -> Item {
        let first_span = stmt_span(&stmts[0]);
        let last_span = stmt_span(stmts.last().expect("non-empty"));
        let body_span = first_span.merge(last_span);

        self.rewrite_bare_returns_in_stmts(&mut stmts);

        let ret_ty = TypeExpr {
            id: self.alloc_id(),
            span: body_span,
            mode: None,
            base: BaseType::Named {
                path: Path {
                    span: body_span,
                    segments: vec!["i32".to_string()],
                },
                type_args: Vec::new(),
            },
            region: None,
        };
        let zero_tail = TailStmt::Expr(self.make_zero_i32_expr(last_span));
        let body = Block {
            id: self.alloc_id(),
            span: body_span,
            stmts,
            tail: Some(Box::new(zero_tail)),
        };
        let sig = FnSig {
            id: self.alloc_id(),
            span: body_span,
            name: "main".to_string(),
            type_params: Vec::new(),
            params: Vec::new(),
            in_region: None,
            ret_type: Some(ret_ty),
        };
        Item {
            id: self.alloc_id(),
            span: body_span,
            attrs: Vec::new(),
            is_pub: false,
            body: ItemBody::Fn(FnDecl {
                sig,
                contracts: Vec::new(),
                body,
            }),
        }
    }

    fn parse_opt_attrs(&mut self) -> Result<Vec<Attr>, ()> {
        let mut attrs = Vec::new();
        while self.is_kind(&TokenKind::Hash) {
            attrs.push(self.parse_attr()?);
        }
        Ok(attrs)
    }

    fn parse_attr(&mut self) -> Result<Attr, ()> {
        let id = self.alloc_id();
        let start = self.expect(&TokenKind::Hash, "'#'")?;
        let (name, name_span) = if let Some(sp) = self.eat(&TokenKind::KwMps) {
            ("mps".to_string(), sp)
        } else if let Some(sp) = self.eat(&TokenKind::KwSoa) {
            ("soa".to_string(), sp)
        } else {
            self.expect_ident()?
        };
        if name == "__local_const" {
            self.err(
                "E_PARSE_ATTR",
                "attribute `#__local_const` is reserved for internal use",
                name_span,
            );
            return Err(());
        }
        let mut end = name_span;
        let args = if self.eat(&TokenKind::LParen).is_some() {
            if self.is_kind(&TokenKind::RParen) {
                self.err(
                    "E_PARSE_ATTR",
                    "attribute argument list `()` cannot be empty",
                    self.cur_span(),
                );
                return Err(());
            }
            let args = self.parse_arg_list()?;
            end = self.expect(&TokenKind::RParen, "')'")?;
            args
        } else {
            Vec::new()
        };
        if name == "floats" {
            self.set_plain_floats(&args, start.merge(end))?;
        }
        Ok(Attr {
            id,
            span: start.merge(end),
            name,
            args,
        })
    }

    fn set_plain_floats(&mut self, args: &[Arg], span: Span) -> Result<(), ()> {
        let kind = match args {
            [Arg { value: Expr { kind: ExprKind::Path(p), .. }, .. }] => p.segments.join("::"),
            _ => String::new(),
        };
        self.plain_floats = match kind.as_str() {
            "f16" | "f32" | "f64" => Some(kind),
            "any" => None,
            _ => {
                self.err("E_PARSE_ATTR", "`#floats` takes `f32`, `f64`, `f16` or `any`, as in `#floats(f32)`", span);
                return Err(());
            }
        };
        Ok(())
    }

    fn parse_opt_mode(&mut self) -> Option<Mode> {
        match self.peek() {
            Some(TokenKind::KwLin) => {
                self.advance();
                Some(Mode::Lin)
            }
            Some(TokenKind::KwAff) => {
                self.advance();
                Some(Mode::Aff)
            }
            Some(TokenKind::KwCopy) => {
                self.advance();
                Some(Mode::Copy)
            }
            _ => None,
        }
    }

    fn parse_item_with_attrs(&mut self, start: Span, attrs: Vec<Attr>) -> Result<Item, ()> {
        let id = self.alloc_id();
        let is_pub = self.eat(&TokenKind::KwPub).is_some();

        let body = match self.peek() {
            Some(TokenKind::KwMod) => {
                self.advance();
                let (name, _) = self.expect_ident()?;
                if self.eat(&TokenKind::LBrace).is_some() {
                    let mut items = Vec::new();
                    while !self.is_kind(&TokenKind::RBrace) && !self.at_eof() {
                        while self.eat(&TokenKind::Semi).is_some() {}
                        if self.is_kind(&TokenKind::RBrace) {
                            break;
                        }
                        let inner_start = self.cur_span();
                        let inner_attrs = match self.parse_opt_attrs() {
                            Ok(a) => a,
                            Err(()) => {
                                self.sync_mod_item();
                                continue;
                            }
                        };
                        if self.is_trait_block_start() {
                            if self.skip_trait_block().is_err() {
                                self.sync_mod_item();
                            }
                        } else if self.is_impl_block_start() {
                            match self.parse_impl_items(inner_attrs) {
                                Ok(mut impl_items) => items.append(&mut impl_items),
                                Err(()) => self.sync_mod_item(),
                            }
                        } else if self.is_top_level_item_start() {
                            match self.parse_item_with_attrs(inner_start, inner_attrs) {
                                Ok(it) => items.push(it),
                                Err(()) => self.sync_mod_item(),
                            }
                        } else {
                            self.err(
                                "E_PARSE_ITEM",
                                "expected item inside `mod` block".to_string(),
                                self.cur_span(),
                            );
                            self.sync_mod_item();
                        }
                    }
                    self.expect(&TokenKind::RBrace, "'}'")?;
                    ItemBody::InlineMod { name, items }
                } else {
                    self.expect(&TokenKind::Semi, "';'")?;
                    ItemBody::Mod { name }
                }
            }
            Some(TokenKind::KwUse) => {
                self.advance();
                let up = self.parse_use_path()?;
                let ends_with_soa = up.group.is_none()
                    && up.path.segments.last().map(String::as_str) == Some("soa");
                if self.eat(&TokenKind::Semi).is_none()
                    && !(ends_with_soa
                        && (self.at_eof()
                            || self.is_top_level_item_start()
                            || matches!(self.peek(), Some(TokenKind::Hash))))
                {
                    self.expect(&TokenKind::Semi, "';'")?;
                }
                ItemBody::Use(up)
            }
            Some(TokenKind::KwConst) => {
                self.advance();
                if matches!(self.peek(), Some(TokenKind::KwFn)) {
                    let f = self.parse_fn_decl()?;
                    self.const_fn_names.insert(f.sig.name.clone());
                    ItemBody::Fn(f)
                } else {
                    let (name, _) = self.expect_ident()?;
                    self.expect(&TokenKind::Colon, "':'")?;
                    let ty = self.parse_type()?;
                    self.expect(&TokenKind::Eq, "'='")?;
                    let value = self.parse_expr()?;
                    self.expect(&TokenKind::Semi, "';'")?;
                    ItemBody::Const { name, ty, value }
                }
            }
            Some(TokenKind::KwType) => {
                self.advance();
                let (name, _) = self.expect_ident()?;
                let type_params = self.parse_opt_type_params()?;
                self.expect(&TokenKind::Eq, "'='")?;
                let ty = self.parse_type()?;
                self.expect(&TokenKind::Semi, "';'")?;
                ItemBody::TypeAlias {
                    name,
                    type_params,
                    ty,
                }
            }
            Some(TokenKind::KwFn) => ItemBody::Fn(self.parse_fn_decl()?),
            Some(TokenKind::KwQkernel) => ItemBody::QKernel(self.parse_qkernel_decl()?),
            Some(TokenKind::KwExtern) => ItemBody::Extern(self.parse_extern_decl()?),
            Some(
                TokenKind::KwLin
                | TokenKind::KwAff
                | TokenKind::KwCopy
                | TokenKind::KwStruct
                | TokenKind::KwSoa
                | TokenKind::KwEnum,
            ) => {
                let mode = self.parse_opt_mode();
                match self.peek() {
                    Some(TokenKind::KwStruct) => {
                        self.advance();
                        let (name, _) = self.expect_ident()?;
                        let type_params = self.parse_opt_type_params()?;
                        self.expect(&TokenKind::LBrace, "'{'")?;
                        let fields = self.parse_opt_fields()?;
                        self.expect(&TokenKind::RBrace, "'}'")?;
                        ItemBody::Struct(StructDecl {
                            mode,
                            name,
                            type_params,
                            fields,
                        })
                    }
                    Some(TokenKind::KwSoa) => {
                        self.advance();
                        self.expect(&TokenKind::KwTable, "'table'")?;
                        let (name, _) = self.expect_ident()?;
                        let type_params = self.parse_opt_type_params()?;
                        self.expect(&TokenKind::LBrace, "'{'")?;
                        let fields = self.parse_opt_soa_fields()?;
                        self.expect(&TokenKind::RBrace, "'}'")?;
                        ItemBody::SoaTable(SoaTableDecl {
                            mode,
                            name,
                            type_params,
                            fields,
                        })
                    }
                    Some(TokenKind::KwEnum) => {
                        self.advance();
                        let (name, _) = self.expect_ident()?;
                        let type_params = self.parse_opt_type_params()?;
                        self.expect(&TokenKind::LBrace, "'{'")?;
                        let variants = self.parse_opt_variants()?;
                        self.expect(&TokenKind::RBrace, "'}'")?;
                        ItemBody::Enum(EnumDecl {
                            mode,
                            name,
                            type_params,
                            variants,
                        })
                    }
                    _ => {
                        self.err(
                            "E_PARSE_ITEM",
                            "expected 'struct', 'soa table', or 'enum' after mode qualifier",
                            self.cur_span(),
                        );
                        return Err(());
                    }
                }
            }
            _ => {
                let found = self
                    .peek()
                    .map(|k| format!("{k:?}"))
                    .unwrap_or_else(|| "EOF".to_string());
                self.err(
                    "E_PARSE_ITEM",
                    format!("expected top-level item, found {found}"),
                    self.cur_span(),
                );
                return Err(());
            }
        };

        let end = self.prev_span();
        Ok(Item {
            id,
            span: start.merge(end),
            attrs,
            is_pub,
            body,
        })
    }

    fn parse_path(&mut self) -> Result<Path, ()> {
        let (first, start) = self.expect_ident()?;
        let mut segments = vec![first];
        let mut end = start;
        while self.eat(&TokenKind::ColonColon).is_some() {
            let (seg, s) = self.expect_ident()?;
            segments.push(seg);
            end = s;
        }
        Ok(Path {
            span: start.merge(end),
            segments,
        })
    }

    fn expect_use_segment(&mut self) -> Result<(String, Span), ()> {
        match self.peek().cloned() {
            Some(TokenKind::Ident(name)) => {
                let tok = self.advance().expect("checked");
                Ok((name, tok.span))
            }
            Some(TokenKind::KwSoa) => {
                let tok = self.advance().expect("checked");
                Ok(("soa".to_string(), tok.span))
            }
            other => {
                let found = other
                    .map(|k| format!("{k:?}"))
                    .unwrap_or_else(|| "EOF".to_string());
                self.err(
                    "E_PARSE_IDENT",
                    format!("expected identifier, found {found}"),
                    self.cur_span(),
                );
                Err(())
            }
        }
    }

    fn parse_use_path(&mut self) -> Result<UsePath, ()> {
        let (first, start) = self.expect_use_segment()?;
        let mut segments = vec![first];
        let mut end = start;
        let mut group = None;
        while self.eat(&TokenKind::ColonColon).is_some() {
            if self.eat(&TokenKind::LBrace).is_some() {
                let list = self.parse_ident_list()?;
                end = self.expect(&TokenKind::RBrace, "'}'")?;
                group = Some(list);
                break;
            } else {
                let (seg, s) = self.expect_use_segment()?;
                segments.push(seg);
                end = s;
            }
        }
        Ok(UsePath {
            path: Path {
                span: start.merge(end),
                segments,
            },
            group,
        })
    }

    fn parse_ident_list(&mut self) -> Result<Vec<String>, ()> {
        let (first, _) = self.expect_ident()?;
        let mut list = vec![first];
        while self.eat(&TokenKind::Comma).is_some() {
            let (next, _) = self.expect_ident()?;
            list.push(next);
        }
        Ok(list)
    }

    fn parse_opt_type_params(&mut self) -> Result<Vec<TypeParam>, ()> {
        if self.eat(&TokenKind::Lt).is_none() {
            return Ok(Vec::new());
        }
        let mut params = vec![self.parse_type_param()?];
        while self.eat(&TokenKind::Comma).is_some() {
            params.push(self.parse_type_param()?);
        }
        self.expect_gt()?;
        Ok(params)
    }

    fn parse_type_param(&mut self) -> Result<TypeParam, ()> {
        let id = self.alloc_id();
        let start = self.cur_span();
        if self.eat(&TokenKind::At).is_some() {
            let (name, end) = self.expect_ident()?;
            return Ok(TypeParam {
                id,
                span: start.merge(end),
                kind: TypeParamKind::Region { name },
            });
        }
        let mode = self.parse_opt_mode();
        let (name, mut end) = self.expect_ident()?;
        let bound = if self.eat(&TokenKind::Colon).is_some() {
            let (b, b_span) = self.expect_ident()?;
            end = b_span;
            Some(b)
        } else {
            None
        };
        Ok(TypeParam {
            id,
            span: start.merge(end),
            kind: TypeParamKind::Type { mode, name, bound },
        })
    }

    fn eat_sep(&mut self) -> bool {
        self.eat(&TokenKind::Comma).is_some() || self.eat(&TokenKind::Semi).is_some()
    }

    fn parse_opt_fields(&mut self) -> Result<Vec<FieldDecl>, ()> {
        let mut fields = Vec::new();
        while !self.is_kind(&TokenKind::RBrace) && !self.at_eof() {
            fields.push(self.parse_field()?);
            if !self.eat_sep() {
                break;
            }
        }
        Ok(fields)
    }

    fn parse_field(&mut self) -> Result<FieldDecl, ()> {
        let id = self.alloc_id();
        let start = self.cur_span();
        let attrs = self.parse_opt_attrs()?;
        let is_pub = self.eat(&TokenKind::KwPub).is_some();
        let (name, _) = self.expect_ident()?;
        self.expect(&TokenKind::Colon, "':'")?;
        let ty = self.parse_type()?;
        let span = start.merge(ty.span);
        Ok(FieldDecl {
            id,
            span,
            attrs,
            is_pub,
            name,
            ty,
        })
    }

    fn parse_opt_soa_fields(&mut self) -> Result<Vec<SoaFieldDecl>, ()> {
        let mut fields = Vec::new();
        while !self.is_kind(&TokenKind::RBrace) && !self.at_eof() {
            fields.push(self.parse_soa_field()?);
            if !self.eat_sep() {
                break;
            }
        }
        Ok(fields)
    }

    fn parse_soa_field(&mut self) -> Result<SoaFieldDecl, ()> {
        let id = self.alloc_id();
        let start = self.cur_span();
        let is_cold = if self.eat(&TokenKind::At).is_some() {
            let (tag, tag_span) = self.expect_ident()?;
            match tag.as_str() {
                "cold" => true,
                "hot" => false,
                other => {
                    self.err(
                        "E_PARSE_SOA_LOCALITY",
                        format!("unknown soa column locality `@{other}` (expected `@cold` or `@hot`)"),
                        tag_span,
                    );
                    return Err(());
                }
            }
        } else {
            false
        };
        let is_pub = self.eat(&TokenKind::KwPub).is_some();
        let (name, _) = self.expect_ident()?;
        self.expect(&TokenKind::Colon, "':'")?;
        let ty = self.parse_type()?;
        let span = start.merge(ty.span);
        Ok(SoaFieldDecl {
            id,
            span,
            is_cold,
            is_pub,
            name,
            ty,
        })
    }

    fn parse_opt_variants(&mut self) -> Result<Vec<VariantDecl>, ()> {
        let mut variants = Vec::new();
        while !self.is_kind(&TokenKind::RBrace) && !self.at_eof() {
            variants.push(self.parse_variant()?);
            if !self.eat_sep() {
                break;
            }
        }
        Ok(variants)
    }

    fn parse_variant(&mut self) -> Result<VariantDecl, ()> {
        let id = self.alloc_id();
        let (name, start) = self.expect_ident()?;
        let mut end = start;
        let payload = if self.eat(&TokenKind::LParen).is_some() {
            let types = self.parse_type_list()?;
            end = self.expect(&TokenKind::RParen, "')'")?;
            types
        } else {
            Vec::new()
        };
        Ok(VariantDecl {
            id,
            span: start.merge(end),
            name,
            payload,
        })
    }

    fn parse_extern_decl(&mut self) -> Result<ExternDecl, ()> {
        self.expect(&TokenKind::KwExtern, "'extern'")?;
        let abi = match self.peek().cloned() {
            Some(TokenKind::StrLit(s)) => {
                self.advance();
                s
            }
            _ => {
                self.err("E_PARSE_EXTERN", "expected ABI string literal", self.cur_span());
                return Err(());
            }
        };
        if self.eat(&TokenKind::LBrace).is_some() {
            let mut sigs = Vec::new();
            while !self.is_kind(&TokenKind::RBrace) && !self.at_eof() {
                while self.eat(&TokenKind::Semi).is_some() {}
                if self.is_kind(&TokenKind::RBrace) {
                    break;
                }
                sigs.push(self.parse_fn_sig()?);
                self.expect(&TokenKind::Semi, "';'")?;
            }
            self.expect(&TokenKind::RBrace, "'}'")?;
            Ok(ExternDecl {
                abi,
                is_braced: true,
                sigs,
            })
        } else {
            let sig = self.parse_fn_sig()?;
            self.expect(&TokenKind::Semi, "';'")?;
            Ok(ExternDecl {
                abi,
                is_braced: false,
                sigs: vec![sig],
            })
        }
    }

    fn parse_fn_decl(&mut self) -> Result<FnDecl, ()> {
        let sig = self.parse_fn_sig()?;
        let contracts = self.parse_opt_contracts()?;
        let body = self.parse_block()?;
        Ok(FnDecl {
            sig,
            contracts,
            body,
        })
    }

    fn parse_fn_sig(&mut self) -> Result<FnSig, ()> {
        let id = self.alloc_id();
        let start = self.expect(&TokenKind::KwFn, "'fn'")?;
        let (name, _) = self.expect_ident()?;
        let type_params = self.parse_opt_type_params()?;
        self.expect(&TokenKind::LParen, "'('")?;
        let params = self.parse_opt_params()?;
        let mut end = self.expect(&TokenKind::RParen, "')'")?;
        let in_region = if self.eat(&TokenKind::KwIn).is_some() {
            let (r, rs) = self.expect_ident()?;
            end = rs;
            Some(r)
        } else {
            None
        };
        let ret_type = if self.eat(&TokenKind::Arrow).is_some() {
            let t = self.parse_type()?;
            end = t.span;
            Some(t)
        } else {
            None
        };
        Ok(FnSig {
            id,
            span: start.merge(end),
            name,
            type_params,
            params,
            in_region,
            ret_type,
        })
    }

    fn parse_qkernel_decl(&mut self) -> Result<QKernelDecl, ()> {
        let id = self.alloc_id();
        let start = self.expect(&TokenKind::KwQkernel, "'qkernel'")?;
        let (name, _) = self.expect_ident()?;
        self.expect(&TokenKind::LParen, "'('")?;
        let params = self.parse_opt_params()?;
        self.expect(&TokenKind::RParen, "')'")?;
        let ret_type = if self.eat(&TokenKind::Arrow).is_some() {
            Some(self.parse_type()?)
        } else {
            None
        };
        let contracts = self.parse_opt_contracts()?;
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(QKernelDecl {
            id,
            span,
            name,
            params,
            ret_type,
            contracts,
            body,
        })
    }

    fn parse_opt_params(&mut self) -> Result<Vec<Param>, ()> {
        let mut params = Vec::new();
        while !self.is_kind(&TokenKind::RParen) && !self.at_eof() {
            params.push(self.parse_param()?);
            if self.eat(&TokenKind::Comma).is_none() {
                break;
            }
        }
        Ok(params)
    }

    fn parse_param(&mut self) -> Result<Param, ()> {
        let id = self.alloc_id();
        let start = self.cur_span();
        let is_mut = self.eat(&TokenKind::KwMut).is_some();
        let (name, _) = self.expect_ident()?;
        self.expect(&TokenKind::Colon, "':'")?;
        let ty = self.parse_type()?;
        let span = start.merge(ty.span);
        Ok(Param {
            id,
            span,
            is_mut,
            name,
            ty,
        })
    }

    fn parse_opt_contracts(&mut self) -> Result<Vec<ContractClause>, ()> {
        let mut clauses = Vec::new();
        loop {
            let kind = match self.peek() {
                Some(TokenKind::KwRequires) => ContractKind::Requires,
                Some(TokenKind::KwEnsures) => ContractKind::Ensures,
                _ => break,
            };
            let id = self.alloc_id();
            let start = self.advance().expect("checked").span;
            let expr = self.parse_expr_no_struct()?;
            let span = start.merge(expr.span);
            clauses.push(ContractClause {
                id,
                span,
                kind,
                expr,
            });
        }
        Ok(clauses)
    }

    fn parse_opt_region_tag(&mut self) -> Result<Option<(String, Span)>, ()> {
        if self.eat(&TokenKind::At).is_some() {
            let (name, span) = self.expect_ident()?;
            Ok(Some((name, span)))
        } else {
            Ok(None)
        }
    }

    fn parse_type(&mut self) -> Result<TypeExpr, ()> {
        let id = self.alloc_id();
        let start = self.cur_span();
        let mode = self.parse_opt_mode();
        let (base, mut end) = self.parse_base_type()?;
        let region = if let Some((r, r_span)) = self.parse_opt_region_tag()? {
            end = r_span;
            Some(r)
        } else {
            None
        };
        Ok(TypeExpr {
            id,
            span: start.merge(end),
            mode,
            base,
            region,
        })
    }

    fn parse_inner_type(&mut self) -> Result<TypeExpr, ()> {
        let id = self.alloc_id();
        let start = self.cur_span();
        let mode = self.parse_opt_mode();
        let (base, end) = self.parse_base_type()?;
        Ok(TypeExpr {
            id,
            span: start.merge(end),
            mode,
            base,
            region: None,
        })
    }

    fn parse_base_type(&mut self) -> Result<(BaseType, Span), ()> {
        let start = self.cur_span();
        self.enter_depth(start)?;
        let res = self.parse_base_type_inner();
        self.leave_depth();
        res
    }

    fn parse_base_type_inner(&mut self) -> Result<(BaseType, Span), ()> {
        if self.eat(&TokenKind::LBracket).is_some() {
            let start = self.prev_span();
            let elem = self.parse_type()?;
            if self.is_kind(&TokenKind::RBracket) {
                let end = self.expect(&TokenKind::RBracket, "']'")?;
                let span = start.merge(end);
                // `[[str]]` is put right from the inside out.
                let inside = self.diags.last().is_some_and(|d| d.code == "E_LIST_TYPE" && d.span.start > start.start);
                if !inside {
                    let message = "a list that grows is written `List<..>` with what is in it, as in `List<str>`; one that never grows says how many, as in `[str; 3]`";
                    self.diags.push(ParseDiag { code: "E_LIST_TYPE".to_string(), message: message.to_string(), span });
                }
                let path = Path { span, segments: vec!["List".to_string()] };
                return Ok((BaseType::Named { path, type_args: vec![elem] }, span));
            }
            self.expect(&TokenKind::Semi, "';'")?;
            let len = self.with_allow_struct_lit(true, Self::parse_expr)?;
            let end = self.expect(&TokenKind::RBracket, "']'")?;
            return Ok((
                BaseType::Array {
                    elem: Box::new(elem),
                    len: Box::new(len),
                },
                start.merge(end),
            ));
        }
        self.parse_non_bracket_base_type()
    }

    fn parse_non_bracket_base_type(&mut self) -> Result<(BaseType, Span), ()> {
        let start = self.cur_span();
        match self.peek() {
            Some(TokenKind::KwQbit) => {
                let s = self.advance().expect("checked").span;
                Ok((BaseType::QBit, s))
            }
            Some(TokenKind::KwQreg) => {
                self.advance();
                self.expect(&TokenKind::Lt, "'<'")?;
                let dim = self.parse_const_dim()?;
                let end = self.expect_gt()?;
                Ok((BaseType::QReg { dim }, start.merge(end)))
            }
            Some(TokenKind::KwTensor) => {
                self.advance();
                self.expect(&TokenKind::Lt, "'<'")?;
                let elem = self.parse_type()?;
                self.expect_gt()?;
                self.expect(&TokenKind::LBracket, "'['")?;
                let dims = self.with_allow_struct_lit(true, Self::parse_expr_list)?;
                let end = self.expect(&TokenKind::RBracket, "']'")?;
                Ok((
                    BaseType::Tensor {
                        elem: Box::new(elem),
                        dims,
                    },
                    start.merge(end),
                ))
            }
            Some(TokenKind::KwMps) => {
                self.advance();
                self.expect(&TokenKind::Lt, "'<'")?;
                let elem = self.parse_type()?;
                self.expect_gt()?;
                self.expect(&TokenKind::LBracket, "'['")?;
                let (length, chi) = self.with_allow_struct_lit(true, |p| {
                    let length = p.parse_expr()?;
                    p.expect(&TokenKind::Semi, "';'")?;
                    let chi = p.parse_expr()?;
                    Ok((length, chi))
                })?;
                let end = self.expect(&TokenKind::RBracket, "']'")?;
                Ok((
                    BaseType::Mps {
                        elem: Box::new(elem),
                        length: Box::new(length),
                        chi: Box::new(chi),
                    },
                    start.merge(end),
                ))
            }
            Some(TokenKind::Amp) => {
                self.advance();
                let is_mut = self.eat(&TokenKind::KwMut).is_some();
                let (inner, end) = self.parse_ref_inner()?;
                Ok((
                    BaseType::Ref {
                        is_mut,
                        inner: Box::new(inner),
                    },
                    start.merge(end),
                ))
            }
            Some(TokenKind::Star) => {
                self.advance();
                let is_mut = self.eat(&TokenKind::KwMut).is_some();
                let inner = self.parse_inner_type()?;
                let end = inner.span;
                Ok((
                    BaseType::Ptr {
                        is_mut,
                        inner: Box::new(inner),
                    },
                    start.merge(end),
                ))
            }
            Some(TokenKind::LParen) => {
                self.advance();
                if let Some(end) = self.eat(&TokenKind::RParen) {
                    return Ok((BaseType::Unit, start.merge(end)));
                }
                let types = self.parse_type_list()?;
                let end = self.expect(&TokenKind::RParen, "')'")?;
                Ok((BaseType::Tuple(types), start.merge(end)))
            }
            Some(TokenKind::KwFn) => {
                self.advance();
                let region = self.parse_opt_region_tag()?.map(|(r, _)| r);
                self.expect(&TokenKind::LParen, "'('")?;
                let params = if self.is_kind(&TokenKind::RParen) {
                    Vec::new()
                } else {
                    self.parse_type_list()?
                };
                let mut end = self.expect(&TokenKind::RParen, "')'")?;
                let ret = if self.eat(&TokenKind::Arrow).is_some() {
                    let r = self.parse_inner_type()?;
                    end = r.span;
                    Some(Box::new(r))
                } else {
                    None
                };
                Ok((
                    BaseType::Fn {
                        region,
                        params,
                        ret,
                    },
                    start.merge(end),
                ))
            }
            Some(TokenKind::Ident(_)) => {
                let path = self.parse_path()?;
                let mut end = path.span;
                let type_args = if self.eat(&TokenKind::Lt).is_some() {
                    let args = self.parse_type_list()?;
                    end = self.expect_gt()?;
                    args
                } else {
                    Vec::new()
                };
                Ok((
                    BaseType::Named { path, type_args },
                    start.merge(end),
                ))
            }
            other => {
                let found = other
                    .map(|k| format!("{k:?}"))
                    .unwrap_or_else(|| "EOF".to_string());
                self.err(
                    "E_PARSE_TYPE",
                    format!("expected type, found {found}"),
                    self.cur_span(),
                );
                Err(())
            }
        }
    }

    fn parse_ref_inner(&mut self) -> Result<(RefInner, Span), ()> {
        if self.eat(&TokenKind::LBracket).is_some() {
            let start = self.prev_span();
            let elem = self.parse_type()?;
            let len = if self.eat(&TokenKind::Semi).is_some() {
                Some(Box::new(self.with_allow_struct_lit(true, Self::parse_expr)?))
            } else {
                None
            };
            let end = self.expect(&TokenKind::RBracket, "']'")?;
            Ok((
                RefInner::Slice {
                    elem: Box::new(elem),
                    len,
                },
                start.merge(end),
            ))
        } else {
            let id = self.alloc_id();
            let start = self.cur_span();
            let mode = self.parse_opt_mode();
            let (base, end) = self.parse_non_bracket_base_type()?;
            let ty = TypeExpr {
                id,
                span: start.merge(end),
                mode,
                base,
                region: None,
            };
            Ok((RefInner::Type(Box::new(ty)), start.merge(end)))
        }
    }

    fn parse_const_dim(&mut self) -> Result<ConstDim, ()> {
        match self.peek().cloned() {
            Some(TokenKind::IntLit { value, suffix, raw }) => {
                let span = self.advance().expect("checked").span;
                Ok(ConstDim::Int {
                    value: value as u64,
                    suffix,
                    raw,
                    span,
                })
            }
            Some(TokenKind::Ident(name)) => {
                let span = self.advance().expect("checked").span;
                Ok(ConstDim::Ident { name, span })
            }
            Some(TokenKind::LParen) => {
                self.advance();
                let expr = self.with_allow_struct_lit(true, Self::parse_expr)?;
                self.expect(&TokenKind::RParen, "')'")?;
                Ok(ConstDim::Expr(Box::new(expr)))
            }
            other => {
                let found = other
                    .map(|k| format!("{k:?}"))
                    .unwrap_or_else(|| "EOF".to_string());
                self.err(
                    "E_PARSE_DIM",
                    format!("expected constant dimension, found {found}"),
                    self.cur_span(),
                );
                Err(())
            }
        }
    }

    fn parse_type_list(&mut self) -> Result<Vec<TypeExpr>, ()> {
        let mut types = vec![self.parse_type()?];
        while self.eat(&TokenKind::Comma).is_some() {
            types.push(self.parse_type()?);
        }
        Ok(types)
    }

    fn parse_cast_type(&mut self) -> Result<CastType, ()> {
        if self.eat(&TokenKind::Star).is_some() {
            let is_mut = self.eat(&TokenKind::KwMut).is_some();
            let inner = self.parse_cast_type()?;
            Ok(CastType::Ptr {
                is_mut,
                inner: Box::new(inner),
            })
        } else if self.eat(&TokenKind::LParen).is_some() {
            let ty = self.parse_type()?;
            self.expect(&TokenKind::RParen, "')'")?;
            Ok(CastType::Paren(Box::new(ty)))
        } else {
            let path = self.parse_path()?;
            Ok(CastType::Path(path))
        }
    }

    fn parse_block(&mut self) -> Result<Block, ()> {
        let id = self.alloc_id();
        let start = self.expect(&TokenKind::LBrace, "'{'")?;
        self.enter_depth(start)?;
        let res = self.with_allow_struct_lit(true, |p| {
            let mut stmts = Vec::new();
            let mut tail = None;

            while !p.is_kind(&TokenKind::RBrace) && !p.at_eof() {
                if p.depth_exceeded {
                    return Err(());
                }
                if p.eat(&TokenKind::Semi).is_some() {
                    continue;
                }
                if p.is_seq_destructure_let() {
                    match p.parse_seq_destructure_let(Vec::new()) {
                        Ok(mut seq_stmts) => stmts.append(&mut seq_stmts),
                        Err(()) => p.sync_block_stmt(),
                    }
                    continue;
                }
                match p.parse_block_item() {
                    Ok(BlockItem::Stmt(s)) => stmts.push(s),
                    Ok(BlockItem::Tail(ts)) => {
                        tail = Some(Box::new(ts));
                        break;
                    }
                    Err(()) => p.sync_block_stmt(),
                }
            }

            if p.depth_exceeded {
                return Err(());
            }
            let end = p.expect(&TokenKind::RBrace, "'}'")?;
            Ok((stmts, tail, end))
        });
        self.leave_depth();
        let (stmts, tail, end) = res?;
        Ok(Block {
            id,
            span: start.merge(end),
            stmts,
            tail,
        })
    }

    fn parse_block_item(&mut self) -> Result<BlockItem, ()> {
        let attrs = self.parse_opt_attrs()?;
        if !attrs.is_empty() {
            return match self.peek() {
                Some(TokenKind::KwPar | TokenKind::KwFor) => {
                    Ok(BlockItem::Stmt(self.parse_loop_or_par_stmt(attrs)?))
                }
                Some(TokenKind::KwLet) => {
                    let ts = self.parse_let_tail(attrs)?;
                    self.finish_tail_stmt(ts)
                }
                _ => {
                    self.err(
                        "E_PARSE_STMT",
                        "expected 'let', 'par', or 'for' after attribute inside block",
                        self.cur_span(),
                    );
                    Err(())
                }
            };
        }

        match self.peek() {
            Some(TokenKind::KwPar) => {
                if self.peek_at(1) == Some(&TokenKind::KwReduce) {
                    let ts = self.parse_tail_stmt()?;
                    self.finish_tail_stmt(ts)
                } else {
                    Ok(BlockItem::Stmt(self.parse_loop_or_par_stmt(Vec::new())?))
                }
            }
            Some(TokenKind::KwFor) => {
                Ok(BlockItem::Stmt(self.parse_loop_or_par_stmt(Vec::new())?))
            }
            Some(TokenKind::KwWhile) => {
                let id = self.alloc_id();
                let start = self.advance().expect("checked").span;
                let cond = self.parse_expr_no_struct()?;
                let body = self.parse_block()?;
                let span = start.merge(body.span);
                Ok(BlockItem::Stmt(Stmt::While {
                    id,
                    span,
                    cond,
                    body,
                }))
            }
            Some(TokenKind::Ident(s))
                if s == "loop" && matches!(self.peek_at(1), Some(TokenKind::LBrace)) =>
            {
                Ok(BlockItem::Stmt(self.parse_loop_stmt()?))
            }
            Some(TokenKind::KwUnsafe) => {
                let id = self.alloc_id();
                let start = self.advance().expect("checked").span;
                let body = self.parse_block()?;
                let span = start.merge(body.span);
                Ok(BlockItem::Stmt(Stmt::Unsafe { id, span, body }))
            }
            _ => {
                let ts = self.parse_tail_stmt()?;
                self.finish_tail_stmt(ts)
            }
        }
    }

    fn finish_tail_stmt(&mut self, ts: TailStmt) -> Result<BlockItem, ()> {
        if self.eat(&TokenKind::Semi).is_some() {
            Ok(BlockItem::Stmt(Stmt::Tail(ts)))
        } else if self.is_kind(&TokenKind::RBrace) {
            Ok(BlockItem::Tail(ts))
        } else if self.is_kind(&TokenKind::OrOr)
            && self.pos > 0
            && self.cur_span().line > self.tokens[self.pos - 1].span.line
        {
            Ok(BlockItem::Stmt(Stmt::Tail(ts)))
        } else {
            self.err(
                "E_PARSE_SEMI",
                "expected ';' or '}' after statement",
                self.cur_span(),
            );
            Err(())
        }
    }

    fn parse_loop_or_par_stmt(&mut self, attrs: Vec<Attr>) -> Result<Stmt, ()> {
        let id = self.alloc_id();
        let start = attrs
            .first()
            .map(|a| a.span)
            .unwrap_or_else(|| self.cur_span());
        if self.eat(&TokenKind::KwPar).is_some() {
            if self.eat(&TokenKind::KwFor).is_some() {
                if self.is_kind(&TokenKind::LParen) {
                    self.err(
                        "E_PARSE_FOR",
                        "indexed `par for (i, x)` is not yet supported; use sequential `for (i, x)` or `par for i in 0..n`",
                        self.cur_span(),
                    );
                    return Err(());
                }
                let var_id = self.alloc_id();
                let (var, var_span) = if let Some(sp) = self.eat(&TokenKind::Underscore) {
                    (format!("__phase_for_wild_{}", var_id.0), sp)
                } else {
                    self.expect_ident()?
                };
                self.expect(&TokenKind::KwIn, "'in'")?;
                let iter = self.parse_expr_no_struct()?;
                let body = self.parse_block()?;
                let span = start.merge(body.span);
                Ok(Stmt::ParFor {
                    id,
                    span,
                    attrs,
                    var_id,
                    var,
                    var_span,
                    iter,
                    body,
                })
            } else {
                let body = self.parse_block()?;
                let span = start.merge(body.span);
                Ok(Stmt::ParBlock {
                    id,
                    span,
                    attrs,
                    body,
                })
            }
        } else {
            self.expect(&TokenKind::KwFor, "'for'")?;
            if self.is_kind(&TokenKind::LParen) {
                let ((idx_var, idx_span), (elem_var, elem_span)) = self.parse_for_enum_binding()?;
                self.expect(&TokenKind::KwIn, "'in'")?;
                let iter = self.parse_expr_no_struct()?;
                let body = self.parse_block()?;
                let span = start.merge(body.span);
                return Ok(self.build_for_enum_stmt(
                    id, start, span, attrs, idx_var, idx_span, elem_var, elem_span, iter, body,
                ));
            }
            let var_id = self.alloc_id();
            let (var, var_span) = if let Some(sp) = self.eat(&TokenKind::Underscore) {
                (format!("__phase_for_wild_{}", var_id.0), sp)
            } else {
                self.expect_ident()?
            };
            self.expect(&TokenKind::KwIn, "'in'")?;
            let iter = self.parse_expr_no_struct()?;
            let body = self.parse_block()?;
            let span = start.merge(body.span);
            Ok(Stmt::For {
                id,
                span,
                attrs,
                var_id,
                var,
                var_span,
                pair_var: None,
                iter,
                body,
            })
        }
    }

    fn parse_for_enum_item(&mut self) -> Result<(String, Span), ()> {
        match self.peek().cloned() {
            Some(TokenKind::Ident(name)) => {
                let tok = self.advance().expect("checked");
                Ok((name, tok.span))
            }
            Some(TokenKind::Underscore) => {
                let tok = self.advance().expect("checked");
                Ok(("_".to_string(), tok.span))
            }
            other => {
                let found = other
                    .map(|k| format!("{k:?}"))
                    .unwrap_or_else(|| "EOF".to_string());
                self.err(
                    "E_PARSE_FOR",
                    format!("expected identifier or `_` for `for` loop binding, found {found}"),
                    self.cur_span(),
                );
                Err(())
            }
        }
    }

    fn parse_for_enum_binding(&mut self) -> Result<((String, Span), (String, Span)), ()> {
        let lparen_span = self.expect(&TokenKind::LParen, "'('")?;
        if self.eat(&TokenKind::RParen).is_some() {
            self.err(
                "E_PARSE_FOR",
                "expected `(index, item)` in `for` loop, found empty tuple `()`",
                lparen_span,
            );
            return Err(());
        }
        let mut items = Vec::new();
        loop {
            items.push(self.parse_for_enum_item()?);
            if self.eat(&TokenKind::Comma).is_none() {
                break;
            }
            if self.is_kind(&TokenKind::RParen) {
                break;
            }
        }
        let rparen_span = self.expect(&TokenKind::RParen, "')'")?;
        let tuple_span = lparen_span.merge(rparen_span);
        if items.len() != 2 {
            let msg = if items.len() == 1 {
                "expected 2 bindings `(index, item)` in `for` loop, found 1; remove parentheses for `for x in xs`".to_string()
            } else {
                format!(
                    "expected 2 bindings `(index, item)` in `for` loop, found {}",
                    items.len()
                )
            };
            self.err("E_PARSE_FOR", msg, tuple_span);
            return Err(());
        }
        let elem = items.pop().expect("len == 2");
        let idx = items.pop().expect("len == 2");
        if idx.0 != "_" && elem.0 != "_" && idx.0 == elem.0 {
            self.err(
                "E_PARSE_FOR",
                format!(
                    "`for ({}, {})` index and item bindings must have distinct names",
                    idx.0, elem.0
                ),
                tuple_span,
            );
            return Err(());
        }
        Ok((idx, elem))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_for_enum_stmt(
        &mut self,
        id: NodeId,
        _start: Span,
        span: Span,
        attrs: Vec<Attr>,
        idx_var: String,
        idx_span: Span,
        elem_var: String,
        elem_span: Span,
        iter: Expr,
        body: Block,
    ) -> Stmt {
        let var_id = self.alloc_id();
        let pair_var = if idx_var == "_" {
            None
        } else {
            Some((self.alloc_id(), idx_var, idx_span))
        };
        Stmt::For {
            id,
            span,
            attrs,
            var_id,
            var: elem_var,
            var_span: elem_span,
            pair_var,
            iter,
            body,
        }
    }

    fn parse_let_tail(&mut self, attrs: Vec<Attr>) -> Result<TailStmt, ()> {
        let id = self.alloc_id();
        let start = attrs
            .first()
            .map(|a| a.span)
            .unwrap_or_else(|| self.cur_span());
        self.expect(&TokenKind::KwLet, "'let'")?;
        let is_mut = self.eat(&TokenKind::KwMut).is_some();
        let pattern = self.parse_pattern()?;
        let ty = if self.eat(&TokenKind::Colon).is_some() {
            Some(self.parse_type()?)
        } else {
            None
        };
        self.expect(&TokenKind::Eq, "'='")?;
        let init = self.parse_expr()?;
        let span = start.merge(init.span);
        Ok(TailStmt::Let {
            id,
            span,
            attrs,
            is_mut,
            pattern,
            ty,
            init,
        })
    }

    fn parse_local_const_tail(&mut self) -> Result<TailStmt, ()> {
        let id = self.alloc_id();
        let start = self.expect(&TokenKind::KwConst, "'const'")?;
        if self.is_kind(&TokenKind::KwMut) {
            self.err(
                "E_PARSE_CONST",
                "local `const` cannot be `mut`",
                self.cur_span(),
            );
            return Err(());
        }
        let (name, name_span) = self.expect_ident()?;
        self.expect(&TokenKind::Colon, "':'")?;
        let ty = self.parse_type()?;
        self.expect(&TokenKind::Eq, "'='")?;
        let init = self.parse_expr()?;
        let span = start.merge(init.span);
        let pat_id = self.alloc_id();
        let marker_id = self.alloc_id();
        Ok(TailStmt::Let {
            id,
            span,
            attrs: vec![Attr {
                id: marker_id,
                span: start,
                name: "__local_const".to_string(),
                args: Vec::new(),
            }],
            is_mut: false,
            pattern: Pattern {
                id: pat_id,
                span: name_span,
                kind: PatternKind::Path(Path {
                    segments: vec![name],
                    span: name_span,
                }),
            },
            ty: Some(ty),
            init,
        })
    }

    fn parse_tail_stmt(&mut self) -> Result<TailStmt, ()> {
        match self.peek() {
            Some(TokenKind::KwLet) => self.parse_let_tail(Vec::new()),
            Some(TokenKind::KwConst) => self.parse_local_const_tail(),
            Some(TokenKind::KwReturn) => {
                let id = self.alloc_id();
                let start = self.advance().expect("checked").span;
                let value = if self.starts_expr() {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                let end = value.as_ref().map(|e| e.span).unwrap_or(start);
                Ok(TailStmt::Return {
                    id,
                    span: start.merge(end),
                    value,
                })
            }
            Some(TokenKind::KwBreak) => {
                let id = self.alloc_id();
                let start = self.advance().expect("checked").span;
                let value = if self.starts_expr() {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                let end = value.as_ref().map(|e| e.span).unwrap_or(start);
                Ok(TailStmt::Break {
                    id,
                    span: start.merge(end),
                    value,
                })
            }
            Some(TokenKind::KwContinue) => {
                let id = self.alloc_id();
                let span = self.advance().expect("checked").span;
                Ok(TailStmt::Continue { id, span })
            }
            Some(TokenKind::KwInvariant) => {
                let id = self.alloc_id();
                let start = self.advance().expect("checked").span;
                let cond = self.parse_expr()?;
                let span = start.merge(cond.span);
                Ok(TailStmt::Invariant { id, span, cond })
            }
            Some(TokenKind::KwAssert) => {
                let id = self.alloc_id();
                let start = self.advance().expect("checked").span;
                let cond = self.parse_expr()?;
                let span = start.merge(cond.span);
                Ok(TailStmt::Assert { id, span, cond })
            }
            _ => {
                let lhs = self.parse_expr()?;
                if let Some(op) = self.peek_assign_op() {
                    if !is_unary_expr(&lhs, &self.paren_wrapped_exprs) {
                        self.err(
                            "E_PARSE_ASSIGN",
                            "invalid assignment left-hand side",
                            lhs.span,
                        );
                        return Err(());
                    }
                    self.advance();
                    let rhs = self.parse_expr()?;
                    let id = self.alloc_id();
                    let span = lhs.span.merge(rhs.span);
                    Ok(TailStmt::Assign { id, span, lhs, op, rhs })
                } else if let Some(method) = self.peek_wrapping_assign_method() {
                    if !is_unary_expr(&lhs, &self.paren_wrapped_exprs) {
                        self.err(
                            "E_PARSE_ASSIGN",
                            "invalid assignment left-hand side",
                            lhs.span,
                        );
                        return Err(());
                    }
                    self.advance();
                    self.advance();
                    let rhs = self.parse_expr()?;
                    self.build_wrapping_assign(lhs, method, rhs)
                } else if let Some(binop) = self.peek_desugared_assign_binop() {
                    if !is_unary_expr(&lhs, &self.paren_wrapped_exprs) {
                        self.err(
                            "E_PARSE_ASSIGN",
                            "invalid assignment left-hand side",
                            lhs.span,
                        );
                        return Err(());
                    }
                    self.advance();
                    let rhs = self.parse_expr()?;
                    self.build_desugared_assign(lhs, binop, rhs)
                } else {
                    Ok(TailStmt::Expr(lhs))
                }
            }
        }
    }

    fn peek_assign_op(&self) -> Option<AssignOp> {
        match self.peek() {
            Some(TokenKind::Eq) => Some(AssignOp::Assign),
            Some(TokenKind::PlusEq) => Some(AssignOp::AddAssign),
            Some(TokenKind::MinusEq) => Some(AssignOp::SubAssign),
            Some(TokenKind::StarEq) => Some(AssignOp::MulAssign),
            Some(TokenKind::SlashEq) => Some(AssignOp::DivAssign),
            _ => None,
        }
    }

    fn peek_wrapping_assign_method(&self) -> Option<&'static str> {
        match (self.peek(), self.peek_at(1)) {
            (Some(TokenKind::Plus), Some(TokenKind::PercentEq)) => Some("wrapping_add"),
            (Some(TokenKind::Minus), Some(TokenKind::PercentEq)) => Some("wrapping_sub"),
            (Some(TokenKind::Star), Some(TokenKind::PercentEq)) => Some("wrapping_mul"),
            _ => None,
        }
    }

    fn build_wrapping_call(&mut self, lhs: Expr, method: &'static str, rhs: Expr) -> Expr {
        let span = lhs.span.merge(rhs.span);
        let rhs_span = rhs.span;
        let callee = Expr {
            id: self.alloc_id(),
            span,
            kind: ExprKind::FieldAccess {
                target: Box::new(lhs),
                field: method.to_string(),
            },
        };
        let arg = Arg {
            id: self.alloc_id(),
            span: rhs_span,
            name: None,
            value: rhs,
        };
        Expr {
            id: self.alloc_id(),
            span,
            kind: ExprKind::Call {
                callee: Box::new(callee),
                args: vec![arg],
                in_region: None,
            },
        }
    }

    fn build_wrapping_assign(
        &mut self,
        lhs: Expr,
        method: &'static str,
        rhs: Expr,
    ) -> Result<TailStmt, ()> {
        let Some(lhs_copy) = self.clone_pure_place_fresh_ids(&lhs) else {
            self.err(
                "E_PARSE_ASSIGN",
                "wrapping compound assignment requires a side-effect-free target place",
                lhs.span,
            );
            return Err(());
        };
        let span = lhs.span.merge(rhs.span);
        let rhs_combined = self.build_wrapping_call(lhs_copy, method, rhs);
        Ok(TailStmt::Assign {
            id: self.alloc_id(),
            span,
            lhs,
            op: AssignOp::Assign,
            rhs: rhs_combined,
        })
    }

    fn peek_desugared_assign_binop(&self) -> Option<BinOp> {
        match self.peek() {
            Some(TokenKind::AmpEq) => Some(BinOp::BitAnd),
            Some(TokenKind::LShiftEq) => Some(BinOp::Shl),
            Some(TokenKind::PipeEq) => Some(BinOp::BitOr),
            Some(TokenKind::CaretEq) => Some(BinOp::BitXor),
            Some(TokenKind::RShiftEq) => Some(BinOp::Shr),
            Some(TokenKind::PercentEq) => Some(BinOp::Rem),
            _ => None,
        }
    }

    fn clone_pure_place_fresh_ids(&mut self, expr: &Expr) -> Option<Expr> {
        let id = self.alloc_id();
        let span = expr.span;
        let kind = match &expr.kind {
            ExprKind::Literal(lit) => ExprKind::Literal(lit.clone()),
            ExprKind::Path(p) => ExprKind::Path(p.clone()),
            ExprKind::FieldAccess { target, field } => ExprKind::FieldAccess {
                target: Box::new(self.clone_pure_place_fresh_ids(target)?),
                field: field.clone(),
            },
            ExprKind::Index { target, indices } => {
                let target = Box::new(self.clone_pure_place_fresh_ids(target)?);
                let mut new_indices = Vec::with_capacity(indices.len());
                for idx in indices {
                    new_indices.push(self.clone_pure_place_fresh_ids(idx)?);
                }
                ExprKind::Index {
                    target,
                    indices: new_indices,
                }
            }
            ExprKind::Unary {
                op: UnaryOp::Deref,
                expr: inner,
            } => ExprKind::Unary {
                op: UnaryOp::Deref,
                expr: Box::new(self.clone_pure_place_fresh_ids(inner)?),
            },
            ExprKind::Binary { op, lhs, rhs } => ExprKind::Binary {
                op: *op,
                lhs: Box::new(self.clone_pure_place_fresh_ids(lhs)?),
                rhs: Box::new(self.clone_pure_place_fresh_ids(rhs)?),
            },
            _ => return None,
        };
        Some(Expr { id, span, kind })
    }

    fn build_desugared_assign(
        &mut self,
        lhs: Expr,
        binop: BinOp,
        rhs: Expr,
    ) -> Result<TailStmt, ()> {
        let Some(lhs_copy) = self.clone_pure_place_fresh_ids(&lhs) else {
            self.err(
                "E_PARSE_ASSIGN",
                "compound bitwise/shift assignment requires a side-effect-free target place",
                lhs.span,
            );
            return Err(());
        };
        let span = lhs.span.merge(rhs.span);
        let rhs_combined = Expr {
            id: self.alloc_id(),
            span,
            kind: ExprKind::Binary {
                op: binop,
                lhs: Box::new(lhs_copy),
                rhs: Box::new(rhs),
            },
        };
        Ok(TailStmt::Assign {
            id: self.alloc_id(),
            span,
            lhs,
            op: AssignOp::Assign,
            rhs: rhs_combined,
        })
    }

    fn starts_expr(&self) -> bool {
        matches!(
            self.peek(),
            Some(
                TokenKind::IntLit { .. }
                    | TokenKind::FloatLit { .. }
                    | TokenKind::StrLit(_)
                    | TokenKind::CharLit(_)
                    | TokenKind::KwTrue
                    | TokenKind::KwFalse
                    | TokenKind::Ident(_)
                    | TokenKind::LParen
                    | TokenKind::LBracket
                    | TokenKind::LBrace
                    | TokenKind::KwRegion
                    | TokenKind::KwAlloc
                    | TokenKind::KwQreg
                    | TokenKind::KwTensor
                    | TokenKind::KwMps
                    | TokenKind::KwContract
                    | TokenKind::Bang
                    | TokenKind::Minus
                    | TokenKind::Star
                    | TokenKind::Amp
                    | TokenKind::KwIf
                    | TokenKind::KwMatch
                    | TokenKind::KwUnsafe
                    | TokenKind::KwPar
                    | TokenKind::OrOr
            )
        ) || self.is_single_pipe()
    }

    fn parse_pattern(&mut self) -> Result<Pattern, ()> {
        let start = self.cur_span();
        self.enter_depth(start)?;
        let res = self.parse_pattern_inner();
        self.leave_depth();
        res
    }

    fn parse_pattern_inner(&mut self) -> Result<Pattern, ()> {
        let id = self.alloc_id();
        let start = self.cur_span();
        match self.peek().cloned() {
            Some(TokenKind::Underscore) => {
                let span = self.advance().expect("checked").span;
                Ok(Pattern {
                    id,
                    span,
                    kind: PatternKind::Wildcard,
                })
            }
            Some(TokenKind::Minus) => {
                let minus_span = self.advance().expect("checked").span;
                match self.peek().cloned() {
                    Some(TokenKind::IntLit { value, suffix, raw }) => {
                        let lit_span = self.advance().expect("checked").span;
                        Ok(Pattern {
                            id,
                            span: minus_span.merge(lit_span),
                            kind: PatternKind::Int {
                                value,
                                suffix,
                                raw: format!("-{raw}"),
                            },
                        })
                    }
                    other => {
                        let found = other
                            .map(|k| format!("{k:?}"))
                            .unwrap_or_else(|| "EOF".to_string());
                        self.err(
                            "E_PARSE_PATTERN",
                            format!("expected integer literal after `-` in pattern, found {found}"),
                            self.cur_span(),
                        );
                        Err(())
                    }
                }
            }
            Some(TokenKind::IntLit { value, suffix, raw }) => {
                let span = self.advance().expect("checked").span;
                Ok(Pattern {
                    id,
                    span,
                    kind: PatternKind::Int { value, suffix, raw },
                })
            }
            Some(TokenKind::CharLit(c)) => {
                let span = self.advance().expect("checked").span;
                Ok(Pattern {
                    id,
                    span,
                    kind: PatternKind::Char(c),
                })
            }
            Some(TokenKind::StrLit(s)) => {
                let span = self.advance().expect("checked").span;
                Ok(Pattern {
                    id,
                    span,
                    kind: PatternKind::Str(s),
                })
            }
            Some(TokenKind::KwTrue) => {
                let span = self.advance().expect("checked").span;
                Ok(Pattern {
                    id,
                    span,
                    kind: PatternKind::Bool(true),
                })
            }
            Some(TokenKind::KwFalse) => {
                let span = self.advance().expect("checked").span;
                Ok(Pattern {
                    id,
                    span,
                    kind: PatternKind::Bool(false),
                })
            }
            Some(TokenKind::LParen) => {
                self.advance();
                let pats = self.parse_pattern_list()?;
                let end = self.expect(&TokenKind::RParen, "')'")?;
                Ok(Pattern {
                    id,
                    span: start.merge(end),
                    kind: PatternKind::Tuple(pats),
                })
            }
            Some(TokenKind::Ident(_)) => {
                let path = self.parse_path()?;
                if self.eat(&TokenKind::LParen).is_some() {
                    let pats = self.parse_pattern_list()?;
                    let end = self.expect(&TokenKind::RParen, "')'")?;
                    Ok(Pattern {
                        id,
                        span: start.merge(end),
                        kind: PatternKind::VariantTuple {
                            path,
                            patterns: pats,
                        },
                    })
                } else {
                    let span = path.span;
                    Ok(Pattern {
                        id,
                        span,
                        kind: PatternKind::Path(path),
                    })
                }
            }
            other => {
                let found = other
                    .map(|k| format!("{k:?}"))
                    .unwrap_or_else(|| "EOF".to_string());
                self.err(
                    "E_PARSE_PATTERN",
                    format!("expected pattern, found {found}"),
                    self.cur_span(),
                );
                Err(())
            }
        }
    }

    fn parse_pattern_list(&mut self) -> Result<Vec<Pattern>, ()> {
        let mut pats = vec![self.parse_pattern()?];
        while self.eat(&TokenKind::Comma).is_some() {
            pats.push(self.parse_pattern()?);
        }
        Ok(pats)
    }

    fn parse_expr(&mut self) -> Result<Expr, ()> {
        let expr = match self.peek() {
            Some(TokenKind::KwMatch) => self.parse_match_expr()?,
            Some(TokenKind::KwPar) if self.peek_at(1) == Some(&TokenKind::KwReduce) => {
                self.parse_par_reduce_expr()?
            }
            Some(TokenKind::OrOr) => return self.parse_closure_expr(),
            Some(TokenKind::Pipe) if self.is_single_pipe() => return self.parse_closure_expr(),
            _ => return self.parse_bin_expr(),
        };
        if self.is_pipe_op() {
            self.parse_pipe_tail(expr)
        } else {
            Ok(expr)
        }
    }

    fn parse_seq_pat(&mut self) -> Result<SeqPat, ()> {
        let lbr = self.expect(&TokenKind::LBracket, "'['")?;
        let mut elems = Vec::new();
        let mut rest: Option<(Option<String>, Span)> = None;
        while !self.is_kind(&TokenKind::RBracket) && !self.at_eof() {
            if let Some(dd_sp) = self.eat(&TokenKind::DotDot) {
                let (rname, rspan) = if matches!(self.peek(), Some(TokenKind::Ident(_))) {
                    let (n, sp) = self.expect_ident()?;
                    (Some(n), dd_sp.merge(sp))
                } else {
                    (None, dd_sp)
                };
                rest = Some((rname, rspan));
                let _ = self.eat(&TokenKind::Comma);
                break;
            }
            if self.eat(&TokenKind::Underscore).is_some() {
                elems.push(SeqPatElem::Wildcard);
            } else if self.is_kind(&TokenKind::LParen) {
                let lp = self.expect(&TokenKind::LParen, "'('")?;
                let parse_slot = |p: &mut Self| -> Result<(bool, Option<String>, Span), ()> {
                    let is_mut = p.eat(&TokenKind::KwMut).is_some();
                    if let Some(sp) = p.eat(&TokenKind::Underscore) {
                        Ok((is_mut, None, sp))
                    } else {
                        let (n, sp) = p.expect_ident()?;
                        Ok((is_mut, Some(n), sp))
                    }
                };
                let a = parse_slot(self)?;
                self.expect(&TokenKind::Comma, "','")?;
                let b = parse_slot(self)?;
                let _ = self.eat(&TokenKind::Comma);
                let rp = self.expect(&TokenKind::RParen, "')'")?;
                elems.push(SeqPatElem::Tuple2 {
                    a,
                    b,
                    span: lp.merge(rp),
                });
            } else if self.is_kind(&TokenKind::KwMut) {
                let msp = self.advance().expect("checked").span;
                let (name, nsp) = self.expect_ident()?;
                elems.push(SeqPatElem::Bind {
                    is_mut: true,
                    name,
                    span: msp.merge(nsp),
                });
            } else if matches!(self.peek(), Some(TokenKind::Ident(_))) {
                let (name, nsp) = self.expect_ident()?;
                elems.push(SeqPatElem::Bind {
                    is_mut: false,
                    name,
                    span: nsp,
                });
            } else {
                let mut lits = Vec::new();
                loop {
                    let lit_pat = self.parse_pattern()?;
                    let lit = match lit_pat.kind {
                        PatternKind::Str(s) => Literal::Str(s),
                        PatternKind::Int { value, suffix, raw } => Literal::Int { value, suffix, raw },
                        PatternKind::Char(c) => Literal::Char(c),
                        PatternKind::Bool(b) => Literal::Bool(b),
                        _ => {
                            self.err(
                                "E_PARSE_PAT",
                                "sequence pattern element must be a binding, `_`, tuple `(a, b)`, or literal",
                                lit_pat.span,
                            );
                            return Err(());
                        }
                    };
                    lits.push((lit, lit_pat.span));
                    if self.eat_single_pipe().is_none() {
                        break;
                    }
                }
                elems.push(SeqPatElem::OrLits(lits));
            }
            if self.eat(&TokenKind::Comma).is_none() {
                break;
            }
        }
        let rbr = self.expect(&TokenKind::RBracket, "']'")?;
        Ok(SeqPat {
            elems,
            rest,
            span: lbr.merge(rbr),
        })
    }

    fn build_seq_pat_cond_and_bindings(
        &mut self,
        var_name: &str,
        pat: &SeqPat,
    ) -> (Expr, Vec<Stmt>) {
        let sp = pat.span;
        let mk_var = |p: &mut Self, s: Span| Expr {
            id: p.alloc_id(),
            span: s,
            kind: ExprKind::Path(Path {
                segments: vec![var_name.to_string()],
                span: s,
            }),
        };
        let mk_idx = |p: &mut Self, i: usize, s: Span| Expr {
            id: p.alloc_id(),
            span: s,
            kind: ExprKind::Index {
                target: Box::new(mk_var(p, s)),
                indices: vec![Expr {
                    id: p.alloc_id(),
                    span: s,
                    kind: ExprKind::Literal(Literal::Int {
                        value: i as u128,
                        suffix: Some("usize".to_string()),
                        raw: format!("{i}usize"),
                    }),
                }],
            },
        };
        let len_call = Expr {
            id: self.alloc_id(),
            span: sp,
            kind: ExprKind::Call {
                callee: Box::new(Expr {
                    id: self.alloc_id(),
                    span: sp,
                    kind: ExprKind::FieldAccess {
                        target: Box::new(mk_var(self, sp)),
                        field: "len".to_string(),
                    },
                }),
                args: Vec::new(),
                in_region: None,
            },
        };
        let k = pat.elems.len();
        let k_lit = Expr {
            id: self.alloc_id(),
            span: sp,
            kind: ExprKind::Literal(Literal::Int {
                value: k as u128,
                suffix: Some("usize".to_string()),
                raw: format!("{k}usize"),
            }),
        };
        let len_op = if pat.rest.is_some() {
            BinOp::Ge
        } else {
            BinOp::Eq
        };
        let mut cond = Expr {
            id: self.alloc_id(),
            span: sp,
            kind: ExprKind::Binary {
                op: len_op,
                lhs: Box::new(len_call),
                rhs: Box::new(k_lit),
            },
        };
        let mut stmts = Vec::new();
        for (i, elem) in pat.elems.iter().enumerate() {
            match elem {
                SeqPatElem::Wildcard => {}
                SeqPatElem::Bind { is_mut, name, span: esp } => {
                    let init = mk_idx(self, i, *esp);
                    stmts.push(Stmt::Tail(TailStmt::Let {
                        id: self.alloc_id(),
                        span: *esp,
                        attrs: Vec::new(),
                        is_mut: *is_mut,
                        pattern: Pattern {
                            id: self.alloc_id(),
                            span: *esp,
                            kind: PatternKind::Path(Path {
                                segments: vec![name.clone()],
                                span: *esp,
                            }),
                        },
                        ty: None,
                        init,
                    }));
                }
                SeqPatElem::Tuple2 { a, b, span: tsp } => {
                    let tmp_a = format!("__phase_seqt_{}_a_{}", self.next_id, i);
                    let tmp_b = format!("__phase_seqt_{}_b_{}", self.next_id, i);
                    let init = mk_idx(self, i, *tsp);
                    let tup_pat = Pattern {
                        id: self.alloc_id(),
                        span: *tsp,
                        kind: PatternKind::Tuple(vec![
                            Pattern {
                                id: self.alloc_id(),
                                span: a.2,
                                kind: PatternKind::Path(Path {
                                    segments: vec![tmp_a.clone()],
                                    span: a.2,
                                }),
                            },
                            Pattern {
                                id: self.alloc_id(),
                                span: b.2,
                                kind: PatternKind::Path(Path {
                                    segments: vec![tmp_b.clone()],
                                    span: b.2,
                                }),
                            },
                        ]),
                    };
                    stmts.push(Stmt::Tail(TailStmt::Let {
                        id: self.alloc_id(),
                        span: *tsp,
                        attrs: Vec::new(),
                        is_mut: false,
                        pattern: tup_pat,
                        ty: None,
                        init,
                    }));
                    for ((is_mut, name_opt, esp), tmp_name) in [(a, tmp_a), (b, tmp_b)] {
                        if let Some(name) = name_opt {
                            let rhs = Expr {
                                id: self.alloc_id(),
                                span: *esp,
                                kind: ExprKind::Path(Path {
                                    segments: vec![tmp_name],
                                    span: *esp,
                                }),
                            };
                            stmts.push(Stmt::Tail(TailStmt::Let {
                                id: self.alloc_id(),
                                span: *esp,
                                attrs: Vec::new(),
                                is_mut: *is_mut,
                                pattern: Pattern {
                                    id: self.alloc_id(),
                                    span: *esp,
                                    kind: PatternKind::Path(Path {
                                        segments: vec![name.clone()],
                                        span: *esp,
                                    }),
                                },
                                ty: None,
                                init: rhs,
                            }));
                        }
                    }
                }
                SeqPatElem::OrLits(lits) => {
                    let mut disj: Option<Expr> = None;
                    for (lit, lsp) in lits {
                        let lhs = mk_idx(self, i, *lsp);
                        let rhs = Expr {
                            id: self.alloc_id(),
                            span: *lsp,
                            kind: ExprKind::Literal(lit.clone()),
                        };
                        let eq = Expr {
                            id: self.alloc_id(),
                            span: *lsp,
                            kind: ExprKind::Binary {
                                op: BinOp::Eq,
                                lhs: Box::new(lhs),
                                rhs: Box::new(rhs),
                            },
                        };
                        disj = Some(match disj {
                            None => eq,
                            Some(prev) => Expr {
                                id: self.alloc_id(),
                                span: prev.span.merge(eq.span),
                                kind: ExprKind::Binary {
                                    op: BinOp::OrOr,
                                    lhs: Box::new(prev),
                                    rhs: Box::new(eq),
                                },
                            },
                        });
                    }
                    if let Some(d) = disj {
                        cond = Expr {
                            id: self.alloc_id(),
                            span: cond.span.merge(d.span),
                            kind: ExprKind::Binary {
                                op: BinOp::AndAnd,
                                lhs: Box::new(cond),
                                rhs: Box::new(d),
                            },
                        };
                    }
                }
            }
        }
        if let Some((Some(rname), rspan)) = &pat.rest {
            let from_call = Expr {
                id: self.alloc_id(),
                span: *rspan,
                kind: ExprKind::Call {
                    callee: Box::new(Expr {
                        id: self.alloc_id(),
                        span: *rspan,
                        kind: ExprKind::FieldAccess {
                            target: Box::new(mk_var(self, *rspan)),
                            field: "from".to_string(),
                        },
                    }),
                    args: vec![Arg {
                        id: self.alloc_id(),
                        span: *rspan,
                        name: None,
                        value: Expr {
                            id: self.alloc_id(),
                            span: *rspan,
                            kind: ExprKind::Literal(Literal::Int {
                                value: k as u128,
                                suffix: Some("usize".to_string()),
                                raw: format!("{k}usize"),
                            }),
                        },
                    }],
                    in_region: None,
                },
            };
            stmts.push(Stmt::Tail(TailStmt::Let {
                id: self.alloc_id(),
                span: *rspan,
                attrs: Vec::new(),
                is_mut: false,
                pattern: Pattern {
                    id: self.alloc_id(),
                    span: *rspan,
                    kind: PatternKind::Path(Path {
                        segments: vec![rname.clone()],
                        span: *rspan,
                    }),
                },
                ty: None,
                init: from_call,
            }));
        }
        (cond, stmts)
    }

    fn parse_if_expr(&mut self) -> Result<Expr, ()> {
        let start = self.cur_span();
        self.enter_depth(start)?;
        let res = self.parse_if_expr_inner();
        self.leave_depth();
        res
    }

    fn parse_if_expr_inner(&mut self) -> Result<Expr, ()> {
        if self.peek() == Some(&TokenKind::KwIf)
            && self.peek_at(1) == Some(&TokenKind::KwLet)
            && self.peek_at(2) == Some(&TokenKind::LBracket)
        {
            let id = self.alloc_id();
            let start = self.expect(&TokenKind::KwIf, "'if'")?;
            self.expect(&TokenKind::KwLet, "'let'")?;
            let seq_pat = self.parse_seq_pat()?;
            self.expect(&TokenKind::Eq, "'='")?;
            let scrutinee = self.parse_expr_no_struct()?;
            let mut then_blk = self.parse_block()?;
            let else_branch = if self.eat(&TokenKind::KwElse).is_some() {
                if self.is_kind(&TokenKind::KwIf) {
                    Some(ElseBranch::If(Box::new(self.parse_if_expr()?)))
                } else {
                    Some(ElseBranch::Block(self.parse_block()?))
                }
            } else {
                None
            };
            let end = match &else_branch {
                Some(ElseBranch::If(e)) => e.span,
                Some(ElseBranch::Block(b)) => b.span,
                None => then_blk.span,
            };
            let span = start.merge(end);
            let var_name = format!("__phase_iflet_{}", id.0);
            let (cond, mut bind_stmts) = self.build_seq_pat_cond_and_bindings(&var_name, &seq_pat);
            bind_stmts.append(&mut then_blk.stmts);
            then_blk.stmts = bind_stmts;
            let let_stmt = Stmt::Tail(TailStmt::Let {
                id: self.alloc_id(),
                span: scrutinee.span,
                attrs: Vec::new(),
                is_mut: false,
                pattern: Pattern {
                    id: self.alloc_id(),
                    span: scrutinee.span,
                    kind: PatternKind::Path(Path {
                        segments: vec![var_name],
                        span: scrutinee.span,
                    }),
                },
                ty: None,
                init: scrutinee,
            });
            let if_expr = Expr {
                id: self.alloc_id(),
                span,
                kind: ExprKind::If {
                    cond: Box::new(cond),
                    then_block: then_blk,
                    else_branch,
                },
            };
            return Ok(Expr {
                id,
                span,
                kind: ExprKind::Block(Block {
                    id: self.alloc_id(),
                    span,
                    stmts: vec![let_stmt],
                    tail: Some(Box::new(TailStmt::Expr(if_expr))),
                }),
            });
        }
        if self.peek() == Some(&TokenKind::KwIf) && self.peek_at(1) == Some(&TokenKind::KwLet) {
            let id = self.alloc_id();
            let start = self.expect(&TokenKind::KwIf, "'if'")?;
            self.expect(&TokenKind::KwLet, "'let'")?;
            let pat = self.parse_pattern()?;
            self.expect(&TokenKind::Eq, "'='")?;
            let scrutinee = self.parse_expr_no_struct()?;
            let then_blk = self.parse_block()?;
            let then_span = then_blk.span;
            let then_expr = Expr {
                id: then_blk.id,
                span: then_span,
                kind: ExprKind::Block(then_blk),
            };
            let (else_expr, end) = if self.eat(&TokenKind::KwElse).is_some() {
                let eb = if self.is_kind(&TokenKind::KwIf) {
                    self.parse_if_expr()?
                } else {
                    let b = self.parse_block()?;
                    let sp = b.span;
                    Expr {
                        id: b.id,
                        span: sp,
                        kind: ExprKind::Block(b),
                    }
                };
                let sp = eb.span;
                (eb, sp)
            } else {
                (
                    Expr {
                        id: self.alloc_id(),
                        span: then_span,
                        kind: ExprKind::Unit,
                    },
                    then_span,
                )
            };
            let span = start.merge(end);
            let wild = Pattern {
                id: self.alloc_id(),
                span: else_expr.span,
                kind: PatternKind::Wildcard,
            };
            let arms = vec![
                MatchArm {
                    id: self.alloc_id(),
                    span: pat.span.merge(then_span),
                    pattern: pat,
                    body: then_expr,
                },
                MatchArm {
                    id: self.alloc_id(),
                    span: else_expr.span,
                    pattern: wild,
                    body: else_expr,
                },
            ];
            return Ok(Expr {
                id,
                span,
                kind: ExprKind::Match {
                    scrutinee: Box::new(scrutinee),
                    arms,
                },
            });
        }
        let mut chain: Vec<(NodeId, Span, Expr, Block)> = Vec::new();
        let mut final_else: Option<ElseBranch> = None;
        loop {
            let id = self.alloc_id();
            let start = self.expect(&TokenKind::KwIf, "'if'")?;
            let cond = self.parse_expr_no_struct()?;
            let then_block = self.parse_block()?;
            chain.push((id, start, cond, then_block));
            if self.eat(&TokenKind::KwElse).is_some() {
                if self.is_kind(&TokenKind::KwIf) {
                    if self.peek_at(1) == Some(&TokenKind::KwLet) {
                        let nested = self.parse_if_expr()?;
                        let sp = nested.span;
                        final_else = Some(ElseBranch::Block(Block {
                            id: self.alloc_id(),
                            span: sp,
                            stmts: Vec::new(),
                            tail: Some(Box::new(TailStmt::Expr(nested))),
                        }));
                        break;
                    }
                    continue;
                } else {
                    let blk = self.parse_block()?;
                    final_else = Some(ElseBranch::Block(blk));
                    break;
                }
            } else {
                break;
            }
        }
        let mut acc: Option<Expr> = None;
        while let Some((id, start, cond, then_block)) = chain.pop() {
            let else_branch = if let Some(nested) = acc {
                Some(ElseBranch::If(Box::new(nested)))
            } else {
                final_else.take()
            };
            let end = match &else_branch {
                Some(ElseBranch::If(e)) => e.span,
                Some(ElseBranch::Block(b)) => b.span,
                None => then_block.span,
            };
            acc = Some(Expr {
                id,
                span: start.merge(end),
                kind: ExprKind::If {
                    cond: Box::new(cond),
                    then_block,
                    else_branch,
                },
            });
        }
        Ok(acc.expect("if chain non-empty"))
    }

    fn parse_match_expr(&mut self) -> Result<Expr, ()> {
        let start = self.cur_span();
        self.enter_depth(start)?;
        let res = self.parse_match_expr_inner();
        self.leave_depth();
        res
    }

    fn parse_match_expr_inner(&mut self) -> Result<Expr, ()> {
        enum ArmPat {
            Pat(Pattern),
            Range {
                lo: Literal,
                hi: Literal,
                inclusive: bool,
                span: Span,
            },
            Seq(SeqPat),
        }
        let id = self.alloc_id();
        let start = self.expect(&TokenKind::KwMatch, "'match'")?;
        let scrutinee = self.parse_expr_no_struct()?;
        self.expect(&TokenKind::LBrace, "'{'")?;
        let (raw_arms, has_range_or_seq, end) = self.with_allow_struct_lit(true, |p| {
            let mut raw_arms: Vec<(Vec<ArmPat>, Expr)> = Vec::new();
            let mut has_range_or_seq = false;
            while !p.is_kind(&TokenKind::RBrace) && !p.at_eof() {
                let _ = p.eat_single_pipe();
                let mut pats = Vec::new();
                loop {
                    if p.is_kind(&TokenKind::LBracket) {
                        let sp = p.parse_seq_pat()?;
                        has_range_or_seq = true;
                        pats.push(ArmPat::Seq(sp));
                        if p.eat_single_pipe().is_none() {
                            break;
                        }
                        continue;
                    }
                    let pat = p.parse_pattern()?;
                    if matches!(p.peek(), Some(TokenKind::DotDotEq | TokenKind::DotDot)) {
                        let inclusive = p.eat(&TokenKind::DotDotEq).is_some();
                        if !inclusive {
                            p.expect(&TokenKind::DotDot, "'..'")?;
                        }
                        let hi_pat = p.parse_pattern()?;
                        let pat_to_lit = |pk: PatternKind| -> Option<Literal> {
                            match pk {
                                PatternKind::Int { value, suffix, raw } => {
                                    Some(Literal::Int { value, suffix, raw })
                                }
                                PatternKind::Char(c) => Some(Literal::Char(c)),
                                PatternKind::Bool(b) => Some(Literal::Bool(b)),
                                _ => None,
                            }
                        };
                        if let (Some(lo), Some(hi)) = (pat_to_lit(pat.kind), pat_to_lit(hi_pat.kind)) {
                            has_range_or_seq = true;
                            pats.push(ArmPat::Range {
                                lo,
                                hi,
                                inclusive,
                                span: pat.span.merge(hi_pat.span),
                            });
                        } else {
                            p.err(
                                "E_PARSE_PAT",
                                "range pattern bounds must be literals",
                                pat.span.merge(hi_pat.span),
                            );
                            return Err(());
                        }
                    } else {
                        pats.push(ArmPat::Pat(pat));
                    }
                    if p.eat_single_pipe().is_none() {
                        break;
                    }
                }
                p.expect(&TokenKind::FatArrow, "'=>'")?;
                let mut body = p.parse_expr()?;
                if let Some(op) = p.peek_assign_op() {
                    p.advance();
                    let rhs = p.parse_expr()?;
                    let asgn_span = body.span.merge(rhs.span);
                    let asgn = Stmt::Tail(TailStmt::Assign {
                        id: p.alloc_id(),
                        span: asgn_span,
                        lhs: body,
                        op,
                        rhs,
                    });
                    body = Expr {
                        id: p.alloc_id(),
                        span: asgn_span,
                        kind: ExprKind::Block(Block {
                            id: p.alloc_id(),
                            span: asgn_span,
                            stmts: vec![asgn],
                            tail: None,
                        }),
                    };
                } else if let Some(binop) = p.peek_desugared_assign_binop() {
                    p.advance();
                    let rhs = p.parse_expr()?;
                    let asgn_span = body.span.merge(rhs.span);
                    let asgn = Stmt::Tail(p.build_desugared_assign(body, binop, rhs)?);
                    body = Expr {
                        id: p.alloc_id(),
                        span: asgn_span,
                        kind: ExprKind::Block(Block {
                            id: p.alloc_id(),
                            span: asgn_span,
                            stmts: vec![asgn],
                            tail: None,
                        }),
                    };
                }
                raw_arms.push((pats, body));
                if !p.eat_sep() {
                    break;
                }
            }
            let end = p.expect(&TokenKind::RBrace, "'}'")?;
            Ok((raw_arms, has_range_or_seq, end))
        })?;
        let span = start.merge(end);
        if !has_range_or_seq {
            let mut arms = Vec::new();
            for (pats, body) in raw_arms {
                for ap in pats {
                    if let ArmPat::Pat(pattern) = ap {
                        let arm_id = self.alloc_id();
                        let arm_span = pattern.span.merge(body.span);
                        arms.push(MatchArm {
                            id: arm_id,
                            span: arm_span,
                            pattern,
                            body: body.clone(),
                        });
                    }
                }
            }
            return Ok(Expr {
                id,
                span,
                kind: ExprKind::Match {
                    scrutinee: Box::new(scrutinee),
                    arms,
                },
            });
        }
        let var_name = format!("__match_s_{}", id.0);
        let make_var = |p: &mut Parser, sp: Span| Expr {
            id: p.alloc_id(),
            span: sp,
            kind: ExprKind::Path(Path {
                segments: vec![var_name.clone()],
                span: sp,
            }),
        };
        let make_lit = |p: &mut Parser, lit: Literal, sp: Span| Expr {
            id: p.alloc_id(),
            span: sp,
            kind: ExprKind::Literal(lit),
        };
        let mut chain: Option<Expr> = None;
        for (pats, body) in raw_arms.into_iter().rev() {
            let is_wild = pats
                .iter()
                .any(|ap| matches!(ap, ArmPat::Pat(Pattern { kind: PatternKind::Wildcard, .. })));
            if is_wild {
                chain = Some(body);
                continue;
            }
            if pats.len() == 1 {
                if let ArmPat::Pat(Pattern {
                    kind: PatternKind::Path(p),
                    span: psp,
                    ..
                }) = &pats[0]
                {
                    if p.segments.len() == 1 {
                        let bind_name = p.segments[0].clone();
                        let init = make_var(self, *psp);
                        let bind_stmt = Stmt::Tail(TailStmt::Let {
                            id: self.alloc_id(),
                            span: *psp,
                            attrs: Vec::new(),
                            is_mut: false,
                            pattern: Pattern {
                                id: self.alloc_id(),
                                span: *psp,
                                kind: PatternKind::Path(Path {
                                    segments: vec![bind_name],
                                    span: *psp,
                                }),
                            },
                            ty: None,
                            init,
                        });
                        chain = Some(Expr {
                            id: self.alloc_id(),
                            span: body.span,
                            kind: ExprKind::Block(Block {
                                id: self.alloc_id(),
                                span: body.span,
                                stmts: vec![bind_stmt],
                                tail: Some(Box::new(TailStmt::Expr(body))),
                            }),
                        });
                        continue;
                    }
                }
            }
            let mut cond: Option<Expr> = None;
            let mut arm_stmts: Vec<Stmt> = Vec::new();
            for ap in pats {
                let c = match ap {
                    ArmPat::Seq(sp) => {
                        let (sc, mut bs) = self.build_seq_pat_cond_and_bindings(&var_name, &sp);
                        arm_stmts.append(&mut bs);
                        sc
                    }
                    ArmPat::Range {
                        lo,
                        hi,
                        inclusive,
                        span: psp,
                    } => {
                        let lhs_v = make_var(self, psp);
                        let lo_e = make_lit(self, lo, psp);
                        let c1 = Expr {
                            id: self.alloc_id(),
                            span: psp,
                            kind: ExprKind::Binary {
                                op: BinOp::Ge,
                                lhs: Box::new(lhs_v),
                                rhs: Box::new(lo_e),
                            },
                        };
                        let rhs_v = make_var(self, psp);
                        let hi_e = make_lit(self, hi, psp);
                        let hi_op = if inclusive { BinOp::Le } else { BinOp::Lt };
                        let c2 = Expr {
                            id: self.alloc_id(),
                            span: psp,
                            kind: ExprKind::Binary {
                                op: hi_op,
                                lhs: Box::new(rhs_v),
                                rhs: Box::new(hi_e),
                            },
                        };
                        Expr {
                            id: self.alloc_id(),
                            span: psp,
                            kind: ExprKind::Binary {
                                op: BinOp::AndAnd,
                                lhs: Box::new(c1),
                                rhs: Box::new(c2),
                            },
                        }
                    }
                    ArmPat::Pat(Pattern {
                        kind: PatternKind::Int { value, suffix, raw },
                        span: psp,
                        ..
                    }) => {
                        let v = make_var(self, psp);
                        let le = make_lit(self, Literal::Int { value, suffix, raw }, psp);
                        Expr {
                            id: self.alloc_id(),
                            span: psp,
                            kind: ExprKind::Binary {
                                op: BinOp::Eq,
                                lhs: Box::new(v),
                                rhs: Box::new(le),
                            },
                        }
                    }
                    ArmPat::Pat(Pattern {
                        kind: PatternKind::Char(ch),
                        span: psp,
                        ..
                    }) => {
                        let v = make_var(self, psp);
                        let le = make_lit(self, Literal::Char(ch), psp);
                        Expr {
                            id: self.alloc_id(),
                            span: psp,
                            kind: ExprKind::Binary {
                                op: BinOp::Eq,
                                lhs: Box::new(v),
                                rhs: Box::new(le),
                            },
                        }
                    }
                    ArmPat::Pat(Pattern {
                        kind: PatternKind::Bool(b),
                        span: psp,
                        ..
                    }) => {
                        let v = make_var(self, psp);
                        let le = make_lit(self, Literal::Bool(b), psp);
                        Expr {
                            id: self.alloc_id(),
                            span: psp,
                            kind: ExprKind::Binary {
                                op: BinOp::Eq,
                                lhs: Box::new(v),
                                rhs: Box::new(le),
                            },
                        }
                    }
                    ArmPat::Pat(p) => {
                        self.err(
                            "E_PARSE_PAT",
                            "unsupported pattern mixed with range/sequence pattern",
                            p.span,
                        );
                        return Err(());
                    }
                };
                cond = Some(match cond {
                    None => c,
                    Some(prev) => Expr {
                        id: self.alloc_id(),
                        span: prev.span.merge(c.span),
                        kind: ExprKind::Binary {
                            op: BinOp::OrOr,
                            lhs: Box::new(prev),
                            rhs: Box::new(c),
                        },
                    },
                });
            }
            let cond_expr = cond.unwrap_or_else(|| Expr {
                id: self.alloc_id(),
                span,
                kind: ExprKind::Literal(Literal::Bool(true)),
            });
            let then_block = Block {
                id: self.alloc_id(),
                span: body.span,
                stmts: arm_stmts,
                tail: Some(Box::new(TailStmt::Expr(body))),
            };
            let else_branch = chain.map(|eb| {
                ElseBranch::Block(Block {
                    id: self.alloc_id(),
                    span: eb.span,
                    stmts: Vec::new(),
                    tail: Some(Box::new(TailStmt::Expr(eb))),
                })
            });
            chain = Some(Expr {
                id: self.alloc_id(),
                span,
                kind: ExprKind::If {
                    cond: Box::new(cond_expr),
                    then_block,
                    else_branch,
                },
            });
        }
        let let_stmt = Stmt::Tail(TailStmt::Let {
            id: self.alloc_id(),
            span: scrutinee.span,
            attrs: Vec::new(),
            is_mut: false,
            pattern: Pattern {
                id: self.alloc_id(),
                span: scrutinee.span,
                kind: PatternKind::Path(Path {
                    span: scrutinee.span,
                    segments: vec![var_name],
                }),
            },
            ty: None,
            init: scrutinee,
        });
        let tail = chain.map(|e| Box::new(TailStmt::Expr(e)));
        Ok(Expr {
            id,
            span,
            kind: ExprKind::Block(Block {
                id: self.alloc_id(),
                span,
                stmts: vec![let_stmt],
                tail,
            }),
        })
    }

    fn parse_par_reduce_expr(&mut self) -> Result<Expr, ()> {
        let id = self.alloc_id();
        let start = self.expect(&TokenKind::KwPar, "'par'")?;
        self.expect(&TokenKind::KwReduce, "'reduce'")?;
        self.expect(&TokenKind::LParen, "'('")?;
        let op = match self.peek().cloned() {
            Some(TokenKind::Plus) => {
                self.advance();
                ReduceOp::Add
            }
            Some(TokenKind::Star) => {
                self.advance();
                ReduceOp::Mul
            }
            Some(TokenKind::Amp) => {
                self.advance();
                ReduceOp::BitAnd
            }
            Some(TokenKind::Pipe) if self.is_single_pipe() => {
                self.advance();
                ReduceOp::BitOr
            }
            Some(TokenKind::Caret) => {
                self.advance();
                ReduceOp::BitXor
            }
            Some(TokenKind::Ident(s)) => {
                self.advance();
                ReduceOp::Ident(s)
            }
            _ => {
                self.err("E_PARSE_REDUCE", "expected reduce operator", self.cur_span());
                return Err(());
            }
        };
        self.expect(&TokenKind::Comma, "','")?;
        let init = self.with_allow_struct_lit(true, Self::parse_expr)?;
        self.expect(&TokenKind::RParen, "')'")?;
        self.expect(&TokenKind::KwFor, "'for'")?;
        let var_id = self.alloc_id();
        let (var, var_span) = self.expect_ident()?;
        self.expect(&TokenKind::KwIn, "'in'")?;
        let iter = self.parse_expr_no_struct()?;
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(Expr {
            id,
            span,
            kind: ExprKind::ParReduce {
                op,
                init: Box::new(init),
                var_id,
                var,
                var_span,
                iter: Box::new(iter),
                body,
            },
        })
    }

    fn parse_closure_expr(&mut self) -> Result<Expr, ()> {
        let start = self.cur_span();
        self.enter_depth(start)?;
        let res = self.parse_closure_expr_inner();
        self.leave_depth();
        res
    }

    fn parse_closure_expr_inner(&mut self) -> Result<Expr, ()> {
        let id = self.alloc_id();
        let start = self.cur_span();
        if self.eat(&TokenKind::OrOr).is_some() {
            if self.eat(&TokenKind::Arrow).is_some() {
                let _ = self.parse_type()?;
            }
            let body = self.parse_expr()?;
            let span = start.merge(body.span);
            return Ok(Expr {
                id,
                span,
                kind: ExprKind::Closure {
                    zero_arg_or_or: true,
                    params: Vec::new(),
                    body: Box::new(body),
                },
            });
        }
        self.expect_single_pipe()?;
        let mut params = Vec::new();
        if !self.is_single_pipe() {
            let (first, first_span) = self.expect_ident()?;
            let first_ty = if self.eat(&TokenKind::Colon).is_some() {
                Some(self.parse_type()?)
            } else {
                None
            };
            params.push(ClosureParam {
                id: self.alloc_id(),
                name: first,
                ty: first_ty,
                span: first_span,
            });
            while self.eat(&TokenKind::Comma).is_some() {
                if self.is_single_pipe() {
                    break;
                }
                let (name, p_span) = self.expect_ident()?;
                let p_ty = if self.eat(&TokenKind::Colon).is_some() {
                    Some(self.parse_type()?)
                } else {
                    None
                };
                params.push(ClosureParam {
                    id: self.alloc_id(),
                    name,
                    ty: p_ty,
                    span: p_span,
                });
            }
        }
        self.expect_single_pipe()?;
        if self.eat(&TokenKind::Arrow).is_some() {
            let _ = self.parse_type()?;
        }
        let body = self.parse_expr()?;
        let span = start.merge(body.span);
        Ok(Expr {
            id,
            span,
            kind: ExprKind::Closure {
                zero_arg_or_or: false,
                params,
                body: Box::new(body),
            },
        })
    }

    fn parse_bin_expr(&mut self) -> Result<Expr, ()> {
        self.parse_range_expr()
    }

    fn parse_range_expr(&mut self) -> Result<Expr, ()> {
        let lhs = self.parse_or_expr()?;
        if matches!(self.peek(), Some(TokenKind::DotDot))
            && self.peek_at(1) == Some(&TokenKind::RBracket)
        {
            return Ok(lhs);
        }
        let inclusive = match self.peek() {
            Some(TokenKind::DotDot) => false,
            Some(TokenKind::DotDotEq) => true,
            _ => return Ok(lhs),
        };
        self.advance();
        let rhs = self.parse_or_expr()?;
        let id = self.alloc_id();
        let span = lhs.span.merge(rhs.span);
        Ok(Expr {
            id,
            span,
            kind: ExprKind::Range {
                inclusive,
                start: Box::new(lhs),
                end: Box::new(rhs),
            },
        })
    }

    fn parse_or_expr(&mut self) -> Result<Expr, ()> {
        let mut lhs = self.parse_and_expr()?;
        while self.is_kind(&TokenKind::OrOr) {
            if matches!(
                &lhs.kind,
                ExprKind::Alloc { .. }
                    | ExprKind::Call {
                        in_region: Some(_),
                        ..
                    }
            ) && self.cur_span().line > lhs.span.line
            {
                break;
            }
            self.advance();
            let rhs = self.parse_and_expr()?;
            let id = self.alloc_id();
            let span = lhs.span.merge(rhs.span);
            lhs = Expr {
                id,
                span,
                kind: ExprKind::Binary {
                    op: BinOp::OrOr,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
            };
        }
        Ok(lhs)
    }

    fn parse_and_expr(&mut self) -> Result<Expr, ()> {
        let mut lhs = self.parse_cmp_expr()?;
        while self.eat(&TokenKind::AndAnd).is_some() {
            let rhs = self.parse_cmp_expr()?;
            let id = self.alloc_id();
            let span = lhs.span.merge(rhs.span);
            lhs = Expr {
                id,
                span,
                kind: ExprKind::Binary {
                    op: BinOp::AndAnd,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
            };
        }
        Ok(lhs)
    }

    fn parse_cmp_expr(&mut self) -> Result<Expr, ()> {
        let lhs = self.parse_pipe_expr()?;
        if self.is_kind(&TokenKind::KwIn) {
            return self.parse_in_membership_expr(lhs);
        }
        let op = match self.peek() {
            Some(TokenKind::EqEq) => BinOp::Eq,
            Some(TokenKind::Neq) => BinOp::Neq,
            Some(TokenKind::Lt) => BinOp::Lt,
            Some(TokenKind::Le) => BinOp::Le,
            Some(TokenKind::Gt) => BinOp::Gt,
            Some(TokenKind::Ge) => BinOp::Ge,
            _ => return Ok(lhs),
        };
        self.advance();
        let rhs = self.parse_pipe_expr()?;
        let id = self.alloc_id();
        let span = lhs.span.merge(rhs.span);
        Ok(Expr {
            id,
            span,
            kind: ExprKind::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            },
        })
    }

    fn parse_in_membership_expr(&mut self, lhs: Expr) -> Result<Expr, ()> {
        let in_span = self.expect(&TokenKind::KwIn, "'in'")?;
        let pure_path = matches!(&lhs.kind, ExprKind::Path(p) if p.segments.len() == 1);
        let tmp_id = self.alloc_id();
        let tmp_name = format!("__phase_in_{}", tmp_id.0);
        let mk_lhs_ref = |p: &mut Self, sp: Span| -> Expr {
            if pure_path {
                let mut cloned = lhs.clone();
                cloned.id = p.alloc_id();
                cloned
            } else {
                Expr {
                    id: p.alloc_id(),
                    span: sp,
                    kind: ExprKind::Path(Path {
                        segments: vec![tmp_name.clone()],
                        span: sp,
                    }),
                }
            }
        };
        let (items, end_span) = if self.is_kind(&TokenKind::LParen)
            || self.is_kind(&TokenKind::LBracket)
        {
            let close_tok = if self.eat(&TokenKind::LParen).is_some() {
                TokenKind::RParen
            } else {
                self.expect(&TokenKind::LBracket, "'['")?;
                TokenKind::RBracket
            };
            let mut items = Vec::new();
            while !self.is_kind(&close_tok) && !self.at_eof() {
                items.push(self.with_allow_struct_lit(true, Self::parse_range_expr)?);
                if self.eat(&TokenKind::Comma).is_none() {
                    break;
                }
            }
            let close_desc = if close_tok == TokenKind::RParen {
                "')'"
            } else {
                "']'"
            };
            let end_sp = self.expect(&close_tok, close_desc)?;
            (items, end_sp)
        } else {
            let lo = self.parse_pipe_expr()?;
            let inclusive = match self.peek() {
                Some(TokenKind::DotDot) => false,
                Some(TokenKind::DotDotEq) => true,
                _ => {
                    self.err(
                        "E_PARSE_IN",
                        "expected `(...)`, `[...]`, or range `lo..hi` / `lo..=hi` after `in`",
                        in_span.merge(lo.span),
                    );
                    return Err(());
                }
            };
            self.advance();
            let hi = self.parse_pipe_expr()?;
            let sp = lo.span.merge(hi.span);
            let range = Expr {
                id: self.alloc_id(),
                span: sp,
                kind: ExprKind::Range {
                    inclusive,
                    start: Box::new(lo),
                    end: Box::new(hi),
                },
            };
            (vec![range], sp)
        };
        let span = lhs.span.merge(end_span);
        let mut combined: Option<Expr> = None;
        for item in items {
            let check = match item.kind {
                ExprKind::Range {
                    inclusive,
                    start,
                    end,
                } => {
                    let isp = item.span;
                    let c1 = Expr {
                        id: self.alloc_id(),
                        span: isp,
                        kind: ExprKind::Binary {
                            op: BinOp::Ge,
                            lhs: Box::new(mk_lhs_ref(self, isp)),
                            rhs: start,
                        },
                    };
                    let c2 = Expr {
                        id: self.alloc_id(),
                        span: isp,
                        kind: ExprKind::Binary {
                            op: if inclusive { BinOp::Le } else { BinOp::Lt },
                            lhs: Box::new(mk_lhs_ref(self, isp)),
                            rhs: end,
                        },
                    };
                    Expr {
                        id: self.alloc_id(),
                        span: isp,
                        kind: ExprKind::Binary {
                            op: BinOp::AndAnd,
                            lhs: Box::new(c1),
                            rhs: Box::new(c2),
                        },
                    }
                }
                _ => {
                    let isp = item.span;
                    Expr {
                        id: self.alloc_id(),
                        span: isp,
                        kind: ExprKind::Binary {
                            op: BinOp::Eq,
                            lhs: Box::new(mk_lhs_ref(self, isp)),
                            rhs: Box::new(item),
                        },
                    }
                }
            };
            combined = Some(match combined {
                None => check,
                Some(prev) => Expr {
                    id: self.alloc_id(),
                    span: prev.span.merge(check.span),
                    kind: ExprKind::Binary {
                        op: BinOp::OrOr,
                        lhs: Box::new(prev),
                        rhs: Box::new(check),
                    },
                },
            });
        }
        let body_expr = combined.unwrap_or_else(|| Expr {
            id: self.alloc_id(),
            span,
            kind: ExprKind::Literal(Literal::Bool(false)),
        });
        if pure_path {
            Ok(body_expr)
        } else {
            let let_stmt = Stmt::Tail(TailStmt::Let {
                id: self.alloc_id(),
                span: lhs.span,
                attrs: Vec::new(),
                is_mut: false,
                pattern: Pattern {
                    id: self.alloc_id(),
                    span: lhs.span,
                    kind: PatternKind::Path(Path {
                        segments: vec![tmp_name],
                        span: lhs.span,
                    }),
                },
                ty: None,
                init: lhs,
            });
            Ok(Expr {
                id: tmp_id,
                span,
                kind: ExprKind::Block(Block {
                    id: self.alloc_id(),
                    span,
                    stmts: vec![let_stmt],
                    tail: Some(Box::new(TailStmt::Expr(body_expr))),
                }),
            })
        }
    }

    fn parse_pipe_expr(&mut self) -> Result<Expr, ()> {
        let lhs = self.parse_bitor_expr()?;
        if self.is_pipe_op() {
            self.parse_pipe_tail(lhs)
        } else {
            Ok(lhs)
        }
    }

    fn parse_pipe_tail(&mut self, mut lhs: Expr) -> Result<Expr, ()> {
        while self.eat_pipe_op().is_some() {
            lhs = self.parse_pipe_stage(lhs)?;
        }
        Ok(lhs)
    }

    fn parse_pipe_stage(&mut self, lhs: Expr) -> Result<Expr, ()> {
        if self.is_kind(&TokenKind::OrOr) {
            let sp = self.cur_span();
            self.err(
                "E_PARSE_PIPE",
                "pipe target closure must accept exactly 1 parameter, found 0-parameter closure `||`; fix: write `|v| ...`",
                sp,
            );
            return Err(());
        }
        if self.is_single_pipe() {
            return self.parse_pipe_closure_stage(lhs);
        }
        let rhs = self.parse_bitor_expr()?;
        self.desugar_pipe(lhs, rhs)
    }

    fn parse_pipe_closure_stage(&mut self, lhs: Expr) -> Result<Expr, ()> {
        let start = self.expect_single_pipe()?;
        let mut params: Vec<(Pattern, Option<TypeExpr>)> = Vec::new();
        if !self.is_single_pipe() {
            loop {
                let (pat, p_ty) = self.parse_pipe_closure_param()?;
                params.push((pat, p_ty));
                if self.eat(&TokenKind::Comma).is_none() {
                    break;
                }
                if self.is_single_pipe() {
                    break;
                }
            }
        }
        let close = self.expect_single_pipe()?;
        if self.eat(&TokenKind::Arrow).is_some() {
            let _ = self.parse_type()?;
        }
        let body = match self.peek() {
            Some(TokenKind::KwIf) => self.parse_if_expr()?,
            Some(TokenKind::KwMatch) => self.parse_match_expr()?,
            Some(TokenKind::KwPar) if self.peek_at(1) == Some(&TokenKind::KwReduce) => {
                self.parse_par_reduce_expr()?
            }
            Some(TokenKind::OrOr) => self.parse_closure_expr()?,
            Some(TokenKind::Pipe) if self.is_single_pipe() => self.parse_closure_expr()?,
            _ => self.parse_bitor_expr()?,
        };
        if params.len() != 1 {
            self.err(
                "E_PARSE_PIPE",
                format!(
                    "pipe target closure must accept exactly 1 parameter, found {}; fix: write `|v| ...`",
                    params.len()
                ),
                start.merge(close),
            );
            return Err(());
        }
        let (pattern, ty) = params.pop().expect("len == 1");
        Ok(self.build_pipe_let_block(lhs, pattern, ty, body))
    }

    fn parse_pipe_closure_param(&mut self) -> Result<(Pattern, Option<TypeExpr>), ()> {
        let pat = if let Some(sp) = self.eat(&TokenKind::Underscore) {
            Pattern {
                id: self.alloc_id(),
                span: sp,
                kind: PatternKind::Wildcard,
            }
        } else {
            let (name, sp) = self.expect_ident()?;
            Pattern {
                id: self.alloc_id(),
                span: sp,
                kind: PatternKind::Path(Path {
                    span: sp,
                    segments: vec![name],
                }),
            }
        };
        let ty = if self.eat(&TokenKind::Colon).is_some() {
            Some(self.parse_type()?)
        } else {
            None
        };
        Ok((pat, ty))
    }

    fn build_pipe_let_block(
        &mut self,
        lhs: Expr,
        pattern: Pattern,
        ty: Option<TypeExpr>,
        body: Expr,
    ) -> Expr {
        let span = lhs.span.merge(body.span);
        let let_span = pattern.span.merge(lhs.span);
        let let_stmt = Stmt::Tail(TailStmt::Let {
            id: self.alloc_id(),
            span: let_span,
            attrs: Vec::new(),
            is_mut: false,
            pattern,
            ty,
            init: lhs,
        });
        let blk_id = self.alloc_id();
        Expr {
            id: self.alloc_id(),
            span,
            kind: ExprKind::Block(Block {
                id: blk_id,
                span,
                stmts: vec![let_stmt],
                tail: Some(Box::new(TailStmt::Expr(body))),
            }),
        }
    }

    fn desugar_pipe(&mut self, lhs: Expr, rhs: Expr) -> Result<Expr, ()> {
        let rhs_id = rhs.id;
        let rhs_span = rhs.span;
        let is_paren = self.paren_wrapped_exprs.contains(&rhs_id);
        let is_struct_lit = self.struct_lit_exprs.contains(&rhs_id);
        match rhs.kind {
            ExprKind::Call {
                callee,
                mut args,
                in_region,
            } if !is_paren && !is_struct_lit => {
                let lhs_span = lhs.span;
                let piped_arg = Arg {
                    id: self.alloc_id(),
                    span: lhs_span,
                    name: None,
                    value: lhs,
                };
                args.insert(0, piped_arg);
                Ok(Expr {
                    id: self.alloc_id(),
                    span: lhs_span.merge(rhs_span),
                    kind: ExprKind::Call {
                        callee,
                        args,
                        in_region,
                    },
                })
            }
            ExprKind::Call { .. } if is_struct_lit => {
                self.err(
                    "E_PARSE_PIPE",
                    "right-hand side of `|>` cannot be a struct literal; fix: use a constructor call `x |> Type(...)` or a closure `x |> |v| Type { ... }`",
                    rhs_span,
                );
                Err(())
            }
            ExprKind::Path(_)
            | ExprKind::FieldAccess { .. }
            | ExprKind::Index { .. }
            | ExprKind::Call { .. } => {
                let lhs_span = lhs.span;
                let piped_arg = Arg {
                    id: self.alloc_id(),
                    span: lhs_span,
                    name: None,
                    value: lhs,
                };
                Ok(Expr {
                    id: self.alloc_id(),
                    span: lhs_span.merge(rhs_span),
                    kind: ExprKind::Call {
                        callee: Box::new(rhs),
                        args: vec![piped_arg],
                        in_region: None,
                    },
                })
            }
            ExprKind::Closure {
                mut params, body, ..
            } => {
                if params.len() != 1 {
                    self.err(
                        "E_PARSE_PIPE",
                        format!(
                            "pipe target closure must accept exactly 1 parameter, found {}; fix: write `|v| ...`",
                            params.len()
                        ),
                        rhs_span,
                    );
                    return Err(());
                }
                let p = params.pop().expect("len == 1");
                let pat = Pattern {
                    id: self.alloc_id(),
                    span: p.span,
                    kind: PatternKind::Path(Path {
                        span: p.span,
                        segments: vec![p.name],
                    }),
                };
                Ok(self.build_pipe_let_block(lhs, pat, None, *body))
            }
            ExprKind::Binary { .. } => {
                self.err(
                    "E_PARSE_PIPE",
                    "right-hand side of `|>` must be a callable expression, found binary expression; fix: wrap the pipe `(x |> f) ...` or use a closure `x |> |v| ...`",
                    rhs_span,
                );
                Err(())
            }
            other => {
                let desc = match other {
                    ExprKind::Literal(_) => "literal",
                    ExprKind::Unary { .. } => "unary expression",
                    ExprKind::Array(_) => "array literal",
                    ExprKind::Tuple(_) => "tuple expression",
                    ExprKind::Unit => "unit value `()`",
                    ExprKind::Block(_) => "block expression",
                    ExprKind::If { .. } => "`if` expression",
                    ExprKind::Match { .. } => "`match` expression",
                    _ => "non-callable expression",
                };
                self.err(
                    "E_PARSE_PIPE",
                    format!(
                        "right-hand side of `|>` must be a function, call, or 1-argument closure, found {desc}; fix: write `x |> f`, `x |> f(a)`, or `x |> |v| ...`"
                    ),
                    rhs_span,
                );
                Err(())
            }
        }
    }

    fn parse_bitor_expr(&mut self) -> Result<Expr, ()> {
        let mut lhs = self.parse_bitxor_expr()?;
        while self.eat_single_pipe().is_some() {
            let rhs = self.parse_bitxor_expr()?;
            let id = self.alloc_id();
            let span = lhs.span.merge(rhs.span);
            lhs = Expr {
                id,
                span,
                kind: ExprKind::Binary {
                    op: BinOp::BitOr,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
            };
        }
        Ok(lhs)
    }

    fn parse_bitxor_expr(&mut self) -> Result<Expr, ()> {
        let mut lhs = self.parse_bitand_expr()?;
        while self.eat(&TokenKind::Caret).is_some() {
            let rhs = self.parse_bitand_expr()?;
            let id = self.alloc_id();
            let span = lhs.span.merge(rhs.span);
            lhs = Expr {
                id,
                span,
                kind: ExprKind::Binary {
                    op: BinOp::BitXor,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
            };
        }
        Ok(lhs)
    }

    fn parse_bitand_expr(&mut self) -> Result<Expr, ()> {
        let mut lhs = self.parse_shift_expr()?;
        while self.eat(&TokenKind::Amp).is_some() {
            let rhs = self.parse_shift_expr()?;
            let id = self.alloc_id();
            let span = lhs.span.merge(rhs.span);
            lhs = Expr {
                id,
                span,
                kind: ExprKind::Binary {
                    op: BinOp::BitAnd,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
            };
        }
        Ok(lhs)
    }

    fn parse_shift_expr(&mut self) -> Result<Expr, ()> {
        let mut lhs = self.parse_add_expr()?;
        loop {
            let op = match self.peek() {
                Some(TokenKind::LShift) => BinOp::Shl,
                Some(TokenKind::RShift) => BinOp::Shr,
                _ => break,
            };
            self.advance();
            let rhs = self.parse_add_expr()?;
            let id = self.alloc_id();
            let span = lhs.span.merge(rhs.span);
            lhs = Expr {
                id,
                span,
                kind: ExprKind::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
            };
        }
        Ok(lhs)
    }

    fn parse_add_expr(&mut self) -> Result<Expr, ()> {
        let mut lhs = self.parse_mul_expr()?;
        loop {
            if let Some(method) = match (self.peek(), self.peek_at(1)) {
                (Some(TokenKind::Plus), Some(TokenKind::Percent)) => Some("wrapping_add"),
                (Some(TokenKind::Minus), Some(TokenKind::Percent)) => Some("wrapping_sub"),
                _ => None,
            } {
                self.advance();
                self.advance();
                let rhs = self.parse_mul_expr()?;
                lhs = self.build_wrapping_call(lhs, method, rhs);
                continue;
            }
            if matches!(
                (self.peek(), self.peek_at(1)),
                (Some(TokenKind::Plus | TokenKind::Minus), Some(TokenKind::PercentEq))
            ) {
                break;
            }
            let op = match self.peek() {
                Some(TokenKind::Plus) => BinOp::Add,
                Some(TokenKind::Minus) => BinOp::Sub,
                _ => break,
            };
            self.advance();
            let rhs = self.parse_mul_expr()?;
            let id = self.alloc_id();
            let span = lhs.span.merge(rhs.span);
            lhs = Expr {
                id,
                span,
                kind: ExprKind::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
            };
        }
        Ok(lhs)
    }

    fn parse_mul_expr(&mut self) -> Result<Expr, ()> {
        let mut lhs = self.parse_cast_expr()?;
        loop {
            if matches!(
                (self.peek(), self.peek_at(1)),
                (Some(TokenKind::Star), Some(TokenKind::Percent))
            ) {
                self.advance();
                self.advance();
                let rhs = self.parse_cast_expr()?;
                lhs = self.build_wrapping_call(lhs, "wrapping_mul", rhs);
                continue;
            }
            if matches!(
                (self.peek(), self.peek_at(1)),
                (Some(TokenKind::Star), Some(TokenKind::PercentEq))
            ) {
                break;
            }
            let op = match self.peek() {
                Some(TokenKind::Star) => BinOp::Mul,
                Some(TokenKind::Slash) => BinOp::Div,
                Some(TokenKind::Percent) => BinOp::Rem,
                Some(TokenKind::At) => BinOp::MatMul,
                _ => break,
            };
            self.advance();
            let rhs = self.parse_cast_expr()?;
            let id = self.alloc_id();
            let span = lhs.span.merge(rhs.span);
            lhs = Expr {
                id,
                span,
                kind: ExprKind::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
            };
        }
        Ok(lhs)
    }

    fn parse_cast_expr(&mut self) -> Result<Expr, ()> {
        let mut expr = self.parse_unary_expr()?;
        while self.eat(&TokenKind::KwAs).is_some() {
            let ty = self.parse_cast_type()?;
            let id = self.alloc_id();
            let end = self.prev_span();
            let span = expr.span.merge(end);
            expr = Expr {
                id,
                span,
                kind: ExprKind::Cast {
                    expr: Box::new(expr),
                    ty,
                },
            };
        }
        Ok(expr)
    }

    fn parse_unary_expr(&mut self) -> Result<Expr, ()> {
        let start = self.cur_span();
        let op = match self.peek() {
            Some(TokenKind::Bang) => {
                self.advance();
                UnaryOp::Not
            }
            Some(TokenKind::Minus) => {
                self.advance();
                UnaryOp::Neg
            }
            Some(TokenKind::Star) => {
                self.advance();
                UnaryOp::Deref
            }
            Some(TokenKind::Amp) => {
                self.advance();
                if self.eat(&TokenKind::KwMut).is_some() {
                    UnaryOp::RefMut
                } else {
                    UnaryOp::Ref
                }
            }
            _ => return self.parse_postfix_expr(),
        };
        self.enter_depth(start)?;
        let inner = self.parse_unary_expr();
        self.leave_depth();
        let inner = inner?;
        let id = self.alloc_id();
        let span = start.merge(inner.span);
        Ok(Expr {
            id,
            span,
            kind: ExprKind::Unary {
                op,
                expr: Box::new(inner),
            },
        })
    }

    fn parse_postfix_expr(&mut self) -> Result<Expr, ()> {
        let mut expr = self.parse_primary_expr()?;
        loop {
            if self.eat(&TokenKind::Dot).is_some() {
                let (field, f_span) = self.expect_ident()?;
                expr = self.call_bare_stdin(expr);
                let id = self.alloc_id();
                let span = expr.span.merge(f_span);
                expr = Expr {
                    id,
                    span,
                    kind: ExprKind::FieldAccess {
                        target: Box::new(expr),
                        field,
                    },
                };
            } else if self.eat(&TokenKind::LParen).is_some() {
                let lp_span = self.prev_span();
                self.no_quotes_in_holes(&expr)?;
                self.enter_depth(lp_span)?;
                let args_res = self.with_allow_struct_lit(true, Self::parse_opt_arg_list);
                self.leave_depth();
                let args = args_res?;
                let mut end = self.expect(&TokenKind::RParen, "')'")?;
                let in_region = if self.is_kind(&TokenKind::KwIn)
                    && matches!(self.peek_at(1), Some(TokenKind::Ident(_)))
                    && !matches!(self.peek_at(2), Some(TokenKind::DotDot | TokenKind::DotDotEq))
                {
                    let _ = self.advance();
                    let (rname, rspan) = self.expect_ident()?;
                    end = rspan;
                    Some(rname)
                } else {
                    None
                };
                let id = self.alloc_id();
                let span = expr.span.merge(end);
                let args = self.desugar_format_call_args(&expr, args)?;
                expr = Expr {
                    id,
                    span,
                    kind: ExprKind::Call {
                        callee: Box::new(expr),
                        args,
                        in_region,
                    },
                };
            } else if self.eat(&TokenKind::LBracket).is_some() {
                let lb_span = self.prev_span();
                self.enter_depth(lb_span)?;
                let idx_res = self.parse_postfix_index(expr);
                self.leave_depth();
                expr = idx_res?;
            } else if self.eat(&TokenKind::Question).is_some() {
                let q_span = self.prev_span();
                let span = expr.span.merge(q_span);
                let id = self.alloc_id();
                let val_name = format!("__try_val_{}", id.0);
                let some_bind_id = self.alloc_id();
                let some_pat_id = self.alloc_id();
                let some_body_id = self.alloc_id();
                let some_arm_id = self.alloc_id();
                let none_pat_id = self.alloc_id();
                let none_expr_id = self.alloc_id();
                let none_ret_id = self.alloc_id();
                let none_blk_id = self.alloc_id();
                let none_body_id = self.alloc_id();
                let none_arm_id = self.alloc_id();
                let some_pat = Pattern {
                    id: some_pat_id,
                    span: q_span,
                    kind: PatternKind::VariantTuple {
                        path: Path {
                            segments: vec!["Some".to_owned()],
                            span: q_span,
                        },
                        patterns: vec![Pattern {
                            id: some_bind_id,
                            span: q_span,
                            kind: PatternKind::Path(Path {
                                segments: vec![val_name.clone()],
                                span: q_span,
                            }),
                        }],
                    },
                };
                let some_body = Expr {
                    id: some_body_id,
                    span: q_span,
                    kind: ExprKind::Path(Path {
                        segments: vec![val_name],
                        span: q_span,
                    }),
                };
                let none_pat = Pattern {
                    id: none_pat_id,
                    span: q_span,
                    kind: PatternKind::Path(Path {
                        segments: vec!["None".to_owned()],
                        span: q_span,
                    }),
                };
                let none_body = Expr {
                    id: none_body_id,
                    span: q_span,
                    kind: ExprKind::Block(Block {
                        id: none_blk_id,
                        span: q_span,
                        stmts: Vec::new(),
                        tail: Some(Box::new(TailStmt::Return {
                            id: none_ret_id,
                            span: q_span,
                            value: Some(Expr {
                                id: none_expr_id,
                                span: q_span,
                                kind: ExprKind::Path(Path {
                                    segments: vec!["None".to_owned()],
                                    span: q_span,
                                }),
                            }),
                        })),
                    }),
                };
                expr = Expr {
                    id,
                    span,
                    kind: ExprKind::Match {
                        scrutinee: Box::new(expr),
                        arms: vec![
                            MatchArm {
                                id: some_arm_id,
                                span: q_span,
                                pattern: some_pat,
                                body: some_body,
                            },
                            MatchArm {
                                id: none_arm_id,
                                span: q_span,
                                pattern: none_pat,
                                body: none_body,
                            },
                        ],
                    },
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_postfix_index(&mut self, expr: Expr) -> Result<Expr, ()> {
        // Support open-ended slice ranges: `xs[..hi]` -> `xs[0usize..hi]` and `xs[lo..]` -> `xs.from(lo)`.
        if let Some(dd_sp) = self.eat(&TokenKind::DotDot) {
            let hi = self.with_allow_struct_lit(true, Self::parse_or_expr)?;
            let end = self.expect(&TokenKind::RBracket, "']'")?;
            let zero = Expr {
                id: self.alloc_id(),
                span: dd_sp,
                kind: ExprKind::Literal(Literal::Int {
                    value: 0,
                    suffix: None,
                    raw: "0".to_string(),
                }),
            };
            let range = Expr {
                id: self.alloc_id(),
                span: dd_sp.merge(hi.span),
                kind: ExprKind::Range {
                    inclusive: false,
                    start: Box::new(zero),
                    end: Box::new(hi),
                },
            };
            let id = self.alloc_id();
            let span = expr.span.merge(end);
            Ok(Expr {
                id,
                span,
                kind: ExprKind::Index {
                    target: Box::new(expr),
                    indices: vec![range],
                },
            })
        } else {
            let first = self.with_allow_struct_lit(true, Self::parse_expr)?;
            if self.is_kind(&TokenKind::DotDot) && self.peek_at(1) == Some(&TokenKind::RBracket) {
                let _ = self.advance(); // consume `..`
                let end = self.expect(&TokenKind::RBracket, "']'")?;
                let span = expr.span.merge(end);
                Ok(Expr {
                    id: self.alloc_id(),
                    span,
                    kind: ExprKind::Call {
                        callee: Box::new(Expr {
                            id: self.alloc_id(),
                            span,
                            kind: ExprKind::FieldAccess {
                                target: Box::new(expr),
                                field: "from".to_string(),
                            },
                        }),
                        args: vec![Arg {
                            id: self.alloc_id(),
                            span: first.span,
                            name: None,
                            value: first,
                        }],
                        in_region: None,
                    },
                })
            } else {
                let mut indices = vec![first];
                while self.eat(&TokenKind::Comma).is_some() {
                    if self.is_kind(&TokenKind::RBracket) {
                        break;
                    }
                    indices.push(self.with_allow_struct_lit(true, Self::parse_expr)?);
                }
                let end = self.expect(&TokenKind::RBracket, "']'")?;
                let id = self.alloc_id();
                let span = expr.span.merge(end);
                Ok(Expr {
                    id,
                    span,
                    kind: ExprKind::Index {
                        target: Box::new(expr),
                        indices,
                    },
                })
            }
        }
    }

    fn has_own_stdin(tokens: &[Token]) -> bool {
        let is_stdin = |t: &Token| matches!(&t.kind, TokenKind::Ident(n) if n == "stdin");
        tokens.windows(2).any(|w| {
            (is_stdin(&w[1]) && matches!(w[0].kind, TokenKind::KwLet | TokenKind::KwMut))
                || (is_stdin(&w[0]) && w[1].kind == TokenKind::Colon)
        })
    }

    /// `stdin.lines()` reads the same as `stdin().lines()`. A variable of the program called `stdin`
    /// keeps its own meaning.
    fn call_bare_stdin(&mut self, expr: Expr) -> Expr {
        let bare = matches!(&expr.kind, ExprKind::Path(p) if p.segments.len() == 1 && p.segments[0] == "stdin");
        if !bare || self.has_own_stdin {
            return expr;
        }
        let (id, span) = (self.alloc_id(), expr.span);
        let kind = ExprKind::Call { callee: Box::new(expr), args: Vec::new(), in_region: None };
        Expr { id, span, kind }
    }

    /// Whether `{ }` in the text handed to this call is filled in.
    fn fills_in_text(callee: &Expr) -> bool {
        matches!(
            &callee.kind,
            ExprKind::Path(p)
                if p.segments.len() == 1
                    && matches!(p.segments[0].as_str(), "println" | "print" | "eprintln" | "eprint" | "stop" | "format" | "__phase_std_stop")
        )
    }

    /// The text in `println("{words.join("-")}")` ends at the second quote, so what follows makes no
    /// sense. Says so there, before the rest is read as something else.
    fn no_quotes_in_holes(&mut self, callee: &Expr) -> Result<(), ()> {
        let (Some(TokenKind::StrLit(text)), Some(next)) = (self.peek_at(0), self.peek_at(1)) else { return Ok(()) };
        let cut_short = Self::fills_in_text(callee)
            && *next != TokenKind::RParen
            && phase_ast::fmt_spec::parse_interpolated_string(text).is_err_and(|why| why.contains("unclosed"));
        if !cut_short {
            return Ok(());
        }
        let span = self.cur_span();
        self.err(
            "E_FORMAT_SPEC",
            "a quote inside `{ }` ends the text; give the inner text a name on the line above, as in `let dash = \"-\"`, and write `{words.join(dash)}`",
            span,
        );
        Err(())
    }

    fn desugar_format_call_args(&mut self, callee: &Expr, mut args: Vec<Arg>) -> Result<Vec<Arg>, ()> {
        if !Self::fills_in_text(callee) || args.is_empty() || args.iter().any(|a| a.name.is_some()) {
            return Ok(args);
        }
        let str_span = args[0].value.span;
        let raw = match &args[0].value.kind {
            ExprKind::Literal(Literal::Str(s)) => s.clone(),
            _ => return Ok(args),
        };
        if !raw.contains('{') && !raw.contains('}') {
            return Ok(args);
        }
        // When extra positional args are passed (e.g. println("{m} {sq(3)} {:.3}", x)),
        // split `{...}` holes into inline expressions vs positional `{}`/`{:spec}` slots.
        if args.len() > 1 {
            let bytes = raw.as_bytes();
            let mut i = 0usize;
            let mut tmpl = String::with_capacity(raw.len());
            let mut slot_exprs: Vec<(Option<String>, usize)> = Vec::new();
            let mut has_inline = false;
            let mut valid = true;
            while i < bytes.len() {
                if bytes[i] == b'{' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                        tmpl.push_str("{{");
                        i += 2;
                        continue;
                    }
                    i += 1;
                    let start = i;
                    let (mut db, mut dp, mut bk) = (0usize, 0usize, 0usize);
                    let mut in_q: Option<u8> = None;
                    let mut esc = false;
                    let mut close = None;
                    while i < bytes.len() {
                        let c = bytes[i];
                        if let Some(q) = in_q {
                            if esc { esc = false; }
                            else if c == b'\\' { esc = true; }
                            else if c == q { in_q = None; }
                            i += 1;
                            continue;
                        }
                        match c {
                            b'"' | b'\'' => in_q = Some(c),
                            b'(' => dp += 1,
                            b')' => dp = dp.saturating_sub(1),
                            b'[' => bk += 1,
                            b']' => bk = bk.saturating_sub(1),
                            b'{' => db += 1,
                            b'}' => {
                                if db == 0 && dp == 0 && bk == 0 {
                                    close = Some(i);
                                    i += 1;
                                    break;
                                }
                                db = db.saturating_sub(1);
                            }
                            _ => {}
                        }
                        i += 1;
                    }
                    let Some(end) = close else { valid = false; break; };
                    let inner = &raw[start..end];
                    // Split at top-level single `:` (not `::`)
                    let ib = inner.as_bytes();
                    let (mut d2b, mut d2p, mut d2k) = (0usize, 0usize, 0usize);
                    let mut in2: Option<u8> = None;
                    let mut esc2 = false;
                    let mut colon = None;
                    let mut j = 0usize;
                    while j < ib.len() {
                        let c = ib[j];
                        if let Some(q) = in2 {
                            if esc2 { esc2 = false; }
                            else if c == b'\\' { esc2 = true; }
                            else if c == q { in2 = None; }
                            j += 1;
                            continue;
                        }
                        match c {
                            b'"' | b'\'' => in2 = Some(c),
                            b'(' => d2p += 1,
                            b')' => d2p = d2p.saturating_sub(1),
                            b'[' => d2k += 1,
                            b']' => d2k = d2k.saturating_sub(1),
                            b'{' => d2b += 1,
                            b'}' => d2b = d2b.saturating_sub(1),
                            b':' if d2b == 0 && d2p == 0 && d2k == 0 => {
                                if j + 1 < ib.len() && ib[j + 1] == b':' {
                                    j += 2;
                                    continue;
                                }
                                colon = Some(j);
                                break;
                            }
                            _ => {}
                        }
                        j += 1;
                    }
                    let (epart, spart) = match colon {
                        Some(k) => (inner[..k].trim(), &inner[k..]),
                        None => (inner.trim(), ""),
                    };
                    tmpl.push('{');
                    tmpl.push_str(spart);
                    tmpl.push('}');
                    if epart.is_empty() {
                        slot_exprs.push((None, start));
                    } else {
                        has_inline = true;
                        slot_exprs.push((Some(epart.to_string()), start));
                    }
                } else if bytes[i] == b'}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
                    tmpl.push_str("}}");
                    i += 2;
                } else {
                    let ch = raw[i..].chars().next().expect("valid utf-8");
                    tmpl.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !valid || !has_inline {
                return Ok(args);
            }
            let pos_count = slot_exprs.iter().filter(|(e, _)| e.is_none()).count();
            if pos_count != args.len() - 1 {
                return Ok(args);
            }
            let mut tmpl_arg = args.remove(0);
            tmpl_arg.value.kind = ExprKind::Literal(Literal::Str(tmpl));
            let mut extra = args.into_iter();
            let mut out_args = Vec::with_capacity(1 + slot_exprs.len());
            out_args.push(tmpl_arg);
            for (expr_opt, at) in slot_exprs {
                if let Some(expr_src) = expr_opt {
                    let sub_tokens = match phase_lexer::tokenize(str_span.file_id, &expr_src) {
                        Ok(mut tokens) => {
                            for token in &mut tokens {
                                token.span = span_in_text(str_span, &raw, Some(at), token.span);
                            }
                            tokens
                        }
                        Err(e) => {
                            self.err(
                                "E_FORMAT_EXPR",
                                format!("invalid expression `{expr_src}` in format string: {e}"),
                                str_span,
                            );
                            return Err(());
                        }
                    };
                    let mut sub = Parser::new(&sub_tokens);
                    sub.has_own_stdin = self.has_own_stdin;
                    sub.plain_floats = self.plain_floats.clone();
                    let parsed = match sub.parse_expr() {
                        Ok(e) => e,
                        Err(()) => {
                            let detail = sub
                                .diags
                                .first()
                                .map(|d| d.message.clone())
                                .unwrap_or_else(|| "syntax error".to_string());
                            self.err(
                                "E_FORMAT_EXPR",
                                format!("invalid expression `{expr_src}` in format string: {detail}"),
                                str_span,
                            );
                            return Err(());
                        }
                    };
                    while sub.eat(&TokenKind::Semi).is_some() {}
                    if !sub.at_eof() {
                        self.err(
                            "E_FORMAT_EXPR",
                            format!("unexpected trailing tokens in format expression `{expr_src}`"),
                            str_span,
                        );
                        return Err(());
                    }
                    let arg_id = self.alloc_id();
                    out_args.push(Arg {
                        id: arg_id,
                        span: str_span,
                        name: None,
                        value: parsed,
                    });
                } else if let Some(pa) = extra.next() {
                    out_args.push(pa);
                }
            }
            return Ok(out_args);
        }
        let segments = match phase_ast::fmt_spec::parse_interpolated_string(&raw) {
            Ok(segs) => segs,
            Err(msg) => {
                self.err("E_FORMAT_SPEC", msg, str_span);
                return Err(());
            }
        };
        let template = phase_ast::fmt_spec::encode_template(&segments);
        let mut out_args = Vec::with_capacity(1 + segments.len());
        let mut tmpl_arg = args.remove(0);
        tmpl_arg.value.kind = ExprKind::Literal(Literal::Str(template));
        out_args.push(tmpl_arg);

        let mut read = 0;
        for seg in segments {
            if let phase_ast::fmt_spec::RawFmtSegment::Expr { expr_src, .. } = seg {
                let at = raw[read..].find(expr_src.as_str()).map(|n| read + n);
                read = at.map_or(read, |at| at + expr_src.len());
                let sub_tokens = match phase_lexer::tokenize(str_span.file_id, &expr_src) {
                    Ok(mut tokens) => {
                        for token in &mut tokens {
                            token.span = span_in_text(str_span, &raw, at, token.span);
                        }
                        tokens
                    }
                    Err(e) => {
                        self.err(
                            "E_FORMAT_EXPR",
                            format!("invalid expression `{expr_src}` in format string: {e}"),
                            str_span,
                        );
                        return Err(());
                    }
                };
                let mut sub = Parser::new(&sub_tokens);
                sub.has_own_stdin = self.has_own_stdin;
                sub.plain_floats = self.plain_floats.clone();
                let parsed = match sub.parse_expr() {
                    Ok(e) => e,
                    Err(()) => {
                        let detail = sub
                            .diags
                            .first()
                            .map(|d| d.message.clone())
                            .unwrap_or_else(|| "syntax error".to_string());
                        self.err(
                            "E_FORMAT_EXPR",
                            format!("invalid expression `{expr_src}` in format string: {detail}"),
                            str_span,
                        );
                        return Err(());
                    }
                };
                while sub.eat(&TokenKind::Semi).is_some() {}
                if !sub.at_eof() {
                    self.err(
                        "E_FORMAT_EXPR",
                        format!("unexpected trailing tokens in format expression `{expr_src}`"),
                        str_span,
                    );
                    return Err(());
                }
                let arg_id = self.alloc_id();
                out_args.push(Arg {
                    id: arg_id,
                    span: str_span,
                    name: None,
                    value: parsed,
                });
            }
        }
        Ok(out_args)
    }

    fn parse_primary_expr(&mut self) -> Result<Expr, ()> {
        let id = self.alloc_id();
        let start = self.cur_span();
        match self.peek().cloned() {
            Some(TokenKind::IntLit { value, suffix, raw }) => {
                let span = self.advance().expect("checked").span;
                Ok(Expr {
                    id,
                    span,
                    kind: ExprKind::Literal(Literal::Int { value, suffix, raw }),
                })
            }
            Some(TokenKind::FloatLit { value, suffix, raw }) => {
                let span = self.advance().expect("checked").span;
                let suffix = suffix.or_else(|| self.plain_floats.clone());
                Ok(Expr {
                    id,
                    span,
                    kind: ExprKind::Literal(Literal::Float { value, suffix, raw }),
                })
            }
            Some(TokenKind::StrLit(s)) => {
                let span = self.advance().expect("checked").span;
                Ok(Expr {
                    id,
                    span,
                    kind: ExprKind::Literal(Literal::Str(s)),
                })
            }
            Some(TokenKind::CharLit(c)) => {
                let span = self.advance().expect("checked").span;
                Ok(Expr {
                    id,
                    span,
                    kind: ExprKind::Literal(Literal::Char(c)),
                })
            }
            Some(TokenKind::KwTrue) => {
                let span = self.advance().expect("checked").span;
                Ok(Expr {
                    id,
                    span,
                    kind: ExprKind::Literal(Literal::Bool(true)),
                })
            }
            Some(TokenKind::KwFalse) => {
                let span = self.advance().expect("checked").span;
                Ok(Expr {
                    id,
                    span,
                    kind: ExprKind::Literal(Literal::Bool(false)),
                })
            }
            Some(TokenKind::Ident(s))
                if s == "matches"
                    && self
                        .tokens
                        .get(self.pos + 1)
                        .is_some_and(|t| t.kind == TokenKind::Bang && t.lexeme == "!")
                    && self.peek_at(2) == Some(&TokenKind::LParen) =>
            {
                self.advance();
                self.advance();
                self.advance();
                let scrutinee = self.with_allow_struct_lit(true, Self::parse_expr)?;
                self.expect(&TokenKind::Comma, "','")?;
                let _ = self.eat_single_pipe();
                let var_name = format!("__matches_s_{}", id.0);
                let make_var = |p: &mut Parser, sp: Span| Expr {
                    id: p.alloc_id(),
                    span: sp,
                    kind: ExprKind::Path(Path {
                        segments: vec![var_name.clone()],
                        span: sp,
                    }),
                };
                let make_lit = |p: &mut Parser, lit: Literal, sp: Span| Expr {
                    id: p.alloc_id(),
                    span: sp,
                    kind: ExprKind::Literal(lit),
                };
                let pat_to_lit = |pk: &PatternKind| -> Option<Literal> {
                    match pk {
                        PatternKind::Int { value, suffix, raw } => Some(Literal::Int {
                            value: *value,
                            suffix: suffix.clone(),
                            raw: raw.clone(),
                        }),
                        PatternKind::Char(c) => Some(Literal::Char(*c)),
                        PatternKind::Bool(b) => Some(Literal::Bool(*b)),
                        _ => None,
                    }
                };
                let mut cond: Option<Expr> = None;
                loop {
                    let pat = self.parse_pattern()?;
                    let c = if matches!(self.peek(), Some(TokenKind::DotDotEq | TokenKind::DotDot))
                    {
                        let inclusive = self.eat(&TokenKind::DotDotEq).is_some();
                        if !inclusive {
                            self.expect(&TokenKind::DotDot, "'..'")?;
                        }
                        let hi_pat = self.parse_pattern()?;
                        let psp = pat.span.merge(hi_pat.span);
                        if let (Some(lo), Some(hi)) =
                            (pat_to_lit(&pat.kind), pat_to_lit(&hi_pat.kind))
                        {
                            let lhs_v = make_var(self, psp);
                            let lo_e = make_lit(self, lo, psp);
                            let c1 = Expr {
                                id: self.alloc_id(),
                                span: psp,
                                kind: ExprKind::Binary {
                                    op: BinOp::Ge,
                                    lhs: Box::new(lhs_v),
                                    rhs: Box::new(lo_e),
                                },
                            };
                            let rhs_v = make_var(self, psp);
                            let hi_e = make_lit(self, hi, psp);
                            let hi_op = if inclusive { BinOp::Le } else { BinOp::Lt };
                            let c2 = Expr {
                                id: self.alloc_id(),
                                span: psp,
                                kind: ExprKind::Binary {
                                    op: hi_op,
                                    lhs: Box::new(rhs_v),
                                    rhs: Box::new(hi_e),
                                },
                            };
                            Expr {
                                id: self.alloc_id(),
                                span: psp,
                                kind: ExprKind::Binary {
                                    op: BinOp::AndAnd,
                                    lhs: Box::new(c1),
                                    rhs: Box::new(c2),
                                },
                            }
                        } else {
                            self.err(
                                "E_PARSE_PAT",
                                "range pattern bounds must be literals",
                                psp,
                            );
                            return Err(());
                        }
                    } else {
                        let psp = pat.span;
                        match pat.kind {
                            PatternKind::Wildcard => Expr {
                                id: self.alloc_id(),
                                span: psp,
                                kind: ExprKind::Literal(Literal::Bool(true)),
                            },
                            PatternKind::Int { value, suffix, raw } => {
                                let v = make_var(self, psp);
                                let le =
                                    make_lit(self, Literal::Int { value, suffix, raw }, psp);
                                Expr {
                                    id: self.alloc_id(),
                                    span: psp,
                                    kind: ExprKind::Binary {
                                        op: BinOp::Eq,
                                        lhs: Box::new(v),
                                        rhs: Box::new(le),
                                    },
                                }
                            }
                            PatternKind::Char(ch) => {
                                let v = make_var(self, psp);
                                let le = make_lit(self, Literal::Char(ch), psp);
                                Expr {
                                    id: self.alloc_id(),
                                    span: psp,
                                    kind: ExprKind::Binary {
                                        op: BinOp::Eq,
                                        lhs: Box::new(v),
                                        rhs: Box::new(le),
                                    },
                                }
                            }
                            PatternKind::Bool(bv) => {
                                let v = make_var(self, psp);
                                let le = make_lit(self, Literal::Bool(bv), psp);
                                Expr {
                                    id: self.alloc_id(),
                                    span: psp,
                                    kind: ExprKind::Binary {
                                        op: BinOp::Eq,
                                        lhs: Box::new(v),
                                        rhs: Box::new(le),
                                    },
                                }
                            }
                            PatternKind::Str(sv) => {
                                let v = make_var(self, psp);
                                let le = make_lit(self, Literal::Str(sv), psp);
                                Expr {
                                    id: self.alloc_id(),
                                    span: psp,
                                    kind: ExprKind::Binary {
                                        op: BinOp::Eq,
                                        lhs: Box::new(v),
                                        rhs: Box::new(le),
                                    },
                                }
                            }
                            PatternKind::Path(pp) => {
                                let v = make_var(self, psp);
                                let pe = Expr {
                                    id: self.alloc_id(),
                                    span: psp,
                                    kind: ExprKind::Path(pp),
                                };
                                Expr {
                                    id: self.alloc_id(),
                                    span: psp,
                                    kind: ExprKind::Binary {
                                        op: BinOp::Eq,
                                        lhs: Box::new(v),
                                        rhs: Box::new(pe),
                                    },
                                }
                            }
                            _ => {
                                self.err(
                                    "E_PARSE_PAT",
                                    "unsupported pattern in matches!()",
                                    psp,
                                );
                                return Err(());
                            }
                        }
                    };
                    cond = Some(match cond {
                        None => c,
                        Some(prev) => Expr {
                            id: self.alloc_id(),
                            span: prev.span.merge(c.span),
                            kind: ExprKind::Binary {
                                op: BinOp::OrOr,
                                lhs: Box::new(prev),
                                rhs: Box::new(c),
                            },
                        },
                    });
                    if self.eat_single_pipe().is_none() {
                        break;
                    }
                }
                let _ = self.eat(&TokenKind::Comma);
                let end = self.expect(&TokenKind::RParen, "')'")?;
                let span = start.merge(end);
                let let_stmt = Stmt::Tail(TailStmt::Let {
                    id: self.alloc_id(),
                    span: scrutinee.span,
                    attrs: Vec::new(),
                    is_mut: false,
                    pattern: Pattern {
                        id: self.alloc_id(),
                        span: scrutinee.span,
                        kind: PatternKind::Path(Path {
                            span: scrutinee.span,
                            segments: vec![var_name],
                        }),
                    },
                    ty: None,
                    init: scrutinee,
                });
                let cond_expr = cond.unwrap_or_else(|| Expr {
                    id: self.alloc_id(),
                    span,
                    kind: ExprKind::Literal(Literal::Bool(false)),
                });
                Ok(Expr {
                    id,
                    span,
                    kind: ExprKind::Block(Block {
                        id: self.alloc_id(),
                        span,
                        stmts: vec![let_stmt],
                        tail: Some(Box::new(TailStmt::Expr(cond_expr))),
                    }),
                })
            }
            Some(TokenKind::Ident(_)) => {
                let path = self.parse_path()?;
                let span = path.span;
                let is_upper = path
                    .segments
                    .last()
                    .and_then(|s| s.chars().next())
                    .is_some_and(|c| c.is_ascii_uppercase());
                let looks_struct_lit = self.allow_struct_lit
                    && self.is_kind(&TokenKind::LBrace)
                    && match self.peek_at(1) {
                        Some(TokenKind::RBrace) => is_upper,
                        Some(TokenKind::Ident(_)) => {
                            if is_upper {
                                matches!(
                                    self.peek_at(2),
                                    Some(TokenKind::Colon | TokenKind::Comma | TokenKind::RBrace)
                                )
                            } else {
                                matches!(self.peek_at(2), Some(TokenKind::Colon))
                            }
                        }
                        _ => false,
                    };
                if looks_struct_lit {
                    let lbrace_span = self.cur_span();
                    self.advance(); // '{'
                    self.enter_depth(lbrace_span)?;
                    let mut args = Vec::new();
                    let loop_res = (|| {
                        while !self.is_kind(&TokenKind::RBrace) && !self.at_eof() {
                            if self.depth_exceeded {
                                return Err(());
                            }
                            let (fname, fspan) = self.expect_ident()?;
                            let (val, aspan) = if self.eat(&TokenKind::Colon).is_some() {
                                let v = self.parse_expr()?;
                                let sp = fspan.merge(v.span);
                                (v, sp)
                            } else {
                                let v = Expr {
                                    id: self.alloc_id(),
                                    span: fspan,
                                    kind: ExprKind::Path(Path {
                                        segments: vec![fname.clone()],
                                        span: fspan,
                                    }),
                                };
                                (v, fspan)
                            };
                            args.push(Arg {
                                id: self.alloc_id(),
                                span: aspan,
                                name: Some(fname),
                                value: val,
                            });
                            if self.eat(&TokenKind::Comma).is_none() {
                                break;
                            }
                        }
                        self.expect(&TokenKind::RBrace, "'}'")
                    })();
                    self.leave_depth();
                    let end = loop_res?;
                    let callee = Expr {
                        id: self.alloc_id(),
                        span,
                        kind: ExprKind::Path(path),
                    };
                    self.struct_lit_exprs.insert(id);
                    return Ok(Expr {
                        id,
                        span: span.merge(end),
                        kind: ExprKind::Call {
                            callee: Box::new(callee),
                            args,
                            in_region: None,
                        },
                    });
                }
                Ok(Expr {
                    id,
                    span,
                    kind: ExprKind::Path(path),
                })
            }
            Some(TokenKind::LParen) => {
                self.advance();
                if let Some(end) = self.eat(&TokenKind::RParen) {
                    return Ok(Expr {
                        id,
                        span: start.merge(end),
                        kind: ExprKind::Unit,
                    });
                }
                self.enter_depth(start)?;
                let res = self.with_allow_struct_lit(true, |p| {
                    let first = p.parse_expr()?;
                    if p.eat(&TokenKind::Comma).is_some() {
                        let mut elems = vec![first];
                        elems.extend(p.parse_expr_list()?);
                        let end = p.expect(&TokenKind::RParen, "')'")?;
                        Ok(Expr {
                            id,
                            span: start.merge(end),
                            kind: ExprKind::Tuple(elems),
                        })
                    } else {
                        p.expect(&TokenKind::RParen, "')'")?;
                        p.paren_wrapped_exprs.insert(first.id);
                        Ok(first)
                    }
                });
                self.leave_depth();
                res
            }
            Some(TokenKind::LBracket) => {
                self.advance();
                if let Some(end) = self.eat(&TokenKind::RBracket) {
                    return Ok(Expr {
                        id,
                        span: start.merge(end),
                        kind: ExprKind::Array(Vec::new()),
                    });
                }
                self.enter_depth(start)?;
                let res = self.with_allow_struct_lit(true, |p| {
                    let first = p.parse_expr()?;
                    if p.eat(&TokenKind::Semi).is_some() {
                        let count_expr = p.parse_expr()?;
                        let end = p.expect(&TokenKind::RBracket, "']'")?;
                        let count = match &count_expr.kind {
                            ExprKind::Literal(Literal::Int { value, .. }) if *value <= 4096 => {
                                *value as usize
                            }
                            _ => {
                                p.err(
                                    "E_PARSE_ARRAY_REPEAT",
                                    "array repeat count must be an integer literal <= 4096",
                                    count_expr.span,
                                );
                                return Err(());
                            }
                        };
                        let mut elems = Vec::with_capacity(count);
                        for i in 0..count {
                            if i == 0 {
                                elems.push(first.clone());
                            } else {
                                let mut cloned = first.clone();
                                cloned.id = p.alloc_id();
                                elems.push(cloned);
                            }
                        }
                        return Ok(Expr {
                            id,
                            span: start.merge(end),
                            kind: ExprKind::Array(elems),
                        });
                    }
                    let mut elems = vec![first];
                    while p.eat(&TokenKind::Comma).is_some() {
                        if p.is_kind(&TokenKind::RBracket) {
                            break;
                        }
                        elems.push(p.parse_expr()?);
                    }
                    let end = p.expect(&TokenKind::RBracket, "']'")?;
                    Ok(Expr {
                        id,
                        span: start.merge(end),
                        kind: ExprKind::Array(elems),
                    })
                });
                self.leave_depth();
                res
            }
            Some(TokenKind::LBrace) => {
                let blk = self.parse_block()?;
                let span = blk.span;
                Ok(Expr {
                    id: blk.id,
                    span,
                    kind: ExprKind::Block(blk),
                })
            }
            Some(TokenKind::KwUnsafe) => {
                self.advance();
                let unsafe_id = self.alloc_id();
                let body = self.parse_block()?;
                let span = start.merge(body.span);
                let blk_id = self.alloc_id();
                Ok(Expr {
                    id,
                    span,
                    kind: ExprKind::Block(Block {
                        id: blk_id,
                        span,
                        stmts: vec![Stmt::Unsafe {
                            id: unsafe_id,
                            span,
                            body,
                        }],
                        tail: None,
                    }),
                })
            }
            Some(TokenKind::KwRegion) => {
                self.advance();
                let (name, name_span) = self.expect_ident()?;
                let body = self.parse_block()?;
                let span = start.merge(body.span);
                Ok(Expr {
                    id,
                    span,
                    kind: ExprKind::Region {
                        name,
                        name_span,
                        body,
                    },
                })
            }
            Some(TokenKind::KwAlloc) => {
                self.advance();
                self.expect(&TokenKind::Lt, "'<'")?;
                let ty = self.parse_type()?;
                self.expect_gt()?;
                self.expect(&TokenKind::LParen, "'('")?;
                let size = self.with_allow_struct_lit(true, Self::parse_expr)?;
                let mut end = self.expect(&TokenKind::RParen, "')'")?;
                let in_region = if self.eat(&TokenKind::KwIn).is_some() {
                    let (r, rs) = self.expect_ident()?;
                    end = rs;
                    Some(r)
                } else {
                    None
                };
                Ok(Expr {
                    id,
                    span: start.merge(end),
                    kind: ExprKind::Alloc {
                        ty,
                        size: Box::new(size),
                        in_region,
                    },
                })
            }
            Some(TokenKind::KwQreg) => {
                self.advance();
                self.expect(&TokenKind::Lt, "'<'")?;
                let dim = self.parse_const_dim()?;
                self.expect_gt()?;
                self.expect(&TokenKind::LParen, "'('")?;
                let end = self.expect(&TokenKind::RParen, "')'")?;
                Ok(Expr {
                    id,
                    span: start.merge(end),
                    kind: ExprKind::QRegNew { dim },
                })
            }
            Some(TokenKind::KwTensor) => {
                self.advance();
                self.expect(&TokenKind::Lt, "'<'")?;
                let elem_ty = self.parse_type()?;
                self.expect_gt()?;
                self.expect(&TokenKind::LBracket, "'['")?;
                let dims = self.with_allow_struct_lit(true, Self::parse_expr_list)?;
                self.expect(&TokenKind::RBracket, "']'")?;
                self.expect(&TokenKind::LParen, "'('")?;
                let args = self.with_allow_struct_lit(true, Self::parse_opt_arg_list)?;
                let end = self.expect(&TokenKind::RParen, "')'")?;
                Ok(Expr {
                    id,
                    span: start.merge(end),
                    kind: ExprKind::TensorNew {
                        elem_ty,
                        dims,
                        args,
                    },
                })
            }
            Some(TokenKind::KwMps) => {
                self.advance();
                self.expect(&TokenKind::Lt, "'<'")?;
                let elem_ty = self.parse_type()?;
                self.expect_gt()?;
                self.expect(&TokenKind::LBracket, "'['")?;
                let (length, chi) = self.with_allow_struct_lit(true, |p| {
                    let length = p.parse_expr()?;
                    p.expect(&TokenKind::Semi, "';'")?;
                    let chi = p.parse_expr()?;
                    Ok((length, chi))
                })?;
                self.expect(&TokenKind::RBracket, "']'")?;
                self.expect(&TokenKind::LParen, "'('")?;
                let args = self.with_allow_struct_lit(true, Self::parse_opt_arg_list)?;
                let end = self.expect(&TokenKind::RParen, "')'")?;
                Ok(Expr {
                    id,
                    span: start.merge(end),
                    kind: ExprKind::MpsNew {
                        elem_ty,
                        length: Box::new(length),
                        chi: Box::new(chi),
                        args,
                    },
                })
            }
            Some(TokenKind::KwContract) => {
                self.advance();
                self.expect(&TokenKind::LParen, "'('")?;
                let mut terms = vec![self.parse_contract_term()?];
                while self.eat(&TokenKind::Star).is_some() {
                    terms.push(self.parse_contract_term()?);
                }
                self.expect(&TokenKind::Arrow, "'->'")?;
                self.expect(&TokenKind::LBracket, "'['")?;
                let out_indices = if self.is_kind(&TokenKind::RBracket) {
                    Vec::new()
                } else {
                    self.parse_ident_list()?
                };
                self.expect(&TokenKind::RBracket, "']'")?;
                let end = self.expect(&TokenKind::RParen, "')'")?;
                Ok(Expr {
                    id,
                    span: start.merge(end),
                    kind: ExprKind::TensorContract { terms, out_indices },
                })
            }
            Some(TokenKind::KwIf) => self.parse_if_expr(),
            Some(TokenKind::KwMatch) => self.parse_match_expr(),
            other => {
                let found = if self.is_pipe_op() {
                    "'|>'".to_string()
                } else {
                    other
                        .map(|k| format!("{k:?}"))
                        .unwrap_or_else(|| "EOF".to_string())
                };
                let after_rest = self.pos > 0 && self.tokens.get(self.pos - 1).map(|t| &t.kind) == Some(&TokenKind::Percent);
                let hint = if after_rest && found == "Eq" { ": there is no `%=`; write `x = x % 3`" } else { "" };
                self.err(
                    "E_PARSE_EXPR",
                    format!("expected expression, found {found}{hint}"),
                    self.cur_span(),
                );
                Err(())
            }
        }
    }

    fn parse_contract_term(&mut self) -> Result<ContractTerm, ()> {
        let id = self.alloc_id();
        let (tensor, start) = self.expect_ident()?;
        self.expect(&TokenKind::LBracket, "'['")?;
        let indices = self.parse_ident_list()?;
        let end = self.expect(&TokenKind::RBracket, "']'")?;
        Ok(ContractTerm {
            id,
            span: start.merge(end),
            tensor,
            indices,
        })
    }

    fn parse_opt_arg_list(&mut self) -> Result<Vec<Arg>, ()> {
        if self.is_kind(&TokenKind::RParen) {
            return Ok(Vec::new());
        }
        self.parse_arg_list()
    }

    fn parse_arg_list(&mut self) -> Result<Vec<Arg>, ()> {
        let mut args = vec![self.parse_arg()?];
        while self.eat(&TokenKind::Comma).is_some() {
            if self.is_kind(&TokenKind::RParen) {
                break;
            }
            args.push(self.parse_arg()?);
        }
        Ok(args)
    }

    fn parse_arg(&mut self) -> Result<Arg, ()> {
        let id = self.alloc_id();
        let start = self.cur_span();
        if matches!(self.peek(), Some(TokenKind::Ident(_)))
            && self.peek_at(1) == Some(&TokenKind::Colon)
        {
            let (name, _) = self.expect_ident()?;
            self.advance(); // ':'
            let value = self.parse_expr()?;
            let span = start.merge(value.span);
            Ok(Arg {
                id,
                span,
                name: Some(name),
                value,
            })
        } else {
            let value = self.parse_expr()?;
            let span = value.span;
            Ok(Arg {
                id,
                span,
                name: None,
                value,
            })
        }
    }

    fn parse_expr_list(&mut self) -> Result<Vec<Expr>, ()> {
        let mut list = vec![self.parse_expr()?];
        while self.eat(&TokenKind::Comma).is_some() {
            list.push(self.parse_expr()?);
        }
        Ok(list)
    }
}

enum BlockItem {
    Stmt(Stmt),
    Tail(TailStmt),
}

fn is_unary_expr(expr: &Expr, paren_wrapped: &HashSet<NodeId>) -> bool {
    paren_wrapped.contains(&expr.id)
        || !matches!(
            expr.kind,
            ExprKind::Binary { .. }
                | ExprKind::Range { .. }
                | ExprKind::Cast { .. }
                | ExprKind::If { .. }
                | ExprKind::Match { .. }
                | ExprKind::ParReduce { .. }
                | ExprKind::Closure { .. }
        )
}

fn stmt_span(stmt: &Stmt) -> Span {
    match stmt {
        Stmt::Tail(ts) => match ts {
            TailStmt::Let { span, .. }
            | TailStmt::Assign { span, .. }
            | TailStmt::Return { span, .. }
            | TailStmt::Break { span, .. }
            | TailStmt::Continue { span, .. }
            | TailStmt::Invariant { span, .. }
            | TailStmt::Assert { span, .. } => *span,
            TailStmt::Expr(e) => e.span,
        },
        Stmt::ParBlock { span, .. }
        | Stmt::ParFor { span, .. }
        | Stmt::For { span, .. }
        | Stmt::While { span, .. }
        | Stmt::Unsafe { span, .. } => *span,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phase_lexer::tokenize;

    fn parse(src: &str) -> Result<Program, Vec<ParseDiag>> {
        let toks = tokenize(0, src).expect("lex");
        parse_program(&toks)
    }

    #[test]
    fn test_parse_all_five_examples() {
        let files = [
            include_str!("../../../examples/side_by_side/01_parallel_reduce/phase.ph"),
            include_str!("../../../examples/side_by_side/02_matmul_tile/phase.ph"),
            include_str!("../../../examples/side_by_side/03_graph_pagerank/phase.ph"),
            include_str!("../../../examples/side_by_side/04_mps_autodiff/phase.ph"),
            include_str!("../../../examples/side_by_side/05_vqe_hybrid/phase.ph"),
        ];
        for (i, src) in files.iter().enumerate() {
            let prog = parse(src).unwrap_or_else(|e| panic!("example {} failed: {:?}", i + 1, e));
            assert!(!prog.items.is_empty());
        }
    }

    #[test]
    fn test_rshift_generic_splitting_and_edge_cases() {
        let src = r#"
type Q = qreg<4>
type B = qbit
type Nested = Vec<qreg<2>>
type Deep = Vec<Vec<Vec<i32>>>
fn pick<@r, T: Dup>(a: &tensor<Complex<f64>>[4, 4]@r, b: &T@r) -> &T@r {
    let f = || a
    let c = 'a'
    let x = -1 as i64
    let y = (a as Foo).bar
    let z = region r2 {
        let k = alloc<f64>(8 >> 1) in r2
        k
    }
    return b
}
"#;
        let prog = parse(src).expect("edge cases parse");
        assert_eq!(prog.items.len(), 5);
    }

    #[test]
    fn test_fn_region_and_extern() {
        let src = r#"
extern "C" fn puts(s: *u8) -> i32;
extern "C" {
    fn malloc(n: usize) -> *mut u8;
    fn free(p: *mut u8);
}
fn apply(f: fn@r(&f64@r) -> f64, x: &f64@r) in r -> f64 {
    f(x)
}
"#;
        let prog = parse(src).expect("extern & fn@r parse");
        assert_eq!(prog.items.len(), 3);
    }

    #[test]
    fn test_parse_error_recovery() {
        let bad = parse("fn ok() {}\nfn broken( { }\nfn also_ok() {}\n");
        assert!(bad.is_err());

        let bad_attr = parse("#empty()\nfn f() {}\n");
        assert!(bad_attr.is_err());

        let bad_assign = parse("fn f(a: i32, b: i32) { a + b = 1 }\n");
        assert!(bad_assign.is_err());

        let ok_paren_assign = parse("fn f(mut x: i32) { (x) = 1 }\n");
        assert!(ok_paren_assign.is_ok());
    }

    #[test]
    fn test_top_level_script_single_line() {
        let prog = parse(r#"println("hi")"#).expect("single-line script parses");
        assert_eq!(prog.items.len(), 1);
        match &prog.items[0].body {
            ItemBody::Fn(f) => {
                assert_eq!(f.sig.name, "main");
                assert_eq!(f.body.stmts.len(), 1);
                assert!(f.body.tail.is_some());
            }
            other => panic!("expected synthetic fn main, got {other:?}"),
        }
    }

    #[test]
    fn test_top_level_script_with_helpers_and_loops() {
        let src = r#"
fn double(x: i64) -> i64 {
    x * 2
}
let mut sum = 0
for i in 0..5 {
    sum += double(i)
}
println("{sum}")
"#;
        let prog = parse(src).expect("multi-statement script parses");
        assert_eq!(prog.items.len(), 2);
        assert!(matches!(&prog.items[0].body, ItemBody::Fn(f) if f.sig.name == "double"));
        assert!(matches!(&prog.items[1].body, ItemBody::Fn(f) if f.sig.name == "main" && f.body.stmts.len() == 3));
    }

    #[test]
    fn test_top_level_library_module_has_no_synthetic_main() {
        let src = r#"
struct Point { x: i64, y: i64 }
fn add(a: i64, b: i64) -> i64 { a + b }
"#;
        let prog = parse(src).expect("library module parses");
        assert_eq!(prog.items.len(), 2);
        assert!(!prog
            .items
            .iter()
            .any(|it| matches!(&it.body, ItemBody::Fn(f) if f.sig.name == "main")));
    }

    #[test]
    fn test_top_level_explicit_main_unchanged() {
        let src = r#"
fn main() -> i32 {
    println("explicit")
    0
}
"#;
        let prog = parse(src).expect("explicit main parses");
        assert_eq!(prog.items.len(), 1);
        assert!(matches!(&prog.items[0].body, ItemBody::Fn(f) if f.sig.name == "main"));
    }

    #[test]
    fn test_top_level_script_with_explicit_main_fails_closed() {
        let src = r#"
println("top")
fn main() -> i32 {
    0
}
"#;
        let diags = parse(src).expect_err("mixing script statements and fn main must fail");
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "E_PARSE_TOP_LEVEL_MAIN");
        assert!(!diags[0].message.contains("Int("));
        assert!(!diags[0].message.contains("Float("));
        assert!(!diags[0].message.contains("id:"));
    }

    #[test]
    fn test_top_level_bare_return_desugars_to_zero_i32() {
        let src = r#"
let x = 1
if x == 1 {
    return
}
println("after")
"#;
        let prog = parse(src).expect("script with bare return parses");
        let main_fn = match &prog.items[0].body {
            ItemBody::Fn(f) => f,
            other => panic!("expected fn main, got {other:?}"),
        };
        assert_eq!(main_fn.body.stmts.len(), 3);
        match &main_fn.body.stmts[1] {
            Stmt::Tail(TailStmt::Expr(Expr {
                kind: ExprKind::If { then_block, .. },
                ..
            })) => {
                let ret_stmt = then_block
                    .stmts
                    .first()
                    .and_then(|s| match s {
                        Stmt::Tail(ts) => Some(ts),
                        _ => None,
                    })
                    .or(then_block.tail.as_deref())
                    .expect("expected return inside then_block");
                match ret_stmt {
                    TailStmt::Return {
                        value:
                            Some(Expr {
                                kind:
                                    ExprKind::Literal(Literal::Int {
                                        value: 0,
                                        suffix: Some(suf),
                                        ..
                                    }),
                                ..
                            }),
                        ..
                    } => {
                        assert_eq!(suf, "i32");
                    }
                    other => panic!("expected rewritten return 0i32, got {other:?}"),
                }
            }
            other => panic!("expected if statement, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_const_array_lengths() {
        let src = r#"
const MAX_LIGHTS: i64 = 16
const EXTRA: i64 = 4
struct Scene {
    lights: [f32; MAX_LIGHTS],
    combined: [f32; MAX_LIGHTS + EXTRA],
    scaled: [f32; MAX_LIGHTS * 2],
}
fn take_ref(a: &[f32; MAX_LIGHTS]) -> usize { 0 }
"#;
        let prog = parse(src).expect("const array lengths should parse");
        assert_eq!(prog.items.len(), 4);
    }

    #[test]
    fn test_parse_bitwise_not_tilde_desugars_to_unary_not() {
        let src = r#"
fn mask(w: u64, x: u64) -> u64 {
    let a: u64 = (~(w | x)) & 0xFFu64
    let b: u64 = ~~a
    b
}
"#;
        let prog = parse(src).expect("~ bitwise NOT parses");
        let f = match &prog.items[0].body {
            ItemBody::Fn(f) => f,
            other => panic!("expected fn, got {other:?}"),
        };
        assert_eq!(f.body.stmts.len(), 2);
        // First let init is (~(w | x)) & 0xFFu64
        match &f.body.stmts[0] {
            Stmt::Tail(TailStmt::Let {
                init:
                    Expr {
                        kind: ExprKind::Binary { op: BinOp::BitAnd, lhs, .. },
                        ..
                    },
                ..
            }) => {
                assert!(matches!(
                    lhs.kind,
                    ExprKind::Unary {
                        op: UnaryOp::Not,
                        ..
                    }
                ));
            }
            other => panic!("expected BitAnd with UnaryOp::Not lhs, got {other:?}"),
        }
        // Second let init is ~~a -> UnaryOp::Not(UnaryOp::Not(a))
        match &f.body.stmts[1] {
            Stmt::Tail(TailStmt::Let {
                init:
                    Expr {
                        kind:
                            ExprKind::Unary {
                                op: UnaryOp::Not,
                                expr: inner,
                            },
                        ..
                    },
                ..
            }) => {
                assert!(matches!(
                    inner.kind,
                    ExprKind::Unary {
                        op: UnaryOp::Not,
                        ..
                    }
                ));
            }
            other => panic!("expected nested UnaryOp::Not, got {other:?}"),
        }
        // #~[no_prelude] must NOT parse as an inner attribute
        assert!(parse("#~[no_prelude]\nfn f() {}").is_err());
    }

    #[test]
    fn test_parse_loop_desugars_to_while_true() {
        let src = r#"
fn run(mut n: i64) -> i64 {
    loop {
        if n <= 0 {
            break
        }
        n -= 1
    }
    loop
    {
        break
    }
    n
}
"#;
        let prog = parse(src).expect("loop {} parses inside fn");
        let f = match &prog.items[0].body {
            ItemBody::Fn(f) => f,
            other => panic!("expected fn, got {other:?}"),
        };
        assert_eq!(f.body.stmts.len(), 2);
        for stmt in &f.body.stmts {
            match stmt {
                Stmt::While { cond, .. } => {
                    assert!(matches!(cond.kind, ExprKind::Literal(Literal::Bool(true))));
                }
                other => panic!("expected desugared Stmt::While, got {other:?}"),
            }
        }

        // Top-level script loop {} desugars into synthetic main
        let script = parse("let mut i = 0\nloop { if i == 3 { break }\ni += 1 }\n")
            .expect("top-level loop {} parses");
        match &script.items[0].body {
            ItemBody::Fn(f) => {
                assert_eq!(f.sig.name, "main");
                assert!(matches!(
                    &f.body.stmts[1],
                    Stmt::While {
                        cond: Expr {
                            kind: ExprKind::Literal(Literal::Bool(true)),
                            ..
                        },
                        ..
                    }
                ));
            }
            other => panic!("expected synthetic fn main, got {other:?}"),
        }

        // Contextual: `loop` not followed by `{` still works as an identifier
        let ident_prog = parse("fn f() -> i64 { let loop = 41\n loop + 1 }")
            .expect("identifier named `loop` still parses");
        assert_eq!(ident_prog.items.len(), 1);
    }

    #[test]
    fn test_parse_byte_literals_in_expr_and_match() {
        let src = r"
const NL: u8 = b'\n'
fn classify(c: u8) -> i64 {
    if c == b' ' || c == b'\t' || c == b'\r' {
        return 1
    }
    match c {
        b'\0' => 0,
        b'\\' => 2,
        b'\'' => 3,
        _ => 4,
    }
}
";
        let prog = parse(src).expect("byte literals parse in const, expr, and match");
        assert_eq!(prog.items.len(), 2);
        match &prog.items[0].body {
            ItemBody::Const { value, .. } => {
                assert!(matches!(
                    &value.kind,
                    ExprKind::Literal(Literal::Int {
                        value: 10,
                        suffix: Some(s),
                        ..
                    }) if s == "u8"
                ));
            }
            other => panic!("expected const NL = b'\\n', got {other:?}"),
        }
    }

    #[test]
    fn test_parse_array_repeat_syntax() {
        let src = r#"
fn make_bufs() -> i64 {
    let empty: [u8; 0] = []
    let zero_rep = [0u8; 0]
    let tmp = [0u8; 24]
    let big: [u8; 2048] = [0u8; 2048]
    let list = [1, 2, 3,]
    0
}
"#;
        let prog = parse(src).expect("array repeat and list literals parse");
        let f = match &prog.items[0].body {
            ItemBody::Fn(f) => f,
            other => panic!("expected fn, got {other:?}"),
        };
        assert_eq!(f.body.stmts.len(), 5);
        // tmp = [0u8; 24]
        match &f.body.stmts[2] {
            Stmt::Tail(TailStmt::Let {
                init: Expr {
                    kind: ExprKind::Array(elems),
                    ..
                },
                ..
            }) => {
                assert_eq!(elems.len(), 24);
                assert_ne!(elems[0].id, elems[1].id);
            }
            other => panic!("expected Array(24), got {other:?}"),
        }
        // big = [0u8; 2048]
        match &f.body.stmts[3] {
            Stmt::Tail(TailStmt::Let {
                init: Expr {
                    kind: ExprKind::Array(elems),
                    ..
                },
                ..
            }) => {
                assert_eq!(elems.len(), 2048);
            }
            other => panic!("expected Array(2048), got {other:?}"),
        }
        // Reject repeat count > 4096 and non-literal counts
        assert!(parse("fn f() { let a = [0u8; 4097] }").is_err());
        assert!(parse("fn f(n: usize) { let a = [0u8; n] }").is_err());
    }

    #[test]
    fn test_parse_matches_macro() {
        let src = r"
fn classify(b: u8) -> bool {
    let a = matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F')
    let ws = matches!(b, | b' ' | b'\t' | b'\n' | b'\r',)
    let excl = matches!(b, 0u8..10u8)
    let wild = matches!(b, _)
    a || ws || excl || wild
}
";
        let prog = parse(src).expect("matches!() macro parses");
        let f = match &prog.items[0].body {
            ItemBody::Fn(f) => f,
            other => panic!("expected fn, got {other:?}"),
        };
        assert_eq!(f.body.stmts.len(), 4);
        match &f.body.stmts[0] {
            Stmt::Tail(TailStmt::Let {
                init: Expr {
                    kind: ExprKind::Block(blk),
                    ..
                },
                ..
            }) => {
                assert_eq!(blk.stmts.len(), 1);
                assert!(blk.tail.is_some());
            }
            other => panic!("expected desugared Block for matches!(), got {other:?}"),
        }
        // `matches~(...)` must NOT trigger matches!()
        assert!(parse("fn f(b: u8) -> bool { matches~(b, 1) }").is_err());
        // Non-literal range bounds must fail closed
        assert!(parse("fn f(b: u8, lo: u8, hi: u8) -> bool { matches!(b, lo..=hi) }").is_err());
    }

    #[test]
    fn test_parse_match_or_and_range_patterns() {
        let src = r"
fn classify_no_range(x: i64) -> i64 {
    match x {
        1 | 2 | 3 => 10,
        | 4 | 5 => 20,
        _ => 0,
    }
}

fn classify_range(b: u8) -> i64 {
    match b {
        b'0'..=b'9' => 1,
        b'a'..=b'z' | b'A'..=b'Z' => 2,
        0u8..32u8 => 3,
        b'_' => 4,
        _ => 0,
    }
}
";
        let prog = parse(src).expect("match | and ..=/.. patterns parse");
        assert_eq!(prog.items.len(), 2);
        // First fn has no range patterns -> stays ExprKind::Match with expanded arms (3 + 2 + 1 = 6)
        match &prog.items[0].body {
            ItemBody::Fn(f) => match f.body.tail.as_deref() {
                Some(TailStmt::Expr(Expr {
                    kind: ExprKind::Match { arms, .. },
                    ..
                })) => {
                    assert_eq!(arms.len(), 6);
                }
                other => panic!("expected ExprKind::Match with 6 arms, got {other:?}"),
            },
            other => panic!("expected fn, got {other:?}"),
        }
        // Second fn has range patterns -> desugars to Block with let + if/else chain
        match &prog.items[1].body {
            ItemBody::Fn(f) => match f.body.tail.as_deref() {
                Some(TailStmt::Expr(Expr {
                    kind: ExprKind::Block(blk),
                    ..
                })) => {
                    assert_eq!(blk.stmts.len(), 1);
                    assert!(matches!(
                        blk.tail.as_deref(),
                        Some(TailStmt::Expr(Expr {
                            kind: ExprKind::If { .. },
                            ..
                        }))
                    ));
                }
                other => panic!("expected desugared Block(if-chain), got {other:?}"),
            },
            other => panic!("expected fn, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_typed_closures() {
        let src = r#"
fn closures() -> i64 {
    let f0 = || -> i64 { 1 }
    let f1 = |x: i64| x + 1
    let f2 = |x: i64, y: i64| -> i64 { x + y }
    let f3 = |x: i64,| -> i64 { x }
    0
}
"#;
        let prog = parse(src).expect("typed closures parse");
        let f = match &prog.items[0].body {
            ItemBody::Fn(f) => f,
            other => panic!("expected fn, got {other:?}"),
        };
        assert_eq!(f.body.stmts.len(), 4);
        match &f.body.stmts[2] {
            Stmt::Tail(TailStmt::Let {
                init: Expr {
                    kind: ExprKind::Closure { params, .. },
                    ..
                },
                ..
            }) => {
                assert_eq!(params.len(), 2);
                assert_eq!(params[0].name, "x");
                assert_eq!(params[1].name, "y");
            }
            other => panic!("expected Closure with 2 params, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_multiline_and_or_plus() {
        let src = r#"
fn check(a: i64, b: i64, c: i64) -> i64
    requires a > 0
    && b > 0
    && c > 0
{
    let ok = a > 1
        && b > 1
        || c > 1
    let sum = a
        + b
        + c
    if ok { sum } else { 0 }
}
"#;
        let prog = parse(src).expect("multiline && / || / + parse cleanly");
        assert_eq!(prog.items.len(), 1);
    }

    #[test]
    fn test_parse_struct_literals_and_shorthand() {
        let src = r#"
struct Point { x: i64, y: i64 }
struct Empty {}
fn make(y: i64) -> Point {
    let e = Empty {}
    let p = Point { x: 1, y }
    Point {
        y: p.y + 1,
        x: p.x
    }
}
"#;
        let prog = parse(src).expect("struct literals and shorthand parse cleanly");
        assert_eq!(prog.items.len(), 3);
        let f = match &prog.items[2].body {
            ItemBody::Fn(f) => f,
            other => panic!("expected fn, got {other:?}"),
        };
        match &f.body.stmts[1] {
            Stmt::Tail(TailStmt::Let {
                init:
                    Expr {
                        kind: ExprKind::Call { args, .. },
                        ..
                    },
                ..
            }) => {
                assert_eq!(args.len(), 2);
                assert_eq!(args[0].name.as_deref(), Some("x"));
                assert_eq!(args[1].name.as_deref(), Some("y"));
            }
            other => panic!("expected struct lit desugared to named Call, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_if_let_and_else_if_let() {
        let src = r#"
enum Maybe { Some(i64), None }
fn pick(a: Maybe, b: Maybe, flag: bool) -> i64 {
    let v1 = if let Maybe::Some(x) = a { x } else { 0 }
    let v2 = if flag {
        10
    } else if let Maybe::Some(y) = b {
        y
    } else {
        20
    }
    if let Maybe::Some(z) = a {
        z + v1 + v2
    } else if let Maybe::Some(w) = b {
        w
    } else {
        0
    }
}
"#;
        let prog = parse(src).expect("if let and else if let parse cleanly");
        assert_eq!(prog.items.len(), 2);
    }

    #[test]
    fn test_parse_pipe_operator_desugaring_and_chaining() {
        let src = r#"
fn double(x: i64) -> i64 { x * 2 }
fn add(x: i64, y: i64) -> i64 { x + y }
fn clamp(x: i64, lo: i64, hi: i64) -> i64 {
    if x < lo { lo } else if x > hi { hi } else { x }
}
fn run(a: i64) -> i64 {
    let r1 = a |> double
    let r2 = a |> add(2)
    let r3 = a |> double |> add(2) |> clamp(0, 100)
    let r4 = a + 1
        |> double
        |> add(3)
        |> |v| v * 2
        |> |v: i64| v - 1
    let ok = a |> double == 10 && a |> add(1) > 0 || a |> double < 0
    let bits = (a | 1) |> double
    let m = match a |> clamp(0, 2) {
        0 | 1 => a |> double,
        _ => a |> add(5),
    } |> add(1)
    let c = if ok { r1 + r2 + r3 + r4 + bits + m } else { 0 } |> double
    c
}
"#;
        let prog = parse(src).expect("pipe operator expressions parse cleanly");
        assert_eq!(prog.items.len(), 4);
        let run_fn = match &prog.items[3].body {
            ItemBody::Fn(f) => f,
            other => panic!("expected fn run, got {other:?}"),
        };
        // r1: a |> double -> double(a)
        match &run_fn.body.stmts[0] {
            Stmt::Tail(TailStmt::Let {
                init:
                    Expr {
                        kind: ExprKind::Call { callee, args, .. },
                        ..
                    },
                ..
            }) => {
                assert!(matches!(&callee.kind, ExprKind::Path(p) if p.as_joined() == "double"));
                assert_eq!(args.len(), 1);
                assert!(matches!(&args[0].value.kind, ExprKind::Path(p) if p.as_joined() == "a"));
            }
            other => panic!("expected Call double(a), got {other:?}"),
        }
        // r2: a |> add(2) -> add(a, 2)
        match &run_fn.body.stmts[1] {
            Stmt::Tail(TailStmt::Let {
                init:
                    Expr {
                        kind: ExprKind::Call { callee, args, .. },
                        ..
                    },
                ..
            }) => {
                assert!(matches!(&callee.kind, ExprKind::Path(p) if p.as_joined() == "add"));
                assert_eq!(args.len(), 2);
                assert!(matches!(&args[0].value.kind, ExprKind::Path(p) if p.as_joined() == "a"));
                assert!(matches!(
                    &args[1].value.kind,
                    ExprKind::Literal(Literal::Int { value: 2, .. })
                ));
            }
            other => panic!("expected Call add(a, 2), got {other:?}"),
        }
        // r3: a |> double |> add(2) |> clamp(0, 100) -> clamp(add(double(a), 2), 0, 100)
        match &run_fn.body.stmts[2] {
            Stmt::Tail(TailStmt::Let {
                init:
                    Expr {
                        kind: ExprKind::Call { callee, args, .. },
                        ..
                    },
                ..
            }) => {
                assert!(matches!(&callee.kind, ExprKind::Path(p) if p.as_joined() == "clamp"));
                assert_eq!(args.len(), 3);
                match &args[0].value.kind {
                    ExprKind::Call {
                        callee: c2,
                        args: a2,
                        ..
                    } => {
                        assert!(matches!(&c2.kind, ExprKind::Path(p) if p.as_joined() == "add"));
                        assert_eq!(a2.len(), 2);
                        assert!(matches!(
                            &a2[0].value.kind,
                            ExprKind::Call { callee: c1, args: a1, .. }
                                if matches!(&c1.kind, ExprKind::Path(p) if p.as_joined() == "double")
                                    && a1.len() == 1
                        ));
                    }
                    other => panic!("expected nested add(double(a), 2), got {other:?}"),
                }
            }
            other => panic!("expected clamp(...), got {other:?}"),
        }
    }

    #[test]
    fn test_parse_pipe_closure_scoping_and_qualified_calls() {
        let src = r#"
fn run(x: i64) -> i64 {
    let v = 10
    let a = x |> |v| v + 1 |> add(v)
    let b = x |> math::abs |> obj.scale(2) |> obj.cb |> fns[0]
    let c = x |> |_| 42
    let d = x |> (|k| k > 0 && k < 10)
    a + b + c
}
"#;
        let prog = parse(src).expect("pipe closures, scoping, qualified/method/index calls parse");
        let f = match &prog.items[0].body {
            ItemBody::Fn(f) => f,
            other => panic!("expected fn run, got {other:?}"),
        };
        // `x |> |v| v + 1 |> add(v)` must be `add({ let v = x; v + 1 }, v)` (no shadowing leak)
        match &f.body.stmts[1] {
            Stmt::Tail(TailStmt::Let {
                init:
                    Expr {
                        kind: ExprKind::Call { callee, args, .. },
                        ..
                    },
                ..
            }) => {
                assert!(matches!(&callee.kind, ExprKind::Path(p) if p.as_joined() == "add"));
                assert_eq!(args.len(), 2);
                assert!(matches!(&args[0].value.kind, ExprKind::Block(_)));
                assert!(matches!(&args[1].value.kind, ExprKind::Path(p) if p.as_joined() == "v"));
            }
            other => panic!("expected add(Block, v), got {other:?}"),
        }
    }

    #[test]
    fn test_parse_pipe_fail_closed_diagnostics() {
        let cases = [
            ("fn f(x: i64) -> i64 { x |> 42 }", "E_PARSE_PIPE"),
            ("fn f(x: i64) -> i64 { x |> g + 1 }", "E_PARSE_PIPE"),
            ("fn f(x: i64) -> i64 { x |> || 1 }", "E_PARSE_PIPE"),
            ("fn f(x: i64) -> i64 { x |> |a, b| a + b }", "E_PARSE_PIPE"),
            ("fn f(x: i64) -> i64 { x |> (|a, b| a + b) }", "E_PARSE_PIPE"),
            (
                "struct P { x: i64, y: i64 }\nfn f(a: i64) -> P { a |> P { x: 1, y: 2 } }",
                "E_PARSE_PIPE",
            ),
            ("fn f(x: i64) -> i64 { x |> \"hi\" }", "E_PARSE_PIPE"),
            ("fn f() -> i64 { |> g }", "E_PARSE_EXPR"),
            ("fn f(x: i64) -> i64 { x |> }", "E_PARSE_EXPR"),
        ];
        for (src, expected_code) in cases {
            let diags = parse(src).expect_err(&format!("expected failure for: {src}"));
            assert!(
                diags.iter().any(|d| d.code == expected_code),
                "for `{src}`, expected {expected_code}, got {diags:?}"
            );
            for d in &diags {
                assert!(!d.message.contains("Int("));
                assert!(!d.message.contains("Float("));
                assert!(!d.message.contains("id:"));
            }
        }
    }

    #[test]
    fn test_struct_lit_disallowed_in_control_flow_headers() {
        let src = r#"
const DFA_MAX_REGS: usize = 64usize
const MAX_ITEMS: usize = 16usize
const FLAG: i64 = 1

fn control_headers(n_re: usize, mut k: usize) -> usize
    requires n_re <= DFA_MAX_REGS
{
    let limit_re: usize = if n_re < DFA_MAX_REGS { n_re } else { DFA_MAX_REGS }
    let limit_else: usize = if n_re == 0usize {
        0usize
    } else if n_re < DFA_MAX_REGS {
        n_re
    } else {
        DFA_MAX_REGS
    }
    let mut acc: usize = 0usize
    while k < DFA_MAX_REGS {
        acc += k
        k += 1usize
    }
    for x in 0usize..MAX_ITEMS {
        acc += x
    }
    for y in MAX_ITEMS {
        acc += y
    }
    par for z in 0usize..MAX_ITEMS {
        acc += z
    }
    let red: usize = par reduce(+, 0usize) for i in 0usize..MAX_ITEMS { i }
    let m: usize = match FLAG {
        1 => limit_re,
        _ => limit_else,
    }
    acc + red + m
}
"#;
        let prog = parse(src).expect("uppercase constants in if/else-if/while/for/match headers parse");
        assert_eq!(prog.items.len(), 4);
        let f = match &prog.items[3].body {
            ItemBody::Fn(f) => f,
            other => panic!("expected fn, got {other:?}"),
        };
        // First statement must be `let limit_re = if n_re < DFA_MAX_REGS { n_re } else { DFA_MAX_REGS }`
        match &f.body.stmts[0] {
            Stmt::Tail(TailStmt::Let {
                init:
                    Expr {
                        kind: ExprKind::If { cond, then_block, else_branch },
                        ..
                    },
                ..
            }) => {
                assert!(matches!(
                    &cond.kind,
                    ExprKind::Binary {
                        op: BinOp::Lt,
                        rhs,
                        ..
                    } if matches!(&rhs.kind, ExprKind::Path(p) if p.as_joined() == "DFA_MAX_REGS")
                ));
                assert!(then_block.tail.is_some());
                assert!(else_branch.is_some());
            }
            other => panic!("expected Let(If(n_re < DFA_MAX_REGS)), got {other:?}"),
        }
    }

    #[test]
    fn test_parenthesized_and_delimited_struct_lit_in_conditions() {
        let src = r#"
struct Point { x: i64, y: i64 }
const LIMIT: i64 = 10

fn check_pt(p: Point) -> bool { p.x == 1 }

fn test_parens(y: i64, arr: &[i64]) -> Point {
    let mut sum: i64 = 0
    if (Point { x: 1, y: 2 }).x == 1 {
        sum += 1
    } else if (Point { x: 2, y }).x < LIMIT {
        sum += 2
    }
    if check_pt(Point { x: 1, y }) && arr[(Point { x: 0, y: 1 }).x] < LIMIT {
        sum += 3
    }
    if [Point { x: 1, y: 2 }][0].x == 1 && { let q = Point { x: 1, y }; q.x == 1 } {
        sum += 4
    }
    while (Point { x: sum, y }).x < LIMIT {
        sum += 1
    }
    let m: i64 = match (Point { x: sum, y }).x {
        1 => 10,
        _ => 20,
    }
    let _p = Point { x: m, y }
    if m == 10 {
        return Point { x: 1, y }
    }
    Point { x: sum, y }
}
"#;
        let prog = parse(src).expect("parenthesized and delimited struct literals in headers parse");
        assert_eq!(prog.items.len(), 4);
        // Unparenthesized struct literals directly in control-flow headers must fail closed.
        let bad_cases = [
            "struct Point { x: i64, y: i64 }\nfn f() -> i64 { if Point { x: 1, y: 2 }.x == 1 { 1 } else { 0 } }",
            "struct Point { x: i64, y: i64 }\nfn f() { while Point { x: 1, y: 2 }.x == 1 { break } }",
            "struct Point { x: i64, y: i64 }\nfn f() { for i in Point { x: 1, y: 2 }.x { break } }",
            "struct Point { x: i64, y: i64 }\nfn f() -> i64 { match Point { x: 1, y: 2 }.x { _ => 0 } }",
        ];
        for bad in bad_cases {
            assert!(
                parse(bad).is_err(),
                "expected unparenthesized struct literal in header to fail: {bad}"
            );
        }
    }

    #[test]
    fn test_if_let_and_top_level_while_with_uppercase_const() {
        let src = r#"
enum Maybe { Some(i64), None }
const DEFAULT_OPT: Maybe = Maybe::None
const LIMIT: i64 = 4

fn use_if_let(a: Maybe) -> i64 {
    let v = if let Maybe::Some(x) = DEFAULT_OPT {
        x
    } else if let Maybe::Some(y) = a {
        y
    } else {
        0
    }
    v
}

let mut i: i64 = 0
while i < LIMIT {
    i += 1
}
"#;
        let prog = parse(src).expect("if let and top-level while with uppercase const parse");
        assert!(prog.items.len() >= 4);
    }

    #[test]
    fn test_use_std_soa_paths_and_soa_table_keyword_preserved() {
        let src = r#"
use std::soa;
use std::soa::{SoaF64, soa_sum};
use std::soa::soa_len;
use std::soa
#inline
fn helper(x: i64) -> i64 { x }
soa table Particles { x: f64, y: f64 }
"#;
        let prog = parse(src).expect("use std::soa forms and soa table should parse cleanly");
        assert_eq!(prog.items.len(), 6);

        match &prog.items[0].body {
            ItemBody::Use(up) => {
                assert_eq!(up.path.segments, vec!["std", "soa"]);
                assert_eq!(up.group, None);
            }
            other => panic!("expected Use(std::soa), got {other:?}"),
        }
        match &prog.items[1].body {
            ItemBody::Use(up) => {
                assert_eq!(up.path.segments, vec!["std", "soa"]);
                assert_eq!(
                    up.group,
                    Some(vec!["SoaF64".to_string(), "soa_sum".to_string()])
                );
            }
            other => panic!("expected Use(std::soa::{{...}}), got {other:?}"),
        }
        match &prog.items[2].body {
            ItemBody::Use(up) => {
                assert_eq!(up.path.segments, vec!["std", "soa", "soa_len"]);
                assert_eq!(up.group, None);
            }
            other => panic!("expected Use(std::soa::soa_len), got {other:?}"),
        }
        match &prog.items[3].body {
            ItemBody::Use(up) => {
                assert_eq!(up.path.segments, vec!["std", "soa"]);
                assert_eq!(up.group, None);
            }
            other => panic!("expected newline-terminated Use(std::soa), got {other:?}"),
        }
        assert!(matches!(&prog.items[4].body, ItemBody::Fn(_)));
        assert!(matches!(&prog.items[5].body, ItemBody::SoaTable(t) if t.name == "Particles"));

        assert!(
            parse("use std::soa foo;\nfn main() -> i64 { 0 }\n").is_err(),
            "trailing garbage after use std::soa must fail closed"
        );
    }

    #[test]
    fn test_parse_const_fn_and_forward_const_match_fold() {
        let src = r#"
const fn kind(n: i64) -> i64 { match n { LIMIT => 10i64, -2 => 30i64, _ => 20i64 } }
const X: i64 = kind(5i64)
const Y: i64 = kind(4i64)
const Z: i64 = kind(-2i64)
const LIMIT: i64 = 4i64
fn main() { print_i64(X); print_i64(Y); print_i64(Z) }
"#;
        let tokens = tokenize(0, src).expect("lex ok");
        let prog = parse_program(&tokens).expect("parse ok");
        let mut vals = std::collections::HashMap::new();
        for item in &prog.items {
            if let ItemBody::Const { name, value, .. } = &item.body {
                if let ExprKind::Literal(Literal::Int { value: v, .. }) = &value.kind {
                    vals.insert(name.as_str(), *v);
                }
            }
        }
        assert_eq!(vals.get("X"), Some(&20));
        assert_eq!(vals.get("Y"), Some(&10));
        assert_eq!(vals.get("Z"), Some(&30));
        assert_eq!(vals.get("LIMIT"), Some(&4));
    }

    #[test]
    fn test_w441_match_str_pattern() {
        let src = r#"
fn classify(unit: str) -> i64 {
    match unit {
        "C" | "c" => 1
        "F" => 2
        "" => 3
        "a\nb\t\"\\\0" => 4
        _ => 0
    }
}

fn check_matches(s: str) -> bool {
    matches!(s, "yes" | "y" | "")
}

fn comma_and_pipe(s: str) -> i64 {
    match s {
        | "one" | "1" => 1,
        "two" => 2,
        other => 0,
    }
}

fn tuple_str(a: str, b: str) -> i64 {
    match (a, b) {
        ("C", "F") => 1
        _ => 0
    }
}
"#;
        let prog = parse(src).expect("string match patterns and matches!() must parse");
        assert_eq!(prog.items.len(), 4);

        // Verify exact AST PatternKind::Str variants produced in `classify`
        let ItemBody::Fn(f) = &prog.items[0].body else {
            panic!("expected fn classify");
        };
        let Some(TailStmt::Expr(Expr {
            kind: ExprKind::Match { arms, .. },
            ..
        })) = f.body.tail.as_deref()
        else {
            panic!("expected match tail expr");
        };
        assert_eq!(arms.len(), 6, "or-pattern expands to 2 arms + 4 arms");
        assert_eq!(arms[0].pattern.kind, PatternKind::Str("C".to_string()));
        assert_eq!(arms[1].pattern.kind, PatternKind::Str("c".to_string()));
        assert_eq!(arms[2].pattern.kind, PatternKind::Str("F".to_string()));
        assert_eq!(arms[3].pattern.kind, PatternKind::Str("".to_string()));
        assert_eq!(
            arms[4].pattern.kind,
            PatternKind::Str("a\nb\t\"\\\0".to_string())
        );
        assert_eq!(arms[5].pattern.kind, PatternKind::Wildcard);

        // Range patterns over strings must remain rejected
        assert!(
            parse("fn bad(s: str) -> i64 { match s { \"a\"..=\"z\" => 1, _ => 0 } }").is_err(),
            "string range pattern must fail closed"
        );
    }

    #[test]
    fn test_parse_for_enumerate_and_errors() {
        let src = r#"
fn demo(xs: &[i64], ys: &[i64]) -> i64 {
    let mut acc = 0
    #unroll(2)
    for (i, x) in xs {
        for (j, y,) in ys {
            acc = acc + i + j + x + y
        }
    }
    for (_, x) in xs {
        acc = acc + x
    }
    for (i, _) in xs {
        acc = acc + i
    }
    for (_, _) in xs {
        acc = acc + 1
    }
    acc
}
"#;
        let prog = parse(src).expect("for (i, x) variants must parse");
        let ItemBody::Fn(f) = &prog.items[0].body else {
            panic!("expected fn demo");
        };
        assert_eq!(f.body.stmts.len(), 5);
        // First stmt is first-class Stmt::For with pair_var = Some((_, "i", _)) and var = "x"
        let Stmt::For {
            attrs,
            var,
            pair_var,
            body,
            ..
        } = &f.body.stmts[1]
        else {
            panic!("expected Stmt::For for `for (i, x)`");
        };
        assert_eq!(attrs.len(), 1, "loop attribute must be preserved on Stmt::For");
        assert_eq!(var, "x");
        assert!(matches!(pair_var, Some((_, pv, _)) if pv == "i"));
        // Inner `for (j, y,) in ys` must also carry pair_var = Some((_, "j", _)) and var = "y"
        let Stmt::For {
            var: inner_var,
            pair_var: inner_pv,
            ..
        } = &body.stmts[0]
        else {
            panic!("expected nested Stmt::For for `for (j, y)`");
        };
        assert_eq!(inner_var, "y");
        assert!(matches!(inner_pv, Some((_, pv, _)) if pv == "j"));
        // `for (_, x)` skips pair_var and emits plain Stmt::For
        assert!(matches!(&f.body.stmts[2], Stmt::For { var, pair_var: None, .. } if var == "x"));
        // `for (i, _)` keeps pair_var and binds elem to `_`
        assert!(matches!(
            &f.body.stmts[3],
            Stmt::For {
                var,
                pair_var: Some((_, pv, _)),
                ..
            } if var == "_" && pv == "i"
        ));
        // `for (_, _)` skips pair_var and emits plain Stmt::For
        assert!(matches!(&f.body.stmts[4], Stmt::For { var, pair_var: None, .. } if var == "_"));

        // Top-level script support
        assert!(
            parse("let xs = [1, 2, 3]\nfor (i, x) in xs { println(\"{i}:{x}\") }\n").is_ok(),
            "top-level script for (i, x) must parse"
        );

        // Fail-closed negative cases
        let bad_cases = [
            "fn f(xs: &[i64]) { for () in xs {} }",
            "fn f(xs: &[i64]) { for (x) in xs {} }",
            "fn f(xs: &[i64]) { for (x,) in xs {} }",
            "fn f(xs: &[i64]) { for (a, b, c) in xs {} }",
            "fn f(xs: &[i64]) { for (1, x) in xs {} }",
            "fn f(xs: &[i64]) { for ((a, b), x) in xs {} }",
            "fn f(xs: &[i64]) { for (x, x) in xs {} }",
            "fn f(xs: &[i64]) { par for (i, x) in xs {} }",
            "fn f(xs: &[i64]) { for (i, x) xs {} }",
        ];
        for bad in bad_cases {
            let res = parse(bad);
            assert!(res.is_err(), "expected parse error for `{bad}`");
        }
    }

    #[test]
    fn return_unsafe_expr_parses() {
        let src = r#"
extern "C" { fn abs(x: i32) -> i32; }
fn three() -> i32 { return unsafe { abs(-3i32) } }
fn four(go: bool) -> i32 {
  if go { return unsafe { abs(-4i32) } }
  let v = unsafe { abs(-5i32) }
  v
}
pub fn main() -> i32 { println("{three()} {four(true)}"); 0i32 }
"#;
        let file = parse(src).expect("return unsafe { ... } must parse");
        let ItemBody::Fn(three) = &file.items[1].body else {
            panic!("expected fn three");
        };
        let Some(TailStmt::Return {
            value: Some(val), ..
        }) = three.body.tail.as_deref()
        else {
            panic!("expected return tail in three");
        };
        match &val.kind {
            ExprKind::Block(blk) => {
                assert_eq!(blk.stmts.len(), 1);
                assert!(matches!(blk.stmts[0], Stmt::Unsafe { .. }));
                assert!(blk.tail.is_none());
            }
            other => panic!("expected ExprKind::Block wrapping Stmt::Unsafe, got {other:?}"),
        }
    }

    #[test]
    fn lowercase_struct_name_in_condition_and_literal() {
        let src = r#"
copy struct step { kind: i64, out: i64 }
fn main() {
  let mut step = 5i64
  if 6i64 < step { print_i64(0i64) } else { print_i64(1i64) }
  while 4i64 < step { print_i64(2i64)
    step = 2i64 }
  for i in 1i64..step { print_i64(i + 2i64) }
  print_i64(step { kind: 7i64, out: 1i64 }.kind)
}
"#;
        assert!(
            parse(src).is_ok(),
            "lowercase struct name in condition and field-annotated literal must parse"
        );
    }

    #[test]
    fn one_line_and_multi_method_impl_blocks_parse() {
        let src = r#"
struct Cur { rest: &[i64] }
impl Cur { fn step(&mut self) { self.rest = &self.rest[1usize..self.rest.len] } }
struct H { n: i64 }
impl H { fn get(&self) -> i64 { self.n } fn set(&mut self, x: i64) { self.n = x } }
"#;
        let file = parse(src).expect("impl blocks must parse");
        let fns: Vec<&str> = file
            .items
            .iter()
            .filter_map(|it| match &it.body {
                ItemBody::Fn(f) => Some(f.sig.name.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(fns, vec!["Cur__step", "H__get", "H__set"]);
    }

    #[test]
    fn if_cond_uppercase_const_and_for_wildcards_parse() {
        let src_if = r#"
const MAX_N: usize = 10usize
fn main() -> i32 {
  let n: usize = 3usize
  let x: usize = if n < MAX_N { n } else { MAX_N }
  if x == 3usize { 0i32 } else { 1i32 }
}
"#;
        assert!(
            parse(src_if).is_ok(),
            "uppercase const before '{{' in if condition must parse"
        );

        let src_for = r#"
fn main() {
  for _ in 0..3 { println("hi") }
  par for _ in 0..3 { println("par") }
}
"#;
        let file = parse(src_for).expect("for _ and par for _ must parse");
        let ItemBody::Fn(main_fn) = &file.items[0].body else {
            panic!("expected fn main");
        };
        assert_eq!(main_fn.body.stmts.len(), 2);
        assert!(matches!(
            &main_fn.body.stmts[0],
            Stmt::For { var, .. } if var.starts_with("__phase_for_wild_")
        ));
        assert!(matches!(
            &main_fn.body.stmts[1],
            Stmt::ParFor { var, .. } if var.starts_with("__phase_for_wild_")
        ));
    }

    #[test]
    fn compound_bitand_and_shl_assign_desugar_cleanly() {
        let src_and = r#"
pub fn main() -> i64 {
    let mut n = 15i64;
    n &= n - 1;
    n
}
"#;
        let file = parse(src_and).expect("n &= n - 1 must parse");
        let ItemBody::Fn(f) = &file.items[0].body else {
            panic!("expected fn main");
        };
        let Stmt::Tail(TailStmt::Assign { lhs, op, rhs, .. }) = &f.body.stmts[1] else {
            panic!("expected TailStmt::Assign");
        };
        assert_eq!(*op, AssignOp::Assign);
        match &rhs.kind {
            ExprKind::Binary {
                op: BinOp::BitAnd,
                lhs: inner_lhs,
                ..
            } => {
                assert_ne!(lhs.id, inner_lhs.id, "cloned lhs must have a fresh NodeId");
            }
            other => panic!("expected BinOp::BitAnd RHS, got {other:?}"),
        }

        let src_shl = r#"
pub fn main() -> i64 {
    let mut p = 1i64;
    p <<= 3;
    p
}
"#;
        let file = parse(src_shl).expect("p <<= 3 must parse");
        let ItemBody::Fn(f) = &file.items[0].body else {
            panic!("expected fn main");
        };
        let Stmt::Tail(TailStmt::Assign { lhs, op, rhs, .. }) = &f.body.stmts[1] else {
            panic!("expected TailStmt::Assign");
        };
        assert_eq!(*op, AssignOp::Assign);
        match &rhs.kind {
            ExprKind::Binary {
                op: BinOp::Shl,
                lhs: inner_lhs,
                ..
            } => {
                assert_ne!(lhs.id, inner_lhs.id, "cloned lhs must have a fresh NodeId");
            }
            other => panic!("expected BinOp::Shl RHS, got {other:?}"),
        }

        // Field/index pure place works
        assert!(parse("fn f(xs: &mut [i64], i: usize) { xs[i] &= 7i64; }").is_ok());

        // Side-effecting index expression fails closed instead of double-evaluating
        assert!(parse("fn f(xs: &mut [i64]) { xs[next_i()] &= 7i64; }").is_err());
    }

    #[test]
    fn if_else_binary_op_and_newline_semi_separation() {
        let src = r#"
pub fn abs_minus(x: f64, h: f64) -> f64 {
    let dx = if x < 0.0 { -x } else { x } - h;
    dx
}
pub fn prec(c: bool) -> i64 {
    if c { 1i64 } else { 2i64 } * 3i64 + 4i64
}
pub fn sep(c: bool) -> i64 {
    if c { 1i64 } else { 2i64 }
    -1i64
}
"#;
        let file = parse(src).expect("if/else followed by binary op must parse");

        // abs_minus: `(if x < 0.0 { -x } else { x }) - h`
        let ItemBody::Fn(f_abs) = &file.items[0].body else {
            panic!("expected fn abs_minus");
        };
        let Stmt::Tail(TailStmt::Let { init, .. }) = &f_abs.body.stmts[0] else {
            panic!("expected let dx");
        };
        match &init.kind {
            ExprKind::Binary {
                op: BinOp::Sub,
                lhs,
                ..
            } => assert!(matches!(lhs.kind, ExprKind::If { .. })),
            other => panic!("expected Sub with If LHS, got {other:?}"),
        }

        // prec: `((if c { 1 } else { 2 }) * 3) + 4`
        let ItemBody::Fn(f_prec) = &file.items[1].body else {
            panic!("expected fn prec");
        };
        let Some(TailStmt::Expr(tail_expr)) = f_prec.body.tail.as_deref() else {
            panic!("expected tail expr in prec");
        };
        match &tail_expr.kind {
            ExprKind::Binary {
                op: BinOp::Add,
                lhs,
                ..
            } => match &lhs.kind {
                ExprKind::Binary {
                    op: BinOp::Mul,
                    lhs: mul_lhs,
                    ..
                } => assert!(matches!(mul_lhs.kind, ExprKind::If { .. })),
                other => panic!("expected Mul with If LHS, got {other:?}"),
            },
            other => panic!("expected Add top-level, got {other:?}"),
        }

        // sep: virtual `;` keeps `if c { 1 } else { 2 }` and `-1i64` as separate statements
        let ItemBody::Fn(f_sep) = &file.items[2].body else {
            panic!("expected fn sep");
        };
        assert_eq!(f_sep.body.stmts.len(), 1);
        assert!(matches!(
            &f_sep.body.stmts[0],
            Stmt::Tail(TailStmt::Expr(e)) if matches!(e.kind, ExprKind::If { .. })
        ));
        assert!(matches!(
            f_sep.body.tail.as_deref(),
            Some(TailStmt::Expr(e)) if matches!(e.kind, ExprKind::Unary { op: UnaryOp::Neg, .. })
        ));
    }

    #[test]
    fn compound_pipe_caret_rshift_percent_assign_desugar_cleanly() {
        let src = r#"
pub fn shift_right_once(n: i64) -> i64 {
    let mut v = n;
    v >>= 1i64;
    v |= 2i64;
    v ^= 3i64;
    v %= 5i64;
    v
}
"#;
        let file = parse(src).expect(">>=, |=, ^=, %= must parse");
        let ItemBody::Fn(f) = &file.items[0].body else {
            panic!("expected fn shift_right_once");
        };
        let expected_ops = [BinOp::Shr, BinOp::BitOr, BinOp::BitXor, BinOp::Rem];
        for (i, want_op) in expected_ops.iter().enumerate() {
            let Stmt::Tail(TailStmt::Assign { lhs, op, rhs, .. }) = &f.body.stmts[i + 1] else {
                panic!("expected TailStmt::Assign at stmt {}", i + 1);
            };
            assert_eq!(*op, AssignOp::Assign);
            match &rhs.kind {
                ExprKind::Binary {
                    op: got_op,
                    lhs: inner_lhs,
                    ..
                } => {
                    assert_eq!(got_op, want_op);
                    assert_ne!(lhs.id, inner_lhs.id, "cloned lhs must have a fresh NodeId");
                }
                other => panic!("expected BinOp::{want_op:?} RHS, got {other:?}"),
            }
        }

        // Side-effecting index expression fails closed instead of double-evaluating
        assert!(parse("fn f(xs: &mut [i64]) { xs[next_i()] >>= 1i64; }").is_err());
    }

    #[test]
    fn local_const_in_fn_parses_and_rejects_mut_and_reserved_attr() {
        let src = r#"
pub fn main() -> i64 {
    const SCALE: i64 = 10;
    SCALE * 4
}
"#;
        let file = parse(src).expect("local const must parse");
        let ItemBody::Fn(f) = &file.items[0].body else {
            panic!("expected fn main");
        };
        assert!(matches!(
            &f.body.stmts[0],
            Stmt::Tail(TailStmt::Let { is_mut: false, attrs, ty: Some(_), .. })
                if attrs.iter().any(|a| a.name == "__local_const")
        ));
        assert!(parse("fn f() { const mut X: i64 = 1; }").is_err());
        assert!(parse("fn f() { const X = 1; }").is_err());
        assert!(parse("fn f() { #__local_const let x: i64 = 1; }").is_err());
    }

    #[test]
    fn rejects_excessive_nesting_without_stack_overflow() {
        let run = || {
            let cases = [
                ("brace_500", format!("fn main() {{ {}let x = 1 {}}}\n", "{ ".repeat(500), "} ".repeat(500))),
                ("paren_500", format!("fn main() {{ let x = {}1{} }}\n", "(".repeat(500), ")".repeat(500))),
                ("if_500", format!("fn main() {{ {}let x = 1 {}}}\n", "if true { ".repeat(500), "} ".repeat(500))),
                ("arr_500", format!("fn main() {{ let x = {}1{} }}\n", "[".repeat(500), "]".repeat(500))),
                ("match_500", format!("fn main() {{ {}1{} }}\n", "match 1 { _ => { ".repeat(500), " } }".repeat(500))),
                ("region_500", format!("fn main() {{ {}let x = 1 {}}}\n", "region r { ".repeat(500), "} ".repeat(500))),
                ("unary_2000", format!("fn main() {{ let x = {}1 }}\n", "-".repeat(2000))),
                ("type_500", format!("fn f(x: {}i64{}) {{}}\nfn main() {{}}\n", "&[".repeat(500), "]".repeat(500))),
                ("pat_500", format!("fn main() {{ match 1 {{ {}x{} => 1, _ => 0 }} }}\n", "(".repeat(500), ")".repeat(500))),
                ("struct_lit_500", format!("struct S {{ a: i64 }}\nfn main() {{ let x = {}@ {} }}\n", "S { a: ".repeat(500), "}".repeat(500))),
                ("call_1000", format!("fn f(x: i64) -> i64 {{ x }}\nfn main() {{ let x = {}@ {} }}\n", "f(".repeat(1000), ")".repeat(1000))),
                ("index_1000", format!("fn main() {{ let a = [0]; let x = {}@ {} }}\n", "a[".repeat(1000), "]".repeat(1000))),
                ("closure_500", format!("fn main() {{ let f = {}1 }}\n", "|| ".repeat(500))),
            ];
            for (name, src) in cases {
                let errs = parse(&src).expect_err(&format!("{name} must fail cleanly"));
                assert!(
                    errs.iter().any(|d| d.code == "E_PARSE_DEPTH"),
                    "{name}: expected E_PARSE_DEPTH, got {errs:?}"
                );
                assert_eq!(
                    errs.iter().filter(|d| d.code == "E_PARSE_DEPTH").count(),
                    1,
                    "{name}: expected single E_PARSE_DEPTH diagnostic, got {errs:?}"
                );
            }
            // Real-world nesting margins (repo max brace=32, paren=79) must keep parsing cleanly.
            let ok_brace = format!("fn main() {{ {}let x = 1 {}}}\n", "{ ".repeat(32), "} ".repeat(32));
            assert!(parse(&ok_brace).is_ok(), "brace depth 32 must parse");
            let ok_paren = format!("fn main() {{ let x = {}1{} }}\n", "(".repeat(80), ")".repeat(80));
            assert!(parse(&ok_paren).is_ok(), "paren depth 80 must parse");
        };
        // Match `phasec`'s 8 MiB main-thread stack in release and `safety_lists_e2e`'s
        // raised stack (`ulimit -s 65520`) for unoptimized debug frames.
        let stack = if cfg!(debug_assertions) {
            32 * 1024 * 1024
        } else {
            8 * 1024 * 1024
        };
        std::thread::Builder::new()
            .stack_size(stack)
            .spawn(run)
            .expect("spawn parser depth test thread")
            .join()
            .expect("parser depth test thread panicked");
    }
}
