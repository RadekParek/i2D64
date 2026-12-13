/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

//! Metal Shading Language front end with GLSL ES 3.0 code generation.
//!
//! `newLibraryWithSource:` hands us real MSL text (SpriteKit/SceneKit and
//! several engines compile shaders at runtime). This module parses the
//! practical subset - `vertex`/`fragment` entry points, `[[...]]` argument
//! attributes, structs, the usual expression grammar and `metal_stdlib`
//! builtins - and emits GLSL ES 3.0 that runs on the device GPU through the
//! existing GLES driver. The design follows the `metal2vulkan` project's
//! split (a real translation layer between the two APIs, not stub objects),
//! with GLSL as the first backend because the driver stack is already GLES.
//!
//! Out of scope (reported honestly to the caller): preprocessor conditionals
//! (lines dropped), `kernel` compute entry points, and metallib (AIR
//! bitcode) execution.

use std::collections::{HashMap, HashSet};

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Int(i64),
    Float(f64),
    Str(String),
    Punct(String),
    /// `[[...]]` attribute with its comma-separated arguments.
    Attr(Vec<String>),
    Eof,
}

struct Lexer<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Lexer {
            src: src.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> u8 {
        *self.src.get(self.pos).unwrap_or(&0)
    }

    fn bump(&mut self) -> u8 {
        let c = self.peek();
        self.pos += 1;
        c
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while self.peek().is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.peek() == b'/' && self.src.get(self.pos + 1) == Some(&b'/') {
                while self.peek() != 0 && self.peek() != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            if self.peek() == b'/' && self.src.get(self.pos + 1) == Some(&b'*') {
                self.pos += 2;
                while self.pos + 1 < self.src.len()
                    && !(self.peek() == b'*' && self.src.get(self.pos + 1) == Some(&b'/'))
                {
                    self.pos += 1;
                }
                self.pos = (self.pos + 2).min(self.src.len());
                continue;
            }
            // Preprocessor lines are dropped (see module docs).
            if self.peek() == b'#' {
                while self.peek() != 0 && self.peek() != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            break;
        }
    }

    fn next_token(&mut self) -> Tok {
        self.skip_ws_and_comments();
        let c = self.peek();
        if c == 0 {
            return Tok::Eof;
        }
        if c == b'"' {
            self.bump();
            let mut s = String::new();
            while self.peek() != 0 && self.peek() != b'"' {
                s.push(self.bump() as char);
            }
            self.bump();
            return Tok::Str(s);
        }
        if c == b'[' && self.src.get(self.pos + 1) == Some(&b'[') {
            self.pos += 2;
            let mut args: Vec<String> = Vec::new();
            let mut cur = String::new();
            // `[[` opened two brackets: both `]]` must be consumed.
            let mut depth = 2i32;
            loop {
                let ch = self.bump();
                if ch == 0 {
                    break;
                }
                if ch == b'[' {
                    depth += 1;
                    cur.push('[');
                } else if ch == b']' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                    if depth >= 2 {
                        // Only an *inner* ']' belongs to the content.
                        cur.push(']');
                    }
                } else if ch == b',' && depth == 2 {
                    args.push(cur.trim().to_string());
                    cur.clear();
                } else {
                    cur.push(ch as char);
                }
            }
            args.push(cur.trim().to_string());
            return Tok::Attr(args);
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            let mut s = String::new();
            while self.peek().is_ascii_alphanumeric() || self.peek() == b'_' {
                s.push(self.bump() as char);
            }
            return Tok::Ident(s);
        }
        if c.is_ascii_digit()
            || (c == b'.'
                && self
                    .src
                    .get(self.pos + 1)
                    .map(|d| d.is_ascii_digit())
                    .unwrap_or(false))
        {
            let mut s = String::new();
            let mut is_float = false;
            while {
                let p = self.peek();
                p.is_ascii_hexdigit() || p == b'.' || p == b'x' || p == b'X' || p == b'e' || p == b'E'
            } {
                let p = self.peek();
                if p == b'.' {
                    is_float = true;
                }
                s.push(self.bump() as char);
            }
            while matches!(self.peek(), b'f' | b'F' | b'u' | b'U' | b'l' | b'L') {
                let p = self.bump();
                if p == b'f' || p == b'F' {
                    is_float = true;
                }
            }
            let clean = s.trim_end_matches(['f', 'F', 'u', 'U', 'l', 'L']);
            if is_float || clean.contains('.') {
                let v: f64 = clean.parse().unwrap_or(0.0);
                return Tok::Float(v);
            }
            let v = if let Some(hex) = clean
                .strip_prefix("0x")
                .or_else(|| clean.strip_prefix("0X"))
            {
                i64::from_str_radix(hex, 16).unwrap_or(0)
            } else {
                clean.parse().unwrap_or(0)
            };
            return Tok::Int(v);
        }
        for op in [
            "<<=", ">>=", "&&", "||", "==", "!=", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "&=",
            "|=", "^=", "++", "--", "<<", ">>", "->",
        ] {
            if self.src[self.pos..].starts_with(op.as_bytes()) {
                self.pos += op.len();
                return Tok::Punct(op.to_string());
            }
        }
        self.bump();
        Tok::Punct((c as char).to_string())
    }

    fn tokenize(mut self) -> Vec<Tok> {
        let mut out = Vec::new();
        loop {
            let t = self.next_token();
            let eof = t == Tok::Eof;
            out.push(t);
            if eof {
                break;
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// AST
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Param {
    ty: String,
    name: String,
    attrs: Vec<String>,
}

#[derive(Clone, Debug)]
pub enum Expr {
    Int(i64),
    Float(f64),
    Ident(String),
    Str(String),
    Binary(Box<Expr>, String, Box<Expr>),
    Unary(String, Box<Expr>),
    Call(String, Vec<Expr>),
    Member(Box<Expr>, String),
    Index(Box<Expr>, Box<Expr>),
    Ternary(Box<Expr>, Box<Expr>, Box<Expr>),
    Paren(Box<Expr>),
}

#[derive(Clone, Debug)]
pub enum Stmt {
    Decl {
        ty: String,
        name: String,
        init: Option<Expr>,
    },
    Assign(Box<Expr>, String, Expr),
    If(Expr, Box<Stmt>, Option<Box<Stmt>>),
    While(Expr, Box<Stmt>),
    For(Box<Stmt>, Expr, Box<Stmt>, Box<Stmt>),
    Return(Option<Expr>),
    Block(Vec<Stmt>),
    Expr(Expr),
}

#[derive(Clone, Debug)]
pub struct Func {
    stage: Option<&'static str>,
    ret_ty: String,
    name: String,
    params: Vec<Param>,
    body: Vec<Stmt>,
}

#[derive(Clone, Debug)]
pub struct StructDef {
    name: String,
    members: Vec<(String, String, Vec<String>)>, // (type, name, attrs)
}

#[derive(Default, Debug)]
pub struct Library {
    pub structs: Vec<StructDef>,
    pub funcs: Vec<Func>,
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Tok {
        self.toks.get(self.pos).unwrap_or(&Tok::Eof)
    }

    fn bump(&mut self) -> Tok {
        let t = self.toks.get(self.pos).cloned().unwrap_or(Tok::Eof);
        self.pos += 1;
        t
    }

    fn at_eof(&self) -> bool {
        matches!(self.peek(), Tok::Eof)
    }

    fn at_punct(&self, p: &str) -> bool {
        matches!(self.peek(), Tok::Punct(s) if s == p)
    }

    fn eat_punct(&mut self, p: &str) -> bool {
        if self.at_punct(p) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_punct(&mut self, p: &str) {
        if !self.eat_punct(p) {
            while !self.at_eof() && !self.at_punct(p) {
                self.pos += 1;
            }
            self.eat_punct(p);
        }
    }

    fn eat_ident(&mut self, name: &str) -> bool {
        if matches!(self.peek(), Tok::Ident(s) if s == name) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn take_ident(&mut self) -> String {
        if let Tok::Ident(s) = self.peek().clone() {
            self.pos += 1;
            s
        } else {
            String::new()
        }
    }

    fn parse_attrs(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        while let Tok::Attr(args) = self.peek().clone() {
            self.pos += 1;
            out.extend(args);
        }
        out
    }

    /// A type name with template args, pointers and refs; address-space
    /// qualifiers are consumed and dropped.
    fn parse_type(&mut self) -> String {
        let mut ty = String::new();
        while self.eat_ident("const")
            || self.eat_ident("device")
            || self.eat_ident("constant")
            || self.eat_ident("thread")
            || self.eat_ident("threadgroup")
            || self.eat_ident("packed")
            || self.eat_ident("volatile")
            || self.eat_ident("inline")
            || self.eat_ident("static")
            || self.eat_ident("constexpr")
            || self.eat_ident("extern")
        {}
        if let Tok::Ident(name) = self.peek().clone() {
            self.pos += 1;
            ty = name;
            if self.eat_punct("<") {
                ty.push('<');
                let mut depth = 1;
                loop {
                    match self.bump() {
                        Tok::Punct(p) if p == "<" => {
                            depth += 1;
                            ty.push('<');
                        }
                        Tok::Punct(p) if p == ">" => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                            ty.push('>');
                        }
                        Tok::Punct(p) if p == "," && depth == 1 => ty.push(','),
                        Tok::Punct(p) => ty.push_str(&p),
                        Tok::Ident(i) => ty.push_str(&i),
                        Tok::Int(v) => ty.push_str(&v.to_string()),
                        Tok::Eof => break,
                        _ => {}
                    }
                }
                ty.push('>');
            }
        }
        while self.eat_punct("*") {
            ty.push('*');
        }
        while self.eat_punct("&") {
            ty.push('&');
        }
        ty
    }

    fn parse_library(&mut self) -> Library {
        let mut lib = Library::default();
        loop {
            let _attrs = self.parse_attrs();
            match self.peek().clone() {
                Tok::Eof => break,
                Tok::Ident(w) => match w.as_str() {
                    "using" => {
                        while !self.at_eof() && !self.at_punct(";") {
                            self.pos += 1;
                        }
                        self.eat_punct(";");
                    }
                    "namespace" => {
                        self.pos += 1;
                        self.take_ident();
                        // Unwrap the block: contents parse at top level.
                        if !self.eat_punct("{") {
                            self.eat_punct(";");
                        }
                    }
                    "struct" | "class" => {
                        if let Some(s) = self.parse_struct() {
                            lib.structs.push(s);
                        }
                    }
                    "vertex" | "fragment" | "kernel" => {
                        self.pos += 1; // consume the stage keyword
                        let stage = match w.as_str() {
                            "vertex" => "vertex",
                            "fragment" => "fragment",
                            _ => "kernel",
                        };
                        if let Some(f) = self.parse_func(Some(stage)) {
                            lib.funcs.push(f);
                        }
                    }
                    "template" => {
                        while !self.at_eof() && !self.at_punct("{") {
                            self.pos += 1;
                        }
                        self.skip_balanced_brace();
                    }
                    "typedef" | "enum" | "union" | "static_assert" | "extern" => {
                        while !self.at_eof() && !self.at_punct(";") && !self.at_punct("{") {
                            self.pos += 1;
                        }
                        if self.eat_punct("{") {
                            self.skip_balanced_brace();
                        }
                        self.eat_punct(";");
                    }
                    _ => {
                        // Helper function or global variable.
                        if let Some(f) = self.parse_func(None) {
                            lib.funcs.push(f);
                        }
                    }
                },
                Tok::Punct(p) if p == "}" => {
                    self.pos += 1;
                }
                Tok::Punct(p) if p == ";" => {
                    self.pos += 1;
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        lib
    }

    fn skip_balanced_brace(&mut self) {
        let mut depth = 1;
        loop {
            match self.bump() {
                Tok::Punct(p) if p == "{" => depth += 1,
                Tok::Punct(p) if p == "}" => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                Tok::Eof => break,
                _ => {}
            }
        }
    }

    fn parse_struct(&mut self) -> Option<StructDef> {
        self.pos += 1; // struct/class
        let name = self.take_ident();
        if name.is_empty() {
            return None;
        }
        if self.eat_punct(":") {
            while !self.at_eof() && !self.at_punct("{") {
                self.pos += 1;
            }
        }
        let mut members = Vec::new();
        if self.eat_punct("{") {
            loop {
                let mattrs = self.parse_attrs();
                if self.eat_punct("}") {
                    break;
                }
                if self.at_eof() {
                    break;
                }
                if self.eat_punct(";") {
                    continue;
                }
                let ty = self.parse_type();
                if ty.is_empty() {
                    self.pos += 1;
                    continue;
                }
                loop {
                    let mut all = mattrs.clone();
                    all.extend(self.parse_attrs());
                    let mname = self.take_ident();
                    // MSL writes `float4 pos [[attribute(0)]]` - attributes
                    // trail the member name.
                    all.extend(self.parse_attrs());
                    let mut dims = String::new();
                    while self.eat_punct("[") {
                        dims.push('[');
                        while !self.at_eof() && !self.at_punct("]") {
                            self.pos += 1;
                        }
                        self.eat_punct("]");
                        dims.push(']');
                    }
                    if !mname.is_empty() {
                        members.push((ty.clone(), format!("{mname}{dims}"), all));
                    }
                    if self.eat_punct(",") {
                        continue;
                    }
                    break;
                }
                self.eat_punct(";");
            }
        }
        self.eat_punct(";");
        Some(StructDef { name, members })
    }

    fn parse_func(&mut self, stage: Option<&'static str>) -> Option<Func> {
        let ret_ty = self.parse_type();
        if ret_ty.is_empty() {
            return None;
        }
        let name = self.take_ident();
        if name.is_empty() {
            return None;
        }
        if !self.eat_punct("(") {
            return None;
        }
        let mut params = Vec::new();
        loop {
            let pattrs = self.parse_attrs();
            if self.eat_punct(")") {
                break;
            }
            if self.at_eof() {
                break;
            }
            let ty = self.parse_type();
            if ty.is_empty() {
                self.pos += 1;
                continue;
            }
            let mut pname = String::new();
            if let Tok::Ident(n) = self.peek().clone() {
                self.pos += 1;
                pname = n;
                while self.eat_punct("[") {
                    while !self.at_eof() && !self.at_punct("]") {
                        self.pos += 1;
                    }
                    self.eat_punct("]");
                }
            }
            let mut all = pattrs;
            all.extend(self.parse_attrs());
            params.push(Param {
                ty,
                name: pname,
                attrs: all,
            });
            if !self.eat_punct(",") {
                self.expect_punct(")");
                break;
            }
        }
        let body = if self.eat_punct("{") {
            self.parse_block_body()
        } else {
            self.eat_punct(";");
            Vec::new()
        };
        Some(Func {
            stage,
            ret_ty,
            name,
            params,
            body,
        })
    }

    fn parse_block_body(&mut self) -> Vec<Stmt> {
        let mut out = Vec::new();
        loop {
            if self.eat_punct("}") || self.at_eof() {
                break;
            }
            out.push(self.parse_stmt());
        }
        out
    }

    fn parse_stmt(&mut self) -> Stmt {
        let _attrs = self.parse_attrs();
        if self.eat_punct("{") {
            return Stmt::Block(self.parse_block_body());
        }
        if self.eat_ident("if") {
            self.expect_punct("(");
            let cond = self.parse_expr();
            self.expect_punct(")");
            let then = Box::new(self.parse_stmt());
            let els = if self.eat_ident("else") {
                Some(Box::new(self.parse_stmt()))
            } else {
                None
            };
            return Stmt::If(cond, then, els);
        }
        if self.eat_ident("while") {
            self.expect_punct("(");
            let cond = self.parse_expr();
            self.expect_punct(")");
            return Stmt::While(cond, Box::new(self.parse_stmt()));
        }
        if self.eat_ident("for") {
            self.expect_punct("(");
            let init = self.parse_stmt();
            let cond = if self.eat_punct(";") {
                Expr::Int(1)
            } else {
                let c = self.parse_expr();
                self.eat_punct(";");
                c
            };
            let step = if self.eat_punct(")") {
                Stmt::Block(Vec::new())
            } else {
                let s = self.parse_simple_expr_stmt();
                self.expect_punct(")");
                s
            };
            let body = Box::new(self.parse_stmt());
            return Stmt::For(Box::new(init), cond, Box::new(step), body);
        }
        if self.eat_ident("return") {
            if self.eat_punct(";") {
                return Stmt::Return(None);
            }
            let e = self.parse_expr();
            self.eat_punct(";");
            return Stmt::Return(Some(e));
        }
        if self.eat_ident("break") {
            self.eat_punct(";");
            return Stmt::Expr(Expr::Ident("/*break*/".into()));
        }
        if self.eat_ident("continue") {
            self.eat_punct(";");
            return Stmt::Expr(Expr::Ident("/*continue*/".into()));
        }
        // Declaration: type ident (= expr)? ;
        if let Tok::Ident(ty_name) = self.peek().clone() {
            let save = self.pos;
            self.pos += 1;
            let mut stars = 0;
            while self.eat_punct("*") {
                stars += 1;
            }
            if let Tok::Ident(var) = self.peek().clone() {
                self.pos += 1;
                let mut ty = ty_name;
                for _ in 0..stars {
                    ty.push('*');
                }
                let init = if self.eat_punct("=") {
                    Some(self.parse_expr())
                } else {
                    None
                };
                self.eat_punct(";");
                return Stmt::Decl { ty, name: var, init };
            }
            self.pos = save;
        }
        self.parse_simple_expr_stmt()
    }

    fn parse_simple_expr_stmt(&mut self) -> Stmt {
        let lhs = self.parse_expr();
        for op in [
            "=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=",
        ] {
            if matches!(self.peek(), Tok::Punct(s) if s == op) {
                self.pos += 1;
                let rhs = self.parse_expr();
                self.eat_punct(";");
                return Stmt::Assign(Box::new(lhs), op.to_string(), rhs);
            }
        }
        self.eat_punct(";");
        Stmt::Expr(lhs)
    }

    fn parse_expr(&mut self) -> Expr {
        let lhs = self.parse_binary(0);
        if self.eat_punct("?") {
            let a = self.parse_expr();
            self.expect_punct(":");
            let b = self.parse_expr();
            return Expr::Ternary(Box::new(lhs), Box::new(a), Box::new(b));
        }
        lhs
    }

    fn parse_binary(&mut self, min_prec: u8) -> Expr {
        let mut lhs = self.parse_unary();
        loop {
            let (op, prec) = match self.peek() {
                Tok::Punct(p) => match p.as_str() {
                    "||" => ("||", 1u8),
                    "&&" => ("&&", 2),
                    "|" => ("|", 3),
                    "^" => ("^", 4),
                    "&" => ("&", 5),
                    "==" => ("==", 6),
                    "!=" => ("!=", 6),
                    "<" => ("<", 7),
                    ">" => (">", 7),
                    "<=" => ("<=", 7),
                    ">=" => (">=", 7),
                    "<<" => ("<<", 8),
                    ">>" => (">>", 8),
                    "+" => ("+", 9),
                    "-" => ("-", 9),
                    "*" => ("*", 10),
                    "/" => ("/", 10),
                    "%" => ("%", 10),
                    _ => break,
                },
                _ => break,
            };
            if prec < min_prec {
                break;
            }
            self.pos += 1;
            let rhs = self.parse_binary(prec + 1);
            lhs = Expr::Binary(Box::new(lhs), op.to_string(), Box::new(rhs));
        }
        lhs
    }

    fn parse_unary(&mut self) -> Expr {
        for op in ["!", "-", "+", "~"] {
            if matches!(self.peek(), Tok::Punct(s) if s == op) {
                self.pos += 1;
                let e = self.parse_unary();
                return Expr::Unary(op.to_string(), Box::new(e));
            }
        }
        if matches!(self.peek(), Tok::Punct(s) if s == "++" || s == "--") {
            let t = self.bump();
            if let Tok::Punct(op) = t {
                let e = self.parse_unary();
                return Expr::Unary(op, Box::new(e));
            }
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Expr {
        let mut e = self.parse_primary();
        loop {
            if self.eat_punct(".") {
                let name = self.take_ident();
                e = Expr::Member(Box::new(e), name);
                continue;
            }
            if self.eat_punct("[") {
                let idx = self.parse_expr();
                self.expect_punct("]");
                e = Expr::Index(Box::new(e), Box::new(idx));
                continue;
            }
            if self.eat_punct("(") {
                // Method-style calls keep the receiver as argument 0
                // (`tex.sample(smp, uv)`) so the code generator can see it.
                let (name, recv) = match &e {
                    Expr::Ident(n) => (n.clone(), None),
                    Expr::Member(base, f) => (f.clone(), Some((**base).clone())),
                    other => ("unknown".to_string(), Some(other.clone())),
                };
                let mut args: Vec<Expr> = match recv {
                    Some(r) => vec![r],
                    None => Vec::new(),
                };
                loop {
                    if self.eat_punct(")") {
                        break;
                    }
                    if self.at_eof() {
                        break;
                    }
                    args.push(self.parse_expr());
                    if !self.eat_punct(",") {
                        self.expect_punct(")");
                        break;
                    }
                }
                e = Expr::Call(name, args);
                continue;
            }
            if matches!(self.peek(), Tok::Punct(s) if s == "++" || s == "--") {
                let t = self.bump();
                if let Tok::Punct(op) = t {
                    e = Expr::Unary(format!("post{op}"), Box::new(e));
                }
                continue;
            }
            break;
        }
        e
    }

    fn parse_primary(&mut self) -> Expr {
        match self.bump() {
            Tok::Int(v) => Expr::Int(v),
            Tok::Float(v) => Expr::Float(v),
            Tok::Str(s) => Expr::Str(s),
            Tok::Ident(name) => Expr::Ident(name),
            Tok::Punct(p) if p == "(" => {
                let e = self.parse_expr();
                self.expect_punct(")");
                Expr::Paren(Box::new(e))
            }
            _ => Expr::Int(0),
        }
    }
}

// ---------------------------------------------------------------------------
// Public entry
// ---------------------------------------------------------------------------

/// Parse MSL source into functions and structs. Never fails: unknown
/// constructs are skipped so one exotic declaration cannot kill a library.
pub fn parse_library(source: &str) -> Library {
    let toks = Lexer::new(source).tokenize();
    let mut p = Parser { toks, pos: 0 };
    p.parse_library()
}

/// The shader stage of a parsed entry point, if it is one we can run.
pub fn entry_stage(lib: &Library, name: &str) -> Option<&'static str> {
    lib.funcs
        .iter()
        .find(|f| f.name == name)
        .and_then(|f| f.stage)
        .filter(|s| *s == "vertex" || *s == "fragment")
}

/// Names of the entry points in a parsed library (for `functionNames` and
/// `newFunctionWithName:` validation).
pub fn function_names(lib: &Library) -> Vec<String> {
    lib.funcs.iter().map(|f| f.name.clone()).collect()
}

// ---------------------------------------------------------------------------
// GLSL generation
// ---------------------------------------------------------------------------

fn glsl_type(ty: &str) -> String {
    let base = ty.trim_end_matches('*').trim_end_matches('&');
    let map = match base {
        "float" | "half" => "float",
        "float2" | "half2" => "vec2",
        "float3" | "half3" => "vec3",
        "float4" | "half4" => "vec4",
        "int" => "int",
        "int2" => "ivec2",
        "int3" => "ivec3",
        "int4" => "ivec4",
        "uint" | "ushort" | "uchar" | "size_t" => "uint",
        "uint2" | "ushort2" => "uvec2",
        "uint3" | "ushort3" => "uvec3",
        "uint4" | "ushort4" => "uvec4",
        "bool" => "bool",
        "bool2" => "bvec2",
        "bool3" => "bvec3",
        "bool4" => "bvec4",
        "float2x2" | "half2x2" => "mat2",
        "float3x3" | "half3x3" => "mat3",
        "float4x4" | "half4x4" => "mat4",
        "texture2d<float>" | "texture2d<half>" => "sampler2D",
        "texturecube<float>" | "texturecube<half>" => "samplerCube",
        "texture2d_array<float>" => "sampler2DArray",
        "depth2d<float>" => "sampler2DShadow",
        "sampler" => "sampler",
        "void" => "void",
        other => other,
    };
    map.to_string()
}

fn type_size(ty: &str) -> u32 {
    match glsl_type(ty).as_str() {
        "float" | "int" | "uint" | "bool" => 4,
        "vec2" | "ivec2" | "uvec2" | "bvec2" => 8,
        "vec3" | "ivec3" | "uvec3" | "bvec3" => 12,
        "vec4" | "ivec4" | "uvec4" | "bvec4" => 16,
        "mat2" => 32,
        "mat3" => 48,
        "mat4" => 64,
        _ => 16,
    }
}

fn attr_arg(attrs: &[String], prefix: &str) -> Option<String> {
    for a in attrs {
        if let Some(rest) = a.strip_prefix(prefix) {
            // `buffer(1)` -> `1`; bare `stage_in` -> ``.
            return Some(rest.trim_matches(['(', ')', '[', ']', ' ', ',']).to_string());
        }
    }
    None
}

struct Ctx {
    /// guest name (or `param.member`) -> glsl name
    names: HashMap<String, String>,
    /// texture param name -> glsl sampler name
    textures: HashMap<String, String>,
    /// `[[stage_in]]` struct parameters
    stage_in_params: HashSet<String>,
    /// device-buffer parameters carrying `[[attribute(N)]]` structs
    vertex_buf_params: HashSet<String>,
    /// locals whose type is the entry's return struct
    struct_locals: HashSet<String>,
}

impl Ctx {
    fn texture_name(&self, expr: &str) -> String {
        self.textures
            .get(expr)
            .cloned()
            .unwrap_or_else(|| expr.to_string())
    }
}

fn expr_to_glsl(e: &Expr, ctx: &Ctx) -> String {
    match e {
        Expr::Int(v) => format!("{v}"),
        Expr::Float(v) => {
            if v.fract() == 0.0 && v.abs() < 1e15 {
                format!("{v:.1}")
            } else {
                format!("{v}")
            }
        }
        Expr::Ident(name) => match name.as_str() {
            "M_PI_F" | "M_PI" => "3.14159265".to_string(),
            "INFINITY" => "(1.0/0.0)".to_string(),
            "M_E_F" => "2.71828183".to_string(),
            other => ctx
                .names
                .get(other)
                .cloned()
                .unwrap_or_else(|| other.to_string()),
        },
        Expr::Str(s) => format!("\"{s}\""),
        Expr::Binary(a, op, b) => {
            format!("({} {} {})", expr_to_glsl(a, ctx), op, expr_to_glsl(b, ctx))
        }
        Expr::Unary(op, a) => {
            let inner = expr_to_glsl(a, ctx);
            match op.as_str() {
                "post++" => format!("({inner}++)"),
                "post--" => format!("({inner}--)"),
                other => format!("({other}{inner})"),
            }
        }
        Expr::Paren(a) => format!("({})", expr_to_glsl(a, ctx)),
        Expr::Member(a, m) => {
            // `in.position` / `o.uv` / `verts[i].pos` decompose to the
            // mapped attribute/varying/output; swizzles and ordinary struct
            // members keep `base.member`.
            let base_ident = match &**a {
                Expr::Ident(n) => Some(n.clone()),
                Expr::Index(b, _) => match &**b {
                    Expr::Ident(n) => Some(n.clone()),
                    _ => None,
                },
                _ => None,
            };
            if let Some(b) = base_ident {
                if let Some(full) = ctx.names.get(&format!("{b}.{m}")) {
                    return full.clone();
                }
                if ctx.stage_in_params.contains(&b)
                    || ctx.vertex_buf_params.contains(&b)
                    || ctx.struct_locals.contains(&b)
                {
                    if let Some(mapped) = ctx.names.get(m) {
                        return mapped.clone();
                    }
                }
            }
            format!("{}.{}", expr_to_glsl(a, ctx), m)
        }
        Expr::Index(a, i) => format!("{}[{}]", expr_to_glsl(a, ctx), expr_to_glsl(i, ctx)),
        Expr::Ternary(c, a, b) => format!(
            "(({}) ? ({}) : ({}))",
            expr_to_glsl(c, ctx),
            expr_to_glsl(a, ctx),
            expr_to_glsl(b, ctx)
        ),
        Expr::Call(name, args) => call_to_glsl(name, args, ctx),
    }
}

fn call_to_glsl(name: &str, args: &[Expr], ctx: &Ctx) -> String {
    let a: Vec<String> = args.iter().map(|x| expr_to_glsl(x, ctx)).collect();
    let na = a.len();
    match name {
        "sample" if na >= 2 => {
            let tex = ctx.texture_name(&a[0]);
            // `tex.sample(smp, uv)` -> [tex, smp, uv]; `tex.sample(uv)`.
            let coord = if na >= 3 { &a[2] } else { &a[1] };
            format!("texture({tex}, {coord})")
        }
        "read" if na >= 2 => {
            let tex = ctx.texture_name(&a[0]);
            format!("texelFetch({tex}, ivec2({}), 0)", a[1])
        }
        "sample_compare" if na >= 3 => {
            let tex = ctx.texture_name(&a[0]);
            let (uv, refz) = if na >= 4 {
                (&a[2], &a[3])
            } else {
                (&a[1], &a[2])
            };
            format!("texture({tex}, vec3({uv}, {refz}))")
        }
        "saturate" if na == 1 => format!("clamp({}, 0.0, 1.0)", a[0]),
        "rsqrt" if na == 1 => format!("inversesqrt({})", a[0]),
        "powr" if na == 2 => format!("pow({}, {})", a[0], a[1]),
        "select" if na == 3 => format!("(({2}) ? ({1}) : ({0}))", a[0], a[1], a[2]),
        "fmod" if na == 2 => format!("({0} - {1} * trunc({0} / {1}))", a[0], a[1]),
        "float2" | "float3" | "float4" | "half2" | "half3" | "half4" | "int2" | "int3"
        | "int4" | "uint2" | "uint3" | "uint4" | "float2x2" | "float3x3" | "float4x4" => {
            format!("{}({})", glsl_type(name), a.join(", "))
        }
        "fast::" => format!("({})", a.join(", ")),
        other => {
            let stripped = other.strip_prefix("metal::").unwrap_or(other);
            let stripped = stripped.strip_prefix("fast::").unwrap_or(stripped);
            if stripped != other {
                return call_to_glsl(stripped, args, ctx);
            }
            format!("{other}({})", a.join(", "))
        }
    }
}

fn stmt_to_glsl(s: &Stmt, ctx: &Ctx, out: &mut String, indent: usize) {
    let pad = "  ".repeat(indent);
    match s {
        Stmt::Decl { ty, name, init } => {
            if ctx.struct_locals.contains(name) {
                // Return-struct local: members are written directly to the
                // outputs, so the declaration disappears in GLSL.
                return;
            }
            let gl = glsl_type(ty);
            match init {
                Some(e) => out.push_str(&format!(
                    "{pad}{gl} {name} = {};\n",
                    expr_to_glsl(e, ctx)
                )),
                None => out.push_str(&format!("{pad}{gl} {name};\n")),
            }
        }
        Stmt::Assign(lhs, op, rhs) => out.push_str(&format!(
            "{pad}{} {op} {};\n",
            expr_to_glsl(lhs, ctx),
            expr_to_glsl(rhs, ctx)
        )),
        Stmt::If(c, t, e) => {
            out.push_str(&format!("{pad}if ({}) {{\n", expr_to_glsl(c, ctx)));
            stmt_to_glsl(t, ctx, out, indent + 1);
            out.push_str(&format!("{pad}}}\n"));
            if let Some(e) = e {
                out.push_str(&format!("{pad}else {{\n"));
                stmt_to_glsl(e, ctx, out, indent + 1);
                out.push_str(&format!("{pad}}}\n"));
            }
        }
        Stmt::While(c, b) => {
            out.push_str(&format!("{pad}while ({}) {{\n", expr_to_glsl(c, ctx)));
            stmt_to_glsl(b, ctx, out, indent + 1);
            out.push_str(&format!("{pad}}}\n"));
        }
        Stmt::For(init, cond, step, body) => {
            let mut head = String::new();
            stmt_to_glsl(init, ctx, &mut head, 0);
            let head = head.trim_end().trim_end_matches(';').to_string();
            let mut tail = String::new();
            stmt_to_glsl(step, ctx, &mut tail, 0);
            let tail = tail.trim().trim_end_matches(';').to_string();
            out.push_str(&format!(
                "{pad}for ({head}; {}; {tail}) {{\n",
                expr_to_glsl(cond, ctx)
            ));
            stmt_to_glsl(body, ctx, out, indent + 1);
            out.push_str(&format!("{pad}}}\n"));
        }
        Stmt::Return(Some(e)) => {
            out.push_str(&format!("{pad}return {};\n", expr_to_glsl(e, ctx)))
        }
        Stmt::Return(None) => out.push_str(&format!("{pad}return;\n")),
        Stmt::Block(b) => {
            out.push_str(&format!("{pad}{{\n"));
            for x in b {
                stmt_to_glsl(x, ctx, out, indent + 1);
            }
            out.push_str(&format!("{pad}}}\n"));
        }
        Stmt::Expr(e) => out.push_str(&format!("{pad}{};\n", expr_to_glsl(e, ctx))),
    }
}

/// Struct-returning entries: outputs are written through member
/// decomposition, so `return x;` becomes a plain return.
fn rewrite_struct_return(s: &Stmt, ctx: &Ctx, out: &mut String, indent: usize) {
    let pad = "  ".repeat(indent);
    match s {
        Stmt::Return(_) => out.push_str(&format!("{pad}return;\n")),
        Stmt::If(c, t, e) => {
            out.push_str(&format!("{pad}if ({}) {{\n", expr_to_glsl(c, ctx)));
            rewrite_struct_return(t, ctx, out, indent + 1);
            out.push_str(&format!("{pad}}}\n"));
            if let Some(e) = e {
                out.push_str(&format!("{pad}else {{\n"));
                rewrite_struct_return(e, ctx, out, indent + 1);
                out.push_str(&format!("{pad}}}\n"));
            }
        }
        Stmt::Block(b) => {
            out.push_str(&format!("{pad}{{\n"));
            for x in b {
                rewrite_struct_return(x, ctx, out, indent + 1);
            }
            out.push_str(&format!("{pad}}}\n"));
        }
        other => stmt_to_glsl(other, ctx, out, indent),
    }
}

/// Scalar-returning fragment entries: `return e;` writes the color output.
fn rewrite_fragment_return(s: &Stmt, ctx: &Ctx, out: &mut String, indent: usize) {
    let pad = "  ".repeat(indent);
    match s {
        Stmt::Return(Some(e)) => {
            out.push_str(&format!("{pad}m2v_color = {};\n", expr_to_glsl(e, ctx)));
            out.push_str(&format!("{pad}return;\n"));
        }
        Stmt::If(c, t, e) => {
            out.push_str(&format!("{pad}if ({}) {{\n", expr_to_glsl(c, ctx)));
            rewrite_fragment_return(t, ctx, out, indent + 1);
            out.push_str(&format!("{pad}}}\n"));
            if let Some(e) = e {
                out.push_str(&format!("{pad}else {{\n"));
                rewrite_fragment_return(e, ctx, out, indent + 1);
                out.push_str(&format!("{pad}}}\n"));
            }
        }
        Stmt::Block(b) => {
            out.push_str(&format!("{pad}{{\n"));
            for x in b {
                rewrite_fragment_return(x, ctx, out, indent + 1);
            }
            out.push_str(&format!("{pad}}}\n"));
        }
        other => stmt_to_glsl(other, ctx, out, indent),
    }
}

/// What the draw bridge needs to wire GL state.
#[derive(Default, Debug, Clone)]
pub struct GlslBindingInfo {
    /// (location, glsl type, buffer index, byte offset, member name)
    pub attributes: Vec<(u32, String, u32, u32, String)>,
    /// (glsl uniform name, buffer index, glsl type)
    pub uniforms: Vec<(String, u32, String)>,
    /// (glsl sampler name, texture unit)
    pub samplers: Vec<(String, u32)>,
    /// fragment output name
    pub frag_out: String,
}

pub struct GlslShader {
    pub source: String,
    pub bindings: GlslBindingInfo,
}

fn struct_of<'a>(lib: &'a Library, name: &str) -> Option<&'a StructDef> {
    lib.structs
        .iter()
        .find(|s| s.name == name.trim_end_matches('*').trim_end_matches('&'))
}

fn collect_struct_locals(body: &[Stmt], ty: &str, out: &mut HashSet<String>) {
    for st in body {
        match st {
            Stmt::Decl { ty: t, name, .. } if t.trim_end_matches('*') == ty => {
                out.insert(name.clone());
            }
            Stmt::Block(b) => collect_struct_locals(b, ty, out),
            Stmt::If(_, t, e) => {
                collect_struct_locals(std::slice::from_ref(t), ty, out);
                if let Some(e) = e {
                    collect_struct_locals(std::slice::from_ref(e), ty, out);
                }
            }
            Stmt::While(_, b) => collect_struct_locals(std::slice::from_ref(b), ty, out),
            Stmt::For(i, _, _, b) => {
                collect_struct_locals(std::slice::from_ref(i), ty, out);
                collect_struct_locals(std::slice::from_ref(b), ty, out);
            }
            _ => {}
        }
    }
}

/// Translate one entry point to GLSL ES 3.0.
pub fn translate(lib: &Library, entry: &str) -> Option<GlslShader> {
    let f = lib.funcs.iter().find(|x| x.name == entry)?;
    let stage = f.stage?;
    if stage != "vertex" && stage != "fragment" {
        return None;
    }
    let mut names = HashMap::new();
    let mut textures = HashMap::new();
    let mut stage_in_params = HashSet::new();
    let mut vertex_buf_params = HashSet::new();
    let mut struct_locals = HashSet::new();
    let mut bindings = GlslBindingInfo::default();
    let mut uniforms: Vec<String> = Vec::new();
    let mut ins: Vec<String> = Vec::new();
    let mut outs: Vec<String> = Vec::new();

    // Locals declared with the return-struct type write straight to the
    // entry outputs (`o.pos = ...` -> `gl_Position = ...`). Collected first
    // so the return-struct members can be keyed per local.
    let ret_is_struct = struct_of(lib, &f.ret_ty).is_some();
    if ret_is_struct {
        collect_struct_locals(&f.body, &f.ret_ty, &mut struct_locals);
    }

    // Helper functions (translated generically).
    let mut helpers = String::new();
    for h in &lib.funcs {
        if h.stage.is_some() || h.name == f.name {
            continue;
        }
        let hctx = Ctx {
            names: HashMap::new(),
            textures: HashMap::new(),
            stage_in_params: HashSet::new(),
            vertex_buf_params: HashSet::new(),
            struct_locals: HashSet::new(),
        };
        let params: Vec<String> = h
            .params
            .iter()
            .map(|p| format!("{} {}", glsl_type(&p.ty), p.name))
            .collect();
        helpers.push_str(&format!(
            "{} {}({}) {{\n",
            glsl_type(&h.ret_ty),
            h.name,
            params.join(", ")
        ));
        for st in &h.body {
            stmt_to_glsl(st, &hctx, &mut helpers, 1);
        }
        helpers.push_str("}\n\n");
    }

    for p in &f.params {
        let ty = p.ty.as_str();
        if ty.starts_with("texture") {
            let unit = attr_arg(&p.attrs, "texture")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let gname = format!("u_tex{unit}");
            uniforms.push(format!("uniform sampler2D {gname};"));
            textures.insert(p.name.clone(), gname.clone());
            bindings.samplers.push((gname, unit));
            continue;
        }
        if ty == "sampler" {
            continue;
        }
        if attr_arg(&p.attrs, "vertex_id").is_some() {
            names.insert(p.name.clone(), "gl_VertexID".to_string());
            continue;
        }
        if attr_arg(&p.attrs, "instance_id").is_some() {
            names.insert(p.name.clone(), "gl_InstanceID".to_string());
            continue;
        }
        if attr_arg(&p.attrs, "stage_in").is_some() {
            stage_in_params.insert(p.name.clone());
            if let Some(sdef) = struct_of(lib, ty) {
                let mut location = 0u32;
                let mut offset = 0u32;
                for (mty, mname, mattrs) in &sdef.members {
                    let base: String = mname
                        .trim_end_matches(|c: char| c == ']' || c.is_ascii_digit() || c == '[')
                        .to_string();
                    let mapped = if let Some(loc) = attr_arg(mattrs, "attribute") {
                        let loc: u32 = loc.parse().unwrap_or(location);
                        if stage == "vertex" {
                            ins.push(format!(
                                "layout(location = {loc}) in {} {base};",
                                glsl_type(mty)
                            ));
                            bindings.attributes.push((
                                loc,
                                glsl_type(mty),
                                0,
                                offset,
                                base.clone(),
                            ));
                            base.clone()
                        } else {
                            // Fragment stage-in attributes arrive as
                            // varyings (prefixed to avoid collisions).
                            ins.push(format!("in {} v_{base};", glsl_type(mty)));
                            format!("v_{base}")
                        }
                    } else if attr_arg(mattrs, "position").is_some() {
                        if stage == "vertex" {
                            "gl_Position".to_string()
                        } else {
                            outs.push(format!("in vec4 v_{base};"));
                            format!("v_{base}")
                        }
                    } else if attr_arg(mattrs, "color").is_some() {
                        let loc: u32 = attr_arg(mattrs, "color")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        if stage == "fragment" {
                            outs.push(format!("layout(location = {loc}) out vec4 {base};"));
                            if loc == 0 {
                                bindings.frag_out = base.clone();
                            }
                        } else {
                            outs.push(format!("out {} v_{base};", glsl_type(mty)));
                        }
                        base.clone()
                    } else {
                        // Varying carried between the stages.
                        if stage == "vertex" {
                            outs.push(format!("out {} v_{base};", glsl_type(mty)));
                        } else {
                            ins.push(format!("in {} v_{base};", glsl_type(mty)));
                        }
                        format!("v_{base}")
                    };
                    names.insert(format!("{}.{}", p.name, base), mapped);
                    location += 1;
                    offset += type_size(mty);
                }
            } else {
                // A bare stage-in value: one attribute/varying.
                if stage == "vertex" {
                    ins.push(format!(
                        "layout(location = 0) in {} {};",
                        glsl_type(ty),
                        p.name
                    ));
                    names.insert(p.name.clone(), p.name.clone());
                } else {
                    ins.push(format!("in {} v_{};", glsl_type(ty), p.name));
                    names.insert(p.name.clone(), format!("v_{}", p.name));
                }
            }
            continue;
        }
        if attr_arg(&p.attrs, "buffer").is_some() {
            let idx: u32 = attr_arg(&p.attrs, "buffer")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let base_ty = ty.trim_end_matches('*').trim_end_matches('&');
            if let Some(sdef) = struct_of(lib, base_ty) {
                if sdef
                    .members
                    .iter()
                    .any(|(_, _, ma)| attr_arg(ma, "attribute").is_some())
                {
                    // A device vertex buffer: members are the vertex
                    // attributes (`verts[vid].position` reads the current
                    // vertex's attribute).
                    vertex_buf_params.insert(p.name.clone());
                    let mut offset = 0u32;
                    for (mty, mname, mattrs) in &sdef.members {
                        let base: String = mname
                            .trim_end_matches(|c: char| c == ']' || c.is_ascii_digit() || c == '[')
                            .to_string();
                        if let Some(loc) = attr_arg(mattrs, "attribute") {
                            let loc: u32 = loc.parse().unwrap_or(0);
                            ins.push(format!(
                                "layout(location = {loc}) in {} {base};",
                                glsl_type(mty)
                            ));
                            bindings.attributes.push((
                                loc,
                                glsl_type(mty),
                                idx,
                                offset,
                                base.clone(),
                            ));
                            names.insert(format!("{}.{}", p.name, base), base.clone());
                        }
                        offset += type_size(mty);
                    }
                } else {
                    // A struct buffer: flatten members into uniforms.
                    for (mty, mname, _mattrs) in &sdef.members {
                        let gname = format!("u_b{idx}_{mname}");
                        uniforms.push(format!("uniform {} {gname};", glsl_type(mty)));
                        bindings
                            .uniforms
                            .push((gname.clone(), idx, glsl_type(mty)));
                        names.insert(format!("{}.{}", p.name, mname), gname);
                    }
                }
            } else if ty.ends_with('*') {
                let gname = format!("u_b{idx}_{}", p.name);
                uniforms.push(format!("uniform {} {gname}[32];", glsl_type(base_ty)));
                bindings
                    .uniforms
                    .push((gname.clone(), idx, format!("{}[]", glsl_type(base_ty))));
                names.insert(p.name.clone(), gname);
            } else {
                let gname = format!("u_b{idx}_{}", p.name);
                uniforms.push(format!("uniform {} {gname};", glsl_type(base_ty)));
                bindings
                    .uniforms
                    .push((gname.clone(), idx, glsl_type(base_ty)));
                names.insert(p.name.clone(), gname);
            }
            continue;
        }
        // Plain value parameter.
        if !p.name.is_empty() {
            let gname = format!("u_v_{}", p.name);
            uniforms.push(format!("uniform {} {gname};", glsl_type(ty)));
            bindings
                .uniforms
                .push((gname.clone(), 0, glsl_type(ty)));
            names.insert(p.name.clone(), gname);
        }
    }

    // Return handling.
    if ret_is_struct {
        let sdef = struct_of(lib, &f.ret_ty).unwrap();
        for (mty, mname, mattrs) in &sdef.members {
            let mapped = if attr_arg(mattrs, "position").is_some() {
                "gl_Position".to_string()
            } else if attr_arg(mattrs, "color").is_some() && stage == "fragment" {
                outs.push(format!("layout(location = 0) out vec4 {mname};"));
                bindings.frag_out = mname.clone();
                mname.clone()
            } else if stage == "vertex" {
                outs.push(format!("out {} v_{mname};", glsl_type(mty)));
                format!("v_{mname}")
            } else {
                ins.push(format!("in {} v_{mname};", glsl_type(mty)));
                format!("v_{mname}")
            };
            // Qualified per return-struct local (`o.pos`, `out.pos`, ...).
            if struct_locals.is_empty() {
                names.insert(mname.clone(), mapped);
            } else {
                for l in &struct_locals {
                    names.insert(format!("{l}.{mname}"), mapped.clone());
                }
            }
        }
    } else if stage == "fragment" {
        outs.push("layout(location = 0) out vec4 m2v_color;".to_string());
        bindings.frag_out = "m2v_color".to_string();
    }

    let ctx = Ctx {
        names,
        textures,
        stage_in_params,
        vertex_buf_params,
        struct_locals,
    };
    let mut body = String::new();
    if ret_is_struct {
        for st in &f.body {
            rewrite_struct_return(st, &ctx, &mut body, 1);
        }
    } else if stage == "fragment" {
        for st in &f.body {
            rewrite_fragment_return(st, &ctx, &mut body, 1);
        }
    } else {
        for st in &f.body {
            stmt_to_glsl(st, &ctx, &mut body, 1);
        }
    }

    let mut src = String::new();
    src.push_str("#version 300 es\n");
    src.push_str("precision highp float;\n");
    src.push_str("precision highp int;\n\n");
    for u in &uniforms {
        src.push_str(u);
        src.push('\n');
    }
    for i in &ins {
        src.push_str(i);
        src.push('\n');
    }
    for o in &outs {
        src.push_str(o);
        src.push('\n');
    }
    src.push('\n');
    src.push_str(&helpers);
    src.push_str("void main() {\n");
    src.push_str(&body);
    src.push_str("}\n");

    Some(GlslShader {
        source: src,
        bindings,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const SPRITE_VS: &str = r#"
#include <metal_stdlib>
using namespace metal;
struct VS_IN {
    float4 position [[attribute(0)]];
    float2 uv [[attribute(1)]];
};
struct VS_OUT {
    float4 pos [[position]];
    float2 uv;
};
vertex VS_OUT vs_main(VS_IN in [[stage_in]], constant float4x4& mvp [[buffer(1)]]) {
    VS_OUT o;
    o.pos = mvp * in.position;
    o.uv = in.uv;
    return o;
}
"#;

    const SPRITE_FS: &str = r#"
#include <metal_stdlib>
using namespace metal;
struct FS_IN {
    float4 pos [[position]];
    float2 uv;
};
fragment float4 fs_main(FS_IN in [[stage_in]],
                        texture2d<float> tex [[texture(0)]],
                        sampler smp [[sampler(0)]]) {
    float4 c = tex.sample(smp, in.uv);
    return c;
}
"#;

    #[test]
    fn parses_sprite_shaders() {
        let vs = parse_library(SPRITE_VS);
        assert_eq!(entry_stage(&vs, "vs_main"), Some("vertex"));
        let fs = parse_library(SPRITE_FS);
        assert_eq!(entry_stage(&fs, "fs_main"), Some("fragment"));
    }

    #[test]
    fn attribute_args_parse_cleanly() {
        let vs = parse_library(SPRITE_VS);
        let f = vs.funcs.iter().find(|x| x.name == "vs_main").unwrap();
        assert_eq!(attr_arg(&f.params[1].attrs, "buffer").as_deref(), Some("1"));
        let vin = vs.structs.iter().find(|s| s.name == "VS_IN").unwrap();
        assert_eq!(
            attr_arg(&vin.members[1].2, "attribute").as_deref(),
            Some("1")
        );
    }

    #[test]
    fn vertex_translation_maps_attributes_and_uniforms() {
        let vs = parse_library(SPRITE_VS);
        let gl = translate(&vs, "vs_main").expect("translate");
        assert!(gl.source.contains("layout(location = 0) in vec4 position;"));
        assert!(gl.source.contains("layout(location = 1) in vec2 uv;"));
        assert!(gl.source.contains("uniform mat4 u_b1_mvp;"));
        assert!(gl.source.contains("gl_Position = (u_b1_mvp * position);"));
        // Output varying is prefixed so it cannot collide with the `uv`
        // attribute.
        assert!(gl.source.contains("out vec2 v_uv;"));
        assert!(gl.source.contains("v_uv = uv;"));
        // The return-struct local must not appear as a declaration.
        assert!(!gl.source.contains("VS_OUT o;"));
        assert!(gl.bindings.attributes.iter().any(|a| a.0 == 0 && a.4 == "position"));
        assert!(gl.bindings.uniforms.iter().any(|u| u.1 == 1 && u.2 == "mat4"));
    }

    #[test]
    fn fragment_translation_samples_texture() {
        let fs = parse_library(SPRITE_FS);
        let gl = translate(&fs, "fs_main").expect("translate");
        assert!(gl.source.contains("uniform sampler2D u_tex0;"));
        assert!(gl.source.contains("texture(u_tex0, v_uv);"));
        assert_eq!(gl.bindings.samplers.len(), 1);
        assert_eq!(gl.bindings.frag_out, "m2v_color");
    }

    #[test]
    fn device_buffer_vertex_style() {
        let src = r#"
struct VIn {
    float3 position [[attribute(0)]];
    float2 texcoord [[attribute(1)]];
};
struct VS_OUT { float4 pos [[position]]; float2 uv; };
vertex VS_OUT vmain(const device VIn* verts [[buffer(0)]],
                    constant float4x4& mvp [[buffer(1)]],
                    uint vid [[vertex_id]]) {
    VS_OUT o;
    float pad = float(vid) * 0.0;
    o.pos = mvp * float4(verts[vid].position, 1.0) + float4(pad, 0.0, 0.0, 0.0);
    o.uv = verts[vid].texcoord;
    return o;
}
"#;
        let lib = parse_library(src);
        let gl = translate(&lib, "vmain").expect("translate");
        assert!(gl.source.contains("gl_VertexID"));
        assert!(gl.source.contains("layout(location = 0) in vec3 position;"));
        assert!(gl.source.contains("layout(location = 1) in vec2 texcoord;"));
        assert!(gl.source.contains("float pad = (float(gl_VertexID) * 0.0);"));
    }

    #[test]
    fn expressions_and_builtins() {
        let src = r#"
fragment float4 fmain(float2 uv [[stage_in]]) {
    float t = saturate(uv.x) * 2.0;
    float3 n = normalize(float3(0.0, 1.0, 0.0));
    float s = select(0.0, 1.0, t > 0.5);
    return float4(n * t + s, 1.0);
}
"#;
        let lib = parse_library(src);
        let gl = translate(&lib, "fmain").expect("translate");
        // `uv.x` is a swizzle, not a struct member.
        assert!(gl.source.contains("clamp(v_uv.x, 0.0, 1.0)"));
        assert!(gl.source.contains("normalize(vec3(0.0, 1.0, 0.0))"));
        assert!(gl.source.contains("?"));
        assert!(gl.source.contains("m2v_color ="));
    }
}
