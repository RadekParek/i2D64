/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

//! Compact backtracking regex for `NSRegularExpression`.
//!
//! Covers the pattern grammar games actually use: literals, `.`, character
//! classes (`[a-z^]` with escapes), the quantifiers `* + ? {n} {n,} {n,m}`
//! with lazy `?` variants, alternation, groups `(...)` / `(?:...)`, the
//! anchors `^ $`, and the escapes `\d \D \w \W \s \S \b \B` plus literal
//! punctuation. Matching is over `char`s (ASCII behaves exactly like
//! UTF-16 indexing; surrogate pairs are indexed as one char).

#[derive(Debug, Clone)]
enum Node {
    Literal(char, bool), // char, case_insensitive_fold_applied
    Any,                 // . (no newline unless dotall)
    Class { neg: bool, items: Vec<ClassItem>, ci: bool },
    Group { alt: Vec<Vec<Node>>, capture: bool },
    Repeat { node: Box<Node>, min: u32, max: u32, lazy: bool },
    AnchorStart,
    AnchorEnd,
    WordBoundary(bool), // true = \b, false = \B
}

#[derive(Debug, Clone)]
enum ClassItem {
    Char(char),
    Range(char, char),
    Digit(bool),
    Word(bool),
    Space(bool),
}

pub struct Regex {
    /// Top-level alternation branches.
    branches: Vec<Vec<Node>>,
#[allow(dead_code)]
    case_insensitive: bool,
    dot_all: bool,
    multi_line: bool,
}

pub struct Match {
    pub start: usize,
    pub end: usize,
    /// Captured group ranges, index 0 = whole match; `None` = unmatched.
    pub groups: Vec<Option<(usize, usize)>>,
}

struct Parser<'a> {
    chars: Vec<char>,
    pos: usize,
    ci: bool,
#[allow(dead_code)]
    dot_all: bool,
    #[allow(dead_code)]
    multi_line: bool,
    _src: &'a str,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.chars.get(self.pos).copied();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_alt(&mut self) -> Result<Vec<Vec<Node>>, ()> {
        let mut branches = Vec::new();
        loop {
            let branch = self.parse_seq()?;
            branches.push(branch);
            if !self.eat('|') {
                break;
            }
        }
        Ok(branches)
    }

    fn parse_seq(&mut self) -> Result<Vec<Node>, ()> {
        let mut nodes = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let atom = self.parse_atom()?;
            let atom = self.parse_quantifier(atom)?;
            nodes.push(atom);
        }
        Ok(nodes)
    }

    fn parse_atom(&mut self) -> Result<Node, ()> {
        let c = self.next().ok_or(())?;
        match c {
            '(' => {
                let capture = if self.peek() == Some('?') {
                    self.pos += 1;
                    if self.eat(':') {
                        false
                    } else {
                        // (?: already handled; (?= (?! (?> unsupported: treat
                        // the rest of the group as a plain non-capturing one.
                        while let Some(ch) = self.peek() {
                            self.pos += 1;
                            if ch == ')' {
                                return Ok(Node::Group { alt: vec![Vec::new()], capture: false });
                            }
                            if ch == ':' {
                                break;
                            }
                        }
                        false
                    }
                } else {
                    true
                };
                let alt = self.parse_alt()?;
                if !self.eat(')') {
                    return Err(());
                }
                Ok(Node::Group { alt, capture })
            }
            '[' => self.parse_class(),
            '.' => Ok(Node::Any),
            '^' => Ok(Node::AnchorStart),
            '$' => Ok(Node::AnchorEnd),
            '\\' => {
                let e = self.next().ok_or(())?;
                Ok(match e {
                    'd' => Node::Class { neg: false, items: vec![ClassItem::Digit(true)], ci: false },
                    'D' => Node::Class { neg: true, items: vec![ClassItem::Digit(true)], ci: false },
                    'w' => Node::Class { neg: false, items: vec![ClassItem::Word(true)], ci: false },
                    'W' => Node::Class { neg: true, items: vec![ClassItem::Word(true)], ci: false },
                    's' => Node::Class { neg: false, items: vec![ClassItem::Space(true)], ci: false },
                    'S' => Node::Class { neg: true, items: vec![ClassItem::Space(true)], ci: false },
                    'b' => Node::WordBoundary(true),
                    'B' => Node::WordBoundary(false),
                    'n' => Node::Literal('\n', false),
                    't' => Node::Literal('\t', false),
                    'r' => Node::Literal('\r', false),
                    '0' => Node::Literal('\0', false),
                    other => Node::Literal(other, false),
                })
            }
            other => Ok(Node::Literal(other, self.ci)),
        }
    }

    fn parse_class(&mut self) -> Result<Node, ()> {
        let neg = self.eat('^');
        let mut items = Vec::new();
        let mut first = true;
        loop {
            let c = self.next().ok_or(())?;
            if c == ']' && !first {
                break;
            }
            first = false;
            let lo = if c == '\\' {
                let e = self.next().ok_or(())?;
                match e {
                    'd' => {
                        items.push(ClassItem::Digit(true));
                        continue;
                    }
                    'D' => {
                        items.push(ClassItem::Digit(false));
                        continue;
                    }
                    'w' => {
                        items.push(ClassItem::Word(true));
                        continue;
                    }
                    'W' => {
                        items.push(ClassItem::Word(false));
                        continue;
                    }
                    's' => {
                        items.push(ClassItem::Space(true));
                        continue;
                    }
                    'S' => {
                        items.push(ClassItem::Space(false));
                        continue;
                    }
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    other => other,
                }
            } else if c == ']' {
                // literal ']' at class start
                ']'
            } else {
                c
            };
            if self.peek() == Some('-')
                && self.chars.get(self.pos + 1).copied().unwrap_or(']') != ']'
            {
                self.pos += 1;
                let hi_c = self.next().ok_or(())?;
                let hi = if hi_c == '\\' {
                    self.next().ok_or(())?
                } else {
                    hi_c
                };
                items.push(ClassItem::Range(lo, hi));
            } else {
                items.push(ClassItem::Char(lo));
            }
        }
        Ok(Node::Class { neg, items, ci: self.ci })
    }

    fn parse_quantifier(&mut self, atom: Node) -> Result<Node, ()> {
        let (min, max) = match self.peek() {
            Some('*') => {
                self.pos += 1;
                (0, u32::MAX)
            }
            Some('+') => {
                self.pos += 1;
                (1, u32::MAX)
            }
            Some('?') => {
                self.pos += 1;
                (0, 1)
            }
            Some('{') => {
                // {n}, {n,}, {n,m} - only when it parses as numbers.
                let save = self.pos;
                self.pos += 1;
                let mut n1 = String::new();
                while let Some(ch) = self.peek() {
                    if ch.is_ascii_digit() {
                        n1.push(ch);
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if n1.is_empty() {
                    self.pos = save;
                    return Ok(atom);
                }
                let min: u32 = n1.parse().map_err(|_| ())?;
                let max = if self.eat(',') {
                    let mut n2 = String::new();
                    while let Some(ch) = self.peek() {
                        if ch.is_ascii_digit() {
                            n2.push(ch);
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                    if n2.is_empty() {
                        u32::MAX
                    } else {
                        n2.parse().map_err(|_| ())?
                    }
                } else {
                    min
                };
                if !self.eat('}') {
                    self.pos = save;
                    return Ok(atom);
                }
                (min, max)
            }
            _ => return Ok(atom),
        };
        let lazy = self.eat('?');
        Ok(Node::Repeat { node: Box::new(atom), min, max, lazy })
    }
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

impl Regex {
    pub fn new(pattern: &str, options: u32) -> Result<Regex, ()> {
        // NSRegularExpressionOptions: CaseInsensitive=1,
        // AllowCommentsAndWhitespace=2, IgnoreMetacharacters=4,
        // DotMatchesLineSeparators=8, AnchorsMatchLines=16.
        let ci = options & 1 != 0;
        let dot_all = options & 8 != 0;
        let multi_line = options & 16 != 0;
        let mut p = Parser {
            chars: pattern.chars().collect(),
            pos: 0,
            ci,
            dot_all,
            multi_line,
            _src: pattern,
        };
        if options & 4 != 0 {
            // IgnoreMetacharacters: everything is literal.
            let lit = pattern
                .chars()
                .map(|c| Node::Literal(c, ci))
                .collect::<Vec<_>>();
            return Ok(Regex {
                branches: vec![lit],
                case_insensitive: ci,
                dot_all,
                multi_line,
            });
        }
        let branches = p.parse_alt()?;
        if p.pos != p.chars.len() {
            return Err(()); // unbalanced ')'
        }
        Ok(Regex { branches, case_insensitive: ci, dot_all, multi_line })
    }

    /// Leftmost match at or after `from`. Returns the match with capture
    /// group ranges (index 0 = whole match).
    pub fn find_at(&self, text: &[char], from: usize) -> Option<Match> {
        for start in from..=text.len() {
            for branch in &self.branches {
                let mut groups = Vec::new();
                if let Some(end) = self.match_node_list(branch, text, start, &mut groups) {
                    let mut all = vec![Some((start, end))];
                    all.append(&mut groups);
                    return Some(Match { start, end, groups: all });
                }
            }
            if start == text.len() {
                break;
            }
        }
        None
    }

    pub fn find_iter(&self, text: &[char], from: usize) -> Vec<Match> {
        let mut out = Vec::new();
        let mut at = from;
        loop {
            match self.find_at(text, at) {
                Some(m) => {
                    // Empty match: advance one char to avoid loops.
                    let next = if m.end == m.start { m.end + 1 } else { m.end };
                    out.push(m);
                    if next > text.len() {
                        break;
                    }
                    at = next;
                }
                None => break,
            }
        }
        out
    }

    fn match_node_list(
        &self,
        nodes: &[Node],
        text: &[char],
        pos: usize,
        groups: &mut Vec<Option<(usize, usize)>>,
    ) -> Option<usize> {
        let Some((head, rest)) = nodes.split_first() else {
            return Some(pos);
        };
        self.match_node(head, rest, text, pos, groups)
    }

    fn match_node(
        &self,
        node: &Node,
        rest: &[Node],
        text: &[char],
        pos: usize,
        groups: &mut Vec<Option<(usize, usize)>>,
    ) -> Option<usize> {
        match node {
            Node::Literal(c, ci) => {
                let ch = *text.get(pos)?;
                let ok = if *ci {
                    ch.eq_ignore_ascii_case(c) || ch.to_lowercase().eq(c.to_lowercase())
                } else {
                    ch == *c
                };
                if ok {
                    self.match_node_list(rest, text, pos + 1, groups)
                } else {
                    None
                }
            }
            Node::Any => {
                let ch = *text.get(pos)?;
                if ch == '\n' && !self.dot_all {
                    return None;
                }
                self.match_node_list(rest, text, pos + 1, groups)
            }
            Node::Class { neg, items, ci } => {
                let ch = *text.get(pos)?;
                let mut hit = class_matches(items, ch, *ci);
                if *neg {
                    hit = !hit;
                }
                if hit {
                    self.match_node_list(rest, text, pos + 1, groups)
                } else {
                    None
                }
            }
            Node::AnchorStart => {
                let ok = pos == 0
                    || (self.multi_line && text.get(pos.wrapping_sub(1)) == Some(&'\n'));
                if ok {
                    self.match_node_list(rest, text, pos, groups)
                } else {
                    None
                }
            }
            Node::AnchorEnd => {
                let ok = pos == text.len()
                    || (self.multi_line && text.get(pos) == Some(&'\n'));
                if ok {
                    self.match_node_list(rest, text, pos, groups)
                } else {
                    None
                }
            }
            Node::WordBoundary(is_b) => {
                let before = pos > 0 && is_word(text[pos - 1]);
                let after = pos < text.len() && is_word(text[pos]);
                if (before != after) == *is_b {
                    self.match_node_list(rest, text, pos, groups)
                } else {
                    None
                }
            }
            Node::Group { alt, capture } => {
                let group_slot = if *capture {
                    groups.push(Some((pos, pos)));
                    Some(groups.len() - 1)
                } else {
                    None
                };
                for branch in alt {
                    let mut sub: Vec<Option<(usize, usize)>> = Vec::new();
                    if let Some(end) = self.match_node_list(branch, text, pos, &mut sub) {
                        // Merge captures from inside the group.
                        if *capture {
                            if let Some(slot) = group_slot {
                                groups[slot] = Some((pos, end));
                            }
                        }
                        let base = groups.len();
                        groups.extend(sub);
                        let _ = base;
                        if let Some(e) = self.match_node_list(rest, text, end, groups) {
                            return Some(e);
                        }
                    }
                }
                if *capture {
                    groups.pop();
                }
                None
            }
            Node::Repeat { node, min, max, lazy } => {
                self.match_repeat(node, *min, *max, *lazy, rest, text, pos, groups)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn match_repeat(
        &self,
        node: &Node,
        min: u32,
        max: u32,
        lazy: bool,
        rest: &[Node],
        text: &[char],
        pos: usize,
        groups: &mut Vec<Option<(usize, usize)>>,
    ) -> Option<usize> {
        // Collect the greedy/lazy expansion count range by trying each
        // repetition depth (bounded backtracking).
        let mut ends = Vec::new();
        let mut at = pos;
        ends.push(at);
        let mut count = 0u32;
        while count < max {
            let mut g = Vec::new();
            match self.match_node_list(std::slice::from_ref(node), text, at, &mut g) {
                Some(next) if next != at => {
                    at = next;
                    count += 1;
                    ends.push(at);
                }
                Some(_) => break,
                None => break,
            }
        }
        if count < min {
            return None;
        }
        let order: Vec<usize> = if lazy {
            (min as usize..=count as usize).collect()
        } else {
            (min as usize..=count as usize).rev().collect()
        };
        for depth in order {
            if let Some(e) = self.match_node_list(rest, text, ends[depth], groups) {
                return Some(e);
            }
        }
        None
    }
}

fn class_matches(items: &[ClassItem], ch: char, ci: bool) -> bool {
    for item in items {
        let hit = match item {
            ClassItem::Char(c) => {
                ch == *c || (ci && ch.eq_ignore_ascii_case(c))
            }
            ClassItem::Range(lo, hi) => {
                (ch >= *lo && ch <= *hi)
                    || (ci && {
                        let l = ch.to_ascii_lowercase();
                        let u = ch.to_ascii_uppercase();
                        (l >= *lo && l <= *hi) || (u >= *lo && u <= *hi)
                    })
            }
            ClassItem::Digit(pos) => ch.is_ascii_digit() == *pos,
            ClassItem::Word(pos) => is_word(ch) == *pos,
            ClassItem::Space(pos) => ch.is_whitespace() == *pos,
        };
        if hit {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(pattern: &str, text: &str) -> Option<(usize, usize)> {
        let re = Regex::new(pattern, 0).expect("compiles");
        let chars: Vec<char> = text.chars().collect();
        re.find_at(&chars, 0).map(|m| (m.start, m.end))
    }

    #[test]
    fn literals_and_dot() {
        assert_eq!(run("cat", "the cat sat"), Some((4, 7)));
        assert_eq!(run("c.t", "cat"), Some((0, 3)));
        assert_eq!(run("cat", "dog"), None);
    }

    #[test]
    fn quantifiers_and_alternation() {
        assert_eq!(run("ab*c", "abbbc"), Some((0, 5)));
        assert_eq!(run("ab+c", "ac"), None);
        assert_eq!(run("a(bc|bx)x", "abxx"), Some((0, 4)));
        assert_eq!(run("colou?r", "color"), Some((0, 5)));
        assert_eq!(run("a{2,3}", "aaaa"), Some((0, 3)));
    }

    #[test]
    fn classes_and_escapes() {
        assert_eq!(run("[0-9]+", "abc 123"), Some((4, 7)));
        assert_eq!(run(r"\d+", "x42y"), Some((1, 3)));
        assert_eq!(run(r"\s\w", "a b"), Some((1, 3)));
        assert_eq!(run("[^abc]+", "abcdef"), Some((3, 6))); // "def"
    }

    #[test]
    fn anchors_groups_ci() {
        assert_eq!(run("^abc", "abcdef"), Some((0, 3)));
        assert_eq!(run("^abc", "xabc"), None);
        assert_eq!(run("abc$", "xxabc"), Some((2, 5)));
        let re = Regex::new("hello", 1).unwrap();
        let t: Vec<char> = "say HELLO".chars().collect();
        let m = re.find_at(&t, 0).unwrap();
        assert_eq!((m.start, m.end), (4, 9));
    }

    #[test]
    fn capture_groups() {
        let re = Regex::new("a(b+)c", 0).unwrap();
        let t: Vec<char> = "xxabbbc".chars().collect();
        let m = re.find_at(&t, 0).unwrap();
        assert_eq!(m.groups[0], Some((2, 7)));
        assert_eq!(m.groups[1], Some((3, 6)));
    }

    #[test]
    fn lazy_vs_greedy() {
        assert_eq!(run("a.*b", "a1b2b"), Some((0, 5))); // greedy
        assert_eq!(run("a.*?b", "a1b2b"), Some((0, 3))); // lazy
    }

    #[test]
    fn word_boundaries() {
        assert_eq!(run(r"\bcat\b", "cat!"), Some((0, 3)));
        assert_eq!(run(r"\bcat\b", "concatenate"), None);
    }
}
