//! A backtracking regular expression engine with Oniguruma's leftmost-first
//! semantics, covering the syntax tokenizer split patterns use: alternation,
//! groups with inline case folding, lookahead, greedy and lazy quantifiers,
//! character classes with Unicode general categories, `\s \d \w` and their
//! negations, and anchors.

use alloc::{format, string::String, vec, vec::Vec};

use crate::unicode::Unicode;

/// One member of a character class.
#[derive(Clone, Debug)]
enum Item {
    Range(char, char),
    Category(Vec<u8>, bool),
    Space(bool),
    Digit(bool),
    Word(bool),
}

/// One node of a compiled pattern; nodes name their children by index.
#[derive(Clone, Debug)]
enum Node {
    Char(char, bool),
    Any,
    Class {
        negate: bool,
        fold: bool,
        items: Vec<Item>,
    },
    Seq(Vec<usize>),
    Alt(Vec<usize>),
    Repeat {
        node: usize,
        min: usize,
        max: usize,
        greedy: bool,
    },
    Look {
        node: usize,
        negate: bool,
    },
    LineStart,
    LineEnd,
    TextStart,
    TextEnd,
    Boundary(bool),
}

/// A compiled pattern.
#[derive(Clone, Debug)]
pub struct Regex {
    nodes: Vec<Node>,
    root: usize,
}

/// The pattern parser: the pattern, its cursor and the nodes it built.
struct Parser<'a> {
    pattern: &'a [char],
    at: usize,
    nodes: Vec<Node>,
}

/// The two-letter general category a `\p{..}` name spells.
fn category_name(name: &str) -> Option<&'static str> {
    Some(match name {
        "L" | "Letter" => "L",
        "Lu" | "Uppercase_Letter" => "Lu",
        "Ll" | "Lowercase_Letter" => "Ll",
        "Lt" | "Titlecase_Letter" => "Lt",
        "Lm" | "Modifier_Letter" => "Lm",
        "Lo" | "Other_Letter" => "Lo",
        "M" | "Mark" => "M",
        "Mn" | "Nonspacing_Mark" => "Mn",
        "Mc" | "Spacing_Mark" => "Mc",
        "Me" | "Enclosing_Mark" => "Me",
        "N" | "Number" => "N",
        "Nd" | "Decimal_Number" => "Nd",
        "Nl" | "Letter_Number" => "Nl",
        "No" | "Other_Number" => "No",
        "P" | "Punctuation" => "P",
        "Pc" | "Connector_Punctuation" => "Pc",
        "Pd" | "Dash_Punctuation" => "Pd",
        "Ps" | "Open_Punctuation" => "Ps",
        "Pe" | "Close_Punctuation" => "Pe",
        "Pi" | "Initial_Punctuation" => "Pi",
        "Pf" | "Final_Punctuation" => "Pf",
        "Po" | "Other_Punctuation" => "Po",
        "S" | "Symbol" => "S",
        "Sm" | "Math_Symbol" => "Sm",
        "Sc" | "Currency_Symbol" => "Sc",
        "Sk" | "Modifier_Symbol" => "Sk",
        "So" | "Other_Symbol" => "So",
        "Z" | "Separator" => "Z",
        "Zs" | "Space_Separator" => "Zs",
        "Zl" | "Line_Separator" => "Zl",
        "Zp" | "Paragraph_Separator" => "Zp",
        "C" | "Other" => "C",
        "Cc" | "Control" => "Cc",
        "Cf" | "Format" => "Cf",
        "Co" | "Private_Use" => "Co",
        "Cn" | "Unassigned" => "Cn",
        _ => return None,
    })
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.pattern.get(self.at).copied()
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn push(&mut self, node: Node) -> usize {
        self.nodes.push(node);
        self.nodes.len() - 1
    }

    fn alternation(&mut self, fold: bool) -> Result<usize, String> {
        let mut options = vec![self.sequence(fold)?];
        while self.eat('|') {
            options.push(self.sequence(fold)?);
        }
        Ok(if options.len() == 1 {
            options[0]
        } else {
            self.push(Node::Alt(options))
        })
    }

    fn sequence(&mut self, mut fold: bool) -> Result<usize, String> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            if c == '('
                && self.pattern.get(self.at + 1) == Some(&'?')
                && self.pattern.get(self.at + 2) == Some(&'i')
                && self.pattern.get(self.at + 3) == Some(&')')
            {
                self.at += 4;
                fold = true;
                continue;
            }
            let atom = self.atom(fold)?;
            let atom = self.quantifier(atom)?;
            items.push(atom);
        }
        Ok(if items.len() == 1 {
            items[0]
        } else {
            self.push(Node::Seq(items))
        })
    }

    fn number(&mut self) -> Option<usize> {
        let start = self.at;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.at += 1;
        }
        let text: String = self.pattern[start..self.at].iter().collect();
        text.parse().ok()
    }

    fn quantifier(&mut self, node: usize) -> Result<usize, String> {
        let (min, max) = match self.peek() {
            Some('*') => (0, usize::MAX),
            Some('+') => (1, usize::MAX),
            Some('?') => (0, 1),
            Some('{') => {
                let save = self.at;
                self.at += 1;
                let Some(min) = self.number() else {
                    self.at = save;
                    return Ok(node);
                };
                let max = if self.eat(',') {
                    self.number().unwrap_or(usize::MAX)
                } else {
                    min
                };
                if !self.eat('}') {
                    self.at = save;
                    return Ok(node);
                }
                self.at -= 1;
                (min, max)
            }
            _ => return Ok(node),
        };
        self.at += 1;
        let greedy = !self.eat('?');
        self.eat('+');
        let repeated = self.push(Node::Repeat {
            node,
            min,
            max,
            greedy,
        });
        self.quantifier(repeated)
    }

    fn escape_char(&mut self, c: char) -> Result<Option<char>, String> {
        Ok(Some(match c {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'f' => '\u{c}',
            'v' => '\u{b}',
            'a' => '\u{7}',
            'e' => '\u{1b}',
            '0' => '\0',
            'x' | 'u' => {
                let braced = self.eat('{');
                let start = self.at;
                let limit = if braced {
                    usize::MAX
                } else if c == 'x' {
                    2
                } else {
                    4
                };
                while self.at - start < limit
                    && self.peek().is_some_and(|c| c.is_ascii_hexdigit())
                {
                    self.at += 1;
                }
                let digits: String =
                    self.pattern[start..self.at].iter().collect();
                if braced && !self.eat('}') {
                    return Err(String::from("unterminated code point escape"));
                }
                let value = u32::from_str_radix(&digits, 16)
                    .map_err(|_| String::from("invalid code point escape"))?;
                char::from_u32(value)
                    .ok_or_else(|| String::from("invalid code point"))?
            }
            _ if c.is_ascii_alphanumeric() => return Ok(None),
            _ => c,
        }))
    }

    fn property(&mut self, negate: bool) -> Result<Item, String> {
        let mut negate = negate;
        let name: String = if self.eat('{') {
            if self.eat('^') {
                negate = !negate;
            }
            let start = self.at;
            while self.peek().is_some_and(|c| c != '}') {
                self.at += 1;
            }
            let name = self.pattern[start..self.at].iter().collect();
            if !self.eat('}') {
                return Err(String::from("unterminated property"));
            }
            name
        } else {
            let c =
                self.peek().ok_or_else(|| String::from("empty property"))?;
            self.at += 1;
            String::from(c)
        };
        let name = category_name(&name)
            .ok_or_else(|| format!("unsupported property {name}"))?;
        Ok(Item::Category(name.as_bytes().to_vec(), negate))
    }

    /// One escape that stands for a set, or `None` for a plain character.
    fn set_escape(&mut self, c: char) -> Result<Option<Item>, String> {
        Ok(Some(match c {
            's' => Item::Space(false),
            'S' => Item::Space(true),
            'd' => Item::Digit(false),
            'D' => Item::Digit(true),
            'w' => Item::Word(false),
            'W' => Item::Word(true),
            'p' => self.property(false)?,
            'P' => self.property(true)?,
            _ => return Ok(None),
        }))
    }

    fn class(&mut self, fold: bool) -> Result<usize, String> {
        let negate = self.eat('^');
        let mut items = Vec::new();
        let mut first = true;
        loop {
            let c = self
                .peek()
                .ok_or_else(|| String::from("unterminated class"))?;
            self.at += 1;
            if c == ']' && !first {
                break;
            }
            first = false;
            let low = if c == '\\' {
                let e = self
                    .peek()
                    .ok_or_else(|| String::from("dangling escape"))?;
                self.at += 1;
                if let Some(item) = self.set_escape(e)? {
                    items.push(item);
                    continue;
                }
                match self.escape_char(e)? {
                    Some(c) => c,
                    None => {
                        return Err(format!(
                            "unsupported escape \\{e} in class"
                        ));
                    }
                }
            } else if c == '[' {
                return Err(String::from("nested classes are unsupported"));
            } else {
                c
            };
            if self.peek() == Some('-')
                && self.pattern.get(self.at + 1).is_some_and(|c| *c != ']')
            {
                self.at += 1;
                let c = self
                    .peek()
                    .ok_or_else(|| String::from("unterminated range"))?;
                self.at += 1;
                let high = if c == '\\' {
                    let e = self
                        .peek()
                        .ok_or_else(|| String::from("dangling escape"))?;
                    self.at += 1;
                    self.escape_char(e)?
                        .ok_or_else(|| String::from("invalid range end"))?
                } else {
                    c
                };
                items.push(Item::Range(low, high));
            } else {
                items.push(Item::Range(low, low));
            }
        }
        Ok(self.push(Node::Class {
            negate,
            fold,
            items,
        }))
    }

    fn atom(&mut self, fold: bool) -> Result<usize, String> {
        let c = self.peek().ok_or_else(|| String::from("unexpected end"))?;
        self.at += 1;
        match c {
            '(' => {
                let (look, negate, fold) = if self.eat('?') {
                    if self.eat(':') {
                        (false, false, fold)
                    } else if self.eat('=') {
                        (true, false, fold)
                    } else if self.eat('!') {
                        (true, true, fold)
                    } else if self.eat('i') {
                        if !self.eat(':') {
                            return Err(String::from(
                                "unsupported group flags",
                            ));
                        }
                        (false, false, true)
                    } else {
                        return Err(String::from("unsupported group"));
                    }
                } else {
                    (false, false, fold)
                };
                let inner = self.alternation(fold)?;
                if !self.eat(')') {
                    return Err(String::from("unterminated group"));
                }
                Ok(if look {
                    self.push(Node::Look {
                        node: inner,
                        negate,
                    })
                } else {
                    inner
                })
            }
            '[' => self.class(fold),
            '.' => Ok(self.push(Node::Any)),
            '^' => Ok(self.push(Node::LineStart)),
            '$' => Ok(self.push(Node::LineEnd)),
            '\\' => {
                let e = self
                    .peek()
                    .ok_or_else(|| String::from("dangling escape"))?;
                self.at += 1;
                match e {
                    'A' => return Ok(self.push(Node::TextStart)),
                    'z' | 'Z' => return Ok(self.push(Node::TextEnd)),
                    'b' => return Ok(self.push(Node::Boundary(false))),
                    'B' => return Ok(self.push(Node::Boundary(true))),
                    _ => {}
                }
                if let Some(item) = self.set_escape(e)? {
                    return Ok(self.push(Node::Class {
                        negate: false,
                        fold,
                        items: vec![item],
                    }));
                }
                match self.escape_char(e)? {
                    Some(c) => Ok(self.push(Node::Char(c, fold))),
                    None => Err(format!("unsupported escape \\{e}")),
                }
            }
            c => Ok(self.push(Node::Char(c, fold))),
        }
    }
}

fn same(a: char, b: char, fold: bool) -> bool {
    a == b || (fold && a.to_lowercase().eq(b.to_lowercase()))
}

fn word(unicode: &Unicode, c: char) -> bool {
    let category = unicode.category(c);
    matches!(category[0], b'L' | b'M')
        || &category == b"Nd"
        || &category == b"Pc"
}

fn item_matches(unicode: &Unicode, item: &Item, c: char, fold: bool) -> bool {
    match item {
        Item::Range(low, high) => {
            (*low..=*high).contains(&c)
                || (fold
                    && c.to_lowercase()
                        .chain(c.to_uppercase())
                        .any(|other| (*low..=*high).contains(&other)))
        }
        Item::Category(name, negate) => {
            let category = unicode.category(c);
            let hit = if name.len() == 1 {
                category[0] == name[0]
            } else {
                category[..] == name[..]
            };
            hit != *negate
        }
        Item::Space(negate) => c.is_whitespace() != *negate,
        Item::Digit(negate) => (&unicode.category(c) == b"Nd") != *negate,
        Item::Word(negate) => word(unicode, c) != *negate,
    }
}

impl Regex {
    /// Compiles `pattern`, or answers why its syntax is out of reach.
    pub fn new(pattern: &str) -> Result<Self, String> {
        let chars: Vec<char> = pattern.chars().collect();
        let mut parser = Parser {
            pattern: &chars,
            at: 0,
            nodes: Vec::new(),
        };
        let root = parser.alternation(false)?;
        if parser.at != chars.len() {
            return Err(format!(
                "unexpected {:?} in pattern",
                chars[parser.at]
            ));
        }
        Ok(Self {
            nodes: parser.nodes,
            root,
        })
    }

    /// A pattern that matches `literal` exactly.
    pub fn literal(literal: &str) -> Self {
        let mut nodes: Vec<Node> =
            literal.chars().map(|c| Node::Char(c, false)).collect();
        let items = (0..nodes.len()).collect();
        nodes.push(Node::Seq(items));
        let root = nodes.len() - 1;
        Self { nodes, root }
    }

    fn single(
        &self,
        unicode: &Unicode,
        node: usize,
        text: &[char],
        at: usize,
    ) -> Option<bool> {
        let c = text.get(at).copied();
        Some(match &self.nodes[node] {
            Node::Char(expected, fold) => {
                c.is_some_and(|c| same(c, *expected, *fold))
            }
            Node::Any => c.is_some_and(|c| c != '\n'),
            Node::Class {
                negate,
                fold,
                items,
            } => c.is_some_and(|c| {
                items
                    .iter()
                    .any(|item| item_matches(unicode, item, c, *fold))
                    != *negate
            }),
            _ => return None,
        })
    }

    fn walk(
        &self,
        unicode: &Unicode,
        node: usize,
        text: &[char],
        at: usize,
        next: &mut dyn FnMut(usize) -> bool,
    ) -> bool {
        if let Some(hit) = self.single(unicode, node, text, at) {
            return hit && next(at + 1);
        }
        match &self.nodes[node] {
            Node::Seq(items) => {
                self.sequence(unicode, items, 0, text, at, &mut *next)
            }
            Node::Alt(options) => options.iter().any(|option| {
                self.walk(unicode, *option, text, at, &mut *next)
            }),
            Node::Repeat {
                node: inner,
                min,
                max,
                greedy,
            } => {
                if self.single(unicode, *inner, text, at).is_some() {
                    let mut count = 0usize;
                    while count < *max
                        && self.single(unicode, *inner, text, at + count)
                            == Some(true)
                    {
                        count += 1;
                    }
                    if count < *min {
                        return false;
                    }
                    if *greedy {
                        (*min..=count).rev().any(|taken| next(at + taken))
                    } else {
                        (*min..=count).any(|taken| next(at + taken))
                    }
                } else {
                    self.repeat(
                        unicode, *inner, *min, *max, *greedy, 0, text, at,
                        &mut *next,
                    )
                }
            }
            Node::Look {
                node: inner,
                negate,
            } => {
                let found = self.walk(unicode, *inner, text, at, &mut |_| true);
                found != *negate && next(at)
            }
            Node::LineStart => (at == 0 || text[at - 1] == '\n') && next(at),
            Node::LineEnd => (at == text.len() || text[at] == '\n') && next(at),
            Node::TextStart => at == 0 && next(at),
            Node::TextEnd => at == text.len() && next(at),
            Node::Boundary(negate) => {
                let before = at > 0 && word(unicode, text[at - 1]);
                let after = at < text.len() && word(unicode, text[at]);
                ((before != after) != *negate) && next(at)
            }
            Node::Char(..) | Node::Any | Node::Class { .. } => false,
        }
    }

    fn sequence(
        &self,
        unicode: &Unicode,
        items: &[usize],
        index: usize,
        text: &[char],
        at: usize,
        next: &mut dyn FnMut(usize) -> bool,
    ) -> bool {
        match items.get(index) {
            None => next(at),
            Some(item) => self.walk(unicode, *item, text, at, &mut |after| {
                self.sequence(
                    unicode,
                    items,
                    index + 1,
                    text,
                    after,
                    &mut *next,
                )
            }),
        }
    }

    /// Matches `inner` `min` to `max` times from `count` on, greedy or
    /// lazy, then `next`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the repetition state travels whole through the recursion"
    )]
    #[expect(
        clippy::if_same_then_else,
        reason = "the branches try the same two alternatives in opposite \
orders, which is the difference between a greedy and a lazy repetition"
    )]
    fn repeat(
        &self,
        unicode: &Unicode,
        inner: usize,
        min: usize,
        max: usize,
        greedy: bool,
        count: usize,
        text: &[char],
        at: usize,
        next: &mut dyn FnMut(usize) -> bool,
    ) -> bool {
        let more = |next: &mut dyn FnMut(usize) -> bool| {
            count < max
                && self.walk(unicode, inner, text, at, &mut |after| {
                    (after != at || count < min)
                        && self.repeat(
                            unicode,
                            inner,
                            min,
                            max,
                            greedy,
                            count + 1,
                            text,
                            after,
                            &mut *next,
                        )
                })
        };
        if greedy {
            more(&mut *next) || (count >= min && next(at))
        } else {
            (count >= min && next(at)) || more(&mut *next)
        }
    }

    /// The leftmost match at or after `start`: its start and end.
    pub fn find(
        &self,
        unicode: &Unicode,
        text: &[char],
        start: usize,
    ) -> Option<(usize, usize)> {
        for begin in start..=text.len() {
            let mut end = None;
            if self.walk(unicode, self.root, text, begin, &mut |after| {
                end = Some(after);
                true
            }) {
                return end.map(|end| (begin, end));
            }
        }
        None
    }

    /// Every non-overlapping, non-empty match in order.
    pub fn matches(
        &self,
        unicode: &Unicode,
        text: &[char],
    ) -> Vec<(usize, usize)> {
        let mut found = Vec::new();
        let mut at = 0usize;
        while at <= text.len() {
            match self.find(unicode, text, at) {
                Some((begin, end)) if end > begin => {
                    found.push((begin, end));
                    at = end;
                }
                Some((begin, _)) => at = begin + 1,
                None => break,
            }
        }
        found
    }
}
