//! Grammar Rust: mod / struct / enum / union / trait / impl (container = kiểu được impl) / fn /
//! const / static / type / macro_rules.

use super::{Ctx, Decl, Kind, Spec, text};
use tree_sitter::{Language, Node};

fn language() -> Language {
    tree_sitter_rust::LANGUAGE.into()
}

pub static SPEC: Spec = Spec {
    id: "rust",
    language,
    sep: "::",
    idents: &[
        ("identifier", ""),
        ("field_identifier", ""),
        ("type_identifier", ""),
        ("shorthand_field_identifier", ""),
    ],
    functions: &["function_item", "closure_expression"],
    classify,
};

/// Tên kiểu của `impl`: `impl<T> Store<T>` -> `Store`, `impl fmt::Display for x::Engine` -> `Engine`.
fn type_name<'t>(mut t: Node<'t>) -> Node<'t> {
    loop {
        let next = match t.kind() {
            "generic_type" => t.child_by_field_name("type"),
            "scoped_type_identifier" | "scoped_identifier" => t.child_by_field_name("name"),
            "reference_type" => t.child_by_field_name("type"),
            _ => None,
        };
        match next {
            Some(n) => t = n,
            None => return t,
        }
    }
}

/// Attribute (`#[derive]`, `#[test]`) và doc comment `///` liền trước khai báo thuộc về khối của nó.
fn with_attributes<'t>(node: Node<'t>, src: &str) -> Node<'t> {
    let mut first = node;
    while let Some(p) = first.prev_sibling() {
        let doc = matches!(p.kind(), "line_comment" | "block_comment")
            && (text(p, src).starts_with("///") || text(p, src).starts_with("/**"));
        // Chỉ nhận khi liền dòng: comment cách một dòng trống là của đoạn khác.
        let adjacent = p.end_position().row + 1 >= first.start_position().row;
        if !(adjacent && (p.kind() == "attribute_item" || doc)) {
            break;
        }
        first = p;
    }
    first
}

fn classify<'t>(node: Node<'t>, src: &str, ctx: &Ctx) -> Option<Decl<'t>> {
    let named = |kind: Kind| -> Option<Decl<'t>> {
        let n = node.child_by_field_name("name")?;
        Some(Decl::new(kind, text(n, src).to_string(), n, node))
    };
    let mut d = match node.kind() {
        "mod_item" => Some(named(Kind::Module)?.scoped()),
        "struct_item" | "union_item" => named(Kind::Struct),
        "enum_item" => named(Kind::Enum),
        "trait_item" => Some(named(Kind::Trait)?.scoped()),
        "impl_item" => {
            let n = type_name(node.child_by_field_name("type")?);
            Some(Decl::new(Kind::Impl, text(n, src).into(), n, node).scoped())
        }
        "function_item" | "function_signature_item" => {
            let kind = if ctx.in_type && !ctx.in_function {
                Kind::Method
            } else {
                Kind::Function
            };
            Some(named(kind)?.scoped())
        }
        "const_item" | "static_item" if !ctx.in_function => named(Kind::Const),
        "type_item" if !ctx.in_function => named(Kind::Type),
        "macro_definition" => named(Kind::Macro),
        _ => None,
    }?;
    d.first = with_attributes(node, src);
    Some(d)
}

#[cfg(test)]
mod tests {
    use crate::ast::testutil::{outline, range, refs};

    const SRC: &str = "\
//! Engine trong comment không tính.
pub mod engine {
    pub const LIMIT: usize = 10;

    pub struct Engine {
        rules: Vec<String>,
    }

    impl<T> Default for Wrapper<T> {}

    impl Engine {
        /// Kiểm tra.
        #[inline]
        pub fn check(&self) -> usize {
            let msg = \"Engine::check\";
            let f = |x: usize| x + LIMIT;
            f(self.rules.len())
        }
    }

    pub trait Rule {
        fn apply(&self);
    }

    type Alias = Engine;

    macro_rules! make {
        () => { Engine { rules: vec![] } };
    }
}
";

    #[test]
    fn rust_outline_impl_la_container() {
        assert_eq!(
            outline("src/a.rs", SRC),
            vec![
                (2, "engine".into(), "module"),
                (3, "engine::LIMIT".into(), "const"),
                (5, "engine::Engine".into(), "struct"),
                (9, "engine::Wrapper".into(), "impl"),
                (11, "engine::Engine".into(), "impl"),
                (14, "engine::Engine::check".into(), "method"),
                (21, "engine::Rule".into(), "trait"),
                (22, "engine::Rule::apply".into(), "method"),
                (25, "engine::Alias".into(), "type"),
                (27, "engine::make".into(), "macro"),
            ]
        );
        // Khối gồm doc comment và attribute ở trước.
        assert_eq!(range("src/a.rs", SRC, "Engine::check"), (12, 18));
        assert_eq!(range("src/a.rs", SRC, "Rule"), (21, 23));
    }

    #[test]
    fn rust_cho_dung_bo_qua_comment_va_chuoi() {
        // Dòng 1 (comment) và chuỗi ở dòng 15 không tính; trong macro_rules có tính.
        assert_eq!(
            refs("src/a.rs", SRC, "Engine"),
            vec![(5, true), (11, false), (25, false), (28, false)]
        );
        assert_eq!(refs("src/a.rs", SRC, "LIMIT"), vec![(3, true), (16, false)]);
    }
}
