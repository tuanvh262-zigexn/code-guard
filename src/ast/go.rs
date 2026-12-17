//! Grammar Go: func / method (container = kiểu receiver) / type / const.

use super::{Ctx, Decl, Kind, Spec, text};
use tree_sitter::{Language, Node};

fn language() -> Language {
    tree_sitter_go::LANGUAGE.into()
}

pub static SPEC: Spec = Spec {
    id: "go",
    language,
    sep: ".",
    idents: &[
        ("identifier", ""),
        ("field_identifier", ""),
        ("type_identifier", ""),
        ("package_identifier", ""),
    ],
    functions: &["function_declaration", "method_declaration", "func_literal"],
    classify,
};

/// Tên kiểu của receiver: `(s *Store[T])` -> `Store`.
fn receiver_type<'s>(node: Node, src: &'s str) -> Option<&'s str> {
    let list = node.child_by_field_name("receiver")?;
    let mut cursor = list.walk();
    let param = list
        .named_children(&mut cursor)
        .find(|c| c.kind() == "parameter_declaration")?;
    let mut t = param.child_by_field_name("type")?;
    loop {
        t = match t.kind() {
            "pointer_type" => t.named_child(0)?,
            "generic_type" => t.child_by_field_name("type")?,
            _ => return Some(text(t, src)),
        };
    }
}

/// Khai báo đứng một mình (`type X struct`) thì khối gồm cả từ khoá; trong nhóm `type (...)` thì chỉ
/// lấy dòng của nó.
fn alone(node: Node) -> Node {
    match node.parent() {
        Some(p) if p.named_child_count() == 1 => p,
        _ => node,
    }
}

fn classify<'t>(node: Node<'t>, src: &str, ctx: &Ctx) -> Option<Decl<'t>> {
    match node.kind() {
        "function_declaration" => {
            let n = node.child_by_field_name("name")?;
            Some(Decl::new(Kind::Function, text(n, src).into(), n, node).scoped())
        }
        "method_declaration" => {
            let n = node.child_by_field_name("name")?;
            let mut d = Decl::new(Kind::Method, text(n, src).into(), n, node);
            d.container = receiver_type(node, src).map(str::to_string);
            Some(d.scoped())
        }
        "type_spec" | "type_alias" => {
            let n = node.child_by_field_name("name")?;
            let kind = match node.child_by_field_name("type").map(|t| t.kind()) {
                Some("struct_type") if node.kind() == "type_spec" => Kind::Struct,
                Some("interface_type") if node.kind() == "type_spec" => Kind::Interface,
                _ => Kind::Type,
            };
            Some(Decl::new(kind, text(n, src).into(), n, alone(node)))
        }
        "const_spec" if !ctx.in_function => {
            let n = node.child_by_field_name("name")?;
            Some(Decl::new(Kind::Const, text(n, src).into(), n, alone(node)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::ast::testutil::{outline, range, refs};

    const SRC: &str = "\
package store

// Store: Get trong comment không tính.
type Store struct {
\tdata map[string]int
}

type (
\tGetter interface{ Get(k string) int }
\tID = int
)

const Limit = 10

func New() *Store {
\treturn &Store{data: map[string]int{\"Get\": 1}}
}

func (s *Store) Get(k string) int {
\treturn s.data[k]
}
";

    #[test]
    fn go_outline_va_receiver() {
        assert_eq!(
            outline("a.go", SRC),
            vec![
                (4, "Store".into(), "struct"),
                (9, "Getter".into(), "interface"),
                (10, "ID".into(), "type"),
                (13, "Limit".into(), "const"),
                (15, "New".into(), "function"),
                (19, "Store.Get".into(), "method"),
            ]
        );
        assert_eq!(range("a.go", SRC, "Store.Get"), (19, 21));
        assert_eq!(range("a.go", SRC, "Store"), (4, 6));
        assert_eq!(range("a.go", SRC, "ID"), (10, 10));
    }

    #[test]
    fn go_cho_dung_bo_qua_comment_va_chuoi() {
        assert_eq!(refs("a.go", SRC, "Get"), vec![(9, false), (19, true)]);
        assert_eq!(
            refs("a.go", SRC, "Store"),
            vec![(4, true), (15, false), (16, false), (19, false)]
        );
    }
}
