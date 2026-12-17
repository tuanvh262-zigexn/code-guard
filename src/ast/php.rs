//! Grammar PHP (cả file trộn HTML): namespace / class / interface / trait / enum / function / method /
//! const.

use super::{Ctx, Decl, Kind, Spec, text};
use tree_sitter::{Language, Node};

fn language() -> Language {
    tree_sitter_php::LANGUAGE_PHP.into()
}

pub static SPEC: Spec = Spec {
    id: "php",
    language,
    sep: "::",
    // `$total` là `variable_name` chứa node `name` = `total`.
    idents: &[("name", "")],
    functions: &[
        "function_definition",
        "method_declaration",
        "anonymous_function",
        "arrow_function",
    ],
    classify,
};

fn classify<'t>(node: Node<'t>, src: &str, ctx: &Ctx) -> Option<Decl<'t>> {
    let named = |kind: Kind| -> Option<Decl<'t>> {
        let n = node.child_by_field_name("name")?;
        Some(Decl::new(kind, text(n, src).to_string(), n, node))
    };
    match node.kind() {
        // `namespace App\Models;` không bọc phần sau, nên không làm container.
        "namespace_definition" => named(Kind::Module),
        "class_declaration" => Some(named(Kind::Class)?.scoped()),
        "interface_declaration" => Some(named(Kind::Interface)?.scoped()),
        "trait_declaration" => Some(named(Kind::Trait)?.scoped()),
        "enum_declaration" => Some(named(Kind::Enum)?.scoped()),
        "function_definition" => Some(named(Kind::Function)?.scoped()),
        "method_declaration" => Some(named(Kind::Method)?.scoped()),
        "const_declaration" if !ctx.in_function => {
            let mut cursor = node.walk();
            let el = node
                .named_children(&mut cursor)
                .find(|c| c.kind() == "const_element")?;
            let mut cursor = el.walk();
            let n = el
                .named_children(&mut cursor)
                .find(|c| c.kind() == "name")?;
            Some(Decl::new(Kind::Const, text(n, src).into(), n, node))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::ast::testutil::{outline, range, refs};

    const SRC: &str = "\
<html><?php
namespace App\\Models;

// total() trong comment
interface HasTotal { public function total(): int; }

class Order implements HasTotal
{
    const MAX = 10;

    public function total(): int
    {
        $total = 'total';
        return $this->sum($total);
    }
}

function helper() { return (new Order())->total(); }
";

    #[test]
    fn php_outline_va_doc_symbol() {
        assert_eq!(
            outline("a.php", SRC),
            vec![
                (2, "App\\Models".into(), "module"),
                (5, "HasTotal".into(), "interface"),
                (5, "HasTotal::total".into(), "method"),
                (7, "Order".into(), "class"),
                (9, "Order::MAX".into(), "const"),
                (11, "Order::total".into(), "method"),
                (18, "helper".into(), "function"),
            ]
        );
        assert_eq!(range("a.php", SRC, "Order::total"), (11, 15));
        assert_eq!(range("a.php", SRC, "Order"), (7, 16));
    }

    #[test]
    fn php_cho_dung_bo_qua_comment_va_chuoi() {
        // Dòng 13: biến `$total` có tính, chuỗi 'total' không.
        assert_eq!(
            refs("a.php", SRC, "total"),
            vec![(5, true), (11, true), (13, false), (14, false), (18, false)]
        );
    }
}
