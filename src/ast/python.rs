//! Grammar Python: class / def (kể cả decorator) / hằng viết hoa.

use super::{Ctx, Decl, Kind, Spec, text};
use tree_sitter::{Language, Node};

fn language() -> Language {
    tree_sitter_python::LANGUAGE.into()
}

pub static SPEC: Spec = Spec {
    id: "python",
    language,
    sep: ".",
    idents: &[("identifier", "")],
    functions: &["function_definition", "lambda"],
    classify,
};

/// Khối đọc ra gồm cả decorator (`@property`, `@app.route(...)`).
fn with_decorators(node: Node) -> Node {
    match node.parent() {
        Some(p) if p.kind() == "decorated_definition" => p,
        _ => node,
    }
}

fn classify<'t>(node: Node<'t>, src: &str, ctx: &Ctx) -> Option<Decl<'t>> {
    match node.kind() {
        "class_definition" => {
            let n = node.child_by_field_name("name")?;
            Some(Decl::new(Kind::Class, text(n, src).into(), n, with_decorators(node)).scoped())
        }
        "function_definition" => {
            let n = node.child_by_field_name("name")?;
            let kind = if ctx.in_type && !ctx.in_function {
                Kind::Method
            } else {
                Kind::Function
            };
            Some(Decl::new(kind, text(n, src).into(), n, with_decorators(node)).scoped())
        }
        // Hằng theo quy ước: tên viết hoa gán ở cấp module / class.
        "assignment" if !ctx.in_function => {
            let left = node.child_by_field_name("left")?;
            let name = text(left, src);
            let constant = left.kind() == "identifier"
                && name.starts_with(|c: char| c.is_ascii_uppercase())
                && !name.chars().any(|c| c.is_ascii_lowercase());
            constant.then(|| Decl::new(Kind::Const, name.into(), left, node))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::ast::testutil::{outline, range, refs};

    const SRC: &str = "\
MAX_SIZE = 10
debug = False


class Order:
    \"\"\"Order: total() trong docstring không tính.\"\"\"

    @property
    def total(self):
        def helper():
            return 1
        return helper() + MAX_SIZE

    async def save(self, total=None):
        # total trong comment
        return self.total
";

    #[test]
    fn python_outline_va_decorator() {
        assert_eq!(
            outline("a.py", SRC),
            vec![
                (1, "MAX_SIZE".into(), "const"),
                (5, "Order".into(), "class"),
                (9, "Order.total".into(), "method"),
                (10, "Order.total.helper".into(), "function"),
                (14, "Order.save".into(), "method"),
            ]
        );
        // Khối của `total` gồm decorator ở dòng 8.
        assert_eq!(range("a.py", SRC, "Order.total"), (8, 12));
        assert_eq!(range("a.py", SRC, "save"), (14, 16));
    }

    #[test]
    fn python_cho_dung_bo_qua_comment_va_chuoi() {
        assert_eq!(
            refs("a.py", SRC, "total"),
            vec![(9, true), (14, false), (16, false)]
        );
    }
}
