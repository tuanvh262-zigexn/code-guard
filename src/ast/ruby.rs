//! Grammar Ruby: class / module / def / def self. / hằng.

use super::{Ctx, Decl, Kind, Spec, text};
use tree_sitter::{Language, Node};

fn language() -> Language {
    tree_sitter_ruby::LANGUAGE.into()
}

pub static SPEC: Spec = Spec {
    id: "ruby",
    language,
    sep: "::",
    idents: &[
        ("identifier", ""),
        ("constant", ""),
        // `before_action :load_user`, `send(:name)`, `delegate :x, to: :y`: tên method viết dạng symbol.
        ("simple_symbol", ":"),
        // Tên tham số từ khoá / khoá hash: `find(id: 1)`.
        ("hash_key_symbol", ""),
        ("instance_variable", ""),
        ("class_variable", ""),
        ("global_variable", ""),
    ],
    // Block (`do ... end`) không tính là thân hàm: `included do def x ... end end` của concern vẫn
    // là method của module.
    functions: &["method", "singleton_method", "lambda"],
    classify,
};

fn classify<'t>(node: Node<'t>, src: &str, ctx: &Ctx) -> Option<Decl<'t>> {
    let named = |kind: Kind| -> Option<Decl<'t>> {
        let n = node.child_by_field_name("name")?;
        Some(Decl::new(kind, text(n, src).to_string(), n, node))
    };
    match node.kind() {
        "class" => Some(named(Kind::Class)?.scoped()),
        "module" => Some(named(Kind::Module)?.scoped()),
        "method" => {
            let mut d = named(if ctx.in_type && !ctx.in_function {
                Kind::Method
            } else {
                Kind::Function
            })?;
            // `class << self` ... `def x`: method của lớp, viết như `def self.x`.
            let parent = node.parent();
            let singleton = parent.is_some_and(|p| p.kind() == "singleton_class")
                || parent
                    .filter(|p| p.kind() == "body_statement")
                    .and_then(|p| p.parent())
                    .is_some_and(|g| g.kind() == "singleton_class");
            if singleton {
                d.name = format!("self.{}", d.name);
            }
            Some(d.scoped())
        }
        "singleton_method" => {
            let n = node.child_by_field_name("name")?;
            let object = node
                .child_by_field_name("object")
                .map_or("self", |o| text(o, src));
            Some(Decl::new(Kind::Method, format!("{object}.{}", text(n, src)), n, node).scoped())
        }
        // `LIMIT = 10` ở cấp file / class / module.
        "assignment" if !ctx.in_function => {
            let left = node.child_by_field_name("left")?;
            (left.kind() == "constant")
                .then(|| Decl::new(Kind::Const, text(left, src).to_string(), left, node))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::ast::testutil::{outline, range, refs};

    const SRC: &str = "\
module Admin
  # User.find trong comment không tính
  class User < Base
    LIMIT = 10
    before_action :find

    def find(id)
      x = \"find\"
      @find = find_by(id: id)
    end

    def self.build
      new
    end

    class << self
      def find_all
        []
      end
    end
  end
end
";

    #[test]
    fn ruby_outline_day_du_container() {
        assert_eq!(
            outline("app/models/user.rb", SRC),
            vec![
                (1, "Admin".into(), "module"),
                (3, "Admin::User".into(), "class"),
                (4, "Admin::User::LIMIT".into(), "const"),
                (7, "Admin::User::find".into(), "method"),
                (12, "Admin::User::self.build".into(), "method"),
                (17, "Admin::User::self.find_all".into(), "method"),
            ]
        );
    }

    #[test]
    fn ruby_doc_symbol_dung_khoi() {
        assert_eq!(range("a.rb", SRC, "find"), (7, 10));
        assert_eq!(range("a.rb", SRC, "User.build"), (12, 14));
        assert_eq!(range("a.rb", SRC, "find_all"), (17, 19));
        assert_eq!(range("a.rb", SRC, "User"), (3, 21));
        // Thụt lề lệch không làm cắt sai khối (regex cũ dựa vào thụt lề).
        let odd = "class A\ndef go\n  if x\n  end\n    y\nend\nend\n";
        assert_eq!(range("a.rb", odd, "go"), (2, 6));
    }

    #[test]
    fn ruby_cho_dung_bo_qua_comment_va_chuoi() {
        // Dòng 2 (comment) và chuỗi "find" ở dòng 8 không tính; symbol `:find` có tính.
        assert_eq!(refs("a.rb", SRC, "find"), vec![(5, false), (7, true)]);
        assert_eq!(refs("a.rb", SRC, "@find"), vec![(9, false)]);
        assert_eq!(refs("a.rb", SRC, "id"), vec![(7, false), (9, false)]);
        assert_eq!(refs("Gemfile", "gem 'x' # x\n", "x"), vec![]);
    }
}
