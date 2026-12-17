//! Số đo độ phức tạp của từng hàm / method theo cây tree-sitter: độ phức tạp vòng (cyclomatic),
//! độ lồng tối đa, số dòng, số tham số.
//!
//! - Bảng node dùng chung cho mọi grammar (tên node của các grammar gần như không đụng nhau): chỉ
//!   xét node có tên (`is_named`), vì từ khoá như `if` của Go / JS cũng là node (không tên) cùng chữ.
//! - Closure / hàm ẩn danh trong thân hàm tính vào hàm chứa nó; hàm lồng có tên (là một symbol
//!   riêng, như `def` trong `def` của Ruby) được đo riêng và không cộng vào hàm ngoài.
//! - Block lặp (`each do`, callback) không tăng độ lồng: DSL kiểu `respond_to do`, `transaction do`
//!   sẽ làm mọi action Rails "lồng sâu" dù logic phẳng. Chỉ cấu trúc điều khiển (if / vòng lặp /
//!   switch / try) mới tăng độ lồng; `else if` / `elsif` là nhánh ngang, không lồng thêm.

use super::{Decl, Kind, Symbol, Unit, each_unit, walk_decls};
use anyhow::Result;
use std::collections::HashSet;
use tree_sitter::Node;

/// Số đo của một hàm.
#[derive(Clone, Debug)]
pub struct FnMetrics {
    pub symbol: Symbol,
    /// 1 + số điểm rẽ nhánh.
    pub cyclomatic: usize,
    /// Số tầng cấu trúc điều khiển lồng nhau sâu nhất (0 = thân phẳng).
    pub nesting: usize,
    /// Số dòng của hàm (từ dòng khai báo tới dòng đóng).
    pub lines: usize,
    pub params: usize,
}

/// Số đo của mọi hàm / method / component trong file. `None` = không có grammar.
pub fn functions(path: &str, text: &str) -> Option<Result<Vec<FnMetrics>>> {
    each_unit(path, text, measure_unit, |m: &FnMetrics| &m.symbol)
}

fn measure_unit(
    u: &Unit,
    tree: &tree_sitter::Tree,
    text: &str,
    starts: &[usize],
    out: &mut Vec<FnMetrics>,
) {
    let mut found: Vec<(Symbol, Node)> = Vec::new();
    walk_decls(u, tree, text, starts, |s, d| {
        if matches!(s.kind, Kind::Function | Kind::Method | Kind::Component)
            && let Some(n) = function_node(d, u.spec.functions)
        {
            found.push((s, n));
        }
    });
    let named: HashSet<usize> = found.iter().map(|(_, n)| n.id()).collect();
    for (symbol, node) in found {
        let (cyclomatic, nesting) = walk(node, u.src, &named);
        let start = node.start_position().row;
        let end = node.end_position();
        let end_row = if end.column == 0 && end.row > start {
            end.row - 1
        } else {
            end.row
        };
        out.push(FnMetrics {
            symbol,
            cyclomatic,
            nesting,
            lines: end_row - start + 1,
            params: params(node, u.src),
        });
    }
}

/// Node thân hàm của một khai báo: tổ tiên gần nhất của tên là node hàm (`def`, `function`...),
/// hoặc node hàm đầu tiên bên trong khối (`const f = () => {}`, `save: function () {}`).
/// Khai báo không có thân (`function_signature` của TS) thì không có.
fn function_node<'t>(d: &Decl<'t>, functions: &[&str]) -> Option<Node<'t>> {
    let mut n = d.name_node.parent();
    while let Some(x) = n {
        if functions.contains(&x.kind()) {
            return Some(x);
        }
        if x.id() == d.range.id() {
            break;
        }
        n = x.parent();
    }
    let mut queue = std::collections::VecDeque::from([d.range]);
    let mut cursor = d.range.walk();
    while let Some(x) = queue.pop_front() {
        if functions.contains(&x.kind()) {
            return Some(x);
        }
        queue.extend(x.named_children(&mut cursor));
    }
    None
}

/// Node điểm rẽ nhánh (mỗi node +1 độ phức tạp vòng).
const DECISIONS: &[&str] = &[
    // Ruby
    "if",
    "elsif",
    "unless",
    "while",
    "until",
    "for",
    "when",
    "in_clause",
    "rescue",
    "conditional",
    "if_modifier",
    "unless_modifier",
    "while_modifier",
    "until_modifier",
    "rescue_modifier",
    // JS / TS / PHP / Go / Python / C# (tên node trùng nhau giữa các grammar)
    "if_statement",
    "for_statement",
    "for_in_statement",
    "foreach_statement",
    "while_statement",
    "do_statement",
    "switch_case",
    "case_statement",
    "switch_section",
    "catch_clause",
    "ternary_expression",
    "conditional_expression",
    "else_if_clause",
    // Python
    "elif_clause",
    "except_clause",
    "for_in_clause",
    "if_clause",
    "case_clause",
    // Go
    "expression_case",
    "type_case",
    "communication_case",
    // Rust (nhánh `match` tính riêng ở `match_block`)
    "if_expression",
    "while_expression",
    "for_expression",
];

/// Node mở một tầng lồng.
const NESTING: &[&str] = &[
    // Ruby
    "if",
    "unless",
    "while",
    "until",
    "for",
    "case",
    "case_match",
    // Họ C / Python / PHP / Go
    "if_statement",
    "for_statement",
    "for_in_statement",
    "foreach_statement",
    "while_statement",
    "do_statement",
    "switch_statement",
    "try_statement",
    "match_statement",
    "expression_switch_statement",
    "type_switch_statement",
    "select_statement",
    // Rust / PHP 8
    "if_expression",
    "while_expression",
    "for_expression",
    "loop_expression",
    "match_expression",
];

/// Toán tử logic tạo nhánh (`a && b` là hai đường đi).
const LOGICAL: &[&str] = &["&&", "||", "and", "or", "??"];

fn decisions(node: Node, src: &str) -> usize {
    if !node.is_named() {
        return 0;
    }
    let kind = node.kind();
    if DECISIONS.contains(&kind) {
        return 1;
    }
    match kind {
        "binary" | "binary_expression" | "boolean_operator" => node
            .child_by_field_name("operator")
            .is_some_and(|op| LOGICAL.contains(&super::text(op, src)))
            .into(),
        // `match` của Rust: n nhánh = n - 1 điểm rẽ.
        "match_block" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .filter(|c| c.kind() == "match_arm")
                .count()
                .saturating_sub(1)
        }
        _ => 0,
    }
}

/// `else if`: `if` nằm trong nhánh else của một `if` khác là nhánh ngang, không lồng thêm.
fn is_else_if(node: Node) -> bool {
    let Some(p) = node.parent() else {
        return false;
    };
    p.kind() == "else_clause"
        || (p.kind() == node.kind()
            && p.child_by_field_name("alternative")
                .is_some_and(|a| a.id() == node.id()))
}

/// (độ phức tạp vòng, độ lồng tối đa) của thân hàm `root`, bỏ qua hàm có tên lồng bên trong.
fn walk(root: Node, src: &str, named: &HashSet<usize>) -> (usize, usize) {
    let mut cc = 1;
    let mut max_depth = 0;
    let mut stack = vec![(root, 0usize)];
    let mut cursor = root.walk();
    while let Some((node, depth)) = stack.pop() {
        cc += decisions(node, src);
        let depth = if node.is_named() && NESTING.contains(&node.kind()) && !is_else_if(node) {
            depth + 1
        } else {
            depth
        };
        max_depth = max_depth.max(depth);
        for ch in node.children(&mut cursor) {
            if !named.contains(&ch.id()) {
                stack.push((ch, depth));
            }
        }
    }
    (cc, max_depth)
}

/// Số tham số khai báo (không tính `self` của Rust / Python).
fn params(node: Node, src: &str) -> usize {
    let Some(list) = node
        .child_by_field_name("parameters")
        .or_else(|| node.child_by_field_name("parameter"))
    else {
        return 0;
    };
    // Arrow function một tham số không ngoặc: `x => x + 1`.
    if list.kind() == "identifier" {
        return 1;
    }
    let mut cursor = list.walk();
    let mut n = 0;
    for (i, c) in list.named_children(&mut cursor).enumerate() {
        match c.kind() {
            "comment" | "self_parameter" => {}
            // Go: `a, b int` là một khai báo hai tên.
            "parameter_declaration" | "variadic_parameter_declaration" => {
                let mut cur = c.walk();
                n += c.children_by_field_name("name", &mut cur).count().max(1);
            }
            "identifier" if i == 0 && matches!(super::text(c, src), "self" | "cls") => {}
            _ => n += 1,
        }
    }
    n
}

// Không có grammar nào thì không có gì để đo.
#[cfg(all(
    test,
    any(
        feature = "ruby",
        feature = "javascript",
        feature = "python",
        feature = "go",
        feature = "php",
        feature = "rust"
    )
))]
mod tests {
    use super::*;

    /// (tên, cc, lồng, dòng, tham số) của mọi hàm.
    fn m(path: &str, src: &str) -> Vec<(String, usize, usize, usize, usize)> {
        functions(path, src)
            .expect("có grammar")
            .unwrap()
            .into_iter()
            .map(|f| {
                (
                    f.symbol.qualified(),
                    f.cyclomatic,
                    f.nesting,
                    f.lines,
                    f.params,
                )
            })
            .collect()
    }

    #[cfg(feature = "ruby")]
    #[test]
    fn do_phuc_tap_ruby() {
        let src = "\
class A
  def go(a, b = 1, *rest, k:, &blk)
    if a && b
      x = 1
    elsif a || k
      items.each do |i|
        while i > 0
          i -= 1
        end
      end
    else
      y = a ? 1 : 2
    end
    return 1 unless b
    case a
    when 1 then 2
    when 2 then 3
    end
  rescue StandardError
    nil
  end

  def flat; 1; end
end
";
        // if, &&, elsif, ||, while, ternary, unless, when x2, rescue = 10 -> 11.
        // Lồng sâu nhất: if > while (block `each` không tính) = 2.
        assert_eq!(
            m("a.rb", src),
            vec![
                ("A::go".into(), 11, 2, 20, 5),
                ("A::flat".into(), 1, 0, 1, 0)
            ]
        );
    }

    #[cfg(feature = "javascript")]
    #[test]
    fn do_phuc_tap_js_else_if_khong_long() {
        let src = "\
function pick(a, b, c) {
  if (a) {
    return 1;
  } else if (b) {
    return 2;
  } else if (c ?? a) {
    for (const x of a) { if (x) { return x; } }
  }
  switch (a) { case 1: return 1; case 2: return 2; default: return 0; }
}
const f = (x) => x?.y ? 1 : 0;
";
        // if, else if x2, ??, for, if, case x2 = 8 -> 9; ternary ở f -> 2; `?.` không tính.
        // Lồng: if > for > if = 3 (else if không thêm tầng).
        assert_eq!(
            m("a.js", src),
            vec![("pick".into(), 9, 3, 10, 3), ("f".into(), 2, 0, 1, 1)]
        );
    }

    #[cfg(feature = "python")]
    #[test]
    fn do_phuc_tap_python() {
        let src = "\
class A:
    def go(self, a, b):
        if a and b:
            return [x for x in a if x]
        elif a:
            try:
                pass
            except ValueError:
                pass
        return 1 if b else 2
";
        // if, and, for_in_clause, if_clause, elif, except, conditional = 7 -> 8; lồng: if > try = 2.
        assert_eq!(m("a.py", src), vec![("A.go".into(), 8, 2, 9, 2)]);
    }

    #[cfg(feature = "go")]
    #[test]
    fn do_phuc_tap_go() {
        let src = "\
package x

func Go(a, b int, c string) int {
	if a > 0 && b > 0 {
		for i := 0; i < a; i++ {
		}
	} else if b > 0 {
		return 2
	}
	switch c {
	case \"a\":
		return 1
	default:
		return 0
	}
}
";
        // if, &&, for, else if, case = 5 -> 6; lồng: if > for = 2.
        assert_eq!(m("a.go", src), vec![("Go".into(), 6, 2, 14, 3)]);
    }

    #[cfg(feature = "php")]
    #[test]
    fn do_phuc_tap_php() {
        let src = "<?php
function go($a, $b) {
    if ($a || $b) {
        foreach ($a as $x) {}
    } elseif ($b) {
        return $a ?: $b;
    }
    try { x(); } catch (Exception $e) {}
}
";
        // if, ||, foreach, elseif, ternary, catch = 6 -> 7; lồng: if > foreach = 2.
        assert_eq!(m("a.php", src), vec![("go".into(), 7, 2, 8, 2)]);
    }

    #[cfg(feature = "rust")]
    #[test]
    fn do_phuc_tap_rust() {
        let src = "\
impl A {
    fn go(&self, a: u8, b: bool) -> u8 {
        let f = |x: u8| if x > 1 { 1 } else { 0 };
        match a {
            0 => 1,
            1 if b => 2,
            _ => {
                if b && a > 2 {
                    loop { break; }
                }
                3
            }
        }
    }
}
";
        // closure if, match 3 nhánh = 2, if, && = 5 -> 6; lồng: match > if > loop = 3.
        assert_eq!(m("a.rs", src), vec![("A::go".into(), 6, 3, 13, 2)]);
    }

    #[cfg(feature = "ruby")]
    #[test]
    fn ham_long_co_ten_do_rieng() {
        let src = "def outer\n  def inner\n    x if y\n  end\n  a if b\nend\n";
        assert_eq!(
            m("a.rb", src),
            vec![
                ("outer".into(), 2, 0, 6, 0),
                ("outer::inner".into(), 2, 0, 3, 0)
            ]
        );
    }
}
