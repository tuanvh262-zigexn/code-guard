//! Grammar JavaScript / TypeScript / TSX, và khối `<script>` của Vue / Svelte.

use super::{Ctx, Decl, Kind, Spec, text};
use regex::Regex;
use std::ops::Range;
use std::sync::OnceLock;
use tree_sitter::{Language, Node};

fn javascript() -> Language {
    tree_sitter_javascript::LANGUAGE.into()
}

fn typescript() -> Language {
    tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
}

fn tsx() -> Language {
    tree_sitter_typescript::LANGUAGE_TSX.into()
}

const IDENTS: &[(&str, &str)] = &[
    ("identifier", ""),
    ("property_identifier", ""),
    ("shorthand_property_identifier", ""),
    ("shorthand_property_identifier_pattern", ""),
    ("type_identifier", ""),
    ("private_property_identifier", ""),
];

const FUNCTIONS: &[&str] = &[
    "function_declaration",
    "generator_function_declaration",
    "function_expression",
    "function",
    "generator_function",
    "arrow_function",
    "method_definition",
];

/// JS (cả JSX).
pub static JAVASCRIPT: Spec = Spec {
    id: "javascript",
    language: javascript,
    sep: ".",
    idents: IDENTS,
    functions: FUNCTIONS,
    classify,
};

pub static TYPESCRIPT: Spec = Spec {
    id: "typescript",
    language: typescript,
    sep: ".",
    idents: IDENTS,
    functions: FUNCTIONS,
    classify,
};

pub static TSX: Spec = Spec {
    id: "tsx",
    language: tsx,
    sep: ".",
    idents: IDENTS,
    functions: FUNCTIONS,
    classify,
};

/// Các khối `<script>` của file Vue / Svelte: (grammar theo `lang`, vị trí byte của nội dung).
pub fn script_blocks(text: &str) -> Vec<(&'static Spec, Range<usize>)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#"(?s)<script\b([^>]*)>(.*?)</script\s*>"#).expect("regex khối script")
    });
    re.captures_iter(text)
        .filter_map(|c| {
            let attrs = c.get(1)?.as_str();
            let body = c.get(2)?;
            let lang = attrs
                .split_once("lang=")
                .map(|(_, v)| v.trim_start_matches(['"', '\'']))
                .unwrap_or("");
            let spec: &'static Spec = if lang.starts_with("tsx") {
                &TSX
            } else if lang.starts_with("ts") {
                &TYPESCRIPT
            } else {
                &JAVASCRIPT
            };
            Some((spec, body.range()))
        })
        .collect()
}

fn is_function(node: Node) -> bool {
    matches!(
        node.kind(),
        "arrow_function" | "function_expression" | "function" | "generator_function"
    )
}

/// Hàm tên viết hoa là component (React / Vue) hoặc hàm dựng.
fn function_kind(name: &str) -> Kind {
    if name.starts_with(|c: char| c.is_ascii_uppercase()) {
        Kind::Component
    } else {
        Kind::Function
    }
}

/// `export ...` bọc khai báo thì khối đọc ra gồm cả `export`.
fn with_export(node: Node) -> Node {
    match node.parent() {
        Some(p) if p.kind() == "export_statement" => p,
        _ => node,
    }
}

fn classify<'t>(node: Node<'t>, src: &str, ctx: &Ctx) -> Option<Decl<'t>> {
    let name_of = |field: &str| node.child_by_field_name(field);
    match node.kind() {
        "class_declaration" | "abstract_class_declaration" | "class" => {
            let n = name_of("name")?;
            Some(Decl::new(Kind::Class, text(n, src).into(), n, with_export(node)).scoped())
        }
        "interface_declaration" => {
            let n = name_of("name")?;
            Some(Decl::new(Kind::Interface, text(n, src).into(), n, with_export(node)).scoped())
        }
        "internal_module" | "module" => {
            let n = name_of("name")?;
            Some(Decl::new(Kind::Module, text(n, src).into(), n, with_export(node)).scoped())
        }
        "enum_declaration" => {
            let n = name_of("name")?;
            Some(Decl::new(
                Kind::Enum,
                text(n, src).into(),
                n,
                with_export(node),
            ))
        }
        "type_alias_declaration" => {
            let n = name_of("name")?;
            Some(Decl::new(
                Kind::Type,
                text(n, src).into(),
                n,
                with_export(node),
            ))
        }
        "function_declaration" | "generator_function_declaration" | "function_signature" => {
            let n = name_of("name")?;
            let name = text(n, src);
            Some(Decl::new(function_kind(name), name.into(), n, with_export(node)).scoped())
        }
        "method_definition" | "method_signature" | "abstract_method_signature" => {
            let n = name_of("name")?;
            Some(Decl::new(Kind::Method, text(n, src).into(), n, node).scoped())
        }
        // Field của class có giá trị là hàm: `handle = () => {}`.
        "public_field_definition" | "field_definition" if !ctx.in_function => {
            let n = name_of("name").or_else(|| name_of("property"))?;
            name_of("value")
                .filter(|v| is_function(*v))
                .map(|_| Decl::new(Kind::Method, text(n, src).into(), n, node))
        }
        // Object literal: `methods: { save: function () {} }` (option API của Vue...).
        "pair" if !ctx.in_function => {
            let k = name_of("key")?;
            (k.kind() == "property_identifier" && name_of("value").is_some_and(is_function))
                .then(|| Decl::new(Kind::Method, text(k, src).into(), k, node))
        }
        // `const load = () => {}` / `const LIMIT = 10` ở cấp file (không tính biến cục bộ trong hàm).
        "variable_declarator" if !ctx.in_function => {
            let n = name_of("name").filter(|n| n.kind() == "identifier")?;
            let decl = node.parent()?;
            let name = text(n, src);
            let range = with_export(decl);
            if name_of("value").is_some_and(is_function) {
                Some(Decl::new(function_kind(name), name.into(), n, range))
            } else if decl.kind() == "lexical_declaration"
                && decl
                    .child_by_field_name("kind")
                    .is_some_and(|k| text(k, src) == "const")
            {
                Some(Decl::new(Kind::Const, name.into(), n, range))
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::ast::testutil::{outline, range, refs};

    const JS: &str = "\
// load() trong comment
export function load(x) {
  const inner = () => x;
  return inner();
}

export const LIMIT = 10;
let counter = 0;

class Store {
  save(item) {
    return load(item, 'load');
  }
}

export default {
  methods: {
    reload: function () { return load(1); },
  },
};
";

    #[test]
    fn js_outline_va_doc_symbol() {
        assert_eq!(
            outline("a.js", JS),
            vec![
                (2, "load".into(), "function"),
                (7, "LIMIT".into(), "const"),
                (10, "Store".into(), "class"),
                (11, "Store.save".into(), "method"),
                (18, "reload".into(), "method"),
            ]
        );
        assert_eq!(range("a.js", JS, "load"), (2, 5));
        assert_eq!(range("a.js", JS, "Store.save"), (11, 13));
    }

    #[test]
    fn js_cho_dung_bo_qua_comment_va_chuoi() {
        assert_eq!(
            refs("a.js", JS, "load"),
            vec![(2, true), (12, false), (18, false)]
        );
    }

    #[test]
    fn ts_va_tsx() {
        let ts = "\
export interface User {
  name: string;
}
export type Id = number;
export enum Color { Red }
namespace Api {
  export function get(id: Id): User {
    return { name: \"Id\" };
  }
}
export abstract class Repo<T> {
  abstract find(id: Id): T;
  handle = (u: User) => u;
}
";
        assert_eq!(
            outline("a.ts", ts),
            vec![
                (1, "User".into(), "interface"),
                (4, "Id".into(), "type"),
                (5, "Color".into(), "enum"),
                (6, "Api".into(), "module"),
                (7, "Api.get".into(), "function"),
                (11, "Repo".into(), "class"),
                (12, "Repo.find".into(), "method"),
                (13, "Repo.handle".into(), "method"),
            ]
        );
        assert_eq!(range("a.ts", ts, "Api.get"), (7, 9));
        // Chuỗi "Id" ở dòng 8 không tính.
        assert_eq!(
            refs("a.ts", ts, "Id"),
            vec![(4, true), (7, false), (12, false)]
        );
        let tsx = "export const Button = ({ label }: Props) => <button>{label}</button>;\n";
        assert_eq!(
            outline("b.tsx", tsx),
            vec![(1, "Button".into(), "component")]
        );
        assert_eq!(refs("b.tsx", tsx, "label"), vec![(1, false)]);
    }

    #[test]
    fn vue_doc_khoi_script_va_doi_dong() {
        let vue = "\
<template>
  <div @click=\"save\">save</div>
</template>

<script setup lang=\"ts\">
import { ref } from 'vue';
const count = ref(0);
function save(): void {
  count.value++;
}
</script>
";
        assert_eq!(
            outline("c.vue", vue),
            vec![(7, "count".into(), "const"), (8, "save".into(), "function")]
        );
        assert_eq!(range("c.vue", vue, "save"), (8, 10));
        // Template chưa được parse: chỉ tính chỗ dùng trong `<script>`.
        assert_eq!(refs("c.vue", vue, "count"), vec![(7, true), (9, false)]);
    }
}
