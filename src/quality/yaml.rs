//! Cú pháp file YAML đã đổi: YAML hỏng (thụt lề sai, trùng khoá, thiếu nháy) thường chỉ lộ lúc chạy.

use super::{Site, finding, level};
use crate::config::{Level, strip_bom};
use crate::engine::Engine;
use crate::finding::Finding;

pub const ID: &str = "quality.yaml.syntax";

/// File là template sinh ra YAML (ERB, Helm / Jinja, GitHub Actions `${{ }}`): không parse được
/// trước khi render nên không kiểm.
fn templated(text: &str) -> bool {
    text.contains("<%") || text.contains("{{") || text.contains("{%")
}

/// Lỗi cú pháp đầu tiên: (dòng từ 1, mô tả). Xét mọi document (`---`).
fn first_error(text: &str) -> Option<(usize, String)> {
    for doc in serde_yaml::Deserializer::from_str(strip_bom(text)) {
        if let Err(e) = <serde_yaml::Value as serde::Deserialize>::deserialize(doc) {
            let line = e.location().map_or(1, |l| l.line());
            return Some((line, e.to_string()));
        }
    }
    None
}

/// Báo khi file `.yml` / `.yaml` hỏng cú pháp mà bản trước (nếu có) vẫn đọc được.
pub fn check(engine: &Engine, rel: &str, now: &str, prev: Option<&str>) -> Option<Finding> {
    let lower = rel.to_ascii_lowercase();
    if !(lower.ends_with(".yml") || lower.ends_with(".yaml")) || templated(now) {
        return None;
    }
    let severity = level(engine, ID, Level::Error)?;
    let (line, err) = first_error(now)?;
    // Hỏng sẵn từ trước: không phải lỗi của lần sửa này.
    if prev.is_some_and(|p| first_error(p).is_some()) {
        return None;
    }
    finding(
        Site {
            path: rel,
            text: now,
            line,
        },
        ID,
        severity,
        "syntax",
        format!("YAML không đọc được: {err}"),
        "Sửa thụt lề / dấu `:` / nháy / khoá trùng cho đúng cú pháp YAML.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bat_yaml_hong_bo_qua_template() {
        assert!(first_error("a: 1\nb:\n  - x\n---\nc: 2\n").is_none());
        assert!(first_error("\u{feff}a: 1\n").is_none());
        let (line, _) = first_error("a: 1\nb: [1, 2\nc: 3\n").unwrap();
        assert!(line >= 2);
        assert!(first_error("a: 1\na: 2\n").is_some(), "khoá trùng");
        assert!(
            first_error("a: 1\n---\nb: : x\n").is_some(),
            "document thứ hai hỏng"
        );
        assert!(templated("name: <%= ENV['X'] %>\n"));
        assert!(templated("run: ${{ github.sha }}\n"));
    }
}
