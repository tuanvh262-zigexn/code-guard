//! So sánh version đơn giản cho luật theo version (`requires: {rails: ">=6.1"}`).

use anyhow::{Result, bail};
use std::cmp::Ordering;

/// "3.3.3p194" / "v18.17.0" / "7.1.3.4" -> [3,3,3] / [18,17,0] / [7,1,3,4]. Dừng ở phần không phải số.
pub fn parse(v: &str) -> Option<Vec<u64>> {
    let v = v.trim().trim_start_matches(['v', 'V', '^', '~', '=']);
    let mut parts = Vec::new();
    for seg in v.split('.') {
        let digits: String = seg.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            break;
        }
        parts.push(digits.parse().ok()?);
        if digits.len() != seg.len() {
            break;
        }
    }
    (!parts.is_empty()).then_some(parts)
}

/// So sánh theo số phần của vế phải: "3.3.3" so với "3.3" chỉ xét 2 phần đầu.
fn cmp_prefix(actual: &[u64], wanted: &[u64]) -> Ordering {
    for (i, w) in wanted.iter().enumerate() {
        match actual.get(i).copied().unwrap_or(0).cmp(w) {
            Ordering::Equal => continue,
            o => return o,
        }
    }
    Ordering::Equal
}

/// Điều kiện dạng ">=6.1", "<2.3", "=3.3", nhiều điều kiện cách nhau dấu phẩy (AND).
pub fn satisfies(version: &str, constraint: &str) -> Result<bool> {
    let Some(actual) = parse(version) else {
        bail!("version không đọc được: `{version}`")
    };
    for part in constraint
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        let (op, rest) = ["<=", ">=", "<", ">", "="]
            .iter()
            .find_map(|op| part.strip_prefix(op).map(|r| (*op, r)))
            .unwrap_or(("=", part));
        let Some(wanted) = parse(rest) else {
            bail!("điều kiện version sai: `{part}`")
        };
        let o = cmp_prefix(&actual, &wanted);
        let ok = match op {
            "<=" => o != Ordering::Greater,
            ">=" => o != Ordering::Less,
            "<" => o == Ordering::Less,
            ">" => o == Ordering::Greater,
            _ => o == Ordering::Equal,
        };
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doc_version() {
        assert_eq!(parse("3.3.3p194"), Some(vec![3, 3, 3]));
        assert_eq!(parse("v18.17.0"), Some(vec![18, 17, 0]));
        assert_eq!(parse("^5.2.0"), Some(vec![5, 2, 0]));
        assert_eq!(parse("1.22"), Some(vec![1, 22]));
        assert_eq!(parse("latest"), None);
    }

    #[test]
    fn so_dieu_kien() {
        assert!(satisfies("7.1.3.4", ">=6.1").unwrap());
        assert!(!satisfies("6.0.3", ">=6.1").unwrap());
        assert!(satisfies("2.1.10", "<2.3").unwrap());
        assert!(!satisfies("2.4.1", "<2.3").unwrap());
        assert!(satisfies("3.3.3", "=3.3").unwrap());
        assert!(satisfies("5.0.2", ">=5, <6").unwrap());
        assert!(satisfies("x", ">=1").is_err());
        assert!(satisfies("1.0", ">=abc").is_err());
    }
}
