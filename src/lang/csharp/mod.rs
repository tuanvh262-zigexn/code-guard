//! Module C# / .NET: file `.cs`, Razor (`.cshtml`, `.razor`) và file MSBuild (`.csproj`, `.props`).
//!
//! Version đọc từ file dự án (không chạy `dotnet`):
//! - `dotnet` / `dotnet-framework` / `netstandard`: TargetFramework(s) thấp nhất trong các project của
//!   thư mục (`*.csproj` ở thư mục đó, hoặc các project mà `*.sln` / `*.slnx` liệt kê).
//! - `csharp`: LangVersion ghi rõ, không có thì version C# mặc định của TargetFramework (theo bảng của
//!   Microsoft). `latest` / `preview` / `latestMajor` lấy theo SDK trong `global.json`; không biết SDK
//!   thì không ghi (luật theo version C# không chạy, `init` báo thiếu) chứ không đoán.
//! - `dotnet-sdk` (global.json), `efcore`, `aspnetcore`, `xunit`, `nunit`, `mstest` (PackageReference,
//!   kể cả version tập trung trong `Directory.Packages.props`).
//!
//! `Directory.Build.props` / `Directory.Packages.props` / `global.json` lấy file gần nhất tính từ thư
//! mục lên tới gốc repo, như MSBuild / dotnet. File dự án hỏng (XML sai, sln trỏ tới project không có,
//! TargetFramework / LangVersion không đọc được) là lỗi.

use super::{Language, Module, clean_version, read_json};
use anyhow::{Context, Result, bail};
use regex::Regex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Khai báo cho outline: namespace / kiểu (không cần modifier) và thành viên có ít nhất một modifier
/// (method, constructor, property). Thành viên interface không có modifier nên không hiện.
const SYMBOLS: &str = r"^\s*(?:(?:public|private|protected|internal|static|abstract|sealed|partial|async|override|virtual|readonly|unsafe|extern|new|required|file|const|implicit|explicit)\s+)*(?:(?:namespace|class|interface|struct|enum|record(?:\s+class|\s+struct)?)\s+|(?:public|private|protected|internal|static|abstract|sealed|partial|async|override|virtual|readonly|unsafe|extern|new|required|file|const|implicit|explicit)\s+(?:[A-Za-z_][A-Za-z0-9_.]*(?:<[^()=;]*>)?(?:\[\])*\??\s+)?)(?P<name>[A-Za-z_][A-Za-z0-9_.]*)\s*(?:<[^()]*>\s*)?(?:\(|\{|=>|;|:|where\b|$)";

pub static MODULE: Module = Module {
    id: "csharp",
    rule_prefix: "csharp",
    languages: &[
        Language {
            id: "csharp",
            extensions: &["cs", "csx"],
            filenames: &[],
            line_comments: &["//"],
            test_globs: &[
                "**/*Tests/**",
                "**/*.Tests/**",
                "**/*Test/**",
                "**/*.Test/**",
                "**/*Test.cs",
                "**/*Tests.cs",
                "**/tests/**",
                "**/test/**",
            ],
            symbols: SYMBOLS,
        },
        Language {
            id: "razor",
            extensions: &["cshtml", "razor"],
            filenames: &[],
            line_comments: &["//", "@*"],
            test_globs: &[],
            symbols: "",
        },
        // File MSBuild: chỉ cho luật tắt cảnh báo bằng cấu hình (`<NoWarn>`...) và luật chung.
        Language {
            id: "msbuild",
            extensions: &["csproj", "props", "targets"],
            filenames: &[],
            line_comments: &["<!--"],
            test_globs: &[],
            symbols: "",
        },
    ],
    rules: include_str!("rules.yml"),
    detect_versions,
};

/// Thông tin đọc từ một project.
#[derive(Debug, Default)]
struct Project {
    /// (họ TargetFramework, version): ("dotnet", "8.0"), ("dotnet-framework", "4.8"), ("netstandard", "2.0").
    frameworks: Vec<(&'static str, String)>,
    /// Version C# hiệu lực; `None` = không xác định được (LangVersion latest mà không biết SDK).
    csharp: Option<String>,
    /// Đã có TargetFramework đọc được (để biết `csharp` = None là "không biết" chứ không phải "không có").
    has_framework: bool,
    web_sdk: bool,
    packages: HashMap<String, String>,
}

fn detect_versions(root: &Path) -> Result<Vec<(&'static str, String)>> {
    let projects = project_files(root)?;
    let sdk = match nearest(root, "global.json") {
        Some(p) => read_json(p.parent().expect("file có thư mục cha"), "global.json")?
            .and_then(|v| v.get("sdk")?.get("version")?.as_str().map(str::to_string))
            .map(|raw| {
                clean_version(&raw)
                    .with_context(|| format!("{}: sdk.version `{raw}` không đọc được", p.display()))
            })
            .transpose()?,
        None => None,
    };
    let mut parsed = Vec::new();
    for p in &projects {
        parsed.push(read_project(p, sdk.as_deref())?);
    }
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for family in ["dotnet", "dotnet-framework", "netstandard"] {
        if let Some(v) = min_version(
            parsed
                .iter()
                .flat_map(|p| &p.frameworks)
                .filter(|(f, _)| *f == family)
                .map(|(_, v)| v.as_str()),
        ) {
            out.push((family, v));
        }
    }
    // Mọi project có TargetFramework đều phải biết version C#; một project không biết thì không ghi
    // (version thấp nhất không chắc).
    let with_fw: Vec<&Project> = parsed.iter().filter(|p| p.has_framework).collect();
    if !with_fw.is_empty()
        && with_fw.iter().all(|p| p.csharp.is_some())
        && let Some(v) = min_version(with_fw.iter().filter_map(|p| p.csharp.as_deref()))
    {
        out.push(("csharp", v));
    }
    if let Some(v) = sdk {
        out.push(("dotnet-sdk", v));
    }
    let pkg = |names: &[&str], prefix: Option<&str>| -> Option<String> {
        min_version(parsed.iter().flat_map(|p| {
            p.packages
                .iter()
                .filter(|(k, _)| {
                    names.iter().any(|n| k.eq_ignore_ascii_case(n))
                        || prefix.is_some_and(|pre| {
                            k.to_ascii_lowercase().starts_with(&pre.to_ascii_lowercase())
                        })
                })
                .map(|(_, v)| v.as_str())
        }))
    };
    if let Some(v) = pkg(&["Microsoft.EntityFrameworkCore"], Some("Microsoft.EntityFrameworkCore.")) {
        out.push(("efcore", v));
    }
    // ASP.NET Core: project Sdk="Microsoft.NET.Sdk.Web" chạy theo TargetFramework; không thì gói
    // Microsoft.AspNetCore.*.
    let aspnet = min_version(
        parsed
            .iter()
            .filter(|p| p.web_sdk)
            .flat_map(|p| &p.frameworks)
            .filter(|(f, _)| *f == "dotnet")
            .map(|(_, v)| v.as_str()),
    )
    .or_else(|| pkg(&[], Some("Microsoft.AspNetCore.")));
    if let Some(v) = aspnet {
        out.push(("aspnetcore", v));
    }
    for (component, names) in [
        ("xunit", &["xunit", "xunit.v3", "xunit.core"][..]),
        ("nunit", &["NUnit"][..]),
        ("mstest", &["MSTest", "MSTest.TestFramework"][..]),
    ] {
        if let Some(v) = pkg(names, None) {
            out.push((component, v));
        }
    }
    Ok(out)
}

/// Version nhỏ nhất trong danh sách (so theo từng số).
fn min_version<'a>(it: impl Iterator<Item = &'a str>) -> Option<String> {
    it.filter_map(|v| crate::version::parse(v).map(|p| (p, v)))
        .min_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, v)| v.to_string())
}

/// Các thư mục từ `dir` lên tới thư mục chứa `.git` (gốc repo), gần trước.
fn ancestors_to_repo_root(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for d in dir.ancestors() {
        out.push(d.to_path_buf());
        if d.join(".git").exists() {
            break;
        }
    }
    out
}

/// File `name` gần nhất tính từ `dir` lên gốc repo (MSBuild / dotnet tìm theo cách này).
fn nearest(dir: &Path, name: &str) -> Option<PathBuf> {
    ancestors_to_repo_root(dir)
        .into_iter()
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// Project của thư mục: `*.csproj` nằm ngay đó; không có thì project mà `*.sln` / `*.slnx` liệt kê.
fn project_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut csproj = Vec::new();
    let mut solutions = Vec::new();
    let entries = match std::fs::read_dir(root) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("đọc thư mục {}", root.display())),
    };
    for e in entries {
        let e = e.with_context(|| format!("đọc thư mục {}", root.display()))?;
        let name = e.file_name().to_string_lossy().into_owned();
        if name.ends_with(".csproj") {
            csproj.push(e.path());
        } else if name.ends_with(".sln") || name.ends_with(".slnx") {
            solutions.push(e.path());
        }
    }
    if !csproj.is_empty() {
        csproj.sort();
        return Ok(csproj);
    }
    solutions.sort();
    let mut out = Vec::new();
    for sln in solutions {
        let text = std::fs::read_to_string(&sln)
            .with_context(|| format!("đọc {}", sln.display()))?;
        for rel in solution_projects(&sln, &text)? {
            let p = root.join(rel.replace('\\', "/"));
            if !p.is_file() {
                bail!(
                    "{} liệt kê project không tồn tại: {rel}",
                    sln.display()
                );
            }
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    Ok(out)
}

/// Đường dẫn `.csproj` trong file solution (`.sln` dạng text hoặc `.slnx` dạng XML).
fn solution_projects(path: &Path, text: &str) -> Result<Vec<String>> {
    static SLN: OnceLock<Regex> = OnceLock::new();
    static SLNX: OnceLock<Regex> = OnceLock::new();
    if path.extension().is_some_and(|e| e == "slnx") {
        check_xml(text).with_context(|| format!("{} không phải XML hợp lệ", path.display()))?;
        let re = SLNX.get_or_init(|| {
            Regex::new(r#"<Project\s[^>]*?Path\s*=\s*"([^"]+\.csproj)""#).expect("regex cố định")
        });
        return Ok(re.captures_iter(text).map(|c| c[1].to_string()).collect());
    }
    if !text.contains("Microsoft Visual Studio Solution File") {
        bail!("{} không phải file solution của Visual Studio", path.display());
    }
    let re = SLN.get_or_init(|| {
        Regex::new(r#"(?m)^Project\("[^"]*"\)\s*=\s*"[^"]*"\s*,\s*"([^"]+\.csproj)""#)
            .expect("regex cố định")
    });
    Ok(re.captures_iter(text).map(|c| c[1].to_string()).collect())
}

/// Đọc một project: property (kể cả từ Directory.Build.props gần nhất), TargetFramework,
/// LangVersion, PackageReference.
fn read_project(path: &Path, sdk: Option<&str>) -> Result<Project> {
    let dir = path.parent().expect("file có thư mục cha");
    let text =
        std::fs::read_to_string(path).with_context(|| format!("đọc {}", path.display()))?;
    check_xml(&text).with_context(|| format!("{} không phải XML hợp lệ", path.display()))?;
    let mut props: HashMap<String, String> = HashMap::new();
    let mut sources = Vec::new();
    for name in ["Directory.Build.props", "Directory.Packages.props"] {
        if let Some(p) = nearest(dir, name) {
            let t = std::fs::read_to_string(&p).with_context(|| format!("đọc {}", p.display()))?;
            check_xml(&t).with_context(|| format!("{} không phải XML hợp lệ", p.display()))?;
            sources.push(t);
        }
    }
    sources.push(text.clone());
    // Property sau ghi đè property trước (project ghi đè Directory.Build.props).
    for t in &sources {
        for (k, v) in properties(t) {
            props.insert(k, v);
        }
    }
    let mut project = Project {
        web_sdk: Regex::new(r#"<Project\s[^>]*Sdk\s*=\s*"Microsoft\.NET\.Sdk\.(Web|BlazorWebAssembly|Razor)""#)
            .expect("regex cố định")
            .is_match(&text),
        ..Project::default()
    };
    let resolve = |v: &str| expand(v, &props);
    let mut tfms = Vec::new();
    for key in ["TargetFramework", "TargetFrameworks"] {
        if let Some(v) = props.get(key) {
            tfms.extend(
                resolve(v)
                    .split(';')
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.contains("$("))
                    .map(str::to_string),
            );
        }
    }
    let mut defaults = Vec::new();
    for tfm in &tfms {
        // Nền tảng khác họ `net*` (uap, monoandroid, xamarinios...) không có luật theo version.
        if !tfm.to_ascii_lowercase().starts_with("net") {
            continue;
        }
        let (family, version, default_cs) = parse_tfm(tfm)
            .with_context(|| format!("{}: TargetFramework `{tfm}` không đọc được", path.display()))?;
        project.frameworks.push((family, version));
        defaults.push(default_cs);
    }
    project.has_framework = !project.frameworks.is_empty();
    let default_cs = min_version(defaults.iter().copied());
    project.csharp = match props.get("LangVersion").map(|v| resolve(v)) {
        None => default_cs,
        Some(lv) => lang_version(&lv, default_cs.as_deref(), sdk)
            .with_context(|| format!("{}: LangVersion `{lv}`", path.display()))?,
    };
    // Version tập trung (Directory.Packages.props) dùng khi PackageReference không ghi Version.
    let central: HashMap<String, String> = sources[..sources.len() - 1]
        .iter()
        .flat_map(|t| package_items(t, "PackageVersion"))
        .collect();
    for (name, version) in package_items(&text, "PackageReference") {
        let v = if version.is_empty() {
            central.get(&name).cloned().unwrap_or_default()
        } else {
            version
        };
        if let Some(v) = clean_version(&resolve(&v)) {
            project.packages.insert(name, v);
        }
    }
    Ok(project)
}

/// `(họ, version, version C# mặc định)` của một TargetFramework; `None` nếu không đọc được.
fn parse_tfm(tfm: &str) -> Option<(&'static str, String, &'static str)> {
    let t = tfm.to_ascii_lowercase();
    // Bỏ phần nền tảng: net8.0-windows, net6.0-android31.0.
    let t = t.split('-').next().unwrap_or(&t);
    if let Some(v) = t.strip_prefix("netstandard") {
        let v = clean_version(v)?;
        let cs = if crate::version::satisfies(&v, ">=2.1").ok()? {
            "8.0"
        } else {
            "7.3"
        };
        return Some(("netstandard", v, cs));
    }
    if let Some(v) = t.strip_prefix("netcoreapp") {
        let v = clean_version(v)?;
        let cs = if crate::version::satisfies(&v, ">=3").ok()? {
            "8.0"
        } else {
            "7.3"
        };
        return Some(("dotnet", v, cs));
    }
    let rest = t.strip_prefix("net")?;
    if rest.contains('.') {
        // net5.0 trở lên.
        let v = clean_version(rest)?;
        let major: u64 = crate::version::parse(&v)?[0];
        let cs = match major {
            0..=4 => return None,
            5 => "9.0",
            6 => "10.0",
            7 => "11.0",
            8 => "12.0",
            9 => "13.0",
            _ => "14.0",
        };
        return Some(("dotnet", v, cs));
    }
    // .NET Framework: net48, net472, net462, net40.
    if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
        let v: Vec<String> = rest.chars().map(|c| c.to_string()).collect();
        return Some(("dotnet-framework", v.join("."), "7.3"));
    }
    None
}

/// Version C# theo LangVersion. `latest` / `latestMajor` / `preview` theo SDK (compiler đi kèm SDK);
/// không biết SDK thì `None`.
fn lang_version(lv: &str, default_cs: Option<&str>, sdk: Option<&str>) -> Result<Option<String>> {
    let l = lv.trim().to_ascii_lowercase();
    match l.as_str() {
        "default" => Ok(default_cs.map(str::to_string)),
        "latest" | "latestmajor" | "preview" => Ok(sdk.and_then(sdk_csharp)),
        "iso-1" => Ok(Some("1.0".into())),
        "iso-2" => Ok(Some("2.0".into())),
        _ => match clean_version(&l) {
            Some(v) if l.chars().all(|c| c.is_ascii_digit() || c == '.') => Ok(Some(v)),
            _ => bail!("không phải version C# hợp lệ"),
        },
    }
}

/// Version C# mới nhất của compiler đi kèm SDK.
fn sdk_csharp(sdk: &str) -> Option<String> {
    let major = *crate::version::parse(sdk)?.first()?;
    Some(
        match major {
            0..=2 => "7.3",
            3 => "8.0",
            5 => "9.0",
            6 => "10.0",
            7 => "11.0",
            8 => "12.0",
            9 => "13.0",
            10 => "14.0",
            _ => return None,
        }
        .to_string(),
    )
}

/// Property MSBuild `<Name>giá trị</Name>` trong các PropertyGroup (bỏ qua Condition: lấy mọi giá
/// trị, giá trị sau ghi đè).
fn properties(text: &str) -> Vec<(String, String)> {
    static GROUP: OnceLock<Regex> = OnceLock::new();
    static PROP: OnceLock<Regex> = OnceLock::new();
    let group = GROUP.get_or_init(|| {
        Regex::new(r"(?s)<PropertyGroup\b[^>]*>(.*?)</PropertyGroup>").expect("regex cố định")
    });
    let prop = PROP.get_or_init(|| {
        Regex::new(r"(?s)<([A-Za-z_][A-Za-z0-9_.]*)(?:\s[^>]*)?>([^<]*)</([A-Za-z_][A-Za-z0-9_.]*)>")
            .expect("regex cố định")
    });
    let text = strip_comments(text);
    let mut out = Vec::new();
    for g in group.captures_iter(&text) {
        for c in prop.captures_iter(&g[1]) {
            if c[1] == c[3] {
                out.push((c[1].to_string(), c[2].trim().to_string()));
            }
        }
    }
    out
}

/// `$(Tên)` thay bằng property đã biết (lặp vài lần cho property lồng nhau); không biết thì giữ.
fn expand(value: &str, props: &HashMap<String, String>) -> String {
    static VAR: OnceLock<Regex> = OnceLock::new();
    let var = VAR.get_or_init(|| Regex::new(r"\$\(([A-Za-z_][A-Za-z0-9_.]*)\)").expect("regex cố định"));
    let mut v = value.to_string();
    for _ in 0..5 {
        let next = var
            .replace_all(&v, |c: &regex::Captures| {
                props
                    .get(&c[1])
                    .cloned()
                    .unwrap_or_else(|| c[0].to_string())
            })
            .into_owned();
        if next == v {
            break;
        }
        v = next;
    }
    v
}

/// Gói khai báo bằng thẻ `tag` (`PackageReference` / `PackageVersion`): (tên, version hoặc rỗng).
/// Version ghi ở thuộc tính hoặc thẻ con `<Version>`.
fn package_items(text: &str, tag: &str) -> Vec<(String, String)> {
    static ATTR: OnceLock<Regex> = OnceLock::new();
    static CHILD: OnceLock<Regex> = OnceLock::new();
    let attr = ATTR.get_or_init(|| {
        Regex::new(r#"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)""#).expect("regex cố định")
    });
    let child = CHILD.get_or_init(|| {
        Regex::new(r"(?s)<Version>\s*([^<]*?)\s*</Version>").expect("regex cố định")
    });
    let open = Regex::new(&format!(r"<{tag}\b([^>]*?)(/?)>")).expect("regex dựng từ tên thẻ cố định");
    let close = format!("</{tag}>");
    let text = strip_comments(text);
    let mut out = Vec::new();
    for c in open.captures_iter(&text) {
        let attrs: HashMap<String, String> = attr
            .captures_iter(&c[1])
            .map(|a| (a[1].to_string(), a[2].to_string()))
            .collect();
        let Some(name) = attrs.get("Include").or_else(|| attrs.get("Update")) else {
            continue;
        };
        let mut version = attrs.get("Version").cloned().unwrap_or_default();
        if version.is_empty() && &c[2] != "/" {
            let end = c.get(0).expect("nhóm 0").end();
            if let Some(body) = text[end..].split(close.as_str()).next()
                && let Some(v) = child.captures(body)
            {
                version = v[1].to_string();
            }
        }
        out.push((name.clone(), version));
    }
    out
}

fn strip_comments(text: &str) -> String {
    static C: OnceLock<Regex> = OnceLock::new();
    C.get_or_init(|| Regex::new(r"(?s)<!--.*?-->").expect("regex cố định"))
        .replace_all(text, "")
        .into_owned()
}

/// Kiểm XML đủ để bắt file dự án hỏng: thẻ đóng / mở khớp nhau, comment / CDATA / thuộc tính đóng đủ,
/// có đúng một phần tử gốc.
fn check_xml(text: &str) -> Result<()> {
    let mut stack: Vec<String> = Vec::new();
    let mut roots = 0;
    let mut rest = text;
    let line_of = |rest: &str| text[..text.len() - rest.len()].lines().count().max(1);
    while let Some(i) = rest.find('<') {
        if stack.is_empty() && !rest[..i].trim().is_empty() && roots > 0 {
            bail!("dòng {}: có nội dung sau phần tử gốc", line_of(rest));
        }
        rest = &rest[i..];
        for (open, close) in [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>"), ("<!", ">")] {
            if let Some(body) = rest.strip_prefix(open) {
                let Some(j) = body.find(close) else {
                    bail!("dòng {}: `{open}` không có `{close}`", line_of(rest));
                };
                rest = &body[j + close.len()..];
                break;
            }
        }
        if !rest.starts_with('<') || rest.starts_with("<!") || rest.starts_with("<?") {
            continue;
        }
        // Thẻ thường: tìm `>` ngoài dấu nháy.
        let mut quote = None;
        let mut end = None;
        for (j, ch) in rest.char_indices().skip(1) {
            match (quote, ch) {
                (Some(q), c) if c == q => quote = None,
                (Some(_), _) => {}
                (None, '"' | '\'') => quote = Some(ch),
                (None, '>') => {
                    end = Some(j);
                    break;
                }
                (None, '<') => bail!("dòng {}: thẻ chưa đóng `>`", line_of(rest)),
                _ => {}
            }
        }
        let Some(end) = end else {
            bail!("dòng {}: thẻ chưa đóng `>`", line_of(rest));
        };
        let tag = &rest[1..end];
        if let Some(name) = tag.strip_prefix('/') {
            let name = name.trim();
            match stack.pop() {
                Some(open) if open == name => {}
                Some(open) => bail!(
                    "dòng {}: thẻ đóng `</{name}>` không khớp `<{open}>`",
                    line_of(rest)
                ),
                None => bail!("dòng {}: thẻ đóng `</{name}>` thừa", line_of(rest)),
            }
        } else {
            let name: String = tag
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != '/')
                .collect();
            if name.is_empty() {
                bail!("dòng {}: thẻ không có tên", line_of(rest));
            }
            if stack.is_empty() {
                roots += 1;
                if roots > 1 {
                    bail!("dòng {}: có nhiều hơn một phần tử gốc", line_of(rest));
                }
            }
            if !tag.ends_with('/') {
                stack.push(name);
            }
        }
        rest = &rest[end + 1..];
    }
    if let Some(open) = stack.last() {
        bail!("thẻ `<{open}>` không được đóng");
    }
    if roots == 0 {
        bail!("không có phần tử nào");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, rel: &str, body: &str) {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    fn project(tfm: &str, extra: &str) -> String {
        format!(
            "<Project Sdk=\"Microsoft.NET.Sdk.Web\">\n  <PropertyGroup>\n    <TargetFramework>{tfm}</TargetFramework>\n{extra}  </PropertyGroup>\n  <ItemGroup>\n    <PackageReference Include=\"Microsoft.EntityFrameworkCore\" Version=\"8.0.4\" />\n    <PackageReference Include=\"xunit\">\n      <Version>2.9.3</Version>\n    </PackageReference>\n  </ItemGroup>\n</Project>\n"
        )
    }

    fn get(found: &[(&'static str, String)], k: &str) -> Option<String> {
        found.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone())
    }

    #[test]
    fn doc_version_tu_csproj() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join(".git")).unwrap();
        write(d.path(), "Api.csproj", &project("net8.0", ""));
        let found = detect_versions(d.path()).unwrap();
        assert_eq!(get(&found, "dotnet").as_deref(), Some("8.0"), "{found:?}");
        assert_eq!(get(&found, "csharp").as_deref(), Some("12.0"));
        assert_eq!(get(&found, "aspnetcore").as_deref(), Some("8.0"));
        assert_eq!(get(&found, "efcore").as_deref(), Some("8.0.4"));
        assert_eq!(get(&found, "xunit").as_deref(), Some("2.9.3"));
    }

    #[test]
    fn langversion_va_nhieu_target_framework() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join(".git")).unwrap();
        let multi = project("x", "").replace(
            "<TargetFramework>x</TargetFramework>",
            "<TargetFrameworks>net6.0;net8.0;netstandard2.0</TargetFrameworks>",
        );
        write(d.path(), "Lib.csproj", &multi);
        let found = detect_versions(d.path()).unwrap();
        assert_eq!(get(&found, "dotnet").as_deref(), Some("6.0"));
        assert_eq!(get(&found, "netstandard").as_deref(), Some("2.0"));
        // Thấp nhất trong các TargetFramework: netstandard2.0 = C# 7.3.
        assert_eq!(get(&found, "csharp").as_deref(), Some("7.3"));
        write(
            d.path(),
            "Lib.csproj",
            &project("net48", "    <LangVersion>9.0</LangVersion>\n"),
        );
        let found = detect_versions(d.path()).unwrap();
        assert_eq!(get(&found, "dotnet-framework").as_deref(), Some("4.8"));
        assert_eq!(get(&found, "csharp").as_deref(), Some("9.0"));
        // latest mà không biết SDK: không đoán version C#.
        write(
            d.path(),
            "Lib.csproj",
            &project("net6.0", "    <LangVersion>latest</LangVersion>\n"),
        );
        assert_eq!(get(&detect_versions(d.path()).unwrap(), "csharp"), None);
        write(d.path(), "global.json", r#"{"sdk": {"version": "8.0.100"}}"#);
        let found = detect_versions(d.path()).unwrap();
        assert_eq!(get(&found, "csharp").as_deref(), Some("12.0"));
        assert_eq!(get(&found, "dotnet-sdk").as_deref(), Some("8.0.100"));
    }

    #[test]
    fn directory_build_props_va_sln() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join(".git")).unwrap();
        write(
            d.path(),
            "backend/Directory.Build.props",
            "<Project>\n  <PropertyGroup>\n    <Tfm>net9.0</Tfm>\n    <LangVersion>11</LangVersion>\n  </PropertyGroup>\n</Project>\n",
        );
        write(
            d.path(),
            "backend/src/Api/Api.csproj",
            "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n    <TargetFramework>$(Tfm)</TargetFramework>\n  </PropertyGroup>\n</Project>\n",
        );
        write(
            d.path(),
            "backend/App.sln",
            "Microsoft Visual Studio Solution File, Format Version 12.00\nProject(\"{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}\") = \"Api\", \"src\\Api\\Api.csproj\", \"{1}\"\nEndProject\n",
        );
        let found = detect_versions(&d.path().join("backend")).unwrap();
        assert_eq!(get(&found, "dotnet").as_deref(), Some("9.0"), "{found:?}");
        assert_eq!(get(&found, "csharp").as_deref(), Some("11"));
        // sln trỏ tới project không có là lỗi.
        write(
            d.path(),
            "backend/App.sln",
            "Microsoft Visual Studio Solution File, Format Version 12.00\nProject(\"{X}\") = \"W\", \"src\\Worker\\Worker.csproj\", \"{2}\"\nEndProject\n",
        );
        let err = detect_versions(&d.path().join("backend")).unwrap_err();
        assert!(format!("{err:#}").contains("Worker.csproj"), "{err:#}");
    }

    #[test]
    fn file_du_an_hong_la_loi() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join(".git")).unwrap();
        write(
            d.path(),
            "Api.csproj",
            "<Project>\n  <PropertyGroup>\n    <TargetFramework>net8.0</TargetFramework>\n</Project>\n",
        );
        let err = detect_versions(d.path()).unwrap_err();
        assert!(format!("{err:#}").contains("Api.csproj"), "{err:#}");
        write(d.path(), "Api.csproj", &project("net8.0", "    <LangVersion>abc</LangVersion>\n"));
        assert!(detect_versions(d.path()).is_err());
        write(d.path(), "Api.csproj", &project("netfoo", ""));
        assert!(detect_versions(d.path()).is_err());
        write(d.path(), "Api.csproj", &project("net8.0", ""));
        write(d.path(), "global.json", "{ hỏng");
        assert!(detect_versions(d.path()).is_err());
    }

    #[test]
    fn kiem_xml() {
        assert!(check_xml("<?xml version=\"1.0\"?>\n<!-- c > -->\n<a x=\"1>2\"><b/><c></c></a>\n").is_ok());
        assert!(check_xml("<a><b></a>").is_err());
        assert!(check_xml("<a></a><b></b>").is_err());
        assert!(check_xml("<a><!-- x </a>").is_err());
        assert!(check_xml("").is_err());
    }

    #[test]
    fn outline_csharp() {
        let re = Regex::new(SYMBOLS).unwrap();
        let name = |l: &str| re.captures(l).map(|c| c["name"].to_string());
        assert_eq!(name("namespace Bsg.Mes.Api;").as_deref(), Some("Bsg.Mes.Api"));
        assert_eq!(name("public sealed class UserService : IUserService").as_deref(), Some("UserService"));
        assert_eq!(name("internal record User(string Name);").as_deref(), Some("User"));
        assert_eq!(name("    public async Task<IActionResult> Get(int id)").as_deref(), Some("Get"));
        assert_eq!(name("    public Dictionary<string, int> Counts { get; set; }").as_deref(), Some("Counts"));
        assert_eq!(name("    public UserService(IRepo repo)").as_deref(), Some("UserService"));
        assert_eq!(name("    public static void Main(string[] args)").as_deref(), Some("Main"));
        assert_eq!(name("enum Status").as_deref(), Some("Status"));
        assert_eq!(name("        return Ok(user);"), None);
        assert_eq!(name("        var x = Foo(1);"), None);
        assert_eq!(name("        await _db.SaveChangesAsync();"), None);
    }
}
