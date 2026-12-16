# codeguard

Guardrail cho code do AI viết. Một binary Rust, cắm vào **Claude Code** (hook + MCP) và **git pre-commit**:

- **Chặn trước khi AI ghi file** (PreToolUse): đoạn code AI định ghi có vi phạm mới thì bị từ chối kèm cách sửa.
- **Nhắc sau khi AI sửa** (PostToolUse) và **trước khi AI báo xong** (Stop), không gây vòng lặp.
- **Chặn lệnh shell nguy hiểm**: `rm -rf` ngoài dự án, `git reset --hard`, force push, `--no-verify`, `rails db:drop`, xoá tài nguyên GCP/AWS...
- **Chỉ chặn vi phạm mới**: so với `HEAD` của git (không cần cấu hình), hoặc với baseline cho CI. Nợ cũ không làm phiền.
- **Module theo ngôn ngữ + luật theo version**: dự án Ruby 2.1 bị chặn `&.`, dự án Rails 6.1+ bị chặn `update_attributes`.

## Cài đặt

```bash
# Có Rust:
cargo install --git https://github.com/tuanvh262-zigexn/code-guard --locked
# Không có Rust: tải binary build sẵn ở trang Releases (macOS arm64/x86_64, Linux x86_64)
```

## Cắm vào một dự án

```bash
cd /path/to/project
codeguard init --git-hook     # hỏi ngôn ngữ, tự tìm version, cắm hook + MCP cho Claude Code
codeguard audit               # xem hiện trạng toàn repo
codeguard baseline            # khoá nợ cũ (cho `check --all` / CI)
```

`init` làm:

| File | Nội dung |
|---|---|
| `.codeguard.yml` | `languages:` (bạn xác nhận), `versions:` (tự đọc từ `.ruby-version`, `Gemfile.lock`, `package.json`, `go.mod`, `pyproject.toml`, `composer.json`) |
| `.codeguard/rules/project.yml` | Luật riêng của dự án |
| `.mcp.json` | MCP server `codeguard serve` |
| `.claude/settings.json` | Hook `PreToolUse`, `PostToolUse`, `Stop` (gộp, không ghi đè hook đang có) |
| `.git/hooks/pre-commit` | `codeguard check --staged` (khi có `--git-hook`) |

Không chạy trong terminal (CI, AI chạy hộ): `codeguard init --languages ruby,javascript` hoặc `--yes`.

### Nhiều ngôn ngữ, monorepo

- Nhiều ngôn ngữ chung một gốc: `languages: [ruby, javascript]`. Mỗi file chỉ chịu luật của đúng ngôn ngữ của nó
  (theo đuôi file); luật chung áp mọi file.
- Monorepo, mỗi thư mục một version: `init` tìm thư mục có `Gemfile.lock`, `package.json`, `go.mod`,
  `pyproject.toml`, `composer.json`... (bỏ qua `node_modules`, `vendor`) và ghi thành `workspaces:`. Mỗi file thuộc
  workspace sâu nhất chứa nó; file ngoài mọi workspace dùng cấu hình gốc.

```yaml
languages: [javascript]
versions: {node: "20"}
workspaces:
  - path: legacy                 # Ruby 2.1: cấm `&.`, `dig`
    languages: [ruby]
    versions: {ruby: "2.1.5", rails: "3.2.22"}
  - path: api                    # Rails 7.1: cấm update_attributes
    languages: [ruby]
    versions: {ruby: "3.3.3", rails: "7.1.3.4"}
```

`codeguard rules` in module / version của từng workspace và luật nào không chạy vì sao.

## Lệnh

| Lệnh | Việc |
|---|---|
| `codeguard check` | Vi phạm mới trong file đã đổi so với HEAD. Thoát mã 1 nếu có lỗi |
| `codeguard check --staged` | Như trên cho file đã stage (pre-commit) |
| `codeguard check --all` | Toàn repo trừ baseline (CI) |
| `codeguard audit` | Toàn bộ vi phạm kể cả nợ cũ, tóm tắt theo luật |
| `codeguard baseline` | Ghi baseline. Chỉ cho co lại; thêm nợ phải có `--allow-grow` |
| `codeguard rules [--test]` | Liệt kê luật (và luật không chạy vì version); `--test` kiểm ví dụ bad/good |
| `codeguard promote ...` | Biến lỗi bắt được khi review thành luật (`.codeguard/rules/promoted.yml`) |
| `codeguard hook <pre-tool-use\|post-tool-use\|stop>` | Hook cho Claude Code |
| `codeguard serve` | MCP server (stdio) |

## MCP tools

| Tool | Việc |
|---|---|
| `codeguard_rules` | Luật áp cho một file/ngôn ngữ: AI đọc trước khi viết |
| `codeguard_check_file` | Vi phạm mới của một file so với HEAD |
| `codeguard_check_changes` | Vi phạm mới của mọi file đã đổi |
| `codeguard_promote_rule` | Thêm luật từ lỗi review (bắt buộc ví dụ bad, chạy thử trên repo trước) |

## Viết luật

```yaml
rules:
  - id: project.no-raw-axios
    severity: error              # error chặn, warning chỉ nhắc
    category: convention
    languages: [javascript, typescript, vue]   # * = mọi ngôn ngữ
    files: source                # all | source | test
    scope: code                  # code (bỏ dòng comment) | comment | any
    stages: [edit, session, commit, ci]        # mặc định: tất cả
    paths: ['src/**']
    exclude: ['src/services/httpClient.ts']
    requires: {vue: ">=3"}       # chỉ chạy khi version dự án khớp
    pattern: '\baxios\.(get|post)\s*\('        # regex Rust, so từng dòng
    not_pattern: 'mock'
    message: Không gọi thẳng axios.
    fix: Dùng apiClient trong src/services/httpClient.ts.
    examples:
      bad: ['axios.get(url)']
      good: ['apiClient.get(url)']
```

Ngoại lệ có chủ đích (người review thêm, **bắt buộc có lý do**; AI không được tự thêm):

```ruby
# codeguard-allow ruby.rescue-nil -- API cũ trả chuỗi rỗng, đã có ticket #123
value = Integer(raw) rescue nil
```

Đổi mức luật trong `.codeguard.yml`:

```yaml
severity:
  js.console: off
  ruby.rails.*: warning
```

## Phát triển

Mọi lệnh chạy trong Docker, máy không cần cài Rust:

```bash
docker compose run --rm dev cargo test
docker compose run --rm dev cargo clippy --all-targets -- -D warnings
docker compose run --rm dev cargo build --release
```

Thiết kế, cách thêm ngôn ngữ và cách xử lý các rủi ro: [docs/DESIGN.md](docs/DESIGN.md).

Ý tưởng tham khảo (không chép code): KirsiYin/code-guard (MIT), kenryu42/claude-code-safety-net (MIT),
gitleaks (MIT), pre-commit-hooks (MIT), claudekit (MIT), rubocop (MIT).
