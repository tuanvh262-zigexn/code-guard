# codeguard

Guardrail cho code do AI viết. Một binary Rust, cắm vào **Claude Code** (hook + MCP) và **git pre-commit**:

- **Chặn trước khi AI ghi file** (PreToolUse): đoạn code AI định ghi có vi phạm mới thì bị từ chối kèm cách sửa.
- **Nhắc sau khi AI sửa** (PostToolUse) và **trước khi AI báo xong** (Stop), không gây vòng lặp.
- **Chặn lệnh shell nguy hiểm**: `rm -rf` ngoài dự án hoặc `.git`, `git reset --hard`, force push, `--no-verify`,
  đổi `core.hooksPath`, tải script rồi chạy thẳng, gửi file lên mạng bằng curl, publish gói, merge PR, `rails db:drop`,
  xoá tài nguyên GCP/AWS... Hiểu cả `$(...)`, backtick, heredoc, `bash -c`, `eval`, `find -exec`, `xargs`, `cd`, biến
  gán trong lệnh, glob. Đích ghi không giải được (biến lạ, lệnh con) thì chặn. Đây là phân tích tĩnh để chặn sai sót
  và cách lách phổ biến, **không phải sandbox**: chốt cuối là pre-commit và CI (`codeguard check --all`).
- **Bảo vệ bí mật**: AI không được ghi `.env` / khoá / credentials; commit các file đó bị chặn; bí mật không bao giờ
  được khoá vào baseline.
- **Chống gian lận test**: bớt test case / assertion hoặc xoá file test bị chặn khi AI sửa, cảnh báo khi commit.
- **Chỉ chặn vi phạm mới**: so với `HEAD` của git (không cần cấu hình), hoặc với baseline cho CI. Nợ cũ không làm phiền.
- **Checkpoint review**: diff chạm vùng mà máy không tự kết luận được (endpoint, code chạy trên mọi request, migration,
  fallback mới, gọi dịch vụ ngoài, cache, query, batch, lockfile, hạ tầng, test) thì trước khi AI báo xong, hook Stop
  đưa câu hỏi review của vùng đó (ai gọi được, IDOR, giá trị framework có thể nil, khoá bảng, fallback có lý do không...)
  để AI tự kiểm lại code thật. Mỗi cặp (checkpoint, file) chỉ hỏi một lần khi còn trong diff. `codeguard review --base origin/main` in cùng danh sách khi
  review PR.
- **Chạy linter CI của dự án** (ccru, rubocop, eslint, ruff, golangci-lint, phpcs, phpstan...) trên file đã đổi, chỉ
  giữ lỗi ở dòng mới, khi AI dừng và khi commit: code AI viết qua được CI kiểu "lint phần thay đổi" ngay từ máy.
  `init` tự cấu hình theo tool tìm thấy trong Gemfile.lock / package.json / pyproject / composer.
- **Module theo ngôn ngữ + luật theo version**: dự án Ruby 2.1 bị chặn `&.`, dự án Rails 6.1+ bị chặn `update_attributes`.

## Cài trên máy mới (dùng qua Claude Code MCP)

Cần: macOS hoặc Linux, git 2.34 trở lên, Claude Code (`claude`). Linter của dự án (ccru, rubocop...) chỉ cần nếu
bật `linters`.

### 1. Cài binary

```bash
# Cách A: có Rust (rustup; toolchain 1.89 tự cài theo rust-toolchain.toml)
cargo install --git https://github.com/tuanvh262-zigexn/code-guard --locked

# Cách B: không có Rust, lấy binary dựng sẵn từ trang Releases (khi đã có tag v*):
#   codeguard-<tag>-aarch64-apple-darwin.tar.gz   (Mac M1/M2/M3...)
#   codeguard-<tag>-x86_64-apple-darwin.tar.gz    (Mac Intel)
#   codeguard-<tag>-x86_64-unknown-linux-gnu.tar.gz / aarch64-unknown-linux-gnu.tar.gz
shasum -a 256 -c codeguard-<tag>-<target>.tar.gz.sha256
tar xzf codeguard-<tag>-<target>.tar.gz
install -m 755 codeguard-<tag>-<target>/codeguard ~/.local/bin/   # thư mục nằm trong PATH
# macOS chặn binary tải về: xattr -d com.apple.quarantine ~/.local/bin/codeguard

codeguard --version
command -v codeguard        # ghi lại đường dẫn tuyệt đối, dùng ở bước 2
```

### 2. Đăng ký MCP server cho mọi dự án (một lần)

```bash
claude mcp add --scope user codeguard -- "$(command -v codeguard)" serve
claude mcp list             # thấy `codeguard ... ✓ Connected`
```

- Dùng đường dẫn tuyệt đối: Claude Code mở MCP server bằng PATH của chính nó, có thể không có `~/.cargo/bin`.
- Một server phục vụ mọi repo: mỗi lời gọi tool dùng repo chứa đường dẫn được nhắc tới (`path`), với
  `.codeguard.yml` của repo đó. Claude chạy ở thư mục cha của nhiều repo vẫn được; `codeguard_check_changes` /
  `codeguard_review` khi đó cần tham số `repo`.
- Repo chưa có `.codeguard.yml` vẫn chạy với cấu hình mặc định (luật chung + checkpoint review).
- Chỉ một dự án: `claude mcp add --scope project ...` (ghi `.mcp.json`), hoặc `codeguard init` (bước 4).

Trong Claude Code, `/mcp` hiện `codeguard` với 8 tool (bảng "MCP tools" bên dưới). Nhờ AI dùng chúng bằng cách ghi
vào `~/.claude/CLAUDE.md`, ví dụ:

```markdown
- Trước khi viết code: gọi `codeguard_rules` cho file sắp sửa. Đọc code bằng `codeguard_outline` /
  `codeguard_read_symbol` thay vì đọc cả file lớn; tìm hàm có sẵn bằng `codeguard_search`.
- Trước khi báo xong: gọi `codeguard_check_changes` và `codeguard_review`, sửa hết lỗi, trả lời từng câu review.
```

### 3. Hook để chặn thật (nên có)

MCP chỉ là công cụ AI *có thể* gọi. Muốn chặn chắc chắn (code vi phạm không được ghi, lệnh shell nguy hiểm bị chặn,
AI chưa được báo xong khi còn lỗi), thêm hook vào `~/.claude/settings.json` (gộp với nội dung đang có; thay
`/ABS/codeguard` bằng đường dẫn ở bước 1):

```json
{
  "permissions": { "ask": ["mcp__codeguard__codeguard_promote_rule"] },
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit",
        "hooks": [{ "type": "command", "command": "/ABS/codeguard hook pre-tool-use" }] }
    ],
    "PostToolUse": [
      { "matcher": "Write|Edit|MultiEdit|NotebookEdit",
        "hooks": [{ "type": "command", "command": "/ABS/codeguard hook post-tool-use" }] }
    ],
    "Stop": [
      { "hooks": [{ "type": "command", "command": "/ABS/codeguard hook stop", "timeout": 600 }] }
    ]
  }
}
```

Hook tự tìm repo theo file đang sửa; hook Stop kiểm repo nơi Claude chạy và các repo con có `.codeguard.yml`.
Đã đặt hook ở mức user thì khi `init` từng dự án dùng `--no-claude`, để hook không chạy hai lần.

### 4. Bật cho từng dự án (tuỳ chọn, nên làm với dự án chính)

```bash
cd /path/to/project
codeguard init --git-hook --no-claude   # .codeguard.yml (ngôn ngữ, version, linter) + git pre-commit
```

Bỏ `--no-claude` nếu muốn `init` ghi MCP + hook vào chính dự án (`.mcp.json`, `.claude/settings.json`) thay cho
bước 2–3, ví dụ để cả nhóm dùng chung qua git. Chi tiết ở phần dưới.

### Kiểm tra sau khi cài

```bash
cd /path/to/project
codeguard rules | head        # module, version, luật đang chạy
codeguard check               # vi phạm mới trong file đã đổi
echo '{"tool_name":"Bash","cwd":"'"$PWD"'","tool_input":{"command":"git reset --hard"}}' | codeguard hook pre-tool-use
# -> JSON có "permissionDecision":"deny": hook chạy đúng
```

Cập nhật: chạy lại lệnh ở bước 1 (`cargo install ... --force`, hoặc thay binary). Đường dẫn không đổi thì không phải
đăng ký lại MCP / hook. Gỡ: `claude mcp remove --scope user codeguard`, xoá các hook `codeguard` trong
`~/.claude/settings.json`.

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
| `.claude/settings.json` | Hook `PreToolUse`, `PostToolUse`, `Stop` + `permissions.ask` cho `codeguard_promote_rule` (gộp, không ghi đè cấu hình đang có) |
| `.git/hooks/pre-commit` | `codeguard check --staged`; không thấy lệnh `codeguard` thì chặn commit (khi có `--git-hook`) |

`init` in lý do nhận diện từng ngôn ngữ (số file, file khai báo) để bạn soát lại.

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
| `codeguard baseline` | Ghi baseline. Chỉ cho co lại; thêm nợ phải có `--allow-grow`. Bí mật không vào baseline |
| `codeguard review [--base REF]` | Câu hỏi review cho file đã đổi (mặc định so HEAD; `--base origin/main`: như diff của PR) |
| `codeguard rules [--test]` | Liệt kê luật (và luật không chạy vì version); `--test` kiểm ví dụ bad/good của luật và checkpoint |
| `codeguard promote --id .. --pattern .. --message .. --bad ..` | Biến lỗi review thành luật (`.codeguard/rules/promoted.yml`); có `--requires 'rails=>=6.1'`, `--paths`, `--exclude`, `--files`, `--scope`, `--dry-run` |
| `codeguard hook <pre-tool-use\|post-tool-use\|stop>` | Hook cho Claude Code |
| `codeguard serve` | MCP server (stdio) |

## MCP tools

| Tool | Việc |
|---|---|
| `codeguard_rules` | Luật áp cho một file/ngôn ngữ: AI đọc trước khi viết |
| `codeguard_check_file` | Vi phạm mới của một file so với HEAD |
| `codeguard_check_changes` | Vi phạm mới của mọi file đã đổi |
| `codeguard_review` | Câu hỏi review theo vùng rủi ro mà diff chạm tới (tham số `base` để so như PR) |
| `codeguard_outline` | Mục lục file / thư mục (class, hàm kèm số dòng): thay cho đọc cả file |
| `codeguard_read_symbol` | Đọc đúng thân một hàm / class theo tên |
| `codeguard_search` | Tìm chuỗi / regex trong repo, có giới hạn số kết quả: tìm hàm có sẵn, chỗ gọi |
| `codeguard_promote_rule` | Thêm luật MỚI từ lỗi review (bắt buộc ví dụ bad, chạy thử trên repo trước; không sửa được luật đã có) |

Ba tool đọc giúp AI tốn ít token hơn: xem outline rồi đọc đúng hàm cần sửa thay vì đọc cả file lớn.

`path` tương đối tính từ thư mục Claude chạy, tuyệt đối thì dùng thẳng; tool không có `path` (`check_changes`,
`review`, `search`, `promote_rule`) nhận `repo` để chọn repo khi Claude chạy ở thư mục cha của nhiều repo.

## Viết luật

```yaml
rules:
  - id: project.no-raw-axios
    severity: error              # error chặn, warning chỉ nhắc
    category: convention
    languages: [javascript, typescript, vue]   # * = mọi ngôn ngữ code / cấu hình; tài liệu (.md, .txt) phải ghi `text`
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

Ngoại lệ có chủ đích (người review thêm, **bắt buộc có lý do**; AI không được tự thêm, kể cả qua shell). Ghi đúng id
luật hoặc nhóm `ruby.*`; không có dạng tắt hết:

```ruby
# codeguard-allow ruby.rescue-nil -- API cũ trả chuỗi rỗng, đã có ticket #123
value = Integer(raw) rescue nil
```

Checkpoint review của dự án viết cùng file luật, dưới khoá `checkpoints:` (mẫu đầy đủ: `rules/review.yml`):

```yaml
checkpoints:
  - id: review.payment
    lens: security
    title: Thanh toán
    paths: ['app/services/payment/**']
    pattern: 'charge|refund'     # tuỳ chọn: chỉ hỏi khi số chỗ khớp trong file tăng
    files: source
    stop: true                   # false = chỉ hiện trong `codeguard review`
    questions:
      - 'Gọi lặp hai lần có trừ tiền hai lần không (idempotency key)?'
    examples:
      hit: ['app/services/payment/charge.rb :: gateway.charge(amount)']
      miss: ['app/models/user.rb']
```

Linter CI (`init` tự thêm nếu thấy tool; đầu ra phải có dạng `file:dòng[:cột]: thông báo`):

```yaml
linters:
  - name: ccru                              # lỗi mang id linter.ccru, mặc định error (đổi được bằng severity)
    run: [docker, compose, exec, -T, app, bundle, exec, ccru]   # mảng, không qua shell; file nối vào cuối
    files: ['**/*.rb', '**/*.rake', '**/*.js', '**/*.erb']
    cwd: backend                            # tuỳ chọn: chạy trong workspace con
    stages: [session, commit, ci]           # mặc định; ci = `codeguard check` (không gồm `check --all`)
    timeout_secs: 300
    append_files: true                      # false: không truyền file (vd golangci-lint run ./...)
    path_prefix: /var/www/app               # tuỳ chọn: linter in đường dẫn tuyệt đối trong container
```

`{files}` trong `run` đặt danh sách file vào giữa lệnh thay vì nối cuối. Linter không chạy được, quá giờ, hoặc thoát
lỗi mà không in dòng nào thuộc file đang lint thì là lỗi `linter.<tên>` (không coi là sạch). Linter chạy với cấu hình
của chính dự án (`.rubocop.yml`, `.eslintrc.js`...) như CI. `codeguard check --base origin/master` lint mọi thay đổi
của nhánh so với điểm rẽ nhánh, như CI chỉ lint phần mới của PR.

Ngôn ngữ chưa có module (Rust, Java...) vẫn có luật chung, checkpoint review và `linters` tự khai báo.

Tắt hẳn câu hỏi ở hook Stop: `review_on_stop: false`; tắt một checkpoint: `severity: {review.cache: off}`.

Đổi mức luật trong `.codeguard.yml`:

```yaml
severity:
  js.console: off
  ruby.rails.*: warning
```

## Phát triển

Mọi lệnh chạy trong Docker, máy không cần cài Rust:

```bash
docker compose run --rm check     # đủ các bước như CI: fmt, clippy, test, build không module, rules --test
docker compose run --rm dev cargo build --release
```

Toolchain cố định ở `rust-toolchain.toml` (dùng chung cho Docker và CI).

Thiết kế, cách thêm ngôn ngữ và cách xử lý các rủi ro: [docs/DESIGN.md](docs/DESIGN.md).

Ý tưởng tham khảo (không chép code): KirsiYin/code-guard (MIT), kenryu42/claude-code-safety-net (MIT),
gitleaks (MIT), pre-commit-hooks (MIT), claudekit (MIT), rubocop (MIT).
