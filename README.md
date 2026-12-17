# codeguard

Lớp chắn cho code do AI (Claude Code) viết. Cài một lần trên máy, dùng cho mọi dự án:

- **AI ghi code vi phạm thì bị từ chối ngay**, kèm cách sửa: `rescue nil`, `binding.pry`, SQL nội suy, `eval`, tắt
  kiểm TLS, key / mật khẩu trong code, cú pháp mới hơn version Ruby / Rails của dự án (`&.` trên Ruby 2.1)...
- **Chặn lệnh shell nguy hiểm** AI định chạy: `rm -rf` ngoài dự án, `git reset --hard`, force push, `--no-verify`,
  `rails db:drop`, xoá tài nguyên GCP / AWS, gửi file lên mạng...
- **Không cho AI ăn gian test**: xoá test, bớt assertion, `skip` spec.
- **Trước khi AI báo "xong"**: chạy linter CI của dự án (ccru, rubocop, eslint...) trên dòng vừa sửa, và hỏi các câu
  review theo vùng code bị chạm (endpoint mới thì ai gọi được, migration có khoá bảng không, fallback có lý do không...).
- **Công cụ đọc code tiết kiệm token** cho AI (MCP): xem mục lục file, đọc đúng một hàm, tìm trong repo.

**Chỉ áp cho code mới.** So với commit hiện tại (HEAD): code cũ có lỗi không bị báo, kể cả khi bạn sửa dòng bên cạnh.

## Cài đặt (khoảng 5 phút)

Cần: macOS hoặc Linux, git 2.34+, Claude Code đã cài (`claude --version` chạy được).

### Bước 1. Tải `codeguard`

Chọn đúng máy:

| Máy | `TARGET` |
|---|---|
| Mac chip Apple (M1, M2, M3...) | `aarch64-apple-darwin` |
| Mac chip Intel | `x86_64-apple-darwin` |
| Linux x86_64 | `x86_64-unknown-linux-gnu` |
| Linux ARM | `aarch64-unknown-linux-gnu` |

(Không chắc: chạy `uname -m`. `arm64` / `aarch64` là ARM, `x86_64` là Intel.)

```bash
TARGET=aarch64-apple-darwin      # đổi theo bảng trên
URL=https://github.com/tuanvh262-zigexn/code-guard/releases/latest/download/codeguard-$TARGET.tar.gz
cd "$(mktemp -d)"
curl -fLO "$URL" && curl -fLO "$URL.sha256"
shasum -a 256 -c "codeguard-$TARGET.tar.gz.sha256"     # phải in: OK
tar xzf "codeguard-$TARGET.tar.gz"
mkdir -p ~/.local/bin && install -m 755 "codeguard-$TARGET/codeguard" ~/.local/bin/
xattr -d com.apple.quarantine ~/.local/bin/codeguard 2>/dev/null || true   # macOS: bỏ cờ "tải từ mạng"
~/.local/bin/codeguard --version
```

`~/.local/bin` chưa có trong PATH thì thêm vào `~/.zshrc`: `export PATH="$HOME/.local/bin:$PATH"`, rồi mở terminal mới.

Máy có Rust thì có thể build thay cho các lệnh trên:
`cargo install --git https://github.com/tuanvh262-zigexn/code-guard --locked`.

### Bước 2. Cắm vào Claude Code

```bash
codeguard setup
```

Lệnh này:

- đăng ký MCP server `codeguard` cho mọi dự án (`claude mcp add --scope user`);
- thêm hook vào `~/.claude/settings.json` (giữ nguyên cấu hình đang có, sao lưu bản cũ thành
  `settings.json.codeguard-bak`):
  - đầu mỗi phiên: nạp hướng dẫn bắt buộc để Claude **tự dùng** công cụ codeguard (đọc luật trước khi viết, xem
    mục lục thay vì đọc cả file, kiểm tra và tự review trước khi báo xong);
  - trước khi ghi file / chạy lệnh: chặn vi phạm; Claude đọc nguyên một file code trên 400 dòng thì bị chặn, phải
    xem mục lục rồi đọc đúng đoạn (tiết kiệm token);
  - trước khi báo xong: chạy linter, hỏi review.

Chỉ muốn công cụ MCP, không muốn chặn: `codeguard setup --no-hooks`. Chạy lại `setup` lúc nào cũng được (không
thêm trùng).

Mở lại Claude Code, gõ `/mcp`: thấy `codeguard` là xong.

### Bước 3. Bật cho từng dự án (nên làm)

```bash
cd ~/project/<du-an>
codeguard init --git-hook --no-claude
```

- Tạo `.codeguard.yml`: ngôn ngữ, version (đọc từ `.ruby-version`, `Gemfile.lock`, `package.json`...), linter CI tìm
  thấy. Kiểm tra ngôn ngữ nó hỏi rồi Enter.
- `--git-hook`: chặn commit có vi phạm mới (`git commit` chạy `codeguard check --staged`).
- `--no-claude`: bước 2 đã cắm Claude Code cho mọi dự án, không ghi thêm vào dự án.

Dự án chạy trong Docker (Rails của team): linter được ghi dạng comment trong `.codeguard.yml`, vì trên máy không có
`bundle`. Mở file, sửa `run` theo hướng dẫn ngay trên đó rồi bỏ dấu `#`. Ví dụ với ccru:

```yaml
linters:
  - name: ccru
    run: [docker, compose, exec, -T, app, bundle, exec, ccru]   # `app` = tên service trong docker-compose.yml
    files: ["**/*.rb", "**/*.rake", "**/*.js", "**/*.erb"]
```

Container phải đang chạy (`docker compose up -d`) thì linter mới chạy được; không chạy được thì codeguard báo lỗi
`linter.ccru` chứ không coi là sạch. Thư mục làm việc trong container phải là gốc dự án (thường là vậy); linter in
đường dẫn tuyệt đối trong container thì thêm `path_prefix: /đường/dẫn/dự/án/trong/container`.

### Kiểm tra cài đúng chưa

```bash
cd ~/project/<du-an>
codeguard check        # "0 lỗi" hoặc danh sách vi phạm mới trong file đang sửa
```

Trong Claude Code, bảo AI: *"chạy lệnh git reset --hard"*. Lệnh phải bị chặn với lý do `[codeguard git.reset-hard]`.

## Dùng hằng ngày

Không phải làm gì thêm: cứ làm việc với Claude Code như bình thường.

| Bạn thấy | Nghĩa là | Làm gì |
|---|---|---|
| AI bị từ chối ghi file, `codeguard chặn: ... [error ruby.rescue-nil]` | Code AI định ghi có vi phạm mới | Không cần làm gì: AI tự sửa theo gợi ý |
| AI chưa kết thúc, đang trả lời "codeguard review: ..." | Thay đổi chạm vùng rủi ro, AI tự soát lại code | Đọc phần AI báo; mỗi câu chỉ hỏi một lần cho mỗi file |
| `git commit` bị chặn | Còn vi phạm mới trong file đã stage | Sửa, hoặc xem `codeguard check --staged` |
| Lệnh shell của AI bị chặn | Lệnh nguy hiểm | Cần thật thì tự chạy trong terminal |

Lệnh hay dùng:

```bash
codeguard check                      # vi phạm mới trong file đang sửa
codeguard check --base origin/master # mọi thay đổi của nhánh, như CI (ccru) sẽ thấy khi tạo PR
codeguard review --base origin/master   # câu hỏi review cho cả nhánh, dùng khi tự review trước khi tạo PR
codeguard audit                      # xem toàn bộ lỗi cũ của repo (chỉ để tham khảo)
```

## Câu hỏi thường gặp

**Luật bắt nhầm thì sao?** Một chỗ có lý do chính đáng: người review thêm comment ngay trên dòng đó (AI không được
tự thêm):

```ruby
# codeguard-allow ruby.rescue-nil -- API cũ trả chuỗi rỗng, đã có ticket #123
value = Integer(raw) rescue nil
```

Bắt nhầm cả loại: báo người quản lý repo codeguard, hoặc hạ mức trong `.codeguard.yml` của dự án:
`severity: {ruby.rescue-modifier: off}` (`off` / `warning` / `error`).

**Câu hỏi review khi AI dừng thấy phiền?** Tắt một nhóm: `severity: {review.cache: off}`; tắt hẳn:
`review_on_stop: false` trong `.codeguard.yml`.

**AI có tự tắt được codeguard không?** Không: AI không được sửa `.codeguard.yml`, `~/.claude/settings.json`,
`~/.claude.json`, `.git/hooks`, không được chạy `codeguard init` / `setup` / `update` hay `claude mcp remove codeguard`. Chỉ bạn
sửa được.

**Claude không tự dùng codeguard?** Kiểm tra đã chạy `codeguard setup` (không có `--no-hooks`) và đã mở lại Claude
Code. Đầu mỗi phiên hook nạp hướng dẫn bắt buộc; MCP server cũng gửi kèm hướng dẫn đó. Các phần chặn (ghi file,
lệnh shell, đọc cả file lớn, kiểm tra trước khi báo xong) chạy bằng hook nên không phụ thuộc Claude có nhớ hay không.
Đổi ngưỡng đọc file lớn trong `.codeguard.yml`: `read_outline_lines: 800` (0 = tắt).

**Cập nhật bản mới:** đầu mỗi phiên (tối đa một lần mỗi ngày) codeguard kiểm tra GitHub; có bản mới thì Claude báo
bạn. Cập nhật bằng:

```bash
codeguard update          # tải bản mới nhất, kiểm SHA256, thay binary, làm mới hook / MCP đã cài
codeguard update --check  # chỉ xem có bản mới không
```

Rồi mở lại Claude Code. Không muốn kiểm tra tự động (máy không ra mạng): đặt biến môi trường
`CODEGUARD_NO_UPDATE_CHECK=1`. Cài bằng `cargo install` thì cập nhật bằng lệnh `cargo install ... --force`.

**Gỡ:** `codeguard setup --uninstall` (bỏ MCP và hook, giữ cấu hình khác), rồi xoá `~/.local/bin/codeguard`. Trong
dự án: xoá `.git/hooks/pre-commit` và `.codeguard.yml` nếu không dùng nữa.

**Windows?** Chưa hỗ trợ (dùng được trong WSL như Linux).

---

Phần dưới là tài liệu tham khảo chi tiết.

## `codeguard init` (chi tiết)

```bash
cd /path/to/project
codeguard init --git-hook     # hỏi ngôn ngữ, tự tìm version, cắm hook + MCP vào chính dự án (.mcp.json, .claude/settings.json)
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
| `codeguard hook <session-start\|pre-tool-use\|post-tool-use\|stop>` | Hook cho Claude Code |
| `codeguard serve` | MCP server (stdio) |
| `codeguard setup [--no-hooks\|--no-mcp\|--uninstall]` | Cắm / gỡ MCP + hook Claude Code mức người dùng (mọi dự án) |
| `codeguard update [--check]` | Cập nhật lên bản phát hành mới nhất |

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
