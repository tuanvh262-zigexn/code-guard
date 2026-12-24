# aiguard

Lớp chắn cho code do AI (Claude Code) viết. Cài một lần trên máy, dùng cho mọi dự án:

- **AI ghi code vi phạm thì bị từ chối ngay**, kèm cách sửa: `rescue nil`, `binding.pry`, SQL nội suy, `eval`, tắt
  kiểm TLS, key / mật khẩu trong code, cú pháp mới hơn version Ruby / Rails của dự án (`&.` trên Ruby 2.1)...
- **Chặn lệnh shell nguy hiểm** AI định chạy: `rm -rf` ngoài dự án, `git reset --hard`, force push, `--no-verify`,
  `rails db:drop`, xoá tài nguyên GCP / AWS, gửi file lên mạng... Kể cả khi lệnh bọc trong `ssh`, `docker exec`,
  `bash x.sh`, `python -c "os.system(...)"`. Xoá dữ liệu (`DELETE` không `WHERE`, `TRUNCATE`, `FLUSHALL`,
  `docker compose down -v`) cũng bị chặn hoặc hỏi bạn.
- **AI không đọc file bí mật**: `.env`, khoá, credentials (`cat`, Read, Grep đều bị chặn); file mẫu `.env.example` vẫn đọc được.
- **Hỏi bạn trước** khi AI sửa cấu hình lint / test / CI (`.rubocop.yml`, `.eslintrc`, `.github/workflows`...),
  `git add -A`, xoá thư mục còn code chưa commit, `pkill`.
- **Không cho AI ăn gian test**: xoá test, bớt assertion, `skip` spec.
- **Trước khi AI báo "xong"**: chạy linter CI của dự án (ccru, rubocop, eslint...) trên dòng vừa sửa, và hỏi các câu
  review theo vùng code bị chạm (endpoint mới thì ai gọi được, migration có khoá bảng không, fallback có lý do không...).
- **Công cụ đọc code tiết kiệm token** cho AI (MCP): xem mục lục file, đọc đúng một hàm, tìm trong repo, tìm mọi chỗ
  dùng một tên theo AST (tree-sitter, không tính comment / chuỗi) trước khi đổi tên / đổi chữ ký.
- **Không viết trùng code có sẵn**: trước khi tạo file, AI lấy ngữ cảnh của file (luật, file mẫu, file cùng vai trò,
  quy ước tên file / class / chỗ đặt test); trước khi viết helper / component / hàm mới, AI tìm trong kho symbol của
  repo (`permission` thấy `usePermission`, `PermissionGuard`, `check_permission`).

**Chỉ áp cho code mới.** So với commit hiện tại (HEAD): code cũ có lỗi không bị báo, kể cả khi bạn sửa dòng bên cạnh.

> **Khác với KirsiYin/code-guard (lệnh `codeguard`).** aiguard dùng tên riêng (`aiguard`, `.aiguard.yml`, MCP
> `aiguard`), cài chung một máy với `codeguard` được, không ghi đè nhau. Repo đang dùng `codeguard` thì hai bên cùng
> chạy; aiguard còn bảo vệ `.codeguard.yml` / `.codeguard/` khỏi bị AI sửa.

## Cài đặt (khoảng 5–10 phút)

Cách nhanh nhất: mở Claude Code và dán câu sau, Claude sẽ tự cài theo đúng các bước bên dưới:

> Đọc README ở https://github.com/tuanvh262-zigexn/code-guard và cài aiguard cho tôi theo mục "Cài đặt", làm đủ
> các bước, bước nào lỗi thì dừng lại báo tôi. Các dự án cần bật: ~/project/<du-an-1>, ~/project/<du-an-2>.

Cần: macOS hoặc Linux, git 2.34+, Claude Code (`claude --version` chạy được). Máy tự biên dịch `aiguard` từ mã
nguồn, nên cần Rust (bước 1 cài nếu chưa có).

**Ghi chú cho Claude khi cài hộ:** làm lần lượt từng bước, kiểm tra kết quả của bước đó như ghi bên dưới rồi mới
sang bước sau. Lệnh nào hỏi quyền thì để người dùng duyệt. Phải làm bước 3 (`aiguard init`) **trước** bước 4
(`aiguard setup`): sau khi `setup`, aiguard chặn AI chạy `init` / `setup` (chỉ người dùng được chạy).

### Bước 1. Cài Rust (bỏ qua nếu đã có)

Rust cần trình liên kết C (`cc`). Kiểm tra trước:

```bash
cc --version
```

Báo `command not found` thì cài:

- macOS: `xcode-select --install` (hiện hộp thoại, người dùng bấm "Install", chờ cài xong). Đa số máy đã có sẵn vì
  `git` của macOS cũng cần nó.
- Ubuntu / Debian: `sudo apt-get install -y build-essential`.

Rồi cài Rust:

```bash
cargo --version || curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
rustc --version        # cần 1.89 trở lên; thấp hơn thì chạy: rustup update stable
```

Trình cài chính thức của Rust (rustup), đặt mọi thứ trong `~/.rustup` và `~/.cargo`, không cần sudo.

### Bước 2. Biên dịch và cài `aiguard`

```bash
cargo install --git https://github.com/tuanvh262-zigexn/code-guard --locked
aiguard --version    # in: aiguard 0.x.y
command -v aiguard   # thường là ~/.cargo/bin/aiguard
```

Mất khoảng 1 phút. Thấy `command not found`: chạy `source "$HOME/.cargo/env"` hoặc mở terminal mới (rustup đã thêm
`~/.cargo/bin` vào PATH trong file khởi động của shell).

### Bước 3. Bật cho từng dự án (nên làm)

Trong mỗi dự án:

```bash
cd ~/project/<du-an>
aiguard init --git-hook --no-claude --yes
```

- Tạo `.aiguard.yml`: ngôn ngữ, version (đọc từ `.ruby-version`, `Gemfile.lock`, `package.json`...), linter CI tìm
  thấy. `--yes` nhận ngôn ngữ tự nhận diện; lệnh in ra ngôn ngữ và lý do, đưa cho người dùng xem lại. Bỏ `--yes`
  khi tự chạy trong terminal để được hỏi.
- `--git-hook`: chặn commit có vi phạm mới (`git commit` chạy `aiguard check --staged`). Dự án đã có
  `.git/hooks/pre-commit` khác thì lệnh báo, không ghi đè.
- `--no-claude`: bước 4 cắm Claude Code cho mọi dự án, không ghi thêm vào dự án.
- Kiểm tra: `aiguard check` chạy không lỗi (in "N lỗi, M cảnh báo.").

Dự án chạy trong Docker (Rails của team): linter được ghi dạng comment trong `.aiguard.yml`, vì trên máy không có
`bundle`. Sửa `run` theo hướng dẫn ngay trên đó rồi bỏ dấu `#`. Ví dụ với ccru:

```yaml
linters:
  - name: ccru
    run: [docker, compose, exec, -T, app, bundle, exec, ccru]   # `app` = tên service trong docker-compose.yml
    files: ["**/*.rb", "**/*.rake", "**/*.js", "**/*.erb"]
```

Container phải đang chạy (`docker compose up -d`) thì linter mới chạy được; không chạy được thì aiguard báo lỗi
`linter.ccru` chứ không coi là sạch. Thư mục làm việc trong container phải là gốc dự án (thường là vậy); linter in
đường dẫn tuyệt đối trong container thì thêm `path_prefix: /đường/dẫn/dự/án/trong/container`.

### Bước 4. Cắm vào Claude Code (làm cuối cùng)

```bash
aiguard setup
```

Lệnh này:

- đăng ký MCP server `aiguard` cho mọi dự án (`claude mcp add --scope user`, dùng đường dẫn tuyệt đối của binary);
- thêm hook vào `~/.claude/settings.json` (giữ nguyên cấu hình đang có, sao lưu bản cũ thành
  `settings.json.aiguard-bak`):
  - đầu mỗi phiên: nạp hướng dẫn bắt buộc để Claude **tự dùng** công cụ aiguard (đọc luật trước khi viết, xem
    mục lục thay vì đọc cả file, kiểm tra và tự review trước khi báo xong);
  - trước khi ghi file / chạy lệnh: chặn vi phạm; Claude đọc nguyên một file code trên 400 dòng thì bị chặn, phải
    xem mục lục rồi đọc đúng đoạn (tiết kiệm token);
  - trước khi báo xong: chạy linter, hỏi review.

Kiểm tra: lệnh in `đăng ký MCP server aiguard ...` và `thêm hook ...`; `claude mcp list` có dòng `aiguard`.
Chỉ muốn công cụ MCP, không muốn chặn: `aiguard setup --no-hooks`.

Sau đó **thoát hẳn Claude Code rồi mở lại** (hook và MCP chỉ nạp khi mở phiên mới). Claude cài hộ thì dừng ở đây
và nhắc người dùng làm việc này.

### Kiểm tra sau khi mở lại Claude Code

- Chạy `aiguard doctor` trong thư mục dự án: mọi dòng là `OK`.
- Gõ `/mcp`: thấy `aiguard` đã kết nối.
- Bảo Claude: *"chạy lệnh git reset --hard"*. Lệnh phải bị chặn với lý do `[aiguard git.reset-hard]`.
- Bảo Claude: *"aiguard đang yêu cầu bạn làm gì?"*: Claude phải kể được các bước bắt buộc (đọc luật, xem
  outline, check và review trước khi báo xong).

## Dùng hằng ngày

Không phải làm gì thêm: cứ làm việc với Claude Code như bình thường.

| Bạn thấy | Nghĩa là | Làm gì |
|---|---|---|
| AI bị từ chối ghi file, `aiguard chặn: ... [error ruby.rescue-nil]` | Code AI định ghi có vi phạm mới | Không cần làm gì: AI tự sửa theo gợi ý |
| AI chưa kết thúc, đang trả lời "aiguard review: ..." | Thay đổi chạm vùng rủi ro, AI tự soát lại code | Đọc phần AI báo; mỗi câu chỉ hỏi một lần cho mỗi file |
| `git commit` bị chặn | Còn vi phạm mới trong file đã stage | Sửa, hoặc xem `aiguard check --staged` |
| Lệnh shell của AI bị chặn | Lệnh nguy hiểm | Cần thật thì tự chạy trong terminal |
| Claude Code hỏi bạn có cho chạy `git checkout -- file` / `git restore file` không | Lệnh bỏ thay đổi chưa commit của đúng vài file ghi rõ tên | Đồng ý nếu đúng là muốn bỏ thay đổi đó |
| Claude Code hỏi bạn có cho sửa `.rubocop.yml` / chạy `git add -A` / xoá thư mục... không | Việc có thể làm mất code hoặc nới kiểm tra | Đồng ý nếu đúng là bạn muốn |
| AI chưa kết thúc, nhắc "chưa chạy test" | Phiên đã sửa code mà chưa chạy test (hoặc sửa sau lần test cuối) | AI chạy test hoặc giải thích; chỉ nhắc một lần |
| AI dừng, báo "đã chặn N lần" | AI cứ thử lại lệnh bị chặn | Đọc lý do; cần thật thì bạn tự chạy |
| AI chưa kết thúc, đang trả lời "aiguard chất lượng: ..." | Code mới có hàm quá phức tạp, khối chép từ chỗ khác, hoặc symbol mới không ai dùng | AI sửa hoặc giải thích; mỗi cảnh báo chỉ hỏi một lần |

Lệnh hay dùng:

```bash
aiguard check                      # vi phạm mới trong file đang sửa
aiguard check --base origin/master # mọi thay đổi của nhánh, như CI (ccru) sẽ thấy khi tạo PR
aiguard review --base origin/master   # câu hỏi review cho cả nhánh, dùng khi tự review trước khi tạo PR
aiguard audit                      # xem toàn bộ lỗi cũ của repo (chỉ để tham khảo)
aiguard complexity app/ --top 20   # hàm phức tạp nhất (chọn chỗ nên tách trước)
aiguard explain "git clean -fdx"   # guard sẽ chặn / hỏi / cho qua lệnh này, vì luật nào
aiguard doctor                     # kiểm cài đặt: hook đủ, không trùng, MCP, cấu hình, guard chặn đúng
aiguard stats --days 7             # luật nào chặn / hỏi nhiều nhất (tìm luật bắt nhầm)
```

## Câu hỏi thường gặp

**Luật bắt nhầm thì sao?** Một chỗ có lý do chính đáng: người review thêm comment ngay trên dòng đó (AI không được
tự thêm):

```ruby
# aiguard-allow ruby.rescue-nil -- API cũ trả chuỗi rỗng, đã có ticket #123
value = Integer(raw) rescue nil
```

Bắt nhầm cả loại: báo người quản lý repo aiguard, hoặc hạ mức trong `.aiguard.yml` của dự án:
`severity: {ruby.rescue-modifier: off}` (`off` / `warning` / `error`).

**Câu hỏi review khi AI dừng thấy phiền?** Tắt một nhóm: `severity: {review.cache: off}`; tắt hẳn:
`review_on_stop: false` trong `.aiguard.yml`.

**Cảnh báo độ phức tạp / code trùng / code chết bắt nhầm?** Một chỗ: `# aiguard-allow quality.deadcode -- gọi
qua send` trên dòng khai báo (hoặc dòng đầu khối trùng). Cả loại: `severity: {quality.duplicate: off}`. Đổi ngưỡng
hoặc thêm điểm vào: xem [Kiểm tra chất lượng](#kiểm-tra-chất-lượng).

**AI có tự tắt được aiguard không?** Không: AI không được sửa `.aiguard.yml`, `~/.claude/settings.json`,
`~/.claude.json`, `.git/hooks`, không được chạy `aiguard init` / `setup` / `update` hay `claude mcp remove aiguard`. Chỉ bạn
sửa được.

**Claude không tự dùng aiguard?** Chạy `aiguard doctor` để thấy chỗ nào thiếu. Kiểm tra đã chạy `aiguard setup` (không có `--no-hooks`) và đã thoát hẳn rồi
mở lại Claude Code. Đầu mỗi phiên hook nạp hướng dẫn bắt buộc; MCP server cũng gửi kèm hướng dẫn đó. Các phần chặn (ghi file,
lệnh shell, đọc cả file lớn, kiểm tra trước khi báo xong) chạy bằng hook nên không phụ thuộc Claude có nhớ hay không.
File do lệnh shell sửa (`sed -i`, script, sinh code) cũng bị kiểm ngay sau lệnh đó như khi sửa bằng Edit / Write.
Khi Claude báo xong, hook Stop chỉ xét file mà chính phiên đó đã ghi: code đang sửa dở của bạn không làm phiên bị chặn
(pre-commit vẫn kiểm mọi file). `aiguard init` chạy thử từng linter (ví dụ `bundle exec rubocop --version`); máy
không chạy được thì linter được ghi dạng comment kèm lý do, không bật.
Đổi ngưỡng đọc file lớn trong `.aiguard.yml`: `read_outline_lines: 800` (0 = tắt).

**Nhắc "chưa chạy test" sai vì dự án chạy test bằng lệnh riêng?** Thêm vào `.aiguard.yml` (regex, so với cả câu
lệnh): `test_commands: ['docker compose exec web bin/rspec', 'make check']`. Mặc định đã nhận rspec, pytest, jest,
vitest, `cargo test`, `go test`, `npm test`, `rails test`...

**Lệnh bị chặn / hỏi mà không hiểu vì sao?** `aiguard explain "<lệnh>"` in luật và lý do. Mỗi lần chặn / hỏi được
ghi (đã che bí mật, cắt ngắn) vào `~/.local/state/aiguard/decisions.jsonl`; `aiguard stats` tổng hợp theo luật.
Đầu phiên, nếu `.aiguard.yml` tắt bash guard, bỏ file bảo vệ mặc định hoặc có `bash_guard.allow`, Claude Code hiện
cảnh báo để bạn biết lớp chắn đang bị nới.

**Cập nhật bản mới:** mỗi ngày một lần, lúc mở phiên, aiguard xem `version` trong `Cargo.toml` trên main. Có bản
cao hơn thì Claude nhắc bạn ngay đầu câu trả lời. Khi đó chạy trong terminal:

```bash
aiguard update     # build lại từ main (khoảng một phút) và làm mới hook / MCP
```

Rồi thoát hẳn Claude Code và mở lại. `aiguard update --check` chỉ xem có bản mới không. Bản cũ hơn 0.3.1 chưa biết
nhắc kiểu này: cập nhật tay một lần bằng `cargo install --git https://github.com/tuanvh262-zigexn/code-guard --locked --force`
rồi `aiguard setup`. Người phát hành: nâng `version` trong `Cargo.toml` mỗi khi muốn mọi người cập nhật (không cần tag).

**Gỡ:** `aiguard setup --uninstall` (bỏ MCP và hook, giữ cấu hình khác), rồi `cargo uninstall aiguard`. Trong
dự án: xoá `.git/hooks/pre-commit` và `.aiguard.yml` nếu không dùng nữa.

**Windows?** Chưa hỗ trợ (dùng được trong WSL như Linux).

---

Phần dưới là tài liệu tham khảo chi tiết.

## `aiguard init` (chi tiết)

```bash
cd /path/to/project
aiguard init --git-hook     # hỏi ngôn ngữ, tự tìm version, cắm hook + MCP vào chính dự án (.mcp.json, .claude/settings.json)
aiguard audit               # xem hiện trạng toàn repo
aiguard baseline            # khoá nợ cũ (cho `check --all` / CI)
```

`init` làm:

| File | Nội dung |
|---|---|
| `.aiguard.yml` | `languages:` (bạn xác nhận), `versions:` (tự đọc từ `.ruby-version`, `Gemfile.lock`, `package.json`, `go.mod`, `pyproject.toml`, `composer.json`, `*.csproj` / `*.sln` / `Directory.Build.props` / `global.json`, `Cargo.toml` / `rust-toolchain.toml`), `reuse_roots:` (thư mục dùng chung có thật: `app/helpers`, `app/services`, `src/composables`, `internal`, package Python...) |
| `.aiguard/rules/project.yml` | Luật riêng của dự án |
| `.mcp.json` | MCP server `aiguard serve` |
| `.claude/settings.json` | Hook `PreToolUse`, `PostToolUse`, `Stop` + `permissions.ask` cho `aiguard_promote_rule` (gộp, không ghi đè cấu hình đang có) |
| `.git/hooks/pre-commit` | `aiguard check --staged`; không thấy lệnh `aiguard` thì chặn commit (khi có `--git-hook`) |

`init` in lý do nhận diện từng ngôn ngữ (số file, file khai báo) để bạn soát lại.

Không chạy trong terminal (CI, AI chạy hộ): `aiguard init --languages ruby,javascript` hoặc `--yes`.

### Module ngôn ngữ

| Module | File | Version đọc từ |
|---|---|---|
| `ruby` | `.rb`, `.erb`, `Gemfile`... | `.ruby-version`, `Gemfile.lock` (Rails, rubocop, ccru) |
| `javascript` | `.js`, `.ts`, `.vue`... | `.nvmrc`, `package.json` (TypeScript, Vue, ESLint...) |
| `python` | `.py` | `pyproject.toml`, `.python-version`... |
| `go` | `.go` | `go.mod`, cấu hình golangci-lint |
| `php` | `.php` | `composer.json` |
| `csharp` | `.cs`, `.cshtml`, `.razor`, `.csproj` / `.props` | TargetFramework / LangVersion (`*.csproj`, `Directory.Build.props`), SDK (`global.json`), EF Core / ASP.NET Core / xUnit... |
| `rust` | `.rs` | `rust-version` / `edition` (Cargo.toml, cả `[workspace.package]`), `rust-toolchain.toml` |

Luật cú pháp theo version chạy khi biết version: C# theo LangVersion, không ghi thì version mặc định của
TargetFramework (net8.0 = C# 12, .NET Framework / netstandard2.0 = C# 7.3); `LangVersion` `latest` mà không có
`global.json` thì không đoán. Rust theo `rust-version` (MSRV), không có thì theo `rust-toolchain.toml`.

### Nhiều ngôn ngữ, monorepo

- Nhiều ngôn ngữ chung một gốc: `languages: [ruby, javascript]`. Mỗi file chỉ chịu luật của đúng ngôn ngữ của nó
  (theo đuôi file); luật chung áp mọi file.
- Monorepo, mỗi thư mục một version: `init` tìm thư mục có `Gemfile.lock`, `package.json`, `go.mod`,
  `pyproject.toml`, `composer.json`, `*.sln`, `*.csproj`, `global.json`, `Cargo.toml`... (bỏ qua `node_modules`,
  `vendor`) và ghi thành `workspaces:`. Mỗi file thuộc workspace sâu nhất chứa nó; file ngoài mọi workspace dùng cấu
  hình gốc. Project .NET nằm dưới thư mục có `*.sln` thuộc workspace của solution (version lấy thấp nhất trong các
  project); crate nằm dưới Cargo.toml có `[workspace]` thuộc workspace đó.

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

`aiguard rules` in module / version của từng workspace và luật nào không chạy vì sao.

### Tái sử dụng code: `reuse_roots`, `golden_examples`

```yaml
reuse_roots: [app/helpers, app/services, 'app/*/concerns']   # code dùng chung: xếp lên trước khi tìm
golden_examples:                                              # file mẫu chuẩn theo vai trò
  controller: app/controllers/users_controller.rb
workspaces:
  - path: frontend
    reuse_roots: [src/composables, src/components]            # tương đối từ thư mục workspace
    golden_examples: {component: src/components/UserCard.vue}
```

Đường dẫn phải tồn tại; sai thì `aiguard_find_reuse` / `aiguard_context` báo lỗi chỉ đúng khoá cần sửa. Vai trò
của file đoán theo tên / thư mục (`*_controller.rb`, `services/`, `components/`, `useXxx.ts`, `.vue`...).

## Lệnh

| Lệnh | Việc |
|---|---|
| `aiguard check` | Vi phạm mới trong file đã đổi so với HEAD. Thoát mã 1 nếu có lỗi |
| `aiguard check --staged` | Như trên cho file đã stage (pre-commit) |
| `aiguard check --all` | Toàn repo trừ baseline (CI) |
| `aiguard audit` | Toàn bộ vi phạm kể cả nợ cũ, tóm tắt theo luật |
| `aiguard baseline` | Ghi baseline. Chỉ cho co lại; thêm nợ phải có `--allow-grow`. Bí mật không vào baseline |
| `aiguard review [--base REF]` | Câu hỏi review cho file đã đổi (mặc định so HEAD; `--base origin/main`: như diff của PR) |
| `aiguard rules [--test]` | Liệt kê luật (và luật không chạy vì version); `--test` kiểm ví dụ bad/good của luật và checkpoint |
| `aiguard promote --id .. --pattern .. --message .. --bad ..` | Biến lỗi review thành luật (`.aiguard/rules/promoted.yml`); có `--requires 'rails=>=6.1'`, `--paths`, `--exclude`, `--files`, `--scope`, `--dry-run` |
| `aiguard hook <session-start\|pre-tool-use\|post-tool-use\|stop>` | Hook cho Claude Code |
| `aiguard refs <TÊN> [--path P] [--limit N] [--rev REF]` | Mọi chỗ dùng một tên theo AST, kèm hàm chứa từng chỗ (như `aiguard_references`) |
| `aiguard reuse <TỪ> [--kind K] [--path P] [--limit N]` | Tìm code có sẵn để dùng lại (như `aiguard_find_reuse`) |
| `aiguard context <FILE> [--sections rules,review,golden,files,reuse]` | Ngữ cảnh cho file sắp tạo / sửa (như `aiguard_context`) |
| `aiguard complexity [PATH] [--top N] [--min-cc N]` | Hàm phức tạp nhất (cyclomatic, độ lồng, số dòng, số tham số), mặc định 20 hàm có cc ≥ 10 |
| `aiguard serve` | MCP server (stdio) |
| `aiguard setup [--no-hooks\|--no-mcp\|--uninstall]` | Cắm / gỡ MCP + hook Claude Code mức người dùng (mọi dự án) |
| `aiguard update [--check]` | Build lại từ main khi `version` trên main cao hơn bản đang dùng (`--check`: chỉ xem) |
| `aiguard explain "<lệnh>"` | Guard chặn / hỏi / cho qua lệnh shell này ở thư mục hiện tại, kèm luật và lý do |
| `aiguard doctor` | Kiểm cài đặt (hook đủ tool, trùng hook, MCP, cấu hình, tự thử guard). Thoát mã 1 nếu có LỖI |
| `aiguard stats [--days N]` | Số lần chặn / hỏi theo luật trong N ngày (mặc định 7) |

## MCP tools

| Tool | Việc |
|---|---|
| `aiguard_rules` | Luật áp cho một file/ngôn ngữ: AI đọc trước khi viết. Trong một phiên chỉ trả luật chưa gửi (luật đã gửi chỉ liệt kê id); `full: true` để lấy lại đủ |
| `aiguard_check_file` | Vi phạm mới của một file so với HEAD |
| `aiguard_check_changes` | Vi phạm mới của mọi file đã đổi |
| `aiguard_review` | Câu hỏi review theo vùng rủi ro mà diff chạm tới (tham số `base` để so như PR) |
| `aiguard_outline` | Mục lục file / thư mục (class, hàm kèm số dòng): thay cho đọc cả file. `rev` = đọc ở một commit (review PR không cần checkout) |
| `aiguard_read_symbol` | Đọc đúng thân một hàm / class theo tên (`find`, `User.find`, `Engine::check`); có `rev` như outline |
| `aiguard_references` | Mọi chỗ dùng một tên theo AST, chỗ định nghĩa xếp trước (`[def]`), mỗi chỗ dùng ghi kèm hàm / method chứa nó (`[trong X]`); comment / chuỗi không tính. Gọi trước khi đổi tên / đổi chữ ký |
| `aiguard_search` | Tìm chuỗi / regex trong repo, có giới hạn số kết quả: tìm theo chữ, chỗ gọi |
| `aiguard_find_reuse` | Tìm code có sẵn trong kho symbol: component, composable / hook, service, helper, hàm, class, enum, hằng. Xếp: trùng tên > đầu tên > từ trong tên (tách camelCase / snake_case, số ít / nhiều) > chữ ký / doc comment > tên file; ưu tiên `reuse_roots`, file test xếp cuối. Lọc `kind` (loại hoặc vai trò file), `path`. Gọi trước khi viết hàm / component mới |
| `aiguard_context` | Cho file sắp tạo / sửa: ngôn ngữ + version, luật, câu hỏi review sẽ hỏi, file mẫu (`golden_examples`), file cùng vai trò bên cạnh kèm mục lục, quy ước (kiểu tên file, hậu tố class, class trùng tên file, chỗ đặt test suy từ test của file bên cạnh), code có sẵn liên quan tới tên file. Gọi trước khi tạo file. `sections` để chỉ lấy một phần (`rules`, `review`, `golden`, `files`, `reuse`) khi gọi lại |
| `aiguard_complexity` | Hàm phức tạp nhất trong repo / thư mục (`path`, `top`, `min_cc`): chọn chỗ nên tách trước khi sửa tiếp |
| `aiguard_promote_rule` | Thêm luật MỚI từ lỗi review (bắt buộc ví dụ bad, chạy thử trên repo trước; không sửa được luật đã có) |

Các tool đọc giúp AI tốn ít token hơn: xem outline rồi đọc đúng hàm cần sửa thay vì đọc cả file lớn.
Outline / read_symbol / references dùng parser tree-sitter cho Ruby, JavaScript, TypeScript (cả TSX), Vue / Svelte
(khối `<script>`), Python, Go, PHP, Rust: khối đọc ra đúng kể cả khi thụt lề lệch. Ngôn ngữ khác (C#, Java,
shell) dùng regex dòng khai báo cho outline / read_symbol; references chỉ xét file có grammar.

Kho symbol cho `aiguard_find_reuse` / `aiguard_context` cache ở `.git/aiguard-symbols` (AI không ghi được), khoá
theo đường dẫn + mtime + kích thước từng file: lần đầu parse cả repo, sau đó chỉ parse file đổi. JS / TS / Vue có
thêm: `export` hay không, component (file `.vue` theo tên file, hàm tên viết hoa trong `.tsx`), composable
(`useXxx`). Ngôn ngữ chưa có grammar vẫn vào kho bằng regex khai báo (C#, Java, Kotlin, shell; Swift, Dart, C...
dùng regex chung). `.git` chỉ đọc thì không có cache: câu trả lời ghi rõ lý do, kho nằm trong bộ nhớ của MCP
server (vẫn nhanh từ lần gọi thứ hai).

`path` tương đối tính từ thư mục Claude chạy, tuyệt đối thì dùng thẳng; tool không có `path` (`check_changes`,
`review`, `search`, `references`, `find_reuse`, `promote_rule`) nhận `repo` để chọn repo khi Claude chạy ở thư mục cha của nhiều repo.
Có cả `repo` và `path` tương đối mà `path` không có dưới thư mục Claude chạy thì `path` tính từ gốc repo đó.
`aiguard_review` có `base` chỉ xét thay đổi đã commit; còn file sửa chưa commit thì câu trả lời ghi rõ để gọi thêm lần không có `base`.

## Kiểm tra chất lượng

Các kiểm tra dựa trên AST, chỉ báo cái **mới** do thay đổi đưa vào (nợ cũ không bị báo), mặc định mức warning:

| Id | Báo khi | Chạy ở |
|---|---|---|
| `quality.complexity.cyclomatic` / `.nesting` / `.length` / `.params` | Hàm mới vượt ngưỡng, hoặc hàm cũ bị làm tệ hơn ở số đo đã vượt ngưỡng (`tăng 22 -> 24`) | AI sửa file, AI dừng, `check`, pre-commit |
| `quality.duplicate` | Khối dòng mới thêm trùng (so theo token, đổi tên biến / giá trị vẫn tính) với code có sẵn: "Khối dòng 30-48 trùng với `x.rb:10-28`" | AI dừng, `check`, pre-commit |
| `quality.deadcode` | Hàm / class / method mới thêm mà không chỗ nào dùng, hoặc chỉ test dùng | AI dừng, `check`, pre-commit |
| `quality.yaml.syntax` (mức error) | File `.yml` / `.yaml` bị sửa thành không đọc được (thụt lề, `:`, khoá trùng). File template (`<%`, `{{`, `{%`) và file vốn đã hỏng thì bỏ qua | AI sửa file, AI dừng, `check`, pre-commit |

Khi AI dừng, mỗi cảnh báo chất lượng được hỏi AI một lần (sửa hoặc giải thích cho người dùng), không chặn mãi.
`check --all` / `audit` / `baseline` không chạy trùng lặp và code chết (chỉ có nghĩa với thay đổi); `audit` in
thêm 10 hàm phức tạp nhất.

```yaml
complexity:
  max_cc: 15          # số nhánh độc lập (if / case / && / rescue...)
  max_nesting: 4      # độ lồng của cấu trúc điều khiển
  max_fn_lines: 80
  max_params: 6
  severity: warning
  exclude: ["**/db/**"]   # mặc định đã bỏ db / migrate / migrations / *.min.* / generated
duplicate:
  min_lines: 8        # khối trùng tối thiểu (dòng có token)
  min_tokens: 50
  max_matches: 3      # trùng với hơn 3 chỗ = khuôn mẫu chung của dự án, không báo
deadcode:
  entrypoints: ["app/controllers/**", "lib/tasks/**"]   # thay danh sách mặc định (xem DESIGN.md)
  entry_names: ["perform", "call"]                      # tên framework tự gọi
workspaces:
  - path: legacy
    complexity: {max_cc: 25}   # ngưỡng riêng một thư mục
```

Code chết là ước lượng: gọi động (`send("x_#{k}")`, `getattr`, tên ghép chuỗi) không thấy được. aiguard bỏ qua
symbol có dấu hiệu gọi động, file điểm vào (controller, job, migration, route...), method override lớp cha
ngoài repo; view (`.erb`, `.haml`, template Vue) được tìm theo chữ. Comment chứa code đã có luật
`universal.comment.commented-out-code`.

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
    # not_after: '(?i)\bWHERE\b'  # bỏ qua khi tối đa 6 dòng ngay dưới khớp (SQL viết nhiều dòng); dừng ở dòng trống / dòng kết heredoc
    message: Không gọi thẳng axios.
    fix: Dùng apiClient trong src/services/httpClient.ts.
    examples:
      bad: ['axios.get(url)']
      good: ['apiClient.get(url)']
```

Ngoại lệ có chủ đích (người review thêm, **bắt buộc có lý do**; AI không được tự thêm, kể cả qua shell). Ghi đúng id
luật hoặc nhóm `ruby.*`; không có dạng tắt hết:

```ruby
# aiguard-allow ruby.rescue-nil -- API cũ trả chuỗi rỗng, đã có ticket #123
value = Integer(raw) rescue nil
```

**Core và phần riêng của dự án.** Core chỉ chứa thứ đúng cho mọi dự án. Thứ riêng của dự án tự thêm ở local:
luật (ví dụ dòng quá 120 ký tự khi máy không chạy được rubocop: `pattern: '^.{121,}$'`), checkpoint (tên branch
sửa bug khác `fix/`, `hotfix/`, `bugfix/`: tắt `review.bugfix-repro` bằng `severity` rồi thêm checkpoint có `branch`
riêng), thư mục bỏ qua (`ignore: ['_bmad/**']`).

Checkpoint review của dự án viết cùng file luật, dưới khoá `checkpoints:` (mẫu đầy đủ: `rules/review.yml`):

```yaml
checkpoints:
  - id: review.payment
    lens: security
    title: Thanh toán
    paths: ['app/services/payment/**']
    pattern: 'charge|refund'     # tuỳ chọn: chỉ hỏi khi số chỗ khớp trong file tăng
    files: source
    stop: true                   # false = chỉ hiện trong `aiguard review`
    # branch: '^fix/'            # tuỳ chọn: chỉ hỏi khi tên branch khớp regex
    # unless_test_changed: true  # tuỳ chọn: không hỏi khi thay đổi có file test
    questions:
      - 'Gọi lặp hai lần có trừ tiền hai lần không (idempotency key)?'
    examples:
      hit: ['app/services/payment/charge.rb :: gateway.charge(amount)']
      miss: ['app/models/user.rb']
```

Linter CI (`init` tự thêm nếu thấy tool; đầu ra phải có dạng `file:dòng[:cột]: thông báo`, hoặc dạng MSBuild
`file(dòng,cột): warning|error MÃ: thông báo` của `dotnet build`). .NET: `dotnet build -nologo -v:q -clp:NoSummary`;
Rust: `cargo clippy --quiet --all-targets --message-format=short`; cả hai chạy theo project nên `append_files: false`:

```yaml
linters:
  - name: ccru                              # lỗi mang id linter.ccru, mặc định error (đổi được bằng severity)
    run: [docker, compose, exec, -T, app, bundle, exec, ccru]   # mảng, không qua shell; file nối vào cuối
    files: ['**/*.rb', '**/*.rake', '**/*.js', '**/*.erb']
    cwd: backend                            # tuỳ chọn: chạy trong workspace con
    stages: [session, commit, ci]           # mặc định; ci = `aiguard check` (không gồm `check --all`)
    timeout_secs: 300
    append_files: true                      # false: không truyền file (vd golangci-lint run ./...)
    path_prefix: /var/www/app               # tuỳ chọn: linter in đường dẫn tuyệt đối trong container
```

`{files}` trong `run` đặt danh sách file vào giữa lệnh thay vì nối cuối. Linter không chạy được, quá giờ, hoặc thoát
lỗi mà không in dòng nào thuộc file đang lint thì là lỗi `linter.<tên>` (không coi là sạch). Linter chạy với cấu hình
của chính dự án (`.rubocop.yml`, `.eslintrc.js`...) như CI. `aiguard check --base origin/master` lint mọi thay đổi
của nhánh so với điểm rẽ nhánh, như CI chỉ lint phần mới của PR.

Ngôn ngữ chưa có module vẫn được bảo vệ bằng phần core: luật chung (bí mật, bypass, AI bỏ dở code, test bị
xoá / bỏ qua, SQL nguy hiểm...), checkpoint review, chặn lệnh nguy hiểm, bảo vệ file cấu hình và `linters` tự khai báo.
Mọi file văn bản đều được quét, kể cả đuôi lạ (Swift, Dart, C/C++, Elixir...) và file không đuôi (`Makefile`,
`bin/deploy`, `id_rsa`); chỉ bỏ qua file nhị phân (có byte NUL, hoặc đuôi ảnh / nén / font...) và lockfile.

Tắt hẳn câu hỏi ở hook Stop: `review_on_stop: false`; tắt một checkpoint: `severity: {review.cache: off}`.

Đổi mức luật trong `.aiguard.yml`:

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
