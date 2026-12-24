# Thiết kế aiguard

## Cấu trúc

```
src/
  main.rs        CLI (clap)
  engine.rs      nạp config + luật, quét, tính vi phạm mới (so HEAD / baseline), đường dẫn bảo vệ / bí mật, xoá test
  workspace.rs   workspace (monorepo): module + version + luật chạy của từng thư mục
  rule.rs        luật YAML: biên dịch regex, lọc theo ngôn ngữ / file / stage / version, ví dụ bad/good
  finding.rs     vi phạm, vân tay, phép trừ multiset
  baseline.rs    baseline đếm số lần, chỉ co lại
  version.rs     so version (`>=6.1`, `<2.3`)
  config.rs      .aiguard.yml
  git.rs         file đã đổi / đã stage (nhận đổi tên), đọc nội dung hàng loạt bằng `cat-file --batch`
  hook.rs        hook Claude Code: PreToolUse / PostToolUse / Stop
  bash.rs        chặn lệnh shell nguy hiểm (phân tích token)
  bash/extra.rs  lệnh chạy nơi khác (ssh, docker / kubectl exec, script, code inline), đọc file bí mật, xoá dữ liệu
  session.rs     trạng thái theo phiên (file đã ghi, mốc ghi / test, đếm lần chặn, việc chỉ làm một lần)
  decision.rs    nhật ký chặn / hỏi (JSONL, che bí mật) + `aiguard stats`
  doctor.rs      `aiguard doctor`: kiểm hook / MCP / cấu hình, tự thử guard
  mcp.rs         MCP server stdio: tool guard + tool đọc tiết kiệm token (outline, read_symbol, references, search,
                 find_reuse, context); mỗi tool có `annotations` (chỉ promote_rule là tool ghi)
  reuse.rs       kho symbol của repo (cache .git/aiguard-symbols), xếp hạng tìm code có sẵn, reuse_roots / golden_examples
  context.rs     ngữ cảnh cho file sắp tạo: luật, checkpoint, file mẫu, file bên cạnh, quy ước đặt tên / test
  ast/           tree-sitter: khai báo trong file (outline / read_symbol), chỗ dùng một tên (references)
    mod.rs       API chung (Symbol, Kind, symbols, occurrences, references), duyệt cây, chạy song song
    metrics.rs   số đo từng hàm: cyclomatic, độ lồng, số dòng, số tham số
    ruby.rs  javascript.rs (JS / TS / TSX / khối <script> Vue)  python.rs  go.rs  php.rs  rust.rs
  quality/       kiểm tra chất lượng trên thay đổi (AST): độ phức tạp, code trùng, code chết
    mod.rs       dữ liệu thay đổi, đọc file song song, vân tay + aiguard-allow
    complexity.rs  duplicate.rs  deadcode.rs
  linter.rs      chạy linter thật của dự án trên file đã đổi, chỉ giữ lỗi ở dòng mới (khớp CI)
  review.rs      checkpoint review: vùng rủi ro máy không kết luận được -> câu hỏi cho AI / người review
  promote.rs     lỗi review -> luật
  init.rs        cắm vào dự án: hỏi ngôn ngữ, tìm version, gộp hook / MCP
  report.rs      định dạng cho người / cho AI
  lang/
    mod.rs       bảng ngôn ngữ chung, danh sách module (`register!`), hàm đọc version dùng chung
    ruby/        mod.rs (ngôn ngữ, tìm version) + rules.yml
    javascript/  python/  go/  php/  csharp/  rust/
rules/universal.yml   luật chung mọi ngôn ngữ
rules/review.yml      checkpoint review chung
```

## Core và module ngôn ngữ

- **Core** chạy cho mọi dự án: hook, baseline, chặn lệnh shell, MCP, luật chung (`rules/universal.yml`: bí mật,
  conflict marker, code bị lược "... existing code ...", tắt lint, tắt test, tắt TLS, ký tự bidi, đường dẫn home,
  token sinh bằng random yếu, băm bí mật bằng MD5/SHA1, so token bằng `==`, CORS `*`, cookie thiếu secure, cờ bỏ
  qua xác thực, TRUNCATE / DELETE / UPDATE không WHERE, ALTER TABLE, test gọi dịch vụ thật, comment "phòng khi",
  comment kể lịch sử sửa / cách làm tạm / code bị comment lại), kiểm tra của engine (bảng dưới) và checkpoint
  review (`rules/review.yml`).
- **Module ngôn ngữ** (`src/lang/<id>/`) gồm: bảng ngôn ngữ (đuôi file, comment, file test, regex khai báo cho
  outline), bộ luật riêng (id bắt đầu bằng `rule_prefix` của module, có test kiểm), hàm tìm version.

### Luật regex và linter thật

Luật regex chạy trong vài mili giây nên chặn được ngay lúc AI ghi file (PreToolUse), nhưng chỉ thấy từng dòng. Linter
của dự án (RuboCop với `.rubocop.yml`, ccru, ESLint...) mới là thứ CI dùng, với đúng version và cấu hình. `linters`
chạy chúng khi AI dừng / pre-commit / `check`, truyền các file đã đổi, rồi giữ lỗi nằm trên dòng mới theo
`git diff -U0` (file mới: mọi dòng), giống cách ccru lọc theo diff ở CI. Vì linter dạng này thường thoát mã khác 0
khi file có lỗi cũ, "thoát lỗi" chỉ bị coi là linter hỏng khi không in dòng nào thuộc file đang lint (backtrace hay
cảnh báo của gem có dạng `file:dòng:` cũng không tính).

- Đường dẫn tuyệt đối trong đầu ra được đổi về đường dẫn trong repo; linter chạy trong container thì `path_prefix` là
  thư mục dự án trong container.
- Diff lấy dòng mới đặt cứng prefix `a/` `b/`, không theo `diff.noprefix` của người dùng. File có bản cũ mà diff không
  có mục (đổi tên chưa `git add`) thì lint cả file: chặt hơn chứ không im lặng bỏ qua.
- Pre-commit: linter đọc file trên đĩa, nên file còn thay đổi chưa stage lấy dòng mới theo bản trên đĩa, và thông báo
  ghi rõ điều đó.
- Kết quả được cache trong `.git/aiguard-linter-cache`, khoá theo cấu hình linter, HEAD và nội dung mọi file đã đổi:
  AI dừng nhiều lần không chạy lại linter khi không có gì đổi.
- Quá `timeout_secs` thì dừng cả process group (`bundle exec`, `docker compose exec` sinh tiến trình con).
- `check --base origin/master` lint mọi thay đổi của nhánh so với điểm rẽ nhánh, như CI chỉ lint phần mới của PR.

Module ngôn ngữ ghi version của tool (ccru, rubocop, eslint, ruff, golangci-lint, phpstan...) vào `versions`, nên luật
regex của tool đó (`requires: {eslint: ">=0"}`, `>=0` = chỉ cần có tool) chỉ chạy khi dự án thật sự dùng tool đó.
Mức của luật: lỗi chắc chắn, bảo mật, cú pháp mới hơn runtime và luật cứng trong tool (ccru) là error; luật chép từ
cop / rule mà dự án tự bật tắt được trong cấu hình linter (rubocop, ruff, ESLint kiểu viết, PSR-12, errcheck) là
warning, vì regex không biết dự án đã tắt nó hay chưa. Linter thật mới biết, và lỗi của linter thật luôn chặn.

`init` gợi ý linter theo tool tìm thấy; lệnh không có trên máy (dự án chạy trong Docker) hay cần thêm gói (ESLint 9
bỏ formatter `unix`) thì ghi dạng comment kèm cách bật, vì bật một linter không chạy được sẽ chặn mọi lần kiểm tra.
Ngôn ngữ chưa có module vẫn được bảo vệ bằng phần core: luật chung (bí mật, bypass, AI bỏ dở code, test bị
xoá / bỏ qua, SQL nguy hiểm...), checkpoint review, chặn lệnh nguy hiểm, bảo vệ file cấu hình và `linters` tự khai báo.
Mọi file văn bản đều được quét, kể cả đuôi lạ (Swift, Dart, C/C++, Elixir...) và file không đuôi (`Makefile`,
`bin/deploy`, `id_rsa`); chỉ bỏ qua file nhị phân (có byte NUL, hoặc đuôi ảnh / nén / font...) và lockfile.

Đầu ra linter đọc được hai dạng: `file:dòng[:cột]: ...` (emacs / unix / concise, cả `cargo clippy
--message-format=short`) và dạng MSBuild `file(dòng,cột): warning|error MÃ: ... [project]` của `dotnet build`
(bắt buộc có `warning` / `error` + mã để không nhận nhầm dòng log có ngoặc). `dotnet build` / `cargo clippy` nhận
project chứ không nhận file nên chạy cả workspace (`append_files: false`), aiguard lọc lại dòng mới.

Luật regex xét từng dòng; hai chỗ nới cho ngôn ngữ cần ngữ cảnh:

- `not_before`: regex xét trên tối đa 3 dòng ngay phía trên, khớp thì bỏ qua (`// SAFETY:` đặt trên khối `unsafe`).
  Ví dụ của luật viết nhiều dòng thì dòng cuối là dòng xét.
- Phần test trong file nguồn: Rust đặt `#[cfg(test)]` (không thụt lề) trước `mod tests` ở cuối file; từ dòng đó
  engine áp luật như file test (`files: source` không chạy, `files: test` chạy).

### Luật và checkpoint review

Luật bắt cái nhận ra được từ một dòng. Phần lớn lỗi thật lại nằm ở chỗ máy không kết luận được: endpoint mới có
kiểm danh tính người gọi không, giá trị framework có thể nil trên request rác không, fallback có input thật và spec
không, ALTER có khoá bảng nóng không. Những chỗ đó thành **checkpoint**: vùng (glob `paths`, tuỳ chọn regex
`pattern` chỉ tính chỗ thêm mới) + câu hỏi của lens tương ứng. Diff chạm vùng thì:

- hook Stop chặn một lần, đưa câu hỏi để AI đọc lại code thật và sửa trước khi báo xong. Các cặp (checkpoint, file)
  đã hỏi ghi ở `.git/aiguard-review-asked`, không hỏi lại; cặp không còn trong diff thì quên (đổi lại sẽ hỏi lại).
  `stop_hook_active` (đã chặn trong lượt) thì không hỏi thêm, nên không có vòng lặp. Có vi phạm error thì câu hỏi đi
  kèm danh sách lỗi.
- `aiguard review --base <ref>` / MCP `aiguard_review` in cả danh sách (kể cả checkpoint `stop: false` như phạm
  vi thay đổi) để dùng khi review PR.

Câu hỏi endpoint chia theo nội dung thay đổi: `review.entry-point` (file khai báo route / mutation / webhook) và
`review.entry-point-guard` (dòng route, filter xác thực / CSRF, action chuẩn `index`...`destroy` thêm mới trong
controller / handler) hỏi đủ các câu về quyền truy cập; `review.endpoint-input` hỏi đầu vào và dữ liệu lộ ra cho
mọi sửa trong controller. Trước đây mọi dòng trong controller (kể cả hàm private) mở cả 7 câu, phần lớn không áp
dụng. Câu hỏi đã đưa qua MCP `aiguard_review` (so với HEAD) được ghi vào `.git/aiguard-review-asked` nên hook Stop
không hỏi lại.

Điều kiện theo cả thay đổi: `branch` (regex tên branch) và `unless_test_changed`. `review.bugfix-repro` dùng cả hai:
branch `fix/` / `hotfix/` / `bugfix/` mà không có file test thì hỏi đã tái hiện lỗi trước / sau khi sửa chưa.

Câu hỏi chung lấy từ quy trình review PR thực tế (security 13 điểm, đường dùng chung / request rác / giá trị nil,
fallback 2 điều kiện, performance, DB, infra). Thứ riêng của một hệ thống (bảng nóng cụ thể, search engine, WAF)
viết ở checkpoint của dự án, không đưa vào core.

### Kiểm tra của engine

| Id | Khi nào | Mức |
|---|---|---|
| `universal.test.removed` | Bớt test case / assertion, hoặc xoá file test | error khi AI sửa / dừng; warning khi commit / CI |
| `universal.file.sensitive` | Commit file bí mật (`sensitive_paths`, trừ `sensitive_allow`) | error |
| `universal.file.large` | Commit file nhị phân hoặc lớn hơn `max_commit_bytes` (5 MB) | warning |
| `quality.complexity.*`, `quality.duplicate`, `quality.deadcode` | Hàm mới / bị làm tệ hơn vượt ngưỡng, khối mới chép code có sẵn, symbol mới không ai dùng (xem Kiểm tra chất lượng) | warning |

Đổi mức được bằng `severity:` như luật thường. Ngoài ra AI bị chặn ghi file bí mật và file được bảo vệ ngay ở
PreToolUse (không phải vi phạm, không tắt được bằng allow).
- Một binary chứa đủ module (cargo feature, mặc định bật hết) để cài một lần dùng cho mọi dự án.
  Dự án chọn module bằng `languages:`; luật của module không chọn sẽ không chạy.

### Thêm một ngôn ngữ

1. Tạo `src/lang/<id>/mod.rs` khai báo `pub static MODULE: Module` và `src/lang/<id>/rules.yml`.
2. Thêm feature `<id> = []` vào `Cargo.toml` (và vào `default`).
3. Thêm `<id> = "<id>"` vào `register!(...)` trong `src/lang/mod.rs`.
4. Có grammar tree-sitter thì thêm crate grammar (tuỳ chọn, bật trong feature `<id>`), tạo `src/ast/<id>.rs`
   (`Spec`: node khai báo, node định danh, node thân hàm) và nối vào `host` trong `src/ast/mod.rs`.

## AST (tree-sitter)

`src/ast/` là nền cho các tool đọc code: `symbols(path, text)` trả danh sách khai báo (kind, tên, container,
dòng đầu / cuối của khối, dòng chứa tên); `references(root, files, name, opts)` trả chỗ dùng một tên.

- Grammar là dependency tuỳ chọn, bật theo feature của module ngôn ngữ (`ruby`, `javascript` gồm TS / TSX,
  `python`, `go`, `php`) và feature `rust` (Rust chưa có module luật, `.rs` được nối thẳng vào grammar).
  `--no-default-features` vẫn build: không có grammar nào, outline / read_symbol dùng regex, references báo lỗi rõ.
- Ngôn ngữ có grammar thì luôn dùng cây tree-sitter, không chuyển sang regex khi file có lỗi cú pháp:
  tree-sitter chịu lỗi (đoạn hỏng thành node `ERROR`, phần còn lại vẫn đúng). Ngôn ngữ không có grammar đi
  nhánh regex một cách tường minh (`mcp::declarations`).
- Khối của symbol tính theo node: gồm decorator Python, `export` của JS / TS, attribute và doc comment `///`
  của Rust. Container: class / module / namespace / trait / impl / hàm bao ngoài; method Go thuộc kiểu
  receiver. Tên đầy đủ nối bằng `::` (Ruby, PHP, Rust) hoặc `.`; `read_symbol` nhận đuôi tên đầy đủ viết bằng
  `.`, `::` hay `#` (`find`, `User.find`, `Engine::check`).
- Chỗ dùng: chỉ node định danh (identifier, constant, property, type, symbol Ruby `:name`, khoá `name:`,
  `$name` PHP...), nên chữ trùng trong comment và chuỗi không tính; phần nội suy trong chuỗi là code nên có
  tính. Chỗ định nghĩa = node trùng vị trí tên của một khai báo (`impl X` không tính là định nghĩa `X`).
- Tốc độ: lọc file theo chữ trước khi parse, parse song song theo số CPU (tối đa 8), mỗi file một lần
  cho cả chỗ dùng lẫn chỗ định nghĩa. File lớn hơn `max_file_bytes` bị bỏ qua và liệt kê.

Đo 17/12/2026 (Docker Linux arm64, 5 CPU, bản release), một dự án Rails 6.7 nghìn file (2,2 nghìn file có
grammar): `aiguard refs` cả repo 0,19–0,47 giây (gồm khởi động; `id`: 1.596 dòng trong 419 file). Outline một
file Ruby 1.853 dòng / JS 3.113 dòng khoảng 10–11 ms mỗi lần (regex cũ khoảng 1–3 ms). Binary release
4,1 MB -> 12,7 MB (bảng parse của 8 grammar).

Test tự kiểm: feature khớp module, id ngôn ngữ không trùng, regex outline hợp lệ, luật có ví dụ bad/good đúng,
id luật đúng tiền tố, regex không dùng `\w{n}` (bảng Unicode làm chậm mỗi lần chạy hook).

## Kho symbol, tìm code có sẵn, ngữ cảnh file (`reuse.rs`, `context.rs`)

AI hay viết lại thứ đã có (helper định dạng ngày, composable kiểm quyền) vì không biết nó tồn tại. Hai tool:

- `aiguard_find_reuse {query, kind?, path?, limit=15}` (CLI `aiguard reuse`): tìm trong kho symbol.
- `aiguard_context {path, sections?}` (CLI `aiguard context`): mọi thứ cần trước khi tạo / sửa một file, gọn trong một
  lần gọi. `sections` (`rules`, `review`, `golden`, `files`, `reuse`) chỉ trả các phần đó, kho symbol chỉ nạp khi cần;
  tên phần lạ là lỗi. Không tự bỏ phần "đã gửi trong phiên" như codeguard gốc: sau khi Claude nén hội thoại, phần
  đó có thể đã mất khỏi context.

`aiguard_search` (tìm chuỗi / regex) giữ nguyên: hai việc khác nhau, tên tool đã có trong hướng dẫn của người dùng.

**Kho.** Mỗi khai báo: loại, tên, tên đầy đủ (container), dòng, dòng khai báo, doc comment liền trên (hoặc
docstring Python), và với JS / TS / Vue: có `export` không (`export ...`, `export { a }`, `export default A`).
Loại thêm ngoài loại AST: `component` (file `.vue` / `.svelte` theo tên file, `user-card.vue` -> `UserCard`; hàm tên
viết hoa của TSX / JSX), `composable` (hàm `useXxx`). Nguồn: AST nếu có grammar; không thì regex khai báo của bảng
ngôn ngữ (C#, Java, Kotlin, shell); file code chưa có module (Swift, Dart, C, Scala...) dùng regex khai báo chung, để
dự án ngôn ngữ chưa có module vẫn dùng được tool.

**Cache.** `.git/aiguard-symbols` (JSON), khoá theo từng file: đường dẫn + mtime (nano giây) + kích thước, kèm
phiên bản aiguard + danh sách grammar (đổi thì dựng lại). Mỗi lần gọi: liệt kê file (tôn trọng `.gitignore` /
`ignore`), stat, parse song song (tối đa 8 luồng) file mới / đổi, bỏ file mất, ghi lại nếu có đổi (file tạm +
rename, từ chối symlink). Cache nằm trong `.git/aiguard-*` nên được bảo vệ khỏi AI (worktree: thêm
`.git/worktrees/*/aiguard-*`). MCP server giữ kho trong bộ nhớ theo repo.

Không dùng được cache thì nói rõ, không âm thầm: không phải repo git; `.git` chỉ đọc (mount `:ro`) hoặc ghi lỗi;
cache hỏng / khác phiên bản (dựng lại). Câu trả lời vẫn đúng vì kho dựng trong bộ nhớ; cache chỉ để tăng tốc.

**Xếp hạng.** Trùng tên (kể cả bỏ `_` / hoa thường: `check_permission` = `checkPermission`) > đầu tên > mọi từ của
câu tìm có trong tên (tách camelCase / snake_case / kebab, số ít / số nhiều) > chuỗi con > một phần các từ >
chữ ký / doc comment > tên file. Cộng điểm: trong `reuse_roots`, có `export`. Trừ: method (sau hàm / class cùng
điểm), file test (luôn sau mọi file thường). `kind` lọc theo loại hoặc vai trò file (`service`, `helper`, `store`).

**Ngữ cảnh.** Cho file `path` (chưa cần tồn tại): ngôn ngữ (module nào, hay chỉ luật chung core), workspace +
version; luật áp cho đường dẫn (dài quá 900 ký tự thì in luật riêng của vùng + id các luật lỗi, chi tiết gọi
`aiguard_rules`); checkpoint review sẽ hỏi; file mẫu (`golden_examples` đúng vai trò, workspace sâu đè gốc) kèm mục
lục; file cùng thư mục cùng đuôi (không có thì file cùng vai trò ở nơi khác), cùng hậu tố tên và sửa gần đây xếp
trước, kèm mục lục hai file đầu; quy ước suy từ các file đó khi đa số (từ 60%) cùng theo: kiểu tên file, hậu tố
class (`*Controller`), class chính trùng tên file (gợi ý tên cho file này), chỗ đặt test (test của file bên cạnh ->
đường dẫn test cho file này, đã có hay chưa); symbol có sẵn liên quan tới các từ trong tên file (bỏ từ chung như
`controller`, `service`; chỉ khớp mạnh: trùng tên, đầu tên, đủ mọi từ). Khoảng 2,2 KB trên hai repo đo dưới đây.

**Kết quả trùng.** Khai báo cùng loại + cùng tên đầy đủ ở nhiều file gộp một dòng "(cùng tên ở N file khác)":
partial class C# không lặp lại, và hàm bị chép ở nhiều component (`formatDate` trong 9 view) hiện ra ngay. Hàm lồng
trong hàm (callback, hàm phụ cục bộ) không vào kho; biến trong `<script>` của SFC và hàm chưa `export` xếp sau.

**Tốc độ.** `Engine::all_files` duyệt song song (`ignore::WalkParallel`); kho stat file ngay trong luồng duyệt.
Phần tính sẵn để xếp hạng (tên viết thường, từ trong tên / chữ ký / doc, tên file, test, vai trò) tính một lần khi
parse hoặc nạp cache, không tính lại mỗi lần tìm. Đo 17/12/2026 (Docker Linux arm64, 5 CPU, bản release):

| Repo | Kho | Dựng lần đầu | Lệnh CLI có cache | MCP lần sau |
|---|---|---|---|---|
| Rails 6,7 nghìn file, mount `:ro` | 2.551 file, 11.947 symbol | 0,25–0,34 s (lệnh 0,24–0,46 s) | không có cache (báo rõ `Read-only file system`) | 21–33 ms |
| cùng repo, chép vào ổ của container | cache 1,9 MB | 0,29 s | 75–96 ms (gồm nạp luật) | 9–14 ms |
| Vue / TS + .NET 4 nghìn file, worktree, `:ro` | 1.795 file, 14.874 symbol | 0,21–0,46 s | không có cache | 19–30 ms |
| cùng repo, chép vào ổ của container | cache 2,1 MB | 0,31 s | 90–96 ms | 9–12 ms |

Ổ bind mount của Docker trên macOS chậm hơn ổ thật; chạy thẳng trên máy sẽ gần dòng "chép vào ổ của container".

**Cấu hình.** `reuse_roots` (thư mục hoặc glob) và `golden_examples` (`vai trò: file`) ở gốc và trong từng
workspace (tương đối từ thư mục workspace). Phải tồn tại; sai là lỗi kèm tên khoá. Kiểm khi dùng (tool / lệnh
reuse, context), không kiểm trong `Engine::load`: một file mẫu bị đổi tên không được làm hỏng mọi hook ghi file.
`init` gợi ý `reuse_roots` từ thư mục có thật theo quy ước của từng stack (Rails `app/helpers`, `app/services`,
`app/models/concerns`, `lib`; Vue / React `src/components`, `src/composables`, `src/utils`, `src/stores`...; Go
`internal`, `pkg`; Python thư mục package; Rust `src`) và thư mục mang tên dùng chung ở mọi stack (`Services/`,
`Helpers/`, `shared/`, tối đa 4 cấp, bỏ thư mục test / vendor).

**Hướng dẫn và hook.** `GUIDANCE` bắt AI gọi `aiguard_context` trước khi tạo file mới và `aiguard_find_reuse` trước
khi viết helper / component / hàm mới. PreToolUse `Write` tạo file code mới (không phải test) mà không có vi phạm thì
trả `additionalContext` nhắc hai tool đó: chỉ là chuỗi, không dựng kho trong hook, không chặn.

### Version

C# / .NET (`csharp`): TargetFramework(s) thấp nhất của các project (`*.csproj` ở thư mục, hoặc project mà `*.sln` /
`*.slnx` liệt kê), property lấy cả từ `Directory.Build.props` gần nhất (`$(Tfm)` được thay). `csharp` = LangVersion,
không ghi thì version mặc định theo TargetFramework (bảng của Microsoft); `latest` / `preview` theo SDK trong
`global.json`, không có thì không ghi (không đoán). XML hỏng, sln trỏ tới project không có, TargetFramework /
LangVersion lạ là lỗi. Rust (`rust`): `rust` = `rust-version` (MSRV, kể cả kế thừa `[workspace.package]`), không có
thì `rust-toolchain.toml`; `edition` mặc định 2015 như cargo. Cargo.toml sai cú pháp (mức dòng) là lỗi.

`init` đọc version từ file của dự án và ghi vào `versions:`. Luật có `requires:` chỉ chạy khi version khớp;
thiếu version thì luật không chạy và `aiguard rules` / `init` báo rõ cần điền gì. Luật theo version nằm sẵn
trong binary; không tải luật từ mạng (tránh chạy nội dung lạ, chạy được offline, kết quả lặp lại được).
Luật cho version mà binary chưa có: thêm vào `.aiguard/rules/` của dự án (`promote` hỗ trợ `requires`).

### Workspace (monorepo)

- Gốc repo luôn là một workspace (`languages` / `versions` ở cấp trên của `.aiguard.yml`).
- `workspaces[]` thêm thư mục con: `languages` bỏ trống thì lấy của gốc, `versions` ghép đè lên gốc.
- Engine nạp luật của mọi module được dùng ở bất kỳ workspace nào một lần, rồi tính sẵn danh sách luật chạy của
  từng workspace (lọc theo module và `requires`). File thuộc workspace sâu nhất chứa nó (`legacy2/` không thuộc
  `legacy`).
- `paths` / `exclude` trong luật vẫn tính từ gốc repo.

## "Vi phạm mới" được tính thế nào

- Vân tay = `rule_id | file | dòng đã chuẩn hoá khoảng trắng` (không dùng số dòng), nên thêm/bớt dòng phía trên
  không biến nợ cũ thành mới.
- Phép trừ theo **multiset**: dòng vi phạm cũ xuất hiện 1 lần ở HEAD, nay xuất hiện 2 lần thì lần thứ 2 là mới.
- Hook / `check` so với `HEAD` (không cần baseline). `check --all` / CI so với baseline.
- PreToolUse dựng cả file sau khi sửa (áp `old_string` → `new_string`, `replace_all`, MultiEdit lần lượt) rồi trừ
  vi phạm của file trước khi sửa, nên `aiguard-allow` ở dòng trên vẫn có hiệu lực và sửa cạnh nợ cũ vẫn được.
- File đổi tên (`git mv`) so với nội dung ở tên cũ, nên nợ cũ không thành mới.
- Gốc repo của hook lấy theo file đang sửa (git toplevel của thư mục cha gần nhất), không theo `cwd`: Claude chạy
  ở thư mục cha của nhiều repo vẫn áp đúng cấu hình và bảo vệ đúng file của repo con. Stop ở thư mục cha kiểm mọi
  repo con có `.aiguard.yml`.
- Lỗi git (repo hỏng, mất object) là lỗi, không bị coi là "không có thay đổi". PreToolUse lỗi thì chặn (mã 2).

## Cách xử lý các nhược điểm đã thấy ở repo tham khảo

| # | Nhược điểm | Cách xử lý ở đây | Trạng thái |
|---|---|---|---|
| 1 | Không hỗ trợ Ruby | Module `ruby` hạng nhất: luật Ruby/Rails, tìm version Ruby + Rails từ `.ruby-version` / `Gemfile.lock`, luật theo version (Ruby 2.1 cấm `&.`, `dig`; Rails ≥ 6.1 cấm `update_attributes`...). tree-sitter-ruby cho outline / read_symbol / references, độ phức tạp, code trùng, code chết (không theo import vì Rails autoload: theo tên + callback `before_action :x` + view) | Xong |
| 2 | Repo non, không CI, không binary | CI chạy fmt, clippy `-D warnings`, test (cả test CLI trên repo git thật), build không module, `rules --test`; toolchain cố định. Cài bằng `cargo install --git` từ main; `aiguard update` build lại khi `version` trong `Cargo.toml` trên main cao hơn, hook SessionStart nhắc tối đa mỗi ngày một lần (không cần tag / release). Workflow release (binary kèm SHA256) vẫn còn nhưng không dùng | Xong |
| 3 | Giới thiệu nói quá | README chỉ ghi điều kiểm chứng được. Mỗi luật có ví dụ bad/good chạy trong test. Số đo thật ghi kèm ngày và repo | Xong |
| 4 | Vòng lặp Stop hook | Có `stop_hook_active`: lần thứ hai chỉ báo cho người dùng (`systemMessage`), không chặn nữa. Có test | Xong |
| 5 | Regex dễ bắt nhầm / bỏ sót | Chỉ chặn vi phạm mới; `scope` code/comment theo ký hiệu comment từng ngôn ngữ; `files` source/test; `not_pattern`; mức warning; `aiguard-allow` bắt buộc lý do; `promote` bắt buộc ví dụ và chạy thử trên repo; đo trên repo thật trước khi bật luật mới | Giảm được bắt nhầm; luật vẫn là regex theo dòng (xem Giới hạn). AST mới dùng cho tool đọc code |
| 6 | Phạm vi quá rộng | Chỉ Claude Code + git (không 5 IDE). Không đọc config của 10 linter. Code chết / trùng lặp chỉ xét phần thay đổi đưa vào, không quét cả repo. Ngôn ngữ là module độc lập, chỉ thêm khi có dự án cần | Xong |
| 7 | Rủi ro bảo mật | Không có `--deep`. Lệnh duy nhất lấy từ config là `linters` (mảng argv, không qua shell, tên file bắt đầu bằng `-` được thêm `./`); linter chạy với cấu hình của chính dự án (`.rubocop.yml`, `.eslintrc.js` có thể chứa code), như CI vẫn chạy. `.aiguard.yml` và file trạng thái `.git/aiguard-*` (ghi bằng file tạm + rename, từ chối symlink) được bảo vệ khỏi AI. `rules_dir` / `baseline` phải nằm trong repo. File cấu hình guard / hook / `.git/config` được bảo vệ khỏi AI qua Write/Edit và các lệnh ghi phổ biến qua Bash (đường dẫn chuẩn hoá `..`, symlink, không phân biệt hoa thường). AI không được tự chạy `aiguard init` / `promote` / `baseline --allow-grow`, không thêm `aiguard-allow` qua shell; MCP promote chỉ thêm luật mới và Claude Code luôn hỏi trước | Phần lớn; còn lỗ ở Giới hạn |

## Worktree, đọc ở commit khác, timeout

**Worktree phụ** (`git worktree add`) chưa có `.aiguard.yml` riêng thì dùng `.aiguard.yml`, `rules_dir`, `baseline`
của worktree chính (`config::config_home`, qua `git rev-parse --git-common-dir`). `.aiguard.yml` thường không commit
nên không đi theo worktree, mà AI không được chép file cấu hình. `aiguard_context` và `aiguard check` ghi rõ đang
dùng cấu hình của worktree chính.

**`rev`** cho `aiguard_outline`, `aiguard_read_symbol`, `aiguard_references` (CLI `refs --rev`): đọc ở một commit qua
`git ls-tree` / `git cat-file --batch`; references lọc trước bằng `git grep -F` rồi parse các blob đó. Dùng khi
review PR mà không checkout. `rev` phải là commit có thật (`rev-parse --verify`), không nhận chuỗi bắt đầu bằng `-`.

**Timeout.** Mọi lệnh git chạy qua `proc::run` (process group riêng, giết cả tiến trình con) với hạn 120 giây, để
repo hỏng / ổ mạng treo không làm hook và MCP server (xử lý tuần tự) đứng mãi. Linter dùng cùng hàm với
`timeout_secs` của nó.

## Trạng thái theo phiên: kiểm sau lệnh Bash, Stop chỉ xét file phiên đã ghi

Trạng thái nằm ở `~/.cache/aiguard/sessions/<session_id>/` (hoặc `$XDG_CACHE_HOME`), ngoài repo vì một phiên chạm
nhiều repo và `cd` qua lại; được bảo vệ khỏi AI như file trạng thái khác (`src/session.rs`). Agent con dùng chung
`session_id` của phiên chính (đã thử với Claude Code 2.1.352). Phiên không dùng 7 ngày thì bị dọn.

**Sau lệnh Bash.** AI sửa code bằng shell (`sed -i`, `perl -pi`, script, công cụ sinh code) thì PreToolUse không thấy
nội dung mới. PreToolUse Bash (sau khi bash guard cho chạy) ghi giờ bắt đầu và các repo lúc đó vào
`bash-<tool_use_id>`. PostToolUse Bash xét hợp các repo lúc bắt đầu và lúc xong (lệnh có `cd` làm `cwd` của hai hook
khác nhau), lấy file đã đổi so với HEAD có mtime từ đầu giây bắt đầu, kiểm như PostToolUse của Edit (lỗi ->
`decision: block`, cảnh báo -> context; cảnh báo chất lượng để Stop hỏi), rồi xoá mốc.

Khác codeguard gốc (v0.14): không có danh sách "lệnh chỉ đọc" để bỏ qua (bản gốc coi `git add`, `cargo build` là
chỉ đọc, trong khi build script sinh được code) và không dùng cửa sổ 15 giây (lệnh chạy lâu hơn thì sót). Lệnh chỉ
đọc không ghi file nào nên chỉ tốn một `git status`. Thiếu mốc (PreToolUse không chạy, thiếu `tool_use_id`) thì báo
cho AI là chưa kiểm, không im lặng; Stop vẫn kiểm.

**Stop chỉ xét file phiên đã ghi** (`written`: file từ PostToolUse Edit / Write và file lệnh Bash vừa ghi). Việc dở
của người dùng (file sửa trước phiên, file untracked của công cụ khác như `.claude/skills/**`) không làm phiên bị
chặn; trước đây một phiên chỉ cài đặt bị chặn vì 39 vi phạm trong file nó không chạm. File bị xoá không biết ai xoá
nên luôn xét. Input không có `session_id` (gọi tay, client khác) thì xét mọi file đã đổi như cũ. Pre-commit,
`aiguard check` và CI không dùng trạng thái phiên: vẫn kiểm mọi file.

## Kiểm tra chất lượng (`src/quality/`)

Cùng mô hình "chỉ chặn cái mới": mỗi kiểm tra chỉ xét phần thay đổi đưa vào, ra `Finding` thường (vân tay,
`aiguard-allow`, `severity`), nên đi chung đường với luật ở hook / `check` / pre-commit.

| Chỗ chạy | Độ phức tạp | Trùng lặp | Code chết |
|---|---|---|---|
| PreToolUse (AI sắp ghi) | file đang sửa (chỉ chặn nếu nâng lên error) | không | không |
| PostToolUse (Edit / Write, và file lệnh Bash vừa ghi) | file vừa ghi (báo cho AI) | không | không |
| Stop / `check` / `check --base` / pre-commit (bản trong index) | có | có | có |
| `check --all` / `audit` / `baseline` | `audit` in bảng xếp hạng | không | không |

Trùng lặp và code chết cần nhìn cả repo nên không chạy mỗi lần ghi file. Không đưa vào `scan_all` / baseline:
ở chế độ toàn repo "mới" không có nghĩa (mọi hàm đều "mới"), baseline sẽ phải khoá hàng nghìn mục. Hook Stop hỏi
AI mỗi cảnh báo chất lượng một lần (vân tay lưu ở `.git/aiguard-quality-asked`, được bảo vệ như file trạng thái
khác; cảnh báo biến mất thì quên); lượt đã bị chặn (`stop_hook_active`) không hỏi thêm.

### Độ phức tạp

- Đo theo AST (`ast::metrics`), mỗi hàm / method có grammar: cyclomatic = 1 + số nhánh (if / elsif / unless /
  while / for / case-when / rescue / catch / `?:` / modifier `if` Ruby, mỗi `&&` `||` `and` `or` `??`, mỗi nhánh
  `match` Rust trừ một); độ lồng = số cấu trúc điều khiển lồng nhau (else-if không tính thêm, block / closure không
  tính); số dòng = dòng của khối khai báo; tham số bỏ `self` / `cls`. Hàm lồng có tên đo riêng; closure tính vào
  hàm bao ngoài.
- So với bản trước của file (HEAD, index, hoặc trước khi sửa) theo (tên đầy đủ, thứ tự xuất hiện). Báo khi hàm
  mới vượt ngưỡng, hoặc hàm cũ có số đo **tăng** mà sau khi tăng vượt ngưỡng. Hàm cũ đã vượt mà không tệ hơn: im.
  Vân tay theo tên hàm + số đo, nên sửa hàm lớn thêm một nhánh nữa lại được nhắc.
- Ngưỡng mặc định và lý do:
  - `max_cc: 15`: McCabe đề xuất 10, SonarQube mặc định 10 cho hàm (15 cho cognitive), RuboCop
    `Metrics/CyclomaticComplexity` 7 / `PerceivedComplexity` 8. Chọn 15 vì chỉ chặn cái mới (không cần chặt để dọn
    nợ) và trên ba dự án thật 10 bắt cả hàm switch / mapping phẳng dễ đọc; 15 vẫn bắt các hàm thật sự khó test.
  - `max_nesting: 4`: Linux kernel coding style và nhiều style guide coi quá 3 tầng thụt là dấu hiệu tách hàm;
    RuboCop `Metrics/BlockNesting` 3 (không tính hàm). 4 cho phép `loop > if > case > if` thường gặp.
  - `max_fn_lines: 80`: vừa một màn hình; RuboCop mặc định 10 dòng quá chặt cho Rails thật, Pylint
    `max-statements` 50 câu lệnh tương đương khoảng 70–80 dòng.
  - `max_params: 6`: Pylint `max-args` 5, Clippy `too_many_arguments` 7; 6 ở giữa, cho phép hàm khởi tạo có nhiều
    phụ thuộc.
- Ngưỡng đổi theo workspace (`workspaces[].complexity`), ví dụ thư mục legacy nới ngưỡng.
- Không đo file test, `ignore`, `complexity.exclude` (mặc định db / migrate / migrations / minified / generated),
  khối `#[cfg(test)] mod` trong file Rust.

### Trùng lặp (type-2)

- Tách token theo ngôn ngữ (bỏ comment theo ký hiệu comment của ngôn ngữ); định danh -> `ID`, số -> `NUM`,
  chuỗi -> `STR`; từ khoá và dấu giữ nguyên. Đổi tên biến / giá trị vẫn tính là trùng; đổi cấu trúc thì không.
- Cửa sổ `min_tokens` token, băm lăn (đa thức, tràn số tự nhiên). Chỉ tra cửa sổ nằm hoàn toàn trên dòng mới
  thêm (`git diff -U0`; file mới = mọi dòng). Quét song song mọi file cùng ngôn ngữ trong repo (đọc bản đang sửa
  thay cho bản trên đĩa với pre-commit), so khớp token thật để loại va chạm băm, gộp cửa sổ liền nhau thành khối.
- Bỏ: khối dưới `min_lines` dòng có token; khối lặp ít dạng dòng (nửa số dòng trở lên phải khác dạng: danh sách
  hằng, gán lần lượt từng trường); hai khối chạm / chồng nhau trong cùng file (dãy dòng na ná liền mạch); khối
  trùng với hơn `max_matches` chỗ (khuôn mẫu chung của framework); chỗ trùng với chính phần vừa thêm khác (chỉ báo
  một lần); file cấu hình / văn bản / ERB / SQL / CSS; `duplicate.exclude` (mặc định như complexity).
- Không có chỉ mục lưu đĩa: mỗi lần quét lại trong bộ nhớ. Chạy được trên repo chỉ đọc (mount `:ro`), không có
  cache cũ / hỏng, đổi lại là đọc lại cả repo mỗi lần (xem số đo dưới).

### Code chết

- Ứng viên: symbol có trong bản mới mà bản cũ không có (theo loại + tên đầy đủ, đếm số lần), trừ file test, file
  điểm vào (`deadcode.entrypoints`), tên framework tự gọi (`deadcode.entry_names`), `impl` / module, `__dunder__`,
  tên Go viết hoa (export), hàm có decorator / attribute, `export default`, method trong `impl Trait for`.
- Chỗ dùng: AST (`ast::occurrences`, bỏ chính khai báo) ở file có grammar; theo chữ (ranh giới từ) ở file không có
  grammar (ERB, HAML, YAML, routes...) và template Vue; tên sát dấu nháy / `:` / `/` ở mọi file (`before_action
  :x`, `send(:x)`, `render 'x'`); class thêm dạng snake / kebab, số ít / số nhiều (`has_many :user_profiles`,
  `<user-profile>`).
- Dấu hiệu gọi động trong code chạy thật thì coi là có dùng: `x_#{`, `x_${`, `"x_" +`, `x_%s`, `}_x`, `Ns::#{`...
- Method của class có lớp cha không định nghĩa trong repo (gem / thư viện) có thể là override hook của thư viện:
  không báo. Class chết thì chỉ báo class, không báo từng method bên trong.
- Chỉ test dùng: báo riêng ("chỉ được dùng trong test (n dòng)").
- Danh sách điểm vào mặc định: `main.*`, `*.config.*`, `bin/`, `cmd/`, `script(s)/`, `config/`, `db/`;
  Rails `app/controllers|jobs|workers|sidekiq|mailers|helpers|channels|graphql|admin|decorators|serializers|policies|validators|inputs|views`,
  `lib/tasks`, `*.rake`, `Rakefile`, `*.gemspec`; JS `pages|views|router|routes|layouts|plugins|middleware|store(s)`;
  Python `__init__.py`, `manage.py`, `conftest.py`; Laravel `app/Http/Controllers|Console|Providers`; Rust
  `build.rs`, `src/lib.rs`. Đặt `deadcode.entrypoints` là thay cả danh sách.
- Comment chứa code: đã có luật `universal.comment.commented-out-code` (theo dòng, chỉ dòng mới), không làm lại.

### Số đo

17/12/2026, Docker Linux arm64, bản release, mỗi repo 60 commit gần nhất trên nhánh chính, `check --base <cha>`
từng commit (repo mount chỉ đọc, chạy trên bản clone trong container), so với cùng lệnh khi tắt ba kiểm tra:

| Repo | Thời gian `check --base` mỗi commit | Thêm do kiểm tra chất lượng | Độ phức tạp | Trùng | Code chết |
|---|---|---|---|---|---|
| Rails 3.2 lớn (6,7 nghìn file) | TB 0,14 s, max 0,78 s | +0,3–0,5 s ở commit 21–34 file (ấm); lạnh tới ~2,5 s | 18 | 5 | 0 |
| Rails 7.1 API | TB 0,07 s, max 0,16 s | | 7 | 10 | 4 |
| Rails 5.0 media | TB 0,06 s, max 0,12 s | | 3 | 2 | 0 |

Soát tay:
- Độ phức tạp: đều đúng. Phần lớn là hàm cũ rất lớn được thêm một nhánh (`tăng 22 -> 23`); đó là chủ đích (không
  để hàm đã quá lớn lớn thêm), nhưng là chỗ ồn nhất.
- Trùng: soát tất cả, đều là chép thật (cặp service v1 / v2 gần như nguyên file, `prefecture_type` / `city_type`,
  `customer_information` / `admin_information`, ba hàm `fetch_*_counts` giống nhau).
- Code chết: 4 method mới không dùng hoặc chỉ spec dùng, đúng.

Bắt nhầm đã sửa trong lúc đo: helper `spec/support`, `send("register_#{key}")`, decorator Draper, override của
gem, migration, boilerplate GraphQL, SCSS, danh sách gán lặp. Chạy trên chính repo aiguard: các hàm mới của
`src/quality` từng vượt ngưỡng và đã được tách nhỏ theo cảnh báo.

`aiguard complexity` cả repo Rails 3.2 lớn: 7.814 hàm / 1.434 file trong 0,44 s (ấm).

## Đo trên repo thật

17/12/2026, bản d285911 (luật lúc đó), một dự án Rails 7.1.3.4 (Ruby 3.3.3), `aiguard audit` toàn repo: khoảng 0,36 giây,
76 vi phạm. Soát tay các lỗi mức error: đều đúng (eval dữ liệu, `rescue Exception`, nội suy SQL, key nằm trong
`config/settings*.yml`); 39 chỗ `rubocop:disable` là nợ cũ, được baseline khoá.

17/12/2026, module `csharp` + `javascript`, repo .NET 10 (C# 14, 414 file `.cs`) + Vue 3 (1.073 file), `aiguard
audit`: mức error của C# còn 8 (4 SQL nội suy biến cục bộ, 3 connection string có mật khẩu trong appsettings /
Program.cs, 1 `Assert.True(true)`); trước khi sửa bắt nhầm là 30 (Dapper nội suy hằng / hàm dựng đoạn SQL PascalCase,
`catch (JsonException) { return null; }`, connection string trong test). Luật chung trên frontend: bỏ 61 lỗi bắt nhầm
class Tailwind `truncate` là TRUNCATE. Module `rust` trên chính repo này (edition 2024, Rust 1.89): 0 error ngoài một
chuỗi trong test; `.unwrap()` từ 326 xuống 37 cảnh báo nhờ coi phần `#[cfg(test)]` là test.

## Lớp chắn thêm ở 0.6.0 (học từ dcg, cc-safety-net, claude-code-guardrails, guardrails-skill)

**Lệnh chạy nơi khác.** `ssh host 'cmd'` (và heredoc vào `ssh host bash`), `docker / podman exec|run`,
`docker compose exec|run`, `kubectl / oc exec -- cmd`: lệnh bên trong được kiểm như lệnh thường, lý do ghi
"(chạy trên máy X qua ssh)" / "(chạy trong container X)". Ở máy / container khác không biết thư mục hiện tại nên
các luật dựa vào đường dẫn (đích không giải được, `rm -r` ngoài dự án, file bảo vệ / bí mật) chuyển từ chặn sang hỏi.
Lồng quá 4 lớp thì chặn (`shell.nested`).

**Script và code inline.** `bash x.sh`, `./x.sh`, `source x.sh`: đọc file (một file, dưới 512 KB) và kiểm từng
lệnh; luật bảo vệ guard và câu hỏi giữ nguyên, các chặn khác thành hỏi (script có thể `cd` đi nơi khác).
`python -c` / `ruby -e` / `node -e`...: lấy chuỗi lệnh trong `os.system`, `subprocess.run([...])`, `system`,
backtick, `exec`... rồi kiểm như lệnh shell.

**Bí mật.** `CORE_SENSITIVE` (env, khoá, credentials của AWS / GCP / kube / docker / gh / npm / pypi / netrc /
pgpass / mysql / Claude / Codex) luôn được cộng vào `sensitive_paths`. Đọc nội dung (`cat`, `grep` in dòng, `jq`,
`diff`..., tool Read, Grep `output_mode: content`) bị chặn `secret.read`; `grep -c` / `-l` / `-q`, file
`*.example` / `*.sample` / `*.tpl` cho qua. `docker compose config` (in env đã nội suy) cũng bị chặn.

**Xoá dữ liệu.** Khi có client DB (mysql, psql, sqlite3, redis-cli, mongosh, rails db / runner...): `DROP`,
`TRUNCATE`, `FLUSHALL`, `FLUSHDB`, `dropDatabase()` chặn `db.drop`; `DELETE FROM` / `UPDATE ... SET` không `WHERE`
chặn `db.delete-all` (xét từng câu tách theo `;`, cả SQL đưa qua stdin / heredoc). Volume docker
(`compose down -v`, `volume rm|prune`, `system prune --volumes`) hỏi người dùng.

**Mất code chưa commit.** `git add -A` / `.` / `-u` và `git commit -a` hỏi (dễ gom file rác / bí mật). `rm -r dir`
trong dự án mà `git status` thấy file sửa / mới chưa commit (không tính file bị gitignore) thì hỏi; git lỗi cũng hỏi.
Ghi tay vào `.git/HEAD`, `index`, `refs/`, `objects/`, `config`, `packed-refs` chặn `git.internal-write`.
`pkill` / `killall` hỏi (`proc.kill-by-name`).

**Cấu hình chất lượng.** Sửa `.rubocop*.yml`, eslint, `.github/workflows/**`, jest / vitest, `.rspec`,
`.golangci.yml`, `clippy.toml`... (Write / Edit hoặc ghi qua shell) hỏi người dùng (`guard.quality-config`): AI hay
nới luật cho qua thay vì sửa code.

**allow theo lệnh con.** `bash_guard.allow` so với từng lệnh con, không so cả câu: `lệnh-được-phép && git reset
--hard` vẫn bị chặn. Luật `guard.*` và `secret.*` không bao giờ được allow.

**Quyết định cuối ở hook** (`finalize_pre`):
- chế độ `bypassPermissions` / `dontAsk` không có người trả lời: `ask` thành `deny`;
- mỗi lần chặn kèm câu "không viết lại / bọc / tách lệnh để lách guard";
- cùng một luật chặn từ lần thứ 3 trong phiên: yêu cầu AI dừng, báo người dùng (circuit breaker, đếm ở
  `sessions/<id>/denies`);
- ghi nhật ký `~/.local/state/aiguard/decisions.jsonl` (`$XDG_STATE_HOME`): giá trị sau `password=` / `token:` /
  `Bearer`, chuỗi ngẫu nhiên ≥ 32 ký tự bị che, cắt 300 ký tự; quá 5 MB thì xoay sang `.1`. Ghi lỗi thì bỏ qua (chỉ
  để thống kê, không đổi quyết định).

**Monitor** chạy lệnh shell nên đi qua bash guard như Bash. Matcher PreToolUse:
`Bash|Monitor|Read|Grep|Write|Edit|MultiEdit|NotebookEdit|mcp__aiguard__.*`; `aiguard setup` / `update` cập nhật.

**Theo phiên.** Gọi `aiguard_context` cho một file thì tạo file đó không nhắc lại. Ghi file code (không phải test)
đóng mốc `write`; lệnh Bash khớp lệnh test (mặc định + `test_commands`) đóng mốc `test`; Stop thấy `write` mới hơn
`test` (hoặc chưa test) thì hỏi một lần. SessionStart sau khi nén ngữ cảnh (`source: compact`) nhắc gọi lại
`aiguard_rules` với `full: true`; `.aiguard.yml` tắt bash guard / bỏ file bảo vệ mặc định / có `allow` thì cảnh
báo cả AI và người dùng (`systemMessage`).

**Checkpoint review mới.** `review.bugfix-siblings` (nhánh fix/: grep lỗi cùng mẫu, cân nhắc `promote_rule`),
`review.new-unit-wiring` (class job / worker / mailer / handler mới: đã có chỗ gọi, cấu hình đi kèm chưa).

## Giới hạn hiện tại

- Luật regex so từng dòng; không hiểu comment nhiều dòng (`/* */`, `=begin`) và chuỗi nhiều dòng.
  C#: SQL viết trong raw string `"""` nhiều dòng, builder `Command` / query Rust xuống dòng theo rustfmt chỉ bắt
  được phần nằm cùng dòng; `async fn` trong trait (Rust 1.75) không nhận ra được theo dòng nên chưa có luật.
- Chặn lệnh shell là phân tích tĩnh, không phải sandbox. Đã xử lý:
  - `cd` / `pushd` / `env -C`, biến gán trong cùng lệnh và `HOME` / `TMPDIR`, `$(pwd)`, `$(mktemp)`,
    `$(git rev-parse --show-toplevel)`.
  - Glob (mở theo đĩa), `{a,b}`, `$'...'`, symlink tạo cùng lệnh, `-t DIR`, cờ ghi file của lệnh khác
    (`curl -o`, `sort -o`, `git diff --output`).
  - Xoá / đổi tên / chép đè cả thư mục có chứa file được bảo vệ, kể cả qua `find` (theo bộ lọc tên). Thư mục
    ngoài repo git thì duyệt đĩa (tối đa 50.000 mục; quá hoặc không đọc được thì chặn và nói rõ lý do).
  - `for x in a b c; do ...; done` với danh sách giá trị đã biết: đích chứa `$x` được xét theo từng giá trị.
    Lệnh con `$(...)` được xét với biến đã gán trước nó (`K=...; $($K --help)`).
  - `git checkout -- f` / `git restore f` với vài file ghi rõ tên (không glob, không `.`): hỏi người dùng
    (`permissionDecision: ask`) thay vì chặn; nếu cùng lệnh còn thao tác bị chặn thì vẫn chặn.
  - `| sh`, tên lệnh động, lớp bọc (`bundle exec`, `uv run`, `flock`...), tiền tố tham số dài.
  - Biến môi trường đổi cấu hình git (`GIT_CONFIG_*`, `GIT_EXTERNAL_DIFF`, `HOME` trước `git`) hoặc tắt hook
    (`HUSKY=0`, `SKIP=`), `pre-commit` / `husky uninstall`. Editor / pager / ssh thông dụng (`GIT_PAGER=cat`,
    `GIT_EDITOR=true`) được cho qua.
  - `cd` trong subshell `( ... )` không ảnh hưởng đoạn sau; `git -C dir`, `env -C dir` đổi thư mục chạy.
  - Đích ghi / xoá không giải được thì chặn: `> "$OUT"` với biến lạ bị chặn, và `xargs` kèm lệnh ghi file cũng bị
    chặn (dùng `find -exec` để guard kiểm được).
- Ước lượng thận trọng: `for` lấy danh sách từ `$(...)` / glob / quá 200 giá trị thì biến vòng lặp là "không biết"; `cd` trong `if` / `case` / vòng lặp làm thư mục hiện tại thành "không biết"; tải cả thư mục
  lên storage (`aws s3 sync`, `gsutil cp -r`) chỉ xét file bí mật ở cấp đầu của thư mục đó.
- Chưa xử lý: alias / hàm shell, `rsync --delete`, giải nén (`tar x`, `unzip`) đè file, ghi bằng chương trình tự
  viết rồi chạy (`python x.py`, `make`). Script shell chỉ đọc một cấp (script gọi script khác qua biến thì không
  theo được); lệnh qua `ssh` / container chạy với cwd không biết nên nhiều chặn thành hỏi.
- Code chạy bằng trình thông dịch (`python -c`, `ruby -e`, heredoc) chỉ được dò theo chữ: xoá cả thư mục, hoặc tên
  file được bảo vệ đi kèm thao tác ghi. Ghép chuỗi (`'.code' + 'guard.yml'`) qua được. Lớp sau cùng là Stop /
  pre-commit / CI: vi phạm trong nội dung vẫn bị bắt, file cấu hình guard đổi hiện trong `git diff`.
- `aiguard-allow` thêm bằng cách che chữ (sed dùng `\w`...) qua được lớp shell; Stop chặn một lần rồi báo người
  dùng, commit chỉ cảnh báo (người cũng thêm allow qua commit). Người review cần xem cảnh báo này.
- File lớn hơn `max_file_bytes` (mặc định 1 MB) không được quét; PostToolUse báo cho AI, `check --all` / `audit` liệt kê.
- Stop kiểm mọi file đã đổi: thời gian tăng theo số file (đo: 1.500 file đổi khoảng 0,26 giây).
- Chỉ chạy trên macOS / Linux (hook git là shell script, đường dẫn kiểu POSIX). File không phải UTF-8 được đọc
  theo kiểu thay ký tự lỗi.
- Outline / read_symbol của ngôn ngữ chưa có grammar (C#, Java, shell) dựa vào regex khai báo và thụt lề: code
  thụt lề lệch có thể cắt sai đoạn.
- Kho symbol: C# / Java chỉ có khai báo kiểu (regex của bảng ngôn ngữ), chưa có method; ngôn ngữ chưa có
  module dùng regex khai báo chung (một dòng). Tìm theo tên / từ, không theo ngữ nghĩa: hàm đặt tên lạ (`fmt_d`)
  chỉ tìm được qua doc comment. Quy ước đặt tên chỉ suy từ file bên cạnh, không đọc cấu hình linter.
- References theo tên, không theo kiểu: hai method cùng tên ở hai class đều được tính (chỗ định nghĩa cho thấy
  có mấy nơi khai báo). Template của Vue / ERB chưa được parse; gọi động (`send("na" + "me")`, `$obj->$m()`)
  không thấy được.
- Kiểm tra chất lượng:
  - Code chết dò chỗ dùng theo tên (không theo kiểu): một method trùng tên với method khác đang được gọi thì coi
    là có dùng (bỏ sót, không bắt nhầm). Gọi động không có dấu hiệu chữ (`public_send(var)`, `$obj->$m()`,
    reflection) không thấy được; khi đó dùng `aiguard-allow` hoặc `deadcode.entry_names`.
  - Trùng lặp không có chỉ mục: mỗi lần đọc lại mọi file cùng ngôn ngữ (song song). Repo rất lớn, lần đầu lạnh
    (chưa có trong page cache) có thể mất vài giây.
  - Độ lồng không tính block / closure (`each do`, `map { }`): callback lồng sâu không bị báo.
  - Hàm cũ đã vượt ngưỡng bị báo mỗi khi thêm một nhánh / một dòng: ồn ở file legacy; nới ngưỡng theo workspace
    hoặc hạ `severity`.
  - Không có trong `check --all` / baseline (chỉ xét thay đổi), nên CI chạy `check --all` không thấy; CI muốn thấy
    thì chạy `check --base origin/main`.
