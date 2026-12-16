# Thiết kế codeguard

## Cấu trúc

```
src/
  main.rs        CLI (clap)
  engine.rs      nạp config + luật, quét, tính vi phạm mới (so HEAD / baseline)
  rule.rs        luật YAML: biên dịch regex, lọc theo ngôn ngữ / file / stage / version, ví dụ bad/good
  finding.rs     vi phạm, vân tay, phép trừ multiset
  baseline.rs    baseline đếm số lần, chỉ co lại
  version.rs     so version (`>=6.1`, `<2.3`)
  config.rs      .codeguard.yml
  git.rs         file đã đổi / đã stage, nội dung ở HEAD / index
  hook.rs        hook Claude Code: PreToolUse / PostToolUse / Stop
  bash.rs        chặn lệnh shell nguy hiểm (phân tích token)
  mcp.rs         MCP server stdio
  promote.rs     lỗi review -> luật
  init.rs        cắm vào dự án: hỏi ngôn ngữ, tìm version, gộp hook / MCP
  report.rs      định dạng cho người / cho AI
  lang/
    mod.rs       bảng ngôn ngữ chung, trait Analyzer, danh sách module
    ruby/        mod.rs (ngôn ngữ, tìm version) + rules.yml
    javascript/  python/  go/  php/
rules/universal.yml   luật chung mọi ngôn ngữ
```

## Core và module ngôn ngữ

- **Core** chạy cho mọi dự án: hook, baseline, chặn lệnh shell, MCP, luật chung (`rules/universal.yml`: bí mật,
  conflict marker, code bị lược "... existing code ...", tắt lint, tắt test, tắt TLS).
- **Module ngôn ngữ** (`src/lang/<id>/`) gồm: bảng ngôn ngữ (đuôi file, comment, file test), bộ luật riêng,
  hàm tìm version, và (sau này) bộ phân tích AST cài trait `Analyzer`.
- Một binary chứa đủ module (cargo feature, mặc định bật hết) để cài một lần dùng cho mọi dự án.
  Dự án chọn module bằng `languages:`; luật của module không chọn sẽ không chạy.

### Thêm một ngôn ngữ

1. Tạo `src/lang/<id>/mod.rs` khai báo `pub static MODULE: Module` và `src/lang/<id>/rules.yml`.
2. Thêm feature `<id> = []` vào `Cargo.toml` (và vào `default`).
3. Thêm một dòng `v.push(&<id>::MODULE)` trong `lang::modules()`.
4. Mỗi luật phải có ví dụ bad (test `moi_bo_luat_co_san_hop_le_va_vi_du_dung` bắt buộc).

### Version

`init` đọc version từ file của dự án và ghi vào `versions:`. Luật có `requires:` chỉ chạy khi version khớp;
thiếu version thì luật không chạy và `codeguard rules` / `init` báo rõ cần điền gì. Luật theo version nằm sẵn
trong binary; không tải luật từ mạng (tránh chạy nội dung lạ, chạy được offline, kết quả lặp lại được).
Luật cho version mà binary chưa có: thêm vào `.codeguard/rules/` của dự án (`promote` hỗ trợ `requires`).

### Workspace (monorepo)

- Gốc repo luôn là một workspace (`languages` / `versions` ở cấp trên của `.codeguard.yml`).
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
- PreToolUse so phần AI định ghi với phần nó thay thế (`new_string` trừ `old_string`), nên sửa cạnh nợ cũ vẫn được.

## Cách xử lý các nhược điểm đã thấy ở repo tham khảo

| # | Nhược điểm | Cách xử lý ở đây | Trạng thái |
|---|---|---|---|
| 1 | Không hỗ trợ Ruby | Module `ruby` hạng nhất: luật Ruby/Rails, tìm version Ruby + Rails từ `.ruby-version` / `Gemfile.lock`, luật theo version (Ruby 2.1 cấm `&.`, `dig`; Rails ≥ 6.1 cấm `update_attributes`...). Bước tiếp: `Analyzer` dùng tree-sitter-ruby cho độ phức tạp, đặt tên. Code chết theo kiểu import không áp cho Rails (autoload) nên sẽ dựa vào quy ước Zeitwerk | Luật + version: xong. AST: bước sau |
| 2 | Repo non, không CI, không binary | CI chạy fmt, clippy `-D warnings`, test, build không module. Workflow release build binary macOS arm64/x86_64 + Linux kèm SHA256, cài không cần Rust. Version theo semver | Xong |
| 3 | Giới thiệu nói quá | README chỉ ghi điều kiểm chứng được. Mỗi luật có ví dụ bad/good chạy trong test. Số đo thật ghi kèm ngày và repo | Xong |
| 4 | Vòng lặp Stop hook | Có `stop_hook_active`: lần thứ hai chỉ báo cho người dùng (`systemMessage`), không chặn nữa. Có test | Xong |
| 5 | Regex dễ bắt nhầm / bỏ sót | Chỉ chặn vi phạm mới; `scope` code/comment theo ký hiệu comment từng ngôn ngữ; `files` source/test; `not_pattern`; mức warning; `codeguard-allow` bắt buộc lý do; `promote` bắt buộc ví dụ và chạy thử trên repo; đo trên repo thật trước khi bật luật mới. Luật cấu trúc sẽ chuyển sang AST | Xong (AST: bước sau) |
| 6 | Phạm vi quá rộng | Chỉ Claude Code + git (không 5 IDE). Không đọc config của 10 linter. Không tự tìm code chết / trùng lặp ở core. Ngôn ngữ là module độc lập, chỉ thêm khi có dự án cần | Xong |
| 7 | Rủi ro bảo mật | Không có `--deep`: không chạy lệnh nào lấy từ config (config chỉ chứa regex). File cấu hình guard / hook được bảo vệ khỏi AI (cả Write/Edit lẫn `sed -i`, `>`, `cp`, `rm` qua Bash). `cwd` của hook chỉ dùng để tìm gốc repo; hook chạy với quyền của chính người dùng | Xong |

## Đo trên repo thật

17/12/2026, `smocca_api_v4_1` (Ruby 3.3.3, Rails 7.1.3.4), `codeguard audit` toàn repo: khoảng 0,36 giây,
76 vi phạm. Soát tay các lỗi mức error: đều đúng (eval dữ liệu, `rescue Exception`, nội suy SQL, key nằm trong
`config/settings*.yml`); 39 chỗ `rubocop:disable` là nợ cũ, được baseline khoá.

## Giới hạn hiện tại

- Luật regex so từng dòng; không hiểu comment nhiều dòng (`/* */`, `=begin`) và chuỗi nhiều dòng.
- Chặn lệnh shell không phân tích `$(...)`, backtick, heredoc; `find -delete`, `rsync --delete` chưa chặn.
- AI vẫn có thể ghi file bằng một chương trình tự viết (vd `ruby -e 'File.write(...)'`); hook Stop / pre-commit
  vẫn bắt vi phạm trong nội dung, nhưng chưa bắt được việc sửa file được bảo vệ theo cách đó.
