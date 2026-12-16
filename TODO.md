# TODO

- [ ] 取消 macOS 支持（待办，用户 2026-12-15 提出，后续再做）
  - `.github/workflows/release.yml`：从 build 矩阵移除 `macos-amd64` / `macos-arm64`（macOS runner 排队久，v0.9.5 发布时 macos-arm64 被取消，Release 只出了 6 个资产）
  - `README.md`：删除支持平台表中的 macOS 两行、`xrayr-darwin-*` 资产说明及"Windows / macOS"相关表述
  - `docs/readme/README.{en,fr,it,de,es}.md`：同步删除 macOS 两行与资产说明
  - `install.sh` 头部注释里的 `xrayr-darwin-amd64 / xrayr-darwin-arm64` 同步删除
  - 顺带检查源码中 macOS 专用分支（`cfg(target_os = "macos")`、machine-id 读取等）是否保留
