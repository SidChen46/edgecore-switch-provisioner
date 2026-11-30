# Changelog

本專案遵循 [Keep a Changelog](https://keepachangelog.com/zh-TW/1.1.0/) 規範紀錄版本變更。

## [1.1.0] - 2026-11-30
### Added
- 外部化組態管理：新增 `config.yaml` 與 `.env` 環境變數載入機制，完全移除程式碼中的明文密碼與內網 IP。
- 新增 `--dry-run` 模式，可在不異動設備設定的前提下先進行批次埠號探測。
- 新增標準化 CLI 參數（`--config`、`--devices`、`--username`、`--password`）與集中化 `logs/` 日誌目錄。
- 新增完整 `README.md` 技術文件與架構流程圖。

## [1.0.0] - 2026-11-17
### Added
- 初版完成 Edgecore ECS4150 批次開通腳本。
- 實作 SSH (22) / Telnet (23) 自動偵測與 Telnet 自動產生 Host Key 開通 SSH 流程。
- 實作主密碼／備援密碼雙順位登入與自動升級目標密碼功能。
- 修正 Edgecore ecCLOUD `mgmtd` Lua 代理程式時區解析相容性問題，並整合 NTP、Syslog、SNMPv2c 清理與 SNMPv3 (SHA + AES-128) 組態。
