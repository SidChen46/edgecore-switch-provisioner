<p align="center">
  <img src="docs/images/hero-banner.svg" alt="Edgecore Switch Provisioner Hero Banner" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/Netmiko-4.3%2B-06B6D4?style=for-the-badge" alt="Netmiko" />
  <img src="https://img.shields.io/badge/Target-Edgecore%20ECS4150-3B82F6?style=for-the-badge" alt="Edgecore" />
  <img src="https://img.shields.io/badge/Security-SSH%20%2B%20SNMPv3%20(SHA%2FAES128)-10B981?style=for-the-badge" alt="Security" />
  <img src="https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge" alt="License" />
</p>

# Edgecore Switch Provisioner — 交換器自動化開通與 SNMPv3 資安部署工具

> **專案定位**：專為企業／廠區大批量 Edgecore ECS4150 交換器上線與資安合規校正打造的 Python NetOps 自動化工具。單一指令即可自動判斷每台交換器狀態（Telnet 自動升級開通 SSH、或直接走 SSH 更新），完成**預設密碼統一輪換**、**時區／NTP 校時**、**Remote Syslog 稽核**、**舊版 SNMPv2c 清理**與 **SNMPv3 (SHA + AES-128) 加密納管**。

---

## 🔄 一、自動化部署流程總覽

<p align="center">
  <img src="docs/images/workflow-diagram.svg" alt="Switch Provisioning Pipeline" width="100%" />
</p>

### 詳細狀態機與容錯分支

```mermaid
flowchart TD
    Start["讀取 config.yaml / .env 與 devices.txt"] --> Loop["逐台處理交換器 IP"]
    Loop --> Probe["TCP Socket 快速探測<br/>Port 22 (SSH) & Port 23 (Telnet)"]

    Probe -- "Port 22 開啟" --> SSH["透過 SSH (cisco_ios) 連線<br/>主密碼 → 備援密碼自動切換"]
    Probe -- "Port 22 關閉 & Port 23 開啟" --> Telnet["透過 Telnet (cisco_ios_telnet) 連線<br/>主密碼 → 備援密碼自動切換"]
    Probe -- "兩者皆關閉" --> Fail["記錄連線失敗並繼續下一台"]

    Telnet --> KeyGen["產生並儲存 SSH Host Key<br/>(ip ssh crypto host-key generate / save)"]
    KeyGen --> EnableSSH["啟用 ip ssh server 並驗證 Port 22 就緒"]
    EnableSSH --> PwdCheck

    SSH --> PwdCheck{"是否以備援/預設<br/>密碼登入？"}
    PwdCheck -- "是" --> Rotate["自動將管理員密碼更新為標準目標密碼"]
    PwdCheck -- "否" --> Apply
    Rotate --> Apply["套用標準化資安組態<br/>(TZ / NTP / Syslog / SNMPv2c 清理 / SNMPv3)"]

    Apply --> Save["copy running-config startup-config<br/>自動處理互動確認提示"]
    Save --> Done["寫入 logs/log_<IP>.txt 並彙整成功/失敗報告"]
```

---

## 📌 二、解決的真實維運痛點與技術亮點

### 1. 解決新機／舊機混雜的批次開通難題
* **智慧協議分流**：新拆封交換器往往僅開啟 Telnet (23)，既有設備則已開啟 SSH (22)。工具透過輕量 TCP Socket 預先探測，**SSH 就緒者直接安全更新；僅開 Telnet 者自動產生 RSA/DSA Host Key、寫入 Flash、開啟 SSH Server 並二次驗證 Port 22 就緒**，全程無需人工介入。
* **雙順位密碼自動輪換**：優先嘗試企業標準密碼登入；若遇到尚未改過密碼的預設／舊機，會自動切換第 2 順位備援密碼登入，並立即透過 `username <user> password 0 <target>` 將設備密碼統一升級。

### 2. 實戰排雷：Edgecore ecCLOUD `mgmtd` 相容性修正
* 在 Edgecore ECS4150 搭配 ecCLOUD 雲端納管環境中，若使用預定義時區語法可能觸發 `mgmtd` Lua 代理程式解析 `nil` 導致異常崩潰斷線。
* 本工具實證採用 `no clock timezone-predefined` 搭配數值偏移格式（`clock timezone GMT+08:00 hours 8 minute 0`），徹底避免遠端批次設定時發生斷線風險。

### 3. 企業級資安合規與零明文設計
* **SNMP 全面加固**：自動關閉雜訊認證 Trap、啟用 `link-up-down` 告警、清除危險預設 Community（`public`、`private` 等），並建立 **SNMPv3 `authPriv`（SHA 驗證 + AES-128 加密）** 供 LibreNMS 等網管系統安全輪詢。
* **組態與機密完全分離**：所有登入帳密、SNMPv3 金鑰、NTP / Syslog 伺服器 IP 與目標設備清單皆抽離至 `config.yaml`、`devices.txt` 或 `.env` 環境變數（全面加入 `.gitignore`），確保程式碼可安全進行 Git 版控與團隊協作。
* **完整稽核軌跡**：每台交換器的完整 CLI 互動輸出皆自動保存至 `logs/log_<IP>.txt`，方便事後稽核與排障。

---

## 📁 三、專案結構

```text
edgecore-switch-provisioner/
├── switch_provisioner.py     # 主程式（支援 CLI 參數、YAML 設定、環境變數與 --dry-run）
├── config.example.yaml       # 標準設定範本（請複製為 config.yaml 使用）
├── devices.example.txt       # 目標交換器 IP 清單範本（請複製為 devices.txt 使用）
├── requirements.txt          # Python 相依套件（netmiko, PyYAML, python-dotenv）
├── CHANGELOG.md              # 版本變更紀錄
├── LICENSE                   # MIT License
└── docs/
    └── images/               # README 視覺橫幅與部署流程圖
```

---

## 💻 四、快速開始（Quick Start）

### 1. 安裝相依套件
```bash
pip install -r requirements.txt
```

### 2. 建立本機設定檔與設備清單
```powershell
Copy-Item config.example.yaml config.yaml
Copy-Item devices.example.txt devices.txt
```
編輯 `config.yaml`（填入帳密、NTP、Syslog 與 SNMPv3 參數）與 `devices.txt`（每行一台交換器 IP）。

> 🔐 **進階資安建議**：亦可在專案根目錄建立 `.env`（已被 `.gitignore` 忽略），透過環境變數注入密碼，讓 `config.yaml` 完全不留密碼：
> ```env
> SWITCH_USERNAME=admin
> SWITCH_TARGET_PASSWORD=YourStrongPassword
> SWITCH_FALLBACK_PASSWORD=YourFallbackPassword
> SNMPV3_AUTH_PASSWORD=YourSnmpAuthKey
> SNMPV3_PRIV_PASSWORD=YourSnmpPrivKey
> ```

### 3. 先行試跑探測（Dry-Run，不修改任何設定）
```bash
python switch_provisioner.py --dry-run
```

### 4. 正式批次部署
```bash
python switch_provisioner.py
```

### 5. 常用 CLI 參數
| 參數 | 說明 | 預設值 |
| :--- | :--- | :--- |
| `-c`, `--config` | 指定自訂 YAML 設定檔路徑 | `config.yaml` |
| `-d`, `--devices` | 指定目標交換器 IP 清單 | `devices.txt` |
| `--dry-run` | 僅探測 Port 22/23 與預覽指令數量，不寫入設備 | `False` |
| `-u`, `--username` | 臨時覆寫登入帳號 | 依設定檔 |
| `-p`, `--password` | 臨時覆寫目標密碼（不啟用備援密碼） | 依設定檔 |

---

## 🖥️ 五、執行結果輸出範例

```text
=== Edgecore ECS4150 自動化部署與組態校正工具 ===
設定檔: config.yaml | 目標設備數量: 3 台
登入帳號: admin | 密碼嘗試順位共 2 組

========================= [192.0.2.101] =========================
[192.0.2.101] 埠號偵測狀態: Telnet(23)=開啟, SSH(22)=關閉
[192.0.2.101] SSH 未開啟，正在透過 Telnet (Port 23) 建立連線開通 SSH...
[192.0.2.101] 第 1 順位密碼驗證失敗，改嘗試第 2 順位密碼...
[192.0.2.101] 登入成功 (使用第 2 順位密碼)
[192.0.2.101] 產生 Host Key 並存入 Flash...
[192.0.2.101] 啟用 SSH 伺服器...
[192.0.2.101] 驗證通過：SSH (Port 22) 已就緒！
[192.0.2.101] 偵測到目前使用預設/備援密碼登入，正在將 admin 密碼更新為目標密碼...
[192.0.2.101] admin 密碼已更新為目標密碼！
[192.0.2.101] 套用標準化組態...
[192.0.2.101] 儲存設定至開機檔 (copy running-config startup-config)...
[192.0.2.101] 存檔成功！

==================================================
【執行結果摘要】
成功 (3 台): 192.0.2.101, 192.0.2.102, 192.0.2.201
==================================================
```

---

## 📝 六、未來規劃（Roadmap）

- [ ] 導入 `concurrent.futures.ThreadPoolExecutor` 支援多台交換器併發部署
- [ ] 部署完成後自動輸出 CSV / JSON 合規稽核報告
- [ ] 新增選用設定：於 SSH 驗證成功後自動關閉明文 Telnet (`no ip telnet server`)
- [ ] 擴充多廠牌裝置範本（Cisco / Aruba / H3C）
