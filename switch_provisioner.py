"""
Edgecore Switch Automated Provisioner (SSH + SNMPv3 + Baseline Hardening)

自動化批量開通與標準化設定 Edgecore ECS4150 系列交換器：
- 自動偵測 SSH (22) / Telnet (23) 埠號狀態
- 支援由 Telnet 自動產生 Host Key、啟用 SSH 並驗證連線就緒
- 支援主密碼 / 備援密碼自動切換登入，並自動將預設密碼升級為標準目標密碼
- 自動套用時區、NTP、Remote Syslog、SNMPv2c 清理與 SNMPv3 (SHA + AES-128) 安全組態
- 所有機密參數皆抽離至外部 config.yaml / 環境變數，確保資安合規
"""

import os
import sys
import time
import socket
import argparse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml
from netmiko import ConnectHandler
from netmiko.exceptions import (
    NetmikoAuthenticationException,
    NetmikoTimeoutException,
)

try:
    from dotenv import load_dotenv
except ImportError:  # python-dotenv 為選用相依套件
    load_dotenv = None


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = BASE_DIR / "config.yaml"
DEFAULT_DEVICES_PATH = BASE_DIR / "devices.txt"


def load_config(config_path: Path) -> Dict[str, Any]:
    """載入外部 YAML 設定檔，並支援環境變數覆寫敏感密碼。"""
    if load_dotenv is not None:
        env_file = BASE_DIR / ".env"
        if env_file.exists():
            load_dotenv(env_file)

    if not config_path.exists():
        raise FileNotFoundError(
            f"找不到設定檔：{config_path}\n"
            f"請先複製 config.example.yaml 為 config.yaml，並填入您的環境參數。"
        )

    with config_path.open("r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}

    auth = cfg.setdefault("auth", {})
    auth["username"] = os.getenv("SWITCH_USERNAME", auth.get("username", "admin"))
    auth["target_password"] = os.getenv(
        "SWITCH_TARGET_PASSWORD", auth.get("target_password", "")
    )
    auth["fallback_password"] = os.getenv(
        "SWITCH_FALLBACK_PASSWORD", auth.get("fallback_password", "")
    )

    snmp_v3 = cfg.setdefault("snmp", {}).setdefault("v3", {})
    snmp_v3["auth_password"] = os.getenv(
        "SNMPV3_AUTH_PASSWORD", snmp_v3.get("auth_password", "")
    )
    snmp_v3["priv_password"] = os.getenv(
        "SNMPV3_PRIV_PASSWORD", snmp_v3.get("priv_password", "")
    )

    if not auth["target_password"]:
        raise ValueError(
            "未設定 target_password！請於 config.yaml 或環境變數 SWITCH_TARGET_PASSWORD 中設定。"
        )

    return cfg


def build_config_commands(cfg: Dict[str, Any]) -> List[str]:
    """依據設定檔動態組裝 Edgecore ECS4150 實證相容組態指令清單。"""
    commands: List[str] = []

    # Step 1. 時區與 NTP 校時（使用數值格式避免 ecCLOUD mgmtd Lua 代理程式解析 nil 崩潰斷線）
    tz = cfg.get("timezone", {})
    tz_name = tz.get("name", "GMT+08:00")
    tz_hours = tz.get("hours", 8)
    tz_minutes = tz.get("minutes", 0)
    commands.extend(
        [
            "no clock timezone-predefined",
            f"clock timezone {tz_name} hours {tz_hours} minute {tz_minutes}",
        ]
    )

    ntp_servers = cfg.get("ntp", {}).get("servers", [])
    if ntp_servers:
        commands.append("ntp client")
        for server in ntp_servers:
            commands.append(f"ntp server {server}")

    # Step 2. Remote Syslog 與日誌等級
    syslog = cfg.get("syslog", {})
    syslog_host = syslog.get("host")
    if syslog_host:
        syslog_port = syslog.get("port")
        if syslog_port:
            commands.append(f"logging host {syslog_host} port {syslog_port}")
        else:
            commands.append(f"logging host {syslog_host}")
        trap_level = syslog.get("trap_level", 6)
        commands.append(f"logging trap level {trap_level}")
        commands.append("logging trap")

    # Step 3. SNMP 全域設定
    snmp = cfg.get("snmp", {})
    if snmp.get("enabled", True):
        commands.append("snmp-server")
        if snmp.get("disable_auth_traps", True):
            commands.append("no snmp-server enable traps authentication")
        if snmp.get("enable_link_traps", True):
            commands.append("snmp-server enable traps link-up-down")

        # Step 4. SNMPv2c 社群字串清理與建立
        for old_comm in snmp.get("remove_communities", []):
            commands.append(f"no snmp-server community {old_comm}")
        for new_comm in snmp.get("add_communities", []):
            commands.append(f"snmp-server community {new_comm}")

        # Step 5. SNMPv3 View / Group / User (SHA + AES-128)
        v3 = snmp.get("v3", {})
        if v3.get("enabled", True):
            view = v3.get("view", "NMS_View")
            group = v3.get("group", "NMS_Group")
            user = v3.get("user", "NMS_User")
            auth_proto = v3.get("auth_protocol", "sha")
            priv_proto = v3.get("priv_protocol", "aes128")
            auth_pwd = v3.get("auth_password", "")
            priv_pwd = v3.get("priv_password", "")
            if not auth_pwd or not priv_pwd:
                raise ValueError(
                    "已啟用 SNMPv3，但未設定 snmp.v3.auth_password 或 priv_password！"
                )
            commands.extend(
                [
                    f"snmp-server view {view} 1 included",
                    f"snmp-server group {group} v3 priv read {view}",
                    (
                        f"snmp-server user {user} {group} v3 "
                        f"auth {auth_proto} {auth_pwd} priv {priv_proto} {priv_pwd}"
                    ),
                ]
            )

    # 額外自訂指令（選用）
    extra_commands = cfg.get("extra_commands", [])
    if extra_commands:
        commands.extend(extra_commands)

    return commands


def is_port_open(ip: str, port: int, timeout: float = 2.0) -> bool:
    """檢查指定 IP 的 TCP Port 是否開放。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.connect((ip, port))
            return True
        except OSError:
            return False


def load_device_ips(file_path: Path) -> List[str]:
    """讀取 IP 清單，過濾空行與 # 註解。"""
    if not file_path.exists():
        print(
            f"[錯誤] 找不到設備清單 {file_path}。\n"
            f"請先複製 devices.example.txt 為 devices.txt 並填入目標交換器 IP。"
        )
        return []
    with file_path.open("r", encoding="utf-8") as f:
        return [
            line.strip()
            for line in f
            if line.strip() and not line.strip().startswith("#")
        ]


def save_switch_config(conn: Any, ip: str) -> None:
    """處理 Edgecore 存檔確認提示字元。"""
    print(f"[{ip}] 儲存設定至開機檔 (copy running-config startup-config)...")
    save_out = conn.send_command_timing("copy running-config startup-config")
    if "cfg]:" in save_out or "confirm" in save_out.lower():
        save_out += conn.send_command_timing("\n", delay_factor=3)
    if "Success" in save_out or "completed" in save_out:
        print(f"[{ip}] 存檔成功！")
    else:
        print(f"[{ip}] 存檔輸出: {save_out.strip()}")


def apply_commands(conn: Any, ip: str, commands: List[str]) -> None:
    """逐行發送組態指令並過濾無害的清除提示。"""
    conn.send_command_timing("configure")
    for cmd in commands:
        out = conn.send_command_timing(cmd)
        if ("% Invalid" in out or "% Unrecognized" in out) and not cmd.startswith("no "):
            print(f"  [警告] {cmd}: {out.strip()}")
    conn.send_command_timing("end")


def connect_with_fallback(
    ip: str,
    device_type: str,
    port: int,
    username: str,
    password_list: List[str],
    log_dir: Path,
    timeout: int = 25,
    extra_params: Optional[Dict[str, Any]] = None,
) -> Tuple[Any, str]:
    """依序嘗試密碼清單進行連線，驗證失敗時自動切換下一組密碼。"""
    log_dir.mkdir(parents=True, exist_ok=True)
    last_auth_error: Optional[Exception] = None

    for idx, pwd in enumerate(password_list, start=1):
        device_params: Dict[str, Any] = {
            "device_type": device_type,
            "host": ip,
            "port": port,
            "username": username,
            "password": pwd,
            "secret": pwd,
            "timeout": timeout,
            "session_log": str(log_dir / f"log_{ip}.txt"),
        }
        if extra_params:
            device_params.update(extra_params)
        try:
            conn = ConnectHandler(**device_params)
            print(f"[{ip}] 登入成功 (使用第 {idx} 順位密碼)")
            return conn, pwd
        except NetmikoAuthenticationException as e:
            last_auth_error = e
            if idx < len(password_list):
                print(
                    f"[{ip}] 第 {idx} 順位密碼驗證失敗，改嘗試第 {idx + 1} 順位密碼..."
                )

    assert last_auth_error is not None
    raise last_auth_error


def ensure_target_password(
    conn: Any, ip: str, username: str, used_password: str, target_password: str
) -> None:
    """若目前是以備援/預設密碼登入，將交換器帳號密碼修改為目標密碼。"""
    if used_password == target_password:
        return
    print(
        f"[{ip}] 偵測到目前使用預設/備援密碼登入，正在將 {username} 密碼更新為目標密碼..."
    )
    conn.send_command_timing("configure")
    out = conn.send_command_timing(f"username {username} password 0 {target_password}")
    if "% Invalid" in out or "% Unrecognized" in out:
        print(f"  [警告] 修改密碼異常: {out.strip()}")
    else:
        print(f"[{ip}] {username} 密碼已更新為目標密碼！")
    conn.send_command_timing("end")


def deploy_switch(
    ip: str,
    username: str,
    password_list: List[str],
    target_password: str,
    commands: List[str],
    log_dir: Path,
    timeout: int = 25,
    dry_run: bool = False,
) -> None:
    """對單台 Switch 進行初次開通或組態部署更新。"""
    print(f"\n{'=' * 25} [{ip}] {'=' * 25}")
    telnet_open = is_port_open(ip, 23, timeout=2.0)
    ssh_open = is_port_open(ip, 22, timeout=2.0)

    print(
        f"[{ip}] 埠號偵測狀態: "
        f"Telnet(23)={'開啟' if telnet_open else '關閉'}, "
        f"SSH(22)={'開啟' if ssh_open else '關閉'}"
    )

    if dry_run:
        mode = "SSH 更新" if ssh_open else ("Telnet 開通 SSH + 更新" if telnet_open else "無法連通")
        print(f"[{ip}] [Dry-Run] 預判執行路徑：{mode}（將套用 {len(commands)} 條指令）")
        return

    # 情況 A：SSH 已開放 -> 優先透過 SSH (Port 22) 進行組態更新
    if ssh_open:
        print(f"[{ip}] 透過 SSH (Port 22) 進行組態更新...")
        conn, used_pwd = connect_with_fallback(
            ip, "cisco_ios", 22, username, password_list, log_dir, timeout=timeout
        )
        with conn:
            conn.send_command_timing("terminal length 0")
            ensure_target_password(conn, ip, username, used_pwd, target_password)
            apply_commands(conn, ip, commands)
            save_switch_config(conn, ip)

    # 情況 B：SSH 未開放但 Telnet 開放 -> 透過 Telnet (Port 23) 開通 SSH 後套用組態
    elif telnet_open:
        print(f"[{ip}] SSH 未開啟，正在透過 Telnet (Port 23) 建立連線開通 SSH...")
        conn, used_pwd = connect_with_fallback(
            ip,
            "cisco_ios_telnet",
            23,
            username,
            password_list,
            log_dir,
            timeout=timeout,
            extra_params={"fast_cli": False},
        )
        with conn:
            conn.send_command_timing("terminal length 0")

            # 1. 產生 Host Key
            print(f"[{ip}] 產生 Host Key 並存入 Flash...")
            conn.send_command_timing("ip ssh crypto host-key generate", delay_factor=3)
            conn.send_command_timing("ip ssh save host-key", delay_factor=2)

            # 2. 啟用 SSH 服務
            print(f"[{ip}] 啟用 SSH 伺服器...")
            conn.send_command_timing("configure")
            conn.send_command_timing("ip ssh server")
            conn.send_command_timing("end")

            # 3. 驗證 SSH 是否開通
            time.sleep(2)
            if not is_port_open(ip, 22, timeout=3.0):
                raise RuntimeError("SSH 服務啟動後 Port 22 仍未開啟，中止後續操作！")
            print(f"[{ip}] 驗證通過：SSH (Port 22) 已就緒！")

            # 4. 若以預設密碼登入則改為目標密碼，並套用標準組態
            ensure_target_password(conn, ip, username, used_pwd, target_password)
            print(f"[{ip}] 套用標準化組態...")
            apply_commands(conn, ip, commands)

            # 5. 存檔
            save_switch_config(conn, ip)

    else:
        raise ConnectionError(
            "Port 23 (Telnet) 與 Port 22 (SSH) 皆無法連通，請確認實體線路或 IP 設定！"
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Edgecore ECS4150 交換器自動化開通與組態標準化工具 (SSH / SNMPv3)"
    )
    parser.add_argument(
        "-c",
        "--config",
        type=Path,
        default=DEFAULT_CONFIG_PATH,
        help="YAML 設定檔路徑 (預設: config.yaml)",
    )
    parser.add_argument(
        "-d",
        "--devices",
        type=Path,
        default=DEFAULT_DEVICES_PATH,
        help="設備 IP 清單路徑 (預設: devices.txt)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="僅進行埠號探測與組態預覽，不實際修改交換器設定",
    )
    parser.add_argument(
        "-u", "--username", help="覆寫登入帳號 (選用)"
    )
    parser.add_argument(
        "-p", "--password", help="覆寫目標密碼 (選用，覆寫時將不啟用備援密碼)"
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    try:
        cfg = load_config(args.config)
        commands = build_config_commands(cfg)
    except Exception as e:
        print(f"[設定錯誤] {e}")
        sys.exit(1)

    ips = load_device_ips(args.devices)
    if not ips:
        sys.exit(1)

    auth = cfg["auth"]
    username = args.username or auth["username"]
    if args.password:
        target_password = args.password
        password_list = [target_password]
    else:
        target_password = auth["target_password"]
        fallback_password = auth.get("fallback_password", "")
        if fallback_password and fallback_password != target_password:
            password_list = [target_password, fallback_password]
        else:
            password_list = [target_password]

    conn_cfg = cfg.get("connection", {})
    timeout = int(conn_cfg.get("timeout", 25))
    log_dir = BASE_DIR / conn_cfg.get("log_dir", "logs")

    print("=== Edgecore ECS4150 自動化部署與組態校正工具 ===")
    print(f"設定檔: {args.config.name} | 目標設備數量: {len(ips)} 台")
    print(f"登入帳號: {username} | 密碼嘗試順位共 {len(password_list)} 組")
    if args.dry_run:
        print("模式: [DRY-RUN] 僅探測埠號，不會寫入任何設定")

    success_list: List[str] = []
    failed_list: List[Tuple[str, str]] = []

    for ip in ips:
        try:
            deploy_switch(
                ip=ip,
                username=username,
                password_list=password_list,
                target_password=target_password,
                commands=commands,
                log_dir=log_dir,
                timeout=timeout,
                dry_run=args.dry_run,
            )
            success_list.append(ip)
        except NetmikoAuthenticationException:
            print(f"[{ip}] 錯誤: 帳號密碼驗證失敗！")
            failed_list.append((ip, "Auth Failed"))
        except NetmikoTimeoutException:
            print(f"[{ip}] 錯誤: 連線逾時！")
            failed_list.append((ip, "Timeout"))
        except Exception as e:
            print(f"[{ip}] 錯誤: {e}")
            failed_list.append((ip, str(e)))

    print("\n" + "=" * 50)
    print("【執行結果摘要】")
    print(f"成功 ({len(success_list)} 台): {', '.join(success_list) if success_list else '無'}")
    if failed_list:
        print(f"失敗 ({len(failed_list)} 台):")
        for fail_ip, reason in failed_list:
            print(f"  - {fail_ip}: {reason}")
    print("=" * 50)


if __name__ == "__main__":
    main()
