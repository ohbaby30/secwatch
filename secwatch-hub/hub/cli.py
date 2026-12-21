"""Local administrative CLI for SecWatch Hub (emergency TOTP recovery)."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from hub.auth import generate_recovery_code, hash_recovery_code
from hub.config import load_config
from hub.db import Database


def issue_emergency_recovery_code(db: Database, username: str) -> str:
    """Issue one single-use 128-bit emergency recovery code and revoke existing sessions."""
    user = db.get_user_by_username(username.strip())
    if not user:
        raise ValueError(f"用户不存在: {username}")
    if not user.get("totp_enabled"):
        raise ValueError(f"用户 {username} 未启用两步验证，无需签发恢复码")
    code = generate_recovery_code()
    code_hash = hash_recovery_code(code)
    if not db.issue_emergency_recovery_code(int(user["id"]), code_hash):
        raise RuntimeError("签发紧急恢复码失败，请确认账号状态后重试")
    return code


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m hub.cli", description="SecWatch Hub 本地运维命令行工具")
    sub = parser.add_subparsers(dest="command")

    p_issue = sub.add_parser(
        "issue-recovery-code",
        help="为已启用 2FA 的管理员签发 1 次性紧急恢复码，并强制吊销该账号全部现有会话（不关闭 2FA）",
    )
    p_issue.add_argument("--username", required=True, help="管理员用户名")
    p_issue.add_argument("--db-path", default="", help="SQLite 数据库路径（默认读取 SECWATCH_DB_PATH）")

    p_unlock = sub.add_parser(
        "unlock",
        help="重置账号或全局登录失败计数水位（不删除审计日志、不要求 2FA）",
    )
    p_unlock.add_argument("--username", default="", help="管理员用户名")
    p_unlock.add_argument("--global", dest="unlock_global", action="store_true", help="重置全局登录失败计数水位（不影响单 IP 限流）")
    p_unlock.add_argument("--db-path", default="", help="SQLite 数据库路径（默认读取 SECWATCH_DB_PATH）")

    args = parser.parse_args(argv)
    if args.command not in ("issue-recovery-code", "unlock"):
        parser.print_help()
        return 2
    if args.command == "unlock" and not args.username.strip() and not args.unlock_global:
        print("错误: 请至少指定 --username 或 --global", file=sys.stderr)
        return 2

    cfg = load_config()
    db_path = args.db_path.strip() or cfg.db_path
    db = Database(db_path)
    try:
        if args.command == "unlock":
            if args.username.strip():
                cleared = db.unlock_username(
                    args.username,
                    window_seconds=cfg.login_username_window_seconds + cfg.login_username_lock_seconds,
                )
                print(f"已解锁账号 {args.username.strip()}（清除活跃失败计数: {cleared} 条；未删除审计日志，IP 与全局限流保持不变）。")
            if args.unlock_global:
                g_cleared = db.unlock_global(window_seconds=cfg.login_global_window_seconds)
                print(f"已重置全局登录限流（清除活跃失败计数: {g_cleared} 条；未删除审计日志，单 IP 限流保持不变）。")
            return 0
        code = issue_emergency_recovery_code(db, args.username)
    except (ValueError, RuntimeError) as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()

    print("已为管理员签发一次性紧急恢复码，该账号现有会话已全部吊销（两步验证保持开启）：")
    print(code)
    print("请使用该恢复码登录看板，并在受限恢复会话中重新绑定新的两步验证器。此恢复码仅显示一次。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
