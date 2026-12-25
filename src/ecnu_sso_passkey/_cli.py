"""命令行接口。"""

import argparse
import json
import logging
from contextlib import closing
from typing import Iterable, Optional

from ._locked import locked_keystore
from .client import SSOClient
from .config import SSOConfig
from .errors import ECNUPasskeyError
from .keystore import PasskeyKeystore
from .selenium_bind import (
    HttpBinder,
    SeleniumBinder,
    open_interactive_browser,
    open_logged_in_browser,
)

LOGGER = logging.getLogger(__name__)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ecnu-sso-passkey",
        description="华东师范大学 SSO 单 passkey 工具。",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    bind_parser = subparsers.add_parser(
        "bind", help="交互式首次绑定，或用现有密钥通过 HTTP 新增密钥。"
    )
    bind_parser.add_argument(
        "--from-keystore", help="使用已绑定的密钥登录并注册新密钥，不启动浏览器。"
    )
    bind_parser.add_argument("--keystore", required=True, help="keystore 文件路径。")
    bind_parser.add_argument("--device-name", help="自定义 SSO 设备名称。")
    bind_parser.add_argument(
        "--browser",
        default="chrome",
        choices=("chrome", "edge", "firefox"),
        help="Selenium 使用的浏览器。",
    )
    bind_parser.add_argument(
        "--timeout",
        default=600.0,
        type=float,
        help="Selenium 等待超时时间，单位秒。",
    )
    bind_parser.add_argument(
        "--base-url",
        default=None,
        help="覆盖默认 SSO 基础地址。",
    )

    login_parser = subparsers.add_parser("login", help="使用密钥或在学校官网交互登录。")
    login_parser.add_argument("--keystore", help="密钥登录使用的 keystore 文件路径。")
    login_parser.add_argument(
        "--mode",
        default="http",
        choices=("http", "selenium", "interactive"),
        help="interactive 在官网手动登录，无需密钥；http 和 selenium 使用密钥。",
    )
    login_parser.add_argument(
        "--browser",
        default="chrome",
        choices=("chrome", "edge", "firefox"),
        help="交互登录或登录验证使用的浏览器。",
    )
    login_parser.add_argument(
        "--timeout",
        default=None,
        type=float,
        help="超时秒数：交互登录默认 600，密钥登录默认 30。",
    )
    login_parser.add_argument(
        "--base-url",
        default=None,
        help="覆盖默认 SSO 基础地址。",
    )

    inspect_parser = subparsers.add_parser(
        "inspect",
        help="查看 keystore 摘要，不暴露私钥内容。",
    )
    inspect_parser.add_argument("--keystore", required=True, help="keystore 文件路径。")
    inspect_parser.add_argument(
        "--format",
        default="text",
        choices=("text", "json"),
        help="输出格式。",
    )

    return parser


def main(argv: Optional[Iterable[str]] = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        if args.command == "bind":
            return _command_bind(args)
        if args.command == "login":
            return _command_login(args)
        if args.command == "inspect":
            return _command_inspect(args)
    except OSError:
        LOGGER.error("无法访问密钥文件或保存签名计数器。")
        return 1
    except (ECNUPasskeyError, ValueError) as exc:
        LOGGER.error("%s", exc)
        return 1
    return 1


def _command_bind(args: argparse.Namespace) -> int:
    config = SSOConfig(
        base_url=args.base_url or SSOConfig().base_url, timeout=args.timeout
    )
    if args.from_keystore:
        with locked_keystore(args.from_keystore) as source:
            client = SSOClient(source, config=config)
            with closing(client.session):
                key = HttpBinder(client).bind(args.keystore, args.device_name)
        LOGGER.info("新密钥已注册：%s", key.device_name)
        return 0
    binder = SeleniumBinder(
        config=config,
        browser=args.browser,
        timeout=args.timeout,
    )
    keystore = binder.bind(keystore_path=args.keystore, device_name=args.device_name)
    _print_text_summary(keystore)
    return 0


def _command_login(args: argparse.Namespace) -> int:
    if args.mode == "interactive":
        if args.keystore or args.base_url:
            raise ValueError("交互登录仅使用学校官网，不接受 --keystore 或 --base-url")
        LOGGER.info("请在学校官网完成登录及二次验证。")
        driver = open_interactive_browser(args.browser, args.timeout or 600)
        try:
            input("学校账号已登录。按回车关闭浏览器并结束会话...")
        except EOFError:
            pass
        finally:
            driver.quit()
        return 0
    if not args.keystore:
        raise ValueError("密钥登录需要 --keystore；手动登录请使用 --mode interactive")
    if args.timeout is None:
        args.timeout = 30
    with locked_keystore(args.keystore) as keystore:
        config = SSOConfig(
            base_url=args.base_url or keystore.base_url,
            timeout=args.timeout,
        )
        client = SSOClient(keystore, config=config)
        client.login()
    LOGGER.info("SSO 登录成功")
    if args.mode == "selenium":
        driver = open_logged_in_browser(
            client.session, config, browser=args.browser, timeout=args.timeout
        )
        try:
            input("已打开带登录态的浏览器窗口。按回车关闭...")
        finally:
            driver.quit()
    return 0


def _command_inspect(args: argparse.Namespace) -> int:
    keystore = PasskeyKeystore.load(args.keystore)
    if args.format == "json":
        print(
            json.dumps(
                keystore.to_dict(redact_private_key=True), ensure_ascii=False, indent=2
            )
        )
    else:
        _print_text_summary(keystore)
    return 0


def _print_text_summary(keystore: PasskeyKeystore) -> None:
    redacted = keystore.to_dict(redact_private_key=True)
    for key in (
        "username",
        "device_name",
        "base_url",
        "credential_id",
        "rp_id",
        "user_id",
        "alg",
        "sign_count",
        "created_at",
        "private_key_pem",
    ):
        print("{0}: {1}".format(key, redacted[key]))
