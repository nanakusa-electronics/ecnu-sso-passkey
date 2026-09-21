"""最小示例：加载 keystore 并执行一次 ECNU SSO 登录。"""

import argparse

from ecnu_sso_passkey import PasskeyKeystore, SSOClient


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--keystore", required=True, help="passkey keystore 文件路径。")
    args = parser.parse_args()

    keystore = PasskeyKeystore.load(args.keystore)
    client = SSOClient(keystore)
    try:
        client.login()
    finally:
        keystore.dump(args.keystore)
    print("SSO 登录成功：{0}".format(keystore.username))


if __name__ == "__main__":
    main()
