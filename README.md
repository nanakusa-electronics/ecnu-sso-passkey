# ecnu-sso-passkey

华东师范大学统一身份认证的 Python 软件 Passkey 客户端，移植自
[shanghaitech-ids-passkey](https://github.com/vvbbnn00/shanghaitech-ids-passkey)。
保留原项目许可证与版权声明；不是学校官方客户端。

登录站点：https://sso.ecnu.edu.cn

密钥管理：https://sso.ecnu.edu.cn/account

## 安装与使用

需要 Python 3.9+。首次绑定需要 Chrome、Edge 或 Firefox。

~~~sh
python -m pip install -e '.[selenium,dev]'
ecnu-sso-passkey bind --keystore ecnu.keystore --device-name ECNU-SCRIPT
ecnu-sso-passkey login --keystore ecnu.keystore
ecnu-sso-passkey inspect --keystore ecnu.keystore
~~~

也可使用模块入口：

~~~sh
python -m ecnu_sso_passkey login --keystore ecnu.keystore
~~~

### 交互式账号密码登录

安装 Selenium 依赖后运行 `ecnu-sso-passkey login --mode interactive --browser edge`。在学校官网输入账号、密码并完成二次验证，默认等待 600 秒。登录后可在同一窗口访问校内服务，回到终端按回车关闭。该命令不注册密钥，也不保存密码或导出 Cookie。

### 无头登录和新增密钥

已有可用密钥时，只需安装核心包 `python -m pip install -e .`。`login` 默认直接使用 HTTP，不启动浏览器。为同一账号新增独立密钥时，指定 `--from-keystore`：

~~~sh
ecnu-sso-passkey bind --from-keystore primary.keystore --keystore eams.keystore --device-name ECNU-EAMS-02
ecnu-sso-passkey login --keystore eams.keystore
~~~

命令先用原密钥登录并核对账号，再向学校申请新凭据，不复制原私钥。原密钥必须有效且未在其他设备使用副本。认证失败或学校要求额外验证时停止，不自动重试。首次绑定或没有可用密钥时，仍需安装 Selenium 并使用不带 `--from-keystore` 的 `bind`。

CLI 使用同目录 `.lock` 文件保护签名计数器，进程退出时自动释放系统锁。不要在运行期间删除锁文件。锁不跨设备。SDK 调用方式：

~~~python
from ecnu_sso_passkey import HttpBinder, SSOClient, locked_keystore

with locked_keystore("primary.keystore") as key:
    client = SSOClient(key)
    with client.session:
        HttpBinder(client).bind("eams.keystore", device_name="ECNU-EAMS-02")
~~~

### 首次绑定

绑定命令打开独立浏览器，请在该窗口手动完成学校认证及可能的二次验证。
其他浏览器或 Codex 内置浏览器的登录态不会自动传入此窗口。
回到密钥管理页后，程序注册一个新软件凭据并保存私钥。
已有系统 Passkey／安全密钥的私钥不能通过此工具导出。

keystore 含私钥，默认格式是压缩 JSON，**没有加密**。请妥善保存。
绑定拒绝覆盖已有文件；私钥在提交注册前写入，所以失败后留下的文件不代表注册成功。
保留该文件，检查学校密钥列表，并尝试登录确认，不要盲目重新绑定。
更新采用原子替换；同一 keystore 仅供单个进程使用，避免签名计数器竞争。

## 支持范围与限制

- ECNU WebAuthn 注册、认证和 CAS 登录令牌提交。
- 登录挑战采用站点的 RSA/PKCS1v15 + AES-128-ECB 封装。
- 注册／认证完成地址读取 actions.finish，且必须与 SSO 同源。
- 登录状态根据账户页中的账号匹配判断，不仅检查 HTTP 200。
- 登录后可使用 requests.Session 访问应用正常的 CAS 入口。
- 包名、命令名和文件格式已切换到 ECNU，不兼容原站点 keystore。

软件认证器不提供硬件证明、交互式用户验证或可发现凭据。
服务器要求 userVerification=required、residentKey=required 或企业证明时，程序明确停止。
注册使用 none attestation；学校是否接受软件密钥，需实际绑定确认。
前端请求 direct attestation 本身不能证明接受或拒绝。

自动化测试覆盖协议、密码学签名、注册保存顺序、CLI 和序列化。
尚未完成真实 ECNU 软件密钥注册与登录验证。
若站点启用额外浏览器风控，本工具停止，不会模拟通过风控。

## Python API

~~~python
from ecnu_sso_passkey import SSOClient, PasskeyKeystore

keystore = PasskeyKeystore.load("ecnu.keystore")
client = SSOClient(keystore)
try:
    client.login()
    # 使用 client.session，或应用实际的 CAS 登录入口：
    # response = client.get_service("https://sso.ecnu.edu.cn/login?service=...")
finally:
    # 网络失败时也保存已使用的签名计数器。
    keystore.dump("ecnu.keystore")
~~~

首次注册：

~~~python
from ecnu_sso_passkey import SeleniumBinder

keystore = SeleniumBinder(browser="edge").bind(
    keystore_path="ecnu.keystore",
    device_name="ECNU-SCRIPT",
)
~~~

SSOClient 提供 login、logout、is_logged_in、ensure_logged_in、get_service。
SSOConfig 可设置请求超时，默认开启 TLS 校验。
凭据不能通过修改 base_url 转移到其他站点。

get_service 返回应用响应，不保证业务系统已经完成自身的授权、选身份或二次验证。
登录后的浏览器模式：

~~~sh
ecnu-sso-passkey login --keystore ecnu.keystore --mode selenium --browser edge
~~~

自定义序列化和外部加密示例位于 examples 目录。

## 开发

~~~sh
python -m pytest tests/test_client.py tests/test_protocol.py tests/test_selenium_bind.py
python -m pytest tests/test_keystore.py tests/test_cli.py tests/test_imports.py
python -m ruff check src tests examples
python -m build
~~~

注册与登录分别参照 ECNU 页面使用的脚本：

- https://sso.ecnu.edu.cn/js/webauthn/webauthn.js
- https://sso.ecnu.edu.cn/public/webauthJs/webauthn.js?v=2.0.1
