# 率土斥候 · stzb-scout

独立的手机战情助手。手机游戏通过既有代理客户端接入自有云服务器；服务器原样转发游戏 TCP 数据，读取点地与地图证据，在手机网页展示队伍和同名历史候选，通过 Bark／ntfy 发送系统通知。日常使用不依赖个人电脑。

**没有 OCR、自动点地、游戏操作、封包注入、浮窗或自研 VPN。** 网页本身不能抓取手机游戏流量，必须配置代理分流。不要同时运行互相争用系统 VPN 的工具。

## 功能与证据边界

- 点击目标地块（协议 21），展示该连接实际观察到、目标为此地块的行军／驻守队伍。仅解释已确认的状态 1／6；未知状态不猜测。
- 展示大营／中军／前锋三个位置的实测基础兵种，保留未知。用完整同名历史战报的实际兵种逐位过滤，再去重，最多展示三组武将候选，并告知总候选数。
- **历史候选是推测，不是当前队伍的真实武将。** 不用武将默认兵种填补实测空位。
- 账号与已知游戏服务器隔离。尚未识别登录服务器时，不保存战报、不跨服匹配。没有可靠赛季标识，不能宣称赛季隔离。
- 历史来自本项目接入后、登录状态下实际收到的协议 92。没有旧助手数据导入，也不会读取旧助手许可证或数据库。
- Bark／ntfy 在云端真实发起推送请求；网页“测试通知”不会用浏览器弹窗冒充送达。服务接受请求不等于手机已弹横幅，权限、勿扰与游戏模式仍由手机控制。
- PWA 仅缓存公开页面壳，不缓存 API、凭据或战情。离线时不提供伪实时战情。
- 地图展示是当前连接近两小时内的观测，不是完整实时地图。视野替换／分批快照范围尚未独立验证；驻守证据可能保留至明确更新、移除、断线或过期，不能据此断言目标地块当前仍有该队伍。

## 本地运行

需要 Python 3.11+，运行时只用标准库，不必安装包。

```sh
python -m scout --data-dir data serve
```

打开 `http://127.0.0.1:8788/`。初始没有账号、地图证据或可用手机线路，页面会如实显示未配置。另一个终端创建账号：

```sh
python -m scout --data-dir data --public-url http://127.0.0.1:8788/ create-account --name "我的战情" --output /安全目录/我的邀请.json
python -m scout --data-dir data list-accounts
```

Windows 的一次性验收产物建议放 `F:/temp/`。邀请文件内的 `setup_url` 含一次性凭据，私下交付。邀请 72 小时失效、只能兑换一次；浏览器会话有效 30 天。URL 片段在登录请求前被移除，登录后使用 HttpOnly、SameSite Cookie，HTTPS 下额外使用 Secure。清除 Cookie 后需管理员重新签发邀请。

```sh
python -m scout --data-dir data --public-url https://scout.example.com/scout/ reinvite --account ACCOUNT_ID --output /安全目录/新邀请.json
python -m scout --data-dir data disable-account --account ACCOUNT_ID
```

停用账号会使网页会话、订阅与线路认证失效，已有线路由运行中服务的撤销监视关闭。网页的“轮换凭据”会撤销旧订阅和线路，并断开已有连接；之后须重新导入节点。

## 云端部署

使用独立目录、服务用户、数据目录和端口。仓库附带：

- `deploy/scout.env.example`：配置说明，无可用密钥或默认游戏网段。
- `deploy/stzb-scout.service`：独立 systemd 服务，运行 Python 模块，无下载或安装动作。
- `deploy/nginx-scout.conf`：挂载 `/scout/` 的 HTTPS 反代片段。

部署前先准备受信任证书、公网域名、确认过的游戏服务器 IP 白名单。**不要把白名单改为 `0.0.0.0/0`，也不要开放通用 SOCKS／HTTP 代理。** 游戏入口只接受认证后的 TCP 8001 请求，拒绝私网、其他目的端口、UDP 和非游戏首包。只有公网域名、TLS 和网段配置齐全时，接口才生成手机节点。

1. 将代码放到 `/opt/stzb-scout`，创建专用 `scout` 用户与 `/var/lib/stzb-scout`（仅该用户可访问）。代码只读，数据库不放入网站静态目录。
2. 将 env 示例复制到 `/etc/stzb-scout/scout.env`，权限 0600。设置 HTTPS `SCOUT_PUBLIC_URL`；如使用示例前缀，末尾必须为 `/scout/`。
3. 将云端游戏入口证书与私钥放到独立的 `/etc/stzb-scout/`，确保专用服务用户可读、其他用户不可读私钥。不要让应用依赖读取旧服务的私钥。证书续期后安全替换并重启本服务。
4. 逐项设置 `SCOUT_GATEWAY_HOST`、`SCOUT_GATEWAY_PORT`、`SCOUT_TLS_CERT`、`SCOUT_TLS_KEY`、`SCOUT_GAME_NETWORKS`。网段必须来自自己确认过的游戏连接，不扩大范围求方便。只读 DNS 解析后的所有地址均须为允许的公网目标。
5. 安装 systemd 服务并启动；HTTP 仅监听回环 8788。默认手机 TLS 转发直接监听独立端口（示例 9443）。若不能新增公网端口，设置 `SCOUT_WEBSOCKET_PATH=/scout/gateway`、`SCOUT_GATEWAY_PORT=既有HTTPS端口`，复用 Nginx 的 HTTPS；内部 WebSocket 仅监听回环 `SCOUT_WEBSOCKET_PORT`（默认 9444），不得开放到公网。两种传输使用相同 Trojan 认证、游戏首包与目标白名单校验。
6. 在自己的 HTTPS server 中加入反代片段，先 `nginx -t` 再 reload。`Host` 必须保留端口；前缀由反代剥离，Cookie 和所有网页资源仍在 `/scout/` 范围。不要启用该位置的请求日志，订阅查询参数就是密钥。
7. 用服务数据目录创建账号，私下交付邀请；浏览器登录后到“连接”页显式显示配置。公网验收完成前，不向用户承诺可连接。

`/health` 仅说明 HTTP 进程存活，不证明手机线路、游戏协议或通知正常。生产数据目录存有可重新生成节点的线路密码和推送地址；会话／邀请仅存哈希。保护文件权限和备份，不要上传数据库、邀请或配置到 Git。服务不保留原始游戏流量；网络运营商、游戏服务器与推送供应商仍可能看到各自链路的数据。

反代必须覆盖 `X-Real-IP`，并将自身地址明确加入 `SCOUT_TRUSTED_PROXIES`；未配置时应用忽略这个头，避免客户端伪造限流身份。HTTP 请求与推送均有总体时限，推送 DNS 工作者数量有上限；慢响应不会无限占用全部工作线程。生产 HTTPS 的会话安全还依赖反代和主机本身可信，同站其他应用不属于额外的浏览器安全边界。

## 手机接入

### Android · v2rayNG

1. 用邀请打开战情页，进入“连接”，显式显示并复制 Trojan 节点或订阅地址。
   若节点使用 WebSocket，导入后检查传输为 `ws`、路径为 `/scout/gateway`、TLS 已启用且 SNI／Host 等于线路域名；端口使用页面给出的 HTTPS 端口。
2. 在 v2rayNG 导入节点／订阅，**不要直接开启全局代理**。
3. 配置路由：只有管理员给出的游戏目标 IP 网段走代理，其余直连；仅 TCP，关闭该节点的 UDP 转发。可同时用游戏包名的应用分流缩小范围，但包名因渠道不同，应在手机上确认，不能由服务猜测。
4. 启动线路后重新登录游戏，以便识别当前服务器；点击目标地块，再打开战情页。
5. 安装 ntfy，订阅自己的高熵私密主题；在战情页“通知”填写完整 `https://ntfy.sh/私密主题`，启用、保存并测试。私密主题地址等同凭据，默认公开 ntfy 服务不自动提供账号访问控制。

### iPhone · Shadowrocket

1. 导入战情页提供的 Trojan 节点；使用配置模式，选择该节点作为 `PROXY` 出口。
   WebSocket 节点须同时保留路径 `/scout/gateway`、Host、TLS 与服务器名称；不要改为裸 TCP。
2. “连接”页提供的 Shadowrocket 文本是**路由片段，不包含完整节点定义**。将对应 IP-CIDR 规则放入自己的配置，其他流量 `DIRECT`；不要用不完整片段覆盖自己的整份配置。
3. 启动线路、重新登录游戏、点地验证。iOS 的 VPN 配置可能与其他 VPN 冲突。
4. 安装 Bark，复制应用给出的 `https://api.day.app/设备密钥` 到“通知”，启用、保存并测试。允许 Bark 通知，并检查专注／游戏模式。

线路故障时，游戏代理连接会失败；本项目**不保证代理客户端自动回退直连**。需要恢复直连时，在手机停止该线路。云端位置会影响游戏延迟，实际体验必须在设备上测量。系统通知不提供任意跨应用浮窗，也不保证逐秒刷新行军倒计时。

默认允许 Bark 的 `api.day.app` 与 ntfy 的 `ntfy.sh`。自建服务需管理员在 `SCOUT_PUSH_HOSTS` 明确加入域名，仍要求 HTTPS、公网解析、禁止重定向，并固定已校验的目标 IP 进行连接。

## 验证

```sh
python -m unittest tests.test_protocol tests.test_history tests.test_engine tests.test_store tests.test_gateway tests.test_websocket tests.test_notifications tests.test_http tests.test_admin
```

TLS 转发测试使用临时自签证书，需要 PATH 中的 `openssl`；它只把受控目标适配到本地测试服务器，不放宽生产目标校验。协议、账号、历史与通知测试均使用独立临时数据库，不接触生产数据。浏览器验收另用 Playwright，运行时网页不依赖它。

真正完成手机验收还需逐项观察：节点导入、只走游戏的路由、登录识别、实际点地结果、后台系统通知、凭据轮换后断线、线路停止后的直连恢复。合成数据和本地测试不能代替这些结论。
