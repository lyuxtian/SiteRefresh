# 站点自动更新（SiteRefresh）MoviePilot V3 插件

在「站点自动签到」插件判定自动登录失败（Cookie 已失效）时，自动模拟登录站点并更新该站点的 Cookie 与 UA。可选配置插件独立的 FlareSolverr 地址，站点出现 Cloudflare 人机验证时自动调用处理。

## 目录结构

```text
.
├── package.v3.json
├── plugins.v3/
│   └── siterefresh/
│       └── __init__.py
└── icons/
    └── Chrome_A.png
```

可直接将本目录上传到 GitHub 仓库，作为 MoviePilot V3 插件市场仓库使用。

## 功能说明

- 响应「站点自动签到」插件自动登录失败时发出的 `site_refresh` 事件，按站点配置自动登录并写入新的 Cookie 和 UA。
- 站点配置格式：`域名domain|用户名|用户密码(|二次验证秘钥)`，一行一个站点。二次验证秘钥可选，支持 TOTP 密钥或直接填写验证码。
- 支持识别常见登录表单、记住登录选项、图形验证码（调用 MoviePilot 已配置的 OCR 服务）以及登录二次验证页。
- 可选填写「FlareSolverr 地址」：仅在站点出现 Cloudflare 等人工验证挑战页时自动调用，使用其返回的 Cookie 与 UA 重试登录。
- FlareSolverr 地址只读取本插件配置，不读取 MoviePilot 系统设置里的 `FLARESOLVERR_URL`、`BROWSER_EMULATION` 等浏览器配置。
- 保留原有通知开关：登录完成后按需发送站点消息通知。

## 安装

1. 将本仓库加入 MoviePilot 的插件市场仓库列表，或把内容放入本地插件仓库目录（`PLUGIN_LOCAL_REPO_PATHS`，形如 `/config/local-plugins`）。
2. 刷新插件市场后安装「站点自动更新」。
3. 启用插件，填写站点配置；如站点有 Cloudflare 人机验证，再填写可访问的 FlareSolverr 地址（例如 `http://127.0.0.1:8191`）。

## 注意

- 插件只负责在签到登录失败后更新 Cookie 和 UA，不会修改「站点自动签到」插件本身。
- 不是所有站点都支持自动登录；遇到验证码无法识别、站点改版或二次验证失败时，请在 MoviePilot 中手动更新站点 Cookie。
