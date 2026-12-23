# tg-adblock-bot

面向 **Telegram Business「聊天自动化（Chatbots）」** 的直连私聊广告拦截与回收站机器人。纯 Python 3 标准库实现，零第三方依赖，单文件 SQLite 持久化，开箱即跑。

## 功能特性

1. **三层广告检测**
   - **Layer 0 信任白名单状态机**：号主亲自回复会将对方标记为 `trusted`，可手动撤销。默认只审核陌生人前 `COLD_START_MAX_MESSAGES`（6）条消息。
   - Telegram Business 的自动消息不会直接加白或解除拉黑。最近一次来信后 120 秒内的自动消息按回复处理，广告照常审核。这个时间窗是经验值，可能将恰好在此时发出的定时消息判为自动回复。其他机器人代发时，按对方是否曾来信区分。
   - 对系统判为我方主动发起的自动消息，保留审核并仅提醒，不自动删除或拉黑。如果对方此前已被自动拉黑，会提示号主自行决定。
   - **Layer 1 底层结构、流媒体放行词与个人简介快筛**：内置流媒体放行词（油管 / YouTube / YTB / 奈飞 / Netflix / Spotify / Disney+ 等）并支持每位用户通过 `/keywords`（`/addkw`、`/delkw`）自定义业务放行词，无外链/卡片/灰产特征的询价消息 0 Token 直接放行；对 `@PostBot` 按钮卡片、联系人名片、高危灰产及明确广告昵称打招呼仍直接拦截。
   - **Layer 2 多模态 OpenAI 兼容模型精判**：支持文本 + 图片缩略图 + 昵称/简介 + 冷启动上下文联合判断，高置信度（默认 `>= 0.82`）自动调用 `deleteBusinessMessages` 连同破冰消息一并秒删，并调用 `readBusinessMessage` 消除未读红点；中等可疑（默认 `0.55 ~ 0.81`）仅推送提醒卡片不盲删。
2. **自动拉黑屏蔽、私有回收站与黑白名单管理**
   - 触发秒删后默认自动将广告账号加入 Bot 黑名单（可在 `/status` 控制台按用户独立开关），后续该账号发来的消息全部 0 Token 静默已读并秒删，不再打扰。
   - 所有拦截记录归档到 Bot 私聊回收站与本地 SQLite（`0600` 权限），附带折叠原文与 `[✅ 误拦加白]` / `[↩️ 取消拉黑]`（或 `[🚫 永久拉黑此ID]`）按钮。
   - `/whitelist` 与 `/blacklist` 支持可点击用户链接与一键移出/撤销。
3. **多用户授权与 BYOK / 配置共享**
   - 支持管理员在 `/users` 面板或通过 `/adduser`、`/deluser`、`/renameuser`、`/setlimit` 管理多位 Telegram Business 授权用户，用户数据按各自账号完全隔离。
   - 默认采用 **BYOK-Only（`DAILY_LLM_LIMIT=-1`）**：新授权用户不消耗管理员额度，可通过 `/apikey` 3 步交互向导绑定自己的 OpenAI 兼容接口（如 OpenAI、DeepSeek、各类中转站），自动撤回明文密钥消息，支持拉取模型列表翻页切换与 `reasoning_effort` 思考强度调节。
   - 支持管理员对指定用户一键开启 **共享我的 API 配置**（`/adduser ID 备注 共享`、`/sharekey ID on|off` 或面板按钮）：不向对方暴露密钥与接口地址，管理员修改自己的 Key、模型或思考强度时，共享用户实时同步生效。
4. **管理员专属命令菜单**
   - 普通授权用户仅可见通用 6 项菜单指令；管理员通过 Telegram `setMyCommands` 的 `chat` 作用域独享 `/users` 入口。

## 快速开始

### 1. 准备 Bot 与权限

1. 在 `@BotFather` 创建机器人，进入 `/mybots` -> 选择机器人 -> **Bot Settings** -> **Business Mode / Secretary Mode** -> 开启。
2. 准备任意 OpenAI 兼容接口的 API Key（用于默认兜底或管理员个人配置）。

### 2. 配置并运行

```bash
cp .env.example .env
# 编辑 .env，填入 TG_BOT_TOKEN 与 OPENAI_API_KEY（建议同时填写 OWNER_USER_ID）

# 运行全部单元测试
python3 -m unittest discover -v

# 启动服务
python3 main.py
```

启动后，前往 **Telegram 设置 -> Telegram Business -> 聊天自动化（Chatbots）**，绑定你的机器人并勾选全部 **管理消息（5/5）** 权限即可自动生效。

### 3. 后台常驻部署

- **systemd（推荐）**：以普通用户或专用目录（如 `/opt/tg-business-adblock`）运行 `python3 -u main.py`，并配置 `Restart=always`。
- **无 systemd 环境（容器 / proot）**：项目内置轻量守护脚本 [`supervisor.sh`](supervisor.sh)，支持 `start` / `stop` / `restart` / `status` 与日志轮转。

## 常用指令

| 指令 | 适用角色 | 说明 |
| --- | --- | --- |
| `/status` | 全部授权用户 | 打开拦截控制台与运行状态 |
| `/apikey` | 全部授权用户 | 交互式配置自有 API Key、切换模型与思考强度 |
| `/recent` | 全部授权用户 | 查看最近 10 条回收站拦截记录 |
| `/whitelist` | 全部授权用户 | 查看或移出白名单（支持 `/allow ID` 手动加白） |
| `/blacklist` | 全部授权用户 | 查看或移出黑名单（支持 `/ban ID` 手动拉黑） |
| `/keywords` | 全部授权用户 | 查看内置流媒体放行词并管理个人自定义放行词（`/addkw`、`/delkw`） |
| `/id` | 全部授权用户 | 查看自己的 Telegram 数字 ID |
| `/users` | 仅管理员 | 授权用户面板（一键改名、开关配置共享、移除） |
| `/adduser ID [备注] [共享]` | 仅管理员 | 新增授权用户，可选直接共享管理员 API 配置 |
| `/renameuser ID 新名字` | 仅管理员 | 修改用户备注（末尾填 `-` 可清空备注恢复 TG 昵称） |
| `/sharekey ID [on\|off]` | 仅管理员 | 开关向指定用户共享管理员 API 配置 |
| `/setlimit ID 次数\|byok` | 仅管理员 | 调整用户默认通道每日调用上限或切回仅限自有 Key |
| `/deluser ID` | 仅管理员 | 移除用户授权 |

## 目录结构

- `main.py`：长轮询调度、三层检测流程、交互式控制台与命令处理
- `dispatch.py`：同一会话按顺序处理，不同会话可并发，单独调度人工处理操作。
- `relay.py`：可选集成的私聊双向传话筒服务（共享黑白名单、放行词、BYOK/AI 配置与三层检测）
- `detector.py`：消息信号提取、快筛规则、SSRF 防护与 OpenAI 兼容客户端
- `db.py`：SQLite 持久化存储（按用户隔离状态、白/黑名单、回收站、双向消息映射与 API 配置）
- `tg_api.py`：轻量 Telegram Bot API 客户端（纯 `urllib`）
- `test_adblock.py`：全链路单元测试套件
- `test_regressions.py`、`test_relay_regressions.py`：并发、消息时序、审核和停机交接测试
- `supervisor.sh`：无 systemd 环境的进程守护脚本

## 升级与回退

- 升级前停止服务并备份 SQLite 数据库，保留旧代码与配置。随主程序一同部署 `dispatch.py`。启动时会自动给 `peer_states` 补齐 `status_rev` 和 `last_incoming_at` 及相关索引，已有记录的两列初始值均为 0。
- 自动拉黑与本地回收站写入位于同一事务。Telegram 上的删除另行执行，接口失败时查看回收站状态。正常停机时会尝试排空待处理消息，强制中断或超时仍可能丢失处理中消息。
- 双向消息映射按机器人和号主分别清理，默认每组保留约 2 万条。回退到 `d8df9c0` 前需保留分组清理逻辑，否则旧版首次写入会按全库 2 万条裁剪。旧版不会更新新增字段。已处理新消息后直接还原旧库会倒退轮询进度，需先核对新增记录与已确认的更新。

## 可选：集成双向传话筒（共享反广告能力）

在 `.env` 中配置 `RELAY_BOT_TOKEN`（以及可选的 `RELAY_OWNER_USER_ID`、`RELAY_WELCOME_TEXT`、`RELAY_SHARE_ADMIN_KEY`）后，主程序会在独立守护线程中一并启动双向传话机器人：

- **事前拦截**：陌生人消息先过相同的三层拦截流水线；高置信度广告直接丢进回收站并自动拉黑，不转发打扰主人。
- **名单与配置打通**：共享同一份 SQLite 白/黑名单、自定义放行词（`/keywords`）与 API 配置（`/apikey`）；收到非广告消息会自动将默认直发对象指向对方（直接发文字/表情/文件即可回信），也可**回复**任意转发消息或发件人卡片显式回信并切换默认直发对象（同时自动加白）。
- **多号并行与自助接入**：除了在 `.env` 配置 `RELAY_BOT_TOKEN_2`、`RELAY_OWNER_USER_ID_2`、`RELAY_WELCOME_TEXT_2`、`RELAY_SHARE_ADMIN_KEY_2=1`（以此类推 `_3`、`_4`）外，已授权用户在主机器人控制台点击 **📮 双向传话** 或发送 `/relay`、`/addrelay` 也可自助绑定自己的双向 Bot Token（每人最多 3 个，绑定前提示先在 `@BotFather` 执行 **Revoke current token**），提交后自动删除明文 Token 消息并热启动上线；管理员移除用户时自动下线其名下双向机器人。
- **双向 Bot 管理员指令**：`/chats`（选择最近聊天对象并查看最新消息）、`/status`、`/clear`（取消当前默认直发对象）、`/setwelcome [文案|-]`、`/ban [ID]`（支持回复消息）、`/allow [ID]`（支持回复消息）。
