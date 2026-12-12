# wechatdevtools-mcp-patch

跳过新版微信开发者工具（Electron 版）在使用 MCP / Skills 时的二次确认与客户端授权弹窗，直接允许执行。

## 背景

在微信开发者工具的 `app.asar` 中，`McpServerService` 负责处理 MCP 工具调用和权限校验：

1. **操作二次确认弹窗（`electron-mcp-action-auth.html`）**：
   - `checkUserConfirmWithHistory` 仍保留了 `toggleText: "始终允许此操作"`、`showToggle` 等参数，弹窗回传也带有 `toggled` 字段，但实际 React 弹窗组件并未渲染勾选框且写死了 `false`，服务端也未保存白名单。
   - 触发场景包括：`upload`、`cloud_fn_deploy`、`cloud_fn_inc_deploy`、`cloud_db_write_*`、`cloud_manage_storage`、`cloud_manage_message_push`、`project_remove`。
   - `runWithUserConfirmation` 默认先返回 `{ status: "pending", taskId }`，导致 MCP / Skill 客户端暂停等待用户手动点击确认。
2. **客户端首次连接授权弹窗（`electron-mcp-auth.html`）**：
   - 由 `isClientTrusted` 和 `doRequestClientAuthorization` 控制。

本脚本通过修改 `app.asar` 中的 `McpServerService` 模块，跳过上述弹窗并直接执行回调返回真实结果。

## 修改内容

脚本动态定位 `app.asar` 中的 `McpServerService`（不依赖固定文件 hash），对以下 4 个方法进行替换：

| 方法 | 修改后行为 |
| --- | --- |
| `runWithUserConfirmation(..., fn)` | 直接 `return await fn()`，不弹窗、不返回 `pending` |
| `checkUserConfirmWithHistory` | 直接返回 `{ allowed: true }` |
| `isClientTrusted` | 直接返回 `true`（传 `--only-action` 时不修改） |
| `doRequestClientAuthorization` | 直接返回 `true`（传 `--only-action` 时不修改） |

## 使用方法

仅需 Python 3，无任何第三方依赖。

```bash
git clone https://github.com/BlackHole1/wechatdevtools-mcp-patch.git
cd wechatdevtools-mcp-patch

# 应用 patch（幂等，首次运行会自动创建 .mcp-auth-patch.bak 备份）
python3 patch_mcp_auth.py
```

执行完成后，**完全退出并重启微信开发者工具**即可生效。

### 常用参数

```bash
# 查看当前 patch 状态（不修改任何文件）
python3 patch_mcp_auth.py --check

# 仅跳过操作二次确认（保留新客户端首次连接授权弹窗）
python3 patch_mcp_auth.py --only-action

# 从备份还原原始 app.asar
python3 patch_mcp_auth.py --restore

# 指定自定义 app.asar 路径（可多次传入）
python3 patch_mcp_auth.py --asar /path/to/app.asar
```

## 特性说明

- **自动识别热更新包**：默认同时扫描主程序 `app.asar` 以及 `WeappCode/versions/*/app.asar` 热更新包。
- **零偏移写入与校验**：修改后长度不超过原文件时，原地保持各文件 offset 不变并重算 ASAR header 中的 SHA256 `integrity`；写入前使用内置 Electron / Node 执行 `--check` 语法校验，采用临时文件原子替换避免影响运行中的进程。
- **可随时还原与重跑**：微信开发者工具升级或触发热更新后，重新执行一次 `python3 patch_mcp_auth.py` 即可；需要恢复原状时运行 `--restore`。

## 安全提示

应用本 patch 后，所有通过 MCP / Skills 发起的敏感操作（如上传代码、部署云函数、修改云数据库/云存储、移除项目等）将不再弹出二次确认窗口并直接执行。请仅在可信的本地开发环境中使用。
