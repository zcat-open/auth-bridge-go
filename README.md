# 信奥联盟接入指南 · 0.6.0

开发者只需接入两个包。平台负责登记应用、公钥、父站和智能体。前端插件处理登录与续期，Go SDK 处理签名和本人校验。此版本仅支持信奥联盟，无需平台源码。Go 需 1.22 或更高。

## 1. 安装

在 Go 模块目录执行

```sh
go get github.com/zcat-open/auth-bridge-go@v0.6.0
```

包名为 `mvpauth`。如果之前使用了离线包，将旧的 `zcat.cn/sdk/mvpauth` 导入改为下方路径，并移除旧模块的本地 replace。接好代码后执行 `go mod tidy`。

前端配套版本为 `@zcat-open/auth-bridge@0.6.0`。使用 npm 时请指定完整版本，勿直接安装 latest。若 npm 尚未同步，使用平台提供的同版本 tgz。

```sh
npm install --save-exact @zcat-open/auth-bridge@0.6.0
```

## 2. 后端挂路由

```go
import mvpauth "github.com/zcat-open/auth-bridge-go"

// 在启动时创建一次。mux 是现有的 *http.ServeMux。
sdk, err := mvpauth.FromEnv()
if err != nil { panic(err) }
sdk.Register(mux)
mux.Handle("/api/v1/teacher/workspace", sdk.Require(workspaceHandler))
```

替换原路由，避免重复注册。`workspaceHandler` 是已有的 `http.Handler`，内部用 `u, ok := mvpauth.Current(r.Context())` 取当前用户。所有私有接口都要保护，用 `u.ID` 校验计划、私稿、生成任务的归属。公开页保持匿名可读。

**已有 Gin 路由时**，用以下代码替代 `Register`。在私有路由中间件调用 `u, err := sdk.Authenticate(c.Request)`，失败立即终止请求。

```go
for _, path := range []string{mvpauth.ExchangePath, mvpauth.RefreshPath, mvpauth.LogoutPath} {
    router.POST(path, gin.WrapH(sdk.SessionHandler()))
}
```

如需生成，鉴权和归属校验通过后，用本次请求的 Bearer 值去掉前缀调用 `sdk.Generate(ctx, token, "planning", text)`。内容生成用 `"content"`。用途由后端决定。

**仅服务端配置** `AL_AUTH_ENV` 取 `test`、`preview` 或 `production`。`AL_SIGNING_SEED` 用密钥管理注入该环境独立的 32 字节 Ed25519 种子（标准 Base64），只给平台登记公钥。禁止使用测试向量中的密钥。生成需要同时配置 `PLANNING_AGENT_ID` 和 `CONTENT_AGENT_ID`，两个值须与平台登记相符。不需要配置平台地址，已有 `PLATFORM_API_URL` 必须匹配环境。

## 3. 浏览器创建一个实例

```ts
import { createSubmoduleAuth } from "@zcat-open/auth-bridge"

const auth = createSubmoduleAuth({ appId: "al-solution", applicationBid: 10 })
const session = await auth.start()
if (session) {
  const response = await auth.fetch("/api/v1/teacher/workspace")
  // 按 response.status 处理后再渲染
}
```

示例为生产配置。测试、预发另传 `developmentMode: "test"` 或 `"preview"`，并设置 `parentOrigin` 为平台确认的完整 HTTPS 父站源。生产父站固定为 `https://www.zcat.cn`。应用源固定为 `https://al-solution.zcat.cn`，回跳路径 `/planning`。本地隔离测试需映射域名，不要连接正式服务。

在路由和埋点前启动。无会话时显示登录按钮，点击调用 `auth.login()`。退出调用 `await auth.logout()`。用 `auth.subscribe` 监听变化，身份清空或切换时清理旧页面数据。私有请求用 `auth.fetch("/api/…")`，自动处理续期，不再拼凭证、存 token 或调用主站登录退出。反向代理须保留 Origin 和 Authorization，回跳页和接口日志排除凭证与查询串。

## 验收

- 同账号先登录 www，再直登联盟，切回 www 连刷三次仍登录。另测 iframe、刷新恢复、续期、联盟独立退出及主站退出后旧授权失效。
- 401 提示重新授权，403 提示无权访问，503 提示稍后重试。处理 HTTP 状态和插件异常的 `status`，409 丢弃过期响应。退出失败时提示服务端撤销尚未确认。禁止回退到主站 token。
- 用第二个账号验证不能读写对方私稿。未拿到测试配置时记录缺项，禁止用正式环境补测。
