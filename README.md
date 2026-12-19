# DoH 中转

部署在 Vercel Functions 上的 **DNS over HTTPS（DoH）中转服务**，对外提供标准 DoH 接口，为自建 DNS 解析器或客户端提供海外解析出口。以 Vercel 部署为主线路（函数区域 `hnd1` 东京），Cloudflare Workers 适配层与配置同步保留作备份。

- **默认透传** — 默认原样转发调用方自带的 ECS，不主动注入；需要时可按请求或环境变量开启 ECS
- **不做分流** — 区域分流由调用方决定，本服务只负责转发
- **ECS 感知缓存** — 缓存键包含 ECS 网段，同一域名带不同 ECS、或不带 ECS 时不会串缓存
- **内置能力** — 实例内 TTL 缓存、按客户端 IP 限流、上游自动故障切换
- **Vercel 边缘缓存** — GET 且 DNS ID=0、非 client ECS 时返回 `s-maxage`，重复查询在边缘命中，不再回源函数
- **零依赖** — 没有第三方包，不需要构建步骤

## 目录结构

核心逻辑只有一份，平台差异被两个极薄适配层挡在外面：

```
lib/doh.js          ← 平台无关核心：DNS 报文解析、上游转发、缓存、限流
lib/test-query.js   ← 构造测试查询报文
api/dns-query.js    ← Vercel 适配层（Node req/res）
api/health.js       ← Vercel 适配层
worker/index.mjs    ← Cloudflare Workers 适配层（Web Request/Response）
vercel.json         ← Vercel 路由 / 区域 / 超时
wrangler.jsonc      ← Workers 配置
```

`lib/doh.js` 只使用 Web 标准 API（`fetch`、`TextEncoder`、`DataView`、`atob`、`AbortController`），不依赖 `Buffer`、`process.env` 或任何 Node 专有模块，因此两个运行时都能直接执行，Workers 侧无需开启 `nodejs_compat`。

## 接口

两个平台的路由完全一致：

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` / `POST` | `/<DOH_SECRET>/dns-query` | 主入口。`POST` 需 `Content-Type: application/dns-message` |
| `GET` | `/<DOH_SECRET>/dns-query?dns=<base64url>` | RFC 8484 的 GET 形式 |
| `GET` | `/<DOH_SECRET>/dns-query?name=example.com&type=A` | 调试用，由服务端构造查询 |
| `GET` / `POST` | `/<DOH_SECRET>/dns-query?ecs=client` | 按客户端公网 IP 注入 ECS（IPv4 截断到 `/24`，IPv6 到 `/48`） |
| `GET` / `POST` | `/<DOH_SECRET>/dns-query?ecs=1.2.3.0/24` | 注入指定 ECS 网段，并替换调用方自带 ECS |
| `GET` / `POST` | `/<DOH_SECRET>/dns-query?ecs=off` | 移除调用方自带 ECS |
| `GET` | `/dns-query?secret=<DOH_SECRET>` | 直连形式，路径带密钥不可用时使用 |
| `GET` | `/api/health` 或 `/health` | 健康检查，返回 JSON |

响应为 `application/dns-message` 二进制报文。Vercel 上仅对 `GET` + DNS ID=0 + 非 `ecs=client` 的请求返回 `Cache-Control: public, max-age=0, s-maxage=<TTL>` 和 `Vercel-CDN-Cache-Control`；其余请求（POST、调试形 `?name=&type=`、`ecs=client`、错误响应）仍是 `no-store`。密钥不匹配返回 `404`，触发限流返回 `429`，两个上游都失败返回 `SERVFAIL` 报文。

## 配置项

| 环境变量 | 必填 | 默认值 | 说明 |
|---|---|---|---|
| `DOH_SECRET` | 是 | 无 | 路径中的密钥。**为空时路径不受保护**，仅会打警告 |
| `UPSTREAM_PRIMARY` | 否 | `https://dns.google/dns-query` | 主上游 |
| `UPSTREAM_FALLBACK` | 否 | `https://dns12.quad9.net/dns-query` | 备用上游（Quad9 无威胁拦截 + ECS） |
| `UPSTREAM_TIMEOUT_MS` | 否 | `3000` | 单个上游超时（毫秒） |
| `RATE_PER_MIN` | 否 | `120` | 每客户端 IP 每分钟请求上限 |
| `CDN_TTL_MIN` | 否 | `30` | Vercel 边缘缓存最短 TTL（秒） |
| `CDN_TTL_MAX` | 否 | `300` | Vercel 边缘缓存最长 TTL（秒），避免长时间返回旧结果 |
| `ECS_MODE` | 否 | `off` | `off` 只透传调用方 ECS；`client` 按客户端公网 IP 注入；`fixed` 注入 `ECS_SUBNET` |
| `ECS_SUBNET` | `ECS_MODE=fixed` 时必填 | 无 | 固定 ECS 网段，如 `1.2.3.0/24` 或 `240e:1234:5678::/48`；不写前缀时 IPv4 默认 `/24`、IPv6 默认 `/48` |

密钥生成：`openssl rand -hex 16`。用平台的环境变量 / secret 机制注入。

## ECS 用法

ECS 会把客户端大致网段告诉上游，让上游按客户端所在地分配 CDN 节点。默认 `ECS_MODE=off` 时，本服务不主动注入，只透传调用方已经带上的 ECS；缓存仍会按 ECS 网段隔离。

同一部署同时服务“代理组”和“ECS 组”时，推荐只在 ECS 组的上游 URL 后加参数，代理组保持原 URL：

```text
# 国外代理组：不带 ECS，上游按中转出口所在地分配节点
https://<地址>/<DOH_SECRET>/dns-query

# 国外 ECS 组：按调用方公网 IP 注入 ECS，上游按客户端所在地分配节点
https://<地址>/<DOH_SECRET>/dns-query?ecs=client
```

规则：

- `?ecs=client` 只在查询没有 ECS 时注入；调用方已经带 ECS（包括 source-prefix `0` 的 opt-out）时原样保留。它按客户端 IP 注入，Vercel 边缘缓存键里没有客户端 IP，因此这类请求**不做 CDN 缓存**。
- `?ecs=<网段>` 是显式指定，会替换调用方自带 ECS；非法网段返回 `400`。
- `?ecs=off` 会移除调用方自带 ECS，适合某个上游组强制不要 ECS 的场景。
- URL 参数优先于 `ECS_MODE`。整个部署都只服务 ECS 组时，也可设置 `ECS_MODE=client`，或用 `ECS_MODE=fixed` + `ECS_SUBNET` 固定网段。
- `client` 模式只注入公网地址；私网、回环、CGNAT 等地址不会注入。IPv4 截断到 `/24`、IPv6 截断到 `/48`，不把完整客户端 IP 发给上游。
- 主上游 Google DoH 与备用上游 Quad9 `dns12` 都支持 ECS；`dns12` 是 Quad9 的“无威胁拦截 + ECS”服务，不会额外过滤域名。Quad9 DoH 要求 HTTP/2 或更高版本，当前 Vercel Node 26 与 Cloudflare Workers 的 `fetch` 均可使用。

## 部署到 Vercel

1. 把仓库导入 Vercel，Framework Preset 选 **Other**（无构建步骤）。
2. Settings → Environment Variables 添加 `DOH_SECRET`（其余变量可选）。
3. 加完变量后 **Redeploy 一次**，环境变量才会生效。
4. Settings → Functions → Function Region 选 **Tokyo (hnd1)**。`vercel.json` 已写 `regions: ["hnd1"]`，默认区域是美国东部，不改会多出约 200ms。选择东京而非香港（`hkg1`）的原因见下面「为什么选东京」。

### 为什么选东京（`hnd1`）而不是香港（`hkg1`）

| 维度 | 东京 `hnd1` | 香港 `hkg1` |
|---|---|---|
| 大陆接入 RTT | 约 41ms，晚高峰有抖动但可控 | 约 27ms，平时更低 |
| 区域→上游链路 | AWS `ap-northeast-1`，对等与 anycast 成熟，到 Google/Quad9 稳定 | AWS `ap-east-1` 是 opt-in 区，对等质量与容量优先级靠后 |
| 平台容灾优先级 | 高，故障切换排序靠前 | 低（历史记录为 P16），平台级问题恢复更慢 |
| 受限区风险 | 无已知限制 | 曾有海外服务把 hkg1 当受限区 |
| 边缘缓存的实际收益 | 取决于客户端是否 `GET` + DNS ID=0 | 同左，区域本身不影响命中条件 |

选择东京的核心原因，是**香港的主要优势（更低的接入延迟）在这个项目里没有想象中大，而它的劣势是实打实的**：

1. **边缘缓存并未真正命中。** 上线香港 + `s-maxage` 后，实测 Vercel 近 11 天 `request_hit_count` 全为 `0`，CDN 请求数与函数调用数几乎 1:1（56,251 : 54,983）。原因通常是客户端走了 `POST` 或 DNS ID 非 0，不满足缓存条件。既然请求仍然每次回源函数，香港「命中时边缘直接返回」的利好就没兑现，剩下的就是函数区域到上游的链路质量——这一项东京明确更稳。
2. **hkg1 是 AWS opt-in 区。** 对等带宽与容量优先级低于东京，晚高峰小包多往返的 DoH 查询对抖动敏感，体验反而可能劣于东京。
3. **平台优先级与受限区风险。** hkg1 在 Vercel 区域故障切换排序中靠后，且历史上出现过被海外服务当受限区的情况；东京没有这类已知问题。
4. **延迟差可用缓存和客户端行为对冲。** 东京比香港多约 10–20ms 接入 RTT，但上游解析本身要几十毫秒，这个差值在总延迟里占比很小；而稳定性对 DNS 这种高频小查询更重要。

> 这是一个可逆决策。若后续客户端改为 `GET` + DNS ID=0、边缘缓存真正命中，香港的价值会上升，届时把 `regions` 改回 `hkg1` 并重新部署即可。
5. 部署完成后地址为 `https://<项目名>.vercel.app/<DOH_SECRET>/dns-query`。

## 部署到 Cloudflare Workers

```bash
npx wrangler login
npx wrangler secret put DOH_SECRET   # 粘贴随机串
npx wrangler deploy
```

部署后地址为 `https://doh-relay.<你的子域>.workers.dev/<DOH_SECRET>/dns-query`。非敏感变量已写在 `wrangler.jsonc` 的 `vars` 中，修改后重新 deploy 即可。

绑定自定义域名，在 `wrangler.jsonc` 里加：

```jsonc
"routes": [{ "pattern": "doh.example.com", "custom_domain": true }]
```

> Workers 的自定义域名要求域名的 **NS 托管在同一个 Cloudflare 账号**下，不支持 CNAME 接入。

本地跑真实 Workers 运行时（workerd，行为与线上一致）：

```bash
echo 'DOH_SECRET=testsecret' > .dev.vars
npx wrangler dev
```

Vercel 侧对应 `vercel dev`。查看线上日志用 `npx wrangler tail`。

## 两个平台怎么选

| | Vercel Hobby | Cloudflare Workers Free |
|---|---|---|
| 额度 | 100 万调用/月、100GB 带宽、4 CPU 小时/月，超额暂停不扣费 | 10 万请求/天，CPU 10ms/次，超额返回 1027 |
| 出口位置 | 可固定为 `hnd1` 东京，链路稳定、可预期；边缘缓存命中时不进函数 | 离客户端最近的边缘节点，不固定 |
| 自定义域名 | 支持 CNAME 接入任意 DNS | 要求域名 NS 托管在 Cloudflare |
| 日志 | Dashboard → Logs | Workers Logs + `wrangler tail` |

个人量级（每天几千次查询）在两边都远低于额度。当前主线路是 Vercel + 东京区域，换取稳定的上游链路和平台优先级；Workers 仅作备份，配置与 Vercel 侧保持同步，需要时 `npx wrangler deploy` 即可启用。也可以两个都部署，在上游配置里互为主备——当作纯代理使用时仍需留意 Workers 的平台条款风险。

## 验证部署

```bash
# 1. 健康检查
curl https://<地址>/api/health
# 期望 {"ok":true,"platform":"...","region":"...","upstream":"...","fallback":"...","ecs_mode":"off","ecs_subnet_configured":false}

# 2. 真实查询（返回二进制 DNS 报文，不是 JSON）
curl -s "https://<地址>/<DOH_SECRET>/dns-query?name=example.com&type=A" | xxd | head

# 3. 错误密钥应返回 404
curl -o /dev/null -w "%{http_code}\n" "https://<地址>/wrongsecret/dns-query?name=example.com&type=A"

# 4. 量延迟
curl -w "%{time_total}\n" -o /dev/null -s https://<地址>/api/health
```

`platform` 字段会返回 `vercel` 或 `cloudflare-workers`，便于确认当前命中的是哪个部署。单次查询超过 8 秒说明链路异常，需要查上游。

## 注意事项

- **不要公开中转地址。** 地址泄露后被滥用会烧掉额度（Vercel 超额暂停到下个周期，Workers 超额直接返回 1027）。仓库建议设为私有。
- **缓存和限流都是实例内内存。** 函数实例或 isolate 回收后即清空，跨实例不共享。它们只用于减少上游调用，不能当作可靠的配额控制。
- **上游超时策略**：每上游只尝试一次，最坏 `3s + 3s = 6s` 返回。两个上游都失败时返回 SERVFAIL 报文而非挂起，调用方可以自行 fallback。
- **Workers 免费版 CPU 上限 10ms/请求。** 当前逻辑只遍历 DNS 报文头部、记录和 EDNS 选项，ECS 注入也只是小报文拼接；不要再往里加重型处理。
- **不要设置 `Connection: close` 等逐跳头部。** Workers 与 Node 对这类头部的处理不一致，代码中已省略。
- **平台条款风险**：Cloudflare 会限制把 Workers 当作纯代理/隧道使用。DoH 报文体积很小，不属于带宽滥用，但若被判定为纯代理服务，可能被限流。
- **免费额度的出口 IP 是共享的**，上游 DoH 服务对这些 IP 的策略可能变化；出现大面积失败时先检查上游是否可用。
