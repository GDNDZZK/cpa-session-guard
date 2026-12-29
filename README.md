# CPA Session Guard

让 CLIProxyAPI 在本地处理**已标记会话的后续请求**。首个拒绝仍由 CPA 原样处理。标记不表示上游封禁了会话或账号。插件不修改 CPA、重放请求、切换账号或自动压缩上下文。

目标宿主：官方 CPA `v8.1.39`，Linux glibc，原生 ABI v2 / RPC schema 16。文件为 `cpa-session-guard.so`，不是独立程序。适用于单进程、单可信租户的 Codex HTTP 路由。**不适用于不可信租户共享的会话空间。**

## 何时拦截

1. 请求进入时，按指定会话头、CPA 提供的 `RequestedModel`、系统提示词 SHA-256 查找本地标记。三项必须完全一致；缺失、歧义或没有系统文本则放行。不能用账号、IP、共享 API Key 或缓存键代替会话 ID。
2. 未命中则交给 CPA。仅在完成回调表明执行失败，并且能提取明确的结构化策略错误码时建标。普通拒答、错误消息里的字样、通用 `invalid_prompt` 和 429 不建标。
3. 标记落库后，相同三元组的请求在选择上游凭据前终止。用户消息或工具结果变化不会解除标记。动作记录表示插件做出了决定，不代表客户端已收到响应。

`/v1/chat/completions` 取 system 消息；`/v1/responses` 取 `instructions` 和 input 中的 system 文本。保留顺序、空白、换行及大小写，多段使用长度边界。取值以插件收到的内容为准，代理和宿主此前可能已做转换。

| 模式 | 命中后的本地响应 |
| --- | --- |
| `warning`（默认） | HTTP 200 普通助手消息，附一次模拟满窗口 `usage`，不调用上游、不生成工具调用。 |
| `block` | HTTP 400，JSON `error.code=session_flagged`。客户端仍可能重试本地请求。 |

默认提示：⚠️ This session has been flagged locally. Please compact the conversation context.

**警告模式仅适用于接受模拟计量的私有环境，不用于真实结算。** 模拟用量不是实测消耗。New API 等中转可能将其计入统计、限额或费用，也可能过滤 Chat 尾帧或重新估算输出。即使不设额度，统计也可能受影响。首拒、`block` 和本地 503 不添加模拟用量。

窗口为 N 时，Chat 的 `prompt_tokens=N`、`completion_tokens=0`，Responses 的 `input_tokens=N`、`output_tokens=0`，两者均为 `total_tokens=N`。

| 接口 | 非流 JSON | 流式 SSE |
| --- | --- | --- |
| Chat | 顶层 `usage` | `stop` 后、`[DONE]` 前单发 `choices: []`、带顶层 `usage` 的块，即使未指定 `include_usage`。 |
| Responses | 完成对象顶层 `usage` | 仅在最后的 `response.completed` 事件中写入 `response.usage`，无 `[DONE]`。 |

**是否压缩由客户端决定。** 例如 Ref 在下一次模型调用前才检查自动压缩开关、用量阈值和可压缩历史，普通回复后可能要等到下次输入。客户端窗口可能与宿主目录不同，警告不保证触发压缩。摘要请求若更换系统提示词或模型，可能另行访问上游；若也命中标记，客户端可能误将警告保存为摘要。压缩不清除标记，原三元组仍会命中，可能反复压缩；压缩失败后客户端也可能继续请求。

在隔离的 New API `v1.0.0-rc.53` 默认 OpenAI 渠道测试中，`gpt-*` 的 Responses 请求带 `prompt_cache_key` 时才透传 `Session_id`。Chat 未透传该头，部分模型的 system 还被改为 developer。无可信头时本插件不会拦截。部署前请用模拟请求验证自己的配置。

**完成回调异步执行**：插件无法停止 CPA 同一轮内部重试、追回在途请求，或保证看到被宿主吞掉、改写为文本的错误。超时、重载、熔断、请求过早重试或流已提交时也有覆盖缺口。不保证 WebSocket 或多实例一致性。

## 安装

从 [Releases](https://github.com/GDNDZZK/cpa-session-guard/releases) 下载同一标签的三个压缩包和 `SHA256SUMS`，执行 `sha256sum -c SHA256SUMS`，解压匹配 CPU 的 Linux 包。`v0.1.0-alpha.1` 只有源码，不能安装。

**仅适合本人独占 CPA 管理权限的环境。** 任何通过 CPA 管理认证的人都能查看历史原文、修改策略和下调快照上限。升级到 `v0.1.0-alpha.4` 请先看下方升级步骤，勿重新初始化。

1. 备份配置、插件和已有数据。为本插件准备专用持久卷，不与其他插件共用。以下示例中，`GUARD_ROOT_HOST` 和 `GUARD_KEYS_HOST` 是宿主机上两个互不嵌套的绝对路径，分别存放数据根目录和密钥目录。容器内以 `CPA_SESSION_GUARD_ROOT` 指定根目录。
2. **仅全新安装**：停用插件，设置并导出上述两个宿主机变量，以映射到 CPA 进程 UID 的用户运行一次（Linux、Python 3.9+，父目录须已存在）。

```sh
python3 - <<'PY'
import os, secrets
from pathlib import Path

os.umask(0o077)
root = Path(os.environ['GUARD_ROOT_HOST'])
keys = Path(os.environ['GUARD_KEYS_HOST'])
if not root.is_absolute() or not keys.is_absolute() or root.is_relative_to(keys) or keys.is_relative_to(root):
    raise SystemExit('Use separate absolute paths')
root.mkdir(mode=0o700)
(root / 'keys').mkdir(mode=0o700)  # 仅作只读挂载点
data = root / 'data'
keys.mkdir(mode=0o700)
data.mkdir(mode=0o700)
for name in ('index.key', 'audit.key'):
    with (keys / name).open('xb') as f:
        f.write(secrets.token_bytes(32))
(data / 'initialize').touch(mode=0o600, exist_ok=False)
PY
```

3. 将以下 Compose 片段合并到 CPA 服务，保留现有环境变量和挂载。若缺少挂载，先在维护窗口重建容器并核对路径、权限和持久性，再启用插件。未设置 `CPA_SESSION_GUARD_ROOT` 时程序仍默认使用 `/CLIProxyAPI/plugins/.session-guard`；不要用插件目录或容器临时层代替独立卷。

```yaml
environment:
  CPA_SESSION_GUARD_ROOT: /var/lib/cpa-session-guard
volumes:
  - ${GUARD_ROOT_HOST:?}:/var/lib/cpa-session-guard:rw
  - ${GUARD_KEYS_HOST:?}:/var/lib/cpa-session-guard/keys:ro
```

根目录、私有可写的 `data/` 和独立只读挂载的 `keys/` 均归 CPA 进程用户所有，目录 `0700`、文件 `0600`，不用符号链接。`data/initialize` 是首次建库标记，成功后自动删除。**丢库后不要重建标记或重新生成密钥。** `index.key` 和 `audit.key` 是数据密钥，不用于登录。`data` 和 `keys` 分开备份。宿主和同 UID 的其他原生插件均须可信。

4. 将下列片段合并到现有配置，不要覆盖其他插件。先设置 `active: false`，将 `.so` 放入 `<plugins.dir>/linux/amd64/` 或 `<plugins.dir>/linux/arm64/`，确认管理端已注册且未熔断。不要同时保留多个未指定版本的副本。

```yaml
plugins:
  enabled: true
  dir: plugins
  configs:
    cpa-session-guard:
      enabled: true
      active: false
      session_header: Session_id
      audit: false
      # warning_context_fallback: 1000000
```

5. `Session_id` 仅为示例。确认客户端稳定生成该字段、中间层保留该头且路由是可信单租户后，才设置 `active: true`。可用独立模拟上游验证首次失败、建标、再次请求上游计数不变。不要向真实服务重放失败请求。
6. **原文采集默认关闭，仅由插件配置 `audit` 控制。** 确认业务会话 ID 不用于认证，并核对采集字段和保留量后，按需设置 `audit: true`。关闭采集后仍启用拦截和事件记录，历史快照仍可查看。
7. `warning_context_fallback` 可省略，默认 `1000000`，仅接受 1–2147483647 的整数。每次命中 `warning` 后，插件同步查询 CPA 只读模型目录，要求 `RequestedModel` 精确且唯一匹配，先取正的 `MaxContextLength`，再取正的 `ContextLength`。查询失败、匹配不唯一或无有效值时才用兜底；它不代表模型真实上限，也不能覆盖有效目录值。查询没有独立超时保证。

## 升级到 v0.1.0-alpha.4

从 `v0.1.0-alpha.3` 升级时，替换整个 `.so` 即可更新内嵌管理页，无需迁移配置、数据库或数据密钥。从更早版本直接升级时，尤其要核对 `alpha.3` 起的采集和授权变化。

**已有 `warning` 设置在升级后立即改为返回模拟满窗口用量**，即使未配置兜底或已关闭 `audit`。换包前请确认中转计量策略；不接受模拟用量时先切到 `block` 并确认保存，或暂不升级。此变更不新增管理接口或依赖。

1. **旧配置的 `audit: true` 升级后会直接开启原文采集。** 未确认继续采集时，换包前设为 `false` 并核实生效。检查 `session_header` 是专用的非认证业务头；新版拒绝以 `X-Management-Key` 作为会话头。关闭旧页面，停用插件并确认旧实例退出。停用期间不拦截；重配置失败时旧实例可能仍在服务。
2. 备份旧版插件、配置和数据库（含必要的 WAL）。在线备份须用 SQLite 一致性备份。另行保管原 `index.key`、`audit.key`。旧 `operators.json` 和 `operator.token` 仅隔离保管供回滚，新版不再使用。
3. 只替换 `.so`，沿用原数据库、WAL 和匹配的两把数据密钥。不重建 `initialize`，不修改表结构、历史流水或密文。启用后核对版本、代次、摘要、注册及熔断状态。重新打开页面，确认采集状态符合预期、历史可读。

**回滚前**，在每个记住密码的浏览器配置和存储分区中，先用新版页面「退出并清除」，重新打开确认不再自动登录。旧版不会删除浏览器记录，再升级时可能恢复登录。

**回滚**：先关闭采集并核实，停用并确认实例退出。**换回旧包前删除 `warning_context_fallback`**，旧版拒绝未知配置键。恢复旧版插件、配置（保持 `audit: false`）及对应授权文件，复核旧权限后启用。保留当前库、标记、WAL 和匹配密钥，不用旧备份覆盖新增流水。回滚不能撤销已发生的原文访问、快照清理或中转计量。

## 管理与审计

通过可信 HTTPS 或本机回环隧道，在 CPA 插件页打开 **Session Guard**。密码是 CPA 管理密钥，不是推理 API Key、`index.key` 或 `audit.key`。不要把密钥写入 URL 或日志。公开资源只有静态页；每次管理请求都由 CPA 鉴权。

### 记住密码与自动登录

默认不勾选，密钥只留在本页内存。勾选「在此浏览器记住密码并自动登录」后，只有手动连接且首次查询成功才保存。保存失败不影响本次连接。

**仅在本人独占设备且信任整个站点、浏览器和扩展时勾选。** 页面把 AES-256-GCM 密文和不可导出的加密密钥一起存入浏览器 IndexedDB，不写入插件数据卷。同源脚本（包括其他插件或复用隧道端口的服务）仍可解密；能使用此浏览器的人也能登录。管理密钥的权限不限于本插件。

- **重开**：在同一浏览器配置、同源（协议、主机、端口相同）且同一存储分区下，新打开的页面（含同源 iframe）有记录时只尝试自动连接一次。无痕模式可能不保留记录，嵌入页与独立页可能分区。存储或加密不可用时请手动连接。
- **失败**：记录损坏或已记住的密钥被拒（401/403）时，页面尝试清除对应记录，请手动连接。网络超时、插件未就绪或重载时保留记录，本页不自动重试。
- **更换管理密钥前**，先在各浏览器中退出并清除旧记录，关闭其他插件标签页。多个旧标签同时恢复可能连续触发认证失败，导致 CPA 暂时限制该 IP 登录。
- **清除**：离页只清内存。要忘记密码，点「退出并清除」或登录页的「清除已记住的密码」，并关闭其他插件标签页。若无法确认清除，请在浏览器中清除此站点数据（也会删除 CPA 等应用的本地数据）。退出插件不撤销 CPA 管理密钥，不退出宿主，也不清除浏览器自带密码库。

### 审计流水与快照

- 流水列表只返回元数据，会话仅显示掩码。可按会话 ID 精确查询，也可按请求、模型、错误码、动作和时间筛选。
- **查看快照成功或失败均不新增插件流水，旧查看记录保留。** 读取、预览和保存设置仍记入流水，不区分个人。管理密钥泄露即可读取全部留存快照。
- 新详情标为业务原文快照（`capture_mode: original`），包含非认证业务会话 ID（`business_session_id`）。旧版脱敏快照仍可查看，不回填原文或会话 ID。原文指插件实际收到并通过检查的字段值，不是 HTTP 原包或完整历史。
- 仅为建标、重复拒绝和本地命中保存快照。可采集 system、developer、instructions、用户与助手消息、工具定义、调用和结果，保留可见文本的顺序和空白。未命中请求在限额内暂存，未确认策略失败则不入库。
- 输出仅保留可处理的完整公开内容和事件元数据。可解析的完成回调或 SSE 策略错误可含公开的 `type`、`message`、`param`，不保存原始错误串。只有零散增量或未见输出时标缺；本地命中标记 `local_not_sent`。
- 不收集整组 HTTP 头，不外取附件或链接；排除认证数据、密钥、私有推理、可疑文本、不透明附件和不可信链接。请核对 `missing_fields` 和 `truncated`。自由文本检查可能漏掉秘密，也可能误排业务字段。
- **宿主日志不受插件加密保护。** 在 CPA v8.1.39 的隔离测试中，即使 `request-log: false`，非 commercial 模式的 4xx 错误文件仍可能含请求正文和会话头。即使启用 commercial 模式，宿主控制台仍可能输出上游错误消息。部署前应单独评估宿主和网关的日志权限、保留策略。
- SQLite 持久化标记、版本索引、事件和设置。会话索引和上下文指纹采用 HMAC-SHA-256；正文写入时用独立密钥 AES-256-GCM 加密，查看时自动解密。上下文指纹只用于去重，不参与拦截判定。
- 同一标记按规范化请求去重：A/B/A 只建两版，重复仅追加流水、更新计数，不覆盖首次错误或刷新创建时间。原文与旧版分开计版，升级后可能提前触发清理。全库默认上限 **1000** 份，按创建顺序清理最旧快照。下调上限须预览并确认。清理不删除标记、版本索引或流水，不因重试重建已清理的版本。
- 上限限制份数而非磁盘字节。标记和流水会持续增长，需监控磁盘。事务或存储错误可令运行中的插件对受保护请求返回 503；宿主跳过插件时不能保证阻断。

## 构建与发行

需要 Go、CGO、原生 GCC、`aarch64-linux-gnu-gcc` 和对应的 libc 开发头。以 [CI](.github/workflows/ci.yml) 的工具链为准。在干净的已提交工作树运行：

```sh
bash scripts/check.sh repo
bash scripts/check.sh go
bash scripts/package.sh build v0.1.0-alpha.4 "$(mktemp -d)"
```

集成测试使用 `CPA_BIN` 和 `GUARD_SO` 指定官方宿主与解包后的动态库，在禁外网环境运行 `go test -count=1 -v ./integration`。确认 `TestCPA8139` 未跳过，四种警告响应均取自非默认目录窗口，且命中不增加模拟上游调用。普通单元测试不代替宿主测试。

发行前另做浏览器验收。用临时浏览器配置、本机模拟管理端、合成密钥、空列表和实际 CSP，不记录认证头。记录浏览器版本、跨页通知支持和 iframe 分区行为。

- 首开无管理请求，默认未勾选；回车或点击只连接一次。未勾选、鉴权或首次查询失败均不新增记录。
- 勾选成功后检查 IndexedDB 仅存加密记录、密钥不可导出。刷新、重建同源 iframe、同配置重启浏览器后各查一次插件状态和列表；换端口或配置不恢复。
- 模拟损坏、401/403、超时、503、代次冲突、存储禁用或读写失败，核对清除、保留和提示；检查无痕模式、沙箱和不可信来源。
- 双标签页在连接或保存途中退出，确认旧请求不会恢复工作区、写回密码或误删新记录。离页保留记录，后退不显示旧数据，退出后重开不连接。回归分页、详情清理和设置预览、冲突及确认。
- 在隔离 CPA 面板的真实 iframe（1920×1440、2560×1440、窄屏）和独立页，直接点击「退出并清除」中心，确认记录清除、重开不自动登录。切换模式、预览、取消及保存后重读，确认仅警告模式显示模拟用量提示。

推送版本标签触发 [Release](.github/workflows/release.yml)。带预发行后缀的版本标记为预发行版。产物包含源码、Linux amd64 和 arm64 动态库包及校验文件。arm64 交叉构建不代表在真机验证。

许可：[WTFPL v2](LICENSE)。
