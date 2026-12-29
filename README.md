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
| `warning`（默认） | HTTP 200 普通助手消息；Chat SSE 以 `stop` 和 `[DONE]` 结束，Responses SSE 以 `response.completed` 结束。 |
| `block` | HTTP 400，JSON `error.code=session_flagged`。客户端仍可能重试本地请求。 |

默认提示：⚠️ This session has been flagged locally. Please compact the conversation context.

在隔离的 New API `v1.0.0-rc.53` 默认 OpenAI 渠道测试中，`gpt-*` 的 Responses 请求带 `prompt_cache_key` 时才透传 `Session_id`。Chat 未透传该头，部分模型的 system 还被改为 developer。无可信头时本插件不会拦截。部署前请用模拟请求验证自己的配置。

插件不生成工具调用或虚构 `usage`。中间代理可能自行估算用量。**完成回调异步执行**：插件无法停止 CPA 同一轮内部重试、追回在途请求，或保证看到被宿主吞掉、改写为文本的错误。超时、重载、熔断、请求过早重试或流已提交时也有覆盖缺口。不保证 WebSocket 或多实例一致性。

## 安装

从 [Releases](https://github.com/GDNDZZK/cpa-session-guard/releases) 下载同一标签的三个压缩包和 `SHA256SUMS`，执行 `sha256sum -c SHA256SUMS`，解压匹配 CPU 的 Linux 包。`v0.1.0-alpha.1` 只有源码，不能安装。

1. 备份配置和已有插件。准备持久化目录。默认根目录为 `/CLIProxyAPI/plugins/.session-guard`，可通过宿主进程环境变量 `CPA_SESSION_GUARD_ROOT` 指定绝对路径。先确认宿主运行用户及路径映射。
2. 在服务尚未启用该插件时，以 CPA 的运行用户**仅初始化一次**。以下示例在 Linux 上使用 Python 3，不输出密钥。请在私有工作目录执行，将 `operator.token` 转移至安全的密码管理器，不要放进插件目录。

```sh
python3 - <<'PY'
import hashlib, json, os, secrets
from pathlib import Path

os.umask(0o077)
root = Path(os.environ.get('CPA_SESSION_GUARD_ROOT', '/CLIProxyAPI/plugins/.session-guard'))
root.mkdir(mode=0o700)
keys, data = root / 'keys', root / 'data'
keys.mkdir(mode=0o700)
data.mkdir(mode=0o700)
for name in ('index.key', 'audit.key'):
    with (keys / name).open('xb') as f:
        f.write(secrets.token_bytes(32))
token = secrets.token_hex(32)
with Path('operator.token').open('x') as f:
    f.write(token + '\n')
operator = dict(id='owner', sha256=hashlib.sha256(token.encode()).hexdigest(), view=True, admin=True)
with (keys / 'operators.json').open('x') as f:
    json.dump(dict(audit=False, operators=[operator]), f)
(data / 'initialize').touch(mode=0o600, exist_ok=False)
PY
```

目录 `0700`、文件 `0600`，归 CPA 进程用户所有。`data/initialize` 是首次建库的许可，成功后自动删除。**不要在丢库后重建许可或重新生成密钥。** 将 `data` 和 `keys` 分开备份，优先单独只读挂载 `keys`。同权限宿主和其他原生插件均在信任边界内。

3. 将下列片段合并到现有配置，不要覆盖其他插件。先设置 `active: false`，将 `.so` 放入 `<plugins.dir>/linux/amd64/` 或 `<plugins.dir>/linux/arm64/`，确认管理端已注册且未熔断。不要同时保留多个未指定版本的副本。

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
```

4. `Session_id` 仅为示例。确认客户端稳定生成该字段、中间层保留该头且路由是可信单租户后，才设置 `active: true`。可用独立模拟上游验证首次失败、建标、再次请求上游计数不变。不要向真实服务重放失败请求。
5. 如需正文审计，先确认数据留存范围、操作员和密钥隔离满足要求，再将 `operators.json` 的 `audit` 及插件配置的 `audit` 均设为 `true`，重新加载并验证。只打开配置表单不能获得正文采集许可。

`operators.json` 仅在创建实例时读取。撤销权限或更换操作员时，先停用并确认旧实例不再服务，再修改权限文件并重新启用。撤销采集同时关闭配置里的 `audit`。只重载相同配置不会刷新授权；停止采集不会删除已有快照或撤销已有查看权限。

**回滚**：先将该插件 `enabled` 设为 `false`，验证停用，再移出动态库，恢复原配置。保留数据库、WAL 和独立密钥。不要用旧备份覆盖新增流水。在线备份请用 SQLite 一致性备份，不要只复制主库文件。

## 管理与审计

在 CPA 插件页打开 **Session Guard**。公开资源只有静态页面。请通过可信 HTTPS 或本机隧道使用，手动输入 CPA 管理凭据和独立操作员令牌。`operators.json` 存放令牌的 SHA-256（对 64 位小写十六进制字符串计算，不含换行），按操作员分别授权 `view` 查看正文和 `admin` 修改设置。不要把凭据写进 URL、日志或浏览器存储。

- 列表只查元数据，可按会话、请求、模型、错误码、动作和时间筛选。点击版本才解密，访问需留痕；宿主鉴权阶段被拒的请求不会到达插件。
- 开启审计后按可见字段构造脱敏快照，不主动收集认证头、凭据或隐藏推理。不下载外部引用。不可处理的附件、缺失或截断内容以清单说明。脱敏不能保证识别自由文本中的所有秘密，宿主与网关的日志策略也独立于插件。
- 流式输出仅收集可安全处理的完整公开文本与事件元数据，不保存未经脱敏的零散增量。快照反映插件实际收到的可见内容，不等于完整对话历史。
- **宿主日志不受插件加密保护。** 在 CPA v8.1.39 的隔离测试中，即使 `request-log: false`，非 commercial 模式的 4xx 错误文件仍可能含请求正文和会话头。部署前单独评估宿主和网关的日志权限、保留策略。
- SQLite 持久化标记、版本索引、事件和设置。会话索引和上下文指纹采用 HMAC-SHA-256；正文采用独立密钥 AES-256-GCM 加密。上下文指纹只用于去重，不参与拦截判定。
- 同一标记下每个不同的脱敏请求只保存一版。重复版本仅追加事件、更新计数，不刷新创建时间。快照全库默认上限 **1000**，按创建顺序清理最旧版本。下调上限须预览并确认。清理只删除快照，不删除标记、版本索引或流水，不因重试重建旧版。
- 上限限制份数而非磁盘字节。标记和流水会持续增长，需监控磁盘。事务或存储错误可令运行中的插件对受保护请求返回 503；宿主跳过插件时不能保证阻断。

## 构建与发行

需要 Go、CGO、原生 GCC、`aarch64-linux-gnu-gcc` 和对应的 libc 开发头。以 [CI](.github/workflows/ci.yml) 的工具链为准。在干净的已提交工作树运行：

```sh
bash scripts/check.sh repo
bash scripts/check.sh go
bash scripts/package.sh build v0.1.0-rc.1 "$(mktemp -d)"
```

集成测试使用 `CPA_BIN` 和 `GUARD_SO` 指定官方宿主与解包后的动态库，在禁外网环境运行 `go test -count=1 -v ./integration`。普通单元测试不代替宿主测试。

推送版本标签触发 [Release](.github/workflows/release.yml)。带预发行后缀的版本标记为预发行版。产物包含源码、Linux amd64 和 arm64 动态库包及校验文件。arm64 交叉构建不代表在真机验证。

许可：[WTFPL v2](LICENSE)。
