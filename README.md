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

**升级前先关闭插件配置的 `audit` 并确认生效。** 旧版 `operators.json` 的 `audit: true` 不授权采集原文。缺少任一许可时，开启采集会导致新实例初始化失败；重配置失败时旧实例可能仍在服务。升级前复核所有 `view` 人员。

1. 备份配置、插件和已有数据。为本插件准备专用持久卷，不与其他插件共用。以下示例中，`GUARD_ROOT_HOST` 和 `GUARD_KEYS_HOST` 是宿主机上两个互不嵌套的绝对路径，分别存放数据根目录和密钥目录。容器内以 `CPA_SESSION_GUARD_ROOT` 指定根目录。
2. **仅全新安装**：停用插件，在私有工作目录设置并导出上述两个宿主机变量，以映射到 CPA 进程 UID 的用户运行一次（Linux、Python 3.9+，父目录须已存在）。将 `operator.token` 转移至密码管理器，不要放入挂载目录。已有实例应在停用后迁移原 `data` 和匹配的 `keys`，跳过初始化。

```sh
python3 - <<'PY'
import hashlib, json, os, secrets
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
token = secrets.token_hex(32)
with Path('operator.token').open('x') as f:
    f.write(token + '\n')
operator = dict(id='owner', sha256=hashlib.sha256(token.encode()).hexdigest(), view=True, admin=True)
with (keys / 'operators.json').open('x') as f:
    json.dump(dict(audit=False, original=False, operators=[operator]), f)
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

根目录、私有可写的 `data/` 和独立只读挂载的 `keys/` 均归 CPA 进程用户所有，目录 `0700`、文件 `0600`，不用符号链接。`data/initialize` 仅许可首次建库，成功后自动删除。**丢库后不要重建许可或重新生成密钥。** `data` 和 `keys` 分开备份。宿主和同 UID 的其他原生插件均在信任边界内。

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
```

5. `Session_id` 仅为示例。确认客户端稳定生成该字段、中间层保留该头且路由是可信单租户后，才设置 `active: true`。可用独立模拟上游验证首次失败、建标、再次请求上游计数不变。不要向真实服务重放失败请求。
6. **原文采集默认关闭。** 仅在确认业务会话 ID 不能用于认证，且已批准采集字段、查看者和保留量后，由运维在 `keys/operators.json` 顶层同时设置 `"audit": true` 和 `"original": true`，再将插件配置的 `audit` 设为 `true`。管理表单不能代替运维许可。

`operators.json` 仅在创建实例时读取。变更授权前先停用并确认旧实例退出，修改宿主机权限文件后重建插件实例并验证。只重载相同配置不会刷新授权。撤销采集时同时关闭插件配置的 `audit`；停止采集不会删除历史或撤销 `view` 权限。

**回滚**：先将该插件 `enabled` 设为 `false`，验证停用，再移出动态库。旧版不识别 `original`，回退前须关闭采集、移除该字段并重新审查 `view` 权限；旧界面可能将已有原文误标为脱敏快照。保留数据库、WAL 和独立密钥。不要用旧备份覆盖新增流水。在线备份请用 SQLite 一致性备份，不要只复制主库文件。

## 管理与审计

在 CPA 插件页打开 **Session Guard**。公开资源只有静态页面。请通过可信 HTTPS 或本机隧道使用，手动输入 CPA 管理凭据和独立操作员令牌。`operators.json` 存放令牌的 SHA-256（对 64 位小写十六进制字符串计算，不含换行），按操作员分别授权 `view` 查看正文和 `admin` 修改设置。不要把凭据写进 URL、日志或浏览器存储。

- 流水列表只返回元数据，会话仅显示掩码。可按会话 ID 精确查询，也可按请求、模型、错误码、动作和时间筛选。仅 `view` 可查看快照；`admin` 不附带查看权。插件记录查看成功及拒绝，留痕提交失败不返回正文。宿主鉴权拒绝的请求不会到达插件。
- 新详情标为业务原文快照（`capture_mode: original`），包含非认证业务会话 ID（`business_session_id`）。旧版脱敏快照仍可查看，不回填原文或会话 ID。原文指插件实际收到并通过检查的字段值，不是 HTTP 原包或完整历史。
- 仅为建标、重复拒绝和本地命中保存快照。可采集 system、developer、instructions、用户与助手消息、工具定义、调用和结果，保留可见文本的顺序和空白。未命中请求在限额内暂存，未确认策略失败则不入库。
- 输出仅保留可处理的完整公开内容和事件元数据。可解析的完成回调或 SSE 策略错误可含公开的 `type`、`message`、`param`，不保存原始错误串。只有零散增量或未见输出时标缺；本地命中标记 `local_not_sent`。
- 不收集整组 HTTP 头，不外取附件或链接；排除认证数据、密钥、私有推理、可疑文本、不透明附件和不可信链接。请核对 `missing_fields` 和 `truncated`。自由文本检查可能漏掉秘密，也可能误排业务字段。
- **宿主日志不受插件加密保护。** 在 CPA v8.1.39 的隔离测试中，即使 `request-log: false`，非 commercial 模式的 4xx 错误文件仍可能含请求正文和会话头。即使启用 commercial 模式，宿主控制台仍可能输出上游错误消息。部署前应单独评估宿主和网关的日志权限、保留策略。
- SQLite 持久化标记、版本索引、事件和设置。会话索引和上下文指纹采用 HMAC-SHA-256；正文采用独立密钥 AES-256-GCM 加密。上下文指纹只用于去重，不参与拦截判定。
- 同一标记按规范化请求去重：A/B/A 只建两版，重复仅追加流水、更新计数，不覆盖首次错误或刷新创建时间。原文与旧版分开计版，升级后可能提前触发清理。全库默认上限 **1000** 份，按创建顺序清理最旧快照。下调上限须预览并确认。清理不删除标记、版本索引或流水，不因重试重建已清理的版本。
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
