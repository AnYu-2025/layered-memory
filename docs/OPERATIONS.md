# 备份、恢复与衰减操作手册

`layered-memory-backup` 面向能直接访问 SQLite 文件的本地操作者。它会保存所有用户的原始数据，包括隐藏的对话、权限字段和学迹私密内容。需要对外分享课程时请使用[课程导出](STUDYLEDGER.md)。

## 加密备份

在仓库根目录运行 `python -m pip install -e '.[backup]'`。安装开发依赖 `.[dev]` 也会安装加密扩展。直接在终端运行以下命令可隐藏口令输入，创建时需要输入两次。

```bash
layered-memory-backup create --db memory.db -o protected.lmb --encrypt
layered-memory-backup verify protected.lmb --encrypt
layered-memory-backup restore protected.lmb --to recovered --encrypt
```

- 定时任务可把 `--encrypt` 换成 `--password-file /secure/backup.key`。也可以用 `--password-file -` 从管道读取口令。文件只允许一行，最多 4096 字节，忽略行尾换行，保留其他空格。请限制文件权限，在 POSIX 上可使用 `chmod 600`。避免在命令行参数、日志和仓库中保存口令。
- Python 的 `create_backup`、`verify_backup` 和 `restore_backup` 都接受 `password=` 关键字参数。可传原始字节或 UTF-8 字符串。请使用随机生成的高强度口令并单独保管。**口令丢失后无法恢复**。
- 为兼容旧脚本，未传口令时创建明文 v1 归档，CLI 会在标准错误提示。读取明文旧归档时也省略口令选项。加密模式拒绝明文输入，密文缺少口令、口令不符、认证失败或加密依赖不可用时停止，恢复目录不会发布。
- 口令经 Argon2id 派生为 256 位密钥。AES-256-GCM 覆盖整个 ZIP，包括清单及库名。每次使用新随机盐和 nonce。加密文件仍暴露总长度。加密保护最终的归档，原始数据库、恢复后的数据库和受限临时空间中会有明文。请使用受保护的存储，并为历史副本设定清理期限。

## 自动备份与保留策略

先安装加密扩展，准备一个**可信、专用的本地目录**，把强随机口令单独保存在受保护的单行文件中。以下示例假定 `/srv/memory` 已存在，当前用户有权访问主库和口令文件。

```bash
layered-memory-backup auto --db /srv/memory/memory.db \
  --dir /srv/memory/backups --password-file /secure/backup.key
```

默认执行一次检查。首次立即创建，此后每隔 24 小时到期。到期时间依据已验证的归档清单，改变文件修改时间不会使备份提前或延后。每次输出一行 JSON，`created` 区分创建与跳过，`archive` 是目录内文件名，`due_in_seconds` 为下次到期还需等待的秒数。可用原来的 `verify`、`plan`、`restore` 直接读取归档，恢复不依赖调度器和目录索引。

持续运行可选以下任一方式。

- 前台进程加 `--watch`，每次到期重新读取口令文件并执行检查。可交由进程管理器启动，Ctrl+C 退出。发生错误时退出并返回 2，便于告警和按需重试。此模式不能用 `--password-file -`。
- 用 cron 或 Windows 任务计划程序定期运行一次检查，不加 `--watch`。建议触发频率高于备份频率，以便在停机后补做一份最新备份。以下 crontab 示例每小时检查一次，间隔至少 24 小时，需按实际安装位置修改绝对路径。

```cron
10 * * * * /opt/layered-memory/.venv/bin/layered-memory-backup auto --db /srv/memory/memory.db --dir /srv/memory/backups --password-file /secure/backup.key --interval-hours 24
```

安装软件不会注册系统任务。可用 `--interval-hours` 指定 1 到 876000 的整数。自动备份强制加密，先回读验证，再发布和登记。默认包含同名学迹库，新出现的旁路库会触发提前备份。自定义旁路库用 `--sidecar`，仅备份主库用 `--primary-only`。目录绑定规范路径、文件系统标识和备份模式。切换主库、恢复到新文件、改用另一旁路库或更换口令时请另建目录。旧目录用原口令单独管理。

### 预览和执行清理

默认不会自动删除文件。先查看 `prune` 的保留理由 `keep`、候选文件名 `remove`、候选总字节数 `bytes` 和 `plan_id`。

```bash
layered-memory-backup prune --dir /srv/memory/backups --password-file /secure/backup.key
```

| 参数 | 默认值 | 保护范围 |
| --- | ---: | --- |
| `--keep-last` | 7 | 最近 N 份，至少 1 份 |
| `--keep-daily` | 7 | 最近 N 个有备份的 UTC 日，每日最新一份 |
| `--keep-weekly` | 4 | 最近 N 个有备份的 ISO 周，每周最新一份，周一开始 |
| `--keep-monthly` | 6 | 最近 N 个有备份的 UTC 月，每月最新一份 |
| `--min-age-hours` | 24 | 创建时间距今不足 N 小时的全部备份 |

所有规则取并集。同一份可以满足多条规则，实际保留数量可能超过 `--keep-last`。日、周、月和最小年龄均可设为 0 以关闭对应规则。计数最多 100000，最小年龄最多 876000 小时。

如果 `manual_review` 含有文件名，说明这些候选归档有记忆或观测点，但与最新备份没有共同的记忆或来源。原地覆盖数据库也可能出现这种情况。无人值守清理会保留所有候选并返回错误。请先检查数据库来源并保留独立副本。手动执行计划会删除包括 `manual_review` 在内的全部 `remove` 条目。

确认后，复制预览中的计划 ID，使用相同目录、口令和策略执行。执行会重新验证归档和计划。文件、策略或保留结果改变后需重新预览。

```bash
layered-memory-backup prune --dir /srv/memory/backups --password-file /secure/backup.key \
  --execute --expect-plan '<plan_id>'
```

如需无人值守清理，在确认策略后将 `--prune` 加到 `auto` 命令。**这会直接执行删除**，只在新备份成功发布并登记后触发。以下示例每 6 小时备份，至少保留最近 12 份，日、周、月及最小年龄仍按默认值计算。

```bash
layered-memory-backup auto --db /srv/memory/memory.db \
  --dir /srv/memory/backups --password-file /secure/backup.key \
  --interval-hours 6 --keep-last 12 --watch --prune
```

### 目录安全与故障处理

- 使用支持硬链接、原子改名和进程锁的本地文件系统。仅让备份操作者写入，POSIX 建议目录权限 700。保留 `.lm-auto.lock` 和 `.lm-auto.json`。前者供进程互斥，后者记录来源指纹、文件名和密文摘要。索引本身未加密，不保存原始路径、口令或记忆正文。不要手工编辑索引或在运行期间移动文件。
- 每次检查会验证最近一份归档。清理前会完整验证所有登记的归档，耗时和读取量随归档总量增加。请预留同时容纳最新与一份较旧的数据库快照以及解密后 ZIP 的私有临时空间。手工副本、未登记文件和单库快照都不参与。认证失败、归档缺失、时间异常、可疑链接或索引异常会阻止清理。检查系统时钟、可用空间和文件权限。历史目录损坏时，先换新目录恢复备份，再单独核验旧档。
- 删除逐份执行，从最早的候选开始，先撤销登记，移动到同目录下的私有暂存区，重新检查文件身份和内容后才解除链接。**批量清理没有整体回滚**。操作中断时先检查 `.lm-retire-*`、`.lm-auto-*` 和未登记文件。保留异常文件，用 `verify` 确认内容后再处置。清理失败时新备份可能已经发布，下一次跳过备份时不会重试删除，可另行预览 `prune`。
- 删除文件无法保证物理擦除，快照、离线盘、镜像或云同步中的其他副本需分别处理。至少保留一份独立的可恢复副本，定期演练恢复。

## 健康检查、恢复演练与失败告警

下列命令沿用上面的加密扩展、专用目录和单行口令文件。`auto --drill` 负责生成和演练每一份新备份。另用独立的计划任务运行 `health`，这样备份进程停止后，仍有任务能发现归档过期。

### 演练真实恢复

```bash
# 首次立即创建，尚未到期时补做本次归档缺少的演练
layered-memory-backup auto --db /srv/memory/memory.db --dir /srv/memory/backups \
  --password-file /secure/backup.key --drill --alert-dir /srv/memory/alerts

# 强制重新演练最新登记的归档，更新该目录的演练记录
layered-memory-backup drill --dir /srv/memory/backups --password-file /secure/backup.key

# 单独演练指定的加密副本，不依赖目录索引，也不会更新目录的演练记录
layered-memory-backup drill --archive /mnt/offline/protected.lmb --password-file /secure/backup.key
```

- 持续运行时将 `--drill` 加到 `auto --watch` 或原有定时任务。使用 `--prune` 时，先发布并登记新备份，演练成功后才执行保留策略。演练失败会返回 2 并保留新旧副本。未到期再次运行 `auto --drill` 会重试未完成的演练，跳过创建的轮次仍不会执行清理。正常退出或启动失败后，需由调度器再次触发。若只需要独立周期演练，可以定期运行 `drill --dir`。
- 演练复制并验证密文，在私有临时目录实际运行恢复，复核数据库字节、完整性、表结构和双库配对，运行深度诊断。随后在恢复副本中执行建表、写入、读回和事务回滚，确认测试表已经消失。诊断错误会阻止通过，警告数量见 `doctor_warnings`。报告还包括 `has_study`、`checks` 和 `duration_ms`。演练不连接在线库，也不提供用演练副本替换在线库的选项。
- 整个过程使用受保护的系统临时空间，峰值需容纳一份密文、一份解密 ZIP、恢复的数据库及其日志。正常完成或抛出异常时清除演练目录。进程被强杀或机器断电后要核查系统临时目录中遗留的 `lm-drill-*`，其中可能含有明文。
- 目录演练在 `.lm-drill.json` 写入正在尝试的归档名与密文摘要，完成时间先置空。成功后才记录 UTC 完成时间。即使重试前曾经通过，中途失败的强制演练也不能沿用先前的成功状态。回执和索引都需要本地写权限保护。损坏或外来文件会阻止更新，先离线检查并移走异常回执，再运行 `drill --dir`。单次成功只说明该份备份在当前环境可恢复，切换在线库之前仍需进行下文的隐私风险预检。

### 健康检查

```bash
layered-memory-backup health --dir /srv/memory/backups --password-file /secure/backup.key \
  --max-age-hours 30 --min-copies 1 --min-free-mib 1024 --require-drill \
  --alert-dir /srv/memory/alerts
```

`health` 持目录锁逐份验证登记的密文和数据库。检查不会初始化目录、修复索引、补做演练或删除文件。任务应与长时间的创建和清理错开。锁冲突会产生 `lock_unavailable`，稍后重试。验证大目录会读取全部归档，并临时解密单份归档。建议按数据量选择检查频率。

| 选项 | 默认 | 判定条件 |
| --- | --- | --- |
| `--max-age-hours` | 30 | 最新有效归档的年龄不得超限，取值 1 到 876000，按验证过的创建时间计算 |
| `--min-copies` | 1 | 至少需要的有效归档数，取值 1 到 100000 |
| `--min-free-mib` | 0 | 备份所在卷的可用 MiB 下限，不包含其他卷上的临时空间 |
| `--require-study` | 关闭 | 最新登记的归档必须包含学迹库，且至少有指定数量的有效双库副本 |
| `--require-drill` | 关闭 | 最新登记的归档必须验证通过，且演练回执匹配该归档和密文摘要 |

报告使用 `status` 和 `issues` 概括结果。即使 `verified` 达到阈值，某个已登记的文件缺失、损坏或无法解密也会判定异常。`latest_verified_at`、`latest_age_seconds` 和 `latest_has_study` 描述最新的**有效**副本。若最新登记项损坏，`latest_unverified` 会提示异常，`drill_current` 为假。常见处置如下。

| 问题代码 | 检查项 |
| --- | --- |
| `stale`、`clock_rollback`、`insufficient_copies` | 检查调度器、系统时钟、有效副本数量和保留策略 |
| `archive_invalid`、`archive_missing`、`archive_changed` | 检查口令、加密扩展、文件权限和存储完整性，保护其他有效副本 |
| `study_required`、`drill_required` | 检查旁路库配置，按需对最新归档执行演练 |
| `low_space`、`space_unavailable` | 检查备份卷可用空间，扩容或先预览保留策略 |
| `repository_unavailable`、`index_missing`、`index_invalid`、`repository_changed` | 核查挂载点、索引和目录并发修改情况 |
| `unregistered_archives`、`temporary_entries` | 核查未登记归档或中断残留，仅报告数量，不会递归扫描或自动接管 |

### 告警与退出码

运行 `create`、`auto`、`prune`、`drill` 或 `health` 失败时，标准错误会输出 JSON 事件。其他备份子命令也可显式配置以下通道。健康检查发现异常时，标准输出仍会保留完整的检查报告。事件只含固定的 `event`、`operation`、`code` 和 UTC `timestamp`，不包含归档路径、账号、口令或原始异常。

- `--alert-dir /srv/memory/alerts` 每次失败写入独立的 `lm-alert-*.json`，可由本地监控读取。父目录必须存在，目录与数据库、备份目录、恢复目标和凭据路径分开。POSIX 上使用当前用户专有目录（700），新文件权限为 600。请另行安排告警记录的保留周期。
- `--alert-webhook-file /secure/backup.webhook` 从私有单行文件读取 HTTPS 地址（ASCII，最多 4096 字节）。不要把包含令牌的地址放在命令行。POSIX 文件应归当前用户所有、权限为 600。Windows 依赖目录和文件的访问控制列表。该选项会向指定地址直接 POST 相同的 JSON，校验证书，套接字超时 5 秒，不读取代理配置、不跟随重定向，仅接受 2xx。未配置时不会联网。
- 两个选项可以同时使用。每个通道尝试一次，失败时会向标准错误报告 `alert_delivery_failed` 和通道名，原任务的失败退出码保持不变。建议把本地告警目录放在独立可用的卷，避免备份盘满时同时失去本地告警。需要跨轮次重试和去重时可使用下方的持续监控命令。
- 退出码 0 表示成功或正常跳过，1 表示健康检查发现问题，2 表示命令执行或配置失败，130 表示用户中断。参数语法错误在解析阶段退出，不触发投递。原有的 `plan --fail-on-risk` 仍用 1 表示预检发现风险。进程未启动、被强杀或主机离线时不能自行告警，需由独立监控检查任务是否按时完成。

下例每两小时独立检查一次，适合默认 24 小时间隔的备份任务。请替换实际路径。初次接入告警时，可先在临时测试目录中提高 `--min-copies`，验证不健康报告及本地事件，确认后再添加外部通道。

```cron
40 */2 * * * /opt/layered-memory/.venv/bin/layered-memory-backup health --dir /srv/memory/backups --password-file /secure/backup.key --require-drill --alert-dir /srv/memory/alerts
```

## 持续监控与恢复通知

日常巡检可以把定时任务中的 `health` 换成 `monitor`。两者使用同样的归档验证和健康阈值。`health` 适合即时诊断。`monitor` 跨进程保存检查结果，根据连续异常和正常次数决定何时通知。建议为一个备份目录只运行一套持续监控，避免重复计数。

```bash
# 每小时检查一次，确认最近一份备份通过了恢复演练
layered-memory-backup monitor --dir /srv/memory/backups \
  --state-dir /srv/memory/monitor --password-file /secure/backup.key \
  --alert-dir /srv/memory/notices --require-drill --max-age-hours 30 \
  --fail-after 2 --recover-after 2 --remind-hours 24 --watch --check-minutes 60

# 只读查看上一次检查和积压通知，不读口令，不检查备份，也不投递
layered-memory-backup monitor-status --state-dir /srv/memory/monitor
```

使用 cron 或任务计划程序时，删去 `--watch --check-minutes 60`，每次触发检查一轮。常驻模式每轮结束后等待 1 到 1440 分钟，默认 60 分钟，每次重新读取口令文件。监控进程与备份任务分开运行，避开集中读写时段。如果自动备份可能与检查重叠，可给 `auto` 加上 `--lock-wait-seconds 60`，允许它等待目录锁，范围 0 到 300 秒，默认 0。监控本身遇到备份目录正忙时记作一次 `lock_unavailable`。

### 如何判断是否需要处理

| `phase` | 含义 | 默认通知行为 |
| --- | --- | --- |
| `healthy` | 当前正常，未处于故障中 | 首次正常时静默。已确认故障连续两次检查正常后发出一次 `backup_recovered` |
| `failing` | 检查异常，尚未达到故障阈值 | 暂不通知。下一次正常就清零 |
| `open` | 故障已确认 | 连续两次异常产生 `backup_failure`，持续异常时每 24 小时至多产生一次 `backup_reminder` |
| `recovering` | 检查恢复正常，仍需后续确认 | 再次异常会回到原故障，沿用原来的提醒时间，不重复发送首次故障通知 |

`--fail-after` 和 `--recover-after` 各接受 1 到 1000，单位是检查次数。设为 1 可在首次发现异常或恢复时立即通知。`--remind-hours` 范围为 0 到 876000，0 关闭提醒。检查延迟不会一次补发多条提醒。口令文件缺失或格式错误也会计入连续异常，问题代码为 `credentials_failed`。时钟回退到上次检查之前时，监控会停止更新并报告 `clock_rollback`。

输出为 JSON。`health` 反映本轮实际检查，`phase` 反映历史状态，`event` 是本轮新产生的通知类型，无新通知时为 `null`。`pending` 是尚未完成全部投递的事件数，`pending_by_channel` 分别显示标准错误、本地目录和 Webhook 的积压。`last_check`、`opened_at`、`last_alert` 和 `oldest_pending_at` 使用 UTC Unix 秒，没有对应时间时为 `null`。可用独立调度器检查 `last_check` 是否停止更新。

- 单次 `monitor` 返回 0 表示正常且无积压。返回 1 表示本轮异常或仍在确认恢复。返回 2 表示有投递积压，或监控配置、时钟、状态存储出现错误。常驻模式在健康异常和一般投递失败后继续检查。遇到无法安全继续的错误则输出 `monitor_failed` 并退出。Ctrl+C 返回 130。
- `monitor-status` 默认成功读取时返回 0，故障情况见 JSON。无状态、状态损坏或无法取得锁时返回 2。可按下文设置超时检查或严格退出码。

`monitor`、`monitor-status` 和 `monitor-retry` 的 `--lock-wait-seconds` 指监控状态锁，范围 0 到 300 秒，默认 0。检查和投递期间都会持有这把锁。建议给独立查询设置短暂等待，并把长时间的批量补发安排在两次巡检之间。如果锁正在被占用，单次命令等待到期后返回 2。常驻 `monitor --watch` 会在首次遇到竞争时输出 `monitor_deferred`，随后每隔 30 秒重试，直到取得锁。推迟期间不计入连续失败次数，也不更新上次巡检时间。权限错误或锁文件被替换等情况仍会中止。

### 超时检查与补发

用独立调度器定期运行下面的命令。假设每小时检查一次备份，为检查本身和调度延迟留出 30 分钟，通知积压允许两小时。整个查询只读取本地状态，不需要备份口令、归档或网络。

```bash
layered-memory-backup monitor-status --state-dir /srv/memory/monitor \
  --max-check-age-minutes 90 --max-pending-age-minutes 120 --lock-wait-seconds 10
```

| 选项 | 何时返回 1 |
| --- | --- |
| `--max-check-age-minutes N` | 距上次完成巡检严格超过 N 分钟，或系统时间早于上次巡检 |
| `--max-pending-age-minutes N` | 队列中最早的事件已等待超过 N 分钟，或系统时间早于上次巡检 |
| `--fail-on-error` | 任一已配置的超时条件成立、时钟回退、故障尚未解除、连续异常未达阈值或仍有待发事件 |

两种时限可以独立使用，接受 1 到 5256000 的整数。只关注监控进程是否持续运行时，单独使用 `--max-check-age-minutes`。此时即使备份有故障，只要巡检按时运行且时钟正常，命令也返回 0。退出码 2 始终表示无法完成查询，外部任务也应告警。

JSON 中的 `check_age_seconds` 和 `oldest_pending_age_seconds` 分别表示上次巡检和最早待发事件距今的秒数，无积压时后者为 `null`。`check_overdue`、`delivery_overdue` 和 `clock_rollback` 是本次查询计算的结果。时钟回退时负数截为 0。查询不改变原始状态，之前的 `phase` 仍可能是 `healthy`，请结合本次 `status` 判断。

加 `--format prometheus` 可向标准输出写入 Prometheus 文本指标，不会启动 HTTP 服务。指标以 `layered_memory_backup_monitor_` 开头，包含检查时间、连续成功与失败次数、故障阶段及各投递通道的积压量。无积压时 `oldest_pending_age_seconds` 输出 0。使用文件采集器时，先写同目录临时文件，确认退出码为 0 或 1 后再原子替换。返回 2 时保留旧文件并告警。

采集任务也可能停止更新文件。以下 PromQL 使用最后巡检的实际时间判断是否超过 90 分钟，并检查指定实例的指标是否缺失。请将 `instance` 换成实际采集标签。

```promql
(time() - layered_memory_backup_monitor_last_check_timestamp_seconds{instance="memory-host:9100"} > 5400)
or absent(layered_memory_backup_monitor_last_check_timestamp_seconds{instance="memory-host:9100"})
```

通知目标恢复后，可独立重试积压事件。以下示例与本节开头的常驻命令使用相同的目录、通道、健康阈值和通知策略。设置过非默认参数时要一并传入，包括 `--require-drill` 和 Webhook 配置路径。无需提供备份口令或停止常驻进程。

```bash
# 预览每个通道本轮最多可处理的通知数
layered-memory-backup monitor-retry --dir /srv/memory/backups \
  --state-dir /srv/memory/monitor --alert-dir /srv/memory/notices --require-drill

# 核对目标后执行，每个通道最多尝试 8 条
layered-memory-backup monitor-retry --dir /srv/memory/backups \
  --state-dir /srv/memory/monitor --alert-dir /srv/memory/notices --require-drill \
  --limit 8 --execute
```

预览不会写入状态或发送通知，读取成功返回 0。`pending_before` 是原有事件数，`eligible_by_channel` 是各通道本轮最多可处理的数量，`delivered_by_channel` 是实际确认数。`--limit` 接受 1 到 64 的整数，默认 8。各通道按原顺序处理，遇到失败时只暂停该通道。每次确认后保存进度。执行后队列为空返回 0，仍有积压返回 2，包括达到单轮上限的情况。可再次执行，已确认的通道不会重新投递。

补发不会重新扫描归档、刷新 `last_check`、改变连续计数或解除故障。命令拒绝创建缺失的状态，遇到配置不匹配、状态损坏或待发事件的检查时间晚于系统时间时停止投递并返回 2。切换 Webhook 接收端前请先确认当前文件内容和积压情况。

### 通知重试与状态安全

`monitor` 先把事件写入私有状态目录，随后按通道独立投递。默认只写标准错误。可加 `--alert-dir` 和 `--alert-webhook-file`，权限要求同上。每个事件仅含固定的 `operation`、`event`、`event_id`、UTC `timestamp` 和问题代码列表 `issues`。其他子命令的即时告警仍按原方式单次投递，不会加入此队列。

- 失败的通道在下一轮按顺序补发。每个通道每轮最多尝试 8 条，遇到失败就暂停该通道，其他通道继续。通知投递时会释放备份目录锁，只持有监控状态锁。队列最多保留 512 条未完成事件。达到上限会先尝试补发，仍无法保存新事件时报 `queue_full`，不会覆盖旧通知。
- 交付后、保存回执前若进程崩溃，可能重复投递同一个 ID。本地文件使用固定的 `lm-alert-<event_id>.json`，只认可内容一致的已有文件。Webhook 会发送同值的 `Idempotency-Key` 请求头。请在接收端按此键去重。更新同一配置文件中的 Webhook 地址后，积压事件也会发往新地址，切换目标前请先核对积压。
- 状态、备份和告警目录须彼此独立，凭据文件放在这些目录以外。父目录需预先存在。状态目录仅供当前操作者使用，POSIX 权限 700，Windows 使用受保护的 ACL。保留 `.lm-monitor.json` 和 `.lm-monitor.lock`。状态文件中保存故障计数、时间、配置指纹和未完成通知，不包含口令、Webhook 地址和数据库正文。不要手工修改或删除，丢失状态也会丢失积压通知与去重记录。
- 同一状态目录绑定备份目录、阈值、通知策略及通知目标路径。更换这些配置会报 `configuration_changed`。先用原配置完成积压投递，再为新配置选择新的状态目录。遇到 `state_unavailable` 时检查占用、权限和文件完整性。故障排查期间不要把原状态替换为空文件。

## 旧归档加密与口令轮换

`rekey` 读取已验证的备份，生成一份使用新口令的加密归档。它不需要访问原来的在线数据库。以下两条命令分别演示如何把明文旧归档升级为密文，以及如何更换密文归档的口令。

```bash
layered-memory-backup rekey legacy.lmb -o sealed.lmb
layered-memory-backup rekey sealed.lmb --encrypt -o rotated.lmb
```

第一条命令会要求输入两次新口令。第二条命令会先询问当前口令，再要求确认新口令。自动化脚本可用 `--password-file` 提供旧口令、`--new-password-file` 提供新口令。只有其中一个可以使用 `-` 从标准输入读取。明文输入请省略旧口令选项。

工具会核对输入归档、数据库及其配对关系，写出新密文并再次读取校验，最后发布到新路径。归档保留原备份时间、清单和数据库字节，不能覆盖已有文件。新口令不能为空或与旧口令相同。**旧归档保持原样**，旧口令仍能打开它。轮换完成后请按保留策略处理旧归档及其副本。

### 确认替代件后清理手工旧归档

`retire` 只针对明确指定的旧归档。以下示例先将明文升级为密文，再预览、审核和执行。最后一条会删除原文件。

```bash
layered-memory-backup rekey original.lmb -o replacement.lmb --new-password-file /secure/new.key
layered-memory-backup retire original.lmb --replacement replacement.lmb --new-password-file /secure/new.key
layered-memory-backup retire original.lmb --replacement replacement.lmb --new-password-file /secure/new.key \
  --execute --expect-plan '<plan_id>'
```

原件已加密时，三条命令都加上 `--password-file /secure/old.key` 或 `--encrypt`。新旧口令必须不同。两份文件必须相互独立，清单完全一致，替代件必须能以新口令解密且通过数据库验证。工具拒绝 `lm-auto-` 前缀的托管名称、软链接和多重硬链接。请单独保护替代件，勿在执行期间移动或改写两份文件。

## 选择和恢复托管备份

自动备份保存在专用目录中。需要恢复时，先列出恢复点，再针对一份归档预演。以下命令均需要加密扩展和备份口令文件，支持 `--password-file -` 从标准输入读取口令。可用 `--lock-wait-seconds 30` 等待自动备份释放目录锁，范围 0 到 300 秒，默认 0。

### 找到故障前的恢复点

```bash
layered-memory-backup points --dir /srv/memory/backups \
  --password-file /secure/backup.key --limit 5
```

`points` 按时间从新到旧列出已经登记的归档。默认检查 20 份，`--limit` 允许 1 到 1000。指定 `--at-or-before '2026-12-18T09:30:00+08:00'` 可以查看该时刻及以前的恢复点。请用实际时间替换示例值，保留秒和时区，可带 1 到 6 位小数秒，UTC 可写为 `Z`。选择粒度是一整份备份，两次备份之间的写入无法逐笔回放。

| 输出 | 如何判断 |
| --- | --- |
| `registered`、`matching`、`verified` | 目录登记总数、符合截止时间的总数、本次展示且验证通过的数量。全目录健康检查请使用 `health` |
| `point_id`、`created_at` | 恢复点 ID 和登记的 UTC 时间。验证通过时，时间已和解密后的清单核对 |
| `has_study`、`drill_current` | 是否包含学迹旁库、是否有匹配最新登记点的有效演练回执。旧点不继承最新点的回执 |
| `status`、`issue` | 单行成功时为 `ok` 和 `null`。失败行保留在原位，`has_study` 为 `null`。检查 `archive_missing`、`archive_invalid`、`archive_changed` 或 `clock_rollback` |

口令错误也可能导致 `archive_invalid`。先核对口令、目录及文件，再判断是否损坏。缺少加密扩展时报告 `encryption_unavailable`。只读取已登记的文件，未登记归档请单独处理。目录索引丢失时可对可信的单个归档使用 `verify`、`plan` 和 `restore`。

### 预演与执行

下例从列表中复制一项 `point_id`，对照现用库预演，要求包含学迹旁库。默认旁库路径会自动发现；自定义旁库需加 `--sidecar`。

```bash
layered-memory-backup recover --dir /srv/memory/backups --password-file /secure/backup.key \
  --point-id '<point_id>' --against /srv/memory/memory.db --require-study \
  --to /srv/memory/recovered
```

- 不指定恢复点时选最新登记点。也可把 `--point-id '<point_id>'` 换成 `--at-or-before '<带时区的时间>'`。两种选择方式互斥。若选中的归档缺失、损坏、时间异常或不满足要求，命令会停止。需要改用旧点时，请重新选点并预演。
- 查看 `created_at`、`is_latest`、`database_bytes`、`has_study` 和 `drill_current`。如需强制要求当前有效的演练回执，预演和执行都加 `--require-drill`。没有有效回执时会报告 `drill_required`。
- 查看 `comparison.changes`、`comparison.risks` 及顶层 `blockers`，核对受影响的记录和删除请求。发现会恢复已遗忘的记忆、丢失删除标记或逆转权限等风险时，执行会被阻止。现用库确已丢失时可省略 `--against` 和 `--sidecar`。此时 `comparison` 为 `null`，**无法自动检测备份之后的删除、擦除和权限变更**，切换前必须另行核对。

确认 `blocked` 为 `false` 后，使用同一组参数和本次报告的**顶层** `plan_id`，不要使用 `comparison.plan_id`。执行时会重新验证归档和现用库。

```bash
layered-memory-backup recover --dir /srv/memory/backups --password-file /secure/backup.key \
  --point-id '<point_id>' --against /srv/memory/memory.db --require-study \
  --to /srv/memory/recovered --execute --expect-plan '<顶层 plan_id>'
```

恢复计划绑定目录索引、选点条件、归档文件、演练回执、目标路径及父目录、检查要求和现用库比较结果。新增自动备份、清理旧点、替换归档或更换目标等操作可能使计划失效。遇到 `recovery_plan_changed` 时重新预演。执行成功后 `executed` 为 `true`。先检查新目录中的副本，核对应用数据，再自行切换服务。命令不会切换正在运行的应用，也不会覆盖现用库。

两条命令的退出码 0 表示所列点全部验证通过、预演无阻断或执行成功。退出码 1 表示列表无匹配、存在失败行或预演发现阻断。退出码 2 表示无法完成操作，例如目录不可用、没有可选点、计划过期或执行被拦截。运行期错误会向标准错误输出脱敏事件，可加 `--alert-dir` 和 `--alert-webhook-file`。命令语法错误只报告 `invalid_arguments`，可用对应的 `--help` 检查选项。

### 恢复目录与空间

`recover` 要求备份目录之外的新目标，父目录必须已存在且不能是符号链接。预演在私有系统临时目录校验，执行会在目标父目录下的私有临时目录暂存密文和解包后的数据库。另需在系统临时目录给解密后的 ZIP 和可选的现用库快照预留空间。

`recover` 和 `restore` 都使用同一文件系统上的排他重命名，遇到已有目标（包括空目录）会停止。Linux 需要支持 `renameat2(RENAME_NOREPLACE)` 的系统库、内核和文件系统，macOS 需要 `renamex_np(RENAME_EXCL)`，Windows 使用系统重命名。缺少支持时会停止。请保持父目录私有、稳定并暂停同步工具。Linux 在 procfs 可用时通过打开的目录描述符定位暂存目录和清理文件。进程被强杀或目录被移动后，请检查原位置和移动后的目录是否遗留含明文的 `.lm-restore-*` 临时文件。

## 恢复前检查

如果仍有可读取的现用库，建议使用 `plan` 对比归档和现用库，再以 `--against` 和 `--expect-plan` 进行受保护的恢复。两次操作都需要提供归档的口令选项。自定义现用旁路库路径时，两次都传入同一 `--sidecar`。只需从灾难中恢复且没有可用的参照库时，原有的 `restore --to` 仍可使用，它仅检查归档本身，无法识别之后的删除请求。

| 报告项 | 如何判断 |
| --- | --- |
| `changes` | 从现用库切换到归档的影响。`*_added` 只在归档中存在，`*_missing` 只在现用库中存在，`*_changed` 表示双方都有但内容有差异 |
| `files_changed` | 数据库文件级别的差异。证据、用户偏好、其他扩展表或物理页布局变化也可能造成文件差异 |
| `risks`、`blockers` | 各项风险的计数及非零项名称，同一条数据可能触发多项风险。列表不包含记忆 ID、字段键、用户名称或正文 |
| `blocked` | 为 `true` 时，即使提供了相同计划 ID，受保护的恢复仍会拒绝执行 |
| `plan_id` | 绑定归档清单、数据摘要、参照库快照与比较结果。仅更换口令且数据库和清单不变时，计划 ID 可以保持不变 |

预检统计所有用户的记忆、字段、观测点、学习卡片、术语、复习计划和答题记录。它会拦截可能恢复遗忘记忆、清空过的摘要或字段、隐藏或擦除过的观测点、已遗忘或擦除的学迹卡片的操作。遗失删除标记、改变现有受保护字段或摘要的权限、切换记忆或观测点的作用域、两边旁路库有无不一致，以及两个非空库没有共同记忆或来源，也会阻止执行。旧归档缺少后来新增的普通记录时，只报告差异。切换前仍需评估这些记录的损失。

`plan` 成功生成报告时默认退出码为 0。加上 `--fail-on-risk` 后，存在阻止项时仍输出完整 JSON，但退出码为 1。输入错误、认证失败、计划已变或恢复被拒时退出码为 2。对比并不会锁定后续写入。若业务仍在写入，切换应用前应暂停写入并重新核对。校验反映现用库中可见的删除和权限标记，不能替代历史删除请求台账，也不会合并两份数据。

## 在临时目录演练

以下命令在同一个 Bash 会话运行，需要安装加密扩展。示例只在临时目录里生成演示口令文件，正式使用时请将口令放在独立的安全存储中。在演示库中，时间从第 0 天开始，预演时间固定在第 90 天。真实数据库请使用实际业务时间。

### 1. 创建样例并备份

```bash
work=$(mktemp -d)
cd "$work" || exit 1
layered-memory --db memory.db --owner u --session s --project p --now 0 record \
  --question "DNS port?" --answer 53 --source-key demo-dns \
  --summary "DNS port 53" --scope project --field protocol=UDP
umask 077
python -c 'import secrets; print(secrets.token_urlsafe(32))' > demo.key
layered-memory-backup create --db memory.db -o before.lmb --password-file demo.key
layered-memory-backup verify before.lmb --password-file demo.key
```

创建和验证成功时，命令返回同一份 JSON 清单。确认 `files` 列出的数据库、字节数和 SHA-256。样例只有 `memory.db`。在使用学迹的环境中，默认还会包含已存在的同名旁路库，例如 `notes.sqlite` 对应 `notes.study.db`。自定义路径请在创建时明确指定 `--sidecar /path/to/study.db`，文件缺失会报错。仅备份主库时使用 `--primary-only`，恢复后将缺少术语、学习卡片、作答和复习计划等信息。

**使用本版本学迹写入时支持在线备份。** 工具通过 SQLite 在线备份接口读取已提交的数据，包含 WAL 中尚未写回主文件的内容。备份先固定两份读快照，检查配对标记和并发提交，再复制数据库。遇到持续冲突时会安全退出，请稍后重试。若仍有旧版进程或外部工具分别写入两个文件，升级或备份前请先暂停这些写入。

也可在这个临时目录中演练一次口令轮换和受保护的恢复。此时库中还没有后面的衰减操作，预检应允许恢复。

```bash
python -c 'import secrets; print(secrets.token_urlsafe(32))' > next.key
layered-memory-backup rekey before.lmb -o rotated.lmb \
  --password-file demo.key --new-password-file next.key
layered-memory-backup plan rotated.lmb --against memory.db \
  --password-file next.key --fail-on-risk > check.restore-plan.json
cat check.restore-plan.json
```

查看报告后，在同一个临时目录里执行下列命令。

```bash
approved=$(python -c 'import json; print(json.load(open("check.restore-plan.json"))["plan_id"])')
layered-memory-backup restore rotated.lmb --to checked --password-file next.key \
  --against memory.db --expect-plan "$approved"
```

### 2. 只读预演

```bash
preview=$(layered-memory --db memory.db --owner u --session s --now 7776000 \
  decay --only-project p --dry-run)
printf '%s\n' "$preview"
```

本例有 1 条受影响的记忆，依次涉及字段、摘要和整条记忆，共 3 项操作。另有 1 个观测点会被隐藏。请检查以下内容。

| 输出 | 含义 |
| --- | --- |
| `now`、`project`、`session` | 预演使用的时间和范围。时间单位为秒 |
| `memory_count`、`action_count` | 有可见操作的记忆数及操作总数 |
| `actions` | 每项操作的记忆 ID、动作、目标和字段键。无字段值和摘要正文 |
| `point_count` | 预计新隐藏的观测点数。多条记忆关联同一观测点时只计一次 |
| `stage_count` | 要处理的阶段总数。即使没有字段可删，仍可能有阶段需要记录 |
| `plan_id` | 核对执行条件的标识。请和预演时间、范围一起使用 |

预演与执行都需要 `memory:decay_owner`。省略 `--only-project` 会覆盖该 owner 的全部作用域。全局参数 `--project` 不限制衰减。在 `--only-project p` 下处理项目 p 和该项目的会话记忆，排除 user 记忆。再加 `--only-session s` 则仅处理该项目下的会话 s。

### 3. 核对后按计划执行

确认范围、影响和备份后再运行这一段。执行会删除演示库中的记忆内容。

```bash
at=$(python -c 'import json,sys; print(json.load(sys.stdin)["now"])' <<< "$preview")
plan=$(python -c 'import json,sys; print(json.load(sys.stdin)["plan_id"])' <<< "$preview")
layered-memory --db memory.db --owner u --session s --now "$at" \
  decay --only-project p --expect-plan "$plan"
```

`--now` 位于 `decay` 之前。若执行时的范围、时间、相关记忆版本或计划内容已变化，命令会以退出码 2 拒绝提交。请重新预演并核对。不要用省略 `--expect-plan` 的方式重试，直接调用 `decay` 会立即执行。预演要求已有的 v4 数据库，路径写错不会创建空库。

### 4. 检查衰减后的风险并验证演练副本

```bash
layered-memory-backup plan rotated.lmb --against memory.db --password-file next.key
layered-memory --db checked/memory.db --owner u --session s --project p --now 1 search DNS
```

预检现在应显示 `blocked: true`，包括 `forgotten_memories` 和 `missing_tombstones`。旧计划已失效，新计划也会因隐私风险被拦截。按样例的第 1 秒检索衰减前恢复的演练副本，应看到 `DNS port 53`。真实环境请用合适的业务时间、权限和课程抽查记录及复习进度。恢复保留原有时间戳，在今天已过期的内容仍会遵循过期规则。确认无误后，再将应用的数据库路径切换到新目录。

## 双库错配与恢复

学迹写入通过 SQLite `ATTACH` 把主库和旁路库放在同一事务中。首次联合写入时，两库各自创建 `memory_pair_state` 辅助表。每次有变更的联合事务使用同一个新标记。旧库在首次联合写入前没有标记，工具仍执行适用的表结构、卡片归属和复习计划检查，无法追溯过去的提交。

SQLite 回滚日志模式支持跨文件原子提交。WAL 模式仅保证每个文件独立的崩溃原子性。断电若导致两份文件停留在不同提交，后续联合写入、工作台快照、出题、双库备份和恢复会拒绝错配。标记只追踪本版本的联合事务，不能代替文件完整性校验。

1. 先运行 `layered-memory doctor --db memory.db --json`。默认旁路库存在时查看 `study.pair`，自定义路径请用 `create --sidecar` 明确指定。发现错配时保留原文件及 SQLite 日志。
2. 从同一份可信备份恢复到新目录，验证学习卡片、日志和到期计划后再切换应用路径。请勿通过手工修改标记让检查通过。
3. 已配对的主库若找不到旁路库，默认备份会拒绝继续。仅在明确放弃学迹历史时使用 `create --primary-only`，它只在临时副本中移除配对标记。原库不变，恢复出的副本可以新建学迹库。
4. 独立的 `layered-memory snapshot` 命令仍创建明文、仅含主库的 `.tar.gz`，保留原有配对标记。恢复这类快照后须另行提供同一次联合提交的旁路库。若需要从该主库重新建立空学迹库，可显式创建并恢复 `--primary-only` 备份。

## 存储与校验边界

- 备份文件和恢复目录必须使用新名称，父目录需要已经存在。归档在同一文件系统中通过硬链接发布，文件系统需支持硬链接。恢复先在临时目录完成校验，再将目录改名。恢复后的文件名固定为 `memory.db` 和可选的 `memory.study.db`，与原始路径无关。
- 内层格式 `layered-memory.backup.v1` 使用未压缩 ZIP。加密封装 v1 的单个 ZIP 长度上限为 64 GiB 减 32 字节。创建时需为数据库快照和归档同时预留空间。验证加密归档需要为解密后的 ZIP 和完整数据库预留临时空间。恢复预检还会创建现用库的私有临时快照。口令轮换会在发布前回读新归档，请为输入和验证副本预留空间。验证会检查成员名、清单、文件长度、摘要、SQLite 完整性、外键、主库身份与表结构，以及已有学习卡片的 owner 和记忆 ID 是否对应主库。
- 空旁路库或只有术语的旁路库缺少可核对的卡片。请人工确认来源。校验和只能帮助发现损坏，无法证明提供者的身份。仅验证和恢复来自可信来源的文件。
- 在原库执行遗忘、擦除或衰减不会修改已有备份。恢复旧副本可能带回之后删除的数据。切换前应重新处理备份日期之后的删除请求。
- 本地控制台与学迹页的手动衰减先展示预演结果。学迹默认限制在当前课程。确认前若其他页面推进时钟，请刷新并重新预演。没有提供下载原始备份的 Web 接口。
