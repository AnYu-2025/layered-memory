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

## 旧归档加密与口令轮换

`rekey` 读取已验证的备份，生成一份使用新口令的加密归档。它不需要访问原来的在线数据库。以下两条命令分别演示如何把明文旧归档升级为密文，以及如何更换密文归档的口令。

```bash
layered-memory-backup rekey legacy.lmb -o sealed.lmb
layered-memory-backup rekey sealed.lmb --encrypt -o rotated.lmb
```

第一条命令会要求输入两次新口令。第二条命令会先询问当前口令，再要求确认新口令。自动化脚本可用 `--password-file` 提供旧口令、`--new-password-file` 提供新口令。只有其中一个可以使用 `-` 从标准输入读取。明文输入请省略旧口令选项。

工具会核对输入归档、数据库及其配对关系，写出新密文并再次读取校验，最后发布到新路径。归档保留原备份时间、清单和数据库字节，不能覆盖已有文件。新口令不能为空或与旧口令相同。**旧归档保持原样**，旧口令仍能打开它。轮换完成后请按保留策略处理旧归档及其副本。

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
