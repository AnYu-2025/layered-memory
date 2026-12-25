# 备份、恢复与衰减操作手册

`layered-memory-backup` 面向能直接访问数据库文件的本地操作者。归档保存所有用户的原始数据，包含隐藏的对话、权限字段和学迹私密内容。**归档没有加密**。请限制目录访问权限，将备份保存在受保护的存储中，并为旧副本设定独立的清理期限。需要对外分享课程内容时，请使用[学迹的课程导出](STUDYLEDGER.md)。

## 在临时目录演练

以下命令在同一个 Bash 会话运行，需要安装本仓库的 Python 包。在演示库中，时间从第 0 天开始，预演时间固定在第 90 天。真实数据库请使用实际业务时间。

### 1. 创建样例并备份

```bash
work=$(mktemp -d)
cd "$work" || exit 1
layered-memory --db memory.db --owner u --session s --project p --now 0 record \
  --question "DNS port?" --answer 53 --source-key demo-dns \
  --summary "DNS port 53" --scope project --field protocol=UDP
layered-memory-backup create --db memory.db -o before.lmb
layered-memory-backup verify before.lmb
```

创建和验证成功时，命令返回同一份 JSON 清单。确认 `files` 列出的数据库、字节数和 SHA-256。样例只有 `memory.db`。在使用学迹的环境中，默认还会包含已存在的同名旁路库，例如 `notes.sqlite` 对应 `notes.study.db`。自定义路径请在创建时明确指定 `--sidecar /path/to/study.db`，文件缺失会报错。仅备份主库时使用 `--primary-only`，恢复后将缺少术语、学习卡片、作答和复习计划等信息。

**学迹备份前请暂停写入并等待正在进行的操作完成。** 工具通过 SQLite 在线备份接口读取已提交的数据，包括 WAL 中尚未写回主文件的内容。两个库会先分别建立读快照。若主库在此期间有提交，工具会重试，持续冲突则停止。一次采集或纠错可能分两次提交，两个快照仍有可能落在这两次提交之间。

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

### 4. 恢复并验证

```bash
layered-memory-backup restore before.lmb --to recovered
layered-memory --db recovered/memory.db --owner u --session s --project p --now 1 search DNS
```

按样例的第 1 秒检索，应重新看到 `DNS port 53`。真实环境请用合适的业务时间、权限和课程抽查记录及复习进度。恢复保留原有时间戳，在今天已过期的内容仍会遵循过期规则。确认无误后，再将应用的数据库路径切换到新目录。

## 存储与校验边界

- 备份文件和恢复目录必须使用新名称，父目录需要已经存在。归档在同一文件系统中通过硬链接发布，文件系统需支持硬链接。恢复先在临时目录完成校验，再将目录改名。恢复后的文件名固定为 `memory.db` 和可选的 `memory.study.db`，与原始路径无关。
- 格式 `layered-memory.backup.v1` 使用未压缩 ZIP。创建时需为数据库快照和归档同时预留空间。验证也需要临时空间存放完整数据库。验证会检查成员名、清单、文件长度、摘要、SQLite 完整性、外键、主库身份与表结构，以及已有学习卡片的 owner 和记忆 ID 是否对应主库。
- 空旁路库或只有术语的旁路库缺少可核对的卡片。请人工确认来源。校验和只能帮助发现损坏，无法证明提供者的身份。仅验证和恢复来自可信来源的文件。
- 在原库执行遗忘、擦除或衰减不会修改已有备份。恢复旧副本可能带回之后删除的数据。切换前应重新处理备份日期之后的删除请求。
- 本地控制台与学迹页的手动衰减先展示预演结果。学迹默认限制在当前课程。确认前若其他页面推进时钟，请刷新并重新预演。没有提供下载原始备份的 Web 接口。
