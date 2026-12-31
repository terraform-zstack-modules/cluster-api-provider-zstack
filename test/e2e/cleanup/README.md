# 双平台验收后的测试资源清退

仅限获准永久清退的嵌套测试站点。此工具独立于控制器、Gateway 和验收驱动。正式验收仍须在 Delay 策略下独立证明原 VM 已 Destroyed、原根盘已 Deleted、无未决或无法解释的资源、保留库存不变。先关闭本轮观察窗口，封存原始审计、回执和台账，再清退。清退记录不得补作验收证据，失败轮次仍记失败。下一轮开始前重新核对主存储容量和保留库存，更新独立基线。

1. 在可信管理机上固定 CLI 配置和独占清退目录。目录使用解析后的绝对路径、0700 权限，所有轮次共用并永久保留意图文件，禁止复制到新目录重跑。只使用原站点具有完整可见性的管理身份，冻结并发资源变更。每个 VM 单独准备一个 0400 的私有 JSON 文件。字段 `Context` 只能是 `capz-cloud` 或 `capz-zsvirt`，`Endpoint` 为原 CLI 管理地址，`Zone` 和 `Image` 为原区域和镜像 UUID。`Receipt` 原样嵌入站点 `ActionReceipt` 的 CreateVM 回执，`Attempt` 原样嵌入已封存台账的对应轮次，包含 Members 和 Recovery。由独立审计任务按既有测试授权核对原件及站点，封存时在文件外提供整份文件的批准摘要 `sha256:<64 位小写十六进制>`。工具验证摘要和所选资源的关联，不替代独立审计或原台账回放。缺少原件时不可重造回执。
2. 独立清退任务在收到封存完成事件后逐个处理，沿用已授权的测试范围，无需人工二次确认。使用原始 `<Attempt.ID>.<Operation>.visible.json` 中的创建回执，以及封存台账 `Entries[].Attempt` 的完整记录。`VM`、`Root`、`Account`、`Task` 和 `Operation` 均为非全零的 32 位小写十六进制字符串。`Operation` 对应成员 `CreateID`。先预演，核对上下文、端点、区域、镜像、VM 与独占根盘、账户归属、无附加盘和快照。仅当返回 Preview 且已授权时显式执行第二条命令。工具仅提交单个 VM 的 Expunge，不独立删除磁盘，不调整全局策略。

   ```sh
   set -eu
   status=$(python3 retire.py "$SEALED_PLAN" --approved "$APPROVED_SHA256")
   case "$status" in
     Preview) python3 retire.py "$SEALED_PLAN" --approved "$APPROVED_SHA256" --execute ;;
     Absent)  printf '%s\n' "$status" ;;
     *)       exit 1 ;;
   esac
   ```

3. 写入前工具持久化独占意图文件。后续仅接受同一用户的 0600 普通意图文件，并核对原封存摘要。之后同一目录内该上下文和 VM 的调用仅按原 UUID 查询，即使传入 `--execute` 也不再提交。Absent 只表示原 VM 与根盘均已查无，仍须独立核实容量。Unknown（退出码 2）表示仍存在或无法确认，保留现场并用不带 `--execute` 的命令回查。Blocked（退出码 1）要求检查原始批准、CLI 可见性或库存差异。不得删除意图标记、扩大查询后批量清退或改用另一环境重试。

在隔离构建机本目录执行 `python3 -B -m unittest -v`。测试模拟 CLI，不连接管理端。
