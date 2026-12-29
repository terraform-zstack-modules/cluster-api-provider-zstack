# ZSvirt 三轮离线验收

在独立的 ZSvirt 目录执行[预登记、轮次封存和离线回放](cloud-airgap.md)。复用同一判据和双端专项原件。计划、入口切换、诊断和每轮采集都使用本端数据。保留失败轮次的原始摘要和收尾审计，从上一次失败后重新累计连续三轮。

1. 核对批准索引中 zsvirt 的服务端版本、ZSphere SDK、管理包和管理盘、节点盘、镜像映射及模板。核对受限账号、连接和项目归属。只验证 L3BasicNetwork、EdgeKVM 和已实测的 UserData 通道。记录实际引导标签、授权边界及撤除前后的双侧读回。无法确认引导送达或稳定归属时停止放行。
2. 在每轮无额外缓存的新实例上核查公网隔离、冷启动、管理身份和首次业务 1+2。用本端原始 UUID 核对 Machine、Node 和 providerID，排除按地址推断。使用原客户端验证独立入口切换。核对三条跨节点路径、2→3→1、驱逐阻塞与恢复、缩容后的调度与业务复查及普通回收。保留两类镜像字节数、导入和就绪时间、启动峰值以及所有实例与专属根盘的对账。
3. 核查本端故障和五类诊断证据，按共享流程独立运行 replay.py。复核输入、测试结果和只追加台账后，使用独立批准的计划与回执摘要运行现场检查。

```sh
CAPZ_ZSVIRT_AIRGAP_DIR="$DIR" CAPZ_ZSVIRT_AIRGAP_PLAN_SHA256="$PLAN" \
CAPZ_ZSVIRT_AIRGAP_REPLAY_SHA256="$REPLAY" \
go test -count=1 -v -run '^TestZSvirtAirgapEvidence$' ./test/e2e/zsvirt
```

同时提供 Cloud 的三个环境变量可生成[双端对照报告](platform-support-matrix.md)。仅提供 ZSvirt 时，Cloud 显示未验证。仅运行 `TestSeparateConclusions` 可验证合成样例的隔离规则。跳过、缺失专项、合成结果或尚未签收的延迟指标均不能作为现场通过依据。

## 原生端口组的独立检查

用 `zsvirt-cli get port-groups` 确认目标交换机与子端口组，再按子组 UUID 查询 `zsvirt-cli get l3-networks -q uuid=<子组UUID>`。仅凭名称、Private 或 Enabled 无法判断能否给普通 VM 使用。系统网络会导致建机返回 `SYS.1006`，也不允许用户 VM 挂载。CAPZ 在 `system` 为 true、缺失或为 null 时拒绝网络授权。

单独验证时使用 `--port-group` 指定非系统业务组。核对 VM 运行状态、默认网络和 NIC 对应的端口组、交换机及二层网络。共享同一个二层网络并不会继承其他三层网络的地址池。业务端口组建机成功不能替代上述三轮验收，也不能证明 DHCP、UserData 或公网可达。清理临时组前先检查 NIC 占用，按资源 UUID 读回解挂结果，保留既有网络。
