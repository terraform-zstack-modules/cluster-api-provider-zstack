# ZSvirt 引导投递验收

仅在隔离测试项目中执行，每个版本、连接、项目、网络和镜像分别验收。先核实目标网络实际的 DHCP、Userdata 和每实例元数据隔离。不向未经验证的介质发送真实加入凭据。结果只用于本次组合，任一项失败即撤下该组合的投递资格。

## 独立预登记

登记方先锁定版本、范围、请求和标记清单。每次写入前预分配 Machine、VM、Job，三者分别使用全批次不重复的 32 位小写十六进制值。保留只读清单及每次提交前的原始意图。两项恢复可以单独在替换前补充预登记。验收管理员从这些受保护的独立来源汇总只读的 `target.json`，不得使用来宾输出、平台响应或待验收的结果反推目标。

| target 字段 | 预登记内容 |
| --- | --- |
| Version、Scope | 服务端数字发行版本、连接作用域（Platform、Namespace、ConnectionID、Project） |
| Network、Image、Limit | 目标网络、镜像和两份原始标记输入各自的实际字节数 |
| Nonces、Samples | 各含两项，按预定顺序对应两枚独立随机标记及两组 Machine、VM、Job |
| Restricted | Principal 为受限主体的 32 位小写十六进制标识，Entrypoint 为 Native 或 Gateway，Spec 含 CPUNum、MemorySize 和 RootDiskSize（后两项为字节数），Control 和 Denied 各一组 Machine、VM、Job |
| ControlPlane、Expired、Truncated | 隔离控制面和过期、截断两台来宾各一组 Machine、VM、Job |
| Replacement | Expired 和 Truncated 各自对应的全新 Machine、VM、Job |

## 采集与核验

1. 按 [marker](evidence_test.go) 生成两份不同 Nonce 的无凭据模板。用 SDK 的 VMUserDataTag 对原始字节编码一次。在每台来宾等待 cloud-init 完成，通过独立受保护通道核验 cloud-id、v1.instance_id、/var/lib/capz-delivery-marker 的两个字段和 /var/lib/cloud/instance/user-data.txt 的字节数、SHA-256。不得导出引导正文。核实受保护项目中的唯一 VM、探针绑定、网络和镜像，检查两个来宾均只能取得自身标记，分别生成 Samples。单次可达或只凭自报值不足以设置 Isolated 和 Protected。
2. 用同一受限主体、同一入口、项目、网络、镜像和规格，先验证无引导标签的对照请求可创建，再用新机器、VM 和 Job 验证仅增加无敏感内容的引导标签即被拒。网关拒绝只证明该网关的策略。记录 Restricted.Entrypoint，并从独立请求和审计记录分别采集 Control 和 Denied 的 Principal、Image、Network、Spec、Machine、VM、Job、AuditedJob、CheckedVM 和 Result。两次的 Tagged 必须显式为 false、true，缺失或 null 均无效。仅在审计确认引导标签权限拒绝后记录 UserDataTagDenied，普通权限不足不算通过。复查拒绝目标未创建 VM 或根盘，回收对照实例。不得回退到其他介质。
3. 核实 ControlPlane 的实际绑定。用两台独立来宾复核 JoinExpired 和 UserDataTruncated。仅使用隔离控制面的短时票据，核实签发方到期时间先于实际尝试时间且确实因过期失败。截断用例在不含秘密的引导尾部设置完整性标记，验证截断后没有执行加入。核实两台均无独立 API、etcd、管理配置或新 kubelet 身份，原集群成员与身份不变。记录原机身份、失败阶段和 InspectOriginalAndReplace 处置，确认没有自动重发。
4. 每次失败后通过上游替换流程使用新机、新签发材料加入原控制面。分别在 Expired.Recovery 和 Truncated.Recovery 记录新 Machine、VM、Job 和精确查询的 ObservedVM。比对原控制面和实际接纳节点的控制面身份，将 OriginalControlPlaneVM、JoinedControlPlaneVM 均与预登记的控制面 VM 核对。用签发记录确认 FreshMaterial 和 IssuedAt，从原集群 API 核对新增节点实际归属和唯一 NodeUID 后记录 Joined、JoinedAt。要求 AttemptedAt 早于 IssuedAt，IssuedAt 早于 JoinedAt。只有上述检查全部通过才能标明 Recovered。单独清理失败来宾、重发旧材料、另建集群均不算恢复。完成后核实临时资源清理。

按 [evidence](evidence_test.go) 结构在受控目录保存 JSON，时间用 RFC3339，原始记录不得入库。独立复核平台审计、完成信号、受限通道、清理和敏感标记检索后才可填写相应字段。仅对无敏感信息的探针计算摘要，严禁记录加入材料或其摘要。离线检查只比对受保护的输入，无法证明同时被替换的目标和结果的真实性。

在仓库根目录运行以下检查。第一条验证两端 SDK 的合成输入、Machine 所属关系、已知过期拦截、权限拒绝和证据检查。第二条只检查受控记录，必须看到 TestGuestEvidence 通过并留存独立现场复核结论。缺少证据时的跳过不算验收。

```sh
go test -count=1 ./internal/cloud/... ./internal/services/vm ./test/bootstrap/zsvirt
CAPZ_ZSVIRT_TARGET="$D/target.json" CAPZ_ZSVIRT_DELIVERY="$D/evidence.json" go test -v -count=1 -run '^TestGuestEvidence$' ./test/bootstrap/zsvirt
```
