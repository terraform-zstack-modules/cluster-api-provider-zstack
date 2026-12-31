# kube-vip 准入结论

目前没有获准发布的 kube-vip 组合。此目录不提供静态 Pod、权限或镜像清单。实验文件不能加入离线交付包。两个平台都必须在创建资源前拒绝 `KubeVIP`，也不能自动改用首机地址或 ExternalTCP。

| 平台 | 现场依据 | 本版处理 |
| --- | --- | --- |
| [Cloud](../../../docs/acceptance/vip-cloud.md) | 5.6.0。原生隔离网络条件不足。嵌套实验不能证明原生端口限制和 kubeadm 首启。 | Blocked |
| [ZSvirt](../../../docs/acceptance/vip-zsvirt.md) | 管理 API 5.2.1，安装版本 5.2.1.91。没有受限项目、目标网络、Gateway 绑定和已核验的离线镜像。 | Blocked |

[报告校验](../../../test/network/vip/profile/evidence_test.go)分别固定两份报告的 SHA-256。结论只适用于各自的审计范围。将来放行需要按具体平台版本、项目和网络重验独占预留、网卡绑定、权限、离线镜像与清单摘要、首启和 SAN，实测重启、交接、旧发布者退出和回收，并复审渲染代码。修改报告或放入镜像不会开启 VIP。

## 显式选择独立 TCP

1. 核实站点后调用 [CheckMode](../../../internal/automation/vip/profile.go)。管理员须事先授权 ExternalTCP 和专属监听器。未选择、首机模式、未知平台或请求 VIP 均返回 EndpointModeBlocked。失败时停止交付，保留既有租约待核实。
2. 用受信审批和[地址租约](../../../docs/design/endpoint-lease.md)执行 Prepare、Reserve 和 ForSubmission。将刷新后的计划交给 CheckSubmission，在 Submit 前只读核验原申请、平台项目、入口与当前独占使用权。失效、缺件、出现第二持有人或地址不符时停止写入并按原 UID 对账。已建集群禁止原地换模式。
3. 仅通过检查后，交给现有 Submit 和平台对应的 [Cloud](../cloud/README.md) 或 [ZSvirt](../zsvirt/README.md) 渲染器。保持基础模板原字节，Cluster 持有独立 IPv4 和 TCP 6443，kubeadm 使用同一地址签发 SAN。验证监听器与成员仍需另行取得受限授权。

## 验证

在配置仓库规定的 KUBEBUILDER_ASSETS 后运行以下检查。

```sh
go test -count=1 ./internal/automation/vip ./test/network/vip/profile ./templates/endpoint/...
go test -count=1 -run '^TestExternalDelivery$' ./internal/delivery
```

首组覆盖报告摘要、双端模式拒绝、显式 TCP、模拟库存冲突、离线镜像清单缺失和模板变更。第二组使用 envtest 管理 API 验证既有双端 TCP 七对象提交和重放。检查未连接真实监听器。获准的 VIP 组合为零，未运行 VIP 实机首启、重启、交接及删除验收。
