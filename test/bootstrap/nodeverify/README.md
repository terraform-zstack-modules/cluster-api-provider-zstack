# 已注册节点的观测验收

参见[逐机信任边界与接入条件](../../../docs/design/guest-trust.md)。当前实现提供管理端库和来宾受限轮询适配器。正式镜像和控制器接线须另行验证。普通路径不依赖独立逐机签发。普通模式不修改计算宿主。

## 在隔离的 Linux 构建机复验

使用仓库锁定的 Go 工具链与 envtest 版本。测试在环回 TLS 服务和临时 API Server 上运行。不要设置复用现存集群的选项。

```sh
make setup-envtest
export KUBEBUILDER_ASSETS="$(bin/setup-envtest use 1.37 --bin-dir "$PWD/bin" -p path)"
go test -count=1 -race ./internal/automation/nodeverify/... ./internal/automation/hostverify/... ./internal/cloud/zstack ./internal/cloud/zsvirt ./internal/services/vm
go test -count=1 ./internal/controller
```

| 层次 | 输入与预期 |
|---|---|
| 可选 PinnedNode 管理逻辑 | TestNodeVerification 为两种平台分别生成独立证书。使用真实 TLS 1.3 握手、合成来宾响应和测试 API 读数。检查原始认领、创建任务、Node UID、Lease 与 BootID，响应不能覆盖平台副本状态。拒绝旧凭据、重放、错机、跨租户、缺证明、迁移、通道中断、归还或审计失败。 |
| 并发认领 | TestMachineConflictAfterPin 在已固定 UID 后加入另一 Machine，在挑战前争抢 ProviderID 或在挑战后争抢 NodeRef，均须拒绝。 |
| 平台 SDK | TestSDKObservation 将项目实际 Cloud 子用户与 ZSvirt Normal 适配器连接到合成 HTTPS 端点，检查登录、授权、网络、VM、归属、按原 tag 和 VM 双重读回、跨账户拒绝与注销。未声明的动作导致失败。 |
| 管理及工作 API | TestRegisteredAPI 在同一隔离 API Server 写入真实 CRD、机器、Node 和心跳，使用独立受限用户读取工作集群身份，禁止读取 Secret 和列举 Lease。合法证书配对后通过，随后修改 BootID，旧绑定在挑战前被拒。平台响应和来宾内容为合成数据。 |
| 来宾受限入口 | TestRelayBoundaries 单独核验 TLS、请求路径、大小、方法和错误脱敏。正式非特权进程的本机观测、持久水位及停启须使用正式镜像复测。 |

## 正式镜像和完整交付的现场放行

1. 分别在独占的 Cloud 与独立嵌套 ZSvirt 项目创建测试 VM。以原始创建认领和回执对账，验证未注册、缺少绑定令牌和他租户身份时均没有有效读数。
2. 使用受管观测 Pod 与受限工作集群客户端采集。核对双方副本状态和随机审计 ID。轮换凭据、断开通道和变更启动身份后，旧授权只能得到未知。使用增强模式时另做[独立宿主核验](../hostverify/README.md)。
3. 按原 UID 核验临时连接池、客户端凭据和测试资源全部回收。留存脱敏版本及审计摘要。只有现场读回和受控停启证据完整时才能进入实际清理验收。

合成成功不能证明平台完整可见性或来宾已清除副本。正式镜像和端到端交付须补齐各自现场证据。

## Kubernetes 原生观测

运行 `go test -count=1 -run TestNativeAPI ./internal/automation/nodeverify`。Cloud 和 ZSvirt 两条分支分别使用隔离的真实 kube-apiserver 与 etcd、受限 RBAC 客户端和 TLS 1.3 观测入口。测试 API 创建 Pod 和绑定的 TokenRequest，用真实 TokenReview 检查 audience、账号、Pod、节点 UID 和凭据标识。错误受众、过长令牌、身份错绑、不同连接、令牌轮换、旧 BootID、重复挑战、响应重放及 Pod 撤销都不能形成可发布观测。测试不写入令牌样本，不启用调试日志。

平台库存和来宾响应在此层使用合成数据。TestSDKObservation 通过真实 SDK 对接隔离的平台应答。另用真实 Cloud 和 ZSvirt 来宾检查投递来源。各层结果不能组合声称真实端到端交付。普通 RegisteredNode、可选 PinnedNode 和 HostWitness 保持独立，禁止证据转换。

## 26.2 数据源隔离验证

从[镜像接入说明](../../../cmd/guest-observer/README.md)核验指定 Noble 软件包。以下命令仅解包，不安装到构建机。使用同版 Ubuntu 系统 Python 和预先准备的 cloud-init 运行依赖，以普通用户从仓库根目录执行。

```sh
echo "a005243cd13f1b55e85e4c4574887dd790ef35693178815d5f14110c926eddab  $deb" | sha256sum -c -
dpkg-deb -x "$deb" "$work/image"
python3 -I -B test/bootstrap/nodeverify/cloudinit/check.py "$work/image"
```

真实软件包负责查找 Ec2 两种数据源、组织元数据、生成 v1 和执行脱敏。测试替换网络和机器身份输入，验证不公开无关数据，错误版本、地址、身份和旧启动均不生成记录。另运行观测器的隔离进程模拟，核实两种公开数据格式及失效边界。实际冷启动、原回执、业务节点认证和停启后的取证必须在目标现场独立核验。

### 数据源兼容性实测边界

Cloud 和 ZSvirt 分别从相同的临时 Noble amd64 镜像冷启。构建时独立校验官方基盘及发行包，并仅在镜像副本离线加入上述扩展和配置，核对安装内容、属主、权限及文件系统一致性。普通来宾用户在两端均确认公开 ds 已脱敏、ds 标记唯一、实例身份与平台原 UUID 一致，最小记录中的版本、实例与本次 BootID 均匹配。仅保留脱敏判定。

这两次启动未在镜像内安装固定钩子和观测器，也未验证停启、签发、节点认证或端到端撤除。钩子和真实非特权观测器的组合测试使用隔离模拟。数据源兼容性不能代替原 VM 与已认证业务节点的独立关联。
