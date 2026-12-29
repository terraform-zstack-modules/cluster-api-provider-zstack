# 无人值守 Calico 安装验证

业务 API 发布 kubeadm-config 后即可调用 [Plan.Reconcile](../../../internal/automation/cni/install.go)。调用方从受保护登记取得业务 Server、独立的 kube-system UID、Cluster UID、CA 摘要和管理端身份。网络字段来自经批准的路径和 MTU 实测。使用当前业务集群受信端的客户端证书和私钥，限制在一次同步调用内，调用结束清空临时缓冲区。禁止从租户提交内容派生上述权限。

## 写入与恢复

1. 比对完整节点构建锁及[离线安装器](../../../templates/addons/cni/README.md)的镜像、CIDR、VXLAN 和 MTU 约束。连接只使用固定 HTTPS 端点与业务 CA。核对命名空间 UID、版本、kubeadm 地址和两个网段。读取全部 38 个声明和 5 个临时对象。拒绝漂移、同名借用身份，完整重放只读。
2. 受信端用 kube-system 下独占的 capz-cni-installer Lease 记载临时对象的意图与 UID。只补缺失的 4 个运行 ClusterRole 和 4 个运行 ClusterRoleBinding。需要安装时先建 SA 和两个角色，再建两个绑定。签发 600 秒 TokenRequest，仅将该令牌和 CA 交给内嵌安装器，不给安装器管理凭据。安装令牌不能为其他 SA 签发令牌、创建 Secret、写入 RBAC 或管理租约。安装器仍有创建特权网络组件和 CRD 的能力，业务端必须独占保留这些名称，限制其他写入者及准入变更。
3. 一次尝试最多 3 分钟。取消、失败或成功后用独立的 30 秒上下文逆序注销绑定、角色与 SA，按 UID 和资源版本删除并回读；删除 SA 使令牌失效。最后移除 Lease。保留运行授权，仅在[真实读回](../../../internal/workload/readiness.go)的 DaemonSet、控制器、CoreDNS 和 DNS EndpointSlice 都满足判据时返回两个 Ready。业务连通仍需独立运行探针。

失联或中断后先恢复同一受信连接。未过期的占用返回 CNIInstallationInProgress，5 分钟后自动核对旧尝试并回收。若协调器已确认旧写入者停止，可直接调用 Plan.Revoke(ctx, authority, nil)，无需等待到期。若返回 CNICleanupPending，禁止放行。临时创建请求已发送、对象存在但本地没有取得 UID 时，仅可信 API 审计可以提供该次创建的 Lease UID、Kind 和对象 UID，作为 Receipt 再次执行 Revoke。禁止根据当前同名对象推断原归属。审计不足、被替换或权限未回收时保持阻塞，保留租约。撤回受信身份或删除业务端点之前先完成该检查。

## 隔离 API 回归

在已准备 Go 工具链、依赖缓存及 envtest 的 Cloud 构建机上，于仓库根目录执行。

```sh
KUBEBUILDER_ASSETS="$ASSETS" GOPROXY=off go test -mod=readonly -count=1 \
  ./internal/workload ./internal/automation/cni ./test/integration/auto-cni ./test/templates/network
```

[测试锁](testdata/runtime-lock.json)逐字节取自 packer-plugin-zstack 3c10f21 的 examples/kubernetes-node/tests/runtime/lock.json，按现有[发行检查](../../release/check.py)核对摘要。仅供回归，现场必须使用制镜时实际签收的原始文件和各候选节点的 CRI 预载证明。

envtest 运行真实 API、RBAC、TokenRequest 和 etcd。代理只为版本匹配模拟 v1.37.4 补丁号，并在指定步骤注入响应丢失、断连和租约时钟变化。验证无 Node 时仍可安装、权限边界、取消后令牌失效、未知回执拒绝、同名替换保留、失联后接续、再执行零新增及规则漂移。测试写入合成的工作负载状态，以核对读取判据。未启动 Calico 或 CoreDNS 容器。

## 真实环境验收

该检查会在获批的全新业务集群上创建网络组件并保留运行授权。仅限本次签收的专用离线环境。调用前确认无其他安装器，业务 API 版本为 v1.37.4，CA 和业务 kube-system UID 已由独立来源核验，节点镜像、预载、双向 UDP 4789 和路径 MTU 证据完整。受信端应被授权读取目标信息、运行对象及 DNS 状态，创建缺失运行授权，对本次专用 SA、安装权限和租约做受控读写及撤销。不得向租户提供该权限。

1. 在受信端建立绝对路径的 0700 目录，各文件为 0600 的普通文件。放入 runtime-lock.json、ca.pem、client.pem、client.key 以及受保护的 plan.json。仅验收器读取这些文件。plan.json 包含 Plan、ClientSHA256、ValidUntil。Plan 包含 Target（按[示例](../../../templates/addons/cni/example.json)填入现场值）、Management（server、systemUID、caSHA256）、ClusterUID 和 CASHA256。摘要使用 sha256 前缀与冒号加 64 位小写十六进制，分别对原始字节计算。ValidUntil 使用 RFC3339，须为每次尝试至少预留 4 分钟。
2. 从独立获批渠道取得 plan.json 原始字节的 APPROVED_SHA256。在受信端运行下列命令。未提供显式构建标签时，不会执行真实安装。程序不打印凭据和原始服务端错误。
3. 核对首轮创建计数、回放零新增和两个就绪字段，并按原始 UID 验证安装授权已清退，另查无公网访问、Pod 实际路径和 DNS。若异常按上文恢复。回收本轮专用集群后清除临时凭据并核销原 VM、根盘和租约。

```sh
CAPZ_CNI_DIR="$PRIVATE_DIR" CAPZ_CNI_APPROVED="$APPROVED_SHA256" GOPROXY=off \
  go test -mod=readonly -tags=livecni -count=1 -timeout=15m -run '^TestLiveInstall$' \
  -v ./test/integration/auto-cni
```

## 2026-12-29 · Cloud 内隔离 KVM 验收

管理侧由独立 envtest 注册 CAPI Cluster。业务侧从同一候选盘的全新写时复制层启动一个控制平面和一个工作节点。构建时从公共源及缓存获取依赖，按原锁逐件校验，制镜及运行阶段均无公网出口。下表记录本轮 SHA-256，用于识别测试输入。

| 输入 | SHA-256 |
| --- | --- |
| Ubuntu 24.04 amd64 release-20261213 | `ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2` |
| 去身份基盘 | `018e46784bce6477c376d0831a420139bc347551faf8ec0e9d8ad6d2644b52b3` |
| 运行时原始锁 | `da6abd97a24c9607810eab49c5a1ff6b44ed1b00c32362d000c7e6a2618d8bdf` |
| 候选节点盘 | `8b15087b00fe3331cc7e741bd7113f01fa9e2d4e26be641ff7b2418e7e725172` |

首次环境启动时，管理 API 缺少默认路由，改用无外联的 dummy 设备并拒绝其出站流量。随后首次安装时 Calico 就绪，CoreDNS 缺少可用的上游地址，DNSReady 持续为 false。回收该轮实例，在隔离桥上提供无外部转发的 DNS 并通过节点网络配置指定地址，重新启动全新实例，未改写 CoreDNS 或就绪判据。

| 检查 | 现场读回 |
| --- | --- |
| 安装前 | 两节点各自校验 v1.37.4 和 11 个锁定 CRI 镜像，双向不分片路径 MTU 1500、UDP 4789 收发通过，VXLAN MTU 1450。kubeadm init 和 join 完成，Node Ready 0/2。 |
| 安装及重放 | 04:17:25 UTC 开始，首次创建 8 个运行授权与 30 个组件对象，随后 4 次重放均无新增。第 4 次调用仅 Calico 就绪，第 5 次两者就绪，TestLiveInstall 用时 46.96 秒。 |
| 就绪及清退 | 独立核查 calico-node 2/2、calico-kube-controllers 1/1、CoreDNS 2/2、Node 2/2 就绪。安装器读回 DNS EndpointSlice 已发布。5 个临时对象和 Lease 均不存在，8 个运行授权仍在。 |
| 回收 | 04:18:24 UTC 前停止两台虚机、管理 API 和入口转发，销毁私网、临时凭据和写层，复核候选盘摘要未变。 |

本轮覆盖隔离环境中的业务 API 和真实网络组件。中断、未知回执和权限冲突由上文隔离 API 回归覆盖。业务三路径探针、平台自动申请及双端发布验收另行执行。
