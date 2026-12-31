# ZStack 集群使用手册

## v0.3 自动申请

**验证中。** 以下流程用于已启用自动交付的测试站点。发布前以[支持矩阵](compatibility.md)为准。使用旧管理盘的集群继续执行下方 v0.2 流程。

### 管理员首次配置

1. 核对同一批准索引下的管理盘、节点盘、模板和两端导入记录。为租户准备独立凭据、项目或账号、网络、地址池和 TCP 6443 入口。Cloud 与 ZSvirt 分开登记。ZSvirt 选择业务端口组。在两个平台上分别用新节点验证 DHCP 下发的 DNS 地址能从业务网访问。离线环境可使用站点内网 DNS。平台 HTTP 需要显式许可，业务 API 仍需校验证书。
2. 按[站点准备流程](operations/unattended.md)与[角色清单](../config/automation/README.md)建立受限授权、维护窗口和审计，分别配置提交、扩缩、签发与访问身份。申请人只获得[申请角色](../config/rbac/request_submitter_role.yaml)。每位申请人的管理 API 身份必须有稳定的用户 UID。签发短期客户端证书后，用相应上下文执行 `kubectl auth whoami -o json`，逐项核对 `status.userInfo.username` 和 `status.userInfo.uid`。用户名或 UID 缺失、与批准记录不符时，停止登记。启用前验证网关、业务私网和访问服务可达，核对账号轮转和撤销结果。
3. 将管理集群上下文、租户命名空间、身份和策略名称及受控访问入口发给申请人。先用两名租户验证隔离，缺许可和证据时应禁止交付。单控制面停启期间业务 API 会中断，请事先约定维护时间。

### 提交和查看申请

使用管理员提供的管理集群上下文。示例采用 [Cloud 申请](../config/samples/request-cloud.yaml)。使用 [ZSvirt 申请](../config/samples/request-zsvirt.yaml)时同时换成对应的文件名和申请名。将样例另存到当前目录，按站点修改命名空间、身份与策略引用，保留一个控制平面、两个工作节点。下例使用 `request-cloud.yaml`、`team-a` 和 `demo-cloud`，ZSvirt 样例的文件名是 `request-zsvirt.yaml`，申请名是 `demo-zsvirt`。

```sh
kubectl config current-context
kubectl auth whoami -o json
ns=team-a
name=demo-cloud
kind=zstackclusterrequests.infrastructure.cluster.x-k8s.io
kubectl -n "$ns" create -f request-cloud.yaml
kubectl -n "$ns" get "$kind" "$name" -o yaml
```

保存首次返回的 `metadata.uid`。若创建响应丢失，先查询同名对象并与管理员核对申请主体、UID 和规格，避免重复提交。后续查询发现同名申请的 UID 改变时停止操作。每次变更后，先确认 `status.observedGeneration` 等于 `metadata.generation`。等待 `Ready / Delivered`。遇到 `CleanupPending` 时仍在核验引导材料清理，`DrainBlocked` 时检查工作负载中断预算。遇到 `Blocked` 时提交申请 UID 和 reason 给管理员，保留原对象。

### 访问、扩缩和删除

通过站点受控访问服务，用原申请人身份、命名空间、申请名和 `status.clusterUID` 获取业务 kubeconfig。保存在仅本人可读的临时文件中，将路径赋给 WORKLOAD。以下第一条命令在业务集群执行，其余使用管理集群。每次修改后重新查看申请，等待最新结果再执行下一步。

```sh
kubectl --kubeconfig="${WORKLOAD:?请先设置业务 kubeconfig 路径}" get nodes
kubectl -n "$ns" patch "$kind" "$name" --type=merge -p '{"spec":{"workerReplicas":3}}'
kubectl -n "$ns" get "$kind" "$name" -o yaml
```

初始应看到三个就绪节点，扩容完成后应有四个。以下缩容会降低冗余。仅在确认负载可迁移后执行，完成后预期 `Degraded / SingleWorker`。

```sh
kubectl -n "$ns" patch "$kind" "$name" --type=merge -p '{"spec":{"workerReplicas":1}}'
kubectl -n "$ns" get "$kind" "$name" -o yaml
```

取消在途申请或回收整套集群前先备份业务数据并核对 UID。执行 `kubectl -n "$ns" delete "$kind" "$name" --wait=false` 后查询原申请直至 NotFound。删除停滞时保留终结器，由管理员核查资源和授权。清除本地临时访问文件。

**删除后容量何时恢复？** 在 Delay 策略下，管理员按原创建记录确认 VM 为 `Destroyed`、专属根盘为 `Deleted`，并核对入口、地址和授权已按归属处理。用户数据盘和共享资源应保持原状。进入回收站的根盘仍可能占用主存储容量。再次申请前请查看平台当前可分配容量，不能仅凭申请已消失就认定空间已经释放。 CAPZ 不会自动永久清除回收站。经单独授权的测试环境可以在每轮证据封存后，由管理员按[测试清理流程](../test/release/unattended-matrix/README.md)释放容量。

回退前停止接收新申请，等待原管理器完成维护和回收，核对平台库存、入口、授权和未结操作，再恢复独立核准的旧管理盘与匹配的 Provider 包。旧版无法接管未完成的自动申请。

## v0.2.0 候选版

本文以名为 `demo` 的集群为例，创建 **1 个控制平面、2 个工作节点**，验证业务网络，再演示扩到 3 个工作节点、缩到 1 个和整集群回收。

**集群申请人**先看[支持范围](#1-支持范围)和[申请示例](#3-填写集群申请)，向平台提交申请，按[交付检查](#6-怎样确认业务可用)验收。**平台管理员**负责制品、授权、命令执行和资源对账。已有集群可直接查看[运维访问](#5-访问业务集群并安装网络)、[扩缩容](#7-调整工作节点数量)、[删除](#8-取消与删除)或[排障表](#9-常见问题)。

## 1. 支持范围

| 项目 | 已验证范围 |
| --- | --- |
| 业务平台 | ZStack Cloud 5.5.22.430 搭配 ZStack Go SDK v0.0.10，或 ZSvirt 1.2.0.62 搭配 ZSphere Go SDK v1.2.0 |
| 管理面 | 边缘 KVM 启动管理盘，运行 K3s、CAPI、kubeadm 引导及控制平面控制器、ZStack Provider |
| 业务面 | Linux x86_64，Kubernetes v1.37.4，单控制面、单工作池，工作节点至少 1 台，上限取项目核准容量 |
| 网络 | L3BasicNetwork、DHCP、UserData、IPv4、Calico v3.33.0 VXLAN，独立 TCP 6443 入口 |
| 生命周期 | 离线建群、同请求重放、节点身份核验、受控访问、网络探针、扩缩容、驱逐保护、创建中取消及延迟回收 |

每个集群绑定一个平台、连接和项目。双平台支持指可分别交付集群。不要对运行中的集群切换后端。管理盘在边缘 KVM 启动，业务节点盘导入目标项目。

**可用性边界**　更换 API 后端时可沿用原客户端地址和证书校验。单控制面维护期间可能中断。当前组合不承诺多控制面高可用、自动创建平台原生 VIP 或应用 LoadBalancer。单工作节点只能做降级验证。版本、网络或制品变化时先按[支持矩阵](compatibility.md)重新核验。

[现场报告](acceptance/platform-support-matrix.md)中两端各有连续三轮成功记录。从提交到 CNI 就绪实测约 8 至 12 分钟，之后还要确认身份、引导清理和业务可用性。逐次 60 秒上限仅针对[双集群专项的指定动作](acceptance/fleet-latency.md)，不能用作建群超时时间。

## 2. 管理员首次准备

### 2.1 明确三处操作位置

| 位置 | 用途 | 如何辨认 |
| --- | --- | --- |
| 受信 Linux 操作机 | 执行交付工具，保管独立审批、回执与审计 | 持有经核验的工具和按用途分开的短期身份 |
| 管理集群 | 存放 Cluster、Machine、登记及控制器 | 管理 API 地址、CA 摘要、管理端 `kube-system` UID 三者匹配 |
| 业务集群 | 运行应用、Calico、CoreDNS 和探针 | 独立 API 地址与业务 CA 匹配，业务 `kube-system` UID 与管理端不同 |

以下命令使用 Bash，在受信操作机执行。大写变量由平台设置，除特别说明外均指向受控文件或目录。按章节顺序在同一受控会话执行，或在新会话中重新设置所需变量和参数数组。常用工具包括 jq、kubectl 和 sha256sum。关闭命令跟踪，禁止将令牌、Secret、kubeconfig 或原始访问日志写入仓库。

### 2.2 取得离线包和管理环境

1. 按[候选包构建与复核](../test/release/candidate/README.md)取得 Provider、管理盘、节点盘、双角色报告、运行时锁和批准索引。核对[镜像与模板摘要](compatibility.md)。从源码开始还需独立的 Packer 制品和平台导入材料。旧版 `make release` 的 managed 模板不适用于本手册。
2. 在隔离边缘 KVM 上从未启动的管理原盘创建独立可写层。确认管理节点 Ready，cert-manager、CAPI Core、CABPK、KCP、Provider 和准入 Webhook 可用，镜像均来自批准的本地缓存。重启后管理端命名空间 UID 应保持，启动 ID 应更新。克隆必须拥有独立身份。
3. 将同一已签收的业务节点盘导入目标项目。按平台、稳定连接 ID、项目和镜像 ID 查验 Ready、可见性、摘要与双角色报告。确认节点已预载 Kubernetes、Calico 和探针镜像。不能用同名镜像替代。
4. 平台须提供入口成员管理、逐机授权与来宾观测、日志隔离、临时凭据签发及探针台账。Provider 不随附这些现场服务。缺少必要环节时先停在准备阶段。

| 变量 | 准备内容 |
| --- | --- |
| `PROVIDER` | 已复核的 v0.2 Provider 目录，含 `capz-render`、基础模板和 CNI 子目录 |
| `TOOLS` | 独立工具目录，按[清单生成器](../test/release/candidate/release.py)命名为 `admission`、`watch`、`access`、`resize`。各工具 README 中的本地构建名称可不同 |
| `D` | 本次申请独占、长期保留的私有目录，权限 0700，文件系统支持同目录硬链接。重放沿用此目录 |
| `MGMT`、`MGMT_CA` | [管理目标 JSON](../test/delivery/admission/README.md)及 CA PEM。目标包含 `server`、`caSHA256`、`systemUID` |
| `SUBMIT_TOKEN`、`STATUS_TOKEN`、`ACCESS_TOKEN`、`RESIZE_TOKEN` | 不同管理 ServiceAccount 的短期令牌文件，按各步骤的最小权限签发 |

```bash
set -euo pipefail
umask 077
BASE="$PROVIDER/templates/cluster-template.yaml"
CNI="$PROVIDER/templates/addons/cni"
for tool in admission watch access resize; do test -x "$TOOLS/$tool"; done
test -r "$BASE"
test -x "$CNI/capz-cni"
test -r "$MGMT"
test -r "$MGMT_CA"
test -d "$D"
```

这些检查只确认路径可用。部署前还须核对批准摘要。若从源码独立重建，按候选包说明准备工具链，使用同一份制镜运行时锁执行 `provider.py --verify`。

### 2.3 连接、网络与授权

- **身份**　Cloud 使用受限子用户，ZSvirt 使用独立项目 Normal 账号和受控 Gateway。按[版本 2 登记](../internal/registration/README.md)准备同命名空间的凭据与 CA Secret、受信 TLS、角色、配额及日志隔离证明。常规轮转保留 `connectionID`，改指其他平台实例时使用新 ID 并重做映射。
- **网络**　管理、节点、Pod、Service 四段 IPv4 地址不得重叠。检查非默认路由。预留节点子网内独立地址，避开网关、实例和动态分配池。验证管理端、节点与入口双向可达，TCP 6443 透传，证书 SAN 覆盖入口 IP。
- **回收**　预先确认独占系统盘、Delay 策略、保留期限和计费。登记回收授权，明确用户数据盘、网络、镜像及外部入口的归属。没有明确授权时，平台会阻止销毁。
- **离线**　保留必要内网和时钟同步，阻断公网并核查拉取与出口审计。被防火墙拒绝的访问尝试与成功联网要分别统计。

## 3. 填写集群申请

将下例保存到 `$D/request.json`。所有名称、地址、ID、规格和容量均为演示值，须替换成管理员提供的同一项目的真实值。请求中只放连接引用。

```json
{
  "namespace": "team-a",
  "name": "demo",
  "platform": "cloud",
  "project": "project-a",
  "connectionSecret": "cloud-a",
  "kubernetesVersion": "v1.37.4",
  "nodeRelease": "node-demo-1",
  "network": {
    "id": "11111111111111111111111111111111",
    "nodeCIDR": "10.20.0.0/24",
    "podCIDR": "10.32.0.0/16",
    "serviceCIDR": "10.96.0.0/16",
    "cni": "calico"
  },
  "endpoint": {"mode": "ExternalTCP", "host": "10.20.0.10", "port": 6443},
  "controlPlane": {"replicas": 1, "offering": "33333333333333333333333333333333", "rootDiskGiB": 40},
  "workers": {"replicas": 2, "offering": "44444444444444444444444444444444", "rootDiskGiB": 40}
}
```

选择 ZSvirt 时将 `platform` 设为 `zsvirt`，重新取得对应项目、连接、网络、规格、镜像映射和入口授权。每个角色选择规格 ID 或审批允许的 CPU 与内存组合。根盘不能小于节点盘虚拟容量。若计划扩到 3 台工作节点，提前确认 `workerCapacity` 至少为 3，另计控制平面资源。

管理员根据[预检类型](../internal/delivery/preflight.go)和[物料校验](design/delivery-preflight.md)独立生成 `$D/approvals.json`。外部入口两侧模式均为 `ExternalTCP`，核实独占、透传、路由和 SAN，禁止首机静态地址授权。首次申请时预留可用，尚无批准的 Cluster UID。请求 JSON、审批 JSON 与[模板变量表](../templates/kubeadm/example.json)是三种文件，不能互换。

如果只想先检查模板结构，可用包内的合成变量离线渲染。下例不连接平台，预期每个平台输出七个对象。输出仅供审阅，不能当作申请或直接部署。

```bash
preview=$(mktemp -d "$D/preview.XXXXXX")
for platform in cloud zsvirt; do
  "$PROVIDER/capz-render" "$platform" "$BASE" "$PROVIDER/templates/kubeadm/example.json" >"$preview/$platform.yaml"
  grep '^kind:' "$preview/$platform.yaml"
done
```

## 4. 提交并完成登记

### 4.1 创建管理对象

以下命令会向管理集群写入声明。首次执行前确认 `receipt.json` 不存在，不要预建空文件。标准输出与持久回执分开保存。

```bash
result=$(mktemp "$D/submission.XXXXXX")
"$TOOLS/admission" -apply -target "$MGMT" -ca "$MGMT_CA" \
  -token-file "$SUBMIT_TOKEN" -request "$D/request.json" \
  -approvals "$D/approvals.json" -template "$BASE" \
  -receipt "$D/receipt.json" >"$result"
jq '{ClusterUID,InfrastructureUID,Created,ControlPlane,Workers}' "$result"
```

首次完整提交产生七个对象。以 `demo` 为例，管理集群应出现同名 Cluster 与 ZStackCluster、两个 ZStackMachineTemplate、KubeadmControlPlane `demo-cp`、一个 KubeadmConfigTemplate 和 MachineDeployment `demo-workers`。记录两个 UID。此时只确认声明已受理。

若中断，先查[提交与恢复流程](acceptance/submission-recovery.md)。使用原主体、原声明、原回执和复核后的审批，核实原 Cluster UID 与外部入口绑定，再重放同一命令。只补建缺件，完整重放应为 `Created=0`。遇同名异主或回执冲突立即停止，不能删除回执重新提交。

### 4.2 放行控制器并接入入口

1. 管理员回读 Cluster 和 ZStackCluster 的 UID 与引用，确认只有 Cluster 声明 `spec.controlPlaneEndpoint`。复核原地址、项目与预留，用[登记结构](../internal/registration/testdata/registration-v2.json)签发版本 2 登记。样例已过期，不能直接使用。
2. 在控制器命名空间通过受控流程投射 `capz-registration` 的 `registration.json`。v0.2 候选部署读取 `/etc/capz/registration.json` 和 `/etc/capz-cleanup`，后者来自 `capz-cleanup` Secret。以[实际部署补丁](../test/release/candidate/kustomization.yaml)为准。两卷只读，避免 subPath，每个 Secret 留出轮换空间并控制在 1 MiB 内。
3. 控制平面 VM 出现后，入口管理员按真实 Machine、VM 和 NIC 绑定添加受托后端，检查 TLS 和 `/readyz`。更换时先验证新后端，再接入、核验原客户端、摘旧、复读。详见 [Cloud](../templates/endpoint/cloud/README.md) 与 [ZSvirt](../templates/endpoint/zsvirt/README.md)。管理器不会代管整个监听器。
4. 逐机核对 Machine、VM UUID、Node UID、NodeRef 和 `zstack://<平台>/<VM UUID>`。不得按 IP 或主机名接管。业务 API 可用后及时安装网络，避免先等全部节点 Ready 而卡住 CNI 安装。

## 5. 访问业务集群并安装网络

### 5.1 验证运维身份

由受信平台进程按[访问授权](../test/delivery/access/README.md)准备业务 CA、目标请求、只读授权、私有 HOME 和预建的 0600 追加审计文件。请求的 `kind` 为 `workload`。**版本 2 的授权文件还须填写 `platform` 和 `externalID`**，旧授权样例缺少这两项。由平台从[受保护的入口登记](../internal/registration/README.md)独立核算并与原绑定比对，不放入访问请求。下例仅验证身份。业务管理员凭据权限很高，只能交给固定、已审核的 Linux 匿名管道接收端，禁止使用 tee、普通文件或终端接收。

```bash
"$TOOLS/access" -target "$MGMT" -ca "$MGMT_CA" -token-file "$ACCESS_TOKEN" \
  -workload-ca "$WORKLOAD_CA" -grant "$ACCESS_GRANT" \
  -request "$ACCESS_REQUEST" -audit "$ACCESS_AUDIT" |
  env -i PATH="$PATH" HOME="$PRIVATE_HOME" kubectl --kubeconfig=/dev/stdin auth whoami
```

预期身份为 `kubernetes-admin`。普通用户通过业务侧的授权流程获得所需命名空间权限，不共享管理员凭据。吊销授权可阻止后续下载，已签发证书须另行处理。

### 5.2 在业务集群安装 Calico

业务 API 可达且 kubeadm 已发布配置后，按[离线 CNI 说明](../templates/addons/cni/README.md)准备 `CNI_TARGET`。填写业务端地址、实测的业务 `kube-system` UID、四段 CIDR 和路由。确认 UDP 4789 双向可达。VXLAN MTU 等于路径最小 MTU 减 50，结果至少 1280。三节点 Pod 网段至少能容纳三个 /26 地址块。

先离线生成审核材料。每次运行使用新的输出目录。

```bash
netdir=$(mktemp -d "$D/cni.XXXXXX")
cni_args=(-target "$CNI_TARGET" -runtime-lock "$CNI/runtime-lock.json")
"$CNI/capz-cni" "${cni_args[@]}" >"$netdir/rendered.json"
"$CNI/capz-cni" "${cni_args[@]}" -grants >"$netdir/grants.json"
sha256sum "$netdir/rendered.json" "$netdir/grants.json"
```

不要整份 apply。管理员在**业务集群**逐项复核并补齐 8 项运行 RBAC 和[安装器权限](../templates/addons/cni/installer-rbac.yaml)，再给 `kube-system/capz-cni-installer` 签发专用短期令牌文件 `CNI_TOKEN`。使用同一组参数执行安装。

```bash
"$CNI/capz-cni" "${cni_args[@]}" -apply -ca "$WORKLOAD_CA" -token-file "$CNI_TOKEN"
```

安装器只补缺失对象。同一目标重放应创建 0 项。确认 Calico 和 CoreDNS 就绪。完成或中止后撤下临时安装授权并清除令牌，保留运行角色和绑定。已有对象冲突时停止核实，不覆盖。

## 6. 怎样确认业务可用

### 6.1 查看当前状态

按[状态查询说明](../test/delivery/watch/README.md)准备限时只读授权 `STATUS_ACCESS` 和管理员维护的登记文件 `REGISTRATION_FILE`。`watch` 每次执行读取一次最新状态。

```bash
status_args=(-target "$MGMT" -ca "$MGMT_CA" -token-file "$STATUS_TOKEN"
             -access "$STATUS_ACCESS" -registration-file "$REGISTRATION_FILE")
"$TOOLS/watch" "${status_args[@]}"
```

核对 `Phase`、`ControlPlane`、`Workers`、`Blockers` 和 `Report`，确认观测代次与期望一致。节点身份和版本须匹配，两个工作节点可调度，控制平面不承载普通工作负载。查询成功只表示读到了当前状态。

### 6.2 运行一次网络探针

平台预建受控 `capz-probe` 命名空间和短期 runner 身份，按[探针操作说明](acceptance/network.md)准备独立目标和业务令牌。`PROBE` 指向从 `test/workload/probe/cmd` 构建并核验的单独程序。先在受保护台账标记本轮进行中，再采集报告和执行探针。

```bash
round=$(mktemp -d "$D/probe.XXXXXX")
"$TOOLS/watch" "${status_args[@]}" -report-only >"$round/report.json"
"$PROBE" -apply -target "$PROBE_TARGET" -report "$round/report.json" \
  -ca "$WORKLOAD_CA" -token-file "$PROBE_TOKEN" >"$round/result.json"
```

探针创建两个 Pod 与一个 Service，依次核对 Pod IP、ClusterIP、Service 完整域名的响应正文，再清理临时对象。平台将本轮结果及失败记录原子更新到 `PROBE_LOG`，该文件为历次 ProbeEvidence 的 **JSON 数组**。单次输出不能直接替代台账。失败或中断时保留本次尝试，不能退回上次成功结果。

```bash
"$TOOLS/watch" "${status_args[@]}" -probe-log "$PROBE_LOG"
```

### 6.3 交付前检查三项结果

| 检查项 | 可以交付的依据 |
| --- | --- |
| 集群身份与容量 | 与提交回执同一集群，1 个控制面和 2 个工作节点均 Ready，Machine、Node 和 VM 一一对应 |
| 业务连通性 | 最新跨节点探针 `Passed`、`Cleaned=true`，重新查询得到 `BusinessReady=true` |
| 引导清理 | 逐机确认 `BootstrapCleanupComplete=True` 且原因是 `BootstrapRemovalConfirmed`，平台与来宾双侧均不可再读原引导材料 |

两端实测删除引导标签后，运行中的来宾仍可能读到旧材料。管理员按[逐机证据说明](../internal/registration/README.md)投射 `<VMUUID>.grant.json` 和 `<VMUUID>.guest.json`。确认原机已消费后，在批准的维护窗口按 StopStart 流程停启，核对原 Node UID、新 BootID 和双侧复读结果。安排控制平面维护时通知使用方。观测到期要重新实测并保留旧记录，不能只改时间戳。完成停启后重新确认业务状态和最新探针。

## 7. 调整工作节点数量

以 `demo-workers` 从 2 台扩到 3 台为例。平台先根据[工作池授权](../test/delivery/resize/README.md)核对原集群和工作池 UID、剩余配额、规格、回收授权及业务容量。`RESIZE_GRANT` 由平台独立签发。以下第一段只读，生成的请求必须来自刚读取的池。

```bash
pool_args=(-target "$MGMT" -ca "$MGMT_CA" -token-file "$RESIZE_TOKEN" -grant "$RESIZE_GRANT")
change=$(mktemp -d "$D/resize.XXXXXX")
"$TOOLS/resize" "${pool_args[@]}" >"$change/before.json"
jq '{Pool,PoolUID,ResourceVersion,Phase,Workers,Ready,Deleting}' "$change/before.json"
jq -e 'select(.Phase=="Converged" and .Workers.Desired==2) |
  {poolUID:.PoolUID,resourceVersion:.ResourceVersion,replicas:3}' \
  "$change/before.json" >"$change/request.json"
```

确认池名、UID 和目标数量后，执行一次写入。若命令失败，保留错误和请求文件，转到下方只读对账。

```bash
"$TOOLS/resize" "${pool_args[@]}" -apply -request "$change/request.json"
```

后续只执行查询，直到能确认结果。若会话因错误退出，先恢复原授权路径和参数。

```bash
"$TOOLS/resize" "${pool_args[@]}"
```

- **正常完成**　`Phase=Converged`，期望、实际、Ready 数量一致，当前代次已被观察，没有正在删除的节点。重新执行第 6 节，确认新增节点的身份、引导清理和跨节点业务通信。
- **结果不确定**　遇 `ResizeOutcomeUnknown` 或断连，针对原池连续读取两次，对照原 UID、资源版本、generation 和目标副本数。若代次增加 1 且两次均为目标值，继续观察收敛。结果不一致时暂停并查审计。不要再发一次相同写入。
- **缩容到 1 台**　先核对 PodDisruptionBudget（PDB）、剩余容量和数据迁移条件。扩容收敛后重新查询，生成新请求，将上例中的筛选条件改为 `.Workers.Desired==3`，目标改为 `replicas:1`，再执行一次写入并查询。不能复用扩容前的版本。`DrainBlocked` 时按 `Deleting` 中的机器与原因检查，优先恢复健康副本，再等待自动驱逐。不要强删 Pod 或 VM。缩至 1 台后，`SingleWorker` 仅代表同节点三条路径通过。需要跨节点交付时恢复至少 2 台并复验。

## 8. 取消与删除

**删除集群会影响全部工作负载。** 操作前核对备份、保留资源、受托成员和删除授权。四个交付工具没有整集群删除子命令，平台管理员通过管理集群的 CAPI Cluster 删除流程执行。工作节点缩到 0 不受支持。

1. **锁定目标。** 在受信管理客户端上读取实际对象，按原回执复核 Cluster UID、ZStackCluster UID、命名空间和项目。下面是只读示例，`MGMT_KUBECONFIG` 为另行授权的管理端配置，不能使用业务端 kubeconfig。

   ```bash
   namespace=$(jq -er .namespace "$D/request.json")
   cluster=$(jq -er .name "$D/request.json")
   kubectl --kubeconfig "$MGMT_KUBECONFIG" -n "$namespace" \
     get clusters.cluster.x-k8s.io "$cluster" -o json |
     jq '{uid:.metadata.uid,version:.metadata.resourceVersion,deleting:.metadata.deletionTimestamp}'
   ```

2. **请求正常删除。** 用平台已授权的管理客户端，对核实的 Cluster 发出带原 UID 前置条件的删除请求，观察删除时间戳和终结器。创建中取消也走此流程。若平台已受理创建，须按原任务和 VM UUID 追踪迟到结果。等 CAPI 排空并进入基础设施删除阶段，配合入口管理员摘除受托成员，完成隔离、旧凭据失效和信任撤回。保留控制器所需的登记和权限直至回收完成。
3. **核对结果。** 按整个生命周期内创建过的 Machine、VM 和根盘逐项对账，包括缩容时已经回收的实例。确认集群及探针无残留，VM 为 `Destroyed`、专属根盘为 `Deleted`，用户数据盘、共享网络、借用前端和镜像保持原状。再撤销临时权限，归档审计。Delay 回收站仍可能占用空间或计费。

任何对象归属不明、回执缺失或观察到保护条件时停止进一步写入。禁止移除终结器、强制删除、Expunge 或按名称批删。详见[取消与中断回收](acceptance/cancel-reclaim.md)。

## 9. 常见问题

| 现象 | 首先检查 | 恢复标准 |
| --- | --- | --- |
| 已提交，平台没有创建 VM | 管理器登记版本、两个 UID、有效期、日志隔离证明、项目配额 | 授权与当前对象匹配，查询原任务后再观察协调 |
| `NetworkPreflightFailed` | DHCP、地址冲突、双向路由、TLS 透传、证书 SAN | 原独立入口可达，原客户端验证成功 |
| `PermissionDenied` | 主体 UID、管理 RBAC、项目权限、连接轮转 | 原作用域查询恢复，越权访问仍遭拒绝 |
| `ImageUnavailable` | 平台、连接、项目、镜像 ID、摘要及可见性 | 目标项目回读唯一匹配，角色报告一致 |
| `WaitingForBootstrap` 或 `BootstrapFailed` | KubeadmConfig、引导 Secret 的 UID 和版本、投递与加入时效 | 原节点正确加入，或隔离旧机并撤销票据后完成替换 |
| `IdentityConflict` | VM UUID、Machine 和 Node UID、providerID、NodeRef | 一一匹配前不认领、不销毁 |
| `CleanupUnverified` | 授权、Guest 观测时效、卷投射和平台标签 | 同一次投递的双侧实测均不可读，控制器明确确认 |
| `NetworkPending` 持续不变 | 管理员核对 Calico、CoreDNS 副本和 kube-dns 就绪端点。若 CoreDNS 反复退出并报告无有效上游，检查节点实际收到的 DNS 地址和转发配置 | 用新租约验证站点域名解析，确认 CoreDNS 和端点就绪，再复核业务探针 |
| `ProbeMissing` 或 `BusinessReady=false` | 最新探针、CNI、CoreDNS、调度、成员变化和探针回收 | 最新报告满足探针条件，复测并重新查询 |
| `ResizeConflict` | 池 UID、资源版本或并发变更 | 读回最新池，重新评估并生成新请求 |

交接问题时提供平台版本、操作时间、阶段、原因码、最后成功步骤及受控回执位置。原始日志与真实标识仅保留在受控环境。进一步排查见[引导诊断](operations/bootstrap.md)、[多租户隔离](acceptance/tenant-isolation.md)和[双平台验收报告](acceptance/platform-support-matrix.md)。
