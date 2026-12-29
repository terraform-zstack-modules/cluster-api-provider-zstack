# 业务集群离线安装 Calico

适用 Kubernetes v1.37.4、Linux amd64、Calico v3.33.0、IPv4 VXLAN，限全新业务集群。安装入口只有受信平台流程。禁止将业务 CNI 部署到管理集群，也不要同时运行另一个 CNI 安装器。API 可达且 kubeadm 已发布配置即可开始，Node Ready、CoreDNS 可用和跨节点通信另行验收。

## 制品与前置证据

在锁定依赖的构建环境从仓库根目录生成单个安装程序。离线打包时保留可执行文件、此目录的原清单、锁、示例、RBAC、说明、仓库根 LICENSE，以及节点构建实际使用的 runtime lock。记录二进制及各文件的 SHA-256，传输后在受信环境校验。程序内嵌原清单和插件锁，不下载镜像、插件或版本信息。

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o capz-cni ./templates/addons/cni/cmd/install
```

1. 从已签收的节点版本取得 **实际** `tests/runtime/lock.json`，对应制镜流程须已在每个候选节点验证 containerd 的 `k8s.io` 命名空间导入结果。按 [插件锁](lock.json) 对照 Linux amd64 子清单、配置摘要以及原名原标签。程序只比对签收清单，不直接访问节点 CRI。不要用插件锁本身代替真实节点预载证据。主容器和全部初始化容器均固定 `imagePullPolicy: Never`。
2. 复制 [example.json](example.json) 到受控目录。填入业务 API 的 HTTPS 地址、独立登记的业务 `kube-system` UID 和实际网段。管理、节点、Pod、Service 必须是不重叠的规范 IPv4 CIDR。首版为三节点预留至少三个 Calico 默认 /26 地址块，因此 Pod 网络须为 /24 或更大。将其他非默认路由写入 `routes`，与 Pod 或 Service 重叠即停止。没有其他路由须显式提供空数组。
3. 对每条节点间底层路径核验双向 UDP 4789 和无分片路径 MTU。可用禁止分片的 IPv4 ICMP 探测取最小可达载荷加 28 字节，并结合 UDP 实测和网络设备记录确认。未获证据时不要设置 `udp4789Verified`。将实测最小值填入 `measuredPathMTU`，`mtu` 必须恰好减 50，且不少于 1280。示例的 1500/1450 只是演示。若路径尚未就绪，由网络管理员在同等路径预先取证。安装程序验证输入约束，不替代实测。

| 清单容器 | 预载镜像，均带 v3.33.0 标签 |
|---|---|
| upgrade-ipam、install-cni、calico-kube-controllers | quay.io/calico/calico |
| cni-plugins | quay.io/calico/third-party-cni-plugins |
| ebpf-bootstrap、calico-node | quay.io/calico/node |

渲染时将 calico-kube-controllers 就绪探针的单次超时设为 10 秒，与存活探针一致。虚拟机内启动健康检查进程可能超过默认的 1 秒。保留两种检查的原命令、间隔和成功判据。若持续超时，检查节点负载、控制器日志和 API 连通性，不能凭容器处于 Running 判断就绪。安装器不会覆盖先前已创建的不同声明。

## 目标权限与执行

以下命令在离线发布目录运行。TARGET 和 RUNTIME_LOCK 分别指向审核后的目标文件与节点清单，CA 指向独立登记的业务 CA。输出的 List 供审核和授权准备，**不要整份 apply**。

```sh
./capz-cni -target "$TARGET" -runtime-lock "$RUNTIME_LOCK" > rendered.json
./capz-cni -target "$TARGET" -runtime-lock "$RUNTIME_LOCK" -grants > grants.json
sha256sum rendered.json grants.json
```

1. 受信平台的业务集群授权流程在该业务 API 核验目标 UID，逐个 GET、核对并只创建缺失的 `grants.json` 八项，以及 [专用身份及权限](installer-rbac.yaml)。这八项是 Calico 的四个 ClusterRole 及四个 ClusterRoleBinding，先角色后绑定。已有项须与锁定内容及目标标记一致，异主或漂移即停。平台需有预置这些授权的独立权限。安装器对这八项仅有具名 get，无 bind、escalate 或 RBAC 写权限。
2. 平台向 `kube-system/capz-cni-installer` 签发短期、仅用于目标 API 的 TokenRequest 令牌，写到受控临时文件 TOKEN_FILE，权限 0600。安装器不读 kubeconfig，不使用默认上下文、代理或重定向。该身份可创建集群级 CRD 和 kube-system 的特权网络工作负载，必须限制在受信流程内，不能下放租户。Kubernetes 集合 create 无法用 resourceNames 限制，按需通过平台准入再限制来源与资源。安装结束或中止后撤销临时授权并移除令牌，保留 Calico 运行角色与绑定。
3. 运行下列命令。程序先验证 TLS、精确服务账号、无通配管理权限、目标 UID、版本和 kubeadm-config 网段，再逐项读回 38 个对象，对缺项做 SelfSubjectAccessReview。全部预检成功后只 POST 缺失的 30 项以内的非 RBAC 对象，不更新、不删除。身份及权限审查请求不持久化。

```sh
./capz-cni -apply -target "$TARGET" -runtime-lock "$RUNTIME_LOCK" -ca "$CA" -token-file "$TOKEN_FILE"
```

成功计数是本次创建的对象数。连续重放应为 0。网络中断、令牌失效、创建冲突或响应不确定时先停止，恢复同一目标、同一制品和必要授权后重跑，重新读取全部对象。`CNIPreinstalledRBACRequired` 要求平台补齐运行授权，`CNIObjectConflict` 要求人工核对目标、版本及实际声明，禁止盲目覆盖。若 API 返回对象缺失或安装后组件尚未就绪，不得报告业务就绪。

## 复验与许可

仓库根目录在准备好独立 envtest 资产后运行 `go test -count=1 ./test/templates/network`。测试使用临时业务 API 和专用 SA 令牌，模拟版本发现及传输中断，验证真实对象默认值、拒绝和重放，不启动 Pod。真实无公网环境仍须核验 CRI 缓存、出站记录、DNS、策略、实际 MTU 和跨节点通信。

[calico.yaml](calico.yaml) 是 [Project Calico v3.33.0 原清单](https://github.com/projectcalico/calico/blob/v3.33.0/manifests/calico.yaml) 的逐字节副本，版权归 Project Calico 贡献者，按 [Apache License 2.0](../../../LICENSE) 分发。原件保持不变，渲染时移除服务器管理的 status，配置 VXLAN、网段、MTU、仅 Felix 探针和本地镜像策略，附加目标与摘要注解。镜像另由节点版本流程管理，本目录不包含镜像。
