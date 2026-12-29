# 自动探针与受控访问验收

## 调用约定

- 管理协调器使用 [Monitor](../../../internal/automation/readiness/round.go)。由受保护的站点登记提供固定业务 API、业务 CA 文件原始字节的 SHA-256 小写十六进制、独立 kube-system UID、CAPI Cluster UID 及 Kubernetes 版本。Observe 每次实时汇总平台、Machine、Node 和网络组件。首次报告须在一分钟内。管理端用不可由租户访问的独立命名空间和非缓存客户端读写轮次。
- 调用 Reconcile 处理拓扑变化、重试和过期。最新尝试保存在管理端 `probe-<Cluster UID 原始字节的 SHA-256 小写十六进制>` ConfigMap。按资源版本先写进行中，再逐项记 UID，最后写结果。不要删除未清退的记录。复用[原探针判据](../../../docs/acceptance/network.md)，仅两端位于不同工作节点、三条路径匹配、回收确认、成员未变化且报告和结果均有效时放行业务。单 worker 只报 SingleWorker。Query 不签发令牌、不创建探针、不更新台账。
- 中断时保持阻塞。确认原写入者停止后，读受保护的 `data.attempt`，将 Latest.Round 传给 Recover。只按原 UID 清理，缺失回执时必须由受保护审计补充当轮创建 UID。仅凭同名对象不能补签。恢复后原轮次标为中断，必须执行新一轮。退役前确认已清退并按站点审计策略归档原记录。
- 用户主动取用时调用 [Access.Download](../../../internal/automation/readiness/access.go)。Caller、Site 和 Reader 分别对应同一管理端上的真实请求身份、受信策略读取端和只允许按名称读取指定 CAPI、基础设施、KCP 与 Secret 的专用交付 SA。Lookup 按 Cluster UID 重读受保护的登记，绑定申请 UID、交付 SA、凭据 UID 和集群身份。审计失败即拒绝继续。AccessBroker 内部交付事件和用户领取事件按不同 ID 记录，前者只证明受信进程取得输入。只有用户事件 Delivered 表示领取成功。
- 自动创建两个独占、启用 restricted 策略的命名空间。capz-probe 的 runner 可在本命名空间创建、读取、删除 Pod 和 Service。capz-access 的 reader 无该权限。二者可列 Node、读取 kube-system，另有 Kubernetes 的发现、自查和公开信任包读取权。检查继承的绑定和角色，拒绝额外授权。站点须限制其他写入者及准入变更。权限和专用 SA 跨轮次保留至集群退役，令牌通过 TokenRequest 签发 600 秒。用户凭据仅含 reader 令牌、业务 CA 和地址。策略和登记剩余有效期必须超过 11 分钟。撤权立即拒绝新领取，已发令牌在有效期内仍可能可用，紧急撤权须注销原 reader SA 并核对旧令牌失效。

## 回归

在准备好依赖和 envtest 的隔离 Cloud 构建机上从仓库根目录运行。

```sh
KUBEBUILDER_ASSETS="$ASSETS" GOPROXY=off go test -mod=readonly -count=1 \
  ./internal/workload ./internal/automation/readiness/... ./test/workload/probe/... \
  ./test/integration/auto-probe ./internal/delivery
```

合成测试覆盖过期、重放、身份变化、并发写入、进行中轮次、失败、单 worker、内置角色扩权与跨域访问。envtest 覆盖探针准入及 UID 冲突、既有交付管道的 Secret 限权与认证。真实集群检查由显式 `liveprobe` 标签启用。

## 2026-12-29 · Cloud 隔离 KVM

1. 使用[离线 CNI 验收](../auto-cni/README.md)同一候选盘启动一台控制平面和两台 worker。隔离桥无外联网卡，DNS 无外部转发。逐机校验 v1.37.4 和 11 个预载镜像，工作节点间双向 UDP 4789 和 MTU 1500 通过。kubeadm init 及两次 join 后安装 Calico，Node 由 0/3 变为 3/3 Ready。Calico 节点 3/3，控制器 1/1，CoreDNS 2/2。
2. 专用测试集群按上述 CNI 目录格式提供 plan.json、ca.pem、client.pem 和 client.key，另备匹配该业务 CA 的临时 CAPI 形状客户端证书 reader.pem 和私钥 reader.key，主体为 kubernetes-admin、组为 system:masters。仅在隔离夹具中充当受信输入。为三台节点设置唯一的合成 providerID。运行下列命令，实测 13.49 秒通过。探针按默认调度落在两个不同 worker，Pod IP、ClusterIP、完整服务域名均回读本轮标记。状态 Passed，BusinessReady 和 CleanupConfirmed 同时成立，独立回查探针 Pod 和 Service 各 0 个。交付的令牌可列 3 台 Node，列 Secret 得到 Forbidden，改用其他项目时输出 0 字节。
3. 04:30:36 UTC 前销毁 3 台虚机、私网、入口转发、独立管理 API、写层与临时凭据。复核候选盘未变化后清理专用候选和构建物。

```sh
CAPZ_PROBE_DIR="$PRIVATE_DIR" CAPZ_PROBE_APPROVED="$APPROVED_SHA256" GOPROXY=off \
  go test -tags=liveprobe -count=1 -mod=readonly -run '^TestLiveProbe$' -v ./test/integration/auto-probe
```

本轮业务 API、调度、网络、TokenRequest、读写权限及清退为实测。管理侧登录、策略、Machine 归属、CAPI Secret 及轮次存储由测试夹具提供。未验证平台资源分配、真实租户登录和完整站点交付。
