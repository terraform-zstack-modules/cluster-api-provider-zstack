# 单集群运维访问

此工具只供受信平台进程向已授权运维进程交付指定业务集群的 KCP 管理员 kubeconfig。该证书具有业务集群的 system:masters 权限，禁止交给普通租户、安装器或探针。首次交付只要求业务 API 已认证可用，不等待 CNI 或全部节点 Ready。安装器和探针应另用业务集群内的受限身份。

## 受信端准备

1. 平台认证运维人员后，将该人员和目标集群唯一映射到专用管理 ServiceAccount。按[最小 RBAC 样例](rbac.yaml)配置。平台控制 ops-system 命名空间、短期 TokenRequest、审批文件、审计及子进程。保留 Kubernetes 默认的已认证 API 发现权限。不得向该身份授予其他绑定、CA Secret、通配读取、列举或监视 Secret 的权限。操作人员不能取得管理令牌或更改代理参数和接收进程。关联运维人员与 ServiceAccount UID 的审计映射由平台保管。
2. 准备与[集群提交](../admission/README.md)相同的管理目标 JSON、管理 CA PEM 和该 ServiceAccount 的短期令牌文件。目标 server、caSHA256 和 systemUID 分别固定管理 HTTPS 源站、CA 原始文件摘要和管理 kube-system UID。只允许平台进程读取令牌。不要将文件、令牌或输出写入仓库。
3. 平台根据独立登记和当前管理 API 读取结果生成只读[授权](grant.json)，采用 0400 模式并原子轮换。[请求](request.json)只选取目标，不能指定授权、凭据或 CA 来源。样例均为合成数据，授权已过期。启用管理 Secret 静态加密，管理与业务 API 审计对 Secret、TokenRequest 只保留元数据，禁止代理记录或缓存请求与响应正文。

| 授权字段 | 独立依据 |
| --- | --- |
| principal、principalUID | 该运维身份专属 ServiceAccount 的完整用户名及当前 UID。工具用管理 API 自查主体和四个精确 get 权限。 |
| kind、tenant、namespace、project、name、clusterUID | 只接受 workload。用已授权的租户与项目映射核对同命名空间的 Cluster 及提交回执。 |
| managementUID、infrastructureUID、connectionID | 管理 kube-system UID、该 Cluster 对应的 ZStackCluster UID、受保护端点绑定的连接 ID。 |
| kcpUID、secretUID | 当前控制平面对象和专属 kubeconfig Secret UID。名称分别为集群名加 -cp 和 -kubeconfig。校验双向引用、归属、标签、类型和删除状态。 |
| server、caSHA256 | 独占端点的完整 HTTPS 源站。由有权核验 CA 的管理方从该 Cluster 的 -ca Secret 中单独提取 tls.crt 公共证书 PEM，核对归属后写入受控文件，不能导出 CA 私钥。对文件原始字节计算 SHA-256，用 sha256 加冒号和 64 位小写十六进制数。工具逐字节核对 kubeconfig 中的 CA。 |
| systemUID、validUntil | 可选的业务 kube-system UID。首次引导无独立观测时可省略，工具仍核对独立 CA、端点和业务 UID 与管理 UID 不同。首次核验后应固定业务 UID。有效期取所有权限和证据的最早截止时间，格式为 RFC3339。 |

## 调用和验收

在 Linux 受控环境构建。先由平台预建 0600 私有审计文件，父目录 0700，后续重复调用禁止截断。使用受保护路径及固定接收端，禁用 shell 跟踪、核心转储和输出采集。下例假定环境变量只包含路径。接收端使用已验证的 kubectl，关闭环境代理，不能继承管理凭据。

```bash
go build -o capz-access ./test/delivery/access/cmd
set -o pipefail
./capz-access --target "$MANAGEMENT_TARGET" --ca "$MANAGEMENT_CA" \
  --token-file "$MANAGEMENT_TOKEN_FILE" --workload-ca "$WORKLOAD_CA" \
  --grant "$ACCESS_GRANT" --request "$ACCESS_REQUEST" --audit "$ACCESS_AUDIT" |
  env -i PATH="$PATH" HOME="$PRIVATE_HOME" kubectl --kubeconfig=/dev/stdin auth whoami
```

- 可信管道应返回业务身份 kubernetes-admin。工具在交付前主动通过业务 API 读取 kube-system、验证 SelfSubjectReview，重新读取授权、受保护对象和 KCP 材料，再次验证权限。仅将规范化的单上下文 JSON kubeconfig 写入 Linux 匿名管道。直接运行、重定向到普通文件或命名 FIFO 均被拒绝。不得用 tee、终端或普通文件保存凭据。
- 用过时 UID 或异租户请求复试，预期非零退出、无凭据输出。每次独立请求重新检查，无正向缓存。撤销授权文件或 RoleBinding 可阻止后续交付，不能收回已经下载的客户端证书。已外泄时按实际认证机制隔离并执行凭据与信任链处置。
- 审计为追加 JSON 行，包含请求 ID、UTC 时间、认证身份摘要、目标摘要和结果。身份摘要计算对象是用户名与 UID 的 JSON 数组，目标摘要按请求结构声明顺序对紧凑 JSON 计算，采用 SHA-256。身份尚未认证时摘要为空。先同步 Authorized 再写管道，成功后记录 Delivered，拒绝记录 Denied，输出失败记录 OutputFailed。仅有 Authorized 或进程中断时按可能已披露处置。审计文件不可用时拒绝交付并由平台监控非零退出。审计文件应由平台实时归档和保护。

离线检查需要本地 envtest 资产。运行 `go test -count=1 -run '^Test(Access|ProcessBoundary)$' ./internal/delivery ./test/delivery/access/cmd`。测试在独立管理 API 与两个业务 API 上使用 CAPI 生成的证书、受限 ServiceAccount 及撤权重试，不连接现场。
