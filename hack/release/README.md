# ZStack 基础设施 Provider v0.1.0 离线包

本包面向 Linux amd64 管理节点。业务集群使用 Kubernetes v1.37.4、Calico v3.33.0。管理端须另行准备离线 K3s、cert-manager v1.21.3、CAPI Core、CABPK、KCP 和官方 clusterctl v1.15.1。本包不含上游控制器镜像、业务节点磁盘或现场登记。

## 从源码构建

在 Linux amd64 源码根目录准备 Go 1.26.0 和已核验的模块缓存、Python 3.11 以上及 PyYAML、binutils、strace、controller-gen v0.22.0、kustomize v5.8.1、clusterctl v1.15.1。工具应位于 PATH 或仓库 bin。需要允许 strace 对子进程注入 socket 失败。RUNTIME_LOCK 指向实际制镜使用的 tests/runtime/lock.json，首版只接受与测试中固定摘要一致的文件。输出目录必须尚不存在。

```sh
make release RUNTIME_LOCK="$RUNTIME_LOCK" RELEASE_DIR="$PWD/bin/release/v0.1.0"
```

发布流程在两个独立目录生成 CRD、Webhook 和角色并核对仓库基线，构建控制器、预检工具与 CNI 安装器，比较全部文件字节摘要，最后验证本地消费和拒绝场景。将输出的 SHA256SUMS 文件摘要通过独立可信渠道登记。重验已信任的本地包可在同一构建环境运行 `python3 -B test/release/check.py bin/release/v0.1.0`。该命令会执行包内工具，禁止用于未经核验的输入。

## 管理端交接

1. 在版本目录先核对独立登记的 SHA256SUMS 摘要，再执行 `sha256sum -c SHA256SUMS`。逐台管理节点执行 `k3s ctr images import manager.oci.tar`。用 `k3s ctr images list -q` 和 `k3s crictl inspecti` 核对 image.json 中的引用与摘要。控制器只用本地摘要，不拉取镜像。
2. 将以下离线源合入管理安装流程的 clusterctl 配置。URL 使用当前版本目录下的绝对路径。只读预检使用 `CLUSTERCTL_DISABLE_VERSIONCHECK=true clusterctl generate provider --config "$CONFIG" -i zstack:v0.1.0`。实际安装时须在同一管理安装流程显式锁定全部上游本地源和版本，先确认 cert-manager 可签发证书，再由 clusterctl 安装。不可用示例中的单个源触发上游默认下载。

```yaml
providers:
- name: zstack
  type: InfrastructureProvider
  url: /opt/releases/v0.1.0/infrastructure-zstack/v0.1.0/infrastructure-components.yaml
```

3. 默认命名空间为 cluster-api-provider-zstack-system。若覆盖安装命名空间，使用 clusterctl 的目标命名空间参数同时变更证书、准入和绑定。检查 cluster-api-provider-zstack-controller-manager 的 Ready、Webhook 服务端点、证书 Ready、CA 注入和受保护字段的非控制器写入拒绝。确认上游控制器及准入已就绪后再提交业务声明。服务账号仅对 Secret 有 get 动作，但范围覆盖所有命名空间，须隔离管理集群和受信管理员。

## 业务端交接

在版本目录执行 `./capz-render infrastructure-zstack/v0.1.0/cluster-template.yaml "$VARIABLES"`，按 templates/kubeadm/README.md 审核输入和输出。示例仅供测试。生成业务对象后，由受控流程取得实际 Cluster 与 ZStackCluster UID，再将受信登记 JSON 投影到控制器所在命名空间的 capz-registration Secret，键为 registration.json。卷按 0444 只读整目录挂载，允许延迟就绪和轮换。缺失或不匹配时禁止云端操作。不要把连接凭据、登记或业务引导数据放入发布包。

业务 API 就绪后进入 templates/addons/cni，按 README.md 使用 capz-cni 和 runtime-lock.json 完成授权、安装与重放检查。独立核对实际业务目标、预载证据、网段、路径 MTU 和 UDP 4789。安装器不操作管理集群。镜像导入、实际准入、业务节点注册和跨节点网络需在现场分别验证。
