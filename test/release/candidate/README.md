# v0.2.0 离线候选物料

本流程生成 Linux/amd64 的交付草稿，核对受控输入和交付字节。批准、平台在线授权、日志隔离、管理首启和三轮断网验收均须另行取证。缺少任一前置验收时不签收。v0.1.0 沿用原发布流程与 managed 模板，不能改标签升级。

## 1. 从已复审源码重建 Provider

在受保护的源码根目录执行。要求 Go 1.26.0 及已核验模块缓存、controller-gen v0.22.0、kustomize v5.8.1、官方 clusterctl v1.15.1、Python 3.11+、PyYAML、readelf、strace。运行目录隔离公网，PATH 指向受信工具。RUNTIME 是制镜使用的原始 runtime lock。PROVIDER 指向新的发布目录。

```sh
python3 -B test/release/candidate/provider.py --runtime-lock "$RUNTIME" --output "$PROVIDER"
python3 -B test/release/candidate/provider.py --runtime-lock "$RUNTIME" --verify "$PROVIDER"
```

生成器在私有目录构建两遍，核对全量文件、执行位和 SHA256SUMS。复核命令从受信源码独立重建，拒绝额外文件、符号链接或旧镜像，不运行送检目录的程序。检查使用隔离 HOME，对渲染子进程拒绝创建 socket，比较两个命名空间的组件、两套七对象声明、CNI 和最小授权。

本地 clusterctl 源使用绝对路径 `$PROVIDER/infrastructure-zstack/v0.2.0/infrastructure-components.yaml`。显式选择 `-i zstack:v0.2.0 --flavor cloud` 或 `--flavor zsvirt`，使用预检并批准的项目变量。等价离线渲染命令如下。示例仅供结构验证，不可直接部署。

```sh
"$PROVIDER/capz-render" cloud "$PROVIDER/templates/cluster-template.yaml" "$PROVIDER/templates/kubeadm/example.json"
"$PROVIDER/capz-render" zsvirt "$PROVIDER/templates/cluster-template.yaml" "$PROVIDER/templates/kubeadm/example.json"
```

先由管理员按包内 `docs/design/endpoint-matrix.md` 准备独立 TCP 前端和成员，确认双向可达、证书与故障切换。只在 CAPI Cluster 上声明入口。基础模板仅供受信渲染器读取。两套 flavor 都显式使用 external。

管理器只读挂载两个可选 Secret，文件模式 0444，不用 subPath。冷启动允许缺省，空挂载不提供授权。管理员以受控流程发布 `capz-registration` 到 `/etc/capz`，登记入口为 `registration.json`。将独立签发及审查的 `<VMUUID>.grant.json` 和 `<VMUUID>.guest.json` 归集到 `capz-cleanup`，挂载到 `/etc/capz-cleanup`。按每个 Secret 数据总量不超过 1 MiB 预检容量并留轮换余量。超限时停止受理并先完成归档和授权的回收，不截断、不覆盖在用机器的证据。禁止租户写入，不把任何 Secret 放进镜像或物料清单。

## 2. 关联管理包、两个原始盘和现场记录

Packer 管理包用独立审批的 materials.lock，锁定 Provider 的 SHA256SUMS、image.json 的 image 与 digest 以及配套上游归档。用管理包真实 SHA256SUMS 的独立批准摘要构建管理盘。不要在制镜后回写包内文件。以下目录均置于源码之外，受保护且只读。

| 参数 | 输入 |
| --- | --- |
| --tools | 受信验收主机的四个独立命令。只接受 0755 的普通文件，逐一从源码重建比对 |
| --bundle | Packer 生成的完整管理包，含 zstack、images.tsv、materials.lock、rendered、双端 validation 和 SHA256SUMS |
| --management | management.json 和未启动的 management.qcow2 |
| --node | verification.json、inventory.json 和未改动的 node-runtime.qcow2 |
| --reports | 双角色离线验收 roles.json 和独立制品核验 verified.json |
| --imports | 受信平台方预核实的 imports.json 文件，不含凭据、用户数据和原始日志 |

imports.json 的顶层仅有 cloud 和 zsvirt。各项必填 platform、serverVersion、connectionID、namespace、project、nodeRelease、management 和 node。每份导入记录填写 imageID（32 位小写十六进制）、sourceDigest（原始盘字节摘要）、visible（true）、state（Ready），node 另填 roleReportDigest。两端共用节点版本和盘，分别核对部署范围与版本。未经验证的转换盘不接受。摘要统一为 sha256 前缀、冒号和 64 位小写十六进制数。

管理面在隔离边缘 KVM 启动时，management 仅填写 mode（EdgeKVM）、sourceDigest 和 siteEvidenceDigest，不填平台镜像 ID。后者锁定同目录的 edge-cloud.json 或 edge-zsvirt.json 原始文件。现场记录仅包含平台方复核的 platform、connectionID、project、serverVersion、mode、sourceDigest、bundleDigest（管理包 SHA256SUMS 摘要）、state（Ready）、bootID、namespaceUID（管理集群 kube-system UID）和 captureDigest（受保护现场原始记录摘要）。人工复审需独立核验原始记录与环境归属。边缘证据不能证明原生管理盘导入或克隆隔离。

## 3. 对照独立批准的索引

```sh
mkdir -m 700 "$TOOLS"
for tool in access admission resize watch; do
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 GOWORK=off GOPROXY=off \
    go build -trimpath -buildvcs=false -mod=readonly -pgo=off -ldflags='-s -w' \
    -o "$TOOLS/$tool" "./test/delivery/$tool/cmd" || exit 1
  chmod 0755 "$TOOLS/$tool"
done
set -- --tools "$TOOLS" --runtime-lock "$RUNTIME" --bundle "$BUNDLE" --management "$MANAGEMENT" \
  --node "$NODE" --reports "$REPORTS" --imports "$IMPORTS"
python3 -B test/release/candidate/release.py "$@" --draft "$NEW_INDEX"
# 复审后从独立受保护渠道取得批准索引和 64 位十六进制摘要
python3 -B test/release/candidate/release.py "$@" --verify "$APPROVED_INDEX" --approved-sha256 "$APPROVED_SHA256"
```

索引置于包外并按受控材料保管。禁止直接把待验草稿自报的摘要用作批准值。核验从源码重建管理器与工具，按管理包实装清单和双端准入声明逐项重放，重新读取两块盘和报告，逐字节核对批准索引。原始 runtime lock 与节点 inventory 的序列化可以不同，需同时核对各自文件摘要及解析后的完整内容。缺项、交叉使用报告、配置漂移、替换同名盘或改动索引时拒绝。

`python3 -B -m unittest discover -s test/release/candidate -v` 只演练合成边界，不产生平台验收结果。
