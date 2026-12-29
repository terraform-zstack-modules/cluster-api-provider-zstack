# 受限来宾观测器

这是 [capz.guest/v1](../../docs/design/guest-trust.md) 的来宾端，目标为 Ubuntu 24.04、Linux amd64。程序不监听端口，不执行输入命令，不持有平台凭据，不签发维护或删除授权。受信宿主端仍须独立核验服务身份、原 VM、Node UID、当前 BootID 和会话代次。普通网络、SSH 或直接提交 JSON 不能代替该通道。

## 重建与交接

在 Linux amd64 构建机预装 Go 1.26.0，按仓库 go.sum 预置模块缓存。在仓库根目录指定全新输出目录。构建会禁用模块代理、工具链下载和 CGO。

```sh
out=$(mktemp -d)/guest
sh cmd/guest-observer/build.sh "$out"
cmp cmd/guest-observer/SHA256SUMS "$out/SHA256SUMS"
(cd "$out" && sha256sum -c SHA256SUMS)
```

Packer 从已复审的 Provider 提交独立取得 [SHA256SUMS](SHA256SUMS)，禁止以包内清单自证。核准程序、固定钩子与 systemd 片段三项后，在业务节点镜像中执行下列步骤。

1. 创建独立、无登录、无附加组、无 sudo 权限的系统账号 capz-observer。镜像中创建空的 root 所有目录 `/var/lib/capz-guest`，权限 0755。封盘前确认没有实例身份、消费记录、水位、旧挑战或 cloud-init 缓存。
2. 安装 root 所有的 capz-guest-observer 到 `/usr/libexec/capz-guest-observer`，权限 0555。将 capz-guest-pin 放到 `/usr/libexec/capz-guest-pin`，90-capz-guest.conf 放到 `/etc/systemd/system/cloud-final.service.d/90-capz-guest.conf`，权限均为 0444。固定钩子依赖系统 sh、coreutils、grep、cmp 与 Python 3。系统 cloud-final 必须在 cloud-init 网络初始化后运行。钩子失败会使该阶段失败，停止签收并检查数据源和权限。
3. 宿主适配器通过独立受保护的通道，以 capz-observer 启动无参数的观测程序。清空环境与附加组，禁用特权提升，移除所有 capabilities，禁用 core dump。只允许访问原元数据地址和所需本地文件，不暴露服务账号令牌、宿主或容器套接字。宿主仅写入一次不超过 1024 字节的挑战并关闭输入。只在退出码 0 时接收一条响应。总预算 8 秒，元数据采样最长 5 秒。进程失败时没有可用证明。

## 证据与失败边界

- 每次 cloud-final 前撤下当前成功记录。首次固定原 VM UUID、BootID 和 ZStack 数据源。只有本次执行前没有原成功标记，且首次启动 cloud-final 成功并生成精确的 CABPK 成功标记，才写入首次消费记录。后续启动需要当前 BootID 对应的成功记录与原实例绑定。缺失时消费状态为 Pending 或无响应，不能以旧记录补签。系统钩子没有宿主输入，不安装云平台写权限。
- 观测进程只读身份和成功记录。唯一可写文件为专属 0600 watermark，存储已接受挑战的最大签发时间，跨进程拒绝重放和乱序。逐级校验 root 目录、文件类型、所有者和权限，拒绝符号链接。不同启动和克隆不能复用旧响应。读取前后身份变化即丢弃本次响应。
- 固定检查 cloud-init 的 zstack、ec2、metadata (http://169.254.169.254) 及 API 2021-03-23。只用直连 GET，先后两次读取同版本 `meta-data/instance-id`，中间读取原 `user-data`。不走代理、重定向或本地正文缓存。只接受明确长度、完整、未编码的 200 application/octet-stream 响应，最多 1 MiB。正文直接丢弃。非空表示 Present。仅当已确认消费、两个实例身份均匹配且原通道明确返回零字节时报告 Absent。超时、拒绝、404、截断、错误页、代理缓存、身份不符均为 Unknown 或无有效响应。宿主端仍须复读平台原副本和维护记录。
- Cloud 构建机只核实了当前数据源、实例身份与非空响应类型。停启后的零字节语义仅在隔离模拟中验证。各目标站点须独立确认原通道可见性、清除语义和未通过权限过滤隐藏内容。未经实测不得启用自动清理签收。

## 验证记录

在可回收的单独 Cloud Linux 构建机执行。模拟需要 sudo、unshare、私有挂载和网络命名空间、ip、setpriv 与 Python 3，不适用于生产机。

```sh
go test -count=1 -cover ./internal/guestobserver
go vet ./internal/guestobserver ./cmd/guest-observer
sh cmd/guest-observer/simulate.sh "$out"
```

- Go 1.26.0 两次离线构建的三项 SHA-256 一致。readelf 确认为 x86-64 ELF64，无 INTERP。测试覆盖源切换、旧启动、克隆、失败记录、过期、重放、读取错误与缓存拒绝。
- 进程模拟在临时文件系统和独立网络内启动固定钩子和真实非特权二进制。校验 root 调用、额外参数、非法输入、重放与路径替换拒绝，非空读取、零长度、403、404、旧成功标记和未完成启动符合预期。对进程标准输出和错误输出扫描随机明文、Base64 和实例标识，命中数为 0。命名空间随进程结束释放。
- 未执行节点盘集成、管理 API、双平台真实停启或端到端验收。此处的输出扫描不替代宿主、云平台和业务集群的日志审计。
