# 受保护的管理侧观察工具

在独占试验站点内构建并运行，禁止将可执行环境、凭据目录或原始输出交给租户。该工具只读取管理和业务对象，并通过受控网关查询平台。它不负责批准、登记、安装网络组件、修改申请或清退资源。

1. 对照独立批准的原站点和单申请命名空间渲染附加权限。运维端核对六个对象均不存在后逐个创建，记录 UID、resourceVersion、规则和绑定主体。任一创建失败时仅回收本轮已确认的对象。
2. 在站点私有网络内运行，使用该轮登记生成的绝对路径 `reader` 目录（0700），需能访问管理 API、Gateway 和业务入口。本地 `/dev/shm` 仅暂存本次读取的登记投影，程序退出前删除。观测端从标准输入传入原申请的 [Milestone](../journey.go)，不得接受租户指定的目录或 API 地址。
3. 每轮核验结束先撤销绑定，再删除角色。按原 UID、版本、主体和规则逐项核对，确认读取失权并删除本轮凭据。任何一步无法对账时保留异常记录。

```sh
umask 077
python3 test/internal/unattended/site/report/roles.py "$SYSTEM" "$TENANT" "$REQUEST" > "$PRIVATE/roles.json"
go build -mod=readonly -o "$BIN/report" ./test/internal/unattended/site/report
"$BIN/report" "$READER" registration < "$PRIVATE/milestone.json"
```

| 最后一个参数 | 可核对的事实 |
| --- | --- |
| registration | 当前有效的登记版本、申请与两项集群 UID。ObservedAt 是观察时刻，不能替代写入时间。 |
| target | 原业务 API 地址、公开 CA 及摘要。仅用于独立 TLS 探测。 |
| cni | 原业务集群中 calico-node 的 UID、创建和观察时刻。组件就绪另验。 |
| inventory | 节点可见镜像及 kube-system Pod 和 DaemonSet 的镜像、拉取策略、容忍度。仅记录必要字段，不导出 Pod 环境变量。 |
| 省略 | 同一代申请达到目标状态后的实时交付报告和业务身份。 |

输出只保留在受保护的单轮归档中。节点清单可能受 kubelet 上报上限影响。判定额外缓存、外部依赖和公网拉取时还要比对预载锁、实际运行镜像与独立网络记录。失败或缺项不能按零次处理。
