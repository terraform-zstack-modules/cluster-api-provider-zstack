# 候选组合与发布门槛

## v0.3 自动交付

尚未签收。两端需使用同一批准候选，各自独立完成三轮连续旅程和六项专项。每次平台动作从完成到管理侧可见的延迟及其 p95 均不得超过 60 秒。单控制面 API 中断时长单独测量。独立逐机公钥登记、计算节点日志和平台全量会话取证留待后续版本。

分别保留 [Cloud](acceptance/cloud-unattended.md) 与 [ZSvirt](acceptance/zsvirt-unattended.md) 的原始记录，按[双端复算说明](../test/release/unattended-matrix/README.md)核验。每轮管理机独立分配身份和策略 UID。站点的批准连接、项目和申请主体保持稳定。

### 2026-12-31 验收进度

截至本次记录，两端各有 **0/3 轮**完整旅程通过验收。下表记录上一轮现场结果，不能计入修复后版本的连续轮次。

| 平台 | 已观测到的行为 | 未通过的环节 |
| --- | --- | --- |
| Cloud | 已创建 1 台控制平面和 2 台工作节点 | 控制器在网关首次认领标签删除前报告清理失败。尚未确定具体失败的前置检查，取消后需要人工清退。 |
| ZSvirt | 1 台控制平面和 2 台工作节点达到 `Ready / Delivered`。取消后，控制器自动销毁 3 台 VM，根盘均进入已删除状态。 | 验收程序在扩容前分派参数有误，未发送扩容请求。删除时入口仍有残余连接，地址释放未获确认，申请停在 `CancellationUnconfirmed`。 |

两端本轮业务 VM 和根盘经人工永久清除后回查均为空。管理测试机中有一台正常关机超时，已确认进程退出并移除临时盘。上述人工操作均不计入自动回收成功。

修复版本 [`ecec26f`](https://github.com/terraform-zstack-modules/cluster-api-provider-zstack/commit/ecec26f34151c03ed983705cb844b28516083cd2) 已通过 78 个 Go 包的测试、验收工具测试、静态检查和入口服务 5 轮竞态检测。管理盘在隔离环境通过首启、重启和克隆检查。仍需在两端重新验证启动数据清理、扩缩容、入口与地址释放，完成连续三轮和各六项专项后再更新支持矩阵。

### 已完成站点预演的候选

以下仅列出 20.8 实际核对的组合。预演验证了原盘导入、受限账户、租户隔离、缺证据拒绝和原申请清退。正式旅程通过前，不能据此承诺交付时延或 API 可用性。

| 平台 | API 自报版本 | Go SDK | 业务 API 入口 | 正式签收 |
| --- | --- | --- | --- | --- |
| Cloud | 5.7.0 | ZStack v0.0.10 | ExternalTCP 6443 | 待验 |
| ZSvirt | 1.2.0 | ZSphere v1.2.0 | ExternalTCP 6443 | 待验 |

正式验收尚未通过。Cloud 的一次工作节点创建从平台完成到管理端首次可见超过 67 秒，超出 60 秒逐次上限。取消申请时还存在未确认的创建操作，未能证明自动回收完成。ZSvirt 一次租约读取缺少有效回执，后续冷启动因测试环境关闭而中断。两端都没有完整的单控制面停启中断时长数据。

两端使用 Kubernetes v1.37.4。下表列出原始文件的 SHA-256。管理盘、节点盘与集群模板必须来自同一批准索引。执行前另验索引有效期及目标站点映射。

| 文件 | SHA-256 |
| --- | --- |
| 管理盘 | `d852fb96b5fed66b5c8f01c1892752d29f635c1e084f0b4927229d51e2e78284` |
| 节点盘 | `bc18faa403d0583f692994e6107ff481d4150309144acbf30b683328eac2f9d9` |
| 集群模板 | `91ce53d6fbfa538bcd3ac1c669e9ebecf67679e3a07161ab5da3738304572b10` |

## v0.2 候选组合与发布门槛

**v0.2.0 候选版仅支持下表两种实测组合。** 两端分别执行[离线验收](acceptance/platform-support-matrix.md)，正式矩阵按批准的候选索引和各自的原始验收目录生成。管理镜像采用边缘 KVM，业务节点采用导入镜像。管理入口、工作集群 API 和应用 Service 使用各自独立的地址。

| 平台 | 服务端与 SDK | 网络及工作集群 API | 管理盘 / 节点盘 SHA-256 | 结论 |
| --- | --- | --- | --- | --- |
| [Cloud](acceptance/cloud-airgap.md) | 5.5.22.430，ZStack Go v0.0.10 | L3BasicNetwork，借用独立 TCP 6443 | M / N，按 imports.cloud 复核 | Supported |
| [ZSvirt](acceptance/zsvirt-airgap.md) | 1.2.0.62，ZSphere Go v1.2.0 | L3BasicNetwork，借用独立 TCP 6443 | M / N，按 imports.zsvirt 复核 | Supported |

两行均使用 Kubernetes v1.37.4 和 UserData。仅以下制品和对应模板通过本轮检查，替换任一制品、网络模式、服务端或 SDK 后须重新验收。

| 制品 | SHA-256 |
| --- | --- |
| M 管理盘 | `49de0ecb7c0e6242477e1ba25007df1277c998af47d94870a8b334cd14250ca1` |
| N 节点盘 | `c6e9a9dd26e91cd562f7b23a521ca7cbd3f71db10281202ad51267cc68d922d0` |
| Cloud 模板 | `16849e99b04c68112b3b84a71931166be6f4439882c81a578493e0439eea3017` |
| ZSvirt 模板 | `005b30e0735f5a8fc37bb3374b781b40918b572deaa08d1d475a3bfa25bed2a0` |

## 使用前检查

* 分别登记可信连接、项目、命名空间及受限身份。使用 [候选清单](acceptance/candidate.md) 核实模板、双角色节点镜像、实际导入和引导通道。要求内网 DHCP、UserData 和可验证的引导撤除。登记或可见性不符、跨项目、证书不可信、地址冲突时停止创建。
* 在首台机器前确认地址预留、路由、监听器、证书 SAN 和授权范围。管理端与节点必须能访问同一端点。替换只修改获委托的后端成员，保留原客户端和凭据，记录中断。删除时保留前端、网络、镜像和用户数据。参见[入口切换](acceptance/network.md)与[回执恢复](acceptance/submission-recovery.md)。
* 本组合不支持首机绑定、未核验的原生 VIP 或负载均衡方案。单控制面可能中断。多控制面高可用和应用负载均衡不在可交付能力中。

## 复核发布清单

1. 从独立批准渠道取得 v0.2.0 索引和清单原始字节的 SHA-256。输入均使用受保护普通文件。按[检查器的 manifest](../test/release/matrix/matrix_test.go)生成 CandidateSHA256、Entries、Options。Entries 固定按 cloud、zsvirt 各一行。Combination 逐项包含 Platform、ServerVersion、SDK、Network、Endpoint、Manager、Node、Template。网络为 L3BasicNetwork，端点为 external-tcp-6443。两盘和模板使用带 sha256 前缀的完整摘要。批准摘要、实际标识和原始台账仅在受控目录保留。
2. Status 可为 Unverified、Unsupported、Blocked、Failed 或 Supported。仅 Supported 行填写独立批准的 PlanSHA256、ReplaySHA256 并提供对应目录。其他行留空并在发布评审中附缺口或失败记录。Options 只按原顺序包含全部获支持的 Combination，空集写为空数组。缺项、越界、重复、错版或复用证据均拒绝。
3. 运行下列检查。只对获支持的端设置 CAPZ_MATRIX_CLOUD 或 CAPZ_MATRIX_ZSVIRT 为该端目录。核对每行结果和轮次末尾摘要。单端失败应保留另一端独立结论，禁止发布未通过检查的清单。

```sh
CAPZ_MATRIX_MANIFEST="$MANIFEST" CAPZ_MATRIX_SHA256="$APPROVED_MANIFEST" \
CAPZ_MATRIX_INDEX="$INDEX" CAPZ_MATRIX_INDEX_SHA256="$APPROVED_INDEX" \
go test -count=1 -v -run '^TestReleaseMatrix$' ./test/release/matrix
```

双端发布必须以相同输入另行运行 `TestDualPlatformRelease`，要求两端均为 Supported、专项回执一致且轮次来源独立。空选项清单通过只说明未越界。跳过、合成回归和清单一致性均不能代替三轮现场验收。
