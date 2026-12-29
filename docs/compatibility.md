# v0.2 候选组合与发布门槛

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
