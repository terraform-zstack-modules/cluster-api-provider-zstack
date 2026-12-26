# 业务节点镜像目录验收

集群入口按已登记的连接和请求版本查找唯一镜像。验收以[交付契约](node-contract.md)为准。**本目录只演示合成数据互操作，未认定 Cloud 或 ZSVirt 的任何平台版本可用。** 测试代码没有生产目录、控制器或云端写入能力。

## 三份独立证据

| 来源 | 核对方式 |
|---|---|
| 镜像团队的制品清单 | 复核固定的系统来源、依赖、架构和版本。比对构建输入与输出的锁定摘要、源码修订、虚拟容量和压缩字节数。对原始 QCOW2 的完整字节计算 SHA-256。 |
| 受信发布记录 | 同时锁定制品版本、架构、Kubernetes 补丁、构建修订、物料摘要、文件摘要和双角色报告摘要。核对报告关联同一文件和物料，确认模板无身份残留，初始化、加入、重启、反例及清理均通过。 |
| 平台团队的导入证明 | 在目标项目复查原始制品摘要、双角色报告关联、目标 ID、可见性与可用状态。对照独立登记的目标 ID。部署前重新核实授权与在线可用性。 |

Packer 的 `inventory.json` 和 `verification.json` 提供物料及磁盘依据。将 `inventorySha256`、`fileSha256` 和双角色 JSON 报告原始字节的 SHA-256 统一为 `sha256:` 加 64 位小写十六进制数，分别记录为 `lockDigest`、`fileDigest` 和 `roleReportDigest`。`sourceSha256` 标识构建使用的中间基盘，导入记录的 `sourceDigest` 必须对应最终交付盘。平台若转换格式，需另附经核实的转换链、转换后摘要与内容等价证明。示例仅接受原始 QCOW2，无从核验的转换停止启用。

## 查找与拒绝

从[连接登记](../design/connection.md)获取当前授权范围，按以下六项完全匹配。凭据轮转后重新检查权限。凭据版本、显示名称和 Secret 名称都不能作为跨范围候选的依据。

```text
(platform, namespace, connectionID, project, architecture, version)
```

请求的 `nodeRelease` 对应制品 `version`，还要核对 Kubernetes 版本及网络插件。两个角色共用同一条映射。结果保留查找键、`imageID` 和 `sourceDigest`，并按制品版本追溯验收证据。已有机器继续使用原绑定，目录变化不会修改机器归属。

| 拒绝字段 | 补救 |
|---|---|
| `/buildInput/dependencies/<组件>`、`/buildOutput/lockDigest`、`/buildOutput/sourceRevision` | 恢复可追溯来源，重新验签并锁定输入 |
| `/buildOutput/fileDigest`、`/roles/<角色>/fileDigest`、`/platformImport/roleReportDigest` | 对同一交付盘重新计算摘要，复验两个角色并登记报告 |
| `/platformImport` 缺失或冲突 | 补齐目标范围记录或消除冲突，禁止取第一条或回退到同名镜像 |
| `/platformImport/connectionID`、`project`、`architecture`、`version` | 逐项复核当前登记与目标导入凭据，禁止跨范围借用 |
| `/platformImport/sourceDigest`、`imageID`、`visible`、`state` | 复核导入链、目标 ID 和项目权限，确认可见并处于 Ready 状态 |

相同有效记录重复登记只保留一次。相同键出现不同目标或证明时暂停启用。更换文件或目标 ID 时分配新发行版本，重新登记映射及验收证据。撤回时保留历史并停止新建，旧版本仍有效且明确选中时方可恢复选取。所有拒绝均返回字段和修复建议，不能生成创建请求。

## 合成验收

1. 在仓库根目录运行 `go test -count=1 -v ./test/images/node-catalog`。测试读取[连接样例](../../test/fixtures/connection/policy.json)、[合成制品](../../test/images/node-contract/fixtures/artifact.json)和[双平台记录](../../test/images/node-catalog/fixtures/catalog.json)。两个同名镜像应分别解析为 `image-demo-1` 和 `image-demo-2`。
2. 检查拒绝与来源测试。修改作用域、版本、摘要或可用状态均应返回空映射，模拟创建回调调用数为零。轮换测试还应拒绝冲突、缺失新证据和已撤回的版本，并恢复旧映射。
3. 只提交合成夹具。测试中的 `approval` 和摘要均为虚构的已核验输入，无法证明真实签名、平台状态或文件真实性。实际 UUID、导入响应、原始报告、凭据与连接信息留在受控环境。
