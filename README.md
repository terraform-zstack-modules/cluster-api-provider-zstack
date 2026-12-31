# Cluster API Provider ZStack

通过 Kubernetes Cluster API 在 ZStack Cloud 或 ZSvirt 上交付业务集群。v0.2.0 候选版已验证离线创建、独立 API 入口、工作节点扩缩容和受控回收。

- **v0.3 测试站点**　[自动申请](docs/user-guide.md#v03-自动申请)需先启用站点服务，双端验收尚未签收。
- **首次使用**　[使用手册](docs/user-guide.md)涵盖平台准备、申请示例、提交、访问、验收、扩缩容和删除。
- **选型与验收**　核对[支持矩阵](docs/compatibility.md)及[双平台实测报告](docs/acceptance/platform-support-matrix.md)。
- **准备发行物**　按 [v0.2 候选物料流程](test/release/candidate/README.md)核验 Provider、管理盘和节点盘。源码仓库不随附磁盘镜像或现场授权。
- **故障处理**　查看[引导与节点身份](docs/operations/bootstrap.md)、[入口切换](docs/design/endpoint-matrix.md)和[取消与回收](docs/acceptance/cancel-reclaim.md)。

v0.2 使用独立 TCP 入口与版本 2 登记。仓库保留的 v0.1 首机地址示例仅供维护旧环境。
