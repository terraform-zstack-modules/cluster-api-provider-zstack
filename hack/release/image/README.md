# 离线构建 Provider 镜像

使用 Linux amd64、[工具锁](../../versions.env)中的 Go 版本、Python 3.10 以上和 binutils 的 `readelf`。事先准备与仓库 `go.mod`、`go.sum` 匹配的可信模块缓存，构建期间禁止 Go 下载工具链或依赖。以下命令从仓库根目录执行，输出目录可以不存在或为空。

```bash
python3 hack/release/image/build.py --version v0.1.0 --output bin/release/image
python3 hack/release/image/verify.py --version v0.1.0 --output bin/release/image
python3 test/release/image/test_image.py
```

`image.json` 记录镜像引用、标签、平台、归档和二进制摘要、Go 编译参数及实际链接的模块。源码摘要覆盖 `cmd`、`api`、`internal` 下非测试 Go 文件、模块清单、校验文件和工具锁，按相对路径与文件摘要计算。镜像不含 Git 历史、工作目录、基础镜像、登记文件或凭据。两个脚本均从源码临时副本编译，核验链接依赖与 ELF，使用无特权用户执行 `manager --help`。复验要求归档和元数据与重建结果逐字节一致，不执行来历不明的归档。测试另行解析 OCI 清单、镜像层和配置，比较两次构建并检查篡改拒绝。

向每个获授权的 Linux amd64 管理节点分发已核验的 `manager.oci.tar`，在该节点执行 `k3s ctr images import manager.oci.tar`，用 `k3s ctr images list -q` 检查 `image.json` 中的 `image` 和 `tag` 均存在。索引的两个名称共用一份 manifest 和镜像层。部署使用 `image` 的摘要引用及 `imagePullPolicy: Never`。镜像以 `65532:65532` 运行 `/manager`，所需服务账户、CA、准入证书和只读登记卷由部署环境提供。启动参数检查不能替代管理集群的探针和准入验收。
