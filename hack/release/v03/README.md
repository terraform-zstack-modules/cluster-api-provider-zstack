# v0.3.0 离线 Provider 候选

使用经过复审的源码和 Packer 节点运行时锁，在 Linux amd64 私有构建目录运行。先按开发工具锁准备本地 Go 模块、官方 clusterctl、controller-gen、kustomize、strace、Python 和 PyYAML。构建阶段不下载依赖。

```sh
python3 -B hack/release/v03/provider.py --runtime-lock "$LOCK" --output "$NEW"
python3 -B hack/release/v03/provider.py --runtime-lock "$LOCK" --verify "$NEW"
```

独立记录输出的 SHA256SUMS 摘要、源码提交和文件权限。核验从源码重建，不执行待验包的工具。目标必须是全新路径。禁止覆盖 v0.2 包、旧审批或在版登记。

预载 OCI 归档后按 infrastructure-zstack/v0.3.0 导入，默认关闭自动交付，保留旧登记与两平台外部入口模板。自动交付挂载 templates/cluster-template.yaml 和 templates/addons/cni/runtime-lock.json，按 automation/config/automation/README.md 绑定角色、配置控制器和独立站点服务。site-gateway 与 site-listener 在 automation 目录。包内不带站点许可、用户凭据或运行记录。

回退前清退自动申请、维护任务、授权和地址，保留审计记录并重新核对旧版的独立批准摘要。禁止对待处理自动申请直接降级。
