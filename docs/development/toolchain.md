# Provider 工具链与依赖复核

版本和平台摘要见 [versions.env](../../hack/versions.env)。本次在 Darwin ARM64 上验证了隔离 Go 模块。**已确认自有 API 使用 v1alpha1，遵循 CAPI v1beta2 契约**。这项决定只覆盖原型工程，公开发布前要复核兼容期、废弃与转换策略。

## 版本选择

| 输入 | 锁定依据与检查结果 |
|---|---|
| [Go 1.26.0](https://go.dev/dl/#go1.26.0) | CAPI 要求的最低工具链。默认 Go 1.24.3 在禁用自动切换时被拒绝。使用 GOTOOLCHAIN 单独选择 1.26.0，不修改全局环境 |
| [Kubebuilder v4.16.0](https://github.com/kubernetes-sigs/kubebuilder/releases/tag/v4.16.0) | 实测 Darwin ARM64 文件 SHA-256 与发行资产一致，version 返回提交 4d01fcdf146e4d832fc973ef95684a00bcf0f0c0。create api 帮助支持分别指定 resource、controller 和 make |
| [生成器 Go v4 样例](https://github.com/kubernetes-sigs/kubebuilder/blob/v4.16.0/testdata/project-v4/go.mod) | 样例的 controller-runtime v0.25.0 和 Kubernetes 库 v0.37.0 在引入 CAPI 后分别解析为 v0.25.3、v0.37.3。以后者为开发基线 |
| [CAPI 根模块](https://github.com/kubernetes-sigs/cluster-api/blob/v1.15.1/go.mod) 和 [独立 API](https://github.com/kubernetes-sigs/cluster-api/tree/api/v1.15.1/api) | 同时显式要求 v1.15.1。Core、CABPK、KCP 与 clusterctl 的候选补丁保持一致，安装兼容性另验 |
| [Cloud SDK](https://github.com/zstackio/zstack-sdk-go-v2/tree/v0.0.10) 和 [ZSvirt SDK](https://github.com/terraform-zstack-modules/zsphere-sdk-go/tree/v1.2.0) | 两个 pkg/client 与 CAPI、controller-runtime 一起编译。未执行登录、真实平台请求或控制器测试 |

Go 的两个 tar.gz 校验值来自[官方归档清单](https://go.dev/dl/?mode=json&include=all)。实际执行使用 Go 自动下载的工具链。Linux AMD64 发行资产只登记上游摘要，未在该平台运行。

## 隔离复验

从仓库根目录用 Bash 执行。需要可用的 Go 引导程序及模块来源。临时目录保留 go.mod、go.sum 和解析清单，供检查差异。

```bash
(
  set -euo pipefail
  source hack/versions.env
  export GOWORK=off GOENV=off GOFLAGS='' GOTOOLCHAIN="go$GO_VERSION"
  cd "$(mktemp -d)"
  pwd
  go version
  test "$(go env GOVERSION)" = "$GOTOOLCHAIN"
  test "$CAPI_VERSION" = "$CAPI_API_VERSION"
  go mod init example.invalid/capz-probe
  go mod edit -go="$GO_VERSION" \
    -require="sigs.k8s.io/cluster-api@$CAPI_VERSION" \
    -require="sigs.k8s.io/cluster-api/api@$CAPI_API_VERSION" \
    -require="github.com/zstackio/zstack-sdk-go-v2@$ZSTACK_SDK_VERSION" \
    -require="github.com/terraform-zstack-modules/zsphere-sdk-go@$ZSPHERE_SDK_VERSION"
  cat > probe.go <<'GO'
package probe
import (
  _ "sigs.k8s.io/cluster-api/util/conditions"
  _ "sigs.k8s.io/cluster-api/api/core/v1beta2"
  _ "sigs.k8s.io/controller-runtime/pkg/client"
  _ "github.com/terraform-zstack-modules/zsphere-sdk-go/pkg/client"
  _ "github.com/zstackio/zstack-sdk-go-v2/pkg/client"
)
GO
  go mod download
  go list -mod=mod -deps . > packages
  go list -mod=mod -m all > modules
  if grep -E '=>|v0.0.0-00010101000000-000000000000' modules; then exit 1; fi
  grep -Fx "sigs.k8s.io/controller-runtime $CONTROLLER_RUNTIME_VERSION" modules
  for name in api apimachinery client-go; do
    grep -Fx "k8s.io/$name $K8S_MODULE_VERSION" modules
  done
  go build -mod=readonly .
  go mod verify
  LC_ALL=C sort modules | shasum -a 256
)
```

首次复验共 215 个模块条目（含探针本身），24 个传递依赖为带时间戳的伪版本，无本地替换和空提交占位。排序清单 SHA-256 为 `6fc11d566e9014f43b0e73cfb749395aef51a7f8a13a342044ef813f732815e1`。以下为 go.sum 中的模块内容摘要，排除 /go.mod 行。清单或摘要变化时先复核来源与依赖差异。

```text
github.com/terraform-zstack-modules/zsphere-sdk-go v1.2.0 h1:RKpoMWQ1ZT8VX0N5hDnErmz3OwjogGJqUtK2HVdXB+U=
github.com/zstackio/zstack-sdk-go-v2 v0.0.10 h1:7GLm/7jmqCbgV9PdIpP/2XmDb9rp7KV3fIIrBtrEZ+I=
sigs.k8s.io/cluster-api v1.15.1 h1:pbMchRL+8v+guitHNQOEjWjRL8JGrnd1cKoGySawi7A=
sigs.k8s.io/cluster-api/api v1.15.1 h1:BZDPjKYm8n1/zOSNKJVkcZKrTRYJpCQFG8qFHwbSfEw=
```

## 生成前的停止条件

- 在全新探针中移除独立 API 的 require 后，根模块引用的版本变成全零占位，离线解析失败。根模块内的本地 replace 只适用于上游自身。下游要直接锁定发布的 API 模块，不复制相对路径。
- 将两个样例低补丁加入初始 require 后，单查模块可仍显示旧值。加载完整包依赖后再核对最终选择。缺少工具校验、模块摘要不符或出现未审核的替换时停止。
- [InfraCluster](https://cluster-api.sigs.k8s.io/developer/providers/contracts/infra-cluster) 和 [InfraMachine](https://cluster-api.sigs.k8s.io/developer/providers/contracts/infra-machine) 采用 v1beta2 契约。自有 ZStackCluster、ZStackMachine、ZStackMachineTemplate 使用 `infrastructure.cluster.x-k8s.io/v1alpha1`。生成时取 `--version "$PROVIDER_API_VERSION"`，类型目录为 `api/v1alpha1`。在 CRD 源配置声明 `cluster.x-k8s.io/v1beta2: v1alpha1`，通过生成结果验证映射。CAPI 的 Go 导入路径仍为 `sigs.k8s.io/cluster-api/api/core/v1beta2`，发布元数据的契约仍为 v1beta2。
- 从仓库根运行以下检查。未审批或组合漂移时停止。通过后仍需验证生成器摘要和工具链，只在隔离空目录生成。

```bash
(
  set -eu
  source hack/versions.env
  if [ "$PROVIDER_API_APPROVED" != true ] ||
     [ "$PROVIDER_API_VERSION" != v1alpha1 ] ||
     [ "$CAPI_CONTRACT" != v1beta2 ]; then
    echo "未批准的 Provider API 或 CAPI 契约组合" >&2
    exit 1
  fi
)
```
