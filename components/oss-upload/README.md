# OSS 上传组件（Go + MinIO）

基于 `minio-go/v7` 封装的 S3 兼容对象存储上传组件，核心能力：**小文件直传 / 大文件分片并发上传 / 断点续传 / 多文件并发上传 / 进度回调 / HTTP 上传接口（SigV4 预签名直传与服务端代传）**。

本机环境：WSL → Ubuntu → Docker → MinIO，API 地址 `localhost:9000`，控制台 `http://localhost:9001`（`minioadmin / minioadmin`）。

> **HTTP 上传接口**：`go run ./cmd/oss-server` 启动。
> - `POST /api/v1/presign`：生成带 `X-Amz-Algorithm=AWS4-HMAC-SHA256` 等签名参数的预签名 URL，浏览器可直接 PUT 上传；
> - `POST /api/v1/upload`：服务端代传（multipart/form-data）；
> - **可视化测试页面**：`http://localhost:8080/web/upload.html`，选择文件即可看到请求中的签名参数并完成上传。
>
> 完整接口文档、参数格式、配置项、curl 示例见 **[docs/HTTP_API.md](docs/HTTP_API.md)**。

> **零基础读者请先看这里**：所有 .go 文件都已加上详细的中文注释，不仅解释“做了什么”，还解释 Go 语法（比如 `struct` 结构体、`func` 函数、指针 `*`、`chan` 通道、`goroutine` 协程）和背后的设计原因。
> 建议按下面的顺序阅读，由浅入深：
>
> 1. `oss/types.go` —— 组件用到的数据类型、常量、函数式选项（先认识“零件”）
> 2. `oss/config.go` —— 如何创建客户端、默认配置怎么补
> 3. `oss/upload.go` —— 上传入口，看清“小文件 / 大文件”的分叉逻辑
> 4. `oss/progress.go` —— 进度统计（顺便学并发安全的原子操作）
> 5. `oss/checkpoint.go` —— 断点文件如何保存（临时文件 + 改名的原子写法）
> 6. `oss/multipart.go` —— 核心难点：分片、并发、续传、重试、合并
> 7. `oss/ops.go` —— 下载/列举/删除等辅助操作
> 8. `cmd/oss-upload/main.go` —— 命令行程序如何把以上能力串起来
> 9. `oss/unit_test.go` → `oss/integration_test.go` —— 如何用测试验证代码
>
> 每个文件开头都有一段“导读”注释，先读它再往下看，效果更好。

## 目录结构

```
oss-upload/
├── go.mod / go.sum
├── oss/                       # 核心封装（可直接 import "oss-upload/oss"）
│   ├── config.go              # 配置、校验、客户端创建、EnsureBucket、WithBucket
│   ├── types.go               # UploadOptions / Option / Progress / Result
│   ├── upload.go              # Upload / UploadFile / UploadFiles 入口
│   ├── multipart.go           # 分片规划、并发上传、重试、合并、断点恢复
│   ├── checkpoint.go          # 断点持久化（原子写）、文件指纹
│   ├── progress.go            # 线程安全进度统计与节流回调
│   └── ops.go                 # Stat / Exists / List / Download / Remove / Abort
├── cmd/oss-upload/main.go     # CLI 命令行工具
├── cmd/oss-server/main.go     # HTTP 上传接口服务（presign / upload / health / config）
├── web/upload.html            # 可视化测试页面（展示 X-Amz-* 签名参数并上传）
├── docs/HTTP_API.md           # HTTP 接口文档与测试示例
└── oss/*_test.go              # 单元测试 + 真实 MinIO 集成测试
```

## 快速开始

```bash
cd D:/w-github-project/GO_Study/components/oss-upload
go run ./cmd/oss-upload upload ./big.zip
```

在代码中使用：

```go
import "oss-upload/oss"

client, _ := oss.New(oss.Config{
    Endpoint:  "localhost:9000",
    AccessKey: "minioadmin", SecretKey: "minioadmin",
    Bucket:    "test",
    PartSize:  16 << 20,   // 16MiB，可调
    Threshold: 32 << 20,   // 超过此大小分片上传
    Concurrency: 4,        // 单文件并发片数
})
client.EnsureBucket(ctx)

res, err := client.UploadFile(ctx, "./big.zip", "backup/big.zip",
    oss.WithProgress(func(p oss.Progress) {
        fmt.Printf("%s %.1f%%\n", p.ObjectName, p.Percent)
    }),
)
```

- 小文件（< `Threshold`）：单次 PUT。
- 大文件：按 `PartSize` 切片，多 worker 并发 PUT，最后合并。
- 多文件：`client.UploadFiles(ctx, paths, opts...)`，结果与输入顺序一致，逐文件报错。

## 断点续传

上传中断（Ctrl+C、网络中断、进程退出）后，用**完全相同的文件名和对象名**重新执行上传即可自动续传：

```bash
go run ./cmd/oss-upload upload -part-size 5m -threshold 10m ./big.iso
# Ctrl+C 中断
go run ./cmd/oss-upload upload -part-size 5m -threshold 10m ./big.iso   # 从断点继续
```

实现要点：
1. 每片上传成功后，把 `uploadID`、已成功分片的 ETag、文件指纹原子写入本地断点文件（默认系统缓存目录，可用 `-cpdir` 或 `oss.WithCheckpointDir` 指定）。
2. 续传时先校验文件指纹、大小、分片方案是否与断点一致，防止"文件变了还续传旧数据"。
3. 再调用服务端 `ListParts` 交叉核对：只信任本地记录与服务端 ETag、大小都一致的分片，跳过它们，只补传缺失分片。
4. 全部完成后合并分片并删除断点；用 `WithDisableResume()` 可忽略断点强制重传。

## CLI 命令

```
oss-upload upload   [-object NAME] [-prefix P] [-part-size 16m] [-threshold 32m] [-c N] [-fc N] [-no-resume] <file...>
oss-upload download [-o FILE] <object>
oss-upload ls       [-prefix P]
oss-upload rm       <object...>
oss-upload abort    <object> [local-file]
oss-upload pending  [-prefix P]
```

全局参数：`-endpoint`、`-ak`、`-sk`、`-bucket`、`-ssl`、`-cpdir`；亦可用环境变量
`MINIO_ENDPOINT` / `MINIO_ACCESS_KEY` / `MINIO_SECRET_KEY` / `MINIO_BUCKET` / `MINIO_SSL`。

## 测试

```bash
go test ./...                       # 含本机 MinIO 集成测试
go test -short ./...                # 只跑单元测试（不依赖 MinIO）
```

集成测试覆盖：小文件上传下载一致性、大文件分片（中断后）续传、多文件并发上传。
