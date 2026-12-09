# HTTP 文件上传接口文档

基于 MinIO 的文件上传 HTTP 服务，使用 SigV4（`AWS4-HMAC-SHA256`）签名。提供两种上传方式：

1. **服务端代传** `POST /api/v1/upload` —— 浏览器传文件给本服务，服务再传给 MinIO；
2. **预签名直传** `POST /api/v1/presign` —— 服务生成带 `X-Amz-*` 签名参数的 URL，浏览器直接 PUT 到 MinIO，**可在请求中看到完整签名参数**。

---

## 一、启动服务

```bash
cd D:/w-github-project/GO_Study/components/oss-upload
go run ./cmd/oss-server
```

启动后输出：

```
oss-server 已启动: :8080
  MinIO:     localhost:9000 (SSL=false)
  默认桶:    test
  最大上传:  1024 MB
  测试页面:  http://localhost:8080/web/upload.html
```

**可视化测试页面**：浏览器打开 `http://localhost:8080/web/upload.html`，选择文件即可看到请求中的签名参数并完成上传。

### 配置项（环境变量）

| 环境变量 | 默认值 | 说明 |
|---------|-------|------|
| `MINIO_ENDPOINT` | `localhost:9000` | MinIO API 地址（不带 http://） |
| `MINIO_ACCESS_KEY` | `minioadmin` | 访问密钥 |
| `MINIO_SECRET_KEY` | `minioadmin` | 秘密密钥 |
| `MINIO_BUCKET` | `test` | 默认存储桶（请求可用 `bucket` 参数覆盖） |
| `MINIO_REGION` | 空 | 区域（签名里的 region 段，MinIO 默认 `us-east-1`） |
| `MINIO_SSL` | `false` | 是否 HTTPS |
| `OSS_PART_SIZE` | `16777216`（16MB） | 分片大小（字节），至少 5MB |
| `OSS_THRESHOLD` | `33554432`（32MB） | 超过此大小启用分片（字节） |
| `OSS_CHECKPOINT_DIR` | 系统缓存目录 | 断点文件目录 |
| `OSS_UPLOAD_TMP` | 系统临时目录 | 上传临时文件目录 |
| `MAX_UPLOAD_SIZE` | `1073741824`（1GB） | 单文件大小上限（字节） |
| `LISTEN_ADDR` | `:8080` | HTTP 监听地址 |

---

## 二、接口清单

### 1. 生成预签名 URL（推荐：可看到签名参数）

- **路径**：`POST /api/v1/presign`
- **请求类型**：`application/json`（也支持 form 表单）
- **请求参数**：

| 字段 | 必填 | 类型 | 说明 |
|-----|------|------|------|
| `bucket` | ❌ | 文本 | 目标桶，不填用默认桶 |
| `object` | ✅ | 文本 | 对象名，如 `demo/test.txt` |
| `expires` | ❌ | 数字 | 有效期秒数，默认 600（1~604800） |
| `sign_content_type` | ❌ | 布尔 | 是否把 `content-type` 纳入签名头。为 `true` 时 `X-Amz-SignedHeaders=content-type;host`，PUT 时必须带同名 `Content-Type` 头 |

**成功响应**（HTTP 200）：

```json
{
  "success": true,
  "message": "预签名 URL 生成成功",
  "data": {
    "upload_url": "http://localhost:9000/test/demo/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=minioadmin%2F20261207%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261207T121418Z&X-Amz-Expires=600&X-Amz-SignedHeaders=content-type%3Bhost&X-Amz-Signature=...",
    "bucket": "test",
    "object": "demo/test.txt",
    "method": "PUT",
    "expires_in": 600,
    "query_params": {
      "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
      "X-Amz-Credential": "minioadmin/20261207/us-east-1/s3/aws4_request",
      "X-Amz-Date": "20261207T121418Z",
      "X-Amz-Expires": "600",
      "X-Amz-SignedHeaders": "content-type;host",
      "X-Amz-Signature": "47457e06b558cccfe3e3d28e31b4c2824e43838dc2597c393e257f207c8982a6"
    },
    "headers": {
      "Content-Type": "application/octet-stream"
    }
  }
}
```

六个 `X-Amz-*` 参数说明：

| 参数 | 示例值 | 含义 |
|-----|-------|------|
| `X-Amz-Algorithm` | `AWS4-HMAC-SHA256` | 签名算法（SigV4） |
| `X-Amz-Credential` | `AKID/20260101/oss-cn-hangzhou/s3/aws4_request` | 访问密钥 ID / 日期 / 区域 / 服务 / 终止串 |
| `X-Amz-Date` | `20260101T120000Z` | 签名时间戳（UTC） |
| `X-Amz-Expires` | `600` | URL 有效秒数 |
| `X-Amz-SignedHeaders` | `content-type;host` | 参与签名的请求头 |
| `X-Amz-Signature` | `...` | 签名值（HMAC-SHA256 计算结果） |

> 注：`X-Amz-Credential` 中的 `AKID`、`oss-cn-hangzhou` 是你给出的示例占位值；本机 MinIO 实际返回 `minioadmin/日期/us-east-1/s3/aws4_request`。区域由 `MINIO_REGION` 或 MinIO 服务端配置决定。

**用预签名 URL 上传文件**（浏览器或 curl 直接 PUT，无需密钥）：

```bash
# 1) 获取 URL
curl -sS -X POST http://localhost:8080/api/v1/presign \
  -H 'Content-Type: application/json' \
  -d '{"bucket":"test","object":"demo/test.txt","expires":600,"sign_content_type":true}' > presign.json

# 2) 提取 upload_url
UPLOAD_URL=$(python -c "import json;print(json.load(open('presign.json'))['data']['upload_url'])")

# 3) PUT 上传（必须带 Content-Type: application/octet-stream，与签名一致）
echo "hello" > test.txt
curl -X PUT -H "Content-Type: application/octet-stream" --data-binary @test.txt "$UPLOAD_URL"
# 成功返回 HTTP 200 和 ETag 响应头
```

### 2. 服务端代传文件

- **路径**：`POST /api/v1/upload`
- **请求类型**：`multipart/form-data`

| 字段 | 必填 | 说明 |
|-----|------|------|
| `file` | ✅ | 文件二进制内容 |
| `bucket` | ❌ | 目标桶，不填用默认桶 |
| `object` | ❌ | 对象名，不填用文件名 |
| `content_type` | ❌ | 内容类型，不填则按扩展名自动推断（如 .jpg → image/jpeg） |

**成功响应**（HTTP 200）：

```json
{
  "success": true,
  "message": "上传成功",
  "data": {
    "object_url": "http://localhost:9000/test/api/big.bin",
    "bucket": "test",
    "object": "api/big.bin",
    "etag": "b25b8ea3fd920587e54decce53aa476d-4",
    "size": 20971520,
    "mode": "multipart",
    "parts": 4,
    "resumed": false,
    "duration_ms": 93
  }
}
```

> **预览提示**：浏览器靠 `Content-Type` 决定“内嵌预览”还是“下载”。上传图片时本服务会自动按扩展名设置 `image/jpeg`、`image/png` 等类型；若存成了 `application/octet-stream`，即使桶是公开只读，浏览器也会下载而不是预览。可用 `content_type` 参数显式指定。

- `etag` 带 `-N` 后缀表示分片上传；`mode` 为 `put` 或 `multipart`；`resumed` 表示是否断点续传。

### 3. 验证上传结果

- **路径**：`GET /api/v1/verify`
- **请求类型**：query string

| 字段 | 必填 | 说明 |
|-----|------|------|
| `object` | ✅ | 对象名 |
| `bucket` | ❌ | 目标桶，不填用默认桶 |

**对象存在**（HTTP 200）：

```json
{
  "success": true,
  "message": "对象存在，上传成功",
  "data": {
    "exists": true,
    "bucket": "test",
    "object": "demo/test.txt",
    "etag": "cb030b0b65eefab97850c0990a540d7e",
    "size": 21,
    "content_type": "text/plain",
    "last_modified": "2026-12-07T12:00:00Z",
    "object_url": "http://localhost:9000/test/demo/test.txt"
  }
}
```

**对象不存在**（HTTP 200，`exists=false`，不算错误）：

```json
{
  "success": true,
  "message": "对象不存在，上传可能未成功",
  "data": {"exists": false, "bucket": "test", "object": "demo/not-exist.txt"}
}
```

调用示例：

```bash
curl "http://localhost:8080/api/v1/verify?bucket=test&object=demo%2Ftest.txt"
```

### 4. 查看文件

#### 4.1 列出文件

- **路径**：`GET /api/v1/files`

| 字段 | 必填 | 说明 |
|-----|------|------|
| `bucket` | ❌ | 目标桶，不填用默认桶 |
| `prefix` | ❌ | 前缀过滤，如 `demo/` |
| `recursive` | ❌ | 是否递归（默认 true），传 `false` 按目录层级展示 |

响应：

```json
{
  "success": true,
  "message": "共 2 个文件",
  "data": {
    "bucket": "test",
    "prefix": "demo/",
    "count": 2,
    "files": [
      {"key":"demo/test.txt","size":21,"etag":"cb030b0b...","content_type":"text/plain","last_modified":"2026-12-07T12:00:00Z"}
    ]
  }
}
```

#### 4.2 查看单个文件内容

- **路径**：`GET /api/v1/file?bucket=test&object=demo%2Ftest.txt`

| 字段 | 必填 | 说明 |
|-----|------|------|
| `object` | ✅ | 对象名 |
| `bucket` | ❌ | 目标桶 |
| `preview` | ❌ | 是否返回内容预览（默认 true），`false` 时只返回元信息 |

响应（`content_base64` 是文件内容的 Base64 编码，二进制安全）：

```json
{
  "success": true,
  "message": "读取成功",
  "data": {
    "bucket": "test",
    "object": "demo/test.txt",
    "content_base64": "aGVsbG8=",
    "content_type": "text/plain",
    "size": 21,
    "etag": "cb030b0b...",
    "last_modified": "2026-12-07T12:00:00Z",
    "truncated": false,
    "preview_max_bytes": 1048576
  }
}
```

- 预览最多返回前 1MB（`preview_max_bytes`），超出时 `truncated=true`。
- 对象不存在时返回 HTTP 404 与 `error":"object_not_found"`。

#### 4.3 生成预览/下载链接

- **路径**：`POST /api/v1/presign-get`
- **请求体**（JSON）：`{"bucket":"test","object":"demo/test.txt","expires":600}`
- **响应**：`data.download_url` 为预签名 GET URL，浏览器打开即可查看或下载文件。

### 5. 健康检查

- `GET /api/v1/health` → `{"status":"ok","signer":"SigV4"}`

### 6. 查看配置

- `GET /api/v1/config` → 返回 endpoint、bucket、algorithm（`AWS4-HMAC-SHA256`）、part_size、threshold 等（不含密钥）。

### 7. 可视化测试页面

- `GET /web/upload.html` → 打开页面，选择文件后可看到签名参数并完成上传。

---

## 三、错误响应

所有失败响应格式一致：

```json
{"success": false, "message": "错误原因说明", "error": "错误码"}
```

常见错误码：

| 错误码 | HTTP 状态 | 含义 |
|-------|----------|------|
| `method_not_allowed` | 405 | 请求方法不对 |
| `bad_request` | 400 | 参数格式错误 |
| `missing_file` | 400 | 缺少 `file` 字段 |
| `invalid_object` | 400 | `object` 为空 |
| `invalid_bucket` | 400 | bucket 名非法 |
| `invalid_expires` | 400 | expires 超出 1~604800 |
| `file_too_large` | 413 | 文件超限 |
| `presign_failed` | 500 | 生成预签名 URL 失败 |
| `upload_failed` | 500 | 上传失败 |
| `verify_failed` | 500 | 验证查询失败 |
| `list_failed` | 500 | 列举文件失败 |
| `object_not_found` | 404 | 查看的文件不存在 |
| `read_failed` | 500 | 读取文件内容失败 |

---

## 四、验证清单

| 验证项 | 方法 | 预期 |
|-------|------|------|
| 服务健康 | `curl localhost:8080/api/v1/health` | `{"status":"ok","signer":"SigV4"}` |
| 签名算法 | `curl localhost:8080/api/v1/config` | `"algorithm":"AWS4-HMAC-SHA256"` |
| 签名参数 | presign 接口的 `query_params` | 6 个 `X-Amz-*` 参数齐全 |
| content-type 签名 | `sign_content_type:true` | `X-Amz-SignedHeaders=content-type;host` |
| 预签名直传 | 用 URL PUT 文件 | HTTP 200 + ETag |
| 服务端代传 | `/api/v1/upload` | `success:true`，返回 ETag |
| 大文件分片 | 低阈值 + 20MB 文件 | `mode=multipart`，ETag 带 `-N` |
| 验证接口（存在） | `GET /api/v1/verify?object=已上传对象` | `exists:true`，返回 ETag/大小 |
| 验证接口（不存在） | `GET /api/v1/verify?object=不存在对象` | `exists:false`，不报错 |
| 列出文件 | `GET /api/v1/files` | 返回 files 数组，含已上传文件 |
| 查看文件 | `GET /api/v1/file?object=...` | 返回 content_base64 与元信息 |
| 预览链接 | `POST /api/v1/presign-get` | 返回 download_url |
| 可视化页面 | 浏览器打开 `/web/upload.html` | 上传、验证、浏览文件全链路 |
