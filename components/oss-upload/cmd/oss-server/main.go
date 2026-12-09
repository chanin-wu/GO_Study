// Command oss-server 提供基于 MinIO 的文件上传 HTTP 接口。
//
// 接口：
//   - POST /api/v1/upload  ：服务端代传（multipart/form-data）
//   - POST /api/v1/presign ：生成预签名 PUT URL，浏览器可直传 MinIO，
//     URL 中携带 X-Amz-Algorithm / X-Amz-Credential / X-Amz-Date /
//     X-Amz-Expires / X-Amz-SignedHeaders / X-Amz-Signature 等签名参数
//   - GET  /api/v1/health  ：健康检查
//   - GET  /api/v1/config  ：查看当前配置
//
// 启动：go run ./cmd/oss-server
// 可视化测试页面：web/upload.html（用浏览器打开即可看到签名参数）
// 接口详情见 docs/HTTP_API.md。
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"oss-upload/oss"
)

// apiResponse 是所有接口统一返回的 JSON 结构。
type apiResponse struct {
	Success bool        `json:"success"`
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
	Error   string      `json:"error,omitempty"`
}

// uploadData 是上传成功后返回的数据。
type uploadData struct {
	ObjectURL  string `json:"object_url"`
	Bucket     string `json:"bucket"`
	Object     string `json:"object"`
	ETag       string `json:"etag"`
	Size       int64  `json:"size"`
	Mode       string `json:"mode"`
	Parts      int    `json:"parts"`
	Resumed    bool   `json:"resumed"`
	DurationMs int64  `json:"duration_ms"`
}

// presignData 是预签名接口返回的数据。
// query_params 把 URL 里的 X-Amz-* 参数单独拆出来，方便页面直接展示。
type presignData struct {
	UploadURL   string            `json:"upload_url"` // 完整预签名地址（PUT 用）
	Bucket      string            `json:"bucket"`
	Object      string            `json:"object"`
	Method      string            `json:"method"`       // 固定 PUT
	ExpiresIn   int               `json:"expires_in"`   // 有效期秒数
	QueryParams map[string]string `json:"query_params"` // 签名参数明细
	Headers     map[string]string `json:"headers"`      // PUT 时必须携带的请求头
}

// server 持有共享的 OSS 客户端与配置。
type server struct {
	client        *oss.Client
	defaultBucket string
	maxUploadSize int64
	tmpDir        string
}

func main() {
	// ---- 读取配置（环境变量优先，都有默认值）----
	cfg := oss.Config{
		Endpoint:         envOr("MINIO_ENDPOINT", "localhost:9000"),
		AccessKey:        envOr("MINIO_ACCESS_KEY", "minioadmin"),
		SecretKey:        envOr("MINIO_SECRET_KEY", "minioadmin"),
		Bucket:           envOr("MINIO_BUCKET", "test"),
		Region:           envOr("MINIO_REGION", ""),
		UseSSL:           strings.EqualFold(envOr("MINIO_SSL", "false"), "true"),
		CheckpointDir:    envOr("OSS_CHECKPOINT_DIR", ""),
		MaxRetries:       3,
		ProgressInterval: 200 * time.Millisecond,
	}

	// 可选：通过环境变量调整分片参数（留空则用默认值）。
	if v := envOr("OSS_PART_SIZE", ""); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < oss.MinPartSize {
			log.Fatalf("OSS_PART_SIZE 必须是 >= %d 的整数字节", oss.MinPartSize)
		}
		cfg.PartSize = n
	}
	if v := envOr("OSS_THRESHOLD", ""); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			log.Fatalf("OSS_THRESHOLD 必须是正整数字节")
		}
		cfg.Threshold = n
	}

	listen := envOr("LISTEN_ADDR", ":8080")
	maxUpload := int64(1024) * 1024 * 1024 // 默认最大上传 1GB
	if v := envOr("MAX_UPLOAD_SIZE", ""); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			log.Fatalf("MAX_UPLOAD_SIZE 必须是正整数字节")
		}
		maxUpload = n
	}

	client, err := oss.New(cfg)
	if err != nil {
		log.Fatalf("创建 OSS 客户端失败: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := client.EnsureBucket(ctx); err != nil {
		cancel()
		log.Fatalf("确保默认桶 %q 存在失败: %v", cfg.Bucket, err)
	}
	cancel()

	s := &server{
		client:        client,
		defaultBucket: cfg.Bucket,
		maxUploadSize: maxUpload,
		tmpDir:        envOr("OSS_UPLOAD_TMP", os.TempDir()),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/upload", s.handleUpload)
	mux.HandleFunc("/api/v1/presign", s.handlePresign)
	mux.HandleFunc("/api/v1/verify", s.handleVerify)
	mux.HandleFunc("/api/v1/files", s.handleFiles)
	mux.HandleFunc("/api/v1/file", s.handleFile)
	mux.HandleFunc("/api/v1/presign-get", s.handlePresignGet)
	mux.HandleFunc("/api/v1/health", s.handleHealth)
	mux.HandleFunc("/api/v1/config", s.handleConfig)
	// 静态页面：可视化测试工具
	mux.Handle("/web/", http.StripPrefix("/web/", http.FileServer(http.Dir("web"))))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, apiResponse{
			Success: false, Message: "接口不存在，请访问 /api/v1/upload 或 /web/upload.html", Error: "not_found",
		})
	})

	httpServer := &http.Server{
		Addr:              listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	fmt.Printf("oss-server 已启动: %s\n", listen)
	fmt.Printf("  MinIO:     %s (SSL=%v)\n", cfg.Endpoint, cfg.UseSSL)
	fmt.Printf("  默认桶:    %s\n", cfg.Bucket)
	fmt.Printf("  最大上传:  %d MB\n", maxUpload/(1<<20))
	fmt.Printf("  测试页面:  http://localhost%s/web/upload.html\n", listen)

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		log.Println("收到退出信号，正在关闭服务...")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(ctx)
	}()

	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("HTTP 服务启动失败: %v", err)
	}
}

// envOr 读取环境变量，未设置时用默认值。
func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// detectContentType 根据文件扩展名推断 MIME 类型。
// 浏览器看到 image/jpeg、image/png 等类型会内嵌预览；
// 看到 application/octet-stream（二进制流）则通常会触发下载。
func detectContentType(name string) string {
	ext := strings.ToLower(filepath.Ext(name))
	// 常见类型优先（mime.TypeByExtension 在不同系统上注册表可能不全）
	known := map[string]string{
		".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png",
		".gif": "image/gif", ".webp": "image/webp", ".svg": "image/svg+xml",
		".bmp": "image/bmp", ".ico": "image/x-icon", ".avif": "image/avif",
		".pdf": "application/pdf", ".txt": "text/plain; charset=utf-8",
		".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
		".json": "application/json", ".xml": "application/xml",
		".mp4": "video/mp4", ".webm": "video/webm", ".mp3": "audio/mpeg",
	}
	if ct, ok := known[ext]; ok {
		return ct
	}
	if ct := mime.TypeByExtension(ext); ct != "" {
		return ct
	}
	return "application/octet-stream"
}

// writeJSON 统一输出 JSON 响应。
func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// handleHealth 健康检查。
func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, apiResponse{
			Success: false, Message: "仅支持 GET", Error: "method_not_allowed",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "ok",
		"signer": "SigV4", // 底层 minio-go 使用 AWS4-HMAC-SHA256
	})
}

// handleConfig 返回当前生效配置（不含密钥）。
func (s *server) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, apiResponse{
			Success: false, Message: "仅支持 GET", Error: "method_not_allowed",
		})
		return
	}
	cfg := s.client.Config()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"endpoint":        cfg.Endpoint,
		"bucket":          cfg.Bucket,
		"algorithm":       "AWS4-HMAC-SHA256",
		"part_size":       cfg.PartSize,
		"threshold":       cfg.Threshold,
		"use_ssl":         cfg.UseSSL,
		"max_upload_size": s.maxUploadSize,
	})
}

// handlePresign 生成预签名 PUT URL。
//
// 请求参数（JSON 或 query string 均可）：
//   - bucket：可选，目标桶
//   - object：必填，对象名
//   - expires：可选，有效期秒数（默认 600，范围 1~604800）
//
// 返回的 upload_url 包含 X-Amz-Algorithm=AWS4-HMAC-SHA256 等签名参数，
// 浏览器直接用 PUT 请求该 URL 即可上传文件，无需携带任何密钥。
func (s *server) handlePresign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, apiResponse{
			Success: false, Message: "仅支持 POST 方法", Error: "method_not_allowed",
		})
		return
	}

	// 支持 JSON body 与 query string 两种传参方式。
	bucket := ""
	object := ""
	expires := 600
	signContentType := false // 是否把 content-type 纳入签名头（示例中的 content-type;host）
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "application/json") {
		var body struct {
			Bucket          string `json:"bucket"`
			Object          string `json:"object"`
			Expires         int    `json:"expires"`
			SignContentType bool   `json:"sign_content_type"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, apiResponse{
				Success: false, Message: "解析 JSON 失败: " + err.Error(), Error: "bad_request",
			})
			return
		}
		bucket, object = body.Bucket, body.Object
		signContentType = body.SignContentType
		if body.Expires > 0 {
			expires = body.Expires
		}
	} else {
		_ = r.ParseForm()
		bucket = r.FormValue("bucket")
		object = r.FormValue("object")
		signContentType = strings.EqualFold(r.FormValue("sign_content_type"), "true")
		if v := strings.TrimSpace(r.FormValue("expires")); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				expires = n
			}
		}
	}

	if bucket == "" {
		bucket = s.defaultBucket
	}
	object = strings.TrimPrefix(strings.TrimSpace(object), "/")
	if object == "" || object == "." {
		writeJSON(w, http.StatusBadRequest, apiResponse{
			Success: false, Message: "object 参数不能为空", Error: "invalid_object",
		})
		return
	}
	if expires < 1 || expires > 7*24*3600 {
		writeJSON(w, http.StatusBadRequest, apiResponse{
			Success: false, Message: "expires 必须在 1~604800 秒之间", Error: "invalid_expires",
		})
		return
	}

	target := s.client
	if bucket != s.defaultBucket {
		var err error
		target, err = s.client.WithBucket(bucket)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiResponse{
				Success: false, Message: "bucket 参数非法: " + err.Error(), Error: "invalid_bucket",
			})
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := target.EnsureBucket(ctx); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{
			Success: false, Message: "确保目标桶存在失败: " + err.Error(), Error: "bucket_error",
		})
		return
	}

	// 关键：生成预签名 PUT URL（SigV4 / AWS4-HMAC-SHA256）。
	// 若要求签入 content-type，则用 PresignHeader 并传入同名请求头；
	// 浏览器 PUT 时必须携带完全一致的 Content-Type 才能通过签名校验。
	var u *url.URL
	var err error
	if signContentType {
		// 按对象名推断类型：图片会得到 image/jpeg、image/png 等，
		// 这样用该 URL 上传的图片在浏览器里能直接内嵌预览而不是下载。
		ct := detectContentType(object)
		h := make(http.Header)
		h.Set("Content-Type", ct)
		u, err = target.SDKClient().PresignHeader(ctx, http.MethodPut, bucket, object,
			time.Duration(expires)*time.Second, nil, h)
	} else {
		u, err = target.SDKClient().PresignedPutObject(ctx, bucket, object, time.Duration(expires)*time.Second)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{
			Success: false, Message: "生成预签名 URL 失败: " + err.Error(), Error: "presign_failed",
		})
		return
	}

	// 把签名参数拆成 map，方便页面逐条展示。
	params := make(map[string]string)
	for k, vals := range u.Query() {
		if len(vals) > 0 {
			params[k] = vals[0]
		}
	}
	// PUT 时必须携带的请求头（若签入了 content-type）。
	headers := make(map[string]string)
	if signContentType {
		headers["Content-Type"] = detectContentType(object)
	}

	writeJSON(w, http.StatusOK, apiResponse{
		Success: true,
		Message: "预签名 URL 生成成功",
		Data: presignData{
			UploadURL:   u.String(),
			Bucket:      bucket,
			Object:      object,
			Method:      http.MethodPut,
			ExpiresIn:   expires,
			QueryParams: params,
			Headers:     headers,
		},
	})
}

// verifyData 是验证接口返回的数据。
type verifyData struct {
	Exists       bool   `json:"exists"` // 对象是否存在
	Bucket       string `json:"bucket"`
	Object       string `json:"object"`
	ETag         string `json:"etag,omitempty"`
	Size         int64  `json:"size,omitempty"`
	ContentType  string `json:"content_type,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
	ObjectURL    string `json:"object_url,omitempty"`
}

// handleVerify 验证对象是否已成功上传。
//
// 请求参数（query string）：
//   - object：必填，对象名
//   - bucket：可选，目标桶（默认用服务配置的桶）
//
// 对象存在时返回 exists=true 及 ETag/大小/修改时间等；
// 不存在时返回 exists=true=false 而不是错误，方便调用方直接判断。
func (s *server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, apiResponse{
			Success: false, Message: "仅支持 GET 方法", Error: "method_not_allowed",
		})
		return
	}

	object := strings.TrimPrefix(strings.TrimSpace(r.URL.Query().Get("object")), "/")
	if object == "" || object == "." {
		writeJSON(w, http.StatusBadRequest, apiResponse{
			Success: false, Message: "object 参数不能为空", Error: "invalid_object",
		})
		return
	}
	bucket := strings.TrimSpace(r.URL.Query().Get("bucket"))
	if bucket == "" {
		bucket = s.defaultBucket
	}

	target := s.client
	if bucket != s.defaultBucket {
		var err error
		target, err = s.client.WithBucket(bucket)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiResponse{
				Success: false, Message: "bucket 参数非法: " + err.Error(), Error: "invalid_bucket",
			})
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	// 先判断是否存在（不存在不算错误）。
	exists, err := target.Exists(ctx, object)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{
			Success: false, Message: "查询对象失败: " + err.Error(), Error: "verify_failed",
		})
		return
	}

	data := verifyData{Exists: exists, Bucket: bucket, Object: object}
	if !exists {
		writeJSON(w, http.StatusOK, apiResponse{
			Success: true, Message: "对象不存在，上传可能未成功", Data: data,
		})
		return
	}

	// 存在则取详细元信息。
	info, err := target.Stat(ctx, object)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{
			Success: false, Message: "读取对象信息失败: " + err.Error(), Error: "verify_failed",
		})
		return
	}
	cfg := s.client.Config()
	scheme := "http"
	if cfg.UseSSL {
		scheme = "https"
	}
	data.ETag = info.ETag
	data.Size = info.Size
	data.ContentType = info.ContentType
	data.LastModified = info.LastModified.UTC().Format(time.RFC3339)
	data.ObjectURL = fmt.Sprintf("%s://%s/%s/%s", scheme, cfg.Endpoint, bucket, object)

	writeJSON(w, http.StatusOK, apiResponse{
		Success: true, Message: "对象存在，上传成功", Data: data,
	})
}

// fileItem 是文件列表中的一项。
type fileItem struct {
	Key          string `json:"key"`
	Size         int64  `json:"size"`
	ETag         string `json:"etag"`
	ContentType  string `json:"content_type"`
	LastModified string `json:"last_modified"`
}

// handleFiles 列出桶里的文件（对象）。
//
// 请求参数（query string）：
//   - bucket：可选，目标桶
//   - prefix：可选，前缀过滤，如 "demo/"
//   - recursive：可选，true 表示列出所有层级（默认 true）
func (s *server) handleFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, apiResponse{
			Success: false, Message: "仅支持 GET 方法", Error: "method_not_allowed",
		})
		return
	}
	bucket := strings.TrimSpace(r.URL.Query().Get("bucket"))
	if bucket == "" {
		bucket = s.defaultBucket
	}
	prefix := r.URL.Query().Get("prefix")
	recursive := true
	if v := r.URL.Query().Get("recursive"); v != "" {
		recursive = !strings.EqualFold(v, "false") && v != "0"
	}

	target := s.client
	if bucket != s.defaultBucket {
		var err error
		target, err = s.client.WithBucket(bucket)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiResponse{
				Success: false, Message: "bucket 参数非法: " + err.Error(), Error: "invalid_bucket",
			})
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	objects, err := target.ListBucket(ctx, bucket, prefix, recursive)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{
			Success: false, Message: "列举文件失败: " + err.Error(), Error: "list_failed",
		})
		return
	}

	files := make([]fileItem, 0, len(objects))
	for _, obj := range objects {
		files = append(files, fileItem{
			Key:          obj.Key,
			Size:         obj.Size,
			ETag:         obj.ETag,
			ContentType:  obj.ContentType,
			LastModified: obj.LastModified.UTC().Format(time.RFC3339),
		})
	}
	writeJSON(w, http.StatusOK, apiResponse{
		Success: true,
		Message: fmt.Sprintf("共 %d 个文件", len(files)),
		Data: map[string]interface{}{
			"bucket": bucket,
			"prefix": prefix,
			"files":  files,
			"count":  len(files),
		},
	})
}

// previewMaxBytes 是内容预览的最大字节数（1MB），避免大文件撑爆内存。
const previewMaxBytes int64 = 1 << 20

// handleFile 查看单个文件的内容与元信息。
//
// 请求参数（query string）：
//   - object：必填，对象名
//   - bucket：可选，目标桶
//   - preview：可选，true 表示返回内容预览（默认 true）
//
// 响应中的 content_base64 是内容的 Base64 编码（二进制安全）；
// 若内容超过 preview_max_bytes，则 truncated=true。
func (s *server) handleFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, apiResponse{
			Success: false, Message: "仅支持 GET 方法", Error: "method_not_allowed",
		})
		return
	}
	object := strings.TrimPrefix(strings.TrimSpace(r.URL.Query().Get("object")), "/")
	if object == "" || object == "." {
		writeJSON(w, http.StatusBadRequest, apiResponse{
			Success: false, Message: "object 参数不能为空", Error: "invalid_object",
		})
		return
	}
	bucket := strings.TrimSpace(r.URL.Query().Get("bucket"))
	if bucket == "" {
		bucket = s.defaultBucket
	}
	wantPreview := true
	if v := r.URL.Query().Get("preview"); v != "" {
		wantPreview = !strings.EqualFold(v, "false") && v != "0"
	}

	target := s.client
	if bucket != s.defaultBucket {
		var err error
		target, err = s.client.WithBucket(bucket)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiResponse{
				Success: false, Message: "bucket 参数非法: " + err.Error(), Error: "invalid_bucket",
			})
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	exists, err := target.Exists(ctx, object)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{
			Success: false, Message: "查询对象失败: " + err.Error(), Error: "read_failed",
		})
		return
	}
	if !exists {
		writeJSON(w, http.StatusNotFound, apiResponse{
			Success: false, Message: "对象不存在", Error: "object_not_found",
		})
		return
	}

	data := map[string]interface{}{
		"bucket": bucket,
		"object": object,
	}
	if wantPreview {
		content, info, err := target.ReadObject(ctx, object, previewMaxBytes)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiResponse{
				Success: false, Message: "读取文件内容失败: " + err.Error(), Error: "read_failed",
			})
			return
		}
		data["content_base64"] = base64.StdEncoding.EncodeToString(content)
		data["content_type"] = info.ContentType
		data["size"] = info.Size
		data["etag"] = info.ETag
		data["last_modified"] = info.LastModified.UTC().Format(time.RFC3339)
		data["truncated"] = info.Size > int64(len(content))
		data["preview_max_bytes"] = previewMaxBytes
	} else {
		info, err := target.Stat(ctx, object)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiResponse{
				Success: false, Message: "读取对象信息失败: " + err.Error(), Error: "read_failed",
			})
			return
		}
		data["content_type"] = info.ContentType
		data["size"] = info.Size
		data["etag"] = info.ETag
		data["last_modified"] = info.LastModified.UTC().Format(time.RFC3339)
	}

	writeJSON(w, http.StatusOK, apiResponse{Success: true, Message: "读取成功", Data: data})
}

// handlePresignGet 生成预签名 GET URL，供浏览器直接查看或下载文件。
func (s *server) handlePresignGet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, apiResponse{
			Success: false, Message: "仅支持 POST 方法", Error: "method_not_allowed",
		})
		return
	}
	var body struct {
		Bucket  string `json:"bucket"`
		Object  string `json:"object"`
		Expires int    `json:"expires"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, apiResponse{
			Success: false, Message: "解析 JSON 失败: " + err.Error(), Error: "bad_request",
		})
		return
	}
	object := strings.TrimPrefix(strings.TrimSpace(body.Object), "/")
	if object == "" || object == "." {
		writeJSON(w, http.StatusBadRequest, apiResponse{
			Success: false, Message: "object 参数不能为空", Error: "invalid_object",
		})
		return
	}
	bucket := strings.TrimSpace(body.Bucket)
	if bucket == "" {
		bucket = s.defaultBucket
	}
	expires := body.Expires
	if expires <= 0 {
		expires = 600
	}
	if expires > 7*24*3600 {
		writeJSON(w, http.StatusBadRequest, apiResponse{
			Success: false, Message: "expires 必须在 1~604800 秒之间", Error: "invalid_expires",
		})
		return
	}

	target := s.client
	if bucket != s.defaultBucket {
		var err error
		target, err = s.client.WithBucket(bucket)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiResponse{
				Success: false, Message: "bucket 参数非法: " + err.Error(), Error: "invalid_bucket",
			})
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	u, err := target.SDKClient().PresignedGetObject(ctx, bucket, object, time.Duration(expires)*time.Second, nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{
			Success: false, Message: "生成预览 URL 失败: " + err.Error(), Error: "presign_failed",
		})
		return
	}
	writeJSON(w, http.StatusOK, apiResponse{
		Success: true,
		Message: "预览 URL 生成成功",
		Data: map[string]interface{}{
			"download_url": u.String(),
			"object":       object,
			"bucket":       bucket,
			"method":       http.MethodGet,
			"expires_in":   expires,
		},
	})
}

// handleUpload 处理 multipart/form-data 文件上传（服务端代传）。
func (s *server) handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, apiResponse{
			Success: false, Message: "仅支持 POST 方法", Error: "method_not_allowed",
		})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.maxUploadSize+1<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeJSON(w, http.StatusBadRequest, apiResponse{
			Success: false, Message: "解析 multipart/form-data 失败: " + err.Error(), Error: "bad_request",
		})
		return
	}
	defer r.MultipartForm.RemoveAll()

	file, header, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiResponse{
			Success: false, Message: "缺少 file 字段或读取失败: " + err.Error(), Error: "missing_file",
		})
		return
	}
	defer file.Close()

	if header.Size > s.maxUploadSize {
		writeJSON(w, http.StatusRequestEntityTooLarge, apiResponse{
			Success: false,
			Message: fmt.Sprintf("文件过大：%d 字节，上限 %d 字节", header.Size, s.maxUploadSize),
			Error:   "file_too_large",
		})
		return
	}

	bucket := strings.TrimSpace(r.FormValue("bucket"))
	if bucket == "" {
		bucket = s.defaultBucket
	}
	object := strings.TrimSpace(r.FormValue("object"))
	if object == "" {
		object = filepath.ToSlash(header.Filename)
	}
	object = strings.TrimPrefix(object, "/")
	if object == "" || object == "." {
		writeJSON(w, http.StatusBadRequest, apiResponse{
			Success: false, Message: "object 参数不能为空", Error: "invalid_object",
		})
		return
	}

	tmp, err := os.CreateTemp(s.tmpDir, "oss-upload-*")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{
			Success: false, Message: "创建临时文件失败: " + err.Error(), Error: "internal_error",
		})
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	size, err := io.Copy(tmp, io.LimitReader(file, s.maxUploadSize+1))
	if err != nil {
		tmp.Close()
		writeJSON(w, http.StatusInternalServerError, apiResponse{
			Success: false, Message: "保存上传文件失败: " + err.Error(), Error: "internal_error",
		})
		return
	}
	if err := tmp.Close(); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{
			Success: false, Message: "关闭临时文件失败: " + err.Error(), Error: "internal_error",
		})
		return
	}
	if size > s.maxUploadSize {
		writeJSON(w, http.StatusRequestEntityTooLarge, apiResponse{
			Success: false, Message: "文件超过大小上限", Error: "file_too_large",
		})
		return
	}

	uploader := s.client
	if bucket != s.defaultBucket {
		uploader, err = s.client.WithBucket(bucket)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiResponse{
				Success: false, Message: "bucket 参数非法: " + err.Error(), Error: "invalid_bucket",
			})
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	if err := uploader.EnsureBucket(ctx); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{
			Success: false, Message: "确保目标桶存在失败: " + err.Error(), Error: "bucket_error",
		})
		return
	}

	// 推断内容类型：优先使用调用方显式指定的 content_type，否则按对象名扩展名推断。
	// 这一步很关键：浏览器靠 Content-Type 决定“内嵌预览”还是“下载为文件”。
	contentType := strings.TrimSpace(r.FormValue("content_type"))
	if contentType == "" {
		contentType = detectContentType(object)
	}
	res, err := uploader.UploadFile(ctx, tmpName, object, oss.WithContentType(contentType))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{
			Success: false, Message: "上传失败: " + err.Error(), Error: "upload_failed",
		})
		return
	}

	cfg := s.client.Config()
	scheme := "http"
	if cfg.UseSSL {
		scheme = "https"
	}
	objectURL := fmt.Sprintf("%s://%s/%s/%s", scheme, cfg.Endpoint, bucket, object)

	writeJSON(w, http.StatusOK, apiResponse{
		Success: true,
		Message: "上传成功",
		Data: uploadData{
			ObjectURL:  objectURL,
			Bucket:     bucket,
			Object:     object,
			ETag:       res.ETag,
			Size:       res.Size,
			Mode:       string(res.Mode),
			Parts:      res.Parts,
			Resumed:    res.Resumed,
			DurationMs: res.Duration.Milliseconds(),
		},
	})
}
