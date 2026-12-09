package oss

// import 是“导入其他包”。括号里可以一次导入多个。
import (
	"context"       // 上下文：用来传递“取消信号”，比如用户按 Ctrl+C
	"fmt"           // 格式化：fmt.Errorf 可以生成带说明的错误
	"os"            // 操作系统交互：读环境变量、用户缓存目录等
	"path/filepath" // 跨平台处理文件路径（Windows 用 \，Linux 用 /，它帮你统一）
	"strings"       // 字符串工具：去空格、去前缀等
	"time"          // 时间类型

	// 下面是第三方库：MinIO 官方 Go SDK。
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/s3utils"
)

// Config 是创建客户端时填的配置。
// Endpoint 形如 "localhost:9000"，注意不要带 http:// 前缀。
// struct（结构体）就是把一堆相关配置打包成一个整体。
type Config struct {
	Endpoint         string        // 服务地址，比如 "localhost:9000"
	AccessKey        string        // 账号（类似用户名）
	SecretKey        string        // 密码
	Bucket           string        // 默认桶名，类似顶层文件夹（HTTP 接口可用 bucket 参数覆盖）
	UseSSL           bool          // 是否用 HTTPS（本机 MinIO 一般是 false）
	Region           string        // 区域，可留空
	PartSize         int64         // 分片大小，0 表示用默认值 16MiB
	Threshold        int64         // 分片阈值，0 表示用默认值 32MiB
	Concurrency      int           // 单文件并发片数，0 表示用默认值 4
	FileConcurrency  int           // 多文件并发数，0 表示用默认值 2
	MaxRetries       int           // 单片失败重试次数，0 表示用默认值 3
	ProgressInterval time.Duration // 进度回调间隔
	CheckpointDir    string        // 断点文件目录，空表示用系统缓存目录
}

// withDefaults 把“没填的配置”（零值）补成默认值，返回一个新的 Config。
// 注意：方法的接收者 (c Config) 是“值接收者”，里面改的是副本，所以最后要 return c。
func (c Config) withDefaults() Config {
	if c.PartSize <= 0 {
		c.PartSize = DefaultPartSize
	}
	if c.Threshold <= 0 {
		c.Threshold = DefaultThreshold
	}
	if c.Concurrency <= 0 {
		c.Concurrency = DefaultConcurrency
	}
	if c.FileConcurrency <= 0 {
		c.FileConcurrency = DefaultFileConcurrency
	}
	if c.MaxRetries <= 0 { // 注意：这里把 0 也当成“未设置”，即默认至少重试 3 次
		c.MaxRetries = DefaultMaxRetries
	}
	if c.ProgressInterval <= 0 {
		c.ProgressInterval = DefaultProgressInterval
	}
	if c.CheckpointDir == "" {
		// os.UserCacheDir() 返回系统缓存目录，比如 Windows 上是 C:\Users\你\AppData\Local
		// 第二个返回值 err 表示“是否失败”；err == nil 表示成功。
		if base, err := os.UserCacheDir(); err == nil && base != "" {
			c.CheckpointDir = filepath.Join(base, "oss-upload", "checkpoints")
		} else {
			// 兜底方案：放到系统临时目录
			c.CheckpointDir = filepath.Join(os.TempDir(), "oss-upload", "checkpoints")
		}
	}
	return c
}

// Validate 检查配置是否合法，发现第一个问题就返回错误；全部合法返回 nil。
// fmt.Errorf 里的 %w 表示“把底层错误包起来”，这样调用方还能用 errors.Is 找到原始错误。
func (c Config) Validate() error {
	if strings.TrimSpace(c.Endpoint) == "" { // TrimSpace 去掉首尾空白字符
		return fmt.Errorf("%w: endpoint 不能为空", ErrInvalidConfig)
	}
	if c.AccessKey == "" || c.SecretKey == "" {
		return fmt.Errorf("%w: access key / secret key 不能为空", ErrInvalidConfig)
	}
	if c.Bucket == "" {
		return fmt.Errorf("%w: bucket 不能为空", ErrInvalidConfig)
	}
	// 借 SDK 的工具函数校验桶名是否符合 S3 规则（比如不能大写、长度限制等）。
	if err := s3utils.CheckValidBucketName(c.Bucket); err != nil {
		return fmt.Errorf("%w: bucket %q 非法: %v", ErrInvalidConfig, c.Bucket, err)
	}
	// 零值表示使用默认值，由 withDefaults 补齐，所以这里只在“非 0”时校验范围。
	if c.PartSize != 0 && (c.PartSize < MinPartSize || c.PartSize > MaxPartSize) {
		return fmt.Errorf("%w: part size 必须在 [%d, %d] 之间", ErrInvalidConfig, MinPartSize, MaxPartSize)
	}
	if c.Threshold < 0 {
		return fmt.Errorf("%w: threshold 不能为负数", ErrInvalidConfig)
	}
	return nil
}

// Client 是组件的核心对象：持有 MinIO SDK 客户端 + 断点管理器。
// 字段首字母小写表示“包内私有”，外部包访问不到，这是 Go 的封装方式。
type Client struct {
	cfg  Config           // 生效后的配置（含默认值）
	cli  *minio.Client    // 高级 SDK 客户端：上传、下载、列举等常用操作
	core *minio.Core      // 低级 SDK 客户端：分片上传这类精细操作
	cps  *checkpointStore // 断点存储管理器
}

// New 创建一个客户端。
// 返回两个值：(客户端, 错误)。Go 的习惯是“出错时错误非 nil，客户端为 nil”。
// 注意：New 不会自动创建桶；需要时调用下面的 EnsureBucket。
func New(cfg Config) (*Client, error) {
	cfg = cfg.withDefaults()               // 先补默认值
	if err := cfg.Validate(); err != nil { // 再校验
		return nil, err
	}

	// 用静态账号密码创建 SDK 客户端。NewStaticV4 是 S3 的签名认证方式。
	cli, err := minio.New(cfg.Endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(cfg.AccessKey, cfg.SecretKey, ""),
		Secure: cfg.UseSSL,
		Region: cfg.Region,
	})
	if err != nil {
		return nil, fmt.Errorf("oss: 创建 minio 客户端失败: %w", err)
	}

	// 创建断点目录，后面每传完一片都要往这里写小文件。
	cps, err := newCheckpointStore(cfg.CheckpointDir)
	if err != nil {
		return nil, err
	}

	// &Client{...} 是“取结构体变量的地址”，也就是创建一个 Client 实例。
	return &Client{
		cfg:  cfg,
		cli:  cli,
		core: &minio.Core{Client: cli}, // 低级客户端复用同一个连接
		cps:  cps,
	}, nil
}

// SDKClient 返回底层 SDK 客户端。
// 如果你要做本组件没封装的高级操作（比如设置桶策略），可以直接用它。
func (c *Client) SDKClient() *minio.Client { return c.cli }

// WithBucket 返回一个“换桶不换连接”的客户端视图。
//
// 用途：HTTP 上传接口允许调用方在请求里指定目标桶，
// 而客户端的账号、端点、签名方式等配置都保持不变。
// 实现上只复制配置结构体（值拷贝），底层 SDK 客户端与断点目录仍然共享。
func (c *Client) WithBucket(bucket string) (*Client, error) {
	if bucket == "" {
		return nil, fmt.Errorf("%w: bucket 不能为空", ErrInvalidConfig)
	}
	if err := s3utils.CheckValidBucketName(bucket); err != nil {
		return nil, fmt.Errorf("%w: bucket %q 非法: %v", ErrInvalidConfig, bucket, err)
	}
	clone := *c // 浅拷贝：cfg 是值，cli/core/cps 是指针（共享）
	clone.cfg.Bucket = bucket
	return &clone, nil
}

// Config 返回当前生效的配置（已经补过默认值）。
func (c *Client) Config() Config { return c.cfg }

// EnsureBucket 确保桶存在：不存在就创建，已存在就什么都不做。
// 这叫“幂等操作”——执行一次和执行多次结果一样。
func (c *Client) EnsureBucket(ctx context.Context) error {
	exists, err := c.cli.BucketExists(ctx, c.cfg.Bucket)
	if err != nil {
		return fmt.Errorf("oss: 检查 bucket 失败: %w", err)
	}
	if exists {
		return nil
	}
	if err := c.cli.MakeBucket(ctx, c.cfg.Bucket, minio.MakeBucketOptions{Region: c.cfg.Region}); err != nil {
		return fmt.Errorf("oss: 创建 bucket %q 失败: %w", c.cfg.Bucket, err)
	}
	return nil
}
