// Package oss（object storage service，对象存储服务）封装了 MinIO / AWS S3 的上传能力。
//
// 对零基础读者的几点说明：
//  1. 一个 Go 程序由很多“包(package)”组成，同一个目录下的 .go 文件属于同一个包。
//     本目录所有文件都声明 package oss，因此它们可以互相使用彼此的函数和类型。
//  2. “对象(object)”就是存到 MinIO 里的一个文件；“桶(bucket)”是装对象的顶层文件夹。
//  3. 这个包提供的能力：小文件一次传完；大文件切成多片并发传（更快）；
//     中断后接着传（断点续传）；一次传多个文件；以及上传进度回调。
package oss

import (
	"errors" // 用于创建“预设的错误”，方便调用方判断错误类型
	"time"   // 时间类型与时长，比如 200 * time.Millisecond
)

// ---------------------------------------------------------------------------
// 默认参数常量
// ---------------------------------------------------------------------------
// const 表示“常量”，一旦定义就不能修改。
// int64 是一种整数类型，能表示很大的数（文件字节数必须用这种，普通 int 在 32 位机器上不够用）。
// 16 << 20 是位运算，等于 16 * 1024 * 1024，也就是 16 MiB。这是程序员常用的写法。
const (
	DefaultPartSize        int64 = 16 << 20 // 默认每片 16 MiB
	MinPartSize            int64 = 5 << 20  // S3/MinIO 规定：除最后一片外，每片至少 5MiB
	MaxPartSize            int64 = 5 << 30  // 单片最大 5GiB
	MaxParts                     = 10000    // 一次上传最多只能切 10000 片（协议限制）
	DefaultThreshold       int64 = 32 << 20 // 超过 32MiB 才分片，否则一次传完
	DefaultConcurrency           = 4        // 单文件同时传几片
	DefaultFileConcurrency       = 2        // 同时传几个文件
	DefaultMaxRetries            = 3        // 单片失败后最多重试几次

	// time.Duration 是 Go 表示“一段时间”的类型，底层是纳秒数。
	DefaultProgressInterval = 200 * time.Millisecond // 进度回调最快每 200 毫秒一次
)

// ---------------------------------------------------------------------------
// 预设错误（哨兵错误 sentinel error）
// ---------------------------------------------------------------------------
// var 表示变量。errors.New 创建一个错误对象。
// 把常见错误预先定义好，调用方就能用 errors.Is(err, oss.ErrInvalidConfig) 判断
// “这是不是配置错误”，而不用去比对错误文字。
var (
	ErrInvalidConfig      = errors.New("oss: invalid config")      // 配置不合法
	ErrEmptyObjectName    = errors.New("oss: empty object name")   // 对象名为空
	ErrCheckpointMismatch = errors.New("oss: checkpoint mismatch") // 断点与当前文件不匹配
	ErrNoSuchUpload       = errors.New("oss: no such upload")      // 服务端的上传任务已不存在
)

// ---------------------------------------------------------------------------
// 自定义类型
// ---------------------------------------------------------------------------
// type ... string 表示定义一个新类型，底层是 string。
// 这样写比直接用 string 更安全：只有 ModePut / ModeMultipart 这两个值合法。
type UploadMode string

const (
	ModePut       UploadMode = "put"       // 小文件：一次 PUT 请求传完
	ModeMultipart UploadMode = "multipart" // 大文件：分片上传
)

// Progress（进度）是一次上报时的“快照”。
// struct 是“结构体”，可以理解为一组相关字段打包在一起。
// 回调发生时，你读到的是那一刻的数据，之后不会变化，所以可以放心使用。
type Progress struct {
	ObjectName string        // 正在上传的对象名
	Uploaded   int64         // 已上传字节数（续传时包含之前已完成的部分）
	Total      int64         // 文件总字节数
	Percent    float64       // 百分比，0~100（float64 是小数类型）
	Speed      float64       // 瞬时速度，字节/秒
	PartsDone  int           // 已完成分片数（非分片上传时为 0）
	PartsTotal int           // 总分片数
	Resumed    bool          // 是否从断点续传开始（bool 只有 true/false）
	Elapsed    time.Duration // 从开始到现在的耗时
}

// PartEvent 表示“某一片上传完成”这个事件。
// 用途：写日志、做监控，或者在测试里人为制造中断。
type PartEvent struct {
	Number  int    // 第几片，从 1 开始
	Size    int64  // 这片多少字节
	ETag    string // 服务端给这片的“身份证号”（ETag），合并分片时要用到
	Resumed bool   // true 表示这片是之前传过的，本次直接跳过
}

// Result 是单个文件上传完成后的返回结果。
type Result struct {
	ObjectName string        // 最终的对象名
	ETag       string        // 服务端返回的 ETag
	VersionID  string        // 版本 ID（如果桶开启了版本控制）
	Size       int64         // 文件总大小
	Uploaded   int64         // 实际上传字节数
	Mode       UploadMode    // 用的是哪种上传模式
	Parts      int           // 一共几片
	Resumed    bool          // 是否发生过续传
	Duration   time.Duration // 总耗时
}

// FileResult 是多文件上传时“某一个文件”的结果。
// 批量上传允许部分失败：某个文件出错不影响其他文件，每个文件各有一个 Err 字段。
type FileResult struct {
	Path   string // 本地文件路径
	Object string // 对应的对象名
	Result Result // 成功时的结果
	Err    error  // 失败时的错误；成功为 nil（nil 可以理解成“空/没有”）
}

// UploadOptions 描述“这一次上传”的特殊要求。
// 零值可用：你不填的字段会自动用 Client 的默认配置补齐。
type UploadOptions struct {
	// 显式指定对象名。比如本地叫 a.jpg，你想存成 pics/2026/a.jpg 就填这个。
	ObjectName string
	// 对象名前缀，比如 "images/2026/"，会自动拼在文件名前面。
	ObjectPrefix string
	// 自定义“本地路径 → 对象名”的转换函数。func(参数类型) 返回类型 是函数类型的写法。
	KeyFunc func(localPath string) string
	// 以下字段 <= 0 表示沿用客户端配置。
	PartSize         int64             // 每片大小
	Threshold        int64             // 超过多大才分片
	Concurrency      int               // 单文件并发片数
	FileConcurrency  int               // 多文件并发数
	ContentType      string            // 内容类型，比如 "image/jpeg"
	Metadata         map[string]string // 自定义元数据（map 是“字典/键值对”）
	MaxRetries       int               // 重试次数
	ProgressInterval time.Duration     // 进度回调间隔

	CheckpointDir    string // 断点文件存放目录
	DisableMultipart bool   // true = 强制不分片
	DisableResume    bool   // true = 忽略旧断点，从头传

	// 回调函数：组件在合适的时机“反过来调用”你提供的函数。
	Progress func(Progress)  // 进度变化回调
	PartHook func(PartEvent) // 每片完成回调
}

// ---------------------------------------------------------------------------
// 函数式选项（Functional Options）模式
// ---------------------------------------------------------------------------
// Option 是一个“函数类型”：它接收一个 *UploadOptions 指针，对其做修改。
// 指针（*类型）表示“指向原变量的地址”，通过它修改会改到原来的那个变量。
// 这种写法让调用方可以按需组合：UploadFile(ctx, p, "", WithPartSize(...), WithProgress(...))。
type Option func(*UploadOptions)

// 每个 WithXxx 函数返回一个 Option。下面都是同一个套路：
// “返回一个函数，这个函数将来拿到 UploadOptions 后把某个字段设置好”。
func WithObjectName(name string) Option {
	return func(o *UploadOptions) { o.ObjectName = name }
}

func WithObjectPrefix(prefix string) Option {
	return func(o *UploadOptions) { o.ObjectPrefix = prefix }
}

func WithKeyFunc(fn func(localPath string) string) Option {
	return func(o *UploadOptions) { o.KeyFunc = fn }
}

func WithPartSize(size int64) Option {
	return func(o *UploadOptions) { o.PartSize = size }
}

func WithThreshold(size int64) Option {
	return func(o *UploadOptions) { o.Threshold = size }
}

func WithConcurrency(n int) Option {
	return func(o *UploadOptions) { o.Concurrency = n }
}

func WithFileConcurrency(n int) Option {
	return func(o *UploadOptions) { o.FileConcurrency = n }
}

func WithContentType(ct string) Option {
	return func(o *UploadOptions) { o.ContentType = ct }
}

// WithMetadata 比较特殊：map 可能是 nil（未初始化），先 make 一个再逐个复制。
// 这样做是“合并”而不是“替换”，不会丢掉之前设置的元数据。
func WithMetadata(m map[string]string) Option {
	return func(o *UploadOptions) {
		if o.Metadata == nil {
			o.Metadata = make(map[string]string, len(m))
		}
		for k, v := range m { // range 用来遍历 map 的所有键值对
			o.Metadata[k] = v
		}
	}
}

func WithMaxRetries(n int) Option {
	return func(o *UploadOptions) { o.MaxRetries = n }
}

func WithProgressInterval(d time.Duration) Option {
	return func(o *UploadOptions) { o.ProgressInterval = d }
}

func WithCheckpointDir(dir string) Option {
	return func(o *UploadOptions) { o.CheckpointDir = dir }
}

func WithDisableMultipart() Option {
	return func(o *UploadOptions) { o.DisableMultipart = true }
}

func WithDisableResume() Option {
	return func(o *UploadOptions) { o.DisableResume = true }
}

func WithProgress(fn func(Progress)) Option {
	return func(o *UploadOptions) { o.Progress = fn }
}

func WithPartHook(fn func(PartEvent)) Option {
	return func(o *UploadOptions) { o.PartHook = fn }
}
