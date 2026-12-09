// Command oss-upload 是 oss 组件的命令行演示工具。
//
// 对零基础读者的说明：
//   - 目录名 cmd/oss-upload 是 Go 项目的惯例，表示“命令行程序”。
//   - 声明为 package main 表示这是一个可直接运行的程序（而不是被别人 import 的库）。
//   - main 函数是所有 Go 程序的入口：程序一启动就从这里开始执行。
//
// 常用示例：
//
//	go run ./cmd/oss-upload upload ./big.zip
//	go run ./cmd/oss-upload upload -part-size 5m -threshold 10m ./a.zip ./b.iso
//	go run ./cmd/oss-upload ls
//	go run ./cmd/oss-upload download big.zip ./downloaded.zip
//	go run ./cmd/oss-upload abort big.zip
package main

import (
	"context"       // 上下文：可以把“取消”信号传给上传任务
	"flag"          // Go 标准库的命令行参数解析工具
	"fmt"           // 打印格式化文本
	"os"            // 访问命令行参数、环境变量、标准输入/输出
	"path/filepath" // 处理文件路径
	"strconv"       // 字符串转数字
	"strings"       // 字符串工具
	"time"

	"oss-upload/oss" // 引入我们写的核心包（模块名 oss-upload + 子目录 oss）
)

// main 是程序入口。
func main() {
	// os.Args 是命令行参数的切片：
	// 执行 "oss-upload upload a.zip" 时，os.Args = ["oss-upload", "upload", "a.zip"]
	if len(os.Args) < 2 { // 少于 2 个元素说明没给命令
		usage()
		os.Exit(2) // 退出码 2 通常表示“参数用法错误”
	}
	cmd := os.Args[1]   // 第一个参数：子命令名，如 upload
	args := os.Args[2:] // 剩下的参数交给具体子命令处理

	var err error
	// switch 是多分支判断：根据 cmd 的值执行不同的函数。
	switch cmd {
	case "upload":
		err = cmdUpload(args)
	case "download":
		err = cmdDownload(args)
	case "ls":
		err = cmdList(args)
	case "rm":
		err = cmdRemove(args)
	case "abort":
		err = cmdAbort(args)
	case "pending":
		err = cmdPending(args)
	case "help", "-h", "--help": // 一个 case 可以匹配多个值
		usage()
	default:
		fmt.Fprintf(os.Stderr, "未知命令: %s\n\n", cmd) // os.Stderr 是标准错误输出
		usage()
		os.Exit(2)
	}
	// 统一处理错误：子命令返回错误就打印出来并以退出码 1 结束。
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}
}

// usage 打印帮助信息。
// 反引号 `...` 包裹的是“原始字符串字面量”：里面的换行和空格原样保留，不用写 \n。
func usage() {
	fmt.Fprintln(os.Stderr, `用法:
  oss-upload upload   [-object NAME] [-prefix P] [-part-size 16m] [-threshold 32m] [-c N] [-fc N] [-no-resume] <file...>
  oss-upload download [-o FILE] <object>
  oss-upload ls       [-prefix P]
  oss-upload rm       <object...>
  oss-upload abort    <object> [local-file]
  oss-upload pending  [-prefix P]

全局参数（也可用环境变量 MINIO_ENDPOINT / MINIO_ACCESS_KEY / MINIO_SECRET_KEY / MINIO_BUCKET / MINIO_SSL）:
  -endpoint string    MinIO API 地址，默认 localhost:9000
  -ak / -sk string    访问密钥，默认 minioadmin / minioadmin
  -bucket string      存储桶，默认 test
  -ssl                启用 HTTPS
  -cpdir string       断点目录，默认系统缓存目录

说明:
  upload 中断后（Ctrl+C）用完全相同的命令再执行一次即可从断点续传。`)
}

// env 读取环境变量；没设置就用 fallback（兜底值）。
func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// globalFlags 把所有子命令共用的参数打包在一起。
// 字段是指针类型（*string / *bool）：flag 包会“填入”解析后的值，
// 通过 *g.endpoint 可以取到指针指向的实际值。
type globalFlags struct {
	endpoint *string
	ak       *string
	sk       *string
	bucket   *string
	ssl      *bool
	cpdir    *string
}

// bindGlobal 定义全局参数，并绑定到 FlagSet。
// FlagSet 可以理解成“一组参数定义 + 解析器”，每个子命令各建一个，避免互相干扰。
func bindGlobal(fs *flag.FlagSet) globalFlags {
	return globalFlags{
		// fs.String(名字, 默认值, 说明) 返回一个 *string，解析参数后里面是用户输入的值。
		endpoint: fs.String("endpoint", env("MINIO_ENDPOINT", "localhost:9000"), "MinIO API 地址"),
		ak:       fs.String("ak", env("MINIO_ACCESS_KEY", "minioadmin"), "Access Key"),
		sk:       fs.String("sk", env("MINIO_SECRET_KEY", "minioadmin"), "Secret Key"),
		bucket:   fs.String("bucket", env("MINIO_BUCKET", "test"), "Bucket"),
		// EqualFold 忽略大小写比较字符串：用户写 TRUE / True / true 都算 true。
		ssl:   fs.Bool("ssl", strings.EqualFold(env("MINIO_SSL", "false"), "true"), "使用 HTTPS"),
		cpdir: fs.String("cpdir", "", "断点目录"),
	}
}

// client 根据解析好的全局参数创建 oss 客户端，并确保桶存在。
// 方法是绑定在 globalFlags 类型上的函数，(g globalFlags) 叫“接收者”。
func (g globalFlags) client(ctx context.Context) (*oss.Client, error) {
	client, err := oss.New(oss.Config{
		Endpoint:      *g.endpoint, // * 号取指针指向的值
		AccessKey:     *g.ak,
		SecretKey:     *g.sk,
		Bucket:        *g.bucket,
		UseSSL:        *g.ssl,
		CheckpointDir: *g.cpdir,
	})
	if err != nil {
		return nil, err
	}
	if err := client.EnsureBucket(ctx); err != nil { // 桶不存在就自动创建
		return nil, err
	}
	return client, nil
}

// parseSize 把用户写的 "16m" / "5g" / "1024k" 这样的字符串转成字节数。
// def 是空字符串时返回的默认值。
func parseSize(s string, def int64) (int64, error) {
	if s == "" {
		return def, nil
	}
	s = strings.TrimSpace(strings.ToLower(s)) // 去空格、转小写，方便统一处理
	mul := int64(1)                           // 倍率，默认 1
	// switch 不带条件时，每个 case 写一个判断条件，匹配第一个成立的分支。
	switch {
	case strings.HasSuffix(s, "m"): // 以 m 结尾
		mul, s = 1<<20, strings.TrimSuffix(s, "m") // 1<<20 = 1048576，去掉后缀
	case strings.HasSuffix(s, "g"):
		mul, s = 1<<30, strings.TrimSuffix(s, "g")
	case strings.HasSuffix(s, "k"):
		mul, s = 1<<10, strings.TrimSuffix(s, "k")
	}
	// ParseInt(字符串, 进制, 位数)：10 表示十进制，64 表示按 int64 解析。
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("非法大小: %q", s)
	}
	return v * mul, nil
}

// humanBytes 把字节数转成人类易读的形式，比如 24.0 MB。
func humanBytes(n int64) string {
	const unit = 1 << 10 // 1024
	if n < unit {
		return fmt.Sprintf("%d B", n) // 小于 1KB 就直接显示字节
	}
	div, exp := int64(unit), 0
	// 循环除 1024，算出该用 K / M / G 哪个单位。
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	// "KMGTPE"[exp] 取出对应单位字母：exp=0 → 'K'，1 → 'M'，2 → 'G'。
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

// cmdUpload 实现 upload 子命令。
func cmdUpload(args []string) error {
	fs := flag.NewFlagSet("upload", flag.ContinueOnError)
	g := bindGlobal(fs)
	// 定义 upload 专属参数。
	object := fs.String("object", "", "指定对象名（单文件）")
	prefix := fs.String("prefix", "", "对象名前缀，如 images/")
	partSize := fs.String("part-size", "", "分片大小，如 16m")
	threshold := fs.String("threshold", "", "分片阈值，如 32m")
	concurrency := fs.Int("c", 0, "分片并发数")
	fileConcurrency := fs.Int("fc", 0, "多文件并发数")
	noResume := fs.Bool("no-resume", false, "忽略断点重新上传")
	quiet := fs.Bool("q", false, "不打印进度")

	if err := fs.Parse(args); err != nil { // 真正开始解析参数
		return err
	}
	// fs.Args() 返回所有“非参数”的位置参数，也就是用户给的文件路径列表。
	paths := fs.Args()
	if len(paths) == 0 {
		return fmt.Errorf("请提供至少一个本地文件")
	}

	// WithCancel 创建可取消的上下文，defer cancel 确保退出时释放资源。
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client, err := g.client(ctx)
	if err != nil {
		return err
	}

	ps, err := parseSize(*partSize, 0)
	if err != nil {
		return err
	}
	th, err := parseSize(*threshold, 0)
	if err != nil {
		return err
	}

	// 组装可选参数切片：[]oss.Option 存放一个个“配置函数”。
	opts := []oss.Option{
		oss.WithObjectPrefix(*prefix),
		oss.WithConcurrency(*concurrency),
		oss.WithFileConcurrency(*fileConcurrency),
	}
	if ps > 0 {
		opts = append(opts, oss.WithPartSize(ps))
	}
	if th > 0 {
		opts = append(opts, oss.WithThreshold(th))
	}
	if *noResume {
		opts = append(opts, oss.WithDisableResume())
	}

	// 注册进度回调：每次进度变化，这个函数就会被调用。
	if !*quiet {
		lastPrint := time.Time{} // 零值时间，作为“上次打印时间”的初始值
		opts = append(opts, oss.WithProgress(func(p oss.Progress) {
			now := time.Now()
			// 这里再节流一次：100ms 内不重复打印；但 100% 时一定要打印。
			if now.Sub(lastPrint) < 100*time.Millisecond && p.Percent < 100 {
				return
			}
			lastPrint = now
			speed := ""
			if p.Speed > 0 {
				speed = fmt.Sprintf("  %.1f MB/s", p.Speed/float64(1<<20))
			}
			resume := ""
			if p.Resumed {
				resume = "  [断点续传]"
			}
			// \r 是“回车符”：把光标拉回本行开头，实现进度条原地刷新的效果。
			fmt.Fprintf(os.Stderr, "\r%s  %6.1f%%  %s/%s%s%s",
				p.ObjectName, p.Percent, humanBytes(p.Uploaded), humanBytes(p.Total), speed, resume)
			if p.Percent >= 100 {
				fmt.Fprintln(os.Stderr) // 完成后换行
			}
		}))
	}

	// 只有“单文件 + 显式指定对象名”时才有意义，多文件时不能都叫同一个名字。
	if len(paths) == 1 && *object != "" {
		opts = append(opts, oss.WithObjectName(*object))
	}

	start := time.Now()
	results, err := client.UploadFiles(ctx, paths, opts...)
	if err != nil {
		return err
	}
	failed := 0
	for _, r := range results {
		if r.Err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "FAIL %s: %v\n", r.Path, r.Err)
			continue
		}
		fmt.Printf("OK   %s -> %s  [%s, %d 片, %s, ETag %s]\n",
			r.Path, r.Object, r.Result.Mode, r.Result.Parts,
			r.Result.Duration.Round(time.Millisecond), shortETag(r.Result.ETag))
	}
	fmt.Printf("完成 %d/%d，耗时 %s\n", len(results)-failed, len(results), time.Since(start).Round(time.Millisecond))
	if failed > 0 {
		return fmt.Errorf("%d 个文件上传失败", failed)
	}
	return nil
}

// shortETag 把很长的 ETag 截断显示，避免刷屏。
func shortETag(etag string) string {
	if len(etag) > 12 {
		return etag[:12] + "..." // 切片 [:12] 取前 12 个字符
	}
	return etag
}

// cmdDownload 实现 download 子命令。
func cmdDownload(args []string) error {
	fs := flag.NewFlagSet("download", flag.ContinueOnError)
	g := bindGlobal(fs)
	out := fs.String("o", "", "输出文件路径")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// NArg 返回位置参数的个数；这里要求必须恰好给 1 个对象名。
	if fs.NArg() != 1 {
		return fmt.Errorf("用法: download [-o FILE] <object>")
	}
	object := fs.Arg(0) // Arg(0) 取第一个位置参数
	local := *out
	if local == "" {
		local = filepath.Base(object) // 没指定输出路径就用对象名当文件名
	}
	ctx := context.Background() // 不取消的背景上下文，适合一次性命令
	client, err := g.client(ctx)
	if err != nil {
		return err
	}
	start := time.Now()
	if err := client.Download(ctx, object, local); err != nil {
		return err
	}
	fmt.Printf("已下载 %s -> %s，耗时 %s\n", object, local, time.Since(start).Round(time.Millisecond))
	return nil
}

// cmdList 实现 ls 子命令：列出桶里的对象。
func cmdList(args []string) error {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	g := bindGlobal(fs)
	prefix := fs.String("prefix", "", "前缀过滤")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	client, err := g.client(ctx)
	if err != nil {
		return err
	}
	items, err := client.List(ctx, *prefix, true)
	if err != nil {
		return err
	}
	for _, it := range items {
		// Format("2006-01-02 15:04:05") 是 Go 独特的“时间模板”写法：
		// 用固定示例时间 2006-01-02 15:04:05 来指定输出格式，不是真的这个时间。
		fmt.Printf("%s  %s  %s\n", it.LastModified.Format("2006-01-02 15:04:05"), humanBytes(it.Size), it.Key)
	}
	fmt.Printf("共 %d 个对象\n", len(items))
	return nil
}

// cmdRemove 实现 rm 子命令：删除一个或多个对象。
func cmdRemove(args []string) error {
	fs := flag.NewFlagSet("rm", flag.ContinueOnError)
	g := bindGlobal(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("用法: rm <object...>")
	}
	ctx := context.Background()
	client, err := g.client(ctx)
	if err != nil {
		return err
	}
	// fs.Args() 返回全部位置参数，逐个删除。
	for _, object := range fs.Args() {
		if err := client.Remove(ctx, object); err != nil {
			return err
		}
		fmt.Printf("已删除 %s\n", object)
	}
	return nil
}

// cmdAbort 实现 abort 子命令：放弃某个未完成的上传，清理服务端分片和本地断点。
func cmdAbort(args []string) error {
	fs := flag.NewFlagSet("abort", flag.ContinueOnError)
	g := bindGlobal(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("用法: abort <object> [local-file]")
	}
	ctx := context.Background()
	client, err := g.client(ctx)
	if err != nil {
		return err
	}
	local := ""
	if fs.NArg() > 1 {
		local = fs.Arg(1) // 可选第二个参数：本地文件路径，用于定位断点文件
	}
	if err := client.AbortIncomplete(ctx, fs.Arg(0), local); err != nil {
		return err
	}
	fmt.Printf("已清理 %s 的未完成上传任务\n", fs.Arg(0))
	return nil
}

// cmdPending 实现 pending 子命令：看看有哪些“传了一半”的任务。
func cmdPending(args []string) error {
	fs := flag.NewFlagSet("pending", flag.ContinueOnError)
	g := bindGlobal(fs)
	prefix := fs.String("prefix", "", "前缀过滤")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	client, err := g.client(ctx)
	if err != nil {
		return err
	}
	items, err := client.ListIncomplete(ctx, *prefix)
	if err != nil {
		return err
	}
	for _, it := range items {
		fmt.Printf("%s  %s  %s\n", it.Initiated.Format("2006-01-02 15:04:05"), it.UploadID, it.Key)
	}
	fmt.Printf("共 %d 个未完成上传\n", len(items))
	return nil
}
