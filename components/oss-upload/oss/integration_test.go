package oss

// ---------------------------------------------------------------------------
// 集成测试（Integration Test）
// ---------------------------------------------------------------------------
// 与单元测试的区别：
//   - 单元测试：测“纯逻辑”，不依赖外部环境，随时可跑；
//   - 集成测试：连真实的 MinIO 服务，验证“整条链路”是否真的能工作。
//
// 运行条件：本机 MinIO 可达（localhost:9000，minioadmin/minioadmin）。
// 如果加 -short 参数（go test -short ./...），这些测试会自动跳过，
// 这样在没有 MinIO 的机器上也能跑测试。
// ---------------------------------------------------------------------------

import (
	"bytes" // 字节切片比较：bytes.Equal
	"context"
	"crypto/sha256" // 哈希校验：确认上传下载后内容没变
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync/atomic" // 原子计数器：多个协程安全计数
	"testing"
	"time"
)

// testClient 为集成测试创建一个客户端；MinIO 不可用就跳过测试而不是报错。
// 参数方法可以自定义分片大小、阈值、断点目录。
func testClient(t *testing.T, partSize, threshold int64, cpdir string) *Client {
	t.Helper() // 标记这是辅助函数：出错时报告调用它的行号，而不是这里的行号
	if testing.Short() {
		t.Skip("短模式跳过集成测试")
	}
	// 故意用一个独立的测试桶，避免污染你平时用的数据。
	cfg := Config{
		Endpoint:      "localhost:9000",
		AccessKey:     "minioadmin",
		SecretKey:     "minioadmin",
		Bucket:        "oss-upload-test",
		PartSize:      partSize,
		Threshold:     threshold,
		CheckpointDir: cpdir,
	}
	client, err := New(cfg)
	if err != nil {
		t.Skipf("无法创建客户端: %v", err)
	}
	// WithTimeout 设置 5 秒超时：MinIO 没启动就快速失败，不会一直卡住。
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.EnsureBucket(ctx); err != nil {
		t.Skipf("MinIO 不可用，跳过集成测试: %v", err)
	}
	return client
}

// makeFile 在临时目录创建一个指定大小的测试文件，同时返回路径和文件内容。
func makeFile(t *testing.T, dir, name string, size int64) (string, []byte) {
	t.Helper()
	p := filepath.Join(dir, name)
	data := make([]byte, size)
	if _, err := randReader(data); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p, data
}

// randReader 用 SHA-256 反复迭代生成“看起来随机但每次都一样”的数据。
// 可复现很重要：测试失败时你能用同样的输入重现问题。
func randReader(dst []byte) (int, error) {
	sum := sha256.Sum256([]byte("oss-upload-test-data"))
	for i := range dst {
		if i%len(sum) == 0 { // 每用完一组 32 字节就重新哈希，产生下一组
			sum = sha256.Sum256(sum[:])
		}
		dst[i] = sum[i%len(sum)]
	}
	return len(dst), nil
}

// cleanupObject 在测试结束后删除远端对象和断点，保持环境干净。
func cleanupObject(t *testing.T, c *Client, object string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = c.Remove(ctx, object)              // 下划线忽略错误：清理失败不该让测试失败
	_ = c.AbortIncomplete(ctx, object, "") // 顺手清理可能残留的未完成上传
}

// TestIntegrationSmallFile 验证小文件“上传 → 查信息 → 下载 → 字节一致”。
func TestIntegrationSmallFile(t *testing.T) {
	dir := t.TempDir()
	// 阈值设成 1GB，确保 512KB 的文件一定走单次 PUT。
	c := testClient(t, DefaultPartSize, 1<<30, filepath.Join(dir, "cp"))
	path, data := makeFile(t, dir, "small.bin", 512<<10)
	// 用纳秒时间戳当对象名的一部分，避免多次测试互相覆盖。
	object := fmt.Sprintf("test/small-%d.bin", time.Now().UnixNano())
	defer cleanupObject(t, c, object) // defer：函数结束时执行清理

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := c.UploadFile(ctx, path, object)
	if err != nil {
		t.Fatal(err)
	}
	// 断言：小文件应该是 put 模式，且不是续传。
	if res.Mode != ModePut || res.Resumed {
		t.Fatalf("小文件应单次 PUT: %+v", res)
	}
	// 服务端记录的大小应该和本地一致。
	got, err := c.Stat(ctx, object)
	if err != nil || got.Size != int64(len(data)) {
		t.Fatalf("stat 错误: info=%v err=%v", got, err)
	}
	// 下载回来，逐字节比对内容。
	dl := filepath.Join(dir, "downloaded.bin")
	if err := c.Download(ctx, object, dl); err != nil {
		t.Fatal(err)
	}
	gotData, err := os.ReadFile(dl)
	if err != nil || !bytes.Equal(gotData, data) {
		t.Fatalf("下载内容不一致: err=%v", err)
	}
}

// TestIntegrationMultipartResumeFlow 是最关键的测试：完整模拟“传一半断了 → 重新传”。
// 步骤：
//
//	① 上传 26MB 文件，分片 5MB → 共 6 片，并发数设为 1 便于精确控制；
//	② 利用 PartHook 在第 2 片传完后取消 context，模拟用户按 Ctrl+C；
//	③ 确认服务端确实残留了未完成上传；
//	④ 用相同参数重新上传，应该只补传剩余 4 片（Resumed=true）；
//	⑤ 下载拼好的文件，用 SHA-256 确认内容完整正确；
//	⑥ 确认断点文件已被清理。
func TestIntegrationMultipartResumeFlow(t *testing.T) {
	dir := t.TempDir()
	cpdir := filepath.Join(dir, "cp")
	c := testClient(t, 5<<20, 8<<20, cpdir)           // 5MB 一片，超过 8MB 才分片
	path, data := makeFile(t, dir, "big.bin", 26<<20) // 26MB → 6 片
	object := fmt.Sprintf("test/big-%d.bin", time.Now().UnixNano())
	defer cleanupObject(t, c, object)

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	// ①+② 制造中断：PartHook 在每片成功后被调用，数到第 2 片就取消。
	cancelCtx, cancel2 := context.WithCancel(ctx)
	defer cancel2()
	var partsDone int32 // int32 配合 atomic 使用（原子操作要求固定大小的类型）
	_, err := c.UploadFile(cancelCtx, path, object, WithConcurrency(1), WithPartHook(func(ev PartEvent) {
		if ev.Resumed {
			return // 跳过“来自断点”的事件
		}
		// AddInt32 原子加 1 并返回新值，多个协程调用也安全。
		if atomic.AddInt32(&partsDone, 1) == 2 {
			cancel2() // 发出取消信号，上传会被中断
		}
	}))
	if err == nil {
		t.Fatal("预期上传被取消")
	}

	// ③ 服务端应该留有未完成的任务。
	pending, err := c.ListIncomplete(ctx, object)
	if err != nil || len(pending) == 0 {
		t.Fatalf("应存在未完成上传: pending=%v err=%v", pending, err)
	}

	// ④ 重跑：这里刻意用完全相同的文件名、对象名和参数。
	var progress []Progress
	res, err := c.UploadFile(ctx, path, object,
		WithConcurrency(1),
		WithProgress(func(p Progress) {
			if p.Resumed { // 只收集“标记了续传”的进度事件
				progress = append(progress, p)
			}
		}),
	)
	if err != nil {
		t.Fatalf("续传失败: %v", err)
	}
	// 断言：分片模式、确实续传了、总片数是 6。
	if res.Mode != ModeMultipart || !res.Resumed || res.Parts != 6 {
		t.Fatalf("续传结果不符: %+v", res)
	}
	if len(progress) == 0 {
		t.Fatal("续传应触发带 Resumed=true 的进度回调")
	}

	// ⑥ 断点文件的名字 = 断点目录 + key + ".json"，上传成功后应已删除。
	cpPath := filepath.Join(cpdir, c.cps.key(c.cfg.Endpoint, c.cfg.Bucket, object, path)+".json")
	if _, err := os.Stat(cpPath); !os.IsNotExist(err) {
		t.Fatal("上传完成后断点文件应被清理")
	}

	// ⑤ 下载并计算哈希，与源文件的哈希比对。
	got, err := c.Stat(ctx, object)
	if err != nil || got.Size != int64(len(data)) {
		t.Fatalf("stat 错误: info=%v err=%v", got, err)
	}
	dl := filepath.Join(dir, "big-downloaded.bin")
	if err := c.Download(ctx, object, dl); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(dl)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	// io.Copy 本来是拷贝数据，这里把“目标”换成哈希计算器，
	// 于是数据流过时就自动算出哈希——一个很巧妙的常见写法。
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(data)
	if !bytes.Equal(h.Sum(nil), want[:]) {
		t.Fatal("下载内容与源文件不一致")
	}
}

// TestIntegrationMultiFiles 验证多文件并发上传：对象名前缀正确、结果顺序正确、大小正确。
func TestIntegrationMultiFiles(t *testing.T) {
	dir := t.TempDir()
	// 阈值设成 1GB，让两个文件都走简单的单次 PUT，专注测试“批量调度”。
	c := testClient(t, DefaultPartSize, 1<<30, filepath.Join(dir, "cp"))
	p1, d1 := makeFile(t, dir, "m1.bin", 100<<10)
	p2, d2 := makeFile(t, dir, "m2.bin", 200<<10)
	prefix := fmt.Sprintf("test/multi-%d/", time.Now().UnixNano())
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	results, err := c.UploadFiles(ctx, []string{p1, p2}, WithObjectPrefix(prefix), WithFileConcurrency(2))
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("结果数量错误: %d", len(results))
	}
	for i, r := range results {
		if r.Err != nil {
			t.Fatalf("文件 %d 上传失败: %v", i, r.Err)
		}
		defer cleanupObject(t, c, r.Object)
	}
	// 验证顺序：虽然并发执行，结果第 0 位必须还是第一个文件。
	if results[0].Object != prefix+"m1.bin" || results[1].Object != prefix+"m2.bin" {
		t.Fatalf("对象名错误: %+v", results)
	}
	// [][]byte 是“字节切片的切片”，也就是一组文件内容。
	for i, want := range [][]byte{d1, d2} {
		info, err := c.Stat(ctx, results[i].Object)
		if err != nil || info.Size != int64(len(want)) {
			t.Fatalf("对象 %s 校验失败: info=%v err=%v", results[i].Object, info, err)
		}
	}
}
