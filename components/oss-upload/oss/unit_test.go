package oss

// ---------------------------------------------------------------------------
// 单元测试入门
// ---------------------------------------------------------------------------
// 文件名以 _test.go 结尾的文件是“测试文件”，普通 go build 不会编译它们，
// 只有执行 go test 时才会用到。
//
// 测试函数的规则：
//  1. 函数名必须以 Test 开头，比如 TestPlanParts；
//  2. 参数必须是 *testing.T；
//  3. 调用 t.Fatal / t.Fatalf 表示测试失败并立即停止；
//     t.Errorf 表示失败但继续执行；t.Logf 只是打印调试信息。
//
// 运行方式：go test ./oss -v（-v 显示每个测试的详细过程）
// ---------------------------------------------------------------------------

import (
	"os"
	"path/filepath"
	"testing"
)

// TestPlanParts 验证“分片规划”这个纯计算函数。
// 纯函数（不读写文件、不发网络请求）是最容易测试的代码。
func TestPlanParts(t *testing.T) {
	// 表驱动测试（Table-driven Test）：把多组测试用例列成一张表，循环执行。
	// 这是 Go 社区最推崇的测试写法：新增用例只需往表里加一行。
	tests := []struct {
		name     string // 用例名字，失败时好定位
		size     int64  // 输入：文件大小
		partSize int64  // 输入：期望的分片大小
	}{
		{"small", 1 << 20, DefaultPartSize},                    // 小文件：1 片
		{"exact", 32 << 20, 16 << 20},                          // 正好 2 片
		{"with-remainder", 40<<20 + 123, 16 << 20},             // 最后一片有余数
		{"tiny-part-size", 11 << 20, 1 << 20},                  // 给的片太小，应自动提升到 5MiB
		{"many-parts", int64(MaxParts+5) * (5 << 20), 5 << 20}, // 片数超标，应自动放大
	}
	for _, tt := range tests {
		// t.Run 创建子测试：每个用例单独跑，失败时能看清是哪个用例。
		t.Run(tt.name, func(t *testing.T) {
			parts := planParts(tt.size, tt.partSize)

			// 断言（assert）= 检查结果是否符合预期。
			if len(parts) == 0 {
				t.Fatal("没有生成分片")
			}
			if len(parts) > MaxParts {
				t.Fatalf("分片数 %d 超过上限 %d", len(parts), MaxParts)
			}

			// 逐片检查：编号连续、偏移量正确、除最后一片外都 >= 5MiB。
			var total int64 // 累计已检查的字节数，下一片的 offset 应该等于它
			for i, p := range parts {
				if p.num != i+1 {
					t.Fatalf("分片编号错误: got %d, want %d", p.num, i+1)
				}
				if p.offset != total {
					t.Fatalf("分片 %d offset 错误: got %d, want %d", p.num, p.offset, total)
				}
				total += p.size
				if i < len(parts)-1 && p.size < MinPartSize { // i < 最后一片的下标
					t.Fatalf("分片 %d 大小 %d 小于最小分片 %d", p.num, p.size, MinPartSize)
				}
			}
			// 最重要的一条：所有片加起来必须恰好等于文件大小，不能多也不能少。
			if total != tt.size {
				t.Fatalf("分片总大小 %d != 文件大小 %d", total, tt.size)
			}
		})
	}
}

// TestCheckpointStore 验证断点文件的“存、取、隔离、删”。
func TestCheckpointStore(t *testing.T) {
	// t.TempDir() 创建一个临时目录，测试结束自动清理，不会弄脏你的硬盘。
	dir := t.TempDir()
	s, err := newCheckpointStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	// 1) 一开始应该是空的：返回 (nil, nil) 表示“没有断点，且没出错”。
	cp, err := s.load("localhost:9000", "test", "a/b.bin", "/tmp/a/b.bin")
	if err != nil || cp != nil {
		t.Fatalf("初次加载应为空: cp=%v err=%v", cp, err)
	}

	// 2) 造一份假断点并保存。
	want := &checkpoint{
		Version:     checkpointVersion,
		UploadID:    "upload-123",
		ObjectName:  "a/b.bin",
		Bucket:      "test",
		Endpoint:    "localhost:9000",
		LocalPath:   "/tmp/a/b.bin",
		Fingerprint: "fp",
		FileSize:    123,
		PartSize:    MinPartSize,
		TotalParts:  2,
		Parts:       map[int]string{1: "etag-1"},
	}
	if err := s.save(want.Endpoint, want.Bucket, want.ObjectName, want.LocalPath, want); err != nil {
		t.Fatal(err)
	}

	// 3) 读回来，关键字段要一致。
	got, err := s.load(want.Endpoint, want.Bucket, want.ObjectName, want.LocalPath)
	if err != nil || got == nil {
		t.Fatalf("加载失败: cp=%v err=%v", got, err)
	}
	if got.UploadID != want.UploadID || got.Parts[1] != "etag-1" || got.TotalParts != 2 {
		t.Fatalf("断点内容不符: %+v", got) // %+v 打印结构体时连字段名一起显示
	}

	// 4) 换一个对象名应该读不到——验证不同任务的断点不会串台。
	other, err := s.load("localhost:9000", "test", "other.bin", "/tmp/a/b.bin")
	if err != nil || other != nil {
		t.Fatalf("不应命中其他对象的断点: cp=%v err=%v", other, err)
	}

	// 5) 删除后应该重新变空。
	if err := s.remove(want.Endpoint, want.Bucket, want.ObjectName, want.LocalPath); err != nil {
		t.Fatal(err)
	}
	got, err = s.load(want.Endpoint, want.Bucket, want.ObjectName, want.LocalPath)
	if err != nil || got != nil {
		t.Fatalf("删除后应为空: cp=%v err=%v", got, err)
	}
}

// TestFileFingerprint 验证文件指纹的两个特性：
//   - 稳定性：同一个文件算两次结果一样；
//   - 敏感性：文件内容变了，结果必须变（否则断点续传会用错数据）。
func TestFileFingerprint(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f.bin")

	// 造一个 200KB 的文件，每个字节按序号填充，内容可复现。
	data := make([]byte, 200<<10)
	for i := range data {
		data[i] = byte(i) // int 转 byte 只保留低 8 位，值在 0~255 循环
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}

	fp1, err := fileFingerprint(p, info)
	if err != nil {
		t.Fatal(err)
	}
	fp2, err := fileFingerprint(p, info)
	if err != nil || fp1 != fp2 {
		t.Fatalf("指纹不稳定: %s vs %s, err=%v", fp1, fp2, err)
	}

	// 改动文件中间的一个字节，再算指纹应该不同。
	// 100<<10 正好是 100KB，落在“中间采样”范围内。
	data[100<<10]++
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	info, _ = os.Stat(p) // 修改时间也变了，指纹理应变化
	fp3, err := fileFingerprint(p, info)
	if err != nil {
		t.Fatal(err)
	}
	if fp1 == fp3 {
		t.Fatal("文件内容变化后指纹未变化")
	}
}

// TestDeriveObjectName 验证对象名的生成优先级：
// 显式 ObjectName > KeyFunc > 前缀+文件名，并顺带检查 Windows 路径分隔符。
func TestDeriveObjectName(t *testing.T) {
	o := UploadOptions{}
	// 用反引号写字符串可以避免转义反斜杠（原始字符串）。
	if got, err := deriveObjectName(`C:\data\photos\a.jpg`, o); err != nil || got != "a.jpg" {
		t.Fatalf("got %q err=%v", got, err)
	}

	o.ObjectPrefix = "images/2026"
	if got, err := deriveObjectName("/data/a.jpg", o); err != nil || got != "images/2026/a.jpg" {
		t.Fatalf("got %q err=%v", got, err)
	}

	// 匿名函数（函数字面量）：func(参数) 返回 { ... }，这里作为 KeyFunc 传入。
	o.KeyFunc = func(path string) string { return "custom/" + filepath.Base(path) }
	if got, err := deriveObjectName("/data/a.jpg", o); err != nil || got != "images/2026/custom/a.jpg" {
		t.Fatalf("got %q err=%v", got, err)
	}

	// 显式指定名字时优先级最高，且开头的 / 会被去掉。
	o.ObjectName = "/explicit.bin"
	if got, err := deriveObjectName("/data/a.jpg", o); err != nil || got != "explicit.bin" {
		t.Fatalf("got %q err=%v", got, err)
	}
}

// TestConfigValidate 验证配置校验：合法配置返回 nil，非法配置返回错误。
func TestConfigValidate(t *testing.T) {
	cases := []struct {
		cfg  Config
		want bool // true 表示期望“合法”
	}{
		{Config{}, false}, // 全空肯定非法
		{Config{Endpoint: "localhost:9000", AccessKey: "a", SecretKey: "b", Bucket: "X"}, false}, // 桶名大写非法
		{Config{Endpoint: "localhost:9000", AccessKey: "a", SecretKey: "b", Bucket: "ok-bucket"}, true},
	}
	for i, tt := range cases {
		err := tt.cfg.Validate()
		// err == nil 意味着合法；和期望值比较。
		if (err == nil) != tt.want {
			t.Fatalf("case %d: want valid=%v, err=%v", i, tt.want, err)
		}
	}
}
