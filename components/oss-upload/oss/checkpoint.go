package oss

// ---------------------------------------------------------------------------
// 这个文件解决“断点续传的进度存在哪里”的问题。
//
// 想象一下：传一个大文件传到一半程序关了，下次怎么知道哪些片已经传过？
// 答案是把进度写到一个本地小文件里，这个小文件叫“断点文件(checkpoint)”。
//
// 这里有两个关键设计：
//  1. 断点文件用 JSON 格式（一种人类可读的文本数据格式），方便调试。
//  2. 写入用“临时文件 + 改名”技巧：先写到一个临时文件，写完再改名覆盖正式文件。
//     这样即使写到一半程序被杀，正式文件也是完整的旧版本，不会变成半截乱码。
// ---------------------------------------------------------------------------

import (
	"crypto/sha256" // 哈希算法：把任意内容算成一串固定长度的“指纹”
	"encoding/hex"  // 把二进制转成十六进制字符串，方便当文件名
	"encoding/json" // JSON 编码解码
	"errors"        // 错误判断
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync" // 互斥锁
	"time"
)

// checkpointVersion 是断点文件格式的版本号。
// 如果将来改了格式，把它加 1，旧断点会因为版本不符被忽略，避免解析出错。
const checkpointVersion = 1

// checkpoint 记录一次分片上传的“进度账本”。
// 字段后面的 `json:"..."` 叫“结构体标签”，告诉 JSON 编码器：
// 存成 JSON 时这个字段叫什么名字（小写下划线风格）。
type checkpoint struct {
	Version     int            `json:"version"`     // 格式版本
	UploadID    string         `json:"upload_id"`   // 服务端分配的上传任务 ID（分片上传的“工单号”）
	ObjectName  string         `json:"object_name"` // 对象名
	Bucket      string         `json:"bucket"`      // 桶名
	Endpoint    string         `json:"endpoint"`    // 服务地址（防止换了服务器还拿旧断点）
	LocalPath   string         `json:"local_path"`  // 本地文件路径
	Fingerprint string         `json:"fingerprint"` // 文件指纹，判断文件有没有被改过
	FileSize    int64          `json:"file_size"`   // 文件大小
	PartSize    int64          `json:"part_size"`   // 分片大小
	TotalParts  int            `json:"total_parts"` // 总分片数
	Parts       map[int]string `json:"parts"`       // 关键：第几片 → 那片的 ETag
	UpdatedAt   time.Time      `json:"updated_at"`  // 最后更新时间

	// mu 是互斥锁，保护 Parts 字段：多个协程同时传不同片，都要往 Parts 里写。
	// `json:"-"` 表示“存 JSON 时忽略这个字段”——锁是内存里的同步工具，不该存到文件里。
	mu sync.Mutex `json:"-"`
}

// setPart 记录“第 num 片传成功，ETag 是 xxx”。
func (cp *checkpoint) setPart(num int, etag string) {
	cp.mu.Lock()         // 上锁，防止多个协程同时写 map 导致数据错乱
	cp.Parts[num] = etag // map 的写法：map名[键] = 值
	cp.UpdatedAt = time.Now()
	cp.mu.Unlock()
}

// snapshot 返回断点的一份“安全副本”，专门用于写入文件。
// 为什么不能直接写 cp 本身？两个原因：
//  1. 写文件的过程中，别的协程可能还在改 Parts，导致内容不一致；
//  2. Go 不允许复制含有 Mutex 的结构体（复制锁可能引发诡异问题）。
//
// 所以我们逐字段拷贝，并且把 map 也复制一份。
func (cp *checkpoint) snapshot() checkpoint {
	cp.mu.Lock()
	defer cp.mu.Unlock() // defer 表示“函数结束前自动执行”，这里保证一定解锁
	parts := make(map[int]string, len(cp.Parts))
	for k, v := range cp.Parts { // 遍历 map 的每个键值对
		parts[k] = v
	}
	return checkpoint{
		Version:     cp.Version,
		UploadID:    cp.UploadID,
		ObjectName:  cp.ObjectName,
		Bucket:      cp.Bucket,
		Endpoint:    cp.Endpoint,
		LocalPath:   cp.LocalPath,
		Fingerprint: cp.Fingerprint,
		FileSize:    cp.FileSize,
		PartSize:    cp.PartSize,
		TotalParts:  cp.TotalParts,
		Parts:       parts,
		UpdatedAt:   cp.UpdatedAt,
	}
}

// checkpointStore 管理断点文件的读写，dir 是存放目录。
type checkpointStore struct {
	dir string
}

// newCheckpointStore 创建管理器，并确保目录存在。
// 0o755 是 Unix 风格的权限数字：所有者可读写执行，其他人可读可执行。
func newCheckpointStore(dir string) (*checkpointStore, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil { // MkdirAll 会连上级目录一起创建；已存在也不报错
		return nil, fmt.Errorf("oss: 创建断点目录 %q 失败: %w", dir, err)
	}
	return &checkpointStore{dir: dir}, nil
}

// key 为每次上传生成唯一的文件名前缀。
// 思路：把 服务地址|桶名|对象名|本地路径 拼成一个字符串，算 SHA-256 指纹，取前 32 位。
// 这样不同文件、不同桶的断点不会互相覆盖；同时文件名不会太长（完整哈希是 64 个字符）。
func (s *checkpointStore) key(endpoint, bucket, object, localPath string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{endpoint, bucket, object, localPath}, "|")))
	return hex.EncodeToString(sum[:])[:32]
}

// path 算出断点文件的完整路径：目录 + 哈希 + ".json"。
func (s *checkpointStore) path(endpoint, bucket, object, localPath string) string {
	return filepath.Join(s.dir, s.key(endpoint, bucket, object, localPath)+".json")
}

// load 读取断点。
// 注意返回值：没找到文件时返回 (nil, nil)——既不是错误，也没有断点，
// 调用方据此判断“这是全新上传”。
func (s *checkpointStore) load(endpoint, bucket, object, localPath string) (*checkpoint, error) {
	data, err := os.ReadFile(s.path(endpoint, bucket, object, localPath))
	if errors.Is(err, os.ErrNotExist) { // errors.Is 判断“是不是文件不存在”这个特定错误
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("oss: 读取断点失败: %w", err)
	}
	var cp checkpoint
	if err := json.Unmarshal(data, &cp); err != nil { // Unmarshal：把 JSON 文本解析成结构体
		return nil, fmt.Errorf("oss: 解析断点失败: %w", err)
	}
	// 内容明显不合法就当作没有断点
	if cp.Version != checkpointVersion || cp.UploadID == "" || cp.Parts == nil {
		return nil, nil
	}
	return &cp, nil
}

// save 原子地保存断点。
// “原子”在这里的意思是：正式文件要么是完整的旧内容，要么是完整的新内容，绝不会是半截。
// 步骤：① 建临时文件 → ② 写入 → ③ 刷盘 → ④ 关闭 → ⑤ 改名覆盖正式文件。
func (s *checkpointStore) save(endpoint, bucket, object, localPath string, cp *checkpoint) error {
	// MarshalIndent 把结构体转成排版好看的 JSON；cp.snapshot() 拿到一致的安全副本。
	data, err := json.MarshalIndent(cp.snapshot(), "", "  ")
	if err != nil {
		return fmt.Errorf("oss: 序列化断点失败: %w", err)
	}
	target := s.path(endpoint, bucket, object, localPath)

	// CreateTemp 在 s.dir 目录下创建一个名字随机的临时文件，比如 ".tmp-1234.json"。
	tmp, err := os.CreateTemp(s.dir, ".tmp-*.json")
	if err != nil {
		return fmt.Errorf("oss: 创建断点临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // 函数结束前删掉临时文件；改名成功后它已不存在，删除无副作用

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("oss: 写入断点失败: %w", err)
	}
	if err := tmp.Sync(); err != nil { // Sync 强制把系统缓存刷到磁盘，防止断电丢数据
		tmp.Close()
		return fmt.Errorf("oss: 落盘断点失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("oss: 关闭断点文件失败: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil { // 改名覆盖是操作系统保证的原子操作
		return fmt.Errorf("oss: 提交断点失败: %w", err)
	}
	return nil
}

// remove 删除断点。上传成功后调用它清理账本。
func (s *checkpointStore) remove(endpoint, bucket, object, localPath string) error {
	err := os.Remove(s.path(endpoint, bucket, object, localPath))
	if err != nil && !errors.Is(err, os.ErrNotExist) { // 本来就不存在不算错误
		return fmt.Errorf("oss: 删除断点失败: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// 文件指纹
// ---------------------------------------------------------------------------
// 断点续传有一个坑：如果上次传到一半，用户把文件内容改了，还拿旧断点续传，
// 最后拼出来的对象就是“前半段旧内容 + 后半段新内容”的怪物。
// 解决办法：给文件算一个“指纹”，续传时对比指纹，变了就作废旧断点。
//
// 这里用的是“采样指纹”：只读文件的开头、中间、结尾各 64KiB，配合大小和修改时间算 SHA-256。
// 为什么不读整个文件？因为大文件可能有几十 GB，全读一遍太慢。
// 采样虽然理论上可能被“人为构造”骗过，但服务端还有 ETag 校验兜底，实际足够安全。
func fileFingerprint(path string, info os.FileInfo) (string, error) {
	h := sha256.New() // 创建一个哈希计算器
	// fmt.Fprintf(h, ...) 把格式化的文本直接写进哈希计算器，而不是打印到屏幕。
	fmt.Fprintf(h, "size=%d;mtime=%d;", info.Size(), info.ModTime().UnixNano())

	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close() // 函数结束前自动关闭文件，养成良好的资源管理习惯

	const sample = 64 << 10     // 64KiB
	buf := make([]byte, sample) // 分配一块 64KiB 的缓冲区反复使用

	// 定义要采样的三段区域：[起始位置, 结束位置]
	ranges := [][2]int64{
		{0, info.Size()},                    // 开头
		{info.Size() / 2, info.Size()},      // 中间
		{info.Size() - sample, info.Size()}, // 结尾
	}
	for _, r := range ranges {
		start := r[0]
		if start < 0 {
			start = 0 // 文件比 64KiB 还小时，结尾那段的起点会是负数，修正为 0
		}
		end := r[1]
		if end > info.Size() {
			end = info.Size()
		}
		if start >= end {
			continue // 区间无效就跳过
		}
		if _, err := f.Seek(start, io.SeekStart); err != nil { // Seek：移动文件读写位置
			return "", err
		}
		// io.ReadFull 尽量读满指定长度；读不到末尾时会返回 EOF，这是正常的，要放过。
		n, err := io.ReadFull(f, buf[:min(int(end-start), len(buf))])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return "", err
		}
		_, _ = h.Write(buf[:n]) // 把读到的数据喂给哈希计算器
	}
	return hex.EncodeToString(h.Sum(nil)), nil // Sum(nil) 得到最终哈希值，转成十六进制字符串
}

// min 返回两个数中较小的那个。Go 1.21+ 内置了 min 函数，这里保留是为了兼容旧版本。
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
