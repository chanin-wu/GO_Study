package oss

// ---------------------------------------------------------------------------
// 这个文件是“大文件分片上传”的心脏。
//
// 什么是分片上传？
// 把一个大文件切成很多小块（比如每块 16MB），一块一块传给 MinIO，最后让服务端拼起来。
// 好处：
//  1. 可以并发传多块，速度快；
//  2. 传到一半断了，不用从头再来，只补传没传完的块（这就是断点续传）。
//
// 流程概览（uploadMultipart 函数）：
//   ① 切片 → ② 找断点 → ③ 问服务端哪些片已经有了 → ④ 算出还缺哪些片
//   → ⑤ 开多个工人并发补传 → ⑥ 通知服务端合并 → ⑦ 删除断点
// ---------------------------------------------------------------------------

import (
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/minio/minio-go/v7"
)

// partInfo 描述“某一片”的信息。字段名小写，只在包内部用。
type partInfo struct {
	num    int   // 第几片（从 1 开始）
	offset int64 // 这片在文件中的起始字节位置（比如第 2 片从 16MB 处开始）
	size   int64 // 这片的长度
}

// planParts 计算分片方案：把大小为 size 的文件切成若干片。
// 返回 []partInfo（partInfo 组成的切片，切片类似“可变长度数组”）。
func planParts(size, partSize int64) []partInfo {
	if size <= 0 {
		return nil // 空文件不用分片
	}
	if partSize <= 0 {
		partSize = DefaultPartSize
	}
	// S3 协议规定：除最后一片外每片至少 5MiB，所以太小就调到 5MiB。
	if partSize < MinPartSize {
		partSize = MinPartSize
	}
	// 协议还规定一次最多 10000 片。如果按当前片大小会超，就自动把片调大。
	// 例：100GB / 5MiB ≈ 20000 片，超标；改成 100GB/10000 ≈ 10MB 一片。
	if size/partSize >= MaxParts {
		partSize = size / MaxParts
		if size%MaxParts != 0 {
			partSize++ // 有余数就向上取整，保证片数不超过 10000
		}
	}
	if partSize > MaxPartSize {
		partSize = MaxPartSize // 单片最大 5GiB
	}

	// 计算需要几片。“向上取整”技巧：(size + partSize - 1) / partSize
	// 因为整数除法会向下取整，比如 40/16=2，但实际上需要 3 片。
	count := int((size + partSize - 1) / partSize)
	parts := make([]partInfo, 0, count) // make 创建切片，第三个参数是预分配容量（性能优化）
	for i := 0; i < count; i++ {
		offset := int64(i) * partSize
		sz := partSize
		// 最后一片通常不满一整片，用剩余大小。
		if remaining := size - offset; remaining < sz {
			sz = remaining
		}
		parts = append(parts, partInfo{num: i + 1, offset: offset, size: sz})
	}
	return parts
}

// isNoSuchUpload 判断错误是不是“服务端说这个上传任务不存在”。
// 可能原因：上传任务超时被服务端清理了，或者被别人删了。
func isNoSuchUpload(err error) bool {
	if err == nil {
		return false
	}
	// minio.ToErrorResponse 把 SDK 错误转成带 Code 字段的结构，方便按错误码判断。
	return minio.ToErrorResponse(err).Code == "NoSuchUpload"
}

// listUploadedParts 向服务端查询“这个上传任务已经收到了哪些片”。
// 服务端一次最多返回 1000 条，所以要用 marker（游标）分页，直到 IsTruncated=false。
func (c *Client) listUploadedParts(ctx context.Context, object, uploadID string) (map[int]minio.ObjectPart, error) {
	result := make(map[int]minio.ObjectPart) // map：片号 → 服务端记录
	marker := 0
	for {
		res, err := c.core.ListObjectParts(ctx, c.cfg.Bucket, object, uploadID, marker, 1000)
		if err != nil {
			return nil, err
		}
		for _, p := range res.ObjectParts {
			result[p.PartNumber] = p
		}
		if !res.IsTruncated { // IsTruncated=true 表示“还有下一页”
			break
		}
		marker = res.NextPartNumberMarker
		if marker == 0 { // 防御：游标没推进就退出，避免死循环
			break
		}
	}
	return result, nil
}

// uploadMultipart 执行完整的大文件分片上传（含断点续传）。
// 参数里的 f 是已打开的文件，info 是文件信息，localPath/object 是本地路径和对象名。
func (c *Client) uploadMultipart(ctx context.Context, f *os.File, info os.FileInfo, localPath, object string, o *UploadOptions) (Result, error) {
	start := time.Now()
	size := info.Size()
	parts := planParts(size, o.PartSize)

	// 算出“标准片大小”用于和断点比对。只有一片时，那片可能小于标准大小（文件本身小）。
	partSize := parts[0].size
	if len(parts) > 1 {
		partSize = o.PartSize
		if partSize < MinPartSize {
			partSize = MinPartSize
		}
	}

	// 算文件指纹，后面用它判断断点是否还适用于当前文件。
	fp, err := fileFingerprint(localPath, info)
	if err != nil {
		return Result{}, fmt.Errorf("oss: 计算文件指纹失败: %w", err)
	}

	// 创建进度统计器。defer 保证函数返回前一定强制上报一次最终进度（比如 100%）。
	tr := newProgressTracker(object, size, o)
	defer tr.report(true)

	// ---- ① 读取本地断点 ----
	var cp *checkpoint
	if !o.DisableResume { // 如果用户没说“忽略断点”
		cp, err = c.cps.load(c.cfg.Endpoint, c.cfg.Bucket, object, localPath)
		if err != nil {
			return Result{}, err
		}
		// 断点必须和当前情况完全一致：文件没变、大小一致、分片方案一致、桶和对象一致……
		// 只要有一项对不上，就当作没有断点，从头开始新上传。
		if cp != nil && (cp.Fingerprint != fp || cp.FileSize != size || cp.PartSize != partSize ||
			cp.TotalParts != len(parts) || cp.ObjectName != object || cp.Bucket != c.cfg.Bucket ||
			cp.Endpoint != c.cfg.Endpoint || cp.LocalPath != localPath) {
			cp = nil
		}
	}

	// ---- ② 与服务端交叉核对，确定哪些片真的已经传完 ----
	done := make(map[int]string) // 片号 → ETag，存放“确认已完成”的片
	var uploadID string
	if cp != nil {
		serverParts, err := c.listUploadedParts(ctx, object, cp.UploadID)
		if err != nil {
			if !isNoSuchUpload(err) {
				return Result{}, fmt.Errorf("oss: 查询已上传分片失败: %w", err)
			}
			cp = nil // 服务端的任务没了，本地断点作废
		} else {
			// 只有“本地账本有记录”且“服务端也有”且“ETag 和大小都对”的片才算真完成。
			// 为什么要这么严格？防止本地账本过期或被篡改导致拼出错误文件。
			for _, p := range parts {
				etag, ok := cp.Parts[p.num]
				if !ok {
					continue
				}
				sp, ok := serverParts[p.num]
				// 注意：服务端 ListParts 返回的 ETag 带引号，PutObjectPart 返回的不带，
				// 所以用 strings.Trim 去掉引号再比较。这个坑很常见！
				if !ok || strings.Trim(sp.ETag, `"`) != etag || sp.Size != p.size {
					continue
				}
				done[p.num] = etag
			}
			uploadID = cp.UploadID // 复用服务端的上传任务
		}
	}

	// ---- ③ 没有可用断点就发起一个新的上传任务 ----
	if cp == nil {
		uploadID, err = c.core.NewMultipartUpload(ctx, c.cfg.Bucket, object, minio.PutObjectOptions{
			ContentType:  o.ContentType,
			UserMetadata: o.Metadata,
		})
		if err != nil {
			return Result{}, fmt.Errorf("oss: 初始化分片上传失败: %w", err)
		}
		cp = &checkpoint{ // 创建一本新账本
			Version:     checkpointVersion,
			UploadID:    uploadID,
			ObjectName:  object,
			Bucket:      c.cfg.Bucket,
			Endpoint:    c.cfg.Endpoint,
			LocalPath:   localPath,
			Fingerprint: fp,
			FileSize:    size,
			PartSize:    partSize,
			TotalParts:  len(parts),
			Parts:       make(map[int]string, len(parts)),
			UpdatedAt:   time.Now(),
		}
	}

	// ---- ④ 把已完成的片计入进度，并触发回调让调用方知道“这是续传” ----
	var doneBytes int64
	for _, p := range parts {
		if etag, ok := done[p.num]; ok {
			doneBytes += p.size
			if o.PartHook != nil {
				o.PartHook(PartEvent{Number: p.num, Size: p.size, ETag: etag, Resumed: true})
			}
		}
	}
	tr.add(doneBytes)
	tr.setParts(len(done), len(parts))
	tr.setResumed(len(done) > 0)

	// 算出还缺哪些片（pending = 待办清单）。
	pending := make([]partInfo, 0, len(parts)-len(done))
	for _, p := range parts {
		if _, ok := done[p.num]; !ok {
			pending = append(pending, p)
		}
	}

	// ---- ⑤ 并发补传：经典的生产者-消费者模型 ----
	// jobs 是一个 channel（通道），可以理解成“任务传送带”。
	// 主协程往里放任务，多个工人协程从里取任务，谁空闲谁取。
	jobs := make(chan partInfo)

	// 用 WithCancel 创建一个“可以主动叫停”的上下文：任何一片失败就 cancel，其他片停下。
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var firstErr error
	var once sync.Once // Once 保证里面的代码只执行一次（只记录第一个错误、只 cancel 一次）
	fail := func(err error) {
		once.Do(func() {
			firstErr = err
			cancel()
		})
	}

	var wg sync.WaitGroup // WaitGroup 用来等所有工人干完活
	workers := o.Concurrency
	if workers > len(pending) {
		workers = len(pending) // 待办只有 2 片就不需要开 4 个工人
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)   // 每启动一个工人，计数 +1
		go func() { // go 关键字启动一个协程
			defer wg.Done()       // 工人结束时计数 -1；defer 保证一定执行
			for p := range jobs { // 从通道取任务，通道关闭且取空后循环自动结束
				if ctx.Err() != nil { // 收到取消信号就退出
					return
				}
				etag, err := c.uploadPart(ctx, f, object, uploadID, p, o, tr)
				if err != nil {
					fail(fmt.Errorf("oss: 分片 %d 上传失败: %w", p.num, err))
					return
				}
				// 成功了就记账：内存里记一笔 + 写到断点文件（这样下次能续传）。
				cp.setPart(p.num, etag)
				if err := c.cps.save(c.cfg.Endpoint, c.cfg.Bucket, object, localPath, cp); err != nil {
					fail(err)
					return
				}
				tr.addPartDone()
				if o.PartHook != nil {
					o.PartHook(PartEvent{Number: p.num, Size: p.size, ETag: etag})
				}
				tr.report(false)
			}
		}()
	}

	// 生产者：把待办任务依次放上传送带。
	// select 同时监听两件事：能放进去就放；收到取消信号就跳出来（label 语法）。
feed:
	for _, p := range pending {
		select {
		case jobs <- p:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs) // 放完了关闭通道，工人们取完任务后会自然退出
	wg.Wait()   // 等所有工人结束

	if firstErr != nil {
		return Result{}, firstErr // 有分片失败：保留断点，下次可以续传
	}
	if ctx.Err() != nil {
		return Result{}, ctx.Err() // 用户主动取消（如 Ctrl+C）
	}

	// ---- ⑥ 合并分片 ----
	// 先检查每一片都有 ETag，然后按片号从小到大排序（服务端要求按顺序给清单）。
	finalParts := make([]minio.CompletePart, 0, len(parts))
	snapshot := cp.snapshot()
	for _, p := range parts {
		etag, ok := snapshot.Parts[p.num]
		if !ok {
			return Result{}, fmt.Errorf("oss: 分片 %d 缺少 ETag，无法完成上传", p.num)
		}
		finalParts = append(finalParts, minio.CompletePart{PartNumber: p.num, ETag: etag})
	}
	sort.Slice(finalParts, func(i, j int) bool { // sort.Slice 用自定义规则排序
		return finalParts[i].PartNumber < finalParts[j].PartNumber
	})

	upload, err := c.core.CompleteMultipartUpload(ctx, c.cfg.Bucket, object, uploadID, finalParts, minio.PutObjectOptions{})
	if err != nil {
		if isNoSuchUpload(err) {
			_ = c.cps.remove(c.cfg.Endpoint, c.cfg.Bucket, object, localPath)
			return Result{}, fmt.Errorf("oss: 上传会话已失效: %w", ErrNoSuchUpload)
		}
		// 合并失败时故意保留断点，下次重试不用重传所有片。
		return Result{}, fmt.Errorf("oss: 合并分片失败: %w", err)
	}

	// ---- ⑦ 大功告成，删除断点账本 ----
	if err := c.cps.remove(c.cfg.Endpoint, c.cfg.Bucket, object, localPath); err != nil {
		return Result{}, err
	}

	return Result{
		ObjectName: object,
		ETag:       upload.ETag,
		VersionID:  upload.VersionID,
		Size:       size,
		Uploaded:   size,
		Mode:       ModeMultipart,
		Parts:      len(parts),
		Resumed:    len(done) > 0,
		Duration:   time.Since(start),
	}, nil
}

// uploadPart 上传单独一片，失败时自动重试（带“指数退避”）。
//
// 什么是指数退避？
// 失败后不要立刻重试（服务端可能正忙），而是等一会儿；每次失败等待时间翻倍：
// 100ms、200ms、400ms……这样既给服务端恢复时间，又不会把请求挤爆。
func (c *Client) uploadPart(ctx context.Context, f *os.File, object, uploadID string, p partInfo, o *UploadOptions, tr *progressTracker) (string, error) {
	var lastErr error // 记录最后一次错误，全部重试都失败时返回它
	for attempt := 0; attempt <= o.MaxRetries; attempt++ {
		if attempt > 0 {
			// 1<<uint(attempt-1) 是位运算，等于 2 的 (attempt-1) 次方：1,2,4,8...
			delay := time.Duration(1<<uint(attempt-1)) * 100 * time.Millisecond
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done(): // 等待期间收到取消信号就立刻退出
				timer.Stop()
				return "", ctx.Err()
			case <-timer.C: // 时间到了，继续重试
			}
		}

		// io.NewSectionReader 把大文件的“某一段”包装成一个独立的数据流。
		// 比如从 16MB 处开始读 16MB，这样每个工人各读各的一段，互不干扰。
		src := io.NewSectionReader(f, p.offset, p.size)
		reader := &countingReader{src: src, pt: tr} // 套一层计数，顺便统计进度

		uploaded, err := c.core.PutObjectPart(ctx, c.cfg.Bucket, object, uploadID, p.num, reader, p.size,
			minio.PutObjectPartOptions{DisableContentSha256: true})
		if err == nil {
			return uploaded.ETag, nil // 成功，返回这片的服务端身份证 ETag
		}

		reader.rewind() // 失败：把这次读进去的字节数从进度里减掉，避免虚高
		lastErr = err
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if isNoSuchUpload(err) {
			// 上传任务已经不存在，重试也没用，直接返回特殊错误。
			return "", fmt.Errorf("%w: %v", ErrNoSuchUpload, err)
		}
	}
	return "", lastErr
}
