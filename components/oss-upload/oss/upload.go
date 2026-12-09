package oss

// ---------------------------------------------------------------------------
// 这个文件是“对外的上传入口”。
// 用户调用 Upload / UploadFile / UploadFiles 之一，本文件负责：
//   - 合并默认配置和本次选项
//   - 根据文件大小决定走“小文件直传”还是“大文件分片”
//   - 管理进度统计
// ---------------------------------------------------------------------------

import (
	"context" // 取消信号
	"fmt"
	"io" // Reader 接口
	"os"
	"path/filepath"
	"strings"
	"sync" // WaitGroup
	"time"

	"github.com/minio/minio-go/v7"
)

// resolveOptions 把“客户端默认配置”和“本次调用的可选参数”合并成一份最终选项。
// opts ...Option 里的 ... 叫“可变参数”：调用方可以传 0 个、1 个或多个 Option。
func (c *Client) resolveOptions(opts ...Option) UploadOptions {
	// 先把客户端配置作为基础值填进去。
	o := UploadOptions{
		PartSize:         c.cfg.PartSize,
		Threshold:        c.cfg.Threshold,
		Concurrency:      c.cfg.Concurrency,
		FileConcurrency:  c.cfg.FileConcurrency,
		MaxRetries:       c.cfg.MaxRetries,
		ProgressInterval: c.cfg.ProgressInterval,
		CheckpointDir:    c.cfg.CheckpointDir,
	}
	// 再依次执行用户传进来的每个 Option 函数，让它们修改 o。
	for _, fn := range opts {
		if fn != nil {
			fn(&o) // 传地址进去，函数里改的就是这里的 o
		}
	}
	// 最后做兜底校验：用户传了离谱的值就退回默认值。
	if o.PartSize < MinPartSize || o.PartSize > MaxPartSize {
		o.PartSize = c.cfg.PartSize
	}
	if o.Threshold <= 0 {
		o.Threshold = c.cfg.Threshold
	}
	if o.Concurrency <= 0 {
		o.Concurrency = c.cfg.Concurrency
	}
	if o.FileConcurrency <= 0 {
		o.FileConcurrency = c.cfg.FileConcurrency
	}
	if o.MaxRetries < 0 {
		o.MaxRetries = 0
	}
	if o.ProgressInterval <= 0 {
		o.ProgressInterval = c.cfg.ProgressInterval
	}
	if o.CheckpointDir == "" {
		o.CheckpointDir = c.cfg.CheckpointDir
	}
	return o
}

// deriveObjectName 根据本地路径算出对象名。
// 优先级：显式指定的 ObjectName > 自定义 KeyFunc > 前缀+文件名。
func deriveObjectName(localPath string, o UploadOptions) (string, error) {
	if o.ObjectName != "" {
		// filepath.ToSlash 把 Windows 的反斜杠 \ 转成 /；TrimPrefix 去掉开头的 /。
		return strings.TrimPrefix(filepath.ToSlash(o.ObjectName), "/"), nil
	}
	// filepath.Base 取路径最后一段："/data/photos/a.jpg" → "a.jpg"
	name := filepath.Base(filepath.ToSlash(localPath))
	if o.KeyFunc != nil { // 如果用户提供了自定义映射函数就用它
		if v := o.KeyFunc(localPath); v != "" {
			name = v
		}
	}
	prefix := strings.TrimPrefix(filepath.ToSlash(o.ObjectPrefix), "/")
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/" // 补上结尾斜杠，避免 "images" + "a.jpg" 变成 "imagesa.jpg"
	}
	object := strings.TrimPrefix(prefix+name, "/")
	if object == "" || object == "." || object == "/" {
		return "", ErrEmptyObjectName
	}
	return object, nil
}

// Upload 从任意数据流（io.Reader）上传。
// 与 UploadFile 的区别：这里没有本地文件路径，所以【无法断点续传】——
// 因为断点续传需要回头读取文件已完成部分之外的内容，而数据流只能往前读一次。
// 如果你传的是网络流或内存数据，用这个；如果是本地文件，请用 UploadFile。
func (c *Client) Upload(ctx context.Context, r io.Reader, size int64, object string, opts ...Option) (Result, error) {
	start := time.Now()
	o := c.resolveOptions(opts...)
	object = strings.TrimPrefix(filepath.ToSlash(object), "/")
	if object == "" {
		return Result{}, ErrEmptyObjectName
	}
	tr := newProgressTracker(object, size, &o)
	defer tr.report(true)

	// SDK 的 PutObject 自带分片能力：数据量大于 PartSize 时它会自动分片并发上传。
	putOpts := minio.PutObjectOptions{
		ContentType:      o.ContentType,
		UserMetadata:     o.Metadata,
		NumThreads:       uint(o.Concurrency), // uint 是无符号整数，SDK 要求这个类型
		PartSize:         uint64(o.PartSize),
		DisableMultipart: o.DisableMultipart,
	}
	reader := &countingReader{src: r, pt: tr} // 包装一下，读取时顺便统计进度
	info, err := c.cli.PutObject(ctx, c.cfg.Bucket, object, reader, size, putOpts)
	if err != nil {
		return Result{}, fmt.Errorf("oss: 上传对象 %q 失败: %w", object, err)
	}
	return Result{
		ObjectName: object,
		ETag:       info.ETag,
		VersionID:  info.VersionID,
		Size:       size,
		Uploaded:   size,
		Mode:       ModePut,
		Duration:   time.Since(start),
	}, nil
}

// UploadFile 上传单个本地文件（推荐使用的入口）。
// 小于阈值 → 单次 PUT；大于等于阈值 → 分片上传 + 断点续传。
func (c *Client) UploadFile(ctx context.Context, localPath, object string, opts ...Option) (Result, error) {
	o := c.resolveOptions(opts...)
	if object == "" {
		// 没指定对象名就按规则自动生成一个（前缀 + 文件名）。
		var err error
		object, err = deriveObjectName(localPath, o)
		if err != nil {
			return Result{}, err
		}
	} else {
		object = strings.TrimPrefix(filepath.ToSlash(object), "/")
	}

	// os.Stat 获取文件信息（大小、修改时间、是否是文件夹等），但不打开文件。
	info, err := os.Stat(localPath)
	if err != nil {
		return Result{}, fmt.Errorf("oss: 打开文件 %q 失败: %w", localPath, err)
	}
	if !info.Mode().IsRegular() { // 拒绝文件夹、符号链接等特殊文件
		return Result{}, fmt.Errorf("oss: %q 不是普通文件", localPath)
	}

	start := time.Now()
	tr := newProgressTracker(object, info.Size(), &o)
	defer tr.report(true)

	// 分支一：大文件 → 分片上传（支持断点续传）。
	if !o.DisableMultipart && info.Size() >= o.Threshold {
		f, err := os.Open(localPath)
		if err != nil {
			return Result{}, fmt.Errorf("oss: 打开文件 %q 失败: %w", localPath, err)
		}
		defer f.Close() // 函数结束前关闭文件句柄，避免资源泄漏
		res, err := c.uploadMultipart(ctx, f, info, localPath, object, &o)
		if err != nil {
			return Result{}, err
		}
		res.Duration = time.Since(start)
		return res, nil
	}

	// 分支二：小文件 → 一次 PUT 传完，简单直接。
	f, err := os.Open(localPath)
	if err != nil {
		return Result{}, fmt.Errorf("oss: 打开文件 %q 失败: %w", localPath, err)
	}
	defer f.Close()
	putOpts := minio.PutObjectOptions{
		ContentType:      o.ContentType,
		UserMetadata:     o.Metadata,
		DisableMultipart: true,
	}
	upload, err := c.cli.PutObject(ctx, c.cfg.Bucket, object, &countingReader{src: f, pt: tr}, info.Size(), putOpts)
	if err != nil {
		return Result{}, fmt.Errorf("oss: 上传对象 %q 失败: %w", object, err)
	}
	// SDK 内部可能重试导致计数重复，这里把进度精确修正为文件大小。
	tr.setUploaded(info.Size())
	return Result{
		ObjectName: object,
		ETag:       upload.ETag,
		VersionID:  upload.VersionID,
		Size:       info.Size(),
		Uploaded:   info.Size(),
		Mode:       ModePut,
		Duration:   time.Since(start),
	}, nil
}

// UploadFiles 一次上传多个本地文件，并发执行，但结果顺序和输入顺序完全一致。
// 比如你传 [a, b, c]，可能 b 先传完，但返回的切片里 a 永远在第 0 位。
//
// 进度说明：整批共用一个进度统计器，所以 Uploaded/Total 是所有文件加起来的总数；
// ObjectName 会随着当前上报的文件变化。
func (c *Client) UploadFiles(ctx context.Context, paths []string, opts ...Option) ([]FileResult, error) {
	o := c.resolveOptions(opts...)
	results := make([]FileResult, len(paths)) // 预先分配结果数组，按下标写入就不会乱序

	// 函数内部定义的类型，只在批量上传里用，外面看不到。
	type task struct {
		idx  int         // 原始下标，用于把结果写回正确位置
		path string      // 本地路径
		info os.FileInfo // 文件信息（提前算好，避免worker重复stat）
		name string      // 对象名
	}
	tasks := make([]task, 0, len(paths))
	var total int64 // 整批文件的总字节数

	// 先做一遍“体检”：检查文件是否存在、算出对象名和总大小。
	for i, path := range paths {
		results[i].Path = path
		info, err := os.Stat(path)
		if err != nil {
			results[i].Err = fmt.Errorf("oss: 打开文件 %q 失败: %w", path, err)
			continue // 单个文件有问题不影响其他文件
		}
		name, err := deriveObjectName(path, o)
		if err != nil {
			results[i].Err = err
			continue
		}
		results[i].Object = name
		tasks = append(tasks, task{idx: i, path: path, info: info, name: name})
		total += info.Size()
	}
	if len(tasks) == 0 {
		return results, nil // 全部文件都无效，直接返回带错误的结果
	}

	tr := newProgressTracker("", total, &o)
	defer tr.report(true)
	jobs := make(chan task) // 任务传送带
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	workers := o.FileConcurrency
	if workers > len(tasks) {
		workers = len(tasks)
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs { // 从传送带取一个任务
				if ctx.Err() != nil {
					return
				}
				res, err := c.uploadTask(ctx, t.path, t.name, t.info, &o, tr)
				// 关键：用原始下标 t.idx 写回，保证结果顺序稳定。
				results[t.idx].Result = res
				results[t.idx].Err = err
			}
		}()
	}

	// 生产者循环：把任务放进传送带；label 语法用于从 select 里跳出整个 for。
feed:
	for _, t := range tasks {
		select {
		case jobs <- t:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait() // 等所有工人干完
	return results, nil
}

// uploadTask 是 UploadFiles 内部调用的“处理单个文件”函数。
// 它和 UploadFile 逻辑几乎一样，区别在于复用外部的进度统计器（这样整批进度能累加）。
func (c *Client) uploadTask(ctx context.Context, localPath, object string, info os.FileInfo, o *UploadOptions, tr *progressTracker) (Result, error) {
	tr.setObject(object) // 告诉统计器“现在传的是这个文件”
	start := time.Now()

	if !o.DisableMultipart && info.Size() >= o.Threshold {
		f, err := os.Open(localPath)
		if err != nil {
			return Result{}, fmt.Errorf("oss: 打开文件 %q 失败: %w", localPath, err)
		}
		defer f.Close()
		res, err := c.uploadMultipart(ctx, f, info, localPath, object, o)
		if err != nil {
			return Result{}, err
		}
		res.Duration = time.Since(start)
		return res, nil
	}

	f, err := os.Open(localPath)
	if err != nil {
		return Result{}, fmt.Errorf("oss: 打开文件 %q 失败: %w", localPath, err)
	}
	defer f.Close()
	upload, err := c.cli.PutObject(ctx, c.cfg.Bucket, object, &countingReader{src: f, pt: tr}, info.Size(),
		minio.PutObjectOptions{ContentType: o.ContentType, UserMetadata: o.Metadata, DisableMultipart: true})
	if err != nil {
		return Result{}, fmt.Errorf("oss: 上传对象 %q 失败: %w", object, err)
	}
	return Result{
		ObjectName: object,
		ETag:       upload.ETag,
		VersionID:  upload.VersionID,
		Size:       info.Size(),
		Uploaded:   info.Size(),
		Mode:       ModePut,
		Duration:   time.Since(start),
	}, nil
}
