package oss

// ---------------------------------------------------------------------------
// 这个文件是上传之外的“常用对象操作”：查信息、判断存在、列目录、下载、删除、
// 清理中断的任务。都是对 MinIO SDK 的薄封装（薄 = 只包一层，加一点便利）。
// ---------------------------------------------------------------------------

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/minio/minio-go/v7"
)

// Stat 查询一个对象的信息（大小、修改时间、ETag 等）。
func (c *Client) Stat(ctx context.Context, object string) (minio.ObjectInfo, error) {
	info, err := c.cli.StatObject(ctx, c.cfg.Bucket, object, minio.StatObjectOptions{})
	if err != nil {
		// %q 会把字符串加上引号显示，方便看清内容；%w 包装原始错误。
		return minio.ObjectInfo{}, fmt.Errorf("oss: 查询对象 %q 失败: %w", object, err)
	}
	return info, nil
}

// Exists 判断对象是否存在，返回 (是否存在, 是否出错)。
// Go 常见写法：第一个返回值是结果，第二个是错误。
func (c *Client) Exists(ctx context.Context, object string) (bool, error) {
	_, err := c.Stat(ctx, object) // 下划线 _ 表示“忽略这个返回值”
	if err == nil {
		return true, nil // 能查到信息 → 存在
	}
	// 错误码 NoSuchKey 表示服务端明确说“没有这个对象”，这不算异常。
	// Stat 用 %w 包装了错误，所以要用 errors.As 先解包成 minio.ErrorResponse 再判断。
	var errResp minio.ErrorResponse
	if errors.As(err, &errResp) && errResp.Code == "NoSuchKey" {
		return false, nil
	}
	return false, err // 其他错误（比如网络断了）要如实返回
}

// List 列出桶里的对象。
// prefix 是前缀过滤，比如 "images/" 只看这个“文件夹”下的东西。
// recursive=false 时按目录层级展示；true 时把子目录里的也全部列出来。
func (c *Client) List(ctx context.Context, prefix string, recursive bool) ([]minio.ObjectInfo, error) {
	var out []minio.ObjectInfo // nil 切片：一个都还没找到时的初始状态
	// SDK 用“通道(channel)”分批送结果，我们用 range 一个个收。
	ch := c.cli.ListObjects(ctx, c.cfg.Bucket, minio.ListObjectsOptions{
		Prefix:    prefix,
		Recursive: recursive,
	})
	for obj := range ch {
		if obj.Err != nil { // 每一个结果都可能自带错误
			return nil, fmt.Errorf("oss: 列举对象失败: %w", obj.Err)
		}
		out = append(out, obj) // append 往切片末尾追加元素
	}
	return out, nil
}

// ListBucket 与 List 类似，但可以指定桶（用于 HTTP 接口传入 bucket 参数）。
func (c *Client) ListBucket(ctx context.Context, bucket, prefix string, recursive bool) ([]minio.ObjectInfo, error) {
	var out []minio.ObjectInfo
	ch := c.cli.ListObjects(ctx, bucket, minio.ListObjectsOptions{
		Prefix:    prefix,
		Recursive: recursive,
	})
	for obj := range ch {
		if obj.Err != nil {
			return nil, fmt.Errorf("oss: 列举对象失败: %w", obj.Err)
		}
		out = append(out, obj)
	}
	return out, nil
}

// ReadObject 读取对象内容到内存。maxBytes 限制最大读取字节数，防止大文件撑爆内存；
// 超出限制时截断数据并返回 minio.ObjectInfo.Size 供调用方判断。
func (c *Client) ReadObject(ctx context.Context, object string, maxBytes int64) ([]byte, minio.ObjectInfo, error) {
	obj, err := c.cli.GetObject(ctx, c.cfg.Bucket, object, minio.GetObjectOptions{})
	if err != nil {
		return nil, minio.ObjectInfo{}, fmt.Errorf("oss: 打开对象 %q 失败: %w", object, err)
	}
	defer obj.Close()

	// io.LimitReader 只读前 maxBytes 个字节。
	data, err := io.ReadAll(io.LimitReader(obj, maxBytes))
	if err != nil {
		return nil, minio.ObjectInfo{}, fmt.Errorf("oss: 读取对象 %q 失败: %w", object, err)
	}
	info, err := c.cli.StatObject(ctx, c.cfg.Bucket, object, minio.StatObjectOptions{})
	if err != nil {
		return nil, minio.ObjectInfo{}, fmt.Errorf("oss: 查询对象 %q 信息失败: %w", object, err)
	}
	return data, info, nil
}

// Download 下载对象到本地文件。
// 用“临时文件 + 改名”保证安全：下载中断不会留下一个看似完整其实缺数据的文件。
func (c *Client) Download(ctx context.Context, object, localPath string) error {
	// MkdirAll 递归创建父目录；比如保存到 a/b/c.txt 时自动建 a/b。
	if err := os.MkdirAll(filepath.Dir(localPath), 0o755); err != nil {
		return fmt.Errorf("oss: 创建下载目录失败: %w", err)
	}

	// GetObject 打开一个远程对象，得到的是可读的数据流（类似打开本地文件）。
	obj, err := c.cli.GetObject(ctx, c.cfg.Bucket, object, minio.GetObjectOptions{})
	if err != nil {
		return fmt.Errorf("oss: 打开对象 %q 失败: %w", object, err)
	}
	defer obj.Close() // 用完关闭网络连接

	// 在同一目录创建临时文件，文件名随机，前缀 ".download-"。
	tmp, err := os.CreateTemp(filepath.Dir(localPath), ".download-*")
	if err != nil {
		return fmt.Errorf("oss: 创建临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // 函数结束前删除临时文件；改名成功后它已不存在，删了也无妨

	// io.Copy 把远程数据流的内容复制到临时文件，是最简洁的拷贝写法。
	if _, err := io.Copy(tmp, obj); err != nil {
		tmp.Close()
		return fmt.Errorf("oss: 下载对象 %q 失败: %w", object, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("oss: 关闭下载文件失败: %w", err)
	}
	if err := os.Rename(tmpName, localPath); err != nil { // 改名 = 原子提交
		return fmt.Errorf("oss: 保存下载文件失败: %w", err)
	}
	return nil
}

// Remove 删除一个对象。
func (c *Client) Remove(ctx context.Context, object string) error {
	if err := c.cli.RemoveObject(ctx, c.cfg.Bucket, object, minio.RemoveObjectOptions{}); err != nil {
		return fmt.Errorf("oss: 删除对象 %q 失败: %w", object, err)
	}
	return nil
}

// ListIncomplete 列出“未完成的分片上传任务”。
// 什么时候会有这种任务？大文件传到一半中断，服务端还留着已收到的分片，
// 等待你继续传或者主动清理。
func (c *Client) ListIncomplete(ctx context.Context, prefix string) ([]minio.ObjectMultipartInfo, error) {
	var out []minio.ObjectMultipartInfo
	ch := c.cli.ListIncompleteUploads(ctx, c.cfg.Bucket, prefix, true)
	for item := range ch {
		if item.Err != nil {
			return nil, fmt.Errorf("oss: 列举未完成任务失败: %w", item.Err)
		}
		out = append(out, item)
	}
	return out, nil
}

// AbortIncomplete 清理某个对象所有未完成的上传任务，并删除对应的本地断点文件。
// 用途：确认不再需要续传时，释放服务端的存储空间。
func (c *Client) AbortIncomplete(ctx context.Context, object, localPath string) error {
	items, err := c.ListIncomplete(ctx, object)
	if err != nil {
		return err
	}
	for _, item := range items {
		if item.Key != object { // 精确匹配对象名，避免误删其他任务
			continue
		}
		if err := c.cli.RemoveIncompleteUpload(ctx, c.cfg.Bucket, object); err != nil {
			return fmt.Errorf("oss: 清理未完成上传 %q 失败: %w", object, err)
		}
	}
	if localPath != "" { // 传了本地路径才删断点；留空表示只清理服务端
		return c.cps.remove(c.cfg.Endpoint, c.cfg.Bucket, object, localPath)
	}
	return nil
}
