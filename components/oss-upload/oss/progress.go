package oss

// ---------------------------------------------------------------------------
// 并发基础知识（读代码前先看这里）
// ---------------------------------------------------------------------------
// 本文件负责“统计上传进度”。难点在于：多个协程同时上传不同的分片，
// 它们都会来更新同一个计数器。如果处理不好，数字就会错乱。
//
// Go 里的三个概念：
//  1. goroutine（协程）：go 关键字启动的轻量级“小线程”。本组件用它并发传分片。
//  2. atomic（原子操作）：CPU 保证“一步完成”的读写，多个协程同时用也不会错。
//  3. sync.Mutex（互斥锁）：像厕所门锁，同一时刻只允许一个协程进入临界区。
//
// 这里的设计：字节计数用 atomic（速度快、无锁）；回调相关状态用 Mutex 保护；
// 并且真正调用你的回调函数时“先解锁再调用”，避免你的回调很慢时卡住上传。

import (
	"io"          // 定义了 Reader 这个最基础的数据读取接口
	"sync"        // 提供 Mutex、WaitGroup 等并发工具
	"sync/atomic" // 提供原子类型
	"time"
)

// progressTracker 汇总已上传字节数，并按固定间隔“节流”地触发回调。
//
// “节流(throttle)”是什么意思？
// 上传 1GB 文件每秒可能调用 Read 上千次，如果每次都通知你进度，你的程序会被刷屏。
// 节流就是：比如设定 200ms 间隔，那么 200ms 内最多通知一次，其余跳过。
type progressTracker struct {
	mu       sync.Mutex     // 保护 object / last / lastByte 这些字段
	callback func(Progress) // 你传进来的进度回调函数；nil 表示没设置
	interval time.Duration  // 两次回调之间的最小间隔
	object   string         // 当前对象名（多文件上传时会切换）
	total    int64          // 总字节数
	uploaded atomic.Int64   // 已上传字节数，原子类型，可被多个协程安全累加
	// parts 把两个 int 塞进一个 int64 里节省空间：
	// 高 32 位存“已完成片数”，低 32 位存“总片数”。
	// 32 位无符号整数最大约 42 亿，存片数绰绰有余。
	parts    atomic.Int64
	resumed  atomic.Bool // 是否从断点续传（原子布尔）
	start    time.Time   // 上传开始时间
	last     time.Time   // 上次上报时间
	lastByte int64       // 上次上报时的字节数，用来算速度
}

// newProgressTracker 创建一个进度统计器。
// 参数 o 是本次上传的选项，从中取出回调函数和间隔。
func newProgressTracker(object string, total int64, o *UploadOptions) *progressTracker {
	now := time.Now()
	return &progressTracker{
		callback: o.Progress,
		interval: o.ProgressInterval,
		object:   object,
		total:    total,
		start:    now, // 记录开始时刻
		last:     now, // 上次上报时间初始化为现在
	}
}

// setObject 切换当前正在上传的对象名（多文件批量上传时每处理一个文件调用一次）。
// 因为可能被多个协程调用，所以用锁保护。
func (p *progressTracker) setObject(name string) {
	p.mu.Lock()     // 上锁
	p.object = name // 修改
	p.mu.Unlock()   // 解锁（实际项目常用 defer p.mu.Unlock() 防止忘记）
}

// add 累加已上传字节数。n 可以是负数——重试失败时要减回去。
func (p *progressTracker) add(n int64) { p.uploaded.Add(n) }

// setUploaded 直接设置一个值（不是累加），用于小文件上传完成后修正为精确值。
func (p *progressTracker) setUploaded(n int64) { p.uploaded.Store(n) }

// setParts 一次性设置“已完成片数 / 总片数”。
// 位运算解释：
//
//	uint32(done) 先转成 32 位无符号整数（确保只占 32 位）
//	<< 32 表示左移 32 位，把它挪到高 32 位
//	| 是按位或，把两个 32 位数拼成一个 64 位数
func (p *progressTracker) setParts(done, total int) {
	p.parts.Store(int64(uint64(uint32(done))<<32 | uint64(uint32(total))))
}

// addPartDone 把“已完成片数”加 1，总数不变。
// 这里用 CompareAndSwap（CAS，比较并交换）实现无锁更新：
//
//	“如果当前值还是我刚才读到的 v，就把它换成新值；
//	 否则说明别的协程改过了，重新读一遍再来。”
//
// for 循环就是不断重试直到成功。这是并发编程的经典技巧。
func (p *progressTracker) addPartDone() {
	for {
		v := p.parts.Load()
		done, total := int(uint32(v>>32)), int(uint32(v)) // >>32 右移取出高 32 位
		newV := int64(uint64(uint32(done+1))<<32 | uint64(uint32(total)))
		if p.parts.CompareAndSwap(v, newV) {
			return // 成功替换，退出
		}
	}
}

// partsCount 从打包的整数里解出 (已完成片数, 总片数)。
func (p *progressTracker) partsCount() (done, total int) {
	v := p.parts.Load()
	return int(uint32(v >> 32)), int(uint32(v))
}

// setResumed 标记“这次是续传”。
func (p *progressTracker) setResumed(v bool) { p.resumed.Store(v) }

// report 上报进度。
// force=true 表示“强制上报”（比如上传结束时），忽略时间间隔限制。
func (p *progressTracker) report(force bool) {
	if p.callback == nil { // 没设置回调就不用做任何事
		return
	}
	now := time.Now()
	p.mu.Lock()
	// 如果没到时间间隔，且不是强制上报，就直接返回（这就是“节流”）。
	if !force && now.Sub(p.last) < p.interval {
		p.mu.Unlock()
		return
	}
	elapsed := now.Sub(p.last) // 距离上次上报过了多久
	p.last = now
	u := p.uploaded.Load() // 当前已上传字节数

	// 速度 = 这段时间传的字节数 / 时间秒数
	var speed float64
	if elapsed > 0 {
		speed = float64(u-p.lastByte) / elapsed.Seconds()
	}
	p.lastByte = u

	done, totalParts := p.partsCount()

	// 百分比 = 已传 / 总数 * 100。防止除零，并最多显示 100%。
	percent := float64(0)
	if p.total > 0 {
		percent = float64(u) / float64(p.total) * 100
		if percent > 100 {
			percent = 100
		}
	}

	// 把当前状态打包成一个 Progress 快照。
	snap := Progress{
		ObjectName: p.object,
		Uploaded:   u,
		Total:      p.total,
		Percent:    percent,
		Speed:      speed,
		PartsDone:  done,
		PartsTotal: totalParts,
		Resumed:    p.resumed.Load(),
		Elapsed:    now.Sub(p.start),
	}
	p.mu.Unlock()    // 先解锁
	p.callback(snap) // 再调用你的函数：万一你的函数很慢，也不会阻塞其他协程
}

// ---------------------------------------------------------------------------
// countingReader（计数读取器）
// ---------------------------------------------------------------------------
// 这是 Go 里“包装器(Wrapper)”模式的例子。
// io.Reader 是 Go 最重要的接口之一：只要一个类型有 Read 方法，就“是”一个 Reader。
// countingReader 内部包着另一个 Reader：数据照常读出来，但顺便数一数读了多少字节。
// SDK 上传时会不断调用 Read 读文件，于是我们就免费得到了进度。
type countingReader struct {
	src  io.Reader        // 被包装的原始数据流（可能是文件、网络等）
	pt   *progressTracker // 把读到的字节数报给它
	read int64            // 本轮一共读了多少（重试回退用）
}

// Read 是 io.Reader 接口要求的方法，签名是固定的。
// 参数 p 是一块内存缓冲区，SDK 会传进来；我们把数据填进去，返回填了多少个字节。
func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p) // 从原始流读数据到 p
	if n > 0 {
		r.read += int64(n)
		r.pt.add(int64(n))
		r.pt.report(false) // 尝试上报（内部会节流，不会真的每次都通知）
	}
	return n, err
}

// rewind 回退计数。
// 为什么要它？假如一片传到一半网络断了，已经读了一半字节并计入进度；
// 重试时要从头再读一遍，如果不把刚才那一半减掉，进度就会虚高甚至超过 100%。
func (r *countingReader) rewind() {
	if r.read > 0 {
		r.pt.add(-r.read) // 减回去
		r.read = 0
	}
}
