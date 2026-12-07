// Package v4 暴露 SigV4 与 SigV4a 共用的签名选项。
//
// 文件导读：本文件属于 sigv4official 子项目的 v4 包（公共配置层）。
// SigV4 和 SigV4a 两种签名算法有大量相同的"可调旋钮"，这里把它们集中定义，
// 供两个门面包共用——好比两种打印机共用同一块控制面板。
//
// 大白话比喻：签名一个请求，就像按固定格式誊抄一份"抄写稿"再盖防伪章；
// 抄哪些标头、要不要抄请求体内容、路径怎么抄，都由这里的选项说了算。
//
// 分层位置（文字版）：
//	main（演示）
//	  └─ sigv4 / sigv4a（两个门面）
//	       └─ internal/v4（共享签名核心，使用本包的 SignerOptions / UnsignedPayload）
//	            └─ 本包 v4（公共配置：选项类型、标头规则接口）
//
// 本文件主要内容：
//	1. SignerOption / SignerOptions：函数式选项模式——用"小函数"灵活配置签名器。
//	2. SignedHeaderRules 接口：决定哪些请求标头参与签名（可插拔的策略）。
//	3. UnsignedPayload：返回"不签负载"时的固定暗号字符串。
//
// 【Go 语法重点】本文件非常适合学习"函数类型 + 函数式选项 + 接口"三件套。
package v4

// SignerOption 用于配置签名器。
// （已有注释保留，下面补充讲解。）
// 【Go 语法·函数类型】type SignerOption func(*SignerOptions) 定义的不是变量，
// 而是一种新类型：它的值是"固定签名为接收 *SignerOptions、无返回值的函数"。
// 用法（函数式选项模式）：把每个配置项写成这样的小函数（比如演示程序里的
// withAllHeaders），创建签名器时把这些函数当参数传入，构造器逐个调用它们
// 修改配置。好处是不用为可选配置设计一长串参数，新增选项也不影响旧调用。
type SignerOption func(*SignerOptions)

// SignerOptions 是 SigV4/SigV4a 的公共配置。
// （已有注释保留，下面补充讲解。）
// 【Go 语法】struct 字段一行写"字段名 类型"；bool 类型只有 true/false 两个值。
// 下面四个字段是四个"旋钮"，其中三个与 Amazon S3 的历史包袱有关（见各字段注释）。
type SignerOptions struct {
	// HeaderRules 决定哪些请求头参与签名。
	// 默认只签 host 和 x-amz-* 前缀的标头。
	// 【Go 语法·接口】字段类型是接口 SignedHeaderRules（见下）：
	// 配置对象不关心具体实现是谁，只要求"有 IsSigned 方法"——
	// 好比插座只要求插头符合国标，不关心电器品牌。
	HeaderRules SignedHeaderRules

	// DisableImplicitPayloadHashing 为 true 时，不主动读取请求体计算哈希，
	// 而是直接使用 UNSIGNED-PAYLOAD。
	// （已有注释保留，补充大白话：）默认会"翻一翻信纸内容算防伪码"；
	// 打开这个开关就偷懒，在抄写稿里直接写暗号 UNSIGNED-PAYLOAD（内容未验证）。
	// 请求体是流（读一遍就没了、没法倒带重读）时需要它。
	DisableImplicitPayloadHashing bool

	// DisableDoublePathEscape 为 true 时，规范路径不再对 EscapedPath 二次编码。
	// Amazon S3 需要开启该选项。
	// （已有注释保留，补充大白话·双重路径编码：）普通 AWS 服务要求把已编码过
	// 一遍的路径"再编一遍"（% 会变成 %25）；S3 因为历史原因只接受编一遍。
	// 这个开关就是专门用来兼容 S3 的"历史包袱旋钮"。
	DisableDoublePathEscape bool

	// AddPayloadHashHeader 为 true 时自动添加 X-Amz-Content-Sha256 头。
	// Amazon S3 需要该标头。
	// （已有注释保留，补充大白话：）把负载哈希额外写成一个可见的标头随请求发送，
	// 这样服务器不用自己重新推算就能拿到"信纸内容的防伪码"——S3 独有的要求。
	AddPayloadHashHeader bool
}

// SignedHeaderRules 判断某个小写标头名是否参与签名。
// （已有注释保留，下面补充讲解。）
// 【Go 语法·接口】interface 只声明"能做什么"（一组方法），不写具体怎么做。
// 任何类型只要有 IsSigned(string) bool 这个方法，就自动算实现了本接口
//（Go 是"隐式实现"，不需要写 implements 之类的关键字）。
// 目前有两个实现：内部包的 defaultHeaderRules（默认，只签 host 和 x-amz-*）
// 和演示程序的 allHeaders（全都签）——这正是接口带来的可插拔性。
type SignedHeaderRules interface {
	// 参数是已转为小写的标头名，返回 true 表示该标头参与签名。
	// 约定用小写：HTTP 标头名大小写不敏感（Content-Type 与 content-type 是
	// 同一个头），统一小写后才能正确排序、去重、比对。
	IsSigned(string) bool
}

// UnsignedPayload 返回不签名负载时使用的固定标记。
// （已有注释保留，下面补充大白话：）当请求体太大、读一遍就没了（如直播流），
// 或调用方干脆不想签内容时，规范请求的最后一行不再放真哈希，而是放这个
// 双方约定好的暗号 "UNSIGNED-PAYLOAD"——服务器看到它就知道
// "信纸内容没参与防伪计算"。返回 []byte 是为了和签名核心里
// "负载哈希统一按字节串处理"的约定保持一致。
func UnsignedPayload() []byte {
	// 【Go 语法】[]byte("...") 把字符串转成字节切片（字符串不可变，字节切片可变）。
	return []byte("UNSIGNED-PAYLOAD")
}
