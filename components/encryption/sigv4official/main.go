// 文件导读：本文件是 sigv4official 子项目的演示程序（main 包），用来"跑给看"：
// 分别对 SigV4 和 SigV4a 做一次真实签名，并和 AWS 官方文档给出的标准答案比对。
//
// 本子项目仿照 AWS 官方库 smithy-go 的 aws-http-auth 模块分层实现签名算法。
// 签名可以理解为"给寄往 AWS 的请求盖一个防伪章"：服务器收到请求后用同样的
// 材料（密钥、请求内容、时间戳）重算一遍，对得上才认为是真请求。
//
// 分层结构（文字版示意图）：
//
//	main.go（本文件：演示入口）
//	   │
//	   ├── sigv4 / sigv4a        两个门面包（对外入口，各自组装签名流程）
//	   │        │
//	   │        └── internal/v4  共享签名核心（规范请求、待签摘要、最终盖章）
//	   │                 │
//	   │                 └── v4  公共配置选项（标头规则、S3 特殊开关）
//	   │
//	   └── credentials           凭证包（AccessKeyID / SecretAccessKey / SessionToken）
//
// 本文件主要内容：
//	1. allHeaders：实现 v4.SignedHeaderRules 接口，让"所有标头"都参与签名。
//	2. withAllHeaders：函数式选项，把上面的规则装进签名器配置。
//	3. main：依次运行两个演示。
//
// 演示流程：
//	1. demoSigV4：用 AWS 官方文档 IAM ListUsers 的测试向量（固定密钥、固定时间），
//	   签名结果应与文档公布的字符串逐字符一致。为了复现文档的
//	   SignedHeaders=content-type;host;x-amz-date，这里用 withAllHeaders
//	   让 Content-Type 这类自定义标头也参与签名（默认规则只签 host 和 x-amz-*）。
//	2. demoSigV4a：用 SigV4a 官方测试向量，多出"区域集合"概念
//	  （X-Amz-Region-Set=us-east-1）。注意 SigV4a 底层是 ECDSA 椭圆曲线签名，
//	   每次运行带随机数，签名值会变，所以只能验签、不能直接比对字符串。
//
// 空负载哈希：GET 请求没有请求体，用 sha256.Sum256(nil) 对"空内容"算哈希——
// 证明"信纸是空的"也是一种要写进防伪码的内容。
package main

import (
	// 标准库四件套：
	// crypto/sha256：计算 SHA-256 哈希（用来算"空负载"的指纹）。
	// fmt：格式化打印到控制台。
	// net/http：构造 HTTP 请求对象（这里只在本地用，不会真的发出去）。
	// time：构造固定的时间点，保证签名结果可复现。
	"crypto/sha256"
	"fmt"
	"net/http"
	"time"

	// 本子项目的四个分层包（导入路径以模块名 components 开头）：
	// credentials：凭证结构体；sigv4 / sigv4a：两个门面；v4：公共配置选项。
	"components/encryption/sigv4official/credentials"
	"components/encryption/sigv4official/sigv4"
	"components/encryption/sigv4official/sigv4a"
	"components/encryption/sigv4official/v4"
)

// allHeaders 让所有请求头参与签名，便于复现 AWS 文档示例。
// （已有注释保留，下面补充讲解。）
// 它是"空结构体"——struct{} 表示没有任何字段，本身不装数据，只是个"载体"；
// 真正有用的是下面实现的 IsSigned 方法。
// 【Go 语法】空结构体是 Go 里"只有行为、没有状态"类型的惯用写法，不占内存。
type allHeaders struct{}

// IsSigned 实现 v4.SignedHeaderRules 接口：无论来什么标头名，一律返回 true，
// 即"全都参与签名"。这是该接口的第二个实现（默认实现是内部包的 defaultHeaderRules）。
// 【Go 语法】参数只写类型不写名字（string），表示函数体根本不用这个参数；
// 方法接收者写 allHeaders（不带变量名）同理——接收者在这里也没被用到。
func (allHeaders) IsSigned(string) bool { return true }

// withAllHeaders 返回一个"函数式选项"，调用方把它传给 sigv4.New(...)，
// 创建签名器时即可把标头规则换成 allHeaders（所有标头都签）。
// 【Go 语法·函数式选项模式（Functional Options）】v4.SignerOption 本质是
// 一种函数类型：func(*v4.SignerOptions)。每个选项就是一个会修改配置对象的小函数：
// 调用方把若干选项当参数传入，构造器逐个执行它们来拼装配置。
// 好处：不必为"可有可无的配置"设计一长串构造参数，新增选项也不破坏旧调用——
// 这是 Go 里非常常见的模式（例如 grpc.Dial 的各种 WithXxx 选项）。
func withAllHeaders() v4.SignerOption {
	// 这里返回的是一个"闭包"：函数体引用了外部类型 allHeaders，
	// 把"改配置"这个动作打包起来，等构造器调用时才真正执行。
	return func(o *v4.SignerOptions) {
		o.HeaderRules = allHeaders{}
	}
}

// main 是程序入口：先跑 SigV4 示例，再跑 SigV4a 示例。
func main() {
	demoSigV4()
	// 打印一个空行，把两段演示输出隔开。
	fmt.Println()
	demoSigV4a()
}

// demoSigV4 演示 SigV4 签名，使用 AWS 官方文档 IAM ListUsers 的测试向量。
// "测试向量"就是官方出的考题和标准答案：固定密钥、固定时间、固定请求，
// 并公布最终的 Authorization 结果——非常适合用来验证自己的实现对不对。
func demoSigV4() {
	fmt.Println("==================== 1. SigV4（对齐 smithy-go 行为） ====================")

	// 第一步：本地构造一个 GET 请求（只构造、不发送——签名是纯本地计算）。
	// 查询串 Action=ListUsers&Version=2010-05-08 表示调用 IAM 的"列出用户"接口；
	// 第三个参数 nil 表示 GET 请求没有请求体。
	req, err := http.NewRequest(
		http.MethodGet,
		"https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
		nil,
	)
	if err != nil {
		fmt.Println("创建请求失败:", err)
		return
	}
	// 给请求设一个 Content-Type 标头。
	// 默认标头规则只签 host 和 x-amz-* 开头的标头，这个标头默认不参与签名；
	// 但文档标准答案里的 SignedHeaders 包含 content-type，
	// 所以下面用 withAllHeaders 选项让它也参与签名。
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")

	// 第二步：计算"空负载哈希"。GET 请求没有请求体，就把"空内容"丢进 SHA-256。
	// 负载哈希的含义：把信纸内容也算进防伪码——哪怕信纸是空的，也要证明"它是空的"。
	// 【Go 语法】sha256.Sum256(nil) 返回定长数组 [32]byte，用 := 让 Go 自动推断类型。
	empty := sha256.Sum256(nil)
	// 第三步：创建 SigV4 签名器，并传入 withAllHeaders() 函数式选项（见上文讲解）。
	signer := sigv4.New(withAllHeaders())
	// 第四步：调用 SignRequest 执行签名，结果最终写进 req 的 Authorization 标头。
	// 【Go 语法】&sigv4.SignRequestInput{...} 表示"创建结构体并取它的地址"（复合字面量）；
	// empty[:] 把 [32]byte 数组切成分片（slice），因为字段要求的是 []byte 类型。
	err = signer.SignRequest(&sigv4.SignRequestInput{
		Request:     req,
		PayloadHash: empty[:],
		Credentials: credentials.Credentials{
			AccessKeyID:     "AKIDEXAMPLE",
			SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		},
		Service: "iam",
		Region:  "us-east-1",
		// 时间必须固定：签名里包含时间戳，只有时间固定，结果才能逐字符复现文档。
		Time:    time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC),
	})
	if err != nil {
		fmt.Println("签名失败:", err)
		return
	}

	// 第五步：打印签名结果（Authorization 标头的完整内容）。
	fmt.Println("Authorization:", req.Header.Get("Authorization"))

	// expected 是 AWS 官方文档公布的"标准答案"，逐段拆开看：
	//	AWS4-HMAC-SHA256 ...... 使用的算法名
	//	Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request
	//	                       访问密钥ID/日期/区域/服务/终止标记（合称"凭证范围"）
	//	SignedHeaders=content-type;host;x-amz-date   本次参与签名的标头清单
	//	Signature=5d672d...    最终签名值（一串十六进制字符）
	const expected = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, " +
		"SignedHeaders=content-type;host;x-amz-date, " +
		"Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	// 逐字符比较：完全一致说明我们的实现和官方行为完全吻合。
	if req.Header.Get("Authorization") == expected {
		fmt.Println("与 AWS 文档 IAM 示例比对：一致")
	} else {
		fmt.Println("与 AWS 文档 IAM 示例比对：不一致")
	}
	fmt.Println("说明：默认 HeaderRules 只签 host 和 x-amz-*，这里通过 allHeaders 复现文档中的完整签名头。")
}

// demoSigV4a 演示 SigV4a 签名，使用 AWS 官方文档的 SigV4a 测试向量。
// 与 SigV4 的两大区别：一是支持"区域集合"（一次签名在多个区域都有效），
// 二是最后盖章用的是 ECDSA 椭圆曲线算法（非对称）而不是 HMAC（对称）。
func demoSigV4a() {
	fmt.Println("==================== 2. SigV4a（对齐 smithy-go 行为） ====================")

	// 构造 GET 请求：官方示例访问 https://example.amazonaws.com/，同样没有请求体。
	req, err := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	if err != nil {
		fmt.Println("创建请求失败:", err)
		return
	}
	// 给 My-Header1 添加三个值。HTTP 标头允许同名多值；
	// 官方向量特意这样安排，用来考察"多值标头"在规范请求里的拼接方式（逗号相连）。
	// 注意：这里传了 withAllHeaders，自定义标头也参与签名，所以添加顺序必须和文档一致。
	req.Header.Add("My-Header1", "value2")
	req.Header.Add("My-Header1", "value2")
	req.Header.Add("My-Header1", "value1")

	// 同样计算空负载哈希：GET 请求没有请求体，"空内容"也要算指纹。
	empty := sha256.Sum256(nil)
	// 创建 SigV4a 签名器，同样传入"所有标头都签"的选项。
	signer := sigv4a.New(withAllHeaders())
	// 执行签名（结果写进 req 的 Authorization 标头）。
	err = signer.SignRequest(&sigv4a.SignRequestInput{
		Request:     req,
		PayloadHash: empty[:],
		Credentials: credentials.Credentials{
			AccessKeyID:     "AKIDEXAMPLE",
			SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		},
		Service:   "service",
		// RegionSet 是 SigV4a 特有的"区域集合"：签名将对列表里每个区域都有效，
		// 签名时会写入 X-Amz-Region-Set 标头。SigV4 只有一个 Region，没有这个概念。
		// 【Go 语法】[]string{"us-east-1"} 是字符串切片（动态数组）的字面量写法。
		RegionSet: []string{"us-east-1"},
		Time:      time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC),
	})
	if err != nil {
		fmt.Println("签名失败:", err)
		return
	}

	// 打印两个关键产物：区域集合标头与最终的 Authorization。
	// 因为 ECDSA 每次运行带随机数，Authorization 每次都会不一样，无法像 SigV4 那样比对。
	fmt.Println("X-Amz-Region-Set:", req.Header.Get("X-Amz-Region-Set"))
	fmt.Println("Authorization:", req.Header.Get("Authorization"))
	fmt.Println("说明：ECDSA 使用随机 nonce，每次运行签名值不同，需使用派生公钥验签。")
}
