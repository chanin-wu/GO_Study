package main
// 本文件是 components/encryption/sigv4 子项目的演示入口（main 包），
// 作用相当于"验钞机演示台"：把 sigv4.go 里实现好的 AWS Signature Version 4
// 签名算法拿出来，复现 AWS 官方文档给出的 3 个标准示例，并逐一与文档公布的
// "标准答案"（期望签名）比对，证明我们手写的实现和官方算出来的分毫不差。
//
// 什么是 SigV4？大白话：AWS 给每个 HTTP 请求"盖防伪章"的协议。
// 寄快递时贴一张封条，路上谁拆开动过手脚，封条就对不上——SigV4 就是这种
// 电子封条：先把请求按标准格式抄写一遍（规范请求），算出指纹（SHA-256），
// 再用密钥盖一枚防伪章（HMAC 签名），服务器用同样的步骤验章即可发现篡改。
//
// 文件导读（从上到下）：
// 1. main 函数：程序总入口，按顺序跑 3 场演示，每场之间打印一个空行分隔。
// 2. demoSignIAMRequest：复现 IAM ListUsers 官方示例，演示最常用的
//    "Authorization 请求头签名"；把签名时间固定在 2015-08-30T12:36:00Z，
//    期望签名 5d672d79...（完整值见函数内 expected 常量）。
// 3. demoPresignS3URL：复现 S3 预签名 URL 官方示例，把签名信息印在网址的
//    查询串里，生成一张"24 小时有效的临时通行证"；期望签名 aeeed9bb...。
// 4. demoSignV4aRequest：复现 SigV4a（新一代多区域签名，用 ECDSA 椭圆曲线
//    代替 HMAC）官方测试向量 get-header-key-duplicate；因为 ECDSA 签名每次
//    都带随机数、结果必然不同，所以改为比对"派生公钥"的 X/Y 坐标。
// 5. checkSignature：辅助小工具，比对实际签名与期望签名，返回结论文字。
//
// 【Go 语法】package main：Go 源文件第一行声明自己属于哪个包；main 包特殊，
// 它是可执行程序的入口包，程序从本包的 main 函数开始运行。
//
// 运行方式：在本目录下执行 go run . ，三个示例的签名都会与 AWS 官方文档一致。

// 【Go 语法】import：导入别处写好的工具包，相当于"借工具箱"。
// 本文件用到 3 个标准库包，各自的用途见下面的行注释：
import (
	// fmt：格式化输出。Println 打印一行、Printf 按模板打印、
	// Sprintf 把格式化结果作为字符串返回（只拼不打印）。
	"fmt"
	// net/http：Go 自带的 HTTP 网络库。这里用 http.NewRequest 构造请求对象，
	// http.MethodGet 是值为 "GET" 的常量。
	"net/http"
	// time：时间与日期。用 time.Date 拼出固定的"假时间"，
	// 让签名结果可以精确复现、与文档答案比对。
	"time"
)

// 【Go 语法】func main：程序入口。Go 规定可执行程序必须包含 main 包和
// 无参数、无返回值的 main 函数，运行时从这里开始逐行执行。
func main() {
	// 第 1 场演示：Authorization 请求头签名（IAM ListUsers 官方示例）。
	demoSignIAMRequest()
	// 打印一个空行，把上一场演示的输出和下一场隔开，方便阅读。
	fmt.Println()
	// 第 2 场演示：查询字符串签名（S3 预签名 URL 官方示例）。
	demoPresignS3URL()
	// 再打印一个空行分隔。
	fmt.Println()
	// 第 3 场演示：SigV4a 椭圆曲线签名（官方测试向量）。
	demoSignV4aRequest()
}

// demoSignIAMRequest 复现 AWS 文档中的 IAM ListUsers 签名示例。
// 期望签名：5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7
// 大白话：这是"给请求盖章"最常见的方式——章盖在 HTTP 请求的 Authorization
// 头里，随请求一起发给 AWS，服务器验章通过才会受理。
// 【Go 语法】func 函数名(参数) 返回值 { ... }：定义函数；本函数无参数无返回值。
func demoSignIAMRequest() {
	// 打印演示标题，方便在终端输出里区分三个示例。
	fmt.Println("==================== 1. Authorization 头签名（IAM ListUsers） ====================")

	// 【Go 语法】:= 短变量声明与多返回值：Go 的函数可以一次返回多个值，
	// http.NewRequest 返回（请求对象, 错误）两个值，:= 一口气声明并赋值两个变量。
	// 三个参数依次是：HTTP 方法（GET）、完整 URL、请求体（nil 表示没有请求体）。
	req, err := http.NewRequest(
		http.MethodGet,
		"https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
		nil,
	)
	// Go 的错误处理惯例：err 不等于 nil 就代表出错了，打印原因并 return 提前
	// 结束本函数，绝不带着坏数据继续往下跑（nil 在 Go 里表示"什么都没有"）。
	if err != nil {
		fmt.Println("创建请求失败:", err)
		return
	}
	// 给请求添加 Content-Type 标头（声明请求体的格式）。
	// 它之后会被纳入签名计算——半路被改，验章就会失败。
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")

	// 【Go 语法】& 取地址 + 结构体字面量：&Signer{...} 在内存里创建一个
	// Signer 结构体（把凭证、区域、服务等配置捆成一捆），并拿到它的指针
	// （内存地址）。传指针而不是拷贝，方法内部对它的操作才不会白做。
	signer := &Signer{
		// Credentials 是"结构体套结构体"：字段本身又是一个结构体字面量，
		// 就像工牌外面套着卡套。
		Credentials: Credentials{
			// AccessKeyID 相当于"工号"，可以公开出现。
			AccessKeyID:     "AKIDEXAMPLE",
			// SecretAccessKey 相当于"密码"，绝不能随请求发出，
			// 只在本地参与签名计算。
			SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		},
		// Region（区域）与 Service（服务）都会写进"凭证范围"，
		// 让这枚签名只在"这一天、这个区、这个服务"有效。
		Region:  "us-east-1",
		Service: "iam",
		// 固定时间，保证结果与文档示例一致。
		// 【Go 语法】闭包：Now 的值是一个没有名字的小函数（函数字面量）。
		// 相当于给签名器装了个"可拨动的假时钟"——每次问时间都返回同一刻，
		// 这样签名结果才能稳定复现，与官方示例精确比对。
		Now: func() time.Time {
			return time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
		},
	}

	// 调用签名器的 Sign 方法给请求盖章；第二个参数是请求体，没有就传 nil。
	result, err := signer.Sign(req, nil)
	if err != nil {
		fmt.Println("签名失败:", err)
		return
	}

	// 打印第 1 步产物：规范请求——把请求抄写成的标准格式文本（共六行，见 sigv4.go）。
	fmt.Println("--- 规范请求（Canonical Request） ---")
	fmt.Println(result.CanonicalRequest)

	// 打印第 3 步产物：待签字符串——即将被盖 HMAC 章的那段文本。
	fmt.Println("--- 待签字符串（String to Sign） ---")
	fmt.Println(result.StringToSign)

	// 【Go 语法】格式化动词 %x：把整数或字节切片打印成十六进制（0-9、a-f）。
	// 签名密钥是 32 个原始字节，没法直接当文字看，转成十六进制才好比对。
	// 字符串里的 \n 是换行符。
	fmt.Printf("--- 签名密钥（Signing Key） ---\n%x\n\n", result.SigningKey)

	// 打印第 5 步产物：最终签名（章上的"花纹"，64 个十六进制字符）。
	fmt.Println("--- 签名（Signature） ---")
	fmt.Println(result.Signature)
	fmt.Println()

	// 打印第 6 步产物：写进请求头的完整 Authorization 值。
	fmt.Println("--- Authorization 请求头 ---")
	fmt.Println(result.Authorization)

	// 【Go 语法】const：常量——定义后不能再修改的值，适合存放"标准答案"。
	const expected = "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	// %s 占位符会被后面的字符串参数替换；checkSignature 负责比对并返回结论。
	fmt.Printf("\n与 AWS 文档示例比对：%s\n", checkSignature(result.Signature, expected))
}

// demoPresignS3URL 复现 AWS S3 文档中的预签名 URL 示例。
// 期望签名：aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404
// 大白话：预签名 URL 像"把门票信息印在网址上"——不需要 AccessKey，谁拿到
// 网址谁就能在有效期内访问；网址被改动或超过有效期，服务器验章都会拒绝。
func demoPresignS3URL() {
	// 演示标题。
	fmt.Println("==================== 2. 查询字符串签名（S3 预签名 URL） ====================")

	// 构造一个对 S3 桶里 test.txt 的 GET 请求（没有请求体，传 nil）。
	req, err := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	if err != nil {
		fmt.Println("创建请求失败:", err)
		return
	}

	// 配置签名器：S3 示例凭证、区域 us-east-1、服务 s3。
	// Now 同样是"假时钟"闭包，固定在文档示例使用的 2013-05-24 时刻。
	signer := &Signer{
		Credentials: Credentials{
			AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
			SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		},
		Region:  "us-east-1",
		Service: "s3",
		Now: func() time.Time {
			return time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
		},
	}

	// 生成预签名 URL。24*time.Hour 表示 24 小时：time.Hour 是"一小时"这个时长，
	// 乘以 24 得到一天；Presign 内部会校验有效期必须在 1 秒到 7 天之间。
	result, err := signer.Presign(req, 24*time.Hour)
	if err != nil {
		fmt.Println("生成预签名 URL 失败:", err)
		return
	}

	// 预签名同样要先构造规范请求；请求体不签，固定写成 UNSIGNED-PAYLOAD 占位。
	fmt.Println("--- 规范请求（Canonical Request） ---")
	fmt.Println(result.CanonicalRequest)

	// 待签字符串与 Authorization 方式完全同构，只是章最终印在网址上。
	fmt.Println("--- 待签字符串（String to Sign） ---")
	fmt.Println(result.StringToSign)

	// 最终成品：带签名参数的完整网址，给任何人在有效期内都能直接访问。
	fmt.Println("--- 预签名 URL ---")
	fmt.Println(result.PresignedURL)

	// 与文档给出的标准答案比对。
	const expected = "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
	fmt.Printf("\n与 AWS 文档示例比对：%s\n", checkSignature(result.Signature, expected))
}

// demoSignV4aRequest 复现 AWS 官方 SigV4a 测试向量（get-header-key-duplicate）。
// ECDSA 签名使用随机 nonce，每次运行签名值不同，因此通过派生公钥验证。
// 大白话：SigV4a 是 SigV4 的升级版，用"椭圆曲线数字签名（ECDSA）"替代 HMAC，
// 一次签名可覆盖多个区域，好比从"对暗号的章"升级成"带个人笔迹的亲笔签名"。
// 它的私钥由长期密钥按固定步骤"派生"而来，对应的"派生公钥"是确定不变的，
// 所以签名本身每次都不同，公钥却能与官方公布的标准答案精确比对。
func demoSignV4aRequest() {
	// 演示标题。
	fmt.Println("==================== 3. SigV4a 签名（多区域，ECDSA P-256） ====================")

	// 构造对 https://example.amazonaws.com/ 的 GET 请求。
	req, err := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	if err != nil {
		fmt.Println("创建请求失败:", err)
		return
	}
	// 【Go 语法】Header.Add 与 Set 的区别：Set 会覆盖同名标头只留一个值，
	// Add 则追加——同名标头可以有好几个值。这里给 My-Header1 连加三个值
	// （value2、value2、value1），专门测试"同名多值标头"的规范写法
	// （按出现顺序用逗号连接）。这正是测试向量 get-header-key-duplicate 的考点。
	req.Header.Add("My-Header1", "value2")
	req.Header.Add("My-Header1", "value2")
	req.Header.Add("My-Header1", "value1")

	// SigV4a 签名器：没有单一的 Region，而是 RegionSet——一次签名声明
	// 一组（或一个）区域；Service 照常参与签名。实现细节在 sigv4a.go。
	signer := &SignerV4a{
		Credentials: Credentials{
			AccessKeyID:     "AKIDEXAMPLE",
			SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		},
		Service:   "service",
		RegionSet: "us-east-1",
		// 又一个"假时钟"闭包，固定到测试向量要求的时刻。
		Now: func() time.Time {
			return time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
		},
	}

	// 用 SigV4a 流程签名（实现在 sigv4a.go，本演示文件只负责调用与比对）。
	result, err := signer.Sign(req, nil)
	if err != nil {
		fmt.Println("签名失败:", err)
		return
	}

	// 规范请求与 SigV4 相同格式；注意三个同名标头会合并誊写成一行。
	fmt.Println("--- 规范请求（Canonical Request） ---")
	fmt.Println(result.CanonicalRequest)

	// 待签字符串：这次给它盖章的是 ECDSA 私钥，而不是 HMAC 密钥。
	fmt.Println("--- 待签字符串（String to Sign） ---")
	fmt.Println(result.StringToSign)

	// 打印派生公钥的两个坐标（%x 转十六进制）。
	// 椭圆曲线上的公钥就是曲线上的一个点 (X, Y)，官方测试向量公布了这个点。
	fmt.Printf("--- 派生公钥 ---\nX: %x\nY: %x\n\n", result.PublicKey.X, result.PublicKey.Y)

	// 签名本体（ECDSA 结果的 DER 编码十六进制）——含随机数，每次运行都不同，
	// 所以它不参与比对。
	fmt.Println("--- 签名（ECDSA DER 十六进制） ---")
	fmt.Println(result.Signature)
	fmt.Println()

	// SigV4a 的 Authorization 头（算法名是 AWS4-ECDSA-P256-SHA256）。
	fmt.Println("--- Authorization 请求头 ---")
	fmt.Println(result.Authorization)

	// 官方测试向量给出的派生公钥标准答案（X、Y 坐标的十六进制）。
	const wantX = "b6618f6a65740a99e650b33b6b4b5bd0d43b176d721a3edfea7e7d2d56d936b1"
	const wantY = "865ed22a7eadc9c5cb9d2cbaca1b3699139fedc5043dc6661864218330c8e518"
	// 把算出的公钥坐标转成十六进制字符串，与标准答案逐一比对；
	// && 表示"并且"——两个坐标都对上才算通过。
	if fmt.Sprintf("%x", result.PublicKey.X) == wantX && fmt.Sprintf("%x", result.PublicKey.Y) == wantY {
		fmt.Println("\n与 AWS 官方测试向量比对：派生公钥一致")
	} else {
		fmt.Println("\n与 AWS 官方测试向量比对：派生公钥不一致")
	}
}

// checkSignature 是个小辅助工具：比较"实际算出的签名"与"文档期望的签名"。
// 一致返回"一致"；不一致则返回带期望值的提示，方便直接对照排查。
// 【Go 语法】同类型的多个参数可以合并声明：actual, expected string 即两个 string。
func checkSignature(actual, expected string) string {
	// == 直接比较两个字符串内容是否完全相同。
	if actual == expected {
		return "一致"
	}
	// %s 把期望签名嵌进提示文字，便于一眼看出差在哪里。
	return fmt.Sprintf("不一致（期望 %s）", expected)
}
