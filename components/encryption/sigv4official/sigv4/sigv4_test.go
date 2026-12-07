// ───────────────────────────────── 文件导读 ─────────────────────────────────
// 本文件是 sigv4official 子项目里 sigv4 门面包的测试文件，用来验证 SigV4
// 签名实现与 AWS 官方公开的"测试向量"（官方给的标准题目 + 标准答案）是否
// 完全一致——就像考驾照科目一：题目固定、答案固定，对得上才算真学会。
//
// 测试套路：用官方测试套件的公开凭证（AKIDEXAMPLE）、固定时间
// 2015-08-30 12:36:00 UTC 调用 Signer.SignRequest，然后比对请求头上的
// Authorization（或 X-Amz-Content-Sha256）字符串与官方答案是否一字不差。
//
// 主要内容导览：
//   1. allHeaders / withAllHeaders —— "所有请求头都参与签名"的测试配置；
//   2. testCredentials             —— 官方公开测试凭证；
//   3. emptyPayloadHash            —— 空请求体的 SHA-256（固定值）；
//   4. TestIAMListUsersDocumentVector      —— 官方 IAM 文档向量全串对拍；
//   5. TestDefaultHeaderRules              —— 官方 get-vanilla 向量，
//                                             默认只签 host;x-amz-date；
//   6. TestImplicitPayloadHashing          —— 隐式哈希 == 显式哈希；
//   7. TestDisableDoublePathEscape         —— 路径二次编码开关对比；
//   8. TestAddPayloadHashHeader            —— UNSIGNED-PAYLOAD 写进头；
//   9. TestExplicitPayloadHashIsHexEncoded —— 头里的哈希是十六进制。
//
// 每个测试都是三步走：1. 构造官方同款请求；2. 固定输入签名；3. 对拍答案。
// ─────────────────────────────────────────────────────────────────────────────
package sigv4_test

// 【Go 语法】import：测试文件用到的包，同样标准库在上、项目包在下。
// testing 是 Go 自带的测试框架：测试函数必须命名为 TestXxx（Xxx 首字母
// 大写）、接收 *testing.T 参数；用 t.Fatalf（失败并立即终止）或 t.Errorf
// （仅标记失败，继续执行）报告问题；go test 命令会自动发现并运行这些函数。
import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"testing"
	"time"

	"components/encryption/sigv4official/credentials"
	"components/encryption/sigv4official/sigv4"
	"components/encryption/sigv4official/v4"
)

// allHeaders 是个"空结构体"类型：只为了实现 v4.SignedHeaderRules 接口的
// IsSigned 方法，本身不装任何数据。
// 【Go 语法】struct{} 空结构体不占内存，Go 里常用它来表达"只有行为、
// 没有状态"的类型。
type allHeaders struct{}

// IsSigned 对任何请求头名一律返回 true：让签名器把所有头都签进去。
// 【Go 语法】参数只有类型没有名字（string），表示"我不用这个参数"；
// 方法接收者是值类型 (allHeaders)，因此值和指针都满足接口。
func (allHeaders) IsSigned(string) bool { return true }

// withAllHeaders 返回一个函数式选项：把签名器的 HeaderRules 换成"全签"规则。
// 【Go 语法】返回值是一个闭包（函数字面量）：它把"改配置"这个动作打包成
// 符合 v4.SignerOption 签名的函数，等 New/SignRequest 内部调用时才执行。
func withAllHeaders() v4.SignerOption {
	return func(o *v4.SignerOptions) {
		o.HeaderRules = allHeaders{}
	}
}

// testCredentials 返回 AWS SigV4 官方测试套件使用的公开测试凭证。
// 这是官方文档"献祭"出来的示例密钥，人人可见，专门用来对拍答案；
// 真实项目里千万别把真密钥写进代码。
func testCredentials() credentials.Credentials {
	return credentials.Credentials{
		AccessKeyID:     "AKIDEXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
	}
}

// emptyPayloadHash 计算"空内容"的 SHA-256——一个固定不变的值
// （e3b0c44298fc1c149afbf4c8996fb924...）。GET 请求通常没有请求体，
// "空体的指纹"就是它。
// 【Go 语法】sha256.Sum256 返回定长数组 [32]byte；sum[:] 用切片表达式把
// 数组转成 []byte，方便传给签名器。
func emptyPayloadHash() []byte {
	sum := sha256.Sum256(nil)
	return sum[:]
}

// TestIAMListUsersDocumentVector 对拍 AWS 官方 IAM 文档给出的完整示例：
// 官方手把手教人"怎么一步步算出签名"的教程里，最终算出的 Authorization
// 就是下面 want 这个字符串。我们的实现必须算出一模一样的结果。
func TestIAMListUsersDocumentVector(t *testing.T) {
	// 第 1 步：按官方示例构造 GET 请求（ListUsers 接口，带查询参数）。
	// 【Go 语法】http.NewRequest(方法, URL, 请求体) 创建请求对象；
	// 最后一个参数 nil 表示 GET 请求没有请求体。
	req, err := http.NewRequest(
		http.MethodGet,
		"https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
		nil,
	)
	// 【Go 语法】if err != nil 是 Go 的标准错误处理套路：函数把错误作为
	// 最后一个返回值。t.Fatalf 报告失败并立即终止本测试函数。
	if err != nil {
		t.Fatalf("创建请求失败: %v", err)
	}
	// 官方向量要求 Content-Type 头参与签名，所以要先加到请求上。
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")

	// 第 2 步：用"全签规则"创建签名器并签名。
	// time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC) 就是官方向量里的
	// 20150830T123600Z——时间必须钉死，否则签名每次都不同。
	signer := sigv4.New(withAllHeaders())
	err = signer.SignRequest(&sigv4.SignRequestInput{
		Request:     req,
		PayloadHash: emptyPayloadHash(),
		Credentials: testCredentials(),
		Service:     "iam",
		Region:      "us-east-1",
		Time:        time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	// 第 3 步：整串对拍 Authorization 头。
	// 【Go 语法】const 定义编译期常量；Go 源码里字符串字面量不能直接换行，
	// 所以用 + 号跨行拼接。
	const want = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, " +
		"SignedHeaders=content-type;host;x-amz-date, " +
		"Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	// Header.Get 取头值（大小写不敏感）；if 的初始化语句直接声明 got。
	if got := req.Header.Get("Authorization"); got != want {
		// 【Go 语法】格式化动词：%s 字符串、%v 任意值；\n 是换行转义。
		// t.Errorf 只标记失败不终止（对比 Fatalf 的立即终止）。
		t.Errorf("Authorization 不一致\n得到:\n%s\n期望:\n%s", got, want)
	}
}

// TestDefaultHeaderRules 验证默认签头规则。用官方测试套件里的 get-vanilla
// 用例（"原味"请求：除了 Host 没有任何附加头）：不传任何选项时，签名器只用
// 默认 HeaderRules——只有 host 和 x-amz-* 开头的头参与签名，因此
// SignedHeaders=host;x-amz-date。整串签名也必须与官方答案一致。
//
// AWS SigV4 官方测试套件 get-vanilla 向量。
func TestDefaultHeaderRules(t *testing.T) {
	// 构造官方同款请求：https + 根路径，无请求体、无附加头。
	req, err := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	if err != nil {
		t.Fatalf("创建请求失败: %v", err)
	}

	// 不传任何选项：走默认 HeaderRules（只签 host 和 x-amz-* 头）。
	signer := sigv4.New()
	err = signer.SignRequest(&sigv4.SignRequestInput{
		Request:     req,
		PayloadHash: emptyPayloadHash(),
		Credentials: testCredentials(),
		Service:     "service",
		Region:      "us-east-1",
		Time:        time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	// 官方答案：注意 SignedHeaders 只有 host;x-amz-date 两项——
	// 这正是"默认规则只签这两类头"的证据。
	const want = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, " +
		"SignedHeaders=host;x-amz-date, " +
		"Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("Authorization 不一致\n得到:\n%s\n期望:\n%s", got, want)
	}
}

// seekableBody 同时实现 io.ReadCloser 和 io.ReadSeeker，
// 避免 http.NewRequest 用 io.NopCloser 包装后丢失 Seek 能力。
//
// 为什么要专门造这个类型？签名器做"隐式哈希"时要读一遍请求体算指纹，
// 读完还得把"读书进度条"倒回开头（Seek），将来才能真正发送请求体。
// 但 http.NewRequest 只承诺接收普通的 io.Reader，它会用 io.NopCloser 包一层，
// 包完就只剩 Read/Close、没有 Seek 了。所以这里内嵌一个天生支持 Seek 的
// *bytes.Reader，再补一个空的 Close，让请求体同时满足两个接口。
//
// 【Go 语法】struct { *bytes.Reader } 是"结构体嵌入"：Reader 的字段和方法被
// "提升"到 seekableBody 上，自动拥有 Read/Seek 等方法——这是 Go 实现
// "类似继承"的方式。嵌入的是指针类型 *bytes.Reader，方法集同样被提升。
type seekableBody struct {
	*bytes.Reader
}

// Close 是空实现：bytes.Reader 是内存中的缓冲区，没有需要关闭的资源，
// 这个方法只为满足 io.ReadCloser 接口的方法集。
func (seekableBody) Close() error { return nil }

// TestImplicitPayloadHashing 验证"隐式哈希"与"显式哈希"殊途同归：
//   隐式：调用方不传 PayloadHash，签名器自己读请求体算 SHA-256（要求请求体
//         能 Seek 回读，见上面 seekableBody 的说明）；
//   显式：调用方自己算好哈希再传进来。
// 两条路线得到的负载指纹相同 → 待签字符串相同 → 最终签名必须一字不差。
func TestImplicitPayloadHashing(t *testing.T) {
	// 准备一段 JSON 请求体。反引号是 Go 的"原始字符串字面量"：
	// 内容不转义、可跨行，正适合写 JSON。
	body := []byte(`{"message":"hello"}`)
	// newRequest 是一个闭包（捕获了外层的 body 和 t）：每次调用都生成一个
	// "全新的等价请求"。必须每次新建——签名过程会改写请求头，复用旧请求
	// 会互相污染，导致两次签名不可比。
	newRequest := func() *http.Request {
		req, err := http.NewRequest(http.MethodPost, "https://example.amazonaws.com/", seekableBody{bytes.NewReader(body)})
		if err != nil {
			t.Fatalf("创建请求失败: %v", err)
		}
		return req
	}
	signer := sigv4.New()
	// 固定签名时间：两次签名必须用同一时刻，结果才有可比性。
	signingTime := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)

	// 路线 A：隐式哈希——SignRequestInput 里不填 PayloadHash 字段。
	implicit := newRequest()
	err := signer.SignRequest(&sigv4.SignRequestInput{
		Request:     implicit,
		Credentials: testCredentials(),
		Service:     "service",
		Region:      "us-east-1",
		Time:        signingTime,
	})
	if err != nil {
		t.Fatalf("隐式哈希签名失败: %v", err)
	}

	// 路线 B：显式哈希——先自己算好请求体的 SHA-256，再作为 PayloadHash 传入。
	explicit := newRequest()
	sum := sha256.Sum256(body)
	err = signer.SignRequest(&sigv4.SignRequestInput{
		Request:     explicit,
		PayloadHash: sum[:],
		Credentials: testCredentials(),
		Service:     "service",
		Region:      "us-east-1",
		Time:        signingTime,
	})
	if err != nil {
		t.Fatalf("显式哈希签名失败: %v", err)
	}

	// 断言：两条路线的 Authorization 头必须完全一致，证明隐式哈希算得没毛病。
	if implicit.Header.Get("Authorization") != explicit.Header.Get("Authorization") {
		t.Error("隐式负载哈希与显式负载哈希的签名不一致")
	}
}

// TestDisableDoublePathEscape 验证路径"二次编码"开关真的影响签名结果。
// 背景：URL 里的 "a%20b" 已经是编码过的（%20 代表空格）。SigV4 默认会对
// 路径再编码一次（对齐 AWS 多数服务的行为）：% 变成 %25，于是路径变成
// "a%2520b"；而 Amazon S3 要求关闭二次编码（DisableDoublePathEscape=true）。
// 两种模式的规范路径不同 → 待签字符串不同 → 签名必然不同，本测试确认这点。
func TestDisableDoublePathEscape(t *testing.T) {
	// 闭包：每次生成一个"路径里带已编码字符"的全新请求。
	newRequest := func() *http.Request {
		req, err := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/a%20b", nil)
		if err != nil {
			t.Fatalf("创建请求失败: %v", err)
		}
		return req
	}
	signer := sigv4.New()
	// input 闭包：把请求包装成签名输入（凭证、时间等公共参数全部固定，
	// 唯一的变量是路径编码开关，保证两次对比公平）。
	input := func(req *http.Request) *sigv4.SignRequestInput {
		return &sigv4.SignRequestInput{
			Request:     req,
			PayloadHash: emptyPayloadHash(),
			Credentials: testCredentials(),
			Service:     "service",
			Region:      "us-east-1",
			Time:        time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC),
		}
	}

	// 第 1 枚章：默认模式（对路径二次编码）。
	doubleEscaped := newRequest()
	if err := signer.SignRequest(input(doubleEscaped)); err != nil {
		t.Fatalf("默认签名失败: %v", err)
	}

	// 第 2 枚章：关闭二次编码（S3 模式）。
	// 【Go 语法】singleEscapeOption 是一次性函数式选项：只改一个开关字段。
	singleEscaped := newRequest()
	singleEscapeOption := func(o *v4.SignerOptions) {
		o.DisableDoublePathEscape = true
	}
	if err := signer.SignRequest(input(singleEscaped), singleEscapeOption); err != nil {
		t.Fatalf("关闭双重编码签名失败: %v", err)
	}

	// 断言：两枚章必须不同——相同就说明开关没起作用。
	if doubleEscaped.Header.Get("Authorization") == singleEscaped.Header.Get("Authorization") {
		t.Error("默认双重编码与 DisableDoublePathEscape 的签名不应相同")
	}
}

// TestAddPayloadHashHeader 验证 AddPayloadHashHeader=true 时，签名器会把
// 负载哈希写进 X-Amz-Content-Sha256 请求头（Amazon S3 要求这个头）。
// 这里传入 v4.UnsignedPayload()（即 "UNSIGNED-PAYLOAD" 标记，表示"请求体
// 不参与签名"），头里也应原样出现这个标记。
func TestAddPayloadHashHeader(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	if err != nil {
		t.Fatalf("创建请求失败: %v", err)
	}

	signer := sigv4.New()
	// 一次性函数式选项：打开"写负载哈希头"的开关。
	addHeader := func(o *v4.SignerOptions) {
		o.AddPayloadHashHeader = true
	}
	err = signer.SignRequest(&sigv4.SignRequestInput{
		Request:     req,
		PayloadHash: v4.UnsignedPayload(),
		Credentials: testCredentials(),
		Service:     "service",
		Region:      "us-east-1",
		Time:        time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC),
	}, addHeader)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	// 断言头里的值就是 UNSIGNED-PAYLOAD 标记本身。
	// 【Go 语法】%q 动词打印带引号的字符串，方便看出空串/多余空格。
	if got := req.Header.Get("X-Amz-Content-Sha256"); got != "UNSIGNED-PAYLOAD" {
		t.Errorf("X-Amz-Content-Sha256 = %q, 期望 UNSIGNED-PAYLOAD", got)
	}
}

// TestExplicitPayloadHashIsHexEncoded 验证：显式传入的 32 字节原始负载哈希
// 写进 X-Amz-Content-Sha256 头时，必须先转成 64 个十六进制字符——头里
// 不能出现"生肉"字节，必须是"熟肉"（可打印的十六进制文本）。
func TestExplicitPayloadHashIsHexEncoded(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	if err != nil {
		t.Fatalf("创建请求失败: %v", err)
	}
	// 计算内容 "payload" 的 SHA-256 摘要（32 字节原始字节）。
	sum := sha256.Sum256([]byte("payload"))

	signer := sigv4.New()
	// 同样打开"写负载哈希头"开关。
	addHeader := func(o *v4.SignerOptions) {
		o.AddPayloadHashHeader = true
	}
	err = signer.SignRequest(&sigv4.SignRequestInput{
		Request:     req,
		PayloadHash: sum[:],
		Credentials: testCredentials(),
		Service:     "service",
		Region:      "us-east-1",
		Time:        time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC),
	}, addHeader)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	// 期望值：同一份摘要的十六进制编码。两边一致才算通过。
	if got, want := req.Header.Get("X-Amz-Content-Sha256"), hex.EncodeToString(sum[:]); got != want {
		t.Errorf("X-Amz-Content-Sha256 = %q, 期望 %q", got, want)
	}
}
