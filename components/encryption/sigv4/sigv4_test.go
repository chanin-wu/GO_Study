package main

// ============================================================
// 文件导读（写给零基础读者）：sigv4_test.go 是 SigV4（单区域版）的测试文件。
// ------------------------------------------------------------
// 【Go 语法】Go 的测试约定：测试函数必须放在 xxx_test.go 文件里、函数名
// 以 Test 开头、签名固定为 func TestXxx(t *testing.T)。参数 t 是"测试裁判"：
//   - t.Fatalf：立刻终止本测试并报错（适合"再测下去没意义"的致命问题）；
//   - t.Errorf：记录一处错误但继续往下测（方便一次看到所有问题）；
//   - t.Run("子测试名", 函数)：把一个大测试拆成若干带名字的小节，
//     失败时精确告诉你哪一节出了问题。
//
// 大白话：测试就像"对答案"——用官方文档里的固定例题（已知输入和标准答案）
// 让我们的实现算一遍，再逐项比对。对得上，说明实现没抄错步骤。
//
// 本文件测什么（5 个测试）：
//   1. TestSignIAMListUsers：Authorization 头签名全流程，与官方文档例题
//      四项对拍（规范请求全文、待签字符串、签名值、Authorization 头）；
//   2. TestPresignS3URL：预签名 URL 与官方例题的完整网址逐字符对拍；
//   3. TestSignWithSessionToken：临时凭证的令牌要进请求头并参与签名；
//   4. TestEncodeQuerySortsKeysAndValues：查询串排序规则（键与值都排序）；
//   5. TestUriEncode：表驱动测试验证 SigV4 专属 URL 编码规则。
//
// 重要前提：SigV4 的签名是 HMAC（确定性算法），同样的输入永远得到同样的
// 输出，所以这里的签名值可以与官方答案"逐字节比对"。这与 SigV4a 测试
// （sigv4a_test.go：ECDSA 每次签名都不同、只能验签）形成鲜明对比。
//
// 测试用到的 Signer、Credentials、encodeQuery、UriEncode 等实现均来自
// 同目录 sigv4.go（被测对象）。

// 【Go 语法】import：测试文件也要导入用到的包；testing 是 Go 自带的
// 测试框架，写 *_test.go 文件必须导入它。
import (
	// net/http：构造被签名的 HTTP 请求对象。
	"net/http"
	// net/url：url.Values 构造查询参数、解析预签名 URL。
	"net/url"
	// strings：字符串包含/前缀判断（Contains、HasPrefix）。
	"strings"
	// testing：Go 标准测试框架（*testing.T、t.Run 等）。
	"testing"
	// time：构造固定时刻（假时钟）与时长（24*time.Hour）。
	"time"
)

// 测试向量来自 AWS 官方文档：
// https://docs.aws.amazon.com/zh_cn/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
// https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html

// TestSignIAMListUsers 对拍官方文档"IAM ListUsers"例题：
// 用固定的凭证与时刻给一个 GET 请求签名，把流程每一步的产物与官方给出的
// 标准答案逐项比对——相当于"抄标准作业流程，再对着范例检查每一步"。
func TestSignIAMListUsers(t *testing.T) {
	// 准备一道"例题请求"：GET https://iam.amazonaws.com/，带两个查询参数。
	// 【Go 语法】http.NewRequest(方法, 网址, 请求体)：创建请求对象；
	// nil 表示没有请求体；http.MethodGet 是常量 "GET"。
	req, err := http.NewRequest(
		http.MethodGet,
		"https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
		nil,
	)
	if err != nil {
		// 造请求失败属于环境级错误，直接 Fatal 终止测试。
		t.Fatalf("创建请求失败: %v", err)
	}
	// 加一个内容类型标头——它会进入规范标头一起参与签名。
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")

	// 配置签名器：官方例题专用的凭证、区域 us-east-1、服务 iam。
	// 【Go 语法】&Signer{...}：创建结构体并取指针（Sign 方法的接收者是指针）；
	// 嵌套的 Credentials{...} 是"结构体字面量"，直接按字段名填值。
	signer := &Signer{
		Credentials: Credentials{
			AccessKeyID:     "AKIDEXAMPLE",
			SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		},
		Region:  "us-east-1",
		Service: "iam",
		// 【Go 语法】给 Now 字段赋一个闭包（匿名小函数）：把"当前时间"
		// 钉死在官方例题那一刻 2015-08-30 12:36:00 UTC——不固定时间，
		// 签名结果每秒都变，就没法对答案了。
		Now: func() time.Time {
			return time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
		},
	}

	// 调用被测的 Sign 方法（body 传 nil，例题没有请求体）。
	result, err := signer.Sign(req, nil)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	// 对拍第 1 项：规范请求全文。
	// 【Go 语法】反引号 `...` 是"原始字符串字面量"：内容原样保留（包括
	// 换行和空格），适合写多行期望值。六行依次是：方法、路径、查询串、
	// 规范标头、签名标头名单、空负载的 SHA-256（e3b0c4... 是"空内容的
	// 著名指纹"——任何实现算空串的 SHA-256 都应得到它）。
	wantCanonical := `GET
/
Action=ListUsers&Version=2010-05-08
content-type:application/x-www-form-urlencoded; charset=utf-8
host:iam.amazonaws.com
x-amz-date:20150830T123600Z

content-type;host;x-amz-date
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`

	// 逐字符比对（这里故意用 Errorf 而非 Fatalf：即使第 1 项不符，
	// 也想继续看后面几项是否正确，方便一次定位多处问题）。
	if result.CanonicalRequest != wantCanonical {
		t.Errorf("规范请求不一致\n得到:\n%s\n期望:\n%s", result.CanonicalRequest, wantCanonical)
	}

	// 对拍第 2 项：待签字符串（四行：算法名、时刻、凭证范围、规范请求的指纹）。
	// 【Go 语法】用 + 号把多段字符串拼起来，\n 是转义的换行字符。
	// 第 3 行可见凭证范围是 日期/区域/服务/aws4_request——SigV4 含区域。
	wantStringToSign := "AWS4-HMAC-SHA256\n" +
		"20150830T123600Z\n" +
		"20150830/us-east-1/iam/aws4_request\n" +
		"f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59"
	if result.StringToSign != wantStringToSign {
		t.Errorf("待签字符串不一致\n得到:\n%s\n期望:\n%s", result.StringToSign, wantStringToSign)
	}

	// 对拍第 3 项：最终签名值。SigV4 是 HMAC（确定性），同样输入必得同样输出，
	// 所以可以与官方公布的签名逐字节比对；【Go 语法】const 声明只读常量。
	const wantSignature = "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if result.Signature != wantSignature {
		t.Errorf("签名不一致: 得到 %s, 期望 %s", result.Signature, wantSignature)
	}

	// 对拍第 4 项：写进请求的 Authorization 头整体格式——
	// "算法名 Credential=..., SignedHeaders=..., Signature=..." 一字不差。
	wantAuthorization := "AWS4-HMAC-SHA256 " +
		"Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, " +
		"SignedHeaders=content-type;host;x-amz-date, " +
		"Signature=" + wantSignature
	// 【Go 语法】if 可以带初始化语句：got 只在这个 if 里可用，作用域更小更安全。
	if got := req.Header.Get("Authorization"); got != wantAuthorization {
		t.Errorf("Authorization 不一致\n得到:\n%s\n期望:\n%s", got, wantAuthorization)
	}
}

// TestPresignS3URL 对拍官方 S3 预签名例题：验证生成的预签名 URL
// 与官方文档给出的完整网址逐字符一致（含参数顺序、编码、签名值）。
// 大白话：检查我们印出来的"临时门票"和官方样票一模一样。
func TestPresignS3URL(t *testing.T) {
	// 例题请求：GET 某个 S3 桶里的 test.txt 文件。
	req, err := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	if err != nil {
		t.Fatalf("创建请求失败: %v", err)
	}

	// 签名器：S3 服务的官方例题凭证，假时钟拨到 2013-05-24 零点。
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

	// 生成预签名 URL，有效期 24 小时。
	// 【Go 语法】24*time.Hour 是"时长乘数字"的写法，结果仍是 Duration 类型。
	result, err := signer.Presign(req, 24*time.Hour)
	if err != nil {
		t.Fatalf("生成预签名 URL 失败: %v", err)
	}

	// 对拍第 1 项：签名值（HMAC 确定性签名，可与官方答案精确比对）。
	const wantSignature = "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
	if result.Signature != wantSignature {
		t.Errorf("签名不一致: 得到 %s, 期望 %s", result.Signature, wantSignature)
	}

	// 对拍第 2 项：完整预签名 URL。门票上该有的都有：
	//   算法、凭证（%2F 是斜杠 / 的 URL 编码）、时刻、有效期 86400 秒
	//   （=24 小时）、签名标头名单（预签名通常只签 host）、最后是签名本身。
	wantURL := "https://examplebucket.s3.amazonaws.com/test.txt" +
		"?X-Amz-Algorithm=AWS4-HMAC-SHA256" +
		"&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request" +
		"&X-Amz-Date=20130524T000000Z" +
		"&X-Amz-Expires=86400" +
		"&X-Amz-SignedHeaders=host" +
		"&X-Amz-Signature=" + wantSignature
	if result.PresignedURL != wantURL {
		t.Errorf("预签名 URL 不一致\n得到:\n%s\n期望:\n%s", result.PresignedURL, wantURL)
	}
}

// TestSignWithSessionToken 验证临时凭证（STS 会话令牌）的处理：
// 令牌既要随请求发出（放进 X-Amz-Security-Token 标头），
// 也要参与签名（出现在 SignedHeaders 名单里），缺一不可。
// 大白话：临时工牌的编号要"登记在册"（标头）且"过安检核验"（进签名）。
func TestSignWithSessionToken(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	if err != nil {
		t.Fatalf("创建请求失败: %v", err)
	}

	// 这次凭证里多了 SessionToken——临时工牌的编号。
	signer := &Signer{
		Credentials: Credentials{
			AccessKeyID:     "AKIDEXAMPLE",
			SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
			SessionToken:    "SESSION-TOKEN",
		},
		Region:  "us-east-1",
		Service: "service",
		Now: func() time.Time {
			return time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
		},
	}

	result, err := signer.Sign(req, nil)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	// 检查 1：令牌确实随请求发出（写进了请求标头）。
	if req.Header.Get("X-Amz-Security-Token") != "SESSION-TOKEN" {
		t.Errorf("请求未携带 X-Amz-Security-Token")
	}
	// 检查 2：令牌标头确实进了签名名单（小写形式出现在 SignedHeaders 里）。
	// 【Go 语法】strings.Contains 判断是否包含子串；! 是逻辑取反。
	if !strings.Contains(result.SignedHeaders, "x-amz-security-token") {
		t.Errorf("X-Amz-Security-Token 应参与签名, SignedHeaders=%s", result.SignedHeaders)
	}
}

// TestEncodeQuerySortsKeysAndValues 验证查询串的"排队规则"：
// 按键的编码排序；键相同时再按值的编码排序。map 本身无序，
// 不排序的话每次算出的规范查询串都不同，签名必然对不上。
func TestEncodeQuerySortsKeysAndValues(t *testing.T) {
	// 故意打乱书写顺序并埋入各种特殊情况：同名参数（a 有两个值）、
	// 空值（empty）、带空格的值（space）。
	// 【Go 语法】url.Values 是 map[string][]string：每个键对应一列值；
	// {"somePrefix"} 是只有一个元素的字符串切片字面量。
	values := url.Values{
		"prefix":   {"somePrefix"},
		"marker":   {"someMarker"},
		"max-keys": {"2"},
		"empty":    {""},
		"a":        {"2", "1"},
		"space":    {"hello world"},
	}

	// 期望结果：按键排好序（a/empty/marker/max-keys/prefix/space），
	// 同名的 a=2 与 a=1 也按值排成了 a=1&a=2；空格编码成 %20 而非 +。
	const want = "a=1&a=2&empty=&marker=someMarker&max-keys=2&prefix=somePrefix&space=hello%20world"
	if got := encodeQuery(values); got != want {
		t.Errorf("规范查询串不一致\n得到: %s\n期望: %s", got, want)
	}
}

// TestUriEncode 用"表驱动测试"验证 SigV4 专属 URL 编码规则。
// 【Go 语法】表驱动测试：把"输入+期望输出"列成一张表格（切片），
// 再用循环逐行喂给被测函数——加新用例只需加一行，不用复制粘贴代码。
func TestUriEncode(t *testing.T) {
	// 【Go 语法】匿名结构体切片：[]struct{...} 把每条用例的字段
	// （用例名/输入/是否编码斜杠/期望输出）内联定义出来。
	tests := []struct {
		name        string
		input       string
		encodeSlash bool
		want        string
	}{
		// 每行一条用例：SigV4 规定空格必须编成 %20（不是 +）、加号和星号
		// 属于特殊字符要编码、~ - _ . 可以裸奔、中文按 UTF-8 字节逐个转义。
		{name: "空格编码为 %20", input: "hello world", encodeSlash: true, want: "hello%20world"},
		{name: "加号需要编码", input: "a+b", encodeSlash: true, want: "a%2Bb"},
		{name: "保留路径中的斜杠", input: "photos/Jan/sample.jpg", encodeSlash: false, want: "photos/Jan/sample.jpg"},
		{name: "编码对象键外的斜杠", input: "photos/Jan/sample.jpg", encodeSlash: true, want: "photos%2FJan%2Fsample.jpg"},
		{name: "保留非保留字符", input: "a~b-c_d.e", encodeSlash: true, want: "a~b-c_d.e"},
		{name: "UTF-8 逐字节编码", input: "你好", encodeSlash: true, want: "%E4%BD%A0%E5%A5%BD"},
		{name: "星号需要编码", input: "a*b", encodeSlash: true, want: "a%2Ab"},
	}

	// 【Go 语法】range 遍历切片：tt 是每条用例；t.Run 以用例名为名开"子测试"，
	// 报告里能看到是哪一条用例失败，定位问题一目了然。
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := UriEncode(tt.input, tt.encodeSlash); got != tt.want {
				// 【Go 语法】%q 打印带引号的字符串（转义不可见字符），
				// %v 按默认格式打印任意值——比对字符串时 %q 更醒目。
				t.Errorf("UriEncode(%q, %v) = %q, 期望 %q", tt.input, tt.encodeSlash, got, tt.want)
			}
		})
	}
}
