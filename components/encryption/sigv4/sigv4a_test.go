package main

// ============================================================
// 文件导读（写给零基础读者）：sigv4a_test.go 是 SigV4a（多区域版）的测试文件。
// ------------------------------------------------------------
// 本文件要回答一个核心问题：ECDSA 签名每次都不一样，那怎么测试？
//
// SigV4（HMAC）是"确定性盖章"——同样输入永远同样输出，可以逐字节对答案；
// 而 SigV4a 的 ECDSA 签名像"撒闪粉盖章"：每次盖章都撒不同的随机闪粉
// （随机数 nonce），所以同一份文件盖两次，章面（签名值）必然不同，
// 没办法跟官方样例逐字节比对。
//
// 怎么办？改用"验章"思路，测试分两类：
//   - 确定性部分照旧对拍：KDF 派生私钥没有随机成分，派生公钥坐标 (X, Y)、
//     规范请求全文、待签字符串都可以与官方逐字节比对；
//   - 签名值改用"验签"：把 公钥 + 原文指纹 + 签名 三样交给 ecdsa.VerifyASN1，
//     它回答"真/假"——真章通过、假章拒绝，不必关心章面长什么样。
//
// 测试清单：
//   1. TestDeriveV4aPrivateKey：派生公钥坐标 (X,Y) 与官方对拍（钥匙磨对了吗）；
//   2. TestSignV4aHeader：Authorization 头签名——规范请求/待签字符串照常
//      逐字节对拍，签名值改为验签，官方参考签名也必须能通过我们的公钥验证；
//   3. TestPresignV4a：预签名 URL——查询参数逐项对拍 + 验签；
//   4. TestSignV4aWithSessionToken：临时令牌进标头、进签名名单、可验签。
//
// 【Go 语法】本文件还有两个"辅助函数"（newV4aTestRequest、newV4aTestSigner）
// 和一个"验签工具"（verifyV4aSignature），供多个测试复用，
// 避免每个测试重复搭台子。

// 【Go 语法】import：测试文件用到的工具箱，每个包用途见行注释：
import (
	// crypto/ecdsa：ecdsa.VerifyASN1 用公钥验证 ECDSA 签名。
	"crypto/ecdsa"
	// crypto/sha256：验签前先把待签字符串压成 32 字节指纹。
	"crypto/sha256"
	// encoding/hex：把十六进制签名串解码回原始字节。
	"encoding/hex"
	// math/big：把官方公布的十六进制公钥坐标读成大整数来比对。
	"math/big"
	// net/http：构造被签名的 HTTP 请求。
	"net/http"
	// net/url：解析预签名 URL、取出查询参数逐项核对。
	"net/url"
	// strings：前缀/包含判断（Authorization 头格式、SignedHeaders 名单）。
	"strings"
	// testing：Go 标准测试框架。
	"testing"
	// time：假时钟固定签名时刻。
	"time"
)

// SigV4a 测试向量来自 AWS 官方签名测试套件：
// https://github.com/awslabs/aws-c-auth/tree/main/tests/aws-signing-test-suite/v4a/get-header-key-duplicate
//
// 注意：ECDSA 签名使用随机 nonce，因此每次生成的签名值不同，
// 官方测试要求使用派生公钥验证签名，而不是逐字节比较签名。

// ---- 常量组：AWS 官方测试套件（aws-c-auth）公布的"标准答案" ----
// 【Go 语法】const 组：全部是测试专用常量，小写开头仅包内可见。
const (
	// 官方例题用的访问密钥 ID（公开的示例值）。
	v4aTestAccessKeyID     = "AKIDEXAMPLE"
	// 官方例题用的秘密访问密钥（公开的示例值，仅用于测试）。
	v4aTestSecretAccessKey = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	// 官方测试套件给出的派生公钥 X 坐标（椭圆曲线点的横坐标，十六进制）。
	// 大白话：官方用同一对凭证"磨"出的钥匙，其公章拓印的横坐标。
	v4aTestPublicKeyX      = "b6618f6a65740a99e650b33b6b4b5bd0d43b176d721a3edfea7e7d2d56d936b1"
	// 官方给出的派生公钥 Y 坐标（纵坐标）。X、Y 合起来定位曲线上那个"点"。
	v4aTestPublicKeyY      = "865ed22a7eadc9c5cb9d2cbaca1b3699139fedc5043dc6661864218330c8e518"
	// 官方给出的"标头签名"参考值（ASN.1 DER 编码的十六进制）。
	// 注意：这只是官方那次盖章的"章面"，我们每次盖的章面都不同、不能比对，
	// 但官方这张章必须能被同一把派生公钥验证通过（见 TestSignV4aHeader）。
	v4aTestHeaderSignature = "304502204862ad283a21f883fc12f1156a6f3fcdbba13d1847e58aa5eb37c666477ea06b022100ee439fac0a975c9a6605b1fa44ad7b654a1f8ac6e868e4e1069a1b3aa35d8113"
	// 官方给出的"查询串签名"参考值，用途同上（见 TestPresignV4a）。
	v4aTestQuerySignature  = "3045022100e1e03fa80218cb464404dc4badbdf443f5f5bb504840a2b3803565a28be0388d022063399d4fb8b974906e87a8d67bf7e95334d9dc620817ef92eb2bc6affb1c6a10"
)

// newV4aTestRequest 造一个官方测试用例的"标准考题请求"。
// 【Go 语法】t.Helper()：告诉测试框架"我是辅助函数，不是测试本身"——
// 万一它内部 Fatal，错误会算到调用它的那个测试头上，报告更准确。
// 大白话：备课时把同一份考卷印多份，几个测试都用它开考。
func newV4aTestRequest(t *testing.T) *http.Request {
	t.Helper()

	// GET https://example.amazonaws.com/，无请求体。
	req, err := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	if err != nil {
		t.Fatalf("创建请求失败: %v", err)
	}
	// 故意重复加三次同名标头 My-Header1（官方用例名就叫 get-header-key-duplicate）：
	// 测"同名多值标头"的规范化——值要按出现顺序用逗号连成 value2,value2,value1。
	// 【Go 语法】Header.Add 与 Set 不同：Add 是"追加"（允许同名多值），
	// Set 是"覆盖"（只留一个）。
	req.Header.Add("My-Header1", "value2")
	req.Header.Add("My-Header1", "value2")
	req.Header.Add("My-Header1", "value1")
	return req
}

// newV4aTestSigner 造一台装好官方例题配置的"盖章机"：
// 官方凭证 + 服务名 service + 区域集合 us-east-1 + 假时钟钉在
// 2015-08-30T12:36:00Z（官方测试固定时刻）。几个测试共用同一配置。
func newV4aTestSigner() *SignerV4a {
	return &SignerV4a{
		Credentials: Credentials{
			AccessKeyID:     v4aTestAccessKeyID,
			SecretAccessKey: v4aTestSecretAccessKey,
		},
		Service:   "service",
		// SigV4a 特有：签名只在 us-east-1 这个"园区清单"内有效。
		RegionSet: "us-east-1",
		// 假时钟：不固定时间就无法与官方测试套件的中间产物对拍。
		Now: func() time.Time {
			return time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
		},
	}
}

// verifyV4aSignature 用"派生公钥"验证一个签名是否为真。
// 这是本文件的主角：因为 ECDSA 每次签名的章面都不同（随机 nonce），
// 我们不能拿签名串和官方样例逐字节比对，而是反过来做"验章"——
// 把 公钥 + 原文指纹 + 签名 三样交给 ecdsa.VerifyASN1，它回答"真/假"。
// 大白话：不要求你复制出和公章一模一样的印痕（做不到），
// 只要求门卫拿公章拓印核对：这枚章确实出自那把私钥，且文件没被改过。
// 【Go 语法】参数表把 (t *testing.T) 放在最前是辅助函数惯例；
// publicKey *ecdsa.PublicKey 是公钥指针，两个 string 分别是原文和十六进制签名。
func verifyV4aSignature(t *testing.T, publicKey *ecdsa.PublicKey, stringToSign, signatureHex string) {
	t.Helper()

	// 第 1 步：把十六进制签名字符串解码回原始字节（DER 编码的二进制串）。
	// 【Go 语法】hex.DecodeString：每两个十六进制字符还原成 1 个字节。
	signature, err := hex.DecodeString(signatureHex)
	if err != nil {
		t.Fatalf("签名不是合法的十六进制: %v", err)
	}
	// 第 2 步：把待签字符串压成 32 字节指纹（签名针对的是指纹，不是原文本身）。
	digest := sha256.Sum256([]byte(stringToSign))
	// 第 3 步：验章！VerifyASN1 返回 bool：true=真章，false=假章或内容被篡改。
	// 【Go 语法】if !... 把布尔值取反：不是真章就立刻 Fatal 终止测试。
	if !ecdsa.VerifyASN1(publicKey, digest[:], signature) {
		t.Fatal("SigV4a 签名验证失败")
	}
}

// TestDeriveV4aPrivateKey 对拍"派生钥匙"这一步：KDF 是确定性算法
// （同样的凭证永远磨出同一把私钥），所以派生公钥的坐标 (X, Y) 可以与
// 官方测试套件公布的坐标逐位比对。公钥对上了，说明我们的 KDF 打磨工艺
// 与官方完全一致——这是后面所有"验签"测试能成立的前提（双方用同一把钥匙）。
func TestDeriveV4aPrivateKey(t *testing.T) {
	// 用官方例题凭证磨出私钥。
	privateKey, err := deriveV4aPrivateKey(v4aTestAccessKeyID, v4aTestSecretAccessKey)
	if err != nil {
		t.Fatalf("派生私钥失败: %v", err)
	}

	// 把官方公布的十六进制坐标字符串读成大整数。
	// 【Go 语法】big.Int.SetString(s, 16)：按 16 进制解析；返回 (数值, 是否成功)。
	// ok 为 false 说明字符串本身写错了（不是实现的问题，直接 Fatal）。
	wantX, ok := new(big.Int).SetString(v4aTestPublicKeyX, 16)
	if !ok {
		t.Fatal("测试向量中的 X 坐标非法")
	}
	wantY, ok := new(big.Int).SetString(v4aTestPublicKeyY, 16)
	if !ok {
		t.Fatal("测试向量中的 Y 坐标非法")
	}

	// 大整数不能用 == 比较，要用 Cmp 方法：返回 0 表示相等。
	// X 和 Y 同时对上才算公钥完全一致；【Go 语法】|| 表示"任一不等就算失败"。
	// 【Go 语法】%x 把大整数按十六进制打印（错误信息里便于人工核对）。
	if privateKey.X.Cmp(wantX) != 0 || privateKey.Y.Cmp(wantY) != 0 {
		t.Errorf("派生公钥不一致\n得到: X=%x Y=%x\n期望: X=%s Y=%s",
			privateKey.X, privateKey.Y, v4aTestPublicKeyX, v4aTestPublicKeyY)
	}
}

// TestSignV4aHeader 完整走一遍"Authorization 头签名"并分两半验证：
// 前半（规范请求、待签字符串）是确定性计算，与官方逐字节对拍；
// 后半（ECDSA 签名值）每次都不同，改用派生公钥"验签"，
// 且官方测试套件的参考签名也必须能被我们的公钥验证通过。
func TestSignV4aHeader(t *testing.T) {
	// 备考卷、开考：签名器直接 Sign，无请求体。
	req := newV4aTestRequest(t)
	result, err := newV4aTestSigner().Sign(req, nil)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	// 对拍第 1 项：规范请求全文（这部分是确定性誊写，可与官方对拍）。
	// 六行解读：
	//   GET        —— 方法；
	//   /          —— 根路径；
	//   （空行）    —— 无查询串；
	//   host / my-header1 / x-amz-date / x-amz-region-set —— 规范标头
	//               （小写排序，同名标头值合并为 value2,value2,value1）；
	//   host;my-header1;x-amz-date;x-amz-region-set —— 签名标头名单；
	//   e3b0c4...  —— 空负载的 SHA-256 指纹。
	// 注意第 4 行出现了 x-amz-region-set：SigV4a 的区域清单参与签名！
	wantCanonical := `GET
/

host:example.amazonaws.com
my-header1:value2,value2,value1
x-amz-date:20150830T123600Z
x-amz-region-set:us-east-1

host;my-header1;x-amz-date;x-amz-region-set
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
	if result.CanonicalRequest != wantCanonical {
		t.Errorf("规范请求不一致\n得到:\n%s\n期望:\n%s", result.CanonicalRequest, wantCanonical)
	}

	// 对拍第 2 项：待签字符串（确定性，可对拍）。四行：算法名（注意是
	// ECDSA 版本）、时刻、凭证范围 20150830/service/aws4_request——
	// 确实没有"区域"段（SigV4a 的区域在 x-amz-region-set 标头里）、
	// 以及规范请求的 SHA-256 指纹。
	wantStringToSign := "AWS4-ECDSA-P256-SHA256\n" +
		"20150830T123600Z\n" +
		"20150830/service/aws4_request\n" +
		"30f1f7b639b7fd5982a0f700e6d23bf7bb24f2f1d9e1314005bf22130da61cdf"
	if result.StringToSign != wantStringToSign {
		t.Errorf("待签字符串不一致\n得到:\n%s\n期望:\n%s", result.StringToSign, wantStringToSign)
	}

	// 对拍第 3 项：Authorization 头的"前缀部分"（算法、凭证、SignedHeaders
	// 名单都是确定性的，可以精确比对），只有最后的 Signature= 签名值不比对。
	wantPrefix := "AWS4-ECDSA-P256-SHA256 " +
		"Credential=AKIDEXAMPLE/20150830/service/aws4_request, " +
		"SignedHeaders=host;my-header1;x-amz-date;x-amz-region-set, " +
		"Signature="
	authorization := req.Header.Get("Authorization")
	// 【Go 语法】strings.HasPrefix 判断是否以某前缀开头——"前面的部分对不对"。
	if !strings.HasPrefix(authorization, wantPrefix) {
		t.Fatalf("Authorization 不一致\n得到:\n%s\n期望前缀:\n%s", authorization, wantPrefix)
	}

	// 从头里裁掉前缀，剩下的就是本次签名值（每次运行都不同）。
	// 【Go 语法】strings.TrimPrefix：有前缀就去掉，没有则原样返回。
	signatureHex := strings.TrimPrefix(authorization, wantPrefix)
	// 验章 1：用派生公钥验证"我们自己盖的章"——真章应通过。
	// 大白话：章面每次都不一样没关系，门卫只认"是不是那把私钥盖的"。
	verifyV4aSignature(t, result.PublicKey, result.StringToSign, signatureHex)

	// 验章 2：官方测试套件的参考签名也必须能被派生公钥验证——
	// 这证明官方与我们对同一份待签字符串盖的章出自同一把私钥，
	// 也就是说我们的 KDF 派生与规范请求构造和官方完全一致。
	// 官方测试套件给出的签名也必须能被派生公钥验证。
	verifyV4aSignature(t, result.PublicKey, result.StringToSign, v4aTestHeaderSignature)
}

// TestPresignV4a 验证"预签名 URL"模式：认证参数全部印在网址查询串里。
// 检查手段：规范请求/待签字符串照常逐字节对拍（确定性部分），
// 查询参数逐项核对，签名值不比对而是用派生公钥验签。
func TestPresignV4a(t *testing.T) {
	// 有效期 1 小时（3600 秒），与官方测试套件的用例一致。
	req := newV4aTestRequest(t)
	result, err := newV4aTestSigner().Presign(req, time.Hour)
	if err != nil {
		t.Fatalf("生成预签名 URL 失败: %v", err)
	}

	// 对拍第 1 项：规范请求全文。预签名版的特别之处：
	//   第 3 行查询串里塞满了认证参数（算法/凭证/时刻/有效期/区域集合/
	//   签名标头名单），其中 %2F 是 /、%3B 是 ; 的 URL 转义；
	//   第 4~5 行规范标头仍保留 host 和 my-header1（它们也参与签名）；
	//   签名标头名单只有 host;my-header1（认证参数在查询串里，无需列入）。
	wantCanonical := `GET
/
X-Amz-Algorithm=AWS4-ECDSA-P256-SHA256&X-Amz-Credential=AKIDEXAMPLE%2F20150830%2Fservice%2Faws4_request&X-Amz-Date=20150830T123600Z&X-Amz-Expires=3600&X-Amz-Region-Set=us-east-1&X-Amz-SignedHeaders=host%3Bmy-header1
host:example.amazonaws.com
my-header1:value2,value2,value1

host;my-header1
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
	if result.CanonicalRequest != wantCanonical {
		t.Errorf("规范请求不一致\n得到:\n%s\n期望:\n%s", result.CanonicalRequest, wantCanonical)
	}

	// 对拍第 2 项：待签字符串（确定性，可对拍）。结构与标头签名版相同，
	// 只是第 4 行指纹对应的是"预签名版规范请求"。
	wantStringToSign := "AWS4-ECDSA-P256-SHA256\n" +
		"20150830T123600Z\n" +
		"20150830/service/aws4_request\n" +
		"a6e21a0099c98cbb4ec73928a08e8b116dfd634c471a8c03c4007b5258b664ea"
	if result.StringToSign != wantStringToSign {
		t.Errorf("待签字符串不一致\n得到:\n%s\n期望:\n%s", result.StringToSign, wantStringToSign)
	}

	// 对拍第 3 项：把生成的预签名 URL 拆开，逐个参数核对。
	// 【Go 语法】url.Parse 把网址解析成结构体；.Query() 再取出查询参数 map
	// （已自动解码：%2F 还原成 / 等）。
	parsed, err := url.Parse(result.PresignedURL)
	if err != nil {
		t.Fatalf("预签名 URL 非法: %v", err)
	}
	query := parsed.Query()

	// 一张"验收清单"：每个认证参数的期望值。注意 X-Amz-Credential 解码后
	// 就是含斜杠的原始形式，X-Amz-Region-Set 出现在查询参数里（SigV4a 特有）。
	// 【Go 语法】map[string]string 字面量：键 -> 期望值。
	checks := map[string]string{
		"X-Amz-Algorithm":     AlgorithmV4a,
		"X-Amz-Credential":    "AKIDEXAMPLE/20150830/service/aws4_request",
		"X-Amz-Date":          "20150830T123600Z",
		"X-Amz-Expires":       "3600",
		"X-Amz-Region-Set":    "us-east-1",
		"X-Amz-SignedHeaders": "host;my-header1",
	}
	// 【Go 语法】range 遍历 map：key 是参数名，want 是期望值；
	// query.Get(key) 取参数值（不存在时返回空串）。
	for key, want := range checks {
		if got := query.Get(key); got != want {
			t.Errorf("查询参数 %s = %q, 期望 %q", key, got, want)
		}
	}

	// 验章 1：网址上带的签名（每次运行不同）必须能被派生公钥验证通过。
	verifyV4aSignature(t, result.PublicKey, result.StringToSign, query.Get("X-Amz-Signature"))
	// 验章 2：官方测试套件的参考签名也必须通过——证明钥匙一致、待签字符串一致。
	verifyV4aSignature(t, result.PublicKey, result.StringToSign, v4aTestQuerySignature)
}

// TestSignV4aWithSessionToken 验证 SigV4a 下的临时凭证处理：
// 令牌要进请求标头、进签名名单，最终签名还必须能被派生公钥验证。
func TestSignV4aWithSessionToken(t *testing.T) {
	// 在标准考题配置上补一张"临时工牌"（会话令牌）。
	req := newV4aTestRequest(t)
	signer := newV4aTestSigner()
	// 【Go 语法】通过指针直接修改结构体字段（signer 是 *SignerV4a）。
	signer.Credentials.SessionToken = "SESSION-TOKEN"

	result, err := signer.Sign(req, nil)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	// 检查 1：令牌随请求发出。
	if req.Header.Get("X-Amz-Security-Token") != "SESSION-TOKEN" {
		t.Error("请求未携带 X-Amz-Security-Token")
	}
	// 检查 2：令牌进签名名单（小写的 x-amz-security-token 参与签名）。
	if !strings.Contains(result.SignedHeaders, "x-amz-security-token") {
		t.Errorf("X-Amz-Security-Token 应参与签名, SignedHeaders=%s", result.SignedHeaders)
	}
	// 检查 3：签名本身可用派生公钥验真——与 TestSignV4aHeader 的验章思路相同。
	verifyV4aSignature(t, result.PublicKey, result.StringToSign, result.Signature)
}
