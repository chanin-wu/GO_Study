// ───────────────────────────────── 文件导读 ─────────────────────────────────
// 本文件是 sigv4a 门面包的测试文件（内部测试包），验证两件大事：
//   1. "磨钥匙"对不对：用官方测试凭证派生出的 ECDSA 公钥坐标，必须与 AWS
//      官方测试套件（get-header-key-duplicate 用例）给出的坐标一字不差；
//   2. "盖章"灵不灵：签名结果的前半段（算法名、凭证范围、SignedHeaders 列表）
//      与官方答案逐字符一致；签名值本身因为每次盖章都撒不同的"闪粉"
//      （ECDSA 随机 nonce）而每次不同，所以不与固定值对拍，而是用派生出的
//      公钥 + 官方待签字符串现场验章（ecdsa.VerifyASN1）。
//
// 【Go 语法】内部测试包 vs 外部测试包：
//   · 本文件声明 package sigv4a（与被测代码同名、不带 _test 后缀），叫
//     "内部测试包"：它和被测代码住在同一个包里，可以直接访问私有（小写）
//     函数——比如本文件直接调用 derivePrivateKey 做白盒测试；
//   · sigv4 包的 sigv4_test.go 声明 package sigv4_test（带 _test 后缀），
//     叫"外部测试包"：只能像普通用户一样通过公开 API 测试（黑盒测试）；
//   · 两种包可以并存。官方建议默认用外部测试包（逼你从用户视角设计 API），
//     需要测内部实现细节时再补一个内部测试包，本仓库正是两种各用其长。
//
// 测试套路均为三步：1. 准备官方向量输入；2. 执行派生/签名；3. 对拍或验章。
// ─────────────────────────────────────────────────────────────────────────────
package sigv4a

// 【Go 语法】import：标准库在上、项目包在下。注意这里没有导入 sigv4a
// 自己——因为内部测试包本来就"住"在 sigv4a 包里，私有函数随取随用。
import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"components/encryption/sigv4official/credentials"
	"components/encryption/sigv4official/v4"
)

// allHeaders 是个"空结构体"：只为了实现 v4.SignedHeaderRules 接口的
// IsSigned 方法，不装任何数据。
// 【Go 语法】struct{} 不占内存，Go 常用它表达"只有行为、没有状态"的类型。
// （它与 sigv4_test.go 里的同名类型分属不同包，互不冲突。）
type allHeaders struct{}

// IsSigned 对任何请求头名一律返回 true，让签名器把所有头都签进去。
// 【Go 语法】参数只写类型不写名字，表示"这个参数我不使用"。
func (allHeaders) IsSigned(string) bool { return true }

// withAllHeaders 返回一个函数式选项：把 HeaderRules 换成"全签"规则。
// 【Go 语法】返回的是一个闭包（函数字面量），等签名器内部调用时才执行。
func withAllHeaders() v4.SignerOption {
	return func(o *v4.SignerOptions) {
		o.HeaderRules = allHeaders{}
	}
}

// testCredentials 返回 AWS 官方测试套件的公开测试凭证（官方文档献祭的
// 示例密钥，人人可见，专用于对拍；真实密钥绝不能写进代码）。
func testCredentials() credentials.Credentials {
	return credentials.Credentials{
		AccessKeyID:     "AKIDEXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
	}
}

// emptyPayloadHash 计算"空内容"的 SHA-256（一个固定值）。GET 请求没有
// 请求体，"空体的指纹"就是它。
// 【Go 语法】Sum256 返回定长数组 [32]byte；sum[:] 对数组取切片得到 []byte。
func emptyPayloadHash() []byte {
	sum := sha256.Sum256(nil)
	return sum[:]
}

// newOfficialVectorRequest 构造官方测试套件 get-header-key-duplicate 用例的
// 请求。它专门考验"重复标头"的处理：同一个头名 My-Header1 出现三次、
// 值各不相同——签名时重复头的排序与拼接必须和官方规则一致，否则对不上。
//
// 【Go 语法】t.Helper() 告诉测试框架"我是辅助函数，不是测试本体"：
// 它内部若触发失败报告，行号会指向调用方而不是这里，方便定位。
func newOfficialVectorRequest(t *testing.T) *http.Request {
	t.Helper()

	// 官方向量的目标 URL：GET 请求、根路径、无请求体。
	req, err := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	if err != nil {
		t.Fatalf("创建请求失败: %v", err)
	}
	// Header.Add 允许同名头出现多次（值会被收集成一个列表）。
	// 官方向量里的顺序：value2、value2、value1。
	req.Header.Add("My-Header1", "value2")
	req.Header.Add("My-Header1", "value2")
	req.Header.Add("My-Header1", "value1")
	return req
}

// TestDerivePrivateKeyOfficialVector 是"磨钥匙质检"：用官方测试凭证磨出
// 私钥，再比对私钥对应的公钥 X/Y 坐标是否与官方测试套件
// get-header-key-duplicate 给出的派生公钥一字不差。坐标对上了，
// 就证明 credentials.go 里的 KDF"磨钥匙工艺"实现正确。
//
// 官方测试套件 get-header-key-duplicate 的派生公钥。
func TestDerivePrivateKeyOfficialVector(t *testing.T) {
	// 直接调用包内私有函数 derivePrivateKey——这是内部测试包的特权
	// （白盒测试），外部测试包可做不到。
	privateKey, err := derivePrivateKey(testCredentials())
	if err != nil {
		t.Fatalf("派生私钥失败: %v", err)
	}

	// 把官方答案（256 位十六进制字符串）还原成大整数，作为期望的 X 坐标。
	// 【Go 语法】big.Int.SetString 按指定进制（16 = 十六进制）解析；
	// 第二个返回值 ok 表示是否成功——标准库爱用"值 + ok"双返回。
	wantX, ok := new(big.Int).SetString("b6618f6a65740a99e650b33b6b4b5bd0d43b176d721a3edfea7e7d2d56d936b1", 16)
	if !ok {
		t.Fatal("X 坐标非法")
	}
	// 同样还原官方答案的 Y 坐标。
	wantY, ok := new(big.Int).SetString("865ed22a7eadc9c5cb9d2cbaca1b3699139fedc5043dc6661864218330c8e518", 16)
	if !ok {
		t.Fatal("Y 坐标非法")
	}

	// 大数比较必须用 Cmp 方法（不能用 ==）。X、Y 都对上才算通过。
	if privateKey.X.Cmp(wantX) != 0 || privateKey.Y.Cmp(wantY) != 0 {
		// 【Go 语法】%x 动词把大数按十六进制打印，方便肉眼对照官方答案。
		t.Errorf("派生公钥不一致\n得到: X=%x Y=%x", privateKey.X, privateKey.Y)
	}
}

// TestSignRequestOfficialVector 是"盖章可用性"测试，分两步：
//   1. Authorization 头的前半段（算法名、Credential、SignedHeaders 列表）必须
//      与官方答案逐字符一致（这部分是确定性的，可以对拍）；
//   2. 签名值本身每次都不同（ECDSA 随机 nonce，像每次盖章撒不同闪粉），
//      所以不与固定值对拍，而是用派生私钥的公钥 + 官方 String to Sign 现场
//      验章（ecdsa.VerifyASN1）——能验过就证明签名确实出自正确私钥。
func TestSignRequestOfficialVector(t *testing.T) {
	// 构造官方用例请求（含重复标头 My-Header1）。
	req := newOfficialVectorRequest(t)
	// 用官方固定时间 + "全签"规则签名：my-header1 也会进入 SignedHeaders。
	signer := New(withAllHeaders())
	err := signer.SignRequest(&SignRequestInput{
		Request:     req,
		PayloadHash: emptyPayloadHash(),
		Credentials: testCredentials(),
		Service:     "service",
		RegionSet:   []string{"us-east-1"},
		Time:        time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	// 官方答案中"签名值之前"的确定性部分（不含具体签名值）。
	// 【Go 语法】const + 字符串拼接：Go 源码里字符串字面量不能直接换行。
	const prefix = "AWS4-ECDSA-P256-SHA256 " +
		"Credential=AKIDEXAMPLE/20150830/service/aws4_request, " +
		"SignedHeaders=host;my-header1;x-amz-date;x-amz-region-set, " +
		"Signature="
	authorization := req.Header.Get("Authorization")
	// 断言 1：实际 Authorization 必须以官方前缀开头（注意
	// SignedHeaders 里有 our my-header1——重复标头拼接正确的证据）。
	if !strings.HasPrefix(authorization, prefix) {
		t.Fatalf("Authorization 不一致\n得到:\n%s", authorization)
	}

	// 断言 2 的准备：摘出前缀后面的十六进制签名值，解码回原始字节。
	// 【Go 语法】TrimPrefix 去掉开头匹配的前缀；hex.DecodeString 十六进制解码。
	signature, err := hex.DecodeString(strings.TrimPrefix(authorization, prefix))
	if err != nil {
		t.Fatalf("签名不是合法十六进制: %v", err)
	}

	// 官方测试向量的 String to Sign。
	// （待签字符串四行：算法名、时间、凭证范围、规范请求的哈希，以 \n 连接。）
	const stringToSign = "AWS4-ECDSA-P256-SHA256\n" +
		"20150830T123600Z\n" +
		"20150830/service/aws4_request\n" +
		"30f1f7b639b7fd5982a0f700e6d23bf7bb24f2f1d9e1314005bf22130da61cdf"
	// 重新计算官方待签字符串的 SHA-256 摘要，作为验章输入。
	digest := sha256.Sum256([]byte(stringToSign))

	// 再次磨出私钥（内部测试包可直接调用私有函数 derivePrivateKey）。
	privateKey, err := derivePrivateKey(testCredentials())
	if err != nil {
		t.Fatalf("派生私钥失败: %v", err)
	}
	// 断言 2：用派生公钥验章。VerifyASN1(公钥, 摘要, 签名) 返回 bool——
	// 能通过 ⇒ 请求上的签名确实由这把私钥生成 ⇒ 盖章流程正确。
	if !ecdsa.VerifyASN1(&privateKey.PublicKey, digest[:], signature) {
		t.Error("签名无法通过派生公钥验证")
	}
}

// TestDefaultHeaderRules 验证 SigV4a 的默认签头规则：不配置 HeaderRules 时
// 只签 host 和 x-amz-* 开头的头。与 SigV4 版本的差别是多了一个
// x-amz-region-set——SigV4a 特有的多区域头本身也必须参与签名，因此默认
// SignedHeaders 是 host;x-amz-date;x-amz-region-set 三项。
func TestDefaultHeaderRules(t *testing.T) {
	// 官方同款请求（含重复标头 My-Header1）+ 默认规则签名。
	// my-header1 既不是 host 也不是 x-amz-* 开头，所以不该进 SignedHeaders。
	req := newOfficialVectorRequest(t)
	signer := New()
	err := signer.SignRequest(&SignRequestInput{
		Request:     req,
		PayloadHash: emptyPayloadHash(),
		Credentials: testCredentials(),
		Service:     "service",
		RegionSet:   []string{"us-east-1"},
		Time:        time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}

	// 期望的 SignedHeaders 片段。用 Contains 做子串比对即可：
	// Authorization 末尾的签名值每次都不同（ECDSA 随机 nonce），
	// 只有这段"确定性文本"能稳定对拍。
	const want = "SignedHeaders=host;x-amz-date;x-amz-region-set"
	if !strings.Contains(req.Header.Get("Authorization"), want) {
		t.Errorf("默认 HeaderRules 应只签 host 和 x-amz-* 头\nAuthorization: %s", req.Header.Get("Authorization"))
	}
}
