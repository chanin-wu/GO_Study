// Package sigv4a 使用 AWS Signature Version 4a（ECDSA P-256）对 HTTP 请求签名。
//
// API 与行为参照 aws/smithy-go 的 aws-http-auth/sigv4a：
// https://github.com/aws/smithy-go/blob/main/aws-http-auth/sigv4a/sigv4a.go
//
// ───────────────────────────────── 文件导读 ─────────────────────────────────
// 本文件属于 sigv4official 子项目，是 SigV4a 的"门面层"（Facade）。SigV4a 是
// SigV4 的升级版，两大卖点：
//   1. 多区域：一枚签名可以覆盖一组区域（甚至全球 "*"），而 SigV4 的签名
//      只对单个区域有效；
//   2. 非对称签名：改用 ECDSA（椭圆曲线 P-256）数字签名代替 HMAC——
//      SigV4 像"带钥匙的指纹章"，签和验都必须拿同一把钥匙；SigV4a 则像
//      "个人印章"：私钥只有持有人有（盖章），公钥人人可拿（验章）。
//      而且这枚私钥不是随机生成的，是按规范从你的 SecretAccessKey"磨"出来
//      的（磨钥匙工艺在 credentials.go），AWS 端能磨出一模一样的公钥来验章。
//
// 分层位置：credentials（凭证）→ v4（公共配置）→ internal/v4（共享签名核心）
// → 本文件（门面 + ECDSA 最终签名器）与 credentials.go（私钥派生与缓存）。
//
// 主要内容导览：
//   1. algorithm 常量    —— 算法名 AWS4-ECDSA-P256-SHA256；
//   2. Signer / New      —— 门面结构体（自带私钥缓存 privCache）与构造函数；
//   3. SignRequestInput  —— 输入结构（比 SigV4 多一个必填的 RegionSet）；
//   4. SignRequest       —— 取派生私钥 → 写 X-Amz-Region-Set 头 → 组装核心；
//   5. scope             —— 凭证范围（没有 Region 一段）；
//   6. finalizer         —— ECDSA 最终签名器（私钥在 credentials.go 派生）。
//
// 一次签名的完整流程：
//   1. 调用方填好 SignRequestInput（必须显式设置 RegionSet）调用 SignRequest；
//   2. SignRequest 先从 privCache 取私钥：缓存命中直接用，未命中现场派生；
//   3. 把区域列表写进 X-Amz-Region-Set 请求头（SigV4a 特有，参与签名）；
//   4. 组装 internal/v4.Signer 并调用 Do()：核心流程生成待签字符串后转交
//      finalizer.SignString；
//   5. SignString 对待签字符串求 SHA-256，用私钥做 ECDSA 签名，转十六进制；
//   6. Do() 把签名写进 Authorization 头，完成。
// ─────────────────────────────────────────────────────────────────────────────
package sigv4a

// 【Go 语法】import 分两组：标准库在上、项目包在下。速览：
//   crypto/ecdsa、crypto/rand —— ECDSA 数字签名与密码学安全随机数源；
//   crypto（包名就叫 crypto） —— 哈希算法的"注册表"常量（如 crypto.SHA256）；
//   encoding/hex              —— 字节与十六进制字符串互转；
//   v4internal（别名）        —— 共享签名核心，避免与公共配置包 v4 重名。
import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"components/encryption/sigv4official/credentials"
	v4internal "components/encryption/sigv4official/internal/v4"
	v4 "components/encryption/sigv4official/v4"
)

// algorithm 是 SigV4a 的算法名称：写进待签字符串第一行，也是 Authorization
// 头的开头。名字含义：AWS4 = 第 4 代签名；ECDSA-P256 = 用椭圆曲线 P-256 做
// 数字签名；SHA256 = 摘要算法。
const algorithm = "AWS4-ECDSA-P256-SHA256"

// 【Go 语法】type X struct 定义结构体，把几个字段打包成一个新类型。
//
// Signer 是 SigV4a 的门面（Facade）：用户只需 New + SignRequest 两个动作。
// 与 SigV4 门面相比，它多了一样东西 privCache——因为每次签名都要用
// "从凭证磨出来的" ECDSA 私钥，磨一次要做多轮 HMAC 和大数运算、比较费时，
// 所以把磨好的钥匙挂在缓存这个"固定挂钩"上，下次直接取。
//
// Signer 使用 ECDSA P-256 对请求做 SigV4a 多区域签名。
type Signer struct {
	// options 保存公共配置（与 SigV4 共用 v4.SignerOptions 一套选项）。
	options v4.SignerOptions

	// 按 AccessKeyID 缓存派生出的 ECDSA 私钥。
	// 磨钥匙的"工艺"见 credentials.go 的 derivePrivateKey；缓存的并发安全
	// 见同文件的 ecdsaCache。
	privCache *ecdsaCache
}

// 【Go 语法】可变参数 opts ...v4.SignerOption + 函数式选项：与 sigv4 包的
// New 同一套路——不传选项就用默认值，传几个都行、顺序无关。
//
// New 创建一个带默认选项的 Signer。
func New(opts ...v4.SignerOption) *Signer {
	// 从空白配置单开始，逐个执行选项函数填字段。
	// 【Go 语法】&options 取地址，选项函数拿到指针才能修改配置。
	options := v4.SignerOptions{}
	for _, opt := range opts {
		opt(&options)
	}
	// 初始化门面：配置 + 一个全新的空私钥缓存。
	return &Signer{
		options:   options,
		privCache: &ecdsaCache{},
	}
}

// 【Go 语法】结构体字段名在前、类型在后；字段上方的 // 注释是字段文档。
//
// SignRequestInput 是 SigV4a 签名的输入。
type SignRequestInput struct {
	// Request 会被原地修改。
	// 待签名的 HTTP 请求，签名器会直接往它的头部写入 X-Amz-Region-Set、
	// Host、X-Amz-Date、Authorization 等。
	Request *http.Request

	// PayloadHash 是请求体的 SHA-256 原始字节。
	// 留空时会尝试从实现了 io.ReadSeeker 的 Request.Body 计算；
	// 无法计算时使用 UNSIGNED-PAYLOAD。
	// 补充：存的是 32 字节原始摘要（不是十六进制字符串），相当于请求体的
	// "指纹照"，签名时一起盖进章里，防止内容被偷换。
	PayloadHash []byte

	// Credentials 是 AWS 访问凭证。SigV4a 用它"磨"出 ECDSA 私钥（见
	// credentials.go），并不直接拿 SecretAccessKey 当签名密钥。
	Credentials credentials.Credentials

	// Service 由具体 AWS 服务决定。
	// 目标服务名（如 "s3"、"compute"）。注意 SigV4a 的凭证范围里没有
	// Region 一段——区域信息由下面的 RegionSet 单独承担。
	Service string

	// RegionSet 是签名有效的区域列表，例如 []string{"*"}。
	// 该字段必须由调用方显式设置。
	// 补充：这是这枚签名"有效期覆盖"的区域清单——填 {"*"} 表示全球通用
	// （SigV4a 的招牌能力），也可以列出具体区域。列表会被逗号连接写进
	// X-Amz-Region-Set 头并参与签名。
	RegionSet []string

	// Time 为零值时使用当前 UTC 时间。
	// 签名时间会进入凭证范围和待签字符串；测试时必须固定才能对拍官方向量。
	Time time.Time
}

// SignRequest 对请求签名，并写入 X-Amz-Region-Set、Host、X-Amz-Date、
// X-Amz-Security-Token（存在时）和 Authorization 头。
//
// 门面的主入口，比 SigV4 版多了两件事：先取/派生私钥，再写多区域头。
// 【Go 语法】(s *Signer) 是方法接收者，s 相当于其他语言的 this/self。
func (s *Signer) SignRequest(in *SignRequestInput, opts ...v4.SignerOption) error {
	// 第 1 步：合并配置（New 里的是底稿，本次调用传入的选项覆盖它）。
	options := s.options
	for _, opt := range opts {
		opt(&options)
	}

	// 第 2 步：拿到该凭证对应的 ECDSA 私钥——缓存命中直接复用，未命中
	// 则按 NIST SP 800-108 计数器 KDF 现场磨一把（见 credentials.go）。
	privateKey, err := s.privCache.Derive(in.Credentials)
	if err != nil {
		return err
	}

	// 第 3 步：把多区域清单写进 X-Amz-Region-Set 头（SigV4a 特有）。
	// 这个头本身也参与签名，篡改区域清单会导致签名校验失败。
	in.Request.Header.Set("X-Amz-Region-Set", strings.Join(in.RegionSet, ","))

	// 第 4 步：确定签名时间（零值则用当前 UTC 时间）。
	tm := v4internal.ResolveTime(in.Time)
	// 第 5 步：装配共享签名核心 internal/v4.Signer。与 SigV4 的差别只有
	// 三处：算法名不同、凭证范围不含 Region、最终签名器换成 ECDSA 版。
	signer := v4internal.Signer{
		Request:         in.Request,
		PayloadHash:     in.PayloadHash,
		Time:            tm,
		Credentials:     in.Credentials,
		Options:         options,
		Algorithm:       algorithm,
		CredentialScope: scope(tm, in.Service),
		// ECDSA 最终签名器：带着刚取到（或刚磨好）的私钥去盖章。
		Finalizer:       &finalizer{privateKey: privateKey},
	}
	// 第 6 步：执行签名，结果写入 Authorization 头。
	return signer.Do()
}

// scope 拼出 SigV4a 的凭证范围（Credential Scope）字符串，格式为
// "日期/服务/aws4_request"。对比 SigV4 少了 Region 一段——因为 SigV4a 的
// 区域信息放在 X-Amz-Region-Set 头里单独传递，一枚签名可以覆盖多个区域。
// 它会出现在待签字符串第三行和 Authorization 头里，参与最终签名。
func scope(tm time.Time, service string) string {
	// 三段用 "/" 连接；tm.Format 把时间格式化成八位日期 "20060102"。
	// 【Go 语法】Go 格式化时间的模板是参考时间 "2006-01-02 15:04:05" 的
	// 变形，不用 yyyy-MM-dd 这类占位符。
	return strings.Join([]string{
		tm.Format(v4internal.ShortTimeFormat),
		service,
		"aws4_request",
	}, "/")
}

// finalizer 是 SigV4a 的"最终签名器"，实现 Finalizer 接口：核心流程把待签
// 字符串交过来，它用 ECDSA 私钥完成最后一步"盖章"。
//
// 与 SigV4 的 HMAC 对比：HMAC 是对称的（签和验用同一把钥匙）；ECDSA 是
// 非对称的——签章用私钥（只有持有人有），验章用公钥（人人可拿）。
// 这里的私钥不是随机生成的，而是从凭证按规范"磨"出来的（credentials.go），
// 所以 AWS 端也能磨出一模一样的公钥来验章。
type finalizer struct {
	// privateKey 是从凭证派生出的 P-256 私钥（"磨"好的个人印章）。
	privateKey *ecdsa.PrivateKey
}

// SignString 实现 Finalizer 接口：对核心流程拼好的待签字符串做 ECDSA 签名。
// 流程：待签字符串 → SHA-256 摘要 → 私钥签章 → 十六进制字符串。
//
// ECDSA 小知识：每次签名都会用到一个随机数（nonce），就像盖章前往印泥里
// 撒一把不同的闪粉——同一份内容签两次，章面（签名值）并不相同；但两枚章
// 都能被同一把公钥验证通过。这与 HMAC 的"确定性"输出形成鲜明对比。
func (f *finalizer) SignString(stringToSign string) (string, error) {
	// 第 1 步：把待签字符串压成 32 字节的 SHA-256 摘要。ECDSA 不直接签
	// 长文本，只对"内容指纹"签章。
	digest := v4internal.Stosha(stringToSign)
	// 第 2 步：用私钥对摘要签章。三个参数分别是：
	//   rand.Reader   —— 密码学安全的随机数源，用来生成每次不同的 nonce；
	//   digest        —— 要签的摘要；
	//   crypto.SHA256 —— 告诉签名器摘要用的是什么哈希算法。
	// 【Go 语法】rand.Reader 是一个 io.Reader 接口值：Sign 内部会从它"读"
	// 随机字节——把随机数源抽象成"可读的字节流"是 Go 的惯用设计。
	signature, err := f.privateKey.Sign(rand.Reader, digest, crypto.SHA256)
	if err != nil {
		return "", err
	}
	// 第 3 步：签名的原始字节（ASN.1 DER 编码）转成十六进制字符串，
	// 供拼进 Authorization 头使用。
	return hex.EncodeToString(signature), nil
}
