// Package sigv4 使用 AWS Signature Version 4 对 HTTP 请求签名。
//
// API 与行为参照 aws/smithy-go 的 aws-http-auth/sigv4：
// https://github.com/aws/smithy-go/blob/main/aws-http-auth/sigv4/sigv4.go
//
// ───────────────────────────────── 文件导读 ─────────────────────────────────
// 本文件属于 sigv4official 子项目（仿照 AWS 官方库 smithy-go 的分层写法，用于
// 学习 AWS Signature Version 4 请求签名）。sigv4 包是"门面层"（Facade）。
//
// 分层位置：credentials（凭证包）→ v4（公共配置选项）→ internal/v4（共享签名
// 核心）→ 本文件（SigV4 门面 + 最终签名器）。
//
// 门面模式（Facade）大白话：像餐厅的服务员——你只管说"来一份宫保鸡丁"
// （调用 New + SignRequest），后厨怎么洗菜、切配、掌勺（构建规范请求、计算
// 待签字符串）全都看不见，端上来的就是成品（签好名的 HTTP 请求）。
//
// 本文件做什么：把 internal/v4 的通用签名流水线，配上 SigV4 特有的"最终
// 签名器"——用 HMAC-SHA256 做"密钥四连派生"（kDate→kRegion→kService→
// kSigning，像俄罗斯套娃一层套一层）对待签字符串签名。
//
// 主要内容导览：
//   1. algorithm 常量    —— 算法名 "AWS4-HMAC-SHA256"；
//   2. Signer / New      —— 门面结构体与构造函数（函数式选项）；
//   3. SignRequestInput  —— 一次签名调用需要的全部输入；
//   4. SignRequest       —— 门面主入口：组装 internal/v4.Signer 并执行；
//   5. scope             —— 拼凭证范围字符串（日期/区域/服务/aws4_request）；
//   6. finalizer         —— 实现 Finalizer 接口：四连派生密钥后最终签名；
//   7. hmacSHA256        —— 算一次 HMAC-SHA256 的小工具。
//
// 一次签名的完整流程（谁调用谁）：
//   1. 调用方填好 SignRequestInput，调用 Signer.SignRequest；
//   2. SignRequest 合并配置、确定签名时间，把请求/凭证/时间/选项/算法名/
//      凭证范围/finalizer 全部装进 internal/v4.Signer，调用其 Do()；
//   3. internal/v4 里：校验输入 → 确定负载哈希 → 设置必需头 → 构建规范请求
//      → 拼出待签字符串（String to Sign）→ 交给 Finalizer.SignString；
//   4. 本文件的 finalizer.SignString 做四连 HMAC 派生出签名密钥，对待签
//      字符串再 HMAC 一次，转成十六进制返回；
//   5. Do() 把 "AWS4-HMAC-SHA256 Credential=..., SignedHeaders=...,
//      Signature=..." 写进请求的 Authorization 头，签名完成。
// ─────────────────────────────────────────────────────────────────────────────
package sigv4

// 【Go 语法】import：导入本文件要用的包。惯例分两组——标准库在上、本项目包
// 在下，两组之间空一行（纯排版习惯）。别名写法 v4internal "..." 给 internal/v4
// 包起了个短名，因为下一行的公共配置包也叫 v4，两个名字会撞车。
import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"components/encryption/sigv4official/credentials"
	v4internal "components/encryption/sigv4official/internal/v4"
	v4 "components/encryption/sigv4official/v4"
)

// algorithm 是签名算法名称：写进待签字符串第一行，也是 Authorization 头的
// 开头（如 "AWS4-HMAC-SHA256 Credential=..."）。
// 名字含义：AWS4 = 第 4 代签名规范；HMAC-SHA256 = 用 HMAC-SHA256 做最终签名。
const algorithm = "AWS4-HMAC-SHA256"

// 【Go 语法】type X struct { ... } 定义结构体：把几个字段打包成一个新类型，
// 类似其他语言的 class；但 Go 没有继承，字段复用靠"组合"。
//
// Signer 是 SigV4 的门面（Facade，门面模式）：把内部一大堆步骤（校验、算哈希、
// 拼规范请求、最终签名、写响应头）全部藏起来，只暴露 New + SignRequest 两个
// 简单动作——好比自动售货机：你只管投币按键，里面的传送带、弹簧、货道全都
// 看不见也不需要看见。
//
// Signer 使用 HMAC-SHA256 对请求做 SigV4 签名。
type Signer struct {
	// options 保存签名器的公共配置（哪些请求头参与签名、路径要不要二次编码、
	// 要不要写负载哈希头等）。类型来自公共配置包 v4，SigV4 和 SigV4a 共用。
	options v4.SignerOptions
}

// 【Go 语法】函数式选项（Functional Options）模式：New 不接收一长串参数，
// 而是接收若干个"改配置的小函数"。好处：一个都不传就用默认值、传几个都行、
// 顺序无关，以后加新配置项也不用改 New 的函数签名。
//
// 【Go 语法】opts ...v4.SignerOption 是"可变参数"（variadic）：调用时可以传
// 0 个或任意多个选项；函数体内 opts 是一个切片，用 for range 遍历。
//
// New 创建一个带默认选项的 Signer。
func New(opts ...v4.SignerOption) *Signer {
	// 从一张"空白配置单"开始（Go 的零值就是默认行为）。
	options := v4.SignerOptions{}
	// 逐个执行调用方传入的选项函数，让它们往配置单上填字段。
	// 【Go 语法】&options 表示"取 options 的地址"，选项函数拿到指针才能改它。
	for _, opt := range opts {
		opt(&options)
	}
	// 返回门面对象指针：&Signer{...} 创建结构体并取地址。
	return &Signer{options: options}
}

// 【Go 语法】结构体字段名在前、类型在后（与 C/Java 相反）；字段上方的 //
// 注释是字段文档，godoc 工具会把它们展示出来。
//
// SignRequestInput 是 SigV4 签名的输入。
type SignRequestInput struct {
	// Request 会被原地修改。
	// 待签名的 HTTP 请求。签名器会直接往它的头部写 Host、X-Amz-Date、
	// Authorization 等，所以签名完不需要额外的返回值，看这个请求即可。
	Request *http.Request

	// PayloadHash 是请求体的 SHA-256 原始字节。
	// 留空时会尝试从实现了 io.ReadSeeker 的 Request.Body 计算；
	// 无法计算时使用 UNSIGNED-PAYLOAD。
	// 补充：PayloadHash 是"请求体内容的指纹"（SHA-256 的 32 字节原始摘要，
	// 不是十六进制字符串）。相当于先把请求体拍张"指纹照"，签名时把指纹
	// 一起盖进章里，防止内容在中途被偷换。
	PayloadHash []byte

	// Credentials 是 AWS 访问凭证（相当于"账号 + 私章"）：AccessKeyID 是
	// 公开账号名；SecretAccessKey 是用来派生签名密钥的秘密材料。
	Credentials credentials.Credentials

	// Service 和 Region 由具体 AWS 服务决定。
	// Service 是目标服务名（如 "iam"、"s3"），Region 是机房区域（如
	// "us-east-1"）。两者都会拼进凭证范围字符串参与签名：换个区域或服务，
	// 签名就完全不同，防止把 A 服务的签名拿去冒充 B 服务的请求。
	Service, Region string

	// Time 为零值时使用当前 UTC 时间。
	// 签名时间会进入凭证范围和待签字符串。测试里必须固定成某个历史时间，
	// 否则每次运行签出的结果都不同，没法与官方测试向量对拍。
	Time time.Time
}

// SignRequest 对请求签名，并写入 Host、X-Amz-Date、X-Amz-Security-Token
// （存在时）和 Authorization 头。
//
// 这是门面的主入口。它自己不做任何密码学运算，只负责"备料 + 装配"：
// 把原料（请求、哈希、凭证、时间）和 SigV4 特有配方（算法名、凭证范围、
// 最终签名器）装进 internal/v4.Signer，然后按下启动按钮 Do()。
//
// 【Go 语法】func (s *Signer) SignRequest(...) 写在 func 与函数名之间的
// (s *Signer) 叫"接收者"：表示这个函数是 Signer 类型的"方法"，
// s 相当于其他语言里的 this/self。
func (s *Signer) SignRequest(in *SignRequestInput, opts ...v4.SignerOption) error {
	// 第 1 步：合并配置。以门面自带的配置为底稿，再用本次调用传入的选项覆盖。
	// 这样"长期配置"放 New、"一次性配置"放 SignRequest，两层互不干扰。
	options := s.options
	for _, opt := range opts {
		opt(&options)
	}

	// 第 2 步：确定签名时间。调用方没指定（零值）就用当前 UTC 时间。
	tm := v4internal.ResolveTime(in.Time)
	// 第 3 步：装配共享签名核心 internal/v4.Signer。前 5 个字段是原料，
	// 后 3 个字段是 SigV4 特有配方：
	//   Algorithm       —— 算法名（AWS4-HMAC-SHA256）；
	//   CredentialScope —— 凭证范围（日期/区域/服务/aws4_request）；
	//   Finalizer       —— 最终签名器接口（盖章的"插头"）。
	// 【Go 语法】Finalizer 是接口（interface）：只规定"必须会 SignString"，
	// 不关心具体怎么实现。这里传入 &finalizer{...}（取地址得到指针）；
	// 指针的方法集包含值接收者与指针接收者的全部方法，因此 *finalizer
	// 满足 Finalizer 接口——这就是"方法集与接口满足"的体现。
	signer := v4internal.Signer{
		Request:         in.Request,
		PayloadHash:     in.PayloadHash,
		Time:            tm,
		Credentials:     in.Credentials,
		Options:         options,
		Algorithm:       algorithm,
		CredentialScope: scope(tm, in.Region, in.Service),
		Finalizer: &finalizer{
			// 四连派生需要的"套娃原料"：秘密密钥、区域、服务、签名时间。
			secret:  in.Credentials.SecretAccessKey,
			region:  in.Region,
			service: in.Service,
			time:    tm,
		},
	}
	// 第 4 步：执行签名。成功后签名已写进请求的 Authorization 头。
	return signer.Do()
}

// scope 拼出凭证范围（Credential Scope）字符串，格式为
// "日期/区域/服务/aws4_request"，例如 "20150830/us-east-1/iam/aws4_request"。
// 它出现在待签字符串第三行和 Authorization 头里，作用是给签名"限定适用范围"：
// 这枚签名只在当天、该区域、该服务上有效；服务器会用同样的规则重算并比对。
func scope(tm time.Time, region, service string) string {
	// 把四段用 "/" 连接起来；tm.Format(...) 把时间格式化成 "20060102"
	// 这样的八位日期。
	// 【Go 语法】Go 格式化时间不用 yyyy-MM-dd 这类占位符，而是拿一个固定的
	// 参考时间（2006-01-02 15:04:05）的"变形"当模板：写 20060102 就表示
	// 输出 年月日 八位数字。
	return strings.Join([]string{
		tm.Format(v4internal.ShortTimeFormat),
		region,
		service,
		"aws4_request",
	}, "/")
}

// finalizer 是 SigV4 的"最终签名器"：internal/v4 核心流程拼好待签字符串后，
// 最后一步"盖章"交给它完成。它实现 Finalizer 接口，相当于插在签名流水线
// 末端的算法插头——核心流程不关心怎么签，只管调用接口；换一种算法
// （比如 SigV4a 的 ECDSA）只需要换一个插头。
//
// 密钥四连派生（俄罗斯套娃式）：先用"日期"裹一层，再用"区域"裹一层，再用
// "服务"裹一层，最后用固定后缀裹一层，每层都是一次 HMAC。这样派生出的密钥
// 只在"那一天 + 那个区域 + 那个服务"范围内有效——泄露一枚章，
// 也影响不到其他日期/区域/服务的请求。
type finalizer struct {
	// secret 是 SecretAccessKey（秘密访问密钥），四连派生的种子材料。
	secret          string
	// region、service、time 是第 2、3、4 层套娃要用的原料。
	region, service string
	time            time.Time
}

// SignString 实现 Finalizer 接口：对核心流程传来的待签字符串做最终签名。
//
// 四连派生（俄罗斯套娃）展开看：
//   kDate    = HMAC(钥匙="AWS4"+秘密密钥, 数据=八位日期)   —— 第一层
//   kRegion  = HMAC(kDate,   区域)                          —— 第二层
//   kService = HMAC(kRegion, 服务)                          —— 第三层
//   kSigning = HMAC(kService, "aws4_request")               —— 第四层
// 最后用 kSigning 对待签字符串再 HMAC 一次，得到 32 字节签名，转十六进制。
//
// 【Go 语法】方法的接收者写 (f *finalizer)，函数体里用 f.字段名 访问字段；
// stringToSign 是参数名（待签字符串，即 String to Sign）。
func (f *finalizer) SignString(stringToSign string) (string, error) {
	// 第一层：把固定前缀 "AWS4" 和秘密密钥拼成种子钥匙，用八位日期 HMAC
	// 一次，得到"日期层"密钥 kDate。
	// 【Go 语法】[]byte("...") 把字符串转成字节切片，因为 HMAC 吃的是字节。
	key := hmacSHA256([]byte("AWS4"+f.secret), []byte(f.time.Format(v4internal.ShortTimeFormat)))
	// 第二层：拿上一层密钥当钥匙，用区域名再 HMAC 一次，得到 kRegion。
	key = hmacSHA256(key, []byte(f.region))
	// 第三层：拿上一层密钥当钥匙，用服务名再 HMAC 一次，得到 kService。
	key = hmacSHA256(key, []byte(f.service))
	// 第四层：拿上一层密钥当钥匙，用固定字符串 "aws4_request" 再 HMAC 一次，
	// 得到最终签名密钥 kSigning。
	key = hmacSHA256(key, []byte("aws4_request"))
	// 用 kSigning 对待签字符串签名，再把 32 字节签名转成 64 个十六进制字符。
	// 【Go 语法】hex.EncodeToString 把字节切片编码成小写十六进制字符串。
	// 这套运算是确定性的（同输入必得同输出），不会失败，所以错误直接给 nil。
	return hex.EncodeToString(hmacSHA256(key, []byte(stringToSign))), nil
}

// hmacSHA256 计算一次 HMAC-SHA256，返回 32 字节摘要。
//
// HMAC（Hash-based Message Authentication Code）大白话：一枚"带钥匙的
// 指纹章"。普通 SHA-256 人人都能对同一段内容算出同样的指纹；HMAC 则要
// 持有同一把钥匙才能盖出一模一样的章——服务器重算一遍就能确认
// "请求确实出自持密钥的人，且内容没被篡改"。
//
// 参数 key 是钥匙，data 是被盖章的内容，返回 32 字节的"章面"。
func hmacSHA256(key, data []byte) []byte {
	// 创建 HMAC 计算器：钥匙是 key，底层哈希用 SHA-256。
	// 【Go 语法】sha256.New 是"构造函数"值（返回新哈希对象的函数），
	// 能作为参数传递，体现了 Go"函数是一等公民"的思想。
	h := hmac.New(sha256.New, key)
	// 把数据喂进计算器。
	h.Write(data)
	// Sum(nil) 输出 32 字节摘要；传 nil 表示"追加到新的空切片上"。
	return h.Sum(nil)
}
