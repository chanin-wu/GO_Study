// Package v4 实现 SigV4 与 SigV4a 共享的规范请求与签名流程。
//
// 该实现参照 aws/smithy-go 的 aws-http-auth/internal/v4 行为编写：
// https://github.com/aws/smithy-go/tree/main/aws-http-auth/internal/v4
//
// 文件导读：本文件属于 sigv4official 子项目的 internal/v4 包，是整个子项目的
// "共享签名核心"——SigV4 与 SigV4a 约九成步骤相同，只在"最后一步怎么盖公章"
// 和"凭证范围怎么写"上有差别，所以把公共部分抽到这里，差异由门面注入。
//
// 【Go 语法·internal 包的可见性规则】internal 是 Go 的特殊目录名：里面的包
// 只能被"internal 所在父目录之下的代码"导入。本子项目里 sigv4、sigv4a 可以
// 导入 components/encryption/sigv4official/internal/v4；但仓库之外的代码导入
// 它会直接编译报错。正好用来放"内部实现细节"，防止外人误用未公开的 API。
//
// 大白话理解签名全过程——像给请求办一份"公证"：
//	1. 准备材料：请求、时间、凭证（Credentials），缺的补默认值。
//	2. 写必需标头：Host、X-Amz-Date 等，先把它们贴到请求上。
//	3. 誊抄"标准格式的抄写稿"（规范请求 CanonicalRequest）：HTTP 方法、
//	   路径、查询串、标头、负载哈希，每项都有严格的格式与排序规则。
//	4. 把抄写稿浓缩成"待签摘要"（String to Sign）：算法名+时间+凭证范围+
//	   抄写稿的 SHA-256 指纹。
//	5. 盖章（Finalizer 回调）：用只有你和 AWS 知道的密钥对摘要做最终运算。
//	6. 把章的内容写进 Authorization 标头。AWS 服务器收到请求后按同样步骤
//	   重算，结果一致才放行。
//
// 分层示意（文字版）：
//	sigv4（门面，注入 HMAC 盖章器 + SigV4 凭证范围）
//	sigv4a（门面，注入 ECDSA 盖章器 + SigV4a 凭证范围）
//	   └──── 两者都调用本文件的 Signer.Do() 公共流程
//	            ├── credentials 包：凭证结构
//	            └── v4 包（本包里叫 publicv4）：公共配置选项
//
// 文件内容导览（按出现顺序）：
//	1. 常量：TimeFormat / ShortTimeFormat 两种时间格式模板。
//	2. Signer 结构体：一次签名的全部材料（公共字段 + 变体注入的差异字段）。
//	3. Finalizer 接口：把"最后盖章动作"抽象出来，SigV4 用 HMAC、SigV4a 用 ECDSA 各自实现。
//	4. Do：主流程总指挥；init / resolvePayloadHash / setRequiredHeaders：准备阶段。
//	5. buildCanonicalRequest / buildCanonicalHeaders / buildStringToSign /
//	   buildAuthorizationHeader：抄写稿 → 待签摘要 → 最终 Authorization。
//	6. ResolveTime / defaultHeaderRules / noEscape+init / uriEncode /
//	   rtosha / Stosha / payloadHashString：辅助工具箱。
package v4

import (
	// 标准库（从上到下）：
	// crypto/sha256：SHA-256 哈希算法——把任意内容压成 32 字节"指纹"。
	// encoding/hex：字节与十六进制字符串互转（签名值就是十六进制）。
	// fmt：格式化错误信息、拼 Authorization 字符串。
	// io：流式读写的抽象（io.ReadSeeker、io.Copy）。
	// net/http：HTTP 请求与标头的标准库类型。
	// sort：给标头名、查询参数值排序。
	// strings：字符串拼接、转小写、前后缀判断。
	// time：时间类型与格式化。
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	// 本项目内的依赖：
	// credentials：凭证结构体 Credentials。
	// publicv4：导入别名——本包已经叫 v4，为避免混淆，把公共选项包
	//（components/encryption/sigv4official/v4）在代码里改称 publicv4。
	// 【Go 语法】import 别名写在包路径前面：别名 "路径"。
	"components/encryption/sigv4official/credentials"
	publicv4 "components/encryption/sigv4official/v4"
)

// 常量组：SigV4 家族用到的两种时间格式模板。
// 【Go 语法】Go 格式化时间不用 "yyyyMMdd" 这类占位符，而是用一个"参考时间"
//（2006-01-02 15:04:05，即月1日2下午3点4分5秒06年）当模板：模板里怎么写，
// 输出就怎么排。const(...) 把相关常量编组声明。
const (
	// TimeFormat 是 X-Amz-Date 使用的时间格式。
	// 模板 20060102T150405Z 输出形如 20150830T123600Z：年月日+T+时分秒+Z（UTC 零时区标记）。
	TimeFormat = "20060102T150405Z"
	// ShortTimeFormat 是凭证范围中使用的日期格式。
	// 模板 20060102 输出形如 20150830，只取日期，出现在 Credential=.../20150830/... 里。
	ShortTimeFormat = "20060102"
)

// Signer 是 SigV4/SigV4a 的共享签名器。
// （已有注释保留，下面补充讲解。）
// 大白话：它像一张"公证申请表"。前 5 个字段是公共材料（谁来办都一样），
// 后 3 个字段是"具体公证处"（SigV4 或 SigV4a）填入的差异部分——
// 这就是依赖注入：核心流程只管公共步骤，差异由外层门面填进来。
type Signer struct {
	// 要签名的 HTTP 请求；签名产生的标头最终写进它的 Header。
	Request     *http.Request
	// 负载哈希：请求体内容的 SHA-256（"把信纸内容也算进防伪码"），
	// 也可能是 UNSIGNED-PAYLOAD 标记（表示内容不参与计算）。
	PayloadHash []byte
	// 签名时间：写进 X-Amz-Date，也参与摘要计算；用它可防"截获旧请求重放"。
	Time        time.Time
	// 发起请求的 AWS 访问凭证（密钥对 + 可选会话令牌）。
	Credentials credentials.Credentials
	// 公共配置选项（标头规则、S3 开关等，定义在公共选项包）。
	Options     publicv4.SignerOptions

	// 由具体变体提供。
	// 下面三个字段体现"共享核心 + 变体注入"的设计：
	// 算法名：SigV4 是 "AWS4-HMAC-SHA256"，SigV4a 是 "AWS4-ECDSA-P256-SHA256"。
	Algorithm       string
	// 凭证范围：形如 20150830/us-east-1/iam/aws4_request，
	// 把密钥的效力限定在"某天/某区域/某服务"，缩小泄露影响面。
	CredentialScope string
	// 最终盖章器（回调接口）：对 String to Sign 做最后一步运算；
	// SigV4 注入 HMAC 实现，SigV4a 注入 ECDSA 实现。
	Finalizer       Finalizer
}

// Finalizer 使用算法相关的密钥对 String to Sign 做最终签名。
// （已有注释保留，下面补充讲解。）
// 大白话：这是"最后盖章动作"的插槽。前面所有步骤（抄写稿、摘要）两种算法
// 完全一样，只有最后一步不同——SigV4 用 HMAC（对称密钥哈希），SigV4a 用
// ECDSA（椭圆曲线非对称签名）。
// 【Go 语法·接口回调/依赖注入】核心代码只调用 s.Finalizer.SignString(...)，
// 不关心背后是谁在干活；门面包把自己的实现塞进来（注入），公共流程因此保持稳定。
// 这也把"可变的一步"和"不变的多步"干净地分开了。
type Finalizer interface {
	// SignString：输入待签摘要字符串，返回最终签名（十六进制字符串）；
	// 出错时返回 error。
	SignString(string) (string, error)
}

// Do 执行签名，并把结果写入请求的 Authorization 头。
// （已有注释保留，下面补充讲解。）
// 这是共享核心的"总指挥"，也是整个签名流程的主干，按顺序走五步：
//	1. init：开工检查并补默认值（请求/标头容器/标头规则/负载哈希）。
//	2. setRequiredHeaders：先写入 AWS 必需标头（它们也要参与签名）。
//	3. buildCanonicalRequest：生成规范请求"抄写稿"和标头清单。
//	4. buildStringToSign：把抄写稿浓缩成"待签摘要"。
//	5. 回调 Finalizer 盖章，最后拼好 Authorization 写回请求。
func (s *Signer) Do() error {
	// 【Go 语法】(s *Signer) 表示这是定义在 Signer 上的"方法"，s 是"接收者"，
	// 相当于其他语言里的 this/self；带 * 是指针接收者，方法内可修改原对象。
	// 第 1 步：校验与补默认值；出错就直接返回、不再往下走。
	if err := s.init(); err != nil {
		return err
	}

	// 第 2 步：先把必需标头写上，这样它们才会被抄进后面的规范标头。
	s.setRequiredHeaders()

	// 第 3 步：生成规范请求（抄写稿）和 SignedHeaders 清单（参与了哪些标头）。
	canonicalRequest, signedHeaders := s.buildCanonicalRequest()
	// 第 4 步：基于抄写稿生成"待签摘要"（String to Sign）。
	stringToSign := s.buildStringToSign(canonicalRequest)
	// 第 5 步：回调"盖章"——用 HMAC 还是 ECDSA，取决于门面注入的 Finalizer。
	signature, err := s.Finalizer.SignString(stringToSign)
	if err != nil {
		return err
	}

	// 把签名拼成标准格式写入 Authorization 标头，签名完成。
	s.Request.Header.Set("Authorization", s.buildAuthorizationHeader(signature, signedHeaders))
	return nil
}

// init 在正式签名前做"开工前检查"：材料齐不齐、缺的要不要补默认值。
// 注意：这是 Signer 的普通方法，名字叫 init 只表意"初始化"，
// 与 Go 语言在包加载时自动执行的"包级 init 函数"（见文件末尾）不是一回事。
func (s *Signer) init() error {
	// 请求对象和 URL 必须存在，否则后面取路径、查询串会直接崩溃。
	// 【Go 语法】fmt.Errorf 创建一个携带说明文字的 error 值，向上返回给调用方。
	if s.Request == nil || s.Request.URL == nil {
		return fmt.Errorf("sigv4: 请求或 URL 不能为空")
	}
	// 标头容器必须存在：Header 是"标头名 -> 多个值"的映射，用 make 创建。
	// 正常构造出来的请求都有它，这里做防御式兜底。
	if s.Request.Header == nil {
		s.Request.Header = make(http.Header)
	}
	// 调用方没自定义标头规则时，退回默认规则：只签 host 和 x-amz-*（见文件末尾）。
	if s.Options.HeaderRules == nil {
		s.Options.HeaderRules = defaultHeaderRules{}
	}
	// 最后确定负载哈希：三级回退，见下一个函数。
	return s.resolvePayloadHash()
}

// resolvePayloadHash 依次尝试：调用方显式哈希、请求体隐式哈希、UNSIGNED-PAYLOAD。
// （已有注释保留，下面补充讲解。）
// "三级回退"像检查信纸防伪码的三种办法：
//	1) 调用方已经算好了 → 直接用；
//	2) 没算，但请求体可以"读完倒回开头"（支持 Seek）→ 现场读一遍算哈希；
//	3) 都不行 → 写固定暗号 UNSIGNED-PAYLOAD（内容不参与防伪计算）。
func (s *Signer) resolvePayloadHash() error {
	// 第 1 级：调用方显式给了负载哈希（切片长度 > 0），直接采纳。
	if len(s.PayloadHash) > 0 {
		return nil
	}

	// 第 2 级的准入检查：把请求体断言成 io.ReadSeeker 接口。
	// 【Go 语法·类型断言】x.(T) 询问"x 里装的实际值是否满足接口 T"：
	// ok 为 true 表示满足、body 可用；false 表示这个请求体不支持
	// Seek（无法倒回重读）。为什么必须能倒带？读完 body 算完哈希后，
	// 必须把读指针拨回开头，否则将来真正发送请求的人就读不到内容了。
	body, ok := s.Request.Body.(io.ReadSeeker)
	// 断言失败（不能倒带），或调用方显式关闭了隐式哈希 → 走第 3 级。
	if !ok || s.Options.DisableImplicitPayloadHashing {
		// 第 3 级：负载哈希 = 固定标记 UNSIGNED-PAYLOAD。
		s.PayloadHash = publicv4.UnsignedPayload()
		return nil
	}

	// 第 2 级：读一遍 body 算出 SHA-256，并把读指针复位到开头（工具见 rtosha）。
	hash, err := rtosha(body)
	if err != nil {
		return err
	}
	s.PayloadHash = hash
	return nil
}

// setRequiredHeaders 把 AWS 签名必需的标头写进请求。
// 为什么要在这一步写：下一步生成规范请求时要"抄"标头，必需标头只有先写进
// req.Header，才会被抄进抄写稿、参与签名——先贴面单，才能把面单也算进公证。
func (s *Signer) setRequiredHeaders() {
	// 给 Header 起个短别名，下面少打点字。
	headers := s.Request.Header

	// Host：目标主机名（AWS 要求它必须参与签名，防止签章被挪用到别的地址）。
	headers.Set("Host", s.Request.Host)
	// X-Amz-Date：签名时间戳，按 TimeFormat 格式化成 20150830T123600Z 这样的形式。
	headers.Set("X-Amz-Date", s.Time.Format(TimeFormat))
	// 使用 STS 临时凭证时，会话令牌必须随请求携带（服务器要凭它核对你这把"房卡"）。
	if s.Credentials.SessionToken != "" {
		headers.Set("X-Amz-Security-Token", s.Credentials.SessionToken)
	}
	// 调用方要求（S3 场景）且负载哈希已确定时，把哈希显式写成可见标头。
	if len(s.PayloadHash) > 0 && s.Options.AddPayloadHashHeader {
		headers.Set("X-Amz-Content-Sha256", payloadHashString(s.PayloadHash))
	}
}

// buildCanonicalRequest 生成"规范请求"（CanonicalRequest）——
// 把 HTTP 请求按 SigV4 规定的标准格式誊抄一遍的"抄写稿"。
// 为什么必须抄：同一个请求，不同程序写的标头顺序、空格、编码可能各不相同，
// 双方必须按完全相同的格式誊抄、逐字节一致，哈希才能对得上。
// 抄写稿固定六行：HTTP 方法 / 规范路径 / 规范查询串 / 规范标头 / 标头清单 / 负载哈希。
// 返回值：canonical 是抄写稿全文，signedHeaders 是参与签名的标头名清单。
func (s *Signer) buildCanonicalRequest() (canonical, signedHeaders string) {
	// 【Go 语法】返回值列表里直接起了名字 (canonical, signedHeaders string)，
	// 这叫"命名返回值"，函数体内可直接给它们赋值、最后 return。
	//
	// 第 1 行素材：规范路径。EscapedPath 返回 URL 中已经编码过一次的路径。
	canonicalPath := s.Request.URL.EscapedPath()
	// 空路径按规范写作 "/"。
	if canonicalPath == "" {
		canonicalPath = "/"
	}
	// 双重路径编码（S3 的历史包袱）：普通 AWS 服务要求把已编码的路径
	// 再按同样规则编码一遍（% 会变成 %25）；S3 坚决不能再编。
	// DisableDoublePathEscape 为 true（S3）→ 跳过；否则用 uriEncode 二次编码。
	if !s.Options.DisableDoublePathEscape {
		canonicalPath = uriEncode(canonicalPath)
	}

	// 第 2 行素材：规范查询串。Query() 把查询串解析成"参数名 -> 值列表"的映射。
	query := s.Request.URL.Query()
	// 规范要求每个参数的多个值也必须有序，先逐个排序。
	// 【Go 语法】for key := range query 只遍历映射的键、不要值。
	for key := range query {
		sort.Strings(query[key])
	}
	// Encode() 把映射按"参数名字典序 + URL 编码"重新拼成字符串；
	// 但它用 + 表示空格，而 SigV4 规范要求空格写成 %20，
	// 所以统一把 + 替换回 %20（细节决定成败的典型）。
	canonicalQuery := strings.ReplaceAll(query.Encode(), "+", "%20")

	// 第 3、4 行素材：规范标头全文和标头清单（见下一个函数）。
	canonicalHeaders, signedHeaders := s.buildCanonicalHeaders()

	// 第 5、6 行素材：标头清单与负载哈希。最后把六行素材用换行符 \n 串成全文。
	canonical = strings.Join([]string{
		s.Request.Method,
		canonicalPath,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHashString(s.PayloadHash),
	}, "\n")
	return canonical, signedHeaders
}

// buildCanonicalHeaders 生成规范标头（抄写稿第 3 行）和标头清单（第 4 行）。
// 规则：标头名统一小写并按字典序排序；每个标头写成 "名字:值1,值2,..."，
// 值要去掉首尾空格；同名多值用逗号相连；每个标头最后都带一个换行符。
func (s *Signer) buildCanonicalHeaders() (canonical, signed string) {
	// names 收集"参与签名的标头名"，values 记录这些名字对应的原始值列表。
	var names []string
	// 【Go 语法】make 创建映射；string -> []string 即"一个标头名对应多个值"。
	values := make(map[string][]string)

	// 遍历请求的全部标头。注意：Go 的 map 遍历顺序是随机的，所以后面必须排序。
	// 【Go 语法】for name, vs := range m 同时取出键和值。
	for name, vs := range s.Request.Header {
		// HTTP 标头名大小写不敏感，统一转小写后再判断、排序、比对。
		lowercase := strings.ToLower(name)
		// 问一问"标头规则"（策略对象）：这个标头参与签名吗？不参与就跳过。
		if !s.Options.HeaderRules.IsSigned(lowercase) {
			continue
		}
		// 记下标头名和它的值列表，供后面排序、拼接。
		names = append(names, lowercase)
		values[lowercase] = vs
	}
	// 把标头名按字典序排序——规范硬性要求，双方必须排得完全一致。
	sort.Strings(names)

	// strings.Builder 是高效拼字符串的工具：攒着最后一次性输出，避免反复复制。
	var b strings.Builder
	// 逐个标头写进规范标头串。
	for _, name := range names {
		// 写 "标头名:"。
		b.WriteString(name)
		b.WriteByte(':')
		// 同名标头可能有多个值：依次写入，值之间用逗号连接。
		for i, value := range values[name] {
			// TrimSpace 去掉值首尾的空格（规范要求，保证双方抄的一致）。
			b.WriteString(strings.TrimSpace(value))
			// 不是最后一个值时补一个逗号。【Go 语法】i < len(...)-1 即"还有下一个"。
			if i < len(values[name])-1 {
				b.WriteByte(',')
			}
		}
		// 每个标头写完都换行——按规范，最后一个标头后面也要有 \n。
		b.WriteByte('\n')
	}
	// 返回：规范标头全文 + 用分号连接的标头名清单（如 content-type;host;x-amz-date）。
	return b.String(), strings.Join(names, ";")
}

// buildStringToSign 生成"待签摘要"（String to Sign）——把长长的抄写稿
// 浓缩成四行短文，这才是最终要盖章的东西。四行依次是：
//	算法名 / 完整时间戳 / 凭证范围 / 抄写稿全文的 SHA-256（十六进制）。
// 中间经过"抄写稿指纹"这一步，既缩短了签名长度，也把整套格式规则锁进摘要。
func (s *Signer) buildStringToSign(canonicalRequest string) string {
	// 四行素材按规范顺序排列，用换行符 \n 连接：
	return strings.Join([]string{
		// 第 1 行：算法名，如 AWS4-HMAC-SHA256。
		s.Algorithm,
		// 第 2 行：完整时间戳，如 20150830T123600Z。
		s.Time.Format(TimeFormat),
		// 第 3 行：凭证范围，如 20150830/us-east-1/iam/aws4_request。
		s.CredentialScope,
		// 第 4 行：对抄写稿整体再算一次 SHA-256。Stosha 返回 32 字节，
		// hex.EncodeToString 把它转成 64 个十六进制字符（0-9、a-f）。
		hex.EncodeToString(Stosha(canonicalRequest)),
	}, "\n")
}

// buildAuthorizationHeader 拼出最终写进请求的 Authorization 标头值。
// 固定四段：算法名 Credential=密钥ID/凭证范围, SignedHeaders=标头清单, Signature=签名值。
// 这是 AWS 服务器解析签名的标准格式（逗号+空格分隔），一个字符都不能错。
func (s *Signer) buildAuthorizationHeader(signature, signedHeaders string) string {
	// 【Go 语法】fmt.Sprintf 按模板格式化并返回字符串，%s 是字符串占位符，
	// 后面的参数依次填入各个 %s。
	return fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.Algorithm, s.Credentials.AccessKeyID, s.CredentialScope, signedHeaders, signature)
}

// ResolveTime 在调用方未指定时间时使用当前 UTC 时间。
// （已有注释保留，下面补充：）供门面包调用的工具函数。调用方没指定时间
//（IsZero 判断是否为零值）就用"现在"；否则统一转成 UTC——AWS 要求时间戳
// 一律用 UTC，避免时区不同导致双方算出的时间对不上。
func ResolveTime(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t.UTC()
}

// defaultHeaderRules 只签 host 和 x-amz-* 标头。
// （已有注释保留，下面补充讲解。）
// 这是 SignedHeaderRules 的默认实现（又是"空结构体 + 方法"的惯用写法）。
// 为什么默认这么"抠门"？签的标头越多，抄写稿越长，出错概率越高、体积越大；
// host 和 x-amz-*（如 X-Amz-Date、X-Amz-Security-Token）是保证请求唯一性
// 与安全性的最小集合，其余业务标头不必盖防伪章——"只给关键标签盖章，省空间"。
type defaultHeaderRules struct{}

// IsSigned：标头名是 host，或以 x-amz- 开头时返回 true。
// 【Go 语法】strings.HasPrefix 判断字符串前缀。
func (defaultHeaderRules) IsSigned(name string) bool {
	return name == "host" || strings.HasPrefix(name, "x-amz-")
}

// noEscape 是一张 256 格的"查找表"：下标是字节值（0~255），
// 值为 true 表示该字符按 SigV4 规则不需要百分号编码。
// 【Go 语法】var noEscape [256]bool 声明定长数组；数组下标访问是 O(1)，
// 比每次现场判断条件快得多——典型的"空间换时间"手法。
var noEscape [256]bool

// init 是"包级初始化函数"：程序启动、main 执行之前 Go 会自动运行它，
// 专门用来准备 noEscape 这种需要预先计算的数据。
// 【Go 语法】init 不需要任何人显式调用；它与上面 Signer 的 init 方法完全无关。
func init() {
	// 逐格填表：for i := range 数组 即遍历所有下标 0~255。
	for i := range noEscape {
		// 不需要编码的字符分几类：
		//	大写字母 / 小写字母 / 数字（'A' 等字符字面量实际比较的是字节值），
		//	RFC 3986 的非保留字符 - . _ ~，
		//	外加路径分隔符 /（SigV4 编码时保留它继续当分隔符）。
		noEscape[i] = (i >= 'A' && i <= 'Z') ||
			(i >= 'a' && i <= 'z') ||
			(i >= '0' && i <= '9') ||
			i == '-' || i == '.' || i == '_' || i == '~' || i == '/'
	}
}

// uriEncode 按 SigV4 规则编码，保留非保留字符和路径分隔符 "/"。
// （已有注释保留，下面补充讲解。）
// 大白话：把字符翻译成"URL 安全写法"——安全字符照抄，特殊字符写成 %XX
//（XX 是它的十六进制编码），就像把汉字翻译成电报码。
// 这正是 buildCanonicalRequest 里"双重路径编码"用的那把编码刷子。
func uriEncode(path string) string {
	// strings.Builder 高效拼接输出串。
	var b strings.Builder
	// Grow 预分配内存：最坏情况每个字节膨胀成 3 个字符（%XX），少做扩容。
	b.Grow(len(path))
	// 十六进制数字表：0~15 的下标正好对应 '0'~'9'、'A'~'F'。
	const upperHex = "0123456789ABCDEF"

	// 逐字节处理。path[i] 取的是第 i 个"字节"而非"字符"——URL 编码以字节为单位。
	for i := 0; i < len(path); i++ {
		c := path[i]
		// 查表：不需要编码的字符（字母、数字、-._~ 和 /）原样写入。
		// 【Go 语法】c 是 byte（uint8 类型），可以直接当数组下标使用。
		if noEscape[c] {
			b.WriteByte(c)
			continue
		}
		// 需要编码：先写 %，再写两个十六进制字符。
		// 例：空格的字节值 32 = 二进制 00100000 → 高 4 位是 2、低 4 位是 0 → 写出 "%20"。
		b.WriteByte('%')
		// c>>4：右移 4 位，丢掉低 4 位、留下高 4 位（得到 0~15 的下标）。
		b.WriteByte(upperHex[c>>4])
		// c&0x0f：按位与 0x0f（二进制 00001111），只保留低 4 位（0~15 的下标）。
		b.WriteByte(upperHex[c&0x0f])
	}
	return b.String()
}

// rtosha 计算 Reader 的 SHA-256 并把 Reader 复位。
// （已有注释保留，下面补充：）函数名可拆开记：r(Reader) to sha——
// 读出流内容、算哈希、再把读指针拨回开头。是 resolvePayloadHash
// 第 2 级回退使用的工具。
func rtosha(r io.ReadSeeker) ([]byte, error) {
	// sha256.New() 创建一个"增量哈希器"：可以一点一点喂数据，最后 Sum 出结果。
	h := sha256.New()
	// io.Copy 从 r 一路读到 h（h 实现了 io.Writer），边读边累积哈希。
	// 【Go 语法】_, err := 表示第一个返回值（复制的字节数）不关心，直接丢弃。
	if _, err := io.Copy(h, r); err != nil {
		return nil, err
	}
	// 关键一步：把读指针拨回开头（偏移 0，基准 io.SeekStart 表示从文件头算起）。
	// 相当于"把看完的信纸放回信封"，调用方之后才能重新读到完整内容。
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	// h.Sum(nil) 输出最终 32 字节哈希；参数 nil 表示结果放进新切片返回。
	return h.Sum(nil), nil
}

// Stosha 计算字符串的 SHA-256。
// （已有注释保留，下面补充：）函数名可拆开记：S(tring) to sha——
// 字符串进、32 字节哈希出。用在 buildStringToSign 里给"规范请求抄写稿"算指纹。
func Stosha(s string) []byte {
	// 同样创建增量哈希器。
	h := sha256.New()
	// Write 把字符串内容喂给哈希器（字符串需先转成字节切片才能写入）。
	h.Write([]byte(s))
	// 输出 32 字节的哈希值。
	return h.Sum(nil)
}

// payloadHashString 把负载哈希转成"抄写稿第 6 行"需要的字符串：
// 若内容是 UNSIGNED-PAYLOAD 标记，原样写出（它不是真哈希，不能转十六进制）；
// 若是 32 字节真哈希，则转成 64 个十六进制字符。
func payloadHashString(hash []byte) string {
	// 【Go 语法】string(hash) 把字节切片按内容直接转成字符串来比较。
	if string(hash) == "UNSIGNED-PAYLOAD" {
		return string(hash)
	}
	return hex.EncodeToString(hash)
}
