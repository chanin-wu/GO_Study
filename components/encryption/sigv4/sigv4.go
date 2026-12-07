package main

// AWS Signature Version 4（SigV4）签名协议实现。
//
// 参考文档：
// https://docs.aws.amazon.com/zh_cn/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
//
// 签名流程与文档中的步骤一一对应：
//  1. 创建规范请求（Canonical Request）
//  2. 创建规范请求的哈希（Hashed Canonical Request）
//  3. 创建待签字符串（String to Sign）
//  4. 派生签名密钥（Signing Key）
//  5. 计算签名（Signature）
//  6. 将签名添加至 Authorization 头或查询字符串
//
// ---------- 文件导读（写给零基础读者） ----------
// 本文件是 sigv4 子项目的核心实现：用 Go 从零手写 AWS Signature Version 4 签名协议。
// 打个比方，它就像给每个 HTTP 请求贴一张"防伪封条"——请求半路哪怕只被改动一个字母，
// 封条就对不上号，AWS 服务器一验便知；既证明请求出自持有密钥的人，也证明内容未被篡改。
//
// 全流程六步（对应上面的官方步骤 1~6）：
//  1. 抄写标准格式：把请求的方法、路径、查询串、标头、请求体指纹按固定规则
//     抄成一份"规范请求（Canonical Request）"，杜绝任何书写歧义；
//  2. 求指纹：对这份抄写件算 SHA-256（一种"数字指纹"算法，内容变一点指纹全变）；
//  3. 写待签字符串：算法名 + 签名时刻 + 凭证范围 + 第 2 步的指纹，拼成一段文本；
//  4. 派生密钥：用 HMAC-SHA256 连套四层（日期→区域→服务→aws4_request），
//     把长期密钥加工成"当天、当区域、当服务专用"的章料；
//  5. 盖章：对第 3 步的待签字符串做 HMAC，得到十六进制签名字符串；
//  6. 交付：Sign 方法把签名写进 Authorization 头；Presign 方法把签名写进
//     网址查询串（即"预签名 URL"，像把门票信息印在网址上的临时通行证）。
//
// 文件内容导览（按出现顺序）：
//   - 常量块：算法名、UNSIGNED-PAYLOAD、两种时间格式、预签名最长 7 天；
//   - ignoredHeaders：逐跳标头忽略表（快递中转站会改写的标签，不能盖章）；
//   - Credentials / Signer / Result：凭证、签名器、中间结果回执三个结构体；
//   - Sign：主流程——Authorization 头签名（六步全走一遍）；
//   - Presign：查询串签名——生成有时效的预签名 URL；
//   - validate / now / credentialScope：参数体检、假时钟、凭证范围拼接；
//   - canonicalURI / canonicalQueryString / encodeQuery：规范 URI 与查询串；
//   - buildCanonicalHeaders / normalizeHeaderValues / hostOf：规范标头处理；
//   - deriveSigningKey：HMAC 四连派生签名密钥（第 4 步）；
//   - SHA256Hash / HMACSHA256：求指纹与"带钥匙的指纹章"两个基础工具；
//   - UriEncode / isUnreserved：SigV4 专属 URL 编码规则（自定义实现）。
//
// 【Go 语法】package main：声明本文件属于 main 包（本子项目是一个可运行的
// 演示程序，核心逻辑与演示入口同属一个包）。

// 【Go 语法】import：导入标准库"工具箱"。每个包的用途见下面各行的注释：
import (
	// crypto/hmac：计算 HMAC（带密钥的哈希），签名算法的核心零件。
	"crypto/hmac"
	// crypto/sha256：SHA-256 哈希函数，用来给内容求"指纹"。
	"crypto/sha256"
	// encoding/hex：字节切片与十六进制字符串互相转换。
	"encoding/hex"
	// errors：快速创建带文字说明的错误对象。
	"errors"
	// fmt：格式化输出/拼接/报错（Printf、Sprintf、Errorf 等）。
	"fmt"
	// net/http：HTTP 请求与标头的类型定义（http.Request、http.Header）。
	"net/http"
	// net/url：URL 解析与查询串处理（url.URL、url.Values、url.ParseQuery）。
	"net/url"
	// sort：排序工具（sort.Strings、sort.Slice），保证"规范"顺序稳定唯一。
	"sort"
	// strconv：数字与字符串互转（FormatInt 把秒数转成十进制字符串）。
	"strconv"
	// strings：字符串拼接与处理（Join、Builder、ToLower、Fields）。
	"strings"
	// time：时间类型、格式化与时长（签名时间戳、预签名有效期）。
	"time"
)

// ---- 常量组：协议里写死的"暗号"与规则 ----
// 【Go 语法】const：常量（编译期确定、之后不可修改的值）；用括号可以一次
// 声明一组，每个常量上方或行尾的注释说明它的用途。
const (
	// Algorithm 是 SigV4 使用的算法标识（HMAC-SHA256）。
	Algorithm = "AWS4-HMAC-SHA256"
	// UnsignedPayload 用于 S3 预签名等不需要对负载求哈希的场景。
	UnsignedPayload = "UNSIGNED-PAYLOAD"

	// aws4Request 是密钥派生最后一轮的固定结尾字符串，协议规定必须原样使用。
	aws4Request     = "aws4_request"
	// amzDateFormat 是 X-Amz-Date 的时间格式，如 20150830T123600Z。
	// 【Go 语法】Go 的时间格式模板很特别：用"参考时间"2006-01-02 15:04:05
	// （传说中 Go 项目的诞生时刻）按你想要的顺序写一遍就是格式模板：
	// 06=年 01=月 02=日 15=时（24 小时制）04=分 05=秒，末尾 Z 表示 UTC。
	amzDateFormat   = "20060102T150405Z"
	// shortDateFormat 是凭证范围里的纯日期格式，如 20150830。
	shortDateFormat = "20060102"

	maxPresignExpires = 7 * 24 * 60 * 60 // 预签名 URL 最长有效期：7 天
)

// 文档要求：不要签入会被代理/负载均衡器等改写的逐跳标头。
// 大白话："逐跳标头"是快递中转站（代理、网关、负载均衡器）会随手改写的标签，
// 比如管连接的 Connection、链路追踪的 X-Amzn-Trace-ID。它们在传输途中值可能
// 变来变去，一旦盖进章里，请求到达时验章必然失败，所以签名前要排除在外。
// 【Go 语法】map[string]struct{}：用"键为字符串、值为空结构体"的 map 当集合
// （Go 没有内置 set）。空结构体 struct{} 不占内存，只关心"键存在与否"；
// 下面每个键对应的值就写成空结构体 {}。
var ignoredHeaders = map[string]struct{}{
	// authorization 本身就是要生成的签名头，当然不能再拿去签名。
	"authorization":       {},
	"connection":          {},
	"expect":              {},
	"keep-alive":          {},
	"proxy-authorization": {},
	"proxy-authenticate":  {},
	"te":                  {},
	"trailer":             {},
	"transfer-encoding":   {},
	"upgrade":             {},
	// user-agent 由各 HTTP 客户端库自动填写、内容五花八门，不参与签名。
	"user-agent":          {},
	"x-amzn-trace-id":     {},
}

// Credentials 表示一组 AWS 访问凭证。
// 大白话：这就是 AWS 发给你的"工牌"——AccessKeyID 是工牌上的工号（公开可见），
// SecretAccessKey 是工牌里的密码条（绝密，只用来算签名，绝不随请求发出），
// SessionToken 是"临时工牌"：通过 STS 服务申请的临时凭证自带令牌和有效期，
// 使用控制台创建的长期密钥时不需要它。
// 【Go 语法】type 名字 struct：定义结构体——把几个字段捆成一捆的"记录卡"。
type Credentials struct {
	// AccessKeyID：访问密钥 ID，类似"用户名"，会写进签名的凭证信息里。
	AccessKeyID     string
	// SecretAccessKey：秘密访问密钥，类似"密码"，只参与本地签名计算。
	SecretAccessKey string
	// SessionToken 为 STS 临时凭证的会话令牌，使用长期凭证时留空。
	SessionToken string
}

// Signer 负责为 HTTP 请求生成 SigV4 签名。
// 大白话：它是一台"盖章机器"——装好凭证、区域、服务等配置后，
// 反复调用它的 Sign / Presign 方法，就能给不同的请求盖章。
type Signer struct {
	// 凭证、区域、服务：三者共同决定"用哪把钥匙、在哪天哪区哪个服务有效"。
	Credentials Credentials
	Region      string
	Service     string

	// PayloadHash 可选。为空时对请求体计算 SHA-256；
	// 例如 S3 可设置为 UnsignedPayload。
	// 大白话：请求体（负载）也要参与盖章——默认先把请求体压成指纹再盖；
	// 但 S3 的大文件可选"不签体"，规范请求里改用 UNSIGNED-PAYLOAD 占位。
	PayloadHash string

	// Now 可选，便于测试固定签名时间；为空时使用 time.Now。
	// 【Go 语法】Now 是"函数类型字段"：属性里存的是一个函数，常见赋值是
	// 闭包（没有名字的小函数）。相当于给盖章机装了个"可拨动的假时钟"，
	// 测试时拨到文档示例那一刻，签名结果就能与官方答案精确比对。
	Now func() time.Time
}

// Result 保存签名过程的中间结果，便于调试和与官方示例比对。
// 大白话：盖章机工作时的"流程回执单"——把每一步的中间产物都记录下来，
// 学习时可以逐步对照官方文档，检查自己算得对不对。
type Result struct {
	// 第 1 步产物：规范请求全文（六行标准格式文本）。
	CanonicalRequest string
	// 规范请求中的"规范标头"部分（每行 标头名:值，行尾带换行）。
	CanonicalHeaders string
	// 参与签名的标头名清单（小写、排序、分号分隔），如 host;x-amz-date。
	SignedHeaders    string
	// 第 3 步产物：待签字符串（真正被盖章的那段文本）。
	StringToSign     string
	// 第 4 步产物：派生出的签名密钥（32 字节原始数据，打印时转十六进制）。
	SigningKey       []byte
	// 第 5 步产物：最终签名（64 个十六进制字符）。
	Signature        string
	// Authorization 是通过 Authorization 头签名时写入的值。
	Authorization string
	// PresignedURL 是通过查询字符串签名时生成的完整 URL。
	PresignedURL string
}

// Sign 使用 Authorization 头对 req 进行签名。
// body 必须与实际发送的请求体完全一致；没有请求体时传 nil。
// 大白话：这是主流程——按六步给请求盖好章，并把章写进 Authorization 头。
// 【Go 语法】方法接收者：函数名前的 (s *Signer) 表示这是挂在 Signer 上的
// 方法，s 就是调用时的那个签名器（signer.Sign(...) 里的 signer）；星号 *
// 表示接收者是指针，方法内部对请求的修改（写入标头等）能保留下来。
func (s *Signer) Sign(req *http.Request, body []byte) (*Result, error) {
	// 第 0 步：先做参数体检，缺密钥/区域/服务就报错，不带着坏配置往下走。
	if err := s.validate(); err != nil {
		return nil, err
	}
	// 请求对象或其中的 URL 为空就无法签名；errors.New 创建带说明的错误。
	if req == nil || req.URL == nil {
		return nil, errors.New("sigv4: 请求或 URL 不能为空")
	}
	// HTTP 方法（GET/POST…）必须明确，它占规范请求的第一行。
	if req.Method == "" {
		return nil, errors.New("sigv4: 请求方法不能为空")
	}
	// Host（目标主机名）在规范标头里排第一位，必须有值才能签。
	if hostOf(req) == "" {
		return nil, errors.New("sigv4: 无法确定 Host，请设置 req.Host 或 URL.Host")
	}
	// 【Go 语法】make：初始化 map/切片用。http.Header 是 map 类型，
	// nil map 只能读不能写，所以标头为空时要先造一个空的标头集合。
	if req.Header == nil {
		req.Header = make(http.Header)
	}

	// 问"假时钟"要当前时间（没装假时钟就用真实时间），并统一转成 UTC——
	// 全球任何时区算出的签名都一样，避免时差导致验签失败。
	t := s.now()
	// X-Amz-Date：完整时刻（如 20150830T123600Z），占待签字符串第二行。
	amzDate := t.Format(amzDateFormat)
	// dateStamp：纯日期（如 20150830），进入凭证范围（限定密钥当天有效）。
	dateStamp := t.Format(shortDateFormat)
	// scope：凭证范围，形如 20150830/us-east-1/iam/aws4_request。
	scope := credentialScope(dateStamp, s.Region, s.Service)

	// 负载哈希：调用方指定了就用指定的（如 UNSIGNED-PAYLOAD）；
	// 没指定就现场对请求体算 SHA-256 指纹。
	payloadHash := s.PayloadHash
	if payloadHash == "" {
		payloadHash = SHA256Hash(body)
	}

	// SigV4 要求 x-amz-date 参与签名；临时凭证还需要 x-amz-security-token。
	// Header.Set 把标头写进请求：先盖时间戳标头（它会进入规范标头一起签名）。
	req.Header.Set("X-Amz-Date", amzDate)
	// 临时凭证（SessionToken 非空）时，令牌也要随请求发出并参与签名——
	// 就像临时工牌的编号也要登记核对。
	if s.Credentials.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", s.Credentials.SessionToken)
	}

	// 生成规范标头（每行"小写标头名:压缩后的值"）和 SignedHeaders 名单。
	canonicalHeaders, signedHeaders := buildCanonicalHeaders(req)
	// 把 URL 里已有的查询参数按 SigV4 规则重新编码并排序。
	canonicalQuery, err := canonicalQueryString(req.URL.RawQuery)
	if err != nil {
		return nil, err
	}

	// 1. 规范请求：方法、URI、查询串、规范标头、签名标头、负载哈希。
	// 【Go 语法】strings.Join：把字符串切片用指定分隔符（这里是换行 "\n"）
	// 连接成一个大字符串——六个片段各占一行，拼出规范请求全文。
	canonicalRequest := strings.Join([]string{
		// 第 1 行：HTTP 方法，如 GET。
		req.Method,
		// 第 2 行：URI 编码后的路径，根路径就是 "/"。
		canonicalURI(req.URL),
		// 第 3 行：排序重编后的查询串。
		canonicalQuery,
		// 第 4 行：规范标头（每行 name:value，末尾多一个换行）。
		canonicalHeaders,
		// 第 5 行：参与签名的标头名清单，如 host;x-amz-date。
		signedHeaders,
		// 第 6 行：请求体的 SHA-256 指纹。
		payloadHash,
	}, "\n")

	// 3. 待签字符串：算法、时间、凭证范围、规范请求的哈希。
	// 先把第 1 步的规范请求压成指纹，再与算法名、时刻、凭证范围拼成四行文本；
	// 之后再对这段文本盖章——相当于"对指纹盖章"而不是对原文盖章。
	stringToSign := strings.Join([]string{
		// 第 1 行：算法标识，固定 AWS4-HMAC-SHA256。
		Algorithm,
		// 第 2 行：签名时刻 X-Amz-Date。
		amzDate,
		// 第 3 行：凭证范围（日期/区域/服务/aws4_request）。
		scope,
		// 第 4 行：规范请求的 SHA-256 指纹。
		SHA256Hash([]byte(canonicalRequest)),
	}, "\n")

	// 4 & 5. 派生签名密钥并计算签名。
	// 四层 HMAC 从长期密钥派生出"今天/本区域/本服务专用"的章料；
	signingKey := deriveSigningKey(s.Credentials.SecretAccessKey, dateStamp, s.Region, s.Service)
	// 再用章料对待签字符串盖 HMAC 章，转成十六进制字符串。
	// 【Go 语法】[]byte(...)：把字符串转成字节切片——哈希函数吃的是字节。
	signature := hex.EncodeToString(HMACSHA256(signingKey, []byte(stringToSign)))

	// 6. 写入 Authorization 头。
	// 【Go 语法】fmt.Sprintf：按模板拼字符串但不打印；%s 是字符串占位符，
	// 按顺序被后面的参数替换。协议对格式要求严格：
	// 算法名 Credential=密钥ID/凭证范围, SignedHeaders=标头名单, Signature=签名
	authorization := fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		Algorithm, s.Credentials.AccessKeyID, scope, signedHeaders, signature)
	// 把盖好的章写进请求头，随请求一起发给 AWS。
	req.Header.Set("Authorization", authorization)

	// 【Go 语法】返回 (&Result{...}, nil)：创建结果结构体并返回指针；
	// nil 表示"没有错误"。中间产物全部塞进回执单，方便学习与比对。
	return &Result{
		CanonicalRequest: canonicalRequest,
		CanonicalHeaders: canonicalHeaders,
		SignedHeaders:    signedHeaders,
		StringToSign:     stringToSign,
		SigningKey:       signingKey,
		Signature:        signature,
		Authorization:    authorization,
	}, nil
}

// Presign 将签名信息写入查询字符串，生成可直接访问的预签名 URL。
// expires 为 URL 有效期，取值范围为 1 秒到 7 天。
// 大白话：把"门票信息"（凭证、时间、有效期、签名）全部印在网址的查询串里，
// 生成一条不需要 AccessKey、谁拿着都能用、但一过期就作废的临时通行证；
// 典型用途：让浏览器直接下载私有存储桶里的文件。
func (s *Signer) Presign(req *http.Request, expires time.Duration) (*Result, error) {
	// 参数体检与 Sign 相同：缺密钥/区域/服务直接报错。
	if err := s.validate(); err != nil {
		return nil, err
	}
	if req == nil || req.URL == nil {
		return nil, errors.New("sigv4: 请求或 URL 不能为空")
	}
	if req.Method == "" {
		return nil, errors.New("sigv4: 请求方法不能为空")
	}
	if hostOf(req) == "" {
		return nil, errors.New("sigv4: 无法确定 Host，请设置 req.Host 或 URL.Host")
	}

	// 【Go 语法】time.Duration 是"时长"类型；expires/time.Second 是时长除以
	// 时长，得到纯数字（多少秒），int64(...) 再明确转成 64 位整数。
	seconds := int64(expires / time.Second)
	// 有效期必须在 1 秒到 7 天（604800 秒）之间，超出直接报错。
	if seconds < 1 || seconds > maxPresignExpires {
		return nil, fmt.Errorf("sigv4: 预签名有效期必须在 1 秒到 7 天之间，当前为 %s", expires)
	}

	// 与 Sign 一样：取时间、拼两种格式、算凭证范围。
	t := s.now()
	amzDate := t.Format(amzDateFormat)
	dateStamp := t.Format(shortDateFormat)
	scope := credentialScope(dateStamp, s.Region, s.Service)

	// 解析 URL 现有查询串成 map（键 -> 值列表），稍后往里追加认证参数。
	// 【Go 语法】url.Values 本质是 map[string][]string：同名参数可有多个值。
	query, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("sigv4: 解析查询字符串失败: %w", err)
	}

	// 规范标头与 SignedHeaders 的算法与 Sign 完全一致。
	canonicalHeaders, signedHeaders := buildCanonicalHeaders(req)

	// 除 X-Amz-Signature 外，认证参数都要参与规范查询串的计算。
	// Set 是"放入/覆盖"：把认证参数逐个塞进查询参数 map，
	// 之后统一重新编码、排序，一起参与签名。
	query.Set("X-Amz-Algorithm", Algorithm)
	// 凭证：密钥 ID + 凭证范围（斜杠连接），服务器据此选钥匙并限定有效范围。
	query.Set("X-Amz-Credential", s.Credentials.AccessKeyID+"/"+scope)
	// 签名时刻。
	query.Set("X-Amz-Date", amzDate)
	// 有效期秒数；strconv.FormatInt 把整数转成十进制字符串。
	query.Set("X-Amz-Expires", strconv.FormatInt(seconds, 10))
	// 参与签名的标头名单（预签名同样要签标头，不只是查询串）。
	query.Set("X-Amz-SignedHeaders", signedHeaders)
	// 临时凭证的令牌也要放进查询串。
	if s.Credentials.SessionToken != "" {
		query.Set("X-Amz-Security-Token", s.Credentials.SessionToken)
	}
	// 把（含认证参数的）查询 map 重新编码排序成规范查询串。
	canonicalQuery := encodeQuery(query)

	// 预签名 URL 不签名具体负载，规范请求中固定使用 UNSIGNED-PAYLOAD。
	// 六行结构与 Sign 相同，唯独第 6 行换成占位符 UNSIGNED-PAYLOAD。
	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI(req.URL),
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		UnsignedPayload,
	}, "\n")

	// 待签字符串四行：算法、时刻、凭证范围、规范请求的指纹——与 Sign 相同。
	stringToSign := strings.Join([]string{
		Algorithm,
		amzDate,
		scope,
		SHA256Hash([]byte(canonicalRequest)),
	}, "\n")

	// 同样的四层 HMAC 派生密钥，再对待签字符串盖 HMAC 章得到签名。
	signingKey := deriveSigningKey(s.Credentials.SecretAccessKey, dateStamp, s.Region, s.Service)
	signature := hex.EncodeToString(HMACSHA256(signingKey, []byte(stringToSign)))

	// 把签名作为最后一个查询参数 X-Amz-Signature 追加到网址末尾——
	// 注意它自身不参与签名（协议规定排除），否则会"自己签自己"死循环。
	req.URL.RawQuery = canonicalQuery + "&X-Amz-Signature=" + signature

	// 回执单：PresignedURL 是最终成品网址；其余中间产物供学习比对。
	return &Result{
		CanonicalRequest: canonicalRequest,
		CanonicalHeaders: canonicalHeaders,
		SignedHeaders:    signedHeaders,
		StringToSign:     stringToSign,
		SigningKey:       signingKey,
		Signature:        signature,
		PresignedURL:     req.URL.String(),
	}, nil
}

// validate 是签名前的"体检员"：AccessKeyID、SecretAccessKey、Region、Service
// 四项缺一不可（密钥用来算章，区域和服务要写进凭证范围），缺了就返回错误、
// 终止签名，避免带着不完整配置算出无效签名。
func (s *Signer) validate() error {
	// 密钥对（ID + 秘密密钥）必须成对出现，任一为空都无法签名。
	if s.Credentials.AccessKeyID == "" || s.Credentials.SecretAccessKey == "" {
		return errors.New("sigv4: AccessKeyID 和 SecretAccessKey 不能为空")
	}
	// 区域会写进凭证范围（签出的章只在该区域有效），不能为空。
	if s.Region == "" {
		return errors.New("sigv4: Region 不能为空")
	}
	// 服务名同样进凭证范围（iam/s3…），不能为空。
	if s.Service == "" {
		return errors.New("sigv4: Service 不能为空")
	}
	// 走到这里说明全部合格，返回 nil——Go 用 nil 表示"没有错误"。
	return nil
}

// now 返回"当前时刻"：装了假时钟（Now 字段）就用假时钟，否则用真实时间。
// 统一调用 .UTC() 转成协调世界时——签名对时间极其敏感，全球必须用同一只钟。
func (s *Signer) now() time.Time {
	// s.Now != nil 判断调用方是否提供了自定义的取时函数（假时钟）。
	if s.Now != nil {
		return s.Now().UTC()
	}
	// 默认走系统真实时间。
	return time.Now().UTC()
}

// credentialScope 拼出"凭证范围"：日期/区域/服务/aws4_request 四段用斜杠相连，
// 如 20150830/us-east-1/iam/aws4_request。
// 大白话：像给钥匙刻上"仅限 8 月 30 日、美东机房、IAM 服务使用"的刻痕——
// 派生出的签名密钥离开这个范围就失效，缩小了密钥泄露的影响面。
func credentialScope(dateStamp, region, service string) string {
	// strings.Join 把四段字符串用 "/" 连接起来。
	return strings.Join([]string{dateStamp, region, service, aws4Request}, "/")
}

// canonicalURI 返回 URI 编码后的绝对路径；空路径使用 "/"。
// 路径中的 "/" 不参与编码（对象键名场景由调用方保证语义）。
// 大白话：把路径里的特殊字符改写成 %XX 转义码，让全世界对"这份路径"的理解
// 唯一一致（例如空格必须写成 %20）；第二参数 false 表示斜杠 / 保留原样。
func canonicalURI(u *url.URL) string {
	// 取出 URL 里解析好的路径部分。
	path := u.Path
	// 访问根路径时 Path 可能为空字符串，协议规定此时写 "/"。
	if path == "" {
		path = "/"
	}
	// 按 SigV4 规则编码，斜杠不转义。
	return UriEncode(path, false)
}

// canonicalQueryString 解析原始查询串并按 SigV4 规则重新编码、排序。
// 大白话：URL 里的参数顺序可能乱七八糟、编码方式五花八门，这里统一
// "翻译成标准普通话再按字典序排好队"，双方才能算出同一个哈希。
func canonicalQueryString(rawQuery string) (string, error) {
	// 没有查询串（URL 问号后面是空的）就直接返回空字符串，无需处理。
	if rawQuery == "" {
		return "", nil
	}
	// 解析原始查询串；url.ParseQuery 返回（map, error）两个值。
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		// %w 是错误包装动词：把底层错误包进新错误，保留完整的原因链。
		return "", fmt.Errorf("sigv4: 解析查询字符串失败: %w", err)
	}
	// 重新编码 + 排序，返回规范查询串。
	return encodeQuery(values), nil
}

// encodeQuery 对每个键和值做 URI 编码后排序：
// 先按键的字符编码排序，同名参数再按值的字符编码排序。
// 大白话：这是"排好队再点名"的车间——map 本身无序（每次遍历顺序随机），
// 所以必须先展开成列表、自己排序，再拼接，结果才能稳定可复现。
func encodeQuery(values url.Values) string {
	// 【Go 语法】函数内定义局部类型：pair 是一张"键值对"小卡片，
	// 只在本函数使用，不污染外部命名空间。
	type pair struct {
		key, value string
	}

	// 造一个 pair 切片；make 的第三个参数是预分配容量（键的个数），
	// 提前留座可减少扩容，是 Go 常见的性能小技巧。
	pairs := make([]pair, 0, len(values))
	// 【Go 语法】for ... range 遍历 map：key 是参数名，vs 是它的值列表
	// （url.Values 的值类型是 []string）。map 遍历顺序随机，所以才要排序。
	for key, vs := range values {
		// 键也按 SigV4 规则编码（true 表示斜杠同样编码成 %2F）。
		encodedKey := UriEncode(key, true)
		// 同名参数可能有多个值，每个值各排一张卡片。
		for _, v := range vs {
			pairs = append(pairs, pair{encodedKey, UriEncode(v, true)})
		}
	}

	// 【Go 语法】sort.Slice：对切片原地排序；第二个参数是"比较器"闭包，
	// 告诉排序函数"什么情况算 i 排在 j 前面"。
	sort.Slice(pairs, func(i, j int) bool {
		// 先比键：键不同时，字符编码小的键排前面。
		if pairs[i].key != pairs[j].key {
			return pairs[i].key < pairs[j].key
		}
		// 键相同时再比值，保证同名多值的顺序也稳定。
		return pairs[i].value < pairs[j].value
	})

	// 【Go 语法】strings.Builder：高效拼字符串的"缓冲水桶"，
	// 比反复用 + 号拼接快（避免不断分配新字符串）。
	var b strings.Builder
	// 逐对写出：键=值，对与对之间用 & 分隔（第一对前面不加 &）。
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		// 写入参数名。
		b.WriteString(p.key)
		// 写入等号。
		b.WriteByte('=')
		// 写入编码后的参数值。
		b.WriteString(p.value)
	}
	// 一次性取出拼好的完整规范查询串。
	return b.String()
}

// buildCanonicalHeaders 生成规范标头和 SignedHeaders 列表。
// 规则：标头名小写并按字母排序；值去除首尾空白、连续空白压缩为一个空格；
// 同名多值用逗号连接；host 必须参与签名。
// 大白话：标头是请求的"标签贴纸"，各家写法五花八门（大小写、空格随意），
// 这里把所有要签的标签统一誊写成标准格式再排好序，双方才能对上账。
// 两个返回值：canonical（誊写好的标头全文）和 signed（标头名清单）。
func buildCanonicalHeaders(req *http.Request) (canonical, signed string) {
	// 【Go 语法】map 字面量：先放入必签的 host 标头（值取自请求）。
	// host 不在 req.Header 里，需要单独取出；协议规定它必须参与签名。
	headers := map[string]string{"host": hostOf(req)}
	// 遍历请求的全部标头（map 无序，稍后统一排序）。
	for name, values := range req.Header {
		// 标头名统一转小写——HTTP 标头名不区分大小写，规范格式用小写。
		lname := strings.ToLower(name)
		// host 已经单独放入，跳过以免重复。
		if lname == "host" {
			continue
		}
		// 查忽略表：第二个返回值 ignored 表示"键是否存在"。
		// 【Go 语法】_, ignored := ...：下划线丢弃用不上的第一个返回值，
		// 只关心"在不在"。
		if _, ignored := ignoredHeaders[lname]; ignored {
			continue
		}
		// 多值标头先做空白规范化，再用英文逗号连成一个值。
		headers[lname] = strings.Join(normalizeHeaderValues(values), ",")
	}

	// 收集所有标头名到切片，准备排序。
	names := make([]string, 0, len(headers))
	// range 只取键（值用 _ 丢弃）。
	for name := range headers {
		names = append(names, name)
	}
	// sort.Strings 对字符串切片按字典序排序——结果与书写顺序无关。
	sort.Strings(names)

	// 誊写规范标头全文：每行"小写标头名:值"，行尾换行。
	var b strings.Builder
	for _, name := range names {
		// 标头名。
		b.WriteString(name)
		// 冒号分隔（协议规定冒号后不加空格）。
		b.WriteByte(':')
		// 标头值。
		b.WriteString(headers[name])
		// 每个标头独占一行。
		b.WriteByte('\n')
	}
	// 同时返回：规范标头全文 + 分号连接的标头名清单（进 SignedHeaders）。
	return b.String(), strings.Join(names, ";")
}

// normalizeHeaderValues 把每个标头值里的连续空白（空格/制表符等）压缩成
// 一个空格，并去掉首尾空白——不同客户端对空白写法不同，先统一再签名。
func normalizeHeaderValues(values []string) []string {
	// 按原值个数造等长新切片，逐个放规范化后的值。
	out := make([]string, len(values))
	// 【Go 语法】strings.Fields 按任意空白把字符串拆成单词列表（自动忽略
	// 连续空格），再用 strings.Join 以单个空格缝回去——一拆一缝，
	// 等于把"多个连续空白"洗成"一个空格"。
	for i, v := range values {
		out[i] = strings.Join(strings.Fields(v), " ")
	}
	return out
}

// hostOf 取请求的目标主机名：优先 req.Host（显式指定的 Host，可覆盖 URL），
// 其次用 URL 里的主机名；两者都没有就返回空串（上层会报错）。
func hostOf(req *http.Request) string {
	// req.Host 非空说明调用方显式指定了 Host，最可信。
	if req.Host != "" {
		return req.Host
	}
	// 否则退而求其次，用 URL 中的主机部分。
	return req.URL.Host
}

// deriveSigningKey 按文档派生签名密钥：
//
//	kDate    = HMAC-SHA256("AWS4"+SecretAccessKey, YYYYMMDD)
//	kRegion  = HMAC-SHA256(kDate, region)
//	kService = HMAC-SHA256(kRegion, service)
//	kSigning = HMAC-SHA256(kService, "aws4_request")
// 大白话：像"四层套娃齿轮"——长期密钥是母钥匙，先用"当天日期"淬火一次，
// 再用"区域"淬一次、"服务名"再淬一次，最后蘸上 "aws4_request" 定型，
// 得到一把只在"这一天、这个区、这个服务"好使的专用章料；
// 即使它泄露，也影响不到其他日期/区域/服务的请求。
func deriveSigningKey(secretAccessKey, dateStamp, region, service string) []byte {
	// 第 1 层：把 "AWS4" 前缀接在密钥前面，对日期做 HMAC。
	kDate := HMACSHA256([]byte("AWS4"+secretAccessKey), []byte(dateStamp))
	// 第 2 层：拿第 1 层产物当钥匙，对区域名做 HMAC。
	kRegion := HMACSHA256(kDate, []byte(region))
	// 第 3 层：再对服务名做 HMAC。
	kService := HMACSHA256(kRegion, []byte(service))
	// 第 4 层：最后对固定字符串 "aws4_request" 做 HMAC，得到最终签名密钥。
	return HMACSHA256(kService, []byte(aws4Request))
}

// SHA256Hash 返回 input 的 SHA-256 小写十六进制字符串。
// 大白话：SHA-256 是"指纹机"——不管输入多大，都压成固定 32 字节的指纹；
// 原文改一个标点，指纹就面目全非，用来证明内容没被篡改。
func SHA256Hash(input []byte) string {
	// 计算 SHA-256，返回一个 32 字节的定长数组。
	sum := sha256.Sum256(input)
	// 【Go 语法】sum[:]：用冒号切片写法把数组转成切片（哈希工具接受切片）；
	// hex.EncodeToString 再把字节转成小写十六进制字符串（64 个字符）。
	return hex.EncodeToString(sum[:])
}

// HMACSHA256 使用 key 对 data 计算 HMAC-SHA256。
// 大白话：HMAC 是"带钥匙的指纹章"——普通哈希谁都会算，HMAC 只有握着钥匙的人
// 才能算出同样的结果，既防篡改，又证明"算的人确实持有一致的钥匙"。
func HMACSHA256(key, data []byte) []byte {
	// 【Go 语法】hmac.New(哈希函数, 钥匙)：创建 HMAC 计算器。
	// 注意传的是 sha256.New 这个函数本身（不是调用它得到的值）。
	mac := hmac.New(sha256.New, key)
	// 把数据喂进去（Write 可以分多次调用、累计喂）。
	mac.Write(data)
	// Sum(nil) 取出最终结果；nil 表示把结果追加到空切片（新分配内存）。
	return mac.Sum(nil)
}

// UriEncode 按 SigV4 规范进行 URI 编码：
//   - 只保留非保留字符 A-Z、a-z、0-9、-、.、_、~；
//   - 空格编码为 %20（不是 +）；
//   - 十六进制字母大写；
//   - encodeSlash 为 false 时保留 "/"（用于规范 URI），否则编码为 %2F。
//
// 标准库的 url.QueryEscape 会把空格编码成 "+"、把 "~" 编码成 "%7E"，
// 与 SigV4 要求不一致，因此这里自行实现。
// 大白话：URL 里有些字符有特殊含义（? & = 等），不能直接裸奔，要改写成
// %XX 转义码；SigV4 对怎么转有自家规矩（空格必须 %20、波浪号不转、
// 十六进制大写），标准库不合身，只好自己动手写。
func UriEncode(s string, encodeSlash bool) string {
	// 【Go 语法】const 也可以写在函数里：十六进制字符对照表，
	// 下标 0~15 对应字符 '0'~'9'、'A'~'F'。
	const upperHex = "0123456789ABCDEF"

	// 造拼接器；Grow 按输入长度预分配内存，减少反复扩容。
	var b strings.Builder
	b.Grow(len(s))

	// 【Go 语法】按字节遍历字符串：s[i] 取第 i 个字节（byte 类型）。
	// 注意是按字节不是按"文字"——UTF-8 的中文占多个字节，每个字节单独编码。
	for i := 0; i < len(s); i++ {
		// 取出当前字节。
		c := s[i]
		// 安全字符（字母数字和 - . _ ~）原样保留；斜杠在 encodeSlash=false
		// 时也放行（用于规范 URI，不能把路径切碎）。
		if isUnreserved(c) || (c == '/' && !encodeSlash) {
			// 原样写入。
			b.WriteByte(c)
			// continue 跳过后面的编码步骤，直接处理下一个字节。
			continue
		}
		// 需要编码：先写百分号。
		b.WriteByte('%')
		// 写十六进制第一位：c>>4 把字节右移 4 位（高 4 位挪到低 4 位），
		// 拿它当下标查对照表。例如字节 0x2F：0x2F>>4=0x2 → 字符 '2'。
		b.WriteByte(upperHex[c>>4])
		// 写十六进制第二位：c&0x0f 用"与 0x0f"把高 4 位清零、留下低 4 位，
		// 再查表。0x2F&0x0F=0xF → 字符 'F'。两步合起来就是 %2F。
		b.WriteByte(upperHex[c&0x0f])
	}
	// 返回编码完成的字符串。
	return b.String()
}

// isUnreserved 判断一个字节是否属于"不用编码的安全字符"：
// 英文字母、数字，以及 -、.、_、~ 四个符号（协议规定的非保留字符）。
func isUnreserved(c byte) bool {
	// 大写字母：c 落在 'A'~'Z' 的编码区间内；&& 表示两个条件同时成立。
	return ('A' <= c && c <= 'Z') ||
		// 小写字母：'a'~'z'。
		('a' <= c && c <= 'z') ||
		// 数字：'0'~'9'。
		('0' <= c && c <= '9') ||
		// 四个安全符号：任一命中即可。
		c == '-' || c == '.' || c == '_' || c == '~'
}
