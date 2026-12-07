package main

// ============================================================
// 文件导读（写给零基础读者）
// ------------------------------------------------------------
// 本文件属于本仓库的"AWS 签名"加密学习子项目（目录 components/encryption/sigv4，
// 包名 main），实现 AWS Signature Version 4A（简称 SigV4a）签名协议。
// 同目录的 sigv4.go 实现单区域版 SigV4，并提供两个文件共用的工具函数与类型
// （Credentials、SHA256Hash、HMACSHA256、buildCanonicalHeaders、canonicalURI、
// canonicalQueryString、encodeQuery、hostOf、amzDateFormat、shortDateFormat、
// maxPresignExpires、aws4Request 等），本文件直接复用，不再重复实现。
//
// 用大白话打比方：
//   - SigV4 的签名像"单园区门禁章"——只在某一个园区（区域，如 us-east-1）有效；
//   - SigV4a 的签名像"多园区通票"——凭一张章可以逛清单上的所有园区
//     （区域集合，如 us-east-1,us-west-2，甚至 * 表示全部园区）；
//   - SigV4 用"对称印章"（HMAC：盖章和验章是同一把钥匙，验章方也得拿着钥匙）；
//   - SigV4a 改用"非对称印章"（ECDSA：私钥盖章、公钥验章）——私钥像盖章人的
//     私章从不外借，公钥像公章拓印贴在门卫室，谁都能核对真伪，却无法仿刻。
//
// 【Go 语法】ECDSA（Elliptic Curve Digital Signature Algorithm，椭圆曲线数字
// 签名算法）在一根特殊曲线（P-256）上做数学运算：私钥是一个大整数 d，
// 公钥是曲线上的一个"点"，坐标记作 (X, Y)。用 d 乘曲线的基点 G 能算出公钥，
// 但反过来从公钥推私钥在数学上几乎不可能——这就是"非对称"安全性的来源。
//
// 主要内容导览（按出现顺序）：
//   1. 常量组：算法名 AWS4-ECDSA-P256-SHA256、KDF 标签、密钥前缀 AWS4A、
//      KDF 计数器上限 254；
//   2. SignerV4a：签名器结构体（凭证、服务、区域集合、可选负载哈希与假时钟）；
//   3. ResultV4a：签名结果回执（含全部中间产物和派生公钥）；
//   4. Sign：主流程——把签名写进 Authorization 请求头；
//   5. Presign：把签名写进 URL 查询串（预签名 URL）；
//   6. validate / regionSet / now：参数体检、默认区域集合、假时钟；
//   7. signString：派生私钥 → SHA-256 → ECDSA 签名（核心密码学步骤）；
//   8. deriveV4aPrivateKey：用 NIST SP 800-108 计数器模式 KDF 从凭证派生私钥；
//   9. v4aCredentialScope：拼接凭证范围（注意：不含区域！区域在标头里）。
//
// 签名总流程（Sign 与 Presign 大同小异）：
//   1. 体检：校验凭证、请求、Host 是否齐全；
//   2. 抄写：把方法/路径/查询串/标头/负载指纹按固定格式拼成"规范请求"；
//   3. 待签：算法名 + 时刻 + 凭证范围 + 规范请求的 SHA-256，拼成"待签字符串"；
//   4. 取章：KDF 从 AWS 凭证"打磨"出 ECDSA P-256 私钥（不直接拿密钥当私钥）；
//   5. 盖章：对待签字符串的哈希做 ECDSA 签名，结果是 ASN.1 DER 编码的十六进制；
//   6. 交付：写进 Authorization 头（Sign）或 URL 查询串（Presign）。
//
// 参考：同目录 sigv4.go（SigV4 版实现）与 AWS 官方文档（见下方链接）。

// AWS Signature Version 4A（SigV4a）签名协议实现。
//
// SigV4a 是 SigV4 的多区域扩展：签名在"区域集合"内均有效，
// 使用 ECDSA P-256 非对称签名替代 HMAC-SHA256。
//
// 与 SigV4 的主要差异：
//  1. 算法标识为 AWS4-ECDSA-P256-SHA256；
//  2. 使用 NIST SP 800-108 计数器模式 KDF 从密钥派生 ECDSA P-256 私钥；
//  3. 凭证范围不包含 Region，区域信息由 X-Amz-Region-Set 提供并参与签名；
//  4. 签名是 ECDSA 签名的 ASN.1 DER 编码（十六进制小写）。
//
// 参考文档：
// https://docs.aws.amazon.com/zh_cn/IAM/latest/UserGuide/reference_sigv-create-signed-request.html

// 【Go 语法】import：导入标准库"工具箱"。SigV4a 比 SigV4 多用了几个
// 密码学包，每个包的用途见下面各行注释：
import (
	// crypto/ecdsa：ECDSA 数字签名算法（非对称签名：私钥盖章、公钥验章）。
	"crypto/ecdsa"
	// crypto/elliptic：椭圆曲线实现，这里用 P-256 曲线（SigV4a 规定）。
	"crypto/elliptic"
	// crypto/rand：密码学安全的随机数源，ECDSA 签名时要"撒随机闪粉"。
	"crypto/rand"
	// crypto/sha256：SHA-256 哈希函数，给内容求"数字指纹"。
	"crypto/sha256"
	// encoding/hex：字节切片与十六进制字符串互转（签名的最终形态）。
	"encoding/hex"
	// errors：快速创建带文字说明的错误对象。
	"errors"
	// fmt：格式化拼接与报错（Sprintf、Errorf 等）。
	"fmt"
	// math/big：任意精度大整数运算——P-256 的私钥/阶数都是天文数字般的整数，
	// 普通整数类型装不下，必须用大数类型 big.Int。
	"math/big"
	// net/http：HTTP 请求与标头类型（http.Request、http.Header）。
	"net/http"
	// net/url：URL 与查询串处理（url.ParseQuery、url.Values）。
	"net/url"
	// strconv：数字与字符串互转（FormatInt 把有效期秒数转成字符串）。
	"strconv"
	// strings：字符串拼接与处理（Join、TrimPrefix 等）。
	"strings"
	// time：时间类型与格式化（签名时间戳、预签名有效期）。
	"time"
)

// ---- 常量组：协议里写死的"暗号"与规则 ----
// 【Go 语法】const：常量——编译期确定、之后不可修改的值；括号可一次声明
// 一组。小写开头的标识符（v4aKeyDerivationLabel 等）只在包内可见，属于
// 不对外暴露的内部细节。
const (
	// AlgorithmV4a 是 SigV4a 使用的签名算法标识。
	// 大白话：出现在待签字符串第一行和 Authorization 头里，告诉服务器
	// "这个章是用椭圆曲线 ECDSA 盖的，不是 SigV4 的 HMAC"。
	AlgorithmV4a = "AWS4-ECDSA-P256-SHA256"

	// v4aKeyDerivationLabel 是 KDF 派生私钥时固定输入里的"标签"字符串。
	// 大白话：打磨钥匙坯子时刻在模具上的花纹，协议规定必须一字不差。
	v4aKeyDerivationLabel = "AWS4-ECDSA-P256-SHA256"
	// v4aSecretPrefix 是 HMAC 密钥的前缀 "AWS4A"（对比 SigV4 的 "AWS4"）。
	// 大白话：加工钥匙前先在原料上盖个"SigV4a 专用"的钢印，防止两套协议
	// 从同一把密钥磨出一模一样的钥匙。
	v4aSecretPrefix       = "AWS4A"
	// v4aMaxKeyCounter 是 KDF 计数器的最大尝试次数（协议规定 254）。
	// 大白话：磨一次钥匙可能尺寸不合格（超出门槛），最多重试 254 次，
	// 再不行就报错放弃，绝不无限磨下去。
	v4aMaxKeyCounter      = 254
)

// SignerV4a 负责为 HTTP 请求生成 SigV4a 签名。
// 大白话：这是一台 SigV4a 专用"盖章机"——装好凭证和服务名等配置后，
// 反复调用它的 Sign / Presign 方法给不同请求盖章。
// 与 SigV4 的盖章机（sigv4.go 的 Signer）相比，它不用单指一个区域，
// 而是配置一份"区域集合"，盖出的章在集合内所有区域通用。
type SignerV4a struct {
	// Credentials 是 AWS 访问凭证（工牌：密钥 ID + 秘密密钥 + 可选临时令牌），
	// 定义在 sigv4.go 中，SigV4 与 SigV4a 共用。
	// 注意：秘密密钥不会直接当签名钥匙用，而是先经 KDF"打磨"成椭圆曲线私钥。
	Credentials Credentials
	// Service 是目标服务名（iam/s3…），写进凭证范围、限定章的用途。
	Service     string

	// RegionSet 是签名有效的区域集合，例如 "*"、"us-east-1" 或 "us-east-1,us-west-2"。
	// 为空时默认使用 "*"。
	RegionSet string

	// PayloadHash 可选。为空时对请求体计算 SHA-256；
	// 预签名时默认使用空负载的哈希，S3 场景可显式设置为 UnsignedPayload。
	PayloadHash string

	// Now 可选，便于测试固定签名时间；为空时使用 time.Now。
	Now func() time.Time
}

// ResultV4a 保存 SigV4a 签名过程的中间结果。
// 大白话：盖章机的"流程回执单"——每一步的中间产物都记录下来，
// 学习时可以逐步对照官方文档，检查自己算得对不对。
// 【Go 语法】*ecdsa.PublicKey 是"指向 ECDSA 公钥结构的指针"；
// 公钥结构里装着椭圆曲线上的点坐标 X、Y。
type ResultV4a struct {
	// 第 1 步产物：规范请求全文（六行标准格式文本）。
	CanonicalRequest string
	// 规范请求中的"规范标头"部分（每行 标头名:值，行尾带换行）。
	CanonicalHeaders string
	// 参与签名的标头名清单（小写、排序、分号分隔）。
	SignedHeaders    string
	// 第 3 步产物：待签字符串（真正被盖章的那段文本）。
	StringToSign     string
	// 第 5 步产物：ECDSA 签名（ASN.1 DER 编码的十六进制串）。
	// 【Go 语法】ECDSA 每次签名都撒不同的随机数，同一输入两次签名的值不同，
	// 所以这个值不能与官方样例逐字节比对，只能用公钥验签（见 sigv4a_test.go）。
	Signature        string
	// Authorization 是通过 Authorization 头签名时写入请求头的完整值。
	Authorization    string
	// PresignedURL 是通过查询字符串签名时生成的完整 URL。
	PresignedURL     string
	// PublicKey 是由凭证派生出的 ECDSA 公钥，可用于验证签名。
	// 大白话：公章拓印——盖章时顺手把"对应的公钥"拓一份放进回执，
	// 拿它就能验证签名真伪（不需要知道私钥也能验）。
	PublicKey *ecdsa.PublicKey
}

// Sign 使用 Authorization 头对 req 进行 SigV4a 签名。
// body 必须与实际发送的请求体完全一致；没有请求体时传 nil。
// 大白话：主流程——把请求誊写成标准格式（规范请求），拼出待签字符串，
// 再用从凭证"打磨"出的椭圆曲线私钥盖章，最后把章写进 Authorization 头。
// 【Go 语法】方法接收者 (s *SignerV4a)：函数名前挂上"属于谁"，
// s 就是调用时的那个签名器实例（signer.Sign(...) 里的 signer）；星号 *
// 表示接收者是指针，方法内部对请求的修改（写入标头等）能保留下来。
func (s *SignerV4a) Sign(req *http.Request, body []byte) (*ResultV4a, error) {
	// 第 0 步：参数体检——凭证（AccessKeyID/SecretAccessKey）和服务名缺了就报错。
	if err := s.validate(); err != nil {
		return nil, err
	}
	// 请求对象或其中的 URL 为空就无法签名；errors.New 创建带说明的错误。
	if req == nil || req.URL == nil {
		return nil, errors.New("sigv4a: 请求或 URL 不能为空")
	}
	// HTTP 方法（GET/POST…）必须明确，它占规范请求的第一行。
	if req.Method == "" {
		return nil, errors.New("sigv4a: 请求方法不能为空")
	}
	// Host（目标主机名）在规范标头里排第一位，必须有值才能签。
	// hostOf 来自 sigv4.go 的共享工具。
	if hostOf(req) == "" {
		return nil, errors.New("sigv4a: 无法确定 Host，请设置 req.Host 或 URL.Host")
	}
	// 【Go 语法】make：初始化 map/切片用。http.Header 是 map 类型，
	// nil map 只能读不能写，所以标头为空时要先造一个空的标头集合。
	if req.Header == nil {
		req.Header = make(http.Header)
	}

	// 问"假时钟"要当前时间（没装假时钟就用真实时间），并统一转成 UTC——
	// 全球任何时区算出的签名都一样，避免时差导致验签失败。
	// 【Go 语法】:= 是"声明并赋值"：左边是新变量，类型由右边推断出来。
	t := s.now()
	// amzDate：完整时刻（如 20150830T123600Z），占待签字符串第二行。
	amzDate := t.Format(amzDateFormat)
	// dateStamp：纯日期（如 20150830），进入凭证范围（限定密钥当天有效）。
	dateStamp := t.Format(shortDateFormat)
	// scope：凭证范围。注意 SigV4a 不含区域——区域信息在 X-Amz-Region-Set 标头里。
	scope := v4aCredentialScope(dateStamp, s.Service)

	// 负载哈希：调用方指定了就用指定的（如 UNSIGNED-PAYLOAD）；
	// 没指定就现场对请求体算 SHA-256 指纹（SHA256Hash 来自 sigv4.go）。
	payloadHash := s.PayloadHash
	if payloadHash == "" {
		payloadHash = SHA256Hash(body)
	}

	// SigV4a 使用 X-Amz-Region-Set 标头表达区域集合，并强制参与签名。
	// 大白话：通票上要印清楚"能进哪些园区"，这张清单本身也在被盖的章里，
	// 半路换清单就等于换了章，立刻验不过。
	req.Header.Set("X-Amz-Date", amzDate)
	// 写入区域集合（RegionSet 为空时 regionSet() 返回默认值 "*"）。
	req.Header.Set("X-Amz-Region-Set", s.regionSet())
	// 临时凭证（SessionToken 非空）时，令牌也要随请求发出并参与签名。
	if s.Credentials.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", s.Credentials.SessionToken)
	}

	// 生成规范标头（每行"小写标头名:压缩后的值"）和 SignedHeaders 名单
	// （buildCanonicalHeaders 来自 sigv4.go，两套协议共用同一套规则）。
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
		// 第 2 行：URI 编码后的路径，根路径就是 "/"（canonicalURI 来自 sigv4.go）。
		canonicalURI(req.URL),
		// 第 3 行：排序重编后的查询串（没有参数时为空行）。
		canonicalQuery,
		// 第 4 行：规范标头（每行 name:value，末尾多一个换行）。
		canonicalHeaders,
		// 第 5 行：参与签名的标头名清单，如 host;x-amz-date;x-amz-region-set。
		signedHeaders,
		// 第 6 行：请求体的 SHA-256 指纹。
		payloadHash,
	}, "\n")

	// 3. 待签字符串：算法、时间、凭证范围、规范请求的哈希——四行文本。
	// 大白话：先给"抄写件"（规范请求）按个指纹，再对指纹盖章，
	// 避免直接签超长原文；之后真正被私钥盖章的就是这段短文本。
	stringToSign := strings.Join([]string{
		// 第 1 行：算法标识，固定 AWS4-ECDSA-P256-SHA256。
		AlgorithmV4a,
		// 第 2 行：签名时刻 X-Amz-Date。
		amzDate,
		// 第 3 行：凭证范围（日期/服务/aws4_request，不含区域！）。
		scope,
		// 第 4 行：规范请求的 SHA-256 指纹。
		SHA256Hash([]byte(canonicalRequest)),
	}, "\n")

	// 4 & 5. 派生私钥并对待签字符串盖章（核心密码学步骤，见 signString）。
	// 返回值有三个：签名串、派生公钥、错误。
	signature, publicKey, err := s.signString(stringToSign)
	if err != nil {
		return nil, err
	}

	// 6. 写入 Authorization 头。
	// 【Go 语法】fmt.Sprintf：按模板拼字符串但不打印；%s 是字符串占位符，
	// 按顺序被后面的参数替换。协议对格式要求严格：
	// 算法名 Credential=密钥ID/凭证范围, SignedHeaders=标头名单, Signature=签名
	authorization := fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		AlgorithmV4a, s.Credentials.AccessKeyID, scope, signedHeaders, signature)
	// 把盖好的章写进请求头，随请求一起发给 AWS。
	req.Header.Set("Authorization", authorization)

	// 【Go 语法】返回 (&ResultV4a{...}, nil)：创建结果结构体并返回指针；
	// nil 表示"没有错误"。中间产物全部塞进回执单，方便学习与比对。
	return &ResultV4a{
		CanonicalRequest: canonicalRequest,
		CanonicalHeaders: canonicalHeaders,
		SignedHeaders:    signedHeaders,
		StringToSign:     stringToSign,
		Signature:        signature,
		Authorization:    authorization,
		PublicKey:        publicKey,
	}, nil
}

// Presign 将 SigV4a 签名信息写入查询字符串，生成预签名 URL。
// expires 为 URL 有效期，取值范围为 1 秒到 7 天。
// 大白话：把"门票信息"（凭证、时间、区域集合、有效期、签名）全部印在网址
// 查询串里，生成一条不需要请求头、谁拿着都能用、但一过期就作废的临时通行证；
// 典型用途：让浏览器直接下载私有存储桶里的文件。
func (s *SignerV4a) Presign(req *http.Request, expires time.Duration) (*ResultV4a, error) {
	// 参数体检与 Sign 相同：缺密钥/服务名直接报错。
	if err := s.validate(); err != nil {
		return nil, err
	}
	// 请求或 URL 为空、方法为空、Host 缺失，都没法生成有效的预签名 URL。
	if req == nil || req.URL == nil {
		return nil, errors.New("sigv4a: 请求或 URL 不能为空")
	}
	if req.Method == "" {
		return nil, errors.New("sigv4a: 请求方法不能为空")
	}
	if hostOf(req) == "" {
		return nil, errors.New("sigv4a: 无法确定 Host，请设置 req.Host 或 URL.Host")
	}

	// 【Go 语法】time.Duration 是"时长"类型；expires/time.Second 是时长除以
	// 时长，得到纯数字（多少秒），int64(...) 再明确转成 64 位整数。
	seconds := int64(expires / time.Second)
	// 有效期必须在 1 秒到 7 天（maxPresignExpires=604800 秒，来自 sigv4.go）之间。
	if seconds < 1 || seconds > maxPresignExpires {
		return nil, fmt.Errorf("sigv4a: 预签名有效期必须在 1 秒到 7 天之间，当前为 %s", expires)
	}

	// 与 Sign 一样：取时间、拼两种格式、算凭证范围（不含区域）。
	t := s.now()
	amzDate := t.Format(amzDateFormat)
	dateStamp := t.Format(shortDateFormat)
	scope := v4aCredentialScope(dateStamp, s.Service)

	// 解析 URL 现有查询串成 map（键 -> 值列表），稍后往里追加认证参数。
	// 【Go 语法】url.Values 本质是 map[string][]string：同名参数可有多个值。
	query, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("sigv4a: 解析查询字符串失败: %w", err)
	}

	// 认证信息统一放在查询参数中，移除可能冲突的同名标头。
	// 大白话：既然门票全印在网址上，身上旧的同名贴纸（标头）必须撕掉，
	// 否则出现"两个时间戳/两份区域清单"，服务器不知道该信哪一个。
	// 【Go 语法】Header.Del：按名字删除标头。
	if req.Header != nil {
		req.Header.Del("Authorization")
		req.Header.Del("X-Amz-Date")
		req.Header.Del("X-Amz-Region-Set")
		req.Header.Del("X-Amz-Security-Token")
	}
	// 删完冲突标头再生成规范标头与名单（此时只剩 host 等非认证标头）。
	canonicalHeaders, signedHeaders := buildCanonicalHeaders(req)

	// 除 X-Amz-Signature 外，认证参数都要参与规范查询串的计算。
	// 【Go 语法】Set 是"放入/覆盖"：把认证参数逐个塞进查询参数 map，
	// 之后统一重新编码、排序，一起参与签名。
	query.Set("X-Amz-Algorithm", AlgorithmV4a)
	// 凭证：密钥 ID + 凭证范围（斜杠连接），服务器据此选钥匙并限定有效范围。
	query.Set("X-Amz-Credential", s.Credentials.AccessKeyID+"/"+scope)
	// 签名时刻。
	query.Set("X-Amz-Date", amzDate)
	// 有效期秒数；strconv.FormatInt 把整数转成十进制字符串。
	query.Set("X-Amz-Expires", strconv.FormatInt(seconds, 10))
	// SigV4a 特有：区域集合放查询参数（对比 SigV4 没有这一项）。
	query.Set("X-Amz-Region-Set", s.regionSet())
	// 参与签名的标头名单（预签名同样要签标头，不只是查询串）。
	query.Set("X-Amz-SignedHeaders", signedHeaders)
	// 临时凭证的令牌也要放进查询串。
	if s.Credentials.SessionToken != "" {
		query.Set("X-Amz-Security-Token", s.Credentials.SessionToken)
	}
	// 把（含认证参数的）查询 map 重新编码排序成规范查询串（encodeQuery 来自 sigv4.go）。
	canonicalQuery := encodeQuery(query)

	// 预签名不针对具体请求体，负载哈希默认用"空内容的指纹"SHA256Hash(nil)；
	// 调用方也可用 PayloadHash 指定（如 UNSIGNED-PAYLOAD）。
	payloadHash := s.PayloadHash
	if payloadHash == "" {
		payloadHash = SHA256Hash(nil)
	}

	// 1. 规范请求：六行结构与 Sign 完全一致，只是查询串换成了含认证参数的版本。
	canonicalRequest := strings.Join([]string{
		// 第 1 行：HTTP 方法。
		req.Method,
		// 第 2 行：URI 编码后的路径。
		canonicalURI(req.URL),
		// 第 3 行：含认证参数的规范查询串。
		canonicalQuery,
		// 第 4 行：规范标头（预签名通常只剩 host）。
		canonicalHeaders,
		// 第 5 行：签名标头名单。
		signedHeaders,
		// 第 6 行：负载哈希（空内容指纹或调用方指定值）。
		payloadHash,
	}, "\n")

	// 3. 待签字符串：算法、时刻、凭证范围、规范请求指纹——四行，与 Sign 相同。
	stringToSign := strings.Join([]string{
		// 第 1 行：算法标识 AWS4-ECDSA-P256-SHA256。
		AlgorithmV4a,
		// 第 2 行：签名时刻。
		amzDate,
		// 第 3 行：凭证范围（不含区域）。
		scope,
		// 第 4 行：规范请求的 SHA-256 指纹。
		SHA256Hash([]byte(canonicalRequest)),
	}, "\n")

	// 4 & 5. 派生私钥并盖 ECDSA 章（见 signString）。
	signature, publicKey, err := s.signString(stringToSign)
	if err != nil {
		return nil, err
	}

	// 把签名作为最后一个查询参数 X-Amz-Signature 追加到网址末尾——
	// 注意它自身不参与签名（协议规定排除），否则会"自己签自己"死循环。
	req.URL.RawQuery = canonicalQuery + "&X-Amz-Signature=" + signature

	// 回执单：PresignedURL 是最终成品网址；其余中间产物供学习比对。
	return &ResultV4a{
		CanonicalRequest: canonicalRequest,
		CanonicalHeaders: canonicalHeaders,
		SignedHeaders:    signedHeaders,
		StringToSign:     stringToSign,
		Signature:        signature,
		PresignedURL:     req.URL.String(),
		PublicKey:        publicKey,
	}, nil
}

// validate 是签名前的"体检员"：AccessKeyID、SecretAccessKey、Service 三项
// 缺一不可，缺了就返回错误、终止签名，避免带着不完整配置算出无效签名。
// 注意与 SigV4 不同：这里不检查 Region——SigV4a 没有单一区域概念，
// 区域集合 RegionSet 允许为空（空时自动用 "*" 表示全部区域）。
func (s *SignerV4a) validate() error {
	// 密钥对（ID + 秘密密钥）必须成对出现，任一为空都无法派生私钥。
	if s.Credentials.AccessKeyID == "" || s.Credentials.SecretAccessKey == "" {
		return errors.New("sigv4a: AccessKeyID 和 SecretAccessKey 不能为空")
	}
	// 服务名要写进凭证范围（iam/s3…），不能为空。
	if s.Service == "" {
		return errors.New("sigv4a: Service 不能为空")
	}
	// 走到这里说明全部合格，返回 nil——Go 用 nil 表示"没有错误"。
	return nil
}

// regionSet 返回签名有效的区域集合：配置了就用配置值；
// 没配置默认返回 "*"，表示"全球所有区域都认这张章"。
// 【Go 语法】小写开头的方法是"包内私有"：只供本包内部调用。
func (s *SignerV4a) regionSet() string {
	if s.RegionSet != "" {
		return s.RegionSet
	}
	return "*"
}

// now 返回"当前时刻"：装了假时钟（Now 字段）就用假时钟，否则用真实时间。
// 统一调用 .UTC() 转成协调世界时——签名对时间极其敏感，全球必须用同一只钟。
func (s *SignerV4a) now() time.Time {
	// s.Now != nil 判断调用方是否提供了自定义的取时函数（假时钟）。
	if s.Now != nil {
		return s.Now().UTC()
	}
	// 默认走系统真实时间。
	return time.Now().UTC()
}

// signString 用派生出的 ECDSA P-256 私钥对 SHA-256(stringToSign) 签名，
// 输出 ASN.1 DER 编码的小写十六进制字符串。
// 大白话：这是"盖章车间"，四道工序：
//  1. 先从 AWS 凭证打磨出一把椭圆曲线私钥（KDF，见 deriveV4aPrivateKey）；
//  2. 把待签字符串压成 32 字节指纹（SHA-256）；
//  3. 用私钥对指纹盖 ECDSA 章——盖章时算法内部会"撒随机闪粉"（随机数 nonce），
//     所以同一内容每次盖出的章面都不一样，这是 ECDSA 的特性，不是 bug；
//  4. 把章面（两个大数 r、s）打包成标准格式（ASN.1 DER）再转十六进制字符串。
//
// 【Go 语法】ASN.1 DER 是一种"标准化打包格式"：规定先放什么、长度怎么写，
// 让不同语言实现的程序都能拆开同一个包裹。
func (s *SignerV4a) signString(stringToSign string) (string, *ecdsa.PublicKey, error) {
	// 第 1 步：从凭证派生 ECDSA 私钥（KeyID 也参与派生，不只是秘密密钥）。
	privateKey, err := deriveV4aPrivateKey(s.Credentials.AccessKeyID, s.Credentials.SecretAccessKey)
	if err != nil {
		return "", nil, err
	}

	// 第 2 步：把待签字符串压成 32 字节指纹。
	// 【Go 语法】sha256.Sum256 返回定长数组（[32]byte），不是切片。
	digest := sha256.Sum256([]byte(stringToSign))
	// 第 3 步：盖 ECDSA 章。SignASN1 直接产出 ASN.1 DER 编码的签名；
	// rand.Reader 是密码学安全随机源（"闪粉罐"）；digest[:] 把数组切成切片传入。
	derSignature, err := ecdsa.SignASN1(rand.Reader, privateKey, digest[:])
	if err != nil {
		return "", nil, fmt.Errorf("sigv4a: ECDSA 签名失败: %w", err)
	}
	// 第 4 步：签名转十六进制字符串；同时把私钥对应的公钥（公章拓印）一并带回。
	// 【Go 语法】&privateKey.PublicKey 取结构体字段的地址（指针）。
	return hex.EncodeToString(derSignature), &privateKey.PublicKey, nil
}

// deriveV4aPrivateKey 按 SigV4a 规范从 AWS 凭证派生 ECDSA P-256 私钥。
// 大白话：AWS 的秘密密钥是"钥匙坯子"，不能直接当椭圆曲线私钥用；
// KDF（Key Derivation Function，密钥派生函数）像一台"打磨机"：
// 坯子进去，按固定工艺反复加工（HMAC-SHA256），出来的就是一根符合
// 椭圆曲线尺寸要求的"真钥匙"（大整数 d）。
//
// 为什么有 +1 和重试？椭圆曲线规定私钥必须落在 1 到 阶n-1 之间。
// 规范取了个保守门槛：打磨出的数 c 只要不超过 n-2，就令私钥 d = c+1
// （保证 d 至少是 1，且留出安全余量）；超标就换个"计数器"重磨，
// 最多 254 次，还不行就放弃报错。
//
// 使用 NIST SP 800-108 计数器模式 KDF（PRF 为 HMAC-SHA256），固定输入为：
//
//	0x00000001 || "AWS4-ECDSA-P256-SHA256" || 0x00 || AccessKeyID || counter(1 字节) || 0x00000100
//
// HMAC 密钥为 "AWS4A" + SecretAccessKey。KDF 输出的 256 位整数记为 c：
// 若 c <= n-2，则私钥 k = c+1；否则 counter 递增后重试。
//
// 【Go 语法】0x 开头的数字是十六进制字面量；|| 在这里表示"字节串首尾相接"。
func deriveV4aPrivateKey(accessKeyID, secretAccessKey string) (*ecdsa.PrivateKey, error) {
	// 参数体检：两个密钥成分缺一不可。
	if accessKeyID == "" || secretAccessKey == "" {
		return nil, errors.New("sigv4a: AccessKeyID 和 SecretAccessKey 不能为空")
	}

	// HMAC 的钥匙 = "AWS4A" 前缀 + 秘密密钥（相当于先给坯子盖个专用钢印）。
	keyMaterial := []byte(v4aSecretPrefix + secretAccessKey)
	// 取 P-256 椭圆曲线（SigV4a 规定必须用这条曲线）。
	curve := elliptic.P256()
	// N 是曲线的"阶"——一个天文数字，规定私钥必须小于它。
	order := curve.Params().N
	// 门槛 limit = n-2。【Go 语法】big.Int 是大整数类型；new(big.Int).Sub(a, b)
	// 表示新建一个大数并计算 a-b——大数的加减乘除都要用专门方法，不能用 + - 号。
	limit := new(big.Int).Sub(order, big.NewInt(2))

	// 【Go 语法】for 循环：counter 从 1 数到 254，每轮换一个"计数器"重磨一次。
	for counter := 1; counter <= v4aMaxKeyCounter; counter++ {
		// 逐字节拼装 KDF 的"固定输入"（按配方单把六段材料首尾相接）：
		// 【Go 语法】make([]byte, 0, n)：造一个长度 0、容量 n 的字节切片；
		// append 把元素追加到切片尾部（容量不够时自动扩容）。
		fixedInput := make([]byte, 0, 32+len(accessKeyID))
		// 第 1 段：4 字节的 0x00000001——计数器模式 KDF 的固定序号 [i]_2。
		fixedInput = append(fixedInput, 0x00, 0x00, 0x00, 0x01) // [i]_2，计数器固定为 1
		// 第 2 段：标签字符串 "AWS4-ECDSA-P256-SHA256"（... 表示逐字节展开追加）。
		fixedInput = append(fixedInput, v4aKeyDerivationLabel...)
		// 第 3 段：1 个 0x00，分隔"标签"与"上下文"。
		fixedInput = append(fixedInput, 0x00) // Label 与 Context 的分隔符
		// 第 4 段：上下文 = AccessKeyID（让不同账号磨出不同的钥匙）。
		fixedInput = append(fixedInput, accessKeyID...)
		// 第 5 段：本轮计数器（1 字节）；byte(counter) 把整数转成单字节。
		fixedInput = append(fixedInput, byte(counter))
		// 第 6 段：0x00000100 = 256，声明要输出的位数 [L]_2（共 4 字节）。
		fixedInput = append(fixedInput, 0x00, 0x00, 0x01, 0x00) // [L]_2：256 位

		// 用 HMAC-SHA256 对配方单打磨，得到 32 字节结果，再"解读"成大整数 c。
		// 【Go 语法】SetBytes 把字节序列当成二进制大整数读进来。
		c := new(big.Int).SetBytes(HMACSHA256(keyMaterial, fixedInput))
		// Cmp 比较：返回 -1/0/1。c > n-2 说明尺寸超标，这件废品扔掉，
		// continue 跳入下一轮换计数器重磨。
		if c.Cmp(limit) > 0 {
			continue // c > n-2，换下一个 counter
		}

		// 合格：私钥 d = c + 1（保证 d ≥ 1 且 < n，是合法的曲线标量）。
		d := new(big.Int).Add(c, big.NewInt(1))
		// 装配私钥结构体：字段 D 就是那个大整数私钥。
		// 【Go 语法】&ecdsa.PrivateKey{D: d}：创建结构体并取其指针。
		privateKey := &ecdsa.PrivateKey{D: d}
		// 标明这把钥匙属于哪条曲线（签名验签时都要用到）。
		privateKey.Curve = curve
		// 由私钥推公钥：d × 基点 G 得到曲线上的点 (X, Y)——"盖章人的公章拓印"。
		// ScalarBaseMult 是椭圆曲线标量乘法；【Go 语法】多返回值可一次赋给两个变量。
		privateKey.X, privateKey.Y = curve.ScalarBaseMult(d.Bytes())
		// 修成正果，返回私钥。
		return privateKey, nil
	}

	// 254 次都没磨出合格钥匙（概率极低），只能报错。
	return nil, errors.New("sigv4a: 无法从凭证派生有效的 ECDSA 私钥")
}

// v4aCredentialScope 拼出 SigV4a 的"凭证范围"：日期/服务/aws4_request 三段
// 用斜杠相连，如 20150830/service/aws4_request。
// 大白话：给钥匙刻上"仅限 8 月 30 日、IAM 服务使用"的刻痕——派生出的
// 签名离开这个范围就失效，缩小了密钥泄露的影响面。
// 与 SigV4（sigv4.go 的 credentialScope）对比：这里没有第二段"区域"——
// SigV4a 的区域信息放在 X-Amz-Region-Set 标头/查询参数里，不进凭证范围。
func v4aCredentialScope(dateStamp, service string) string {
	// strings.Join 把三段字符串用 "/" 连接（aws4Request 常量来自 sigv4.go）。
	return strings.Join([]string{dateStamp, service, aws4Request}, "/")
}
