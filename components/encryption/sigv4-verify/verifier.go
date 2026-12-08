package main

// 文件导读：本文件是"验签端"的全部代码 —— 完全手写，不依赖官方库。
//
// 验签的本质只有一句话：拿请求里现有的材料，按签名方同样的规则重算一遍签名，
// 再和请求携带的签名做常量时间比对。整条链路：
//
//	解析 Authorization / X-Amz-* → 校验时间窗与凭证范围
//	→ 重建规范请求（Canonical Request）
//	→ 重算待签字符串（String to Sign）
//	→ 四连派生签名密钥 → hmac.Equal 常量时间比对
//
// 为什么要自己写：签发方是 AWS 官方库，行为稳定且有官方测试背书；验签方自己写，
// 才能把「允许多大时间偏差」「只接受哪个 region/service」「必须签哪些头」
// 这些安全策略完全握在自己手里。官方库没有提供验签 API，这一步也必须自己来。
//
// ⚠️ 三个最容易踩的坑（都已在本文件处理）：
//   1. 查询串必须「先逐项 URI 编码，再按编码后的字符串排序」，不能先排序后编码。
//      'a/b' 编码成 a%2Fb，'a-b' 不变；'/' 排在 '-' 后，但 '%' 排在 '-' 前，
//      两种顺序结果不同。官方 v1.2.2 修的就是这个 bug。
//   2. Host 头：net/http 服务端会把 Host 从 Header 挪到 req.Host，必须回退读取。
//   3. 预签名 URL 模式下 X-Amz-Date / X-Amz-Security-Token 不在头里而在查询串里，
//      且规范请求要排除 X-Amz-Signature 本身。

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	verifyAlgorithm    = "AWS4-HMAC-SHA256"
	verifyTimeFormat   = "20060102T150405Z"
	verifyShortTimeFmt = "20060102"
)

var errSignatureMismatch = errors.New("sigv4 verify: signature mismatch")

// VerifyConfig 是验签策略。所有字段都是安全边界，按需收紧。
type VerifyConfig struct {
	// 与签发方共享的密钥。注意：真实系统里不要把它写死在源码里。
	SecretAccessKey string

	// 只接受这个 service / region 签出来的请求，防止跨服务重放签名。
	Service, Region string

	// 允许的最大时钟偏差，0 表示默认 5 分钟；负数表示不做时间窗检查。
	MaxSkew time.Duration

	// 注入当前时间，方便单测复现固定时间向量。留空取 time.Now()。
	Now func() time.Time

	// X-Amz-Date 的解析格式。留空用 "20060102T150405Z"。
	// 官方的 CanonicalTimeFormat 选项（如 CodeCommit 用 "20060102T150405"）需在此对应。
	TimeFormat string

	// S3 等服务的签名不做路径二次转义，需与签发方选项保持一致。
	DisableDoublePathEscape bool
}

// VerifyResult 是验签通过后提取出的身份与上下文，可直接喂给下游鉴权。
type VerifyResult struct {
	AccessKeyID     string
	SignTime        time.Time
	CredentialScope string
	SignedHeaders   []string
	PayloadHash     string
	QueryMode       bool // true 表示预签名 URL（签名在查询串里）
}

// authInfo 是从请求里抠出来的签名材料，屏蔽了 Header/Query 两种传输方式的差异。
type authInfo struct {
	accessKeyID   string
	scope         string
	signedHeaders string
	signatureHex  string
	amzDate       string
	queryMode     bool
	expires       time.Duration // 预签名 URL 的 X-Amz-Expires，0 表示未提供
}

// VerifyRequest 是验签主入口。
//
// body 必须是服务端实际收到的请求体原始字节（签名方对它取了 SHA-256）：
//   - 传 nil：表示签名时用了 UNSIGNED-PAYLOAD 哨兵；
//   - 传 []byte{} 或具体字节：按内容计算 SHA-256。
//
// 如果请求头里有 X-Amz-Content-Sha256（S3 常见），则以头里的值为准，忽略 body 参数。
func VerifyRequest(cfg VerifyConfig, req *http.Request, body []byte) (VerifyResult, error) {
	var out VerifyResult
	if req == nil || req.URL == nil {
		return out, errors.New("sigv4 verify: nil request")
	}

	info, err := extractAuth(req)
	if err != nil {
		return out, err
	}

	// ---- 1. 解析时间并做重放窗口检查 ----
	timeFormat := cfg.TimeFormat
	if timeFormat == "" {
		timeFormat = verifyTimeFormat
	}
	signTime, err := time.Parse(timeFormat, info.amzDate)
	if err != nil {
		return out, fmt.Errorf("sigv4 verify: bad X-Amz-Date %q: %w", info.amzDate, err)
	}

	now := time.Now().UTC()
	if cfg.Now != nil {
		now = cfg.Now().UTC()
	}
	maxSkew := cfg.MaxSkew
	if maxSkew == 0 {
		maxSkew = 5 * time.Minute
	}
	if maxSkew > 0 {
		skew := now.Sub(signTime)
		if skew < 0 {
			skew = -skew
		}
		if skew > maxSkew {
			return out, fmt.Errorf("sigv4 verify: stale signature, skew %s > %s", skew, maxSkew)
		}
	}

	// 预签名 URL 有独立的过期语义：X-Amz-Date + X-Amz-Expires。
	// 不能只靠上面的通用时间窗 —— 否则一个 60 秒的 URL 会被多放行 4 分钟。
	if info.queryMode && info.expires > 0 && now.After(signTime.Add(info.expires)) {
		return out, fmt.Errorf("sigv4 verify: presigned URL expired: signed %s, expires %s, now %s",
			info.amzDate, info.expires, now.Format(verifyTimeFormat))
	}

	// ---- 2. 校验凭证范围：日期 / region / service / 终止符 ----
	scopeParts := strings.Split(info.scope, "/")
	if len(scopeParts) != 4 || scopeParts[3] != "aws4_request" {
		return out, fmt.Errorf("sigv4 verify: bad credential scope %q", info.scope)
	}
	if scopeParts[0] != signTime.Format(verifyShortTimeFmt) {
		return out, fmt.Errorf("sigv4 verify: scope date %q != signing date %q", scopeParts[0], signTime.Format(verifyShortTimeFmt))
	}
	if scopeParts[1] != cfg.Region || scopeParts[2] != cfg.Service {
		return out, fmt.Errorf("sigv4 verify: scope %q not accepted for %s/%s", info.scope, cfg.Region, cfg.Service)
	}

	// ---- 3. 重建规范头 ----
	names := strings.Split(info.signedHeaders, ";")
	hasHost := false
	for i, n := range names {
		names[i] = strings.ToLower(strings.TrimSpace(n))
		if names[i] == "host" {
			hasHost = true
		}
	}
	if !hasHost {
		return out, errors.New("sigv4 verify: host must be a signed header")
	}

	var canonHeaders strings.Builder
	for _, name := range names {
		if name == "" {
			continue
		}
		values := req.Header.Values(name)
		// net/http 服务端把 Host 从 Header 移到了 req.Host，这里必须回退。
		if name == "host" && len(values) == 0 {
			host := req.Host
			if host == "" {
				host = req.URL.Host
			}
			values = []string{host}
		}
		if len(values) == 0 {
			return out, fmt.Errorf("sigv4 verify: signed header %q missing", name)
		}
		trimmed := make([]string, len(values))
		for i, v := range values {
			trimmed[i] = strings.TrimSpace(v) // 官方同样对每个值做 TrimSpace
		}
		canonHeaders.WriteString(name)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(strings.Join(trimmed, ",")) // 多值头用逗号拼接
		canonHeaders.WriteByte('\n')
	}

	// ---- 4. 重建规范路径（默认做二次转义，与官方默认一致）----
	canonPath := req.URL.EscapedPath()
	if canonPath == "" {
		canonPath = "/"
	}
	if !cfg.DisableDoublePathEscape {
		canonPath = awsURLEncode(canonPath)
	}

	// ---- 5. 重建规范查询串（编码后排序；排除 X-Amz-Signature 本身）----
	query := req.URL.Query()
	if info.queryMode {
		query.Del("X-Amz-Signature")
	}
	canonQuery := encodeCanonicalQuery(query)

	// ---- 6. 负载哈希 ----
	payloadHash := req.Header.Get("X-Amz-Content-Sha256")
	if payloadHash == "" {
		if body == nil {
			payloadHash = "UNSIGNED-PAYLOAD"
		} else {
			payloadHash = sha256Hex(body)
		}
	}

	// ---- 7. 规范请求 → 待签字符串 ----
	canonicalRequest := strings.Join([]string{
		req.Method,
		canonPath,
		canonQuery,
		canonHeaders.String(),
		info.signedHeaders,
		payloadHash,
	}, "\n")

	stringToSign := strings.Join([]string{
		verifyAlgorithm,
		info.amzDate,
		info.scope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	// ---- 8. 四连派生签名密钥并重算签名 ----
	key := hmacSHA256([]byte("AWS4"+cfg.SecretAccessKey), []byte(scopeParts[0]))
	key = hmacSHA256(key, []byte(scopeParts[1]))
	key = hmacSHA256(key, []byte(scopeParts[2]))
	key = hmacSHA256(key, []byte("aws4_request"))
	expected := hmacSHA256(key, []byte(stringToSign))

	provided, err := hex.DecodeString(info.signatureHex)
	if err != nil {
		return out, fmt.Errorf("sigv4 verify: signature is not hex: %w", err)
	}

	// 常量时间比对：避免通过比较耗时逐字节猜出正确签名。
	if !hmac.Equal(expected, provided) {
		return out, errSignatureMismatch
	}

	return VerifyResult{
		AccessKeyID:     info.accessKeyID,
		SignTime:        signTime,
		CredentialScope: info.scope,
		SignedHeaders:   names,
		PayloadHash:     payloadHash,
		QueryMode:       info.queryMode,
	}, nil
}

// VerifyRequestAndRestoreBody 是给 HTTP 中间件用的便捷版本：
// 读走 Body 验签后再把它塞回去，下游 handler 仍能正常读请求体。
func VerifyRequestAndRestoreBody(cfg VerifyConfig, req *http.Request) (VerifyResult, error) {
	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(req.Body)
		if err != nil {
			return VerifyResult{}, fmt.Errorf("sigv4 verify: read body: %w", err)
		}
		_ = req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	return VerifyRequest(cfg, req, body)
}

// extractAuth 统一处理 Header 签名和 Query 预签名两种传输方式。
func extractAuth(req *http.Request) (authInfo, error) {
	var info authInfo

	if auth := req.Header.Get("Authorization"); auth != "" {
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) != 2 || parts[0] != verifyAlgorithm {
			return info, fmt.Errorf("sigv4 verify: unsupported authorization scheme %q", auth)
		}
		fields := make(map[string]string, 3)
		for _, pair := range strings.Split(parts[1], ", ") {
			k, v, ok := strings.Cut(pair, "=")
			if !ok {
				return info, fmt.Errorf("sigv4 verify: malformed authorization field %q", pair)
			}
			fields[k] = v
		}
		var ok bool
		info.accessKeyID, info.scope, ok = splitCredential(fields["Credential"])
		if !ok {
			return info, fmt.Errorf("sigv4 verify: bad Credential %q", fields["Credential"])
		}
		info.signedHeaders = fields["SignedHeaders"]
		info.signatureHex = fields["Signature"]
		info.amzDate = req.Header.Get("X-Amz-Date")
		if info.amzDate == "" {
			return info, errors.New("sigv4 verify: missing X-Amz-Date header")
		}
		if info.signedHeaders == "" || info.signatureHex == "" {
			return info, errors.New("sigv4 verify: incomplete Authorization header")
		}
		return info, nil
	}

	// 没有 Authorization 头，尝试预签名 URL（签名在查询串里）。
	query := req.URL.Query()
	if query.Get("X-Amz-Algorithm") != verifyAlgorithm {
		return info, errors.New("sigv4 verify: missing Authorization header or X-Amz-Signature parameter")
	}
	var ok bool
	info.accessKeyID, info.scope, ok = splitCredential(query.Get("X-Amz-Credential"))
	if !ok {
		return info, fmt.Errorf("sigv4 verify: bad X-Amz-Credential %q", query.Get("X-Amz-Credential"))
	}
	info.signedHeaders = query.Get("X-Amz-SignedHeaders")
	info.signatureHex = query.Get("X-Amz-Signature")
	info.amzDate = query.Get("X-Amz-Date")
	info.queryMode = true
	if info.signedHeaders == "" || info.signatureHex == "" || info.amzDate == "" {
		return info, errors.New("sigv4 verify: incomplete presigned query parameters")
	}
	// MinIO / S3 预签名 URL 必带 X-Amz-Expires。缺失时退化为只做通用时间窗检查。
	if raw := query.Get("X-Amz-Expires"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 {
			return info, fmt.Errorf("sigv4 verify: bad X-Amz-Expires %q", raw)
		}
		info.expires = time.Duration(n) * time.Second
	}
	return info, nil
}

// splitCredential 把 "AKID/20260808/us-east-1/s3/aws4_request" 拆成 AKID 和 scope。
func splitCredential(credential string) (akid, scope string, ok bool) {
	parts := strings.Split(credential, "/")
	if len(parts) != 5 || parts[0] == "" || parts[4] != "aws4_request" {
		return "", "", false
	}
	return parts[0], strings.Join(parts[1:], "/"), true
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// awsURLEncode 按 AWS 规则转义路径：除 A-Z a-z 0-9 - _ . ~ / 外全部百分号编码，
// 十六进制字母大写。注意 '/' 保留，这与查询串编码不同。
func awsURLEncode(s string) string {
	const upperHex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' || c == '/' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperHex[c>>4])
		b.WriteByte(upperHex[c&0x0F])
	}
	return b.String()
}

// encodeCanonicalQuery 实现 SigV4 规范查询串：逐项编码 → 按编码后的 key/value 排序。
func encodeCanonicalQuery(query url.Values) string {
	type pair struct{ k, v string }
	params := make([]pair, 0, len(query))
	for key, values := range query {
		encodedKey := encodeQueryComponent(key)
		for _, value := range values {
			params = append(params, pair{encodedKey, encodeQueryComponent(value)})
		}
	}
	sort.Slice(params, func(i, j int) bool {
		if params[i].k != params[j].k {
			return params[i].k < params[j].k
		}
		return params[i].v < params[j].v
	})

	var b strings.Builder
	for i, p := range params {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String()
}

// encodeQueryComponent 与官方一致：url.QueryEscape 再把 '+' 换成 "%20"，
// 保证空格编码为 %20 而不是 +（后者会被服务端解成空格以外的含义）。
func encodeQueryComponent(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}
