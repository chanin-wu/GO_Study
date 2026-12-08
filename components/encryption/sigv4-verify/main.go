package main

// 文件导读：本文件是整个方案的演示入口，"跑给看"。
//
// 演示三件事：
//   1. 官方库签发一个 Header 签名请求 → 自写验签器通过；
//   2. 官方库签发一个预签名 URL（签名在查询串）→ 自写验签器通过；
//   3. 故意篡改请求 / 换密钥 / 超时间窗 → 自写验签器全部拒绝。
//
// 固定了签名时间（2013-08-01），所以每次运行输出一致，便于对照调试。
// 想看签名每一步的中间值，可以打开 verifier.go 里的注释逐行 println。

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	authv4 "github.com/aws/smithy-go/aws-http-auth/v4"
)

const (
	demoAKID   = "AKIDEXAMPLE"
	demoSecret = "SECRET"
	demoRegion = "us-east-1"
	demoSvc    = "s3"
)

var fixedTime = time.Date(2013, 8, 1, 0, 0, 0, 0, time.UTC)

func demoSignConfig() SignConfig {
	return SignConfig{
		AccessKeyID:     demoAKID,
		SecretAccessKey: demoSecret,
		Service:         demoSvc,
		Region:          demoRegion,
		Time:            fixedTime,
	}
}

func demoVerifyConfig() VerifyConfig {
	return VerifyConfig{
		SecretAccessKey: demoSecret,
		Service:         demoSvc,
		Region:          demoRegion,
		Now:             func() time.Time { return fixedTime },
	}
}

func payloadHashOf(body string) []byte {
	s := sha256.Sum256([]byte(body))
	return s[:]
}

func main() {
	// 带参数时进入"验证给定 URL"模式；不带参数则跑三段演示。
	if len(os.Args) > 1 {
		runCLI(os.Args[1:])
		return
	}

	fmt.Println("=== SigV4：官方签发 + 自写验签 ===")
	fmt.Printf("官方依赖: github.com/aws/smithy-go/aws-http-auth v1.2.2（只使用 sigv4，不含 sigv4a）\n\n")

	demoHeaderSignature()
	demoPresignedURL()
	demoRejections()
}

// demoHeaderSignature 演示最常见的 Authorization 头签名。
func demoHeaderSignature() {
	fmt.Println("--- ① Header 签名 ---")

	body := `{"hello":"sigv4"}`
	req, err := http.NewRequest(http.MethodPost,
		"https://examplebucket.s3.amazonaws.com/report.txt?k=a-b&k=a%2Fb",
		bytes.NewReader([]byte(body)))
	if err != nil {
		panic(err)
	}
	req.Header.Set("Content-Type", "application/json")

	// 签发：完全交给官方库。显式给 PayloadHash，保证和验签端一致。
	cfg := demoSignConfig()
	cfg.PayloadHash = payloadHashOf(body)
	if err := SignWithOfficial(req, cfg); err != nil {
		panic(err)
	}

	fmt.Println("Authorization:", req.Header.Get("Authorization"))
	fmt.Println("X-Amz-Date   :", req.Header.Get("X-Amz-Date"))
	fmt.Println("SignedHeaders:", req.Header.Get("Host"), "/", req.Header.Get("X-Amz-Date"))

	// 验签：自己写的那几十行。
	res, err := VerifyRequest(demoVerifyConfig(), req, []byte(body))
	if err != nil {
		fmt.Println("验签失败:", err)
		return
	}
	fmt.Printf("验签通过 ✅ AKID=%s Scope=%s Hash=%s\n\n",
		res.AccessKeyID, res.CredentialScope, truncate(res.PayloadHash, 16))
}

// demoPresignedURL 演示签名放在查询串里的预签名 URL。
func demoPresignedURL() {
	fmt.Println("--- ② 预签名 URL（Query 签名）---")

	req, err := http.NewRequest(http.MethodGet,
		"https://examplebucket.s3.amazonaws.com/report.txt?version=2", nil)
	if err != nil {
		panic(err)
	}

	cfg := demoSignConfig()
	cfg.SignatureType = authv4.SignatureTypeQueryString
	if err := SignWithOfficial(req, cfg); err != nil {
		panic(err)
	}

	q := req.URL.Query()
	fmt.Println("X-Amz-Credential :", q.Get("X-Amz-Credential"))
	fmt.Println("X-Amz-SignedHeaders:", q.Get("X-Amz-SignedHeaders"))
	fmt.Println("X-Amz-Signature  :", truncate(q.Get("X-Amz-Signature"), 32))

	res, err := VerifyRequest(demoVerifyConfig(), req, nil) // nil body → UNSIGNED-PAYLOAD
	if err != nil {
		fmt.Println("验签失败:", err)
		return
	}
	fmt.Printf("验签通过 ✅ QueryMode=%v AKID=%s\n\n", res.QueryMode, res.AccessKeyID)
}

// demoRejections 证明验签器不是在"无脑返回 true"。
func demoRejections() {
	fmt.Println("--- ③ 篡改与异常必须被拒绝 ---")

	type mutation struct {
		name string
		apply func(*http.Request)
		cfg  VerifyConfig
		body []byte
	}

	baseBody := "original"
	newSigned := func() *http.Request {
		req, err := http.NewRequest(http.MethodPost,
			"https://examplebucket.s3.amazonaws.com/a/b?x=1",
			strings.NewReader(baseBody))
		if err != nil {
			panic(err)
		}
		cfg := demoSignConfig()
		cfg.PayloadHash = payloadHashOf(baseBody)
		if err := SignWithOfficial(req, cfg); err != nil {
			panic(err)
		}
		return req
	}

	mutations := []mutation{
		{
			name: "请求体被篡改",
			apply: func(r *http.Request) {},
			cfg:  demoVerifyConfig(),
			body: []byte("tampered"),
		},
		{
			name: "查询参数被篡改",
			apply: func(r *http.Request) {
				r.URL.RawQuery = "x=2"
			},
			cfg:  demoVerifyConfig(),
			body: []byte(baseBody),
		},
		{
			name: "换了错误的密钥",
			apply: func(r *http.Request) {},
			cfg: VerifyConfig{
				SecretAccessKey: "WRONG",
				Service:         demoSvc,
				Region:          demoRegion,
				Now:             func() time.Time { return fixedTime },
			},
			body: []byte(baseBody),
		},
		{
			name: "签名已过期（超出时间窗）",
			apply: func(r *http.Request) {},
			cfg: VerifyConfig{
				SecretAccessKey: demoSecret,
				Service:         demoSvc,
				Region:          demoRegion,
				Now:             func() time.Time { return fixedTime.Add(10 * time.Minute) },
			},
			body: []byte(baseBody),
		},
		{
			name: "Region 不匹配",
			apply: func(r *http.Request) {},
			cfg: VerifyConfig{
				SecretAccessKey: demoSecret,
				Service:         demoSvc,
				Region:          "eu-west-1",
				Now:             func() time.Time { return fixedTime },
			},
			body: []byte(baseBody),
		},
	}

	for _, m := range mutations {
		req := newSigned()
		m.apply(req)
		_, err := VerifyRequest(m.cfg, req, m.body)
		if err == nil {
			fmt.Printf("  ❌ %-24s 竟然通过了！\n", m.name)
			continue
		}
		fmt.Printf("  ✅ %-24s 已拒绝: %v\n", m.name, truncate(err.Error(), 60))
	}
	fmt.Println()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// runCLI 验证一条完整的预签名 URL。
//
// 用法示例：
//
//	go run . -url 'http://localhost:9000/bucket/obj?X-Amz-Algorithm=...' \
//	         -secret minioadmin -content-type 'application/octet-stream'
//
// 验签必需但查询串里没有的信息，必须显式给出：HTTP 方法、SecretAccessKey、
// 以及被签名的 Content-Type 实际值（SignedHeaders 里出现它就一定要传）。
func runCLI(args []string) {
	fs := flag.NewFlagSet("verifyurl", flag.ExitOnError)
	method := fs.String("method", http.MethodGet, "HTTP 方法")
	rawURL := fs.String("url", "", "完整 URL（必须包含 query）")
	secret := fs.String("secret", "", "SecretAccessKey（MinIO 默认 minioadmin）")
	contentType := fs.String("content-type", "", "Content-Type 请求头的实际值")
	body := fs.String("body", "", "请求体；留空按 UNSIGNED-PAYLOAD 验证")
	service := fs.String("service", "s3", "service 名")
	region := fs.String("region", "us-east-1", "region 名")
	at := fs.String("at", "", "以指定时刻回放验证（格式 20060102T150405Z），用于排除过期干扰")
	_ = fs.Parse(args)

	if *rawURL == "" || *secret == "" {
		fmt.Println("用法: go run . -url '<完整URL>' -secret <密钥> [-method GET] [-content-type <值>] [-body <内容>]")
		return
	}

	req, err := http.NewRequest(*method, *rawURL, strings.NewReader(*body))
	if err != nil {
		fmt.Println("❌ URL 解析失败:", err)
		return
	}
	if *contentType != "" {
		req.Header.Set("Content-Type", *contentType)
	}

	var bodyBytes []byte
	if *body != "" {
		bodyBytes = []byte(*body)
	}

	cfg := VerifyConfig{
		SecretAccessKey: *secret,
		Service:         *service,
		Region:          *region,
	}
	if *at != "" {
		t, err := time.Parse(verifyTimeFormat, *at)
		if err != nil {
			fmt.Println("❌ -at 格式错误（应为 20060102T150405Z）:", err)
			return
		}
		cfg.Now = func() time.Time { return t }
	}

	res, err := VerifyRequest(cfg, req, bodyBytes)
	if err != nil {
		fmt.Println("❌ 验签失败:", err)
		return
	}
	fmt.Printf("✅ 验签通过: AKID=%s Scope=%s SignTime=%s QueryMode=%v SignedHeaders=%v\n",
		res.AccessKeyID, res.CredentialScope,
		res.SignTime.Format(verifyTimeFormat), res.QueryMode, res.SignedHeaders)
}
