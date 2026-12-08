package main

// 文件导读：验签器的单元测试。
//
// 分两组：
//   A. 兼容性测试 —— 拿官方 sigv4_test.go 里写死的签名常量做输入，我们的验签器
//      必须通过。这才叫"和官方对齐"，而不是自己签自己验的循环论证。
//   B. 安全性测试 —— 篡改请求体、头、查询串、密钥、时间、region，必须全部拒绝。

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	authv4 "github.com/aws/smithy-go/aws-http-auth/v4"
)

// ---- A. 与官方固定向量对齐 ----

func TestVerify_OfficialFixedVector_Nonseekable(t *testing.T) {
	// 向量来自 github.com/aws/smithy-go/aws-http-auth/sigv4/sigv4_test.go
	// "minimal case, nonseekable"：Body 不可 Seek，官方用 UNSIGNED-PAYLOAD。
	const wantAuth = "AWS4-HMAC-SHA256 Credential=AKID/19700101/us-east-1/dynamodb/aws4_request, " +
		"SignedHeaders=host;x-amz-date;x-amz-security-token, " +
		"Signature=671ed63777ad2f28bfefd733087414652c1498b3301d9bdf272e44a3172c28c0"

	req, err := http.NewRequest(http.MethodPost, "https://service.region.amazonaws.com", nil)
	if err != nil {
		t.Fatal(err)
	}

	cfg := SignConfig{
		AccessKeyID:     "AKID",
		SecretAccessKey: "SECRET",
		SessionToken:    "SESSION",
		Service:         "dynamodb",
		Region:          "us-east-1",
		Time:            time.Unix(0, 0),
		PayloadHash:     authv4.UnsignedPayload(),
	}
	if err := SignWithOfficial(req, cfg); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("Authorization"); got != wantAuth {
		t.Fatalf("官方签发结果与上游固定向量不符:\n got %s\nwant %s", got, wantAuth)
	}

	// 关键：验签端拿到的是"签好的请求"，不依赖签发过程。
	res, err := VerifyRequest(VerifyConfig{
		SecretAccessKey: "SECRET",
		Service:         "dynamodb",
		Region:          "us-east-1",
		Now:             func() time.Time { return time.Unix(0, 0) },
	}, req, nil)
	if err != nil {
		t.Fatalf("验签官方固定向量失败: %v", err)
	}
	if res.AccessKeyID != "AKID" || res.PayloadHash != "UNSIGNED-PAYLOAD" {
		t.Fatalf("意外结果: %+v", res)
	}
}

func TestVerify_OfficialFixedVector_AllHeaders(t *testing.T) {
	// 向量来自官方测试的 "sign all headers"：自定义 HeaderRules 让 Content-Type 等入签。
	const wantSig = "90673d8f57147fd36dbde4d4fe156f643ea25627e7b4d14c157c6369e685b80a"

	req, err := http.NewRequest(http.MethodPost, "https://service.region.amazonaws.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Foo", "bar")
	req.Header.Set("Bar", "baz")

	sum := sha256.Sum256([]byte("{}"))
	cfg := SignConfig{
		AccessKeyID:     "AKID",
		SecretAccessKey: "SECRET",
		SessionToken:    "SESSION",
		Service:         "dynamodb",
		Region:          "us-east-1",
		Time:            time.Unix(0, 0),
		PayloadHash:     sum[:],
		Options:         []authv4.SignerOption{func(o *authv4.SignerOptions) { o.HeaderRules = signAllHeaders{} }},
	}
	if err := SignWithOfficial(req, cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(req.Header.Get("Authorization"), "Signature="+wantSig) {
		t.Fatalf("官方签发结果与上游固定向量不符: %s", req.Header.Get("Authorization"))
	}

	res, err := VerifyRequest(VerifyConfig{
		SecretAccessKey: "SECRET",
		Service:         "dynamodb",
		Region:          "us-east-1",
		Now:             func() time.Time { return time.Unix(0, 0) },
	}, req, []byte("{}"))
	if err != nil {
		t.Fatalf("验签自定义头规则失败: %v", err)
	}
	for _, want := range []string{"bar", "content-type", "foo", "host", "x-amz-date", "x-amz-security-token"} {
		found := false
		for _, h := range res.SignedHeaders {
			if h == want {
				found = true
			}
		}
		if !found {
			t.Errorf("SignedHeaders 缺少 %q: %v", want, res.SignedHeaders)
		}
	}
}

func TestVerify_OfficialFixedVector_Presigned(t *testing.T) {
	// 向量来自官方 TestSignRequestQueryString：
	// AKID/SECRET，s3/us-east-1，time.Unix(1375315200,0)，签名 = 16e17486...
	const wantSig = "16e17486c8e6bb97596d140876d8a23164a13552e644900b81dba01ad092bdac"

	req, err := http.NewRequest(http.MethodPost, "https://service.region.amazonaws.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.URL.RawQuery = "existing=param"

	cfg := SignConfig{
		AccessKeyID:     "AKID",
		SecretAccessKey: "SECRET",
		Service:         "s3",
		Region:          "us-east-1",
		Time:            time.Unix(1375315200, 0),
		SignatureType:   authv4.SignatureTypeQueryString,
	}
	if err := SignWithOfficial(req, cfg); err != nil {
		t.Fatal(err)
	}
	if got := req.URL.Query().Get("X-Amz-Signature"); got != wantSig {
		t.Fatalf("预签名向量不符: got %s want %s", got, wantSig)
	}

	res, err := VerifyRequest(VerifyConfig{
		SecretAccessKey: "SECRET",
		Service:         "s3",
		Region:          "us-east-1",
		Now:             func() time.Time { return time.Unix(1375315200, 0) },
	}, req, nil)
	if err != nil {
		t.Fatalf("验签预签名向量失败: %v", err)
	}
	if !res.QueryMode {
		t.Error("应识别为 Query 模式")
	}
}

// ---- B. 篡改必须被拒绝 ----

func TestVerify_RejectsTampering(t *testing.T) {
	const body = "payload"
	now := time.Date(2026, 12, 8, 6, 0, 0, 0, time.UTC)

	sign := func() *http.Request {
		req, err := http.NewRequest(http.MethodPost,
			"https://api.example.com/v1/items?sort=asc&k=a-b&k=a%2Fb",
			strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		sum := sha256.Sum256([]byte(body))
		err = SignWithOfficial(req, SignConfig{
			AccessKeyID:     "AKIDEXAMPLE",
			SecretAccessKey: "SECRET",
			Service:         "execute-api",
			Region:          "ap-guangzhou",
			Time:            now,
			PayloadHash:     sum[:],
			Options:         []authv4.SignerOption{func(o *authv4.SignerOptions) { o.HeaderRules = signAllHeaders{} }},
		})
		if err != nil {
			t.Fatal(err)
		}
		return req
	}

	goodCfg := VerifyConfig{
		SecretAccessKey: "SECRET",
		Service:         "execute-api",
		Region:          "ap-guangzhou",
		Now:             func() time.Time { return now },
	}

	// 正向对照：不篡改时必须通过，否则下面的"拒绝"测试没有意义。
	if _, err := VerifyRequest(goodCfg, sign(), []byte(body)); err != nil {
		t.Fatalf("未篡改的请求竟然验签失败: %v", err)
	}

	tests := []struct {
		name string
		cfg  VerifyConfig
		body []byte
		mut  func(*http.Request)
	}{
		{
			name: "请求体被改",
			cfg:  goodCfg,
			body: []byte("tampered"),
		},
		{
			name: "查询串被改",
			cfg:  goodCfg,
			body: []byte(body),
			mut: func(r *http.Request) {
				r.URL.RawQuery = "sort=desc&k=a-b&k=a%2Fb"
			},
		},
		{
			name: "被签名的头被改",
			cfg:  goodCfg,
			body: []byte(body),
			mut: func(r *http.Request) {
				r.Header.Set("Content-Type", "text/plain")
			},
		},
		{
			name: "密钥错误",
			cfg: VerifyConfig{
				SecretAccessKey: "WRONG", Service: "execute-api", Region: "ap-guangzhou",
				Now: func() time.Time { return now },
			},
			body: []byte(body),
		},
		{
			name: "Region 不匹配",
			cfg: VerifyConfig{
				SecretAccessKey: "SECRET", Service: "execute-api", Region: "us-east-1",
				Now: func() time.Time { return now },
			},
			body: []byte(body),
		},
		{
			name: "Service 不匹配",
			cfg: VerifyConfig{
				SecretAccessKey: "SECRET", Service: "s3", Region: "ap-guangzhou",
				Now: func() time.Time { return now },
			},
			body: []byte(body),
		},
		{
			name: "超出时间窗",
			cfg: VerifyConfig{
				SecretAccessKey: "SECRET", Service: "execute-api", Region: "ap-guangzhou",
				Now: func() time.Time { return now.Add(6 * time.Minute) },
			},
			body: []byte(body),
		},
		{
			name: "Authorization 被删",
			cfg:  goodCfg,
			body: []byte(body),
			mut: func(r *http.Request) {
				r.Header.Del("Authorization")
			},
		},
		{
			name: "Signature 被换成非 hex",
			cfg:  goodCfg,
			body: []byte(body),
			mut: func(r *http.Request) {
				r.Header.Set("Authorization", strings.Replace(
					r.Header.Get("Authorization"), "Signature=", "Signature=zz", 1))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := sign()
			if tt.mut != nil {
				tt.mut(req)
			}
			if _, err := VerifyRequest(tt.cfg, req, tt.body); err == nil {
				t.Fatal("篡改后竟然验签通过")
			}
		})
	}
}

// ---- C. 规范化细节 ----

func TestEncodeCanonicalQuery_OrderAfterEncoding(t *testing.T) {
	// '/' 编码后是 %2F，'%' 排在 '-' 前，所以 a%2Fb 必须排在 a-b 前。
	q, err := url.ParseQuery("k=a-b&k=a%2Fb&space=a+b")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := encodeCanonicalQuery(q), "k=a%2Fb&k=a-b&space=a%20b"; got != want {
		t.Fatalf("规范查询串错误:\n got %s\nwant %s", got, want)
	}
}

func TestVerify_HostFromRequestHost(t *testing.T) {
	// 模拟真实 net/http 服务端：Host 不在 Header 里，而在 req.Host。
	now := time.Date(2026, 12, 8, 6, 0, 0, 0, time.UTC)
	req, err := http.NewRequest(http.MethodGet, "https://api.example.com/resource", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignWithOfficial(req, SignConfig{
		AccessKeyID: "AKID", SecretAccessKey: "SECRET",
		Service: "execute-api", Region: "ap-guangzhou", Time: now,
	}); err != nil {
		t.Fatal(err)
	}
	hostHeader := req.Header.Get("Host")
	req.Header.Del("Host")
	req.Host = hostHeader // 服务端收到请求后的真实形态

	if _, err := VerifyRequest(VerifyConfig{
		SecretAccessKey: "SECRET", Service: "execute-api", Region: "ap-guangzhou",
		Now: func() time.Time { return now },
	}, req, nil); err != nil {
		t.Fatalf("从 req.Host 回退读取 Host 失败: %v", err)
	}
}

func TestSha256HexKnownValue(t *testing.T) {
	// 空串的 SHA-256，确保 hex 编码走的是大写正确、长度 64。
	sum := sha256.Sum256(nil)
	if got, want := sha256Hex(nil), hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("got %s want %s", got, want)
	}
	if got := sha256Hex(nil); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("空串哈希不符合预期: %s", got)
	}
}

func TestVerify_MinIOPresignedUploadURL(t *testing.T) {
	// 来自 MinIO 真实返回的预签名上传 URL。
	// 关键点：PUT + Content-Type 参与签名 + host=localhost:9000 + UNSIGNED-PAYLOAD。
	const rawURL = "http://localhost:9000/test/application.yml?" +
		"X-Amz-Algorithm=AWS4-HMAC-SHA256&" +
		"X-Amz-Credential=minioadmin%2F20261208%2Fus-east-1%2Fs3%2Faws4_request&" +
		"X-Amz-Date=20261208T065014Z&X-Amz-Expires=600&" +
		"X-Amz-SignedHeaders=content-type%3Bhost&" +
		"X-Amz-Signature=7b4fd53108cfb53a62dc770321fd68cf8f3a89bb14c7eab7401ef7c0e82e8439"

	req, err := http.NewRequest(http.MethodPut, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")

	// 固定验证时刻，避免测试随时间流逝而失效（仍在 600 秒有效期内）。
	at := time.Date(2026, 12, 8, 6, 50, 30, 0, time.UTC)
	res, err := VerifyRequest(VerifyConfig{
		SecretAccessKey: "minioadmin", // MinIO 默认密钥
		Service:         "s3",
		Region:          "us-east-1",
		Now:             func() time.Time { return at },
	}, req, nil)
	if err != nil {
		t.Fatalf("MinIO 预签名上传 URL 验签失败: %v", err)
	}
	if res.AccessKeyID != "minioadmin" || !res.QueryMode || res.PayloadHash != "UNSIGNED-PAYLOAD" {
		t.Fatalf("意外结果: %+v", res)
	}
	if got := strings.Join(res.SignedHeaders, ";"); got != "content-type;host" {
		t.Fatalf("SignedHeaders = %q", got)
	}
}

func TestVerify_PresignedExpires(t *testing.T) {
	// X-Amz-Expires=60 必须独立生效，不能只靠默认 5 分钟的 MaxSkew。
	now := time.Date(2026, 12, 8, 6, 41, 21, 0, time.UTC)
	req, err := http.NewRequest(http.MethodGet,
		"https://minio.example.com/bucket/object.txt?X-Amz-Expires=60", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignWithOfficial(req, SignConfig{
		AccessKeyID:     "minioadmin",
		SecretAccessKey: "SECRET",
		Service:         "s3",
		Region:          "us-east-1",
		Time:            now,
		SignatureType:   authv4.SignatureTypeQueryString,
	}); err != nil {
		t.Fatal(err)
	}

	cfg := VerifyConfig{SecretAccessKey: "SECRET", Service: "s3", Region: "us-east-1"}
	cfg.Now = func() time.Time { return now.Add(59 * time.Second) }
	if _, err := VerifyRequest(cfg, req, nil); err != nil {
		t.Fatalf("有效期内不应被拒绝: %v", err)
	}

	cfg.Now = func() time.Time { return now.Add(61 * time.Second) }
	_, err = VerifyRequest(cfg, req, nil)
	if err == nil {
		t.Fatal("超过 X-Amz-Expires 后必须拒绝")
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("应报过期错误，实际: %v", err)
	}
}
