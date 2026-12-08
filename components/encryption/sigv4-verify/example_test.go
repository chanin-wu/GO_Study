package main

// 文件导读：本文件是"颁发签名 + 验证签名"的最小完整示例。
//
// 两个角色：
//   签发方 —— 调用 SignWithOfficial，底层就是官方 aws-http-auth/sigv4；
//   验签方 —— 调用自写的 VerifyRequest，只依赖标准库。
//
// 直接运行：go test -run Example -v

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
	"time"

	authv4 "github.com/aws/smithy-go/aws-http-auth/v4"
)

const (
	exampleAKID    = "AKIDEXAMPLE"
	exampleSecret  = "SECRET"
	exampleService = "execute-api"
	exampleRegion  = "us-east-1"
)

var exampleTime = time.Date(2026, 12, 8, 6, 0, 0, 0, time.UTC)

// Example_signVerifyFlow 演示 Authorization 头签名的完整闭环。
func Example_signVerifyFlow() {
	body := `{"name":"workbuddy"}`

	// ══════════════ 1. 签发方：官方 sigv4 ══════════════
	req, err := http.NewRequest(http.MethodPost,
		"https://api.example.com/v1/orders?status=pending",
		strings.NewReader(body))
	if err != nil {
		panic(err)
	}

	// 显式给出负载哈希，保证签发/验签两端一致。
	payloadHash := sha256.Sum256([]byte(body))
	err = SignWithOfficial(req, SignConfig{
		AccessKeyID:     exampleAKID,
		SecretAccessKey: exampleSecret,
		Service:         exampleService,
		Region:          exampleRegion,
		Time:            exampleTime,
		PayloadHash:     payloadHash[:],
	})
	if err != nil {
		panic(err)
	}
	// 此时 req 已被写入 Host / X-Amz-Date / Authorization 等头。

	// ══════════════ 2. 验签方：自写 VerifyRequest ══════════════
	// 真实场景里 req 来自网络；这里直接复用签好的请求。
	// 第二个参数是原始请求体字节，验签器会重算它的 SHA-256。
	res, err := VerifyRequest(VerifyConfig{
		SecretAccessKey: exampleSecret,
		Service:         exampleService,
		Region:          exampleRegion,
		Now:             func() time.Time { return exampleTime }, // 生产填 time.Now
	}, req, []byte(body))
	if err != nil {
		panic(err)
	}

	fmt.Println("签发: Authorization 已写入请求头")
	fmt.Println("验签:", res.AccessKeyID, res.CredentialScope)
	// Output:
	// 签发: Authorization 已写入请求头
	// 验签: AKIDEXAMPLE 20261208/us-east-1/execute-api/aws4_request
}

// Example_signVerifyFlow_presigned 演示预签名 URL（签名在查询串）的闭环。
func Example_signVerifyFlow_presigned() {
	// X-Amz-Expires 必须由调用方预先放进 query，它会参与签名。
	req, err := http.NewRequest(http.MethodPut,
		"https://storage.example.com/bucket/report.txt?X-Amz-Expires=600", nil)
	if err != nil {
		panic(err)
	}

	// 签发：SignatureType 设为 QueryString，签名写进 X-Amz-Signature。
	err = SignWithOfficial(req, SignConfig{
		AccessKeyID:     exampleAKID,
		SecretAccessKey: exampleSecret,
		Service:         "s3",
		Region:          exampleRegion,
		Time:            exampleTime,
		SignatureType:   authv4.SignatureTypeQueryString,
	})
	if err != nil {
		panic(err)
	}

	// 验签：nil body → 按 UNSIGNED-PAYLOAD 哨兵处理（预签名 PUT 的常见形态）。
	res, err := VerifyRequest(VerifyConfig{
		SecretAccessKey: exampleSecret,
		Service:         "s3",
		Region:          exampleRegion,
		Now:             func() time.Time { return exampleTime.Add(10 * time.Second) },
	}, req, nil)
	if err != nil {
		panic(err)
	}

	fmt.Println("预签名验签:", res.QueryMode, res.AccessKeyID, res.PayloadHash)
	// Output: 预签名验签: true AKIDEXAMPLE UNSIGNED-PAYLOAD
}
