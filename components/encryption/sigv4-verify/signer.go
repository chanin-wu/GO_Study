package main

// 文件导读：本文件是"签发端"的全部代码 —— 直接调用 AWS 官方库。
//
// 这里刻意只导入 github.com/aws/smithy-go/aws-http-auth/sigv4（以及它依赖的
// credentials / v4），完全不碰 sigv4a。这就是"我只要上面项目的 v4"的落地方式：
// 模块版本锁定 v1.2.2，签名逻辑由官方实现 + 官方测试背书，我们一行都不重写。
//
// 官方库的分层（本目录不再复制，只调用）：
//
//	credentials.Credentials  →  AKID / Secret / SessionToken 容器
//	v4.SignerOption          →  函数式选项（头规则、S3 开关、时间格式等）
//	sigv4.New(...).SignRequest(...)  →  组装 internal/v4 流水线 + HMAC 四连派生收尾
//
// 本文件只做一件事：把项目里散落的签名参数收拢成一个 SignConfig，
// 然后原样转交给官方 Signer。薄薄一层，方便主程序和单测复用。

import (
	"net/http"
	"time"

	"github.com/aws/smithy-go/aws-http-auth/credentials"
	"github.com/aws/smithy-go/aws-http-auth/sigv4"
	authv4 "github.com/aws/smithy-go/aws-http-auth/v4"
)

// SignConfig 是一次官方签名所需的全部输入。
//
// 字段语义与官方 sigv4.SignRequestInput 一一对应，没有发明新概念：
//   - PayloadHash：负载 SHA-256（原始字节，不是 hex 字符串）。留空时官方会自动
//     从可 Seek 的 Body 计算；不可 Seek 则用 UNSIGNED-PAYLOAD 哨兵。
//   - Time：固定签名时间。留零值官方取当前 UTC 时间。测试里务必给固定值。
//   - SignatureType：Header（默认，签名放 Authorization 头）或 QueryString（预签名 URL）。
//   - Options：官方函数式选项，例如 S3 的 DisableDoublePathEscape。
type SignConfig struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string

	Service, Region string
	Time            time.Time
	PayloadHash     []byte

	SignatureType authv4.SignatureType
	Options       []authv4.SignerOption
}

// SignWithOfficial 用官方 aws-http-auth/sigv4 给请求签名（原地修改 req）。
//
// 注意官方 API 的语义：req 会被写入 Host / X-Amz-Date / X-Amz-Security-Token /
// Authorization 等头；同一个 req 可以重复签，旧值会被覆盖。
func SignWithOfficial(req *http.Request, cfg SignConfig) error {
	signer := sigv4.New(cfg.Options...)

	return signer.SignRequest(&sigv4.SignRequestInput{
		Request:     req,
		PayloadHash: cfg.PayloadHash,
		Credentials: credentials.Credentials{
			AccessKeyID:     cfg.AccessKeyID,
			SecretAccessKey: cfg.SecretAccessKey,
			SessionToken:    cfg.SessionToken,
		},
		Service:       cfg.Service,
		Region:        cfg.Region,
		Time:          cfg.Time,
		SignatureType: cfg.SignatureType,
	})
}

// signAllHeaders 是一个演示用的头规则：让所有请求头都进入签名。
//
// 官方默认只签 host 和 x-amz-*；想复现 AWS 文档里
// SignedHeaders=content-type;host;x-amz-date 这种向量，就需要这个规则。
type signAllHeaders struct{}

func (signAllHeaders) IsSigned(string) bool { return true }
