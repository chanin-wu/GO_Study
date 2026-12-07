// ══════════════════════════════════════════════════════════════════════════
// 【文件导读】realdemo —— 生成一个"真实可发送"的签名 HTTP 请求
// ══════════════════════════════════════════════════════════════════════════
// 上一级目录的 main.go 是"对着官方文档标准答案做对拍"：
// 签名结果是固定值，请求并不真的发出去。本文件更进一步：
//
//  1. 构造一个真实的 POST 请求（带表单格式的请求体）；
//  2. 分别用 SigV4 与 SigV4a 签名器给它"盖上签名章"；
//  3. 打印签名后的完整请求信息：方法、URL、全部请求头、请求体；
//  4. 打印可直接复制运行的 curl 命令（Windows PowerShell 与 macOS/Linux 两版）。
//
// 默认目标地址是 https://httpbin.org/anything —— 这是一个公共的"请求回显"服务，
// 服务器会把它实际收到的内容原样返回给你，于是你能亲眼看到
// Authorization、X-Amz-Date（SigV4a 还有 X-Amz-Region-Set）等签名请求头的真实模样。
//
// 为什么请求体用"表单格式"而不是 JSON？
// 实测发现：PowerShell 5.1 给原生程序（curl.exe）传参时会吞掉参数里的
// 双引号（JSON 会被破坏成 {message:hello...}），这是它的一个著名历史缺陷。
// 而表单格式 message=hello+from+... 里没有任何引号，在 PowerShell、
// cmd、bash 里都能原样送达。这也更贴近真实：AWS 的 IAM 等接口用的
// 正是 application/x-www-form-urlencoded 表单格式。
//
// 使用方法（在 components 目录下执行）：
//
//	go run ./encryption/sigv4official/realdemo
//
// 可选参数：
//
//	-url     目标地址，默认 https://httpbin.org/anything
//	-akid    AccessKeyID，默认官方文档示例凭证
//	-secret  SecretAccessKey，默认官方文档示例凭证
//	-region  区域，默认 us-east-1（SigV4 直接使用；SigV4a 用它组成区域集合）
//	-service 服务名，默认 service
package main

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"components/encryption/sigv4official/credentials"
	"components/encryption/sigv4official/sigv4"
	"components/encryption/sigv4official/sigv4a"
	"components/encryption/sigv4official/v4"
)

// allHeaders 让所有请求头都参与签名（与上一级 main.go 的做法一致），
// 这样 Content-Type、X-Demo-Header 也会出现在 SignedHeaders 列表里，便于观察。
type allHeaders struct{}

func (allHeaders) IsSigned(string) bool { return true }

// withAllHeaders 返回一个"选项函数"，创建签名器时传给 New 即可生效。
func withAllHeaders() v4.SignerOption {
	return func(o *v4.SignerOptions) {
		o.HeaderRules = allHeaders{}
	}
}

func main() {
	// 【Go 语法】flag.String(参数名, 默认值, 说明) 定义一个命令行参数，
	// 返回的是 *string（指向字符串的指针），用 *变量名 取出真正的值。
	target := flag.String("url", "https://httpbin.org/anything", "请求发往的目标地址")
	akid := flag.String("akid", "AKIDEXAMPLE", "AWS AccessKeyID")
	secret := flag.String("secret", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "AWS SecretAccessKey")
	region := flag.String("region", "us-east-1", "SigV4 的区域 / SigV4a 的区域集合成员")
	service := flag.String("service", "service", "服务名")
	// 【Go 语法】flag.Parse() 真正去解析命令行参数（来自 os.Args）。
	flag.Parse()

	creds := credentials.Credentials{
		AccessKeyID:     *akid,
		SecretAccessKey: *secret,
	}

	// 两条签名请求共用同一个请求体（请求体内容一致，签名才有可比性）。
	body := buildBody()

	fmt.Println(sectionTitle("1. SigV4 签名请求"))
	req4 := buildPostRequest(*target, body)
	signSigV4(req4, body, creds, *region, *service)
	printRequest(req4, body)

	fmt.Println()
	fmt.Println(sectionTitle("2. SigV4a 签名请求"))
	req4a := buildPostRequest(*target, body)
	signSigV4a(req4a, body, creds, *region, *service)
	printRequest(req4a, body)

	fmt.Println()
	fmt.Println("提示：把上面打印的 curl 命令复制到终端运行，服务器回显的 headers 里")
	fmt.Println("      能看到 Authorization / X-Amz-Date（SigV4a 还有 X-Amz-Region-Set）。")
	fmt.Println("      若 httpbin.org 访问不了，可换其他回显服务，例如：")
	fmt.Println("      go run ./encryption/sigv4official/realdemo -url https://postman-echo.com/post")
}

// signSigV4 用 SigV4 签名器对请求"盖章"（签名结果直接写进请求的 Authorization 头）。
func signSigV4(req *http.Request, body []byte, creds credentials.Credentials, region, service string) {
	// 【Go 语法】sha256.Sum256 返回 [32]byte 定长数组；sum[:] 把数组"切片"成
	// []byte，因为签名器要求的参数类型是切片。
	// 这个哈希必须与实际发送的请求体逐字节一致，否则真实服务器验签会失败。
	sum := sha256.Sum256(body)

	signer := sigv4.New(withAllHeaders())
	err := signer.SignRequest(&sigv4.SignRequestInput{
		Request:     req,    // 会被原地修改：写入 Host、X-Amz-Date、Authorization 等头
		PayloadHash: sum[:], // 请求体哈希（32 字节原始值，签名器内部会转成十六进制字符串）
		Credentials: creds,
		Service:     service,
		Region:      region,
		Time:        time.Now(), // 签名时间：当前真实时间
	})
	must(err, "SigV4 签名失败")
}

// signSigV4a 用 SigV4a 签名器对请求"盖章"（ECDSA 非对称签名，多区域有效）。
func signSigV4a(req *http.Request, body []byte, creds credentials.Credentials, region, service string) {
	sum := sha256.Sum256(body)

	signer := sigv4a.New(withAllHeaders())
	err := signer.SignRequest(&sigv4a.SignRequestInput{
		Request:     req,
		PayloadHash: sum[:],
		Credentials: creds,
		Service:     service,
		// RegionSet 是"区域集合"：签名在集合内所有区域都有效。
		// 想体验多区域特性，可以改成 []string{"*"}（全部区域），
		// 或 []string{"us-east-1", "us-west-2"}（逗号分隔写入 X-Amz-Region-Set 头）。
		RegionSet: []string{region},
		Time:      time.Now(),
	})
	must(err, "SigV4a 签名失败")
}

// buildPostRequest 构造一个 POST 请求：表单请求体 + 两个演示用请求头。
func buildPostRequest(target string, body []byte) *http.Request {
	// 【Go 语法】bytes.NewReader(body) 把 []byte 包装成 io.Reader，
	// 因为 http.NewRequest 的第三个参数要求"请求体的读取来源"。
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	must(err, "构造请求失败")

	// 这两个头都会被 allHeaders 规则签入 SignedHeaders，
	// 之后可以在 httpbin 回显结果的 headers 字段里看到它们被原样送达。
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Demo-Header", "hello from GO_Study")
	return req
}

// buildBody 生成要发送的表单请求体（两条签名请求共用）。
//
// 形如：message=hello+from+GO_Study+sigv4official
// （+ 是 URL 编码的空格，这是 application/x-www-form-urlencoded 的标准写法，
// 服务器收到后会自动还原成普通空格。真实 AWS 的 IAM 接口正是这种格式。）
//
// 【Go 语法】url.Values 本质是 map[string][]string，专门表示"键=值"表单；
// Encode() 把它编码成排序后的标准表单字符串。
// 关键点：编码结果里没有双引号——这样无论把命令粘贴到 PowerShell、
// cmd 还是 bash，都不会触发引号转义问题，请求体能逐字节原样送达。
func buildBody() []byte {
	form := url.Values{}
	form.Set("message", "hello from GO_Study sigv4official")
	return []byte(form.Encode())
}

// printRequest 打印签名后的完整请求信息，并给出可直接复制运行的 curl 命令。
func printRequest(req *http.Request, body []byte) {
	fmt.Printf("方法: %s\n", req.Method)
	fmt.Printf("URL : %s\n", req.URL)

	fmt.Println("--- 请求头（按名称排序）---")
	for _, name := range sortedHeaderNames(req.Header) {
		// 【Go 语法】req.Header[name] 是 []string（同名头可能有多个值），
		// 这里只有一个值，strings.Join 把切片拼回一个字符串。
		fmt.Printf("%s: %s\n", name, strings.Join(req.Header[name], ", "))
	}

	fmt.Println("--- 请求体 ---")
	fmt.Println(string(body))

	fmt.Println("--- 复制即可运行的 curl 命令 ---")
	fmt.Println("# Windows PowerShell:")
	fmt.Println(powerShellCurl(req, body))
	fmt.Println()
	fmt.Println("# macOS / Linux:")
	fmt.Println(bashCurl(req, body))
}

// sortedHeaderNames 把请求头名称收集成切片并排序。
// 【Go 语法】Go 的 map 遍历顺序是故意随机化的，排序后输出才稳定可读。
func sortedHeaderNames(h http.Header) []string {
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// signedHeaderNamesForCurl 返回需要写进 curl 命令的请求头（不含 Host）。
// 为什么跳过 Host：curl 会根据 URL 自动携带 Host 头，且值必然与签名时
// 一致（签名器写入的 Host 就来自 URL），无需（也不建议）手工重复指定。
func signedHeaderNamesForCurl(req *http.Request) []string {
	var names []string
	for _, name := range sortedHeaderNames(req.Header) {
		if name == "Host" {
			continue
		}
		names = append(names, name)
	}
	return names
}

// bashCurl 生成 macOS/Linux 风格的 curl 命令。
// 要点：单引号在 bash 里是"原样字符串"，行尾的反斜杠 \ 是续行符。
func bashCurl(req *http.Request, body []byte) string {
	var b strings.Builder
	fmt.Fprintf(&b, "curl -X %s '%s'", req.Method, req.URL)
	for _, name := range signedHeaderNamesForCurl(req) {
		fmt.Fprintf(&b, " \\\n  -H '%s: %s'", name, strings.Join(req.Header[name], ", "))
	}
	fmt.Fprintf(&b, " \\\n  --data-raw '%s'", body)
	return b.String()
}

// powerShellCurl 生成 Windows PowerShell 风格的 curl 命令。
// 要点：
//  1. 必须写 curl.exe —— PowerShell 里裸写 curl 会被解析成
//     Invoke-WebRequest 的别名，参数完全不同；
//  2. 请求头用双引号包裹（值里没有 $ 等特殊字符，安全）；
//  3. 请求体是"无引号"的表单字符串（见 buildBody 的说明），
//     所以即使经过 PowerShell 的传参处理也能原样送达；
//  4. 行尾的反引号 ` 是 PowerShell 的续行符。
func powerShellCurl(req *http.Request, body []byte) string {
	var b strings.Builder
	fmt.Fprintf(&b, "curl.exe -X %s \"%s\"", req.Method, req.URL)
	for _, name := range signedHeaderNamesForCurl(req) {
		fmt.Fprintf(&b, " `\n  -H \"%s: %s\"", name, strings.Join(req.Header[name], ", "))
	}
	fmt.Fprintf(&b, " `\n  --data-raw '%s'", body)
	return b.String()
}

// sectionTitle 生成 "==================== xxx ====================" 风格的小节标题。
func sectionTitle(name string) string {
	return fmt.Sprintf("==================== %s ====================", name)
}

// must 是本文件的极简错误处理：出错就打印到标准错误并退出程序。
// 【Go 语法】os.Exit(1) 立即结束进程，退出码 1 表示"运行失败"。
func must(err error, what string) {
	if err != nil {
		fmt.Fprintln(os.Stderr, what+":", err)
		os.Exit(1)
	}
}
