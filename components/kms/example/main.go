// Command example 是一个"演示程序"，用来展示 KMS 封装的所有核心用法。
//
// 怎么运行（在项目根目录 D:/w-github-project/GO_Study/components/kms 下）：
//
//	go run ./example
//
// 也可以手动指定 token 文件的位置：
//
//	go run ./example "C:/path/to/root-token.txt"
//
// 还可以设置环境变量 VAULT_TOKEN，直接把密码告诉程序（不用读文件）：
//
//	Windows PowerShell:  $env:VAULT_TOKEN="hvs.你的token"; go run ./example
//
// 【小白必读】为什么是 go run ./example 而不是 go run . ？
// 因为项目根目录是"库"（package kms），没有 main 函数，不能直接运行；
// example 子目录才是"可执行程序"（package main），所以要指定它。
package main

import (
	"context" // 用来控制"整个演示最多执行 30 秒"，超时自动停止，防止卡死
	"fmt"     // 用来在屏幕上打印结果
	"log"     // 用来打印错误信息；Fatalf 会在打印后直接退出程序
	"os"      // 用来读命令行参数和环境变量
	"time"    // 用来表示时间长度

	"kms" // 引入我们自己写的 KMS 库（模块名就是 go.mod 里写的 kms）
)

// 默认从 WSL 里的 Ubuntu 系统读取 root token 文件。
// 这串看起来奇怪的路径是 Windows 访问 WSL 文件的专用写法（叫 UNC 路径）：
//
//	\\wsl$ 是固定开头，表示"访问 WSL 文件系统"
//	Ubuntu-26.04 是你的 WSL 系统名字
//	后面 /home/xxqx/... 就是 WSL 里的文件路径
//
// 用反引号 ` 包住字符串，是为了让里面的反斜杠 \ 保持原样，不被程序"转义"掉。
const defaultTokenFile = `\\wsl$\Ubuntu-26.04\home\xxqx\.vault-secrets\root-token.txt`

// main 函数是整个程序的入口——程序一运行，就从这里的第一行开始往下执行。
func main() {
	// ===== 第 1 步：确定 token 文件从哪里来 =====
	// os.Args 是"命令行参数列表"，os.Args[0] 是程序名，os.Args[1] 是第一个参数。
	// 如果你运行 go run ./example "某个路径"，这里就会用你给的路径；否则用默认路径。
	tokenFile := defaultTokenFile
	if len(os.Args) > 1 {
		tokenFile = os.Args[1]
	}

	// ===== 第 2 步：准备配置选项 =====
	// opts 是一个"选项列表"（切片，可以理解成能装多个东西的数组）。
	// 每个 kms.WithXXX 就是一条配置要求，等下一起交给 kms.New。
	opts := []kms.Option{
		kms.WithAddress("http://127.0.0.1:8200"), // Vault 在本机 8200 端口
		kms.WithTransitKey("chanin-key"),         // 用 chanin-key 这把密钥加密
		kms.WithTimeout(10 * time.Second),        // 每次请求最多等 10 秒
	}

	// token（密码）有两种给法：优先看环境变量，没有就读文件。
	// os.Getenv 用来读取环境变量；返回空字符串表示没设置。
	if token := os.Getenv("VAULT_TOKEN"); token != "" {
		opts = append(opts, kms.WithToken(token)) // append 表示"往列表末尾再加一项"
	} else {
		opts = append(opts, kms.WithTokenFile(tokenFile))
	}

	// ===== 第 3 步：创建客户端 =====
	// opts... 里的三个点叫"展开运算符"，意思是"把列表里的每一项拆开，一个个传进去"。
	// 创建失败（比如连不上文件、token 有问题）就打印错误并退出。
	client, err := kms.New(opts...)
	if err != nil {
		log.Fatalf("创建 KMS 客户端失败: %v", err)
	}

	// ===== 第 4 步：设置总超时时间 =====
	// context 可以理解成"任务说明书"，里面记录了这个任务的状态。
	// context.WithTimeout 表示"30 秒后自动取消这个任务"。
	// cancel 是一个"取消函数"，defer 表示"等 main 函数结束时再执行它"，用来释放资源。
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// ===== 第 5 步：检查 Vault 是否能连上 =====
	if err := client.Ping(ctx); err != nil {
		log.Fatalf("Vault 连接检查失败: %v", err)
	}
	fmt.Println("[OK] Vault 连接正常")

	// ===== 演示 1：最基本的加密 → 解密 =====
	// []byte("内容") 把字符串转成字节数据，因为加密函数接收的是字节。
	plaintext := []byte("KMS 加密测试: password=abc")
	ciphertext, err := client.Encrypt(ctx, plaintext) // 加密：明文 → 密文
	if err != nil {
		log.Fatalf("加密失败: %v", err)
	}
	fmt.Printf("[OK] 加密结果: %s\n", ciphertext) // %s 表示"在这里填入字符串"

	decrypted, err := client.Decrypt(ctx, ciphertext) // 解密：密文 → 明文
	if err != nil {
		log.Fatalf("解密失败: %v", err)
	}
	fmt.Printf("[OK] 解密结果: %s\n", decrypted) // %s 也能打印字节数据

	// ===== 演示 2：带 AAD 的加密 → 解密 =====
	// AAD 相当于"收货人标签"：解密时必须提供同样的标签，否则 Vault 拒绝解密。
	// 这可以防止密文被挪用到别的业务场景。
	aad := []byte("biz-tag-001")
	aadCipher, err := client.EncryptWithAAD(ctx, plaintext, aad)
	if err != nil {
		log.Fatalf("AAD 加密失败: %v", err)
	}
	aadPlain, err := client.DecryptWithAAD(ctx, aadCipher, aad)
	if err != nil {
		log.Fatalf("AAD 解密失败: %v", err)
	}
	fmt.Printf("[OK] AAD 解密结果: %s\n", aadPlain)

	// ===== 演示 3：直接往 KV 存储里写数据、读数据 =====
	// 效果等同于你在命令行执行：vault kv put secret/demo password=abc
	if err := client.Put(ctx, "demo", map[string]interface{}{"password": "abc"}); err != nil {
		log.Fatalf("写入 KV 失败: %v", err)
	}
	data, err := client.Get(ctx, "demo")
	if err != nil {
		log.Fatalf("读取 KV 失败: %v", err)
	}
	fmt.Printf("[OK] KV secret/demo 内容: %v\n", data) // %v 表示"通用格式打印"，适合打印字典

	// ===== 演示 4：加密后保存，读取时自动解密（最常用的一站式接口）=====
	// PutEncrypted = 加密 + 存到 KV；GetDecrypted = 从 KV 读 + 解密。
	// 存进 Vault 的只有密文，看不到明文，更安全。
	if err := client.PutEncrypted(ctx, "demo-secure", plaintext); err != nil {
		log.Fatalf("加密存储失败: %v", err)
	}
	loaded, err := client.GetDecrypted(ctx, "demo-secure")
	if err != nil {
		log.Fatalf("读取解密失败: %v", err)
	}
	fmt.Printf("[OK] 从 KV 取回并解密: %s\n", loaded)
}
