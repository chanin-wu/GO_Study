// kms_test.go 是"集成测试"文件——它会真的去连接你 Docker 里的 Vault，
// 真正执行加密、解密、读写存储，验证整个链路能否走通。
//
// 【单元测试 vs 集成测试】
//   - 单元测试（config_test.go）：不依赖外部系统，随时能跑，速度快。
//   - 集成测试（本文件）：需要 Vault 正在运行，能发现"代码和真实服务对不上"的问题
//     （比如之前遇到的 KV 挂载点不一致导致 404，就是靠它发现的）。
//
// 【怎么运行】
//
//	默认这些测试会"跳过"，不会打扰日常开发。要运行它们，先设置环境变量：
//	KMS_INTEGRATION=1 KMS_TOKEN_FILE='你的token文件路径' go test ./... -v
//	Windows PowerShell 写法：
//	$env:KMS_INTEGRATION="1"; $env:KMS_TOKEN_FILE="你的路径"; go test ./... -v
package kms

import (
	"bytes"   // 用来比较两个字节数据是否完全一样
	"context" // 用来控制测试任务的超时
	"os"      // 用来读取环境变量
	"testing" // Go 自带的测试工具包
	"time"    // 用来表示时间
)

// newIntegrationClient 是一个"辅助函数"，负责创建连接真实 Vault 的客户端。
// 参数 t *testing.T：把测试管理器传进来，这样里面才能报告错误。
// 返回值 *Client：创建好的客户端。
func newIntegrationClient(t *testing.T) *Client {
	t.Helper() // 标记这是辅助函数；出错时报告调用它的那一行，而不是这里，方便定位

	// 如果没设置 KMS_INTEGRATION=1，就跳过所有集成测试。
	// 这样别人拿到项目直接 go test 也不会因为连不上 Vault 而失败。
	if os.Getenv("KMS_INTEGRATION") == "" {
		t.Skip("设置 KMS_INTEGRATION=1 以运行集成测试")
	}

	// 准备配置：连接本机 Vault、用 demo-key 密钥、10 秒超时
	opts := []Option{
		WithAddress("http://127.0.0.1:8200"),
		WithTransitKey("demo-key"),
		WithTimeout(10 * time.Second),
	}

	// token 同样支持两种给法：优先环境变量，其次文件
	if token := os.Getenv("VAULT_TOKEN"); token != "" {
		opts = append(opts, WithToken(token))
	} else if path := os.Getenv("KMS_TOKEN_FILE"); path != "" {
		opts = append(opts, WithTokenFile(path))
	} else {
		t.Fatal("集成测试需要 VAULT_TOKEN 或 KMS_TOKEN_FILE")
	}

	c, err := New(opts...)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return c
}

// 测试 1：能不能连上 Vault 并且 token 有效。
func TestIntegrationPing(t *testing.T) {
	c := newIntegrationClient(t) // 拿到客户端（如果没开启集成测试，这里就跳过了）

	// 给这次测试设置 15 秒的总超时，避免卡死
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel() // 测试结束后释放资源

	if err := c.Ping(ctx); err != nil {
		t.Fatalf("Ping() error = %v", err)
	}
}

// 测试 2：加密再解密，能不能还原出原文（这是 KMS 最核心的功能）。
func TestIntegrationEncryptDecrypt(t *testing.T) {
	c := newIntegrationClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 特意用中文，顺便验证中文内容也能正确处理
	plaintext := []byte("kms-integration-test-中文-123")
	ciphertext, err := c.Encrypt(ctx, plaintext)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	// 检查密文格式：应该以 "vault:v1:" 开头，v1 表示密钥版本号
	if len(ciphertext) < len("vault:v1:") || ciphertext[:9] != "vault:v1:" {
		t.Fatalf("密文格式异常: %q", ciphertext)
	}

	got, err := c.Decrypt(ctx, ciphertext)
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}
	// bytes.Equal 逐个比较字节，判断解密结果和原文是否一模一样
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("解密结果 = %q, want %q", got, plaintext)
	}
}

// 测试 3：AAD（附加认证数据）的安全校验是否生效。
func TestIntegrationAAD(t *testing.T) {
	c := newIntegrationClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	plaintext := []byte("aad-secret")
	aad := []byte("user-42")

	// 用正确的 AAD 加密，再用同样的 AAD 解密，应该成功
	ciphertext, err := c.EncryptWithAAD(ctx, plaintext, aad)
	if err != nil {
		t.Fatalf("EncryptWithAAD() error = %v", err)
	}
	got, err := c.DecryptWithAAD(ctx, ciphertext, aad)
	if err != nil {
		t.Fatalf("DecryptWithAAD() error = %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("AAD 解密结果 = %q, want %q", got, plaintext)
	}

	// 关键验证：故意用错误的 AAD 去解密，必须失败！
	// 如果这里居然成功了，说明 AAD 校验形同虚设，安全性就有问题。
	if _, err := c.DecryptWithAAD(ctx, ciphertext, []byte("wrong-aad")); err == nil {
		t.Fatal("使用错误 AAD 解密应当失败")
	}
}

// 测试 4：KV 存储的写入 → 读取 → 删除是否正常工作。
func TestIntegrationKVRoundTrip(t *testing.T) {
	c := newIntegrationClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 用一个专门的子路径，避免和其他测试的数据混在一起
	path := "kms-test/kv-roundtrip"

	if err := c.Put(ctx, path, map[string]interface{}{"password": "abc"}); err != nil {
		t.Fatalf("Put() error = %v", err)
	}
	data, err := c.Get(ctx, path)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if data["password"] != "abc" {
		t.Fatalf("KV 数据 = %v, want password=abc", data)
	}

	// 测试完把数据删掉，保持 Vault 干净
	if err := c.Delete(ctx, path); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
}

// 测试 5：一站式接口"加密后保存 / 读取后解密"是否走通，并检查存进去的确实是密文。
func TestIntegrationPutEncryptedGetDecrypted(t *testing.T) {
	c := newIntegrationClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	path := "kms-test/encrypted-roundtrip"
	plaintext := []byte("encrypt-then-store-123")

	if err := c.PutEncrypted(ctx, path, plaintext); err != nil {
		t.Fatalf("PutEncrypted() error = %v", err)
	}
	// defer：无论测试成功还是中途失败，结束时都会删除测试数据
	defer func() { _ = c.Delete(ctx, path) }()

	// 先把 KV 里的原始数据读出来看看
	data, err := c.Get(ctx, path)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	ciphertext, ok := data["ciphertext"].(string)
	if !ok {
		t.Fatalf("KV 中未找到 ciphertext 字段: %v", data)
	}

	// 安全检查：存进去的密文里绝对不能出现明文内容
	if bytes.Contains([]byte(ciphertext), plaintext) {
		t.Fatal("KV 中存储的密文不应包含明文")
	}

	// 最后验证一站式读取解密能还原原文
	got, err := c.GetDecrypted(ctx, path)
	if err != nil {
		t.Fatalf("GetDecrypted() error = %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("GetDecrypted() = %q, want %q", got, plaintext)
	}
}
