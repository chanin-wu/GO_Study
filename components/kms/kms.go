// Package kms（包 kms）提供基于 HashiCorp Vault 的密钥管理能力。
//
// 先解释几个名词，零基础也能看懂：
//
//   - Vault：一个专门存密码、密钥的保险箱软件，跑在你的 Docker 容器里。
//   - KMS：Key Management Service（密钥管理服务）的缩写，就是"管钥匙的服务"。
//   - 明文：能直接看懂的原始内容，比如 "password=abc"。
//   - 密文：加密后的一串乱码，比如 "vault:v1:ebY46l/..."，别人看不懂。
//   - Transit 引擎：Vault 里的一个功能，专门负责"加密/解密"。
//     最大特点是：真正的加密密钥一直待在 Vault 里，永远不会传到我们的程序里，
//     所以即使我们的程序被攻破，黑客也拿不到密钥。这比自己在代码里写密钥安全得多。
//   - KV 引擎：Key-Value（键值对）存储，可以理解成"带密码的字典"，
//     用来存 secret/demo 这类数据，而且会保留历史版本。
//
// 这个包提供的核心能力：
//   - Encrypt / Decrypt：把明文变成密文，把密文变回明文
//   - Put / Get / Delete：往 Vault 的 KV 存储里写数据、读数据、删数据
//   - PutEncrypted / GetDecrypted：上面两组功能的组合，实现"加密后保存，读取时解密"
//
// 最简单的用法（三步走）：
//
//	c, err := kms.New(kms.WithTokenFile("token文件路径")) // 第 1 步：创建客户端
//	if err != nil { /* 处理错误 */ }
//	cipher, err := c.Encrypt(ctx, []byte("hello"))        // 第 2 步：加密
//	plain, err := c.Decrypt(ctx, cipher)                  // 第 3 步：解密
package kms

import (
	"context"         // 用来控制"这次任务最多执行多久"，超时就自动取消
	"encoding/base64" // 用来把二进制数据转换成纯文本（Vault 要求加密内容用这种格式传）
	"errors"          // 用来创建简单的错误信息
	"fmt"             // 用来拼装带详细信息的错误
	"strings"         // 用来去掉字符串前后多余的空格
	"time"            // 用来表示时间（比如 15 秒）

	// 下面两个是 HashiCorp 官方提供的 Vault 工具包，我们不用自己写网络请求。
	// 前面的 vault 是给它起个简称，后面写 vault.New 就等于写这个长名字。
	vault "github.com/hashicorp/vault-client-go"
	"github.com/hashicorp/vault-client-go/schema" // schema 里定义了请求和响应的数据格式
)

// const 定义"常量"——固定不变的值。放在这里集中管理，
// 以后要改地址或密钥名，只改这一处就行，不用满代码找。
const (
	// DefaultAddress 默认 Vault 地址。
	// 127.0.0.1 就是"本机"，8200 是 Vault 默认的端口号。
	// 你的 Docker 把容器端口映射到了主机，所以 Windows 直接访问这个地址就能连上。
	DefaultAddress = "http://127.0.0.1:8200"

	// DefaultTransitKey 默认使用的加密密钥名字。
	// 这个密钥是我们在 Vault 里提前创建好的（类型 AES-256-GCM）。
	DefaultTransitKey = "chanin-key"

	// DefaultKVMount 默认 KV 存储引擎的挂载点。
	// 对应你命令行里的 secret/demo 中的 "secret" 那一段。
	DefaultKVMount = "secret"

	// DefaultTimeout 默认每次请求最多等 15 秒。
	// time.Second 就是"1 秒"，15 * time.Second 就是 15 秒。
	DefaultTimeout = 15 * time.Second
)

// Client 是 KMS 客户端对象——你可以把它想象成"通往 Vault 的遥控器"。
// 创建一次之后可以反复使用，而且多个线程同时使用也没问题（专业说法叫"线程安全"）。
// 它里面藏着三个字段（外部看不到，只能通过方法使用）：
type Client struct {
	vault      *vault.Client // 真正的 Vault 连接器，负责发网络请求
	transitKey string        // 默认用哪把密钥加密
	kvMount    string        // KV 存储挂载在哪里
}

// New 用来创建一个 KMS 客户端。
//
// 参数 opts 是"可变参数"——你可以传 0 个、1 个或多个配置选项，
// 比如 kms.WithAddress(...)、kms.WithTokenFile(...)。
// 如果不传任何选项，就全部使用上面 const 里的默认值。
//
// 返回值有两个：客户端对象 和 错误。
// 如果出错，客户端会是 nil（空），错误里会写明原因。
func New(opts ...Option) (*Client, error) {
	// 第 1 步：先拿一张默认配置单
	cfg := defaultConfig()

	// 第 2 步：把用户传进来的选项一个一个执行，修改配置单。
	// 比如用户传了 WithAddress("http://其它地址")，这里就会把 cfg.address 改掉。
	for _, opt := range opts {
		opt(&cfg)
	}

	// 第 3 步：找出 token（访问 Vault 的密码），找不到就直接报错返回
	token, err := resolveToken(cfg)
	if err != nil {
		return nil, err
	}

	// 第 4 步：用配置单上的地址和超时时间，创建 Vault 的官方客户端
	vc, err := vault.New(
		vault.WithAddress(cfg.address),
		vault.WithRequestTimeout(cfg.timeout),
	)
	if err != nil {
		return nil, fmt.Errorf("创建 Vault 客户端失败: %w", err)
	}

	// 第 5 步：把 token 设置进去。相当于每次请求都自动带上"密码"。
	if err := vc.SetToken(token); err != nil {
		return nil, fmt.Errorf("设置 Vault token 失败: %w", err)
	}

	// 第 6 步：打包成我们自己的 Client 返回出去。
	// &Client{...} 的意思是"创建一个 Client 并返回它的地址"。
	return &Client{vault: vc, transitKey: cfg.transitKey, kvMount: cfg.kvMount}, nil
}

// Ping 用来测试"能不能连上 Vault、token 对不对"。
// 它去读 Vault 的 sys/health（健康检查）接口，能读通就说明一切正常。
// 参数 ctx 是上下文（用来控制超时），后面所有方法都有这个参数。
// 返回值只有 error：没问题返回 nil，有问题返回具体错误。
func (c *Client) Ping(ctx context.Context) error {
	if _, err := c.vault.Read(ctx, "sys/health"); err != nil {
		return fmt.Errorf("Vault 健康检查失败: %w", err)
	}
	return nil
}

// Encrypt 用默认的密钥加密明文。
// 参数 plaintext 是 []byte 类型——"字节切片"，可以理解成"一段二进制数据"。
// 字符串可以用 []byte("内容") 转换成它。
// 返回值是密文字符串，长得像 "vault:v1:xxxx"，其中 v1 表示用的是第 1 版密钥。
func (c *Client) Encrypt(ctx context.Context, plaintext []byte) (string, error) {
	// 这里转手调用内部函数 encrypt，密钥用默认的，AAD 传 nil（表示不用）
	return c.encrypt(ctx, c.transitKey, plaintext, nil)
}

// Decrypt 解密由 Encrypt 生成的密文，返回原始的字节数据。
// 想变成字符串的话：string(结果)。
func (c *Client) Decrypt(ctx context.Context, ciphertext string) ([]byte, error) {
	return c.decrypt(ctx, c.transitKey, ciphertext, nil)
}

// EncryptWithKey 用"你指定的密钥"加密，而不是默认的 demo-key。
// 这在你有多个密钥、想分开管理不同业务数据时很有用。
func (c *Client) EncryptWithKey(ctx context.Context, key string, plaintext []byte) (string, error) {
	return c.encrypt(ctx, key, plaintext, nil)
}

// DecryptWithKey 用"你指定的密钥"解密。
// 注意：加密时用的密钥和解密时用的密钥必须一致，否则解不开。
func (c *Client) DecryptWithKey(ctx context.Context, key, ciphertext string) ([]byte, error) {
	return c.decrypt(ctx, key, ciphertext, nil)
}

// EncryptWithAAD 加密时附带 AAD。
//
// AAD 全称是 Additional Authenticated Data（附加认证数据）。
// 打个比方：密文像一个上了锁的箱子，AAD 就像箱子上贴的"收货人标签"。
// 这个标签本身是明文的（不保密），但它也参与校验：
// 解密时必须提供一模一样的标签，否则说明箱子被掉包了，Vault 会直接拒绝解密。
// 常见用法：把用户 ID、业务编号放进去，防止把 A 用户的密文错用到 B 用户身上。
//
// 参数 aad 也是字节数据，比如 []byte("user-42")。
func (c *Client) EncryptWithAAD(ctx context.Context, plaintext, aad []byte) (string, error) {
	return c.encrypt(ctx, c.transitKey, plaintext, aad)
}

// DecryptWithAAD 解密时提供加密时用过的 AAD。
// 如果 AAD 不对，即使密文是对的也会解密失败——这正是它的安全作用。
func (c *Client) DecryptWithAAD(ctx context.Context, ciphertext string, aad []byte) ([]byte, error) {
	return c.decrypt(ctx, c.transitKey, ciphertext, aad)
}

// EncryptString 是 Encrypt 的"字符串便捷版"。
// 你不用自己写 []byte(...)，直接传字符串，返回密文字符串。
func (c *Client) EncryptString(ctx context.Context, plaintext string) (string, error) {
	return c.Encrypt(ctx, []byte(plaintext))
}

// DecryptString 是 Decrypt 的"字符串便捷版"。
// 解密后直接返回字符串，不用自己转换。
func (c *Client) DecryptString(ctx context.Context, ciphertext string) (string, error) {
	plain, err := c.Decrypt(ctx, ciphertext)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// encrypt 是真正干加密活的"内部函数"（小写开头表示外部调用不到）。
// 上面那些 Encrypt、EncryptWithKey、EncryptWithAAD 最终都汇聚到这里，
// 好处是加密逻辑只写一份，改一处所有地方都生效。
//
// 参数说明：
//   - key：用哪把密钥
//   - plaintext：要加密的原始数据
//   - aad：附加认证数据，不用的话传 nil
func (c *Client) encrypt(ctx context.Context, key string, plaintext, aad []byte) (string, error) {
	// 防御性检查：先挡住明显错误的输入，给出清楚的中文提示，而不是让程序报莫名其妙的错
	if strings.TrimSpace(key) == "" {
		return "", errors.New("Transit 密钥名不能为空")
	}
	if len(plaintext) == 0 {
		return "", errors.New("明文不能为空")
	}

	// Vault 的接口要求明文必须是 base64 格式。
	// 什么是 base64？它是一种"把任意二进制数据变成纯文本"的编码方式，
	// 这样数据在网络上传输时不会因为特殊字符出问题。
	// 注意：base64 只是编码，不是加密——谁都能轻松解码回来。
	req := schema.TransitEncryptRequest{
		Plaintext: base64.StdEncoding.EncodeToString(plaintext),
	}
	// 如果调用方传了 AAD，也要同样编码后放进请求里
	if len(aad) > 0 {
		req.AssociatedData = base64.StdEncoding.EncodeToString(aad)
	}

	// 真正发出网络请求：调用 Vault 的 transit/encrypt/密钥名 接口
	resp, err := c.vault.Secrets.TransitEncrypt(ctx, key, req)
	if err != nil {
		return "", fmt.Errorf("Vault Transit 加密失败: %w", err)
	}

	// 从 Vault 的响应里取出 ciphertext（密文）字段。
	// 这里用了"类型断言" resp.Data["ciphertext"].(string)：
	// 意思是"我确信这个字段是字符串，请把它当字符串拿出来"。
	// 后面的 ok 是布尔值（true/false），告诉你断言是否成功——
	// 如果不检查 ok 直接用，字段类型不对时程序会直接崩溃。
	ciphertext, ok := resp.Data["ciphertext"].(string)
	if !ok || ciphertext == "" {
		return "", errors.New("Vault Transit 加密响应缺少 ciphertext 字段")
	}
	return ciphertext, nil
}

// decrypt 是真正干解密活的内部函数，逻辑和 encrypt 正好相反。
func (c *Client) decrypt(ctx context.Context, key, ciphertext string, aad []byte) ([]byte, error) {
	// 同样的防御性检查
	if strings.TrimSpace(key) == "" {
		return nil, errors.New("Transit 密钥名不能为空")
	}
	if strings.TrimSpace(ciphertext) == "" {
		return nil, errors.New("密文不能为空")
	}

	// 解密请求里放密文；如果加密时用了 AAD，解密时也必须带上
	req := schema.TransitDecryptRequest{Ciphertext: ciphertext}
	if len(aad) > 0 {
		req.AssociatedData = base64.StdEncoding.EncodeToString(aad)
	}

	// 调用 Vault 的 transit/decrypt/密钥名 接口
	resp, err := c.vault.Secrets.TransitDecrypt(ctx, key, req)
	if err != nil {
		return nil, fmt.Errorf("Vault Transit 解密失败: %w", err)
	}

	// Vault 返回的明文是 base64 字符串，先取出来
	encoded, ok := resp.Data["plaintext"].(string)
	if !ok {
		return nil, errors.New("Vault Transit 解密响应缺少 plaintext 字段")
	}

	// 再把 base64 解码回原始的二进制数据，这才是我们要的明文
	plaintext, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("解码明文失败: %w", err)
	}
	return plaintext, nil
}

// Put 往 Vault 的 KV 存储里写一条数据。
//
// 参数 path：路径，相对于 secret/ 挂载点。
// 比如传 "demo"，实际写入的位置就是 secret/demo，
// 对应你命令行里的 vault kv put secret/demo password=abc。
//
// 参数 data：map[string]interface{} 类型。
// map 就是"字典"，string 是键（key）的类型，interface{} 表示值可以是任何类型。
// 比如 map[string]interface{}{"password": "abc"} 就代表 {"password": "abc"}。
func (c *Client) Put(ctx context.Context, path string, data map[string]interface{}) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("KV 路径不能为空")
	}

	// vault.WithMountPath(c.kvMount) 告诉 SDK："KV 挂在 secret，不是默认的 kv-v2"。
	// 这一步不能少，否则会报 404 找不到路由的错误。
	if _, err := c.vault.Secrets.KvV2Write(ctx, path, schema.KvV2WriteRequest{Data: data}, vault.WithMountPath(c.kvMount)); err != nil {
		return fmt.Errorf("写入 KV %q 失败: %w", path, err)
	}
	return nil
}

// Get 从 Vault 的 KV 存储里读一条数据。
// 参数 path 和 Put 一样，传 "demo" 就读 secret/demo。
// 返回值是字典（里面是各种字段）和错误。
func (c *Client) Get(ctx context.Context, path string) (map[string]interface{}, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("KV 路径不能为空")
	}
	resp, err := c.vault.Secrets.KvV2Read(ctx, path, vault.WithMountPath(c.kvMount))
	if err != nil {
		return nil, fmt.Errorf("读取 KV %q 失败: %w", path, err)
	}
	// Vault 的响应里套了一层 data，真正的用户数据在第二层，所以是 resp.Data.Data
	return resp.Data.Data, nil
}

// Delete 删除 KV 存储里某个路径的最新版本。
// KV v2 会保留历史版本，删除的是当前版本，以前的版本还能找回来。
func (c *Client) Delete(ctx context.Context, path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("KV 路径不能为空")
	}
	if _, err := c.vault.Secrets.KvV2Delete(ctx, path, vault.WithMountPath(c.kvMount)); err != nil {
		return fmt.Errorf("删除 KV %q 失败: %w", path, err)
	}
	return nil
}

// PutEncrypted 是"加密 + 保存"两步合一的高层接口。
// 工作流程：
//  1. 先把明文加密成密文
//  2. 再把密文存到 KV 里，字段名固定叫 "ciphertext"
//
// 这样存到 Vault 里的就只有乱码，即使有人翻看存储也看不到明文。
// 参数 path 是存储路径，plaintext 是要加密保存的内容。
func (c *Client) PutEncrypted(ctx context.Context, path string, plaintext []byte) error {
	// 第 1 步：加密
	ciphertext, err := c.Encrypt(ctx, plaintext)
	if err != nil {
		return err // 加密失败就没必要继续存了
	}

	// 第 2 步：把密文装进字典存起来
	return c.Put(ctx, path, map[string]interface{}{"ciphertext": ciphertext})
}

// GetDecrypted 是"读取 + 解密"两步合一的高层接口，和 PutEncrypted 配套使用。
// 工作流程：
//  1. 从 KV 读回数据
//  2. 取出里面叫 "ciphertext" 的字段
//  3. 把密文解密成明文返回
func (c *Client) GetDecrypted(ctx context.Context, path string) ([]byte, error) {
	// 第 1 步：读取
	data, err := c.Get(ctx, path)
	if err != nil {
		return nil, err
	}

	// 第 2 步：取出 ciphertext 字段，并检查它确实是字符串
	ciphertext, ok := data["ciphertext"].(string)
	if !ok || ciphertext == "" {
		return nil, fmt.Errorf("KV %q 中缺少有效的 ciphertext 字段", path)
	}

	// 第 3 步：解密
	return c.Decrypt(ctx, ciphertext)
}
