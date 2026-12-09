// config.go 负责处理"配置"——也就是告诉 KMS 客户端：
// Vault 在哪里、用哪个密钥、超时多久、token 从哪里来等等。
//
// 这里用了 Go 里很流行的一种写法，叫"函数式选项模式"（Functional Options）。
// 通俗理解：就像去餐厅点菜，"默认套餐"是固定的，但你可以额外点"不要香菜""多加辣"。
// 每一个 WithXXX 函数就是一张"加点小纸条"，最后统一交给厨房（New 函数）处理。
// 这样做的好处是：参数再多也不会乱，而且不传参数时会自动用默认值。
package kms

import (
	"errors"  // 用来创建简单的错误信息（不需要格式化时用这个）
	"fmt"     // 用来拼错误信息，比如把文件路径和原因塞进一句话里
	"os"      // 用来读文件和读环境变量（系统级别的设置）
	"strings" // 用来处理字符串，比如去掉前后空格
	"time"    // 用来表示时间长度，比如 15 秒
)

// Option 是"配置选项"的类型定义。
// 它的意思是：一个"能修改 config 配置单的函数"。
// 你写的每一个 kms.WithAddress(...) 返回的都是这样一个函数，
// New 函数会把它们一个一个执行，把配置单改好。
type Option func(*config)

// config 是"配置单"本身，里面装着所有可以设置的参数。
// 注意它首字母小写，说明是内部使用的，外部代码看不到也改不了。
type config struct {
	address    string        // Vault 服务器地址，比如 http://127.0.0.1:8200
	token      string        // 直接写明的 token（密码）
	tokenFile  string        // 存放 token 的文件路径
	transitKey string        // 用哪个加密密钥
	kvMount    string        // KV 存储引擎挂载在哪里（默认是 secret）
	timeout    time.Duration // 一次请求最多等多久
}

// defaultConfig 生成一张"默认配置单"。
// 用户没有特别指定的参数，就都用这里的值。
// 因为先有默认值，用户只需要覆盖自己关心的那几项，用起来很省心。
func defaultConfig() config {
	return config{
		address:    DefaultAddress,    // 默认连接本机的 Vault
		transitKey: DefaultTransitKey, // 默认用 chanin-key 这把密钥
		kvMount:    DefaultKVMount,    // 默认 KV 存储挂在 secret/ 下
		timeout:    DefaultTimeout,    // 默认 15 秒超时
	}
}

// WithAddress 用来指定 Vault 的地址。
// 返回值是一个 Option（也就是"修改配置单的函数"）。
// 参数 address：比如 "http://127.0.0.1:8200"。
// 小细节：如果传了空字符串或全是空格，就忽略它，继续用默认值，避免把配置改坏。
func WithAddress(address string) Option {
	return func(c *config) {
		if strings.TrimSpace(address) != "" { // TrimSpace 去掉字符串前后的空格和换行
			c.address = strings.TrimSpace(address)
		}
	}
}

// WithToken 用来直接告诉程序 token 是什么（token 相当于访问 Vault 的密码）。
// 参数 token：token 字符串，比如 "hvs.xxxxxx"。
// 注意：这种方式要把密码写在代码里，只适合临时测试；
// 正式项目更推荐用 WithTokenFile，把密码放在文件里，不写进代码。
func WithToken(token string) Option {
	return func(c *config) {
		c.token = strings.TrimSpace(token) // 去掉可能的换行，防止读文件时多出空白导致密码错误
	}
}

// WithTokenFile 用来告诉程序："去这个文件里读 token"。
// 参数 path：文件完整路径，Windows 下可以是 WSL 的 UNC 路径。
// 这种方式的优先级比环境变量 VAULT_TOKEN 更高（具体见下面的 resolveToken）。
func WithTokenFile(path string) Option {
	return func(c *config) {
		c.tokenFile = strings.TrimSpace(path)
	}
}

// WithTransitKey 用来指定"用哪把密钥加密"。
// Vault 的 Transit 引擎里可以创建很多把密钥，每把有自己的名字。
// 不指定的话默认用 demo-key。
func WithTransitKey(name string) Option {
	return func(c *config) {
		if strings.TrimSpace(name) != "" {
			c.transitKey = strings.TrimSpace(name)
		}
	}
}

// WithKVMount 用来指定 KV（键值存储）引擎挂在 Vault 的哪个位置。
// 默认值是 "secret"，对应你之前用的命令 vault kv put secret/demo。
// 如果你的 Vault 把 KV 挂在别的地方（比如 kv/），就写 WithKVMount("kv")。
// 这个配置项很重要：Go 官方 SDK 默认挂在 "kv-v2"，跟你的 Vault 不一致会报 404 错误。
func WithKVMount(mount string) Option {
	return func(c *config) {
		if strings.TrimSpace(mount) != "" {
			c.kvMount = strings.TrimSpace(mount)
		}
	}
}

// WithTimeout 用来设置"每次请求最多等多久"，防止网络出问题时程序一直卡住。
// 参数 d 是 time.Duration 类型，比如 10*time.Second 表示 10 秒。
// 只有大于 0 的值才有效，传 0 或负数就忽略，继续用默认值。
func WithTimeout(d time.Duration) Option {
	return func(c *config) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// resolveToken 的作用是"找到正确的 token"。
// 它按照下面的优先级顺序找，找到第一个可用的就立刻返回：
//  1. 用 WithToken 直接传进来的（最优先，因为是明确指定的）
//  2. 用 WithTokenFile 指定的文件里读出来的
//  3. 操作系统环境变量 VAULT_TOKEN 里的
//
// 如果三个地方都没有，就返回一个错误，提醒用户去设置。
//
// 参数 cfg：前面填好的配置单。
// 返回值有两个：第一个是找到的 token 字符串，第二个是错误信息（没出错时是 nil）。
// Go 语言的习惯就是函数和错误"成对返回"，调用方必须自己检查错误。
func resolveToken(cfg config) (string, error) {
	// 第 1 优先级：直接传进来的 token
	if cfg.token != "" {
		return cfg.token, nil // nil 表示"没有错误"
	}

	// 第 2 优先级：从文件里读
	if cfg.tokenFile != "" {
		data, err := os.ReadFile(cfg.tokenFile) // 一次性把文件全部读进内存
		if err != nil {
			// %q 会把路径用引号包起来显示，%w 表示"把原始错误包在里面"，方便追查原因
			return "", fmt.Errorf("读取 token 文件 %q 失败: %w", cfg.tokenFile, err)
		}
		token := strings.TrimSpace(string(data)) // 文件内容转成字符串，并去掉末尾的换行符
		if token == "" {
			return "", fmt.Errorf("token 文件 %q 为空", cfg.tokenFile)
		}
		return token, nil
	}

	// 第 3 优先级：环境变量
	if token := strings.TrimSpace(os.Getenv("VAULT_TOKEN")); token != "" {
		return token, nil
	}

	// 三个地方都没有，只能报错了
	return "", errors.New("未找到 Vault token：请设置 VAULT_TOKEN 环境变量或使用 WithToken / WithTokenFile")
}
