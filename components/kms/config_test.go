// config_test.go 是"单元测试"文件——测试 config.go 里的 token 查找逻辑是否正确。
//
// 【小白必读】Go 的测试规则：
//  1. 测试文件名必须以 _test.go 结尾，Go 才会把它当测试代码（正常编译时会自动忽略）。
//  2. 函数名必须以 Test 开头，后面跟一个大写字母，比如 TestResolveTokenFromFile。
//  3. 函数参数必须是 t *testing.T，通过它来报告"通过还是失败"。
//  4. 运行测试的命令：go test ./...
//
// 这些测试不需要连接 Vault，运行很快，适合随时执行检查代码有没有被改坏。
package kms

import (
	"os"            // 用来写临时文件、模拟环境变量
	"path/filepath" // 用来拼接文件路径（自动适配 Windows 的反斜杠）
	"testing"       // Go 自带的测试工具包
)

// 测试场景 1：直接传入 token 时，应该原样返回。
// 参数 t 是测试管理器，失败时用 t.Fatalf 输出原因并判定这个测试不通过。
func TestResolveTokenExplicit(t *testing.T) {
	// 直接构造一个配置单，只填 token 字段，看 resolveToken 会不会返回它
	got, err := resolveToken(config{token: "hvs.explicit"})
	if err != nil {
		t.Fatalf("resolveToken() error = %v", err)
	}
	if got != "hvs.explicit" {
		t.Fatalf("resolveToken() = %q, want %q", got, "hvs.explicit")
	}
}

// 测试场景 2：从文件读取 token 时，应该能读出来，并且自动去掉末尾的换行符。
func TestResolveTokenFromFile(t *testing.T) {
	// t.TempDir() 创建一个临时文件夹，测试结束后 Go 会自动删掉，不污染你的电脑
	path := filepath.Join(t.TempDir(), "token.txt")

	// 故意在 token 后面加一个换行符 \n，模拟真实的文本文件
	// 0600 是文件权限：只有当前用户能读写，适合存密码
	if err := os.WriteFile(path, []byte("hvs.fromfile\n"), 0600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	got, err := resolveToken(config{tokenFile: path})
	if err != nil {
		t.Fatalf("resolveToken() error = %v", err)
	}
	// 期望得到 "hvs.fromfile"（没有换行符），说明程序正确清理了空白
	if got != "hvs.fromfile" {
		t.Fatalf("resolveToken() = %q, want %q", got, "hvs.fromfile")
	}
}

// 测试场景 3：没传 token 也没指定文件时，应该从环境变量 VAULT_TOKEN 读取。
func TestResolveTokenFromEnv(t *testing.T) {
	// t.Setenv 临时设置环境变量，测试结束后自动恢复原值，不影响其他测试
	t.Setenv("VAULT_TOKEN", "hvs.fromenv")
	got, err := resolveToken(config{}) // 空配置单
	if err != nil {
		t.Fatalf("resolveToken() error = %v", err)
	}
	if got != "hvs.fromenv" {
		t.Fatalf("resolveToken() = %q, want %q", got, "hvs.fromenv")
	}
}

// 测试场景 4：多个来源同时存在时，必须优先用"直接传入的 token"。
// 这验证的是我们之前说的优先级规则。
func TestResolveTokenPrecedence(t *testing.T) {
	t.Setenv("VAULT_TOKEN", "hvs.fromenv") // 环境变量里有一个
	path := filepath.Join(t.TempDir(), "token.txt")
	if err := os.WriteFile(path, []byte("hvs.fromfile"), 0600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	// 同时提供：直接传入的 token + 文件 + 环境变量
	got, err := resolveToken(config{token: "hvs.explicit", tokenFile: path})
	if err != nil {
		t.Fatalf("resolveToken() error = %v", err)
	}
	// 正确答案应该是直接传入的那个，说明优先级最高
	if got != "hvs.explicit" {
		t.Fatalf("显式 token 应优先，got %q", got)
	}
}

// 测试场景 5：三个来源都没有时，必须报错，而不是静默地用空密码去连 Vault。
func TestResolveTokenMissing(t *testing.T) {
	t.Setenv("VAULT_TOKEN", "") // 把环境变量清空
	if _, err := resolveToken(config{}); err == nil {
		t.Fatal("resolveToken() 在没有任何 token 来源时应返回错误")
	}
}

// 测试场景 6：token 文件存在但内容是空白时，也要报错。
func TestResolveTokenEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.txt")
	if err := os.WriteFile(path, []byte(" \n"), 0600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	if _, err := resolveToken(config{tokenFile: path}); err == nil {
		t.Fatal("resolveToken() 在 token 文件为空时应返回错误")
	}
}
