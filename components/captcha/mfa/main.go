package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// MFAService 提供 MFA 相关操作
// 组件本身不保存用户状态，密钥和恢复码哈希由调用方持久化
type MFAService struct {
	Issuer string
}

func NewMFAService(issuer string) *MFAService {
	return &MFAService{
		Issuer: issuer,
	}
}

/*
 	`(s *MFAService)` 是接收者（receiver） ，不是普通参数。
	调用时写`svc.GenerateMFA("alice")` ，Go 会自动把`svc` 当作`s` 传进去，等价于`(*MFAService).GenerateMFA(svc, "alice")` 。
	`*` 表示指针接收者，不会复制整个结构体。
*/

// ==================== 1. 生成 MFA (TOTP) ====================

// GenerateMFA 生成新的 TOTP 密钥和用于扫描的 URL
func (s *MFAService) GenerateMFA(accountName string) (secret string, url string, err error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      s.Issuer,
		AccountName: accountName,
		Period:      30,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1, // 兼容性最好
	})
	if err != nil {
		return "", "", fmt.Errorf("生成 TOTP 密钥失败: %w", err)
	}

	// 返回 secret（用于手动输入）和 url（用于生成二维码）
	return key.Secret(), key.URL(), nil
}

// ==================== 2. 验证 MFA (TOTP) ====================

// ValidateMFA 验证 TOTP 动态码
func (s *MFAService) ValidateMFA(secret, passcode string) (bool, error) {
	// 允许前后 0 个周期（30秒）的时钟漂移
	valid, err := totp.ValidateCustom(passcode, secret, time.Now().UTC(), totp.ValidateOpts{
		Period:    30,
		Skew:      0,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		return false, err
	}
	return valid, nil
}

// ==================== 3. 恢复码 MFA ====================

// GenerateRecoveryCodes 生成一组恢复码，返回明文和哈希
// 明文仅返回一次，调用方只应持久化哈希
func (s *MFAService) GenerateRecoveryCodes(count int) (plainCodes []string, hashCodes []string, err error) {
	plainCodes = make([]string, 0, count)
	hashCodes = make([]string, 0, count)

	for i := 0; i < count; i++ {
		// 生成 10 字节（80 bits）随机熵 -> Base32 编码后约 16 字符
		raw := make([]byte, 10)
		if _, err := rand.Read(raw); err != nil {
			return nil, nil, fmt.Errorf("生成随机数失败: %w", err)
		}
		// 格式化为 XXXX-XXXX-XXXX-XXXX 便于用户阅读
		code := formatRecoveryCode(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw))
		plainCodes = append(plainCodes, code)
		hashCodes = append(hashCodes, hashRecoveryCode(code))
	}

	return plainCodes, hashCodes, nil
}

// VerifyRecoveryCode 验证并消费一个恢复码（一次性），返回是否通过和剩余哈希
func (s *MFAService) VerifyRecoveryCode(hashCodes []string, inputCode string) (bool, []string) {
	inputHash := hashRecoveryCode(inputCode)

	for i, storedHash := range hashCodes {
		if storedHash == inputHash {
			// 消费该恢复码：从切片中移除，确保不可复用
			remaining := append(hashCodes[:i:i], hashCodes[i+1:]...)
			return true, remaining
		}
	}
	return false, hashCodes
}

// ==================== 辅助函数 ====================

// hashRecoveryCode 对恢复码进行标准化（去横线、转大写）并计算 SHA-256
func hashRecoveryCode(code string) string {
	normalized := strings.ToUpper(strings.ReplaceAll(code, "-", ""))
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}

// formatRecoveryCode 将连续字符串分组为 XXXX-XXXX-XXXX-XXXX 格式
func formatRecoveryCode(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func main() {
	svc := NewMFAService("Example")
	secret, url, err := svc.GenerateMFA("alice")
	if err != nil {
		fmt.Println("生成 TOTP 密钥失败:", err)
		return
	}
	fmt.Println("生成的 TOTP 密钥:", secret)
	fmt.Println("扫描二维码:", url)

	valid, err := svc.ValidateMFA("EXNDUEEWBVXVSESYXE4X2IBDLJQO2454", "029682")
	if err != nil {
		fmt.Println("验证 TOTP 密钥失败:", err)
		return
	}
	fmt.Println("验证 TOTP 密钥:", valid)

	plainCodes, hashCodes, err := svc.GenerateRecoveryCodes(1)
	if err != nil {
		fmt.Println("生成恢复码失败:", err)
		return
	}
	fmt.Println("生成的恢复码:", plainCodes)
	fmt.Println("恢复码的哈希值:", hashCodes)

	valid, remaining := svc.VerifyRecoveryCode(hashCodes, plainCodes[0])
	fmt.Println("验证恢复码:", valid)
	fmt.Println("剩余恢复码:", remaining)
}
