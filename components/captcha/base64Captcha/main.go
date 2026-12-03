package main

import (
	"fmt"

	"github.com/mojocn/base64Captcha"
)

type Captcha struct {
	ID     string
	Answer string
	Image  string
}

/*
`*Captcha` ： 类型 ，表示“指向`Captcha` 的指针”。
`&Captcha{...}` ： 表达式 ，先创建一个`Captcha` 结构体字面量，再取它的地址，结果类型正好是`*Captcha` 。
*/
func GenerateCaptcha() (*Captcha, error) {
	// 配置 DriverString
	// 关键：通过 Source 字段指定英文和数字的组合
	// 建议剔除易混淆字符（0/O, 1/l/I），降低用户识别难度
	driver := &base64Captcha.DriverString{
		Height:          60,
		Width:           240,
		NoiseCount:      5,                                // 干扰点数量
		ShowLineOptions: base64Captcha.OptionShowSineLine, // 可选：添加干扰线
		Length:          4,                                // 验证码长度
		Source:          "23456789abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ",
	}

	// 转换字体（DriverString 必须调用 ConvertFonts 才能正常渲染）
	driver = driver.ConvertFonts()

	// 使用默认的内存存储（生产环境可替换为 Redis 等）
	store := base64Captcha.DefaultMemStore

	// 创建验证码实例并生成
	c := base64Captcha.NewCaptcha(driver, store)
	id, b64s, answer, err := c.Generate()
	if err != nil {
		return nil, err
	}

	// 输出结果
	// id 需要返回给前端，用于后续校验
	// b64s 是完整的 Base64 图片字符串（含 data:image/png;base64, 前缀），可直接给 <img> 标签
	fmt.Println("Captcha ID:", id)
	fmt.Println("Base64 Image:", b64s)
	fmt.Println("Answer:", answer)

	return &Captcha{
		ID:     id,
		Answer: answer,
		Image:  b64s,
	}, nil
}

// VerifyCaptcha 校验验证码
// id 验证码 ID
// answer 用户输入的验证码
func VerifyCaptcha(id string, answer string) bool {
	store := base64Captcha.DefaultMemStore
	return store.Verify(id, answer, true)
}

func main() {
	captcha, err := GenerateCaptcha()
	if err != nil {
		fmt.Println("生成验证码失败:", err)
		return
	}

	valid := VerifyCaptcha(captcha.ID, captcha.Answer)
	fmt.Println("验证验证码:", valid)
}
