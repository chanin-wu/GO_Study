package main

import (
	"fmt"
	"math/rand"
	"time"

	"gopkg.in/gomail.v2"
)

// 生成随机数字验证码
func generateCode(length int) string {
	// 意图：用当前时间戳作为种子，创建一个新的随机数生成器
	r := rand.New(rand.NewSource(time.Now().UnixNano())) // 赋值给 r
	code := ""
	for i := 0; i < length; i++ {
		code += fmt.Sprintf("%d", r.Intn(10)) // 用 r.Intn
	}
	return code
}

func sendQQMail(to string, code string) error {
	from := "你的QQ号@qq.com"
	authCode := "你的授权码"

	m := gomail.NewMessage()
	m.SetHeader("From", from)
	m.SetHeader("To", to)
	m.SetHeader("Subject", "您的验证码")
	m.SetBody("text/html", fmt.Sprintf("您的验证码是：<b>%s</b>，5分钟内有效。", code))

	// QQ邮箱 SMTP 服务器：smtp.qq.com，端口 465（SSL）
	d := gomail.NewDialer("smtp.qq.com", 465, from, authCode)

	return d.DialAndSend(m)
}

func main() {
	code := generateCode(6)
	err := sendQQMail("接收者邮箱@qq.com", code)
	if err != nil {
		fmt.Println("发送失败:", err)
		return
	}
	fmt.Println("验证码已发送:", code)
}
