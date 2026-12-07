// Package credentials 定义签名所需的 AWS 凭证。
//
// 文件导读：本文件属于 sigv4official 子项目的 credentials 包，是整个子项目
// 最底层的"地基"：只定义"你是谁、用什么钥匙"，不做任何签名运算。
//
// 大白话比喻：签名就像给每封寄往 AWS 的"信"盖防伪章，盖章得用你的私章——
// AWS 访问密钥。Credentials 这个结构体就是装私章（和备用通行证）的小盒子。
//
// 为什么要单独建一个包？
//	1. 依赖最小化：本包不导入任何其他包，谁需要凭证谁来取，包之间关系最干净。
//	2. 一处定义、多方共用：SigV4、SigV4a 两个门面和共享核心 internal/v4 都要
//	   接收凭证；放在独立小包里可以避免它们互相依赖、形成循环引用。
//
// 在子项目分层中的位置（文字版）：
//	credentials（凭证，本文件）—— 被下面所有层引用
//	v4（公共配置）→ internal/v4（共享签名核心）→ sigv4 / sigv4a（门面）→ main（演示）
package credentials

// Credentials 表示一组 AWS 访问凭证。
// （已有注释保留，下面补充讲解。）
// 【Go 语法】struct（结构体）把几个相关字段打包成一个类型，像一张"信息登记表"；
// 每个字段写成"字段名 类型"，相同类型的字段可以同行对齐书写。
//
// 三个字段的含义（大白话）：
//	- AccessKeyID：相当于"用户名"，是公开的账号标识，会明文出现在签名的
//	  Authorization 标头里。
//	- SecretAccessKey：相当于"密码"（真正的私章），只参与本地加密运算，
//	  绝不随请求发送——AWS 服务器存着同样的值，重算一遍来核对。
//	- SessionToken：临时凭证才有的"通行证编号"（详见下方字段注释）。
//
// 长期凭证 vs 临时凭证：AccessKeyID + SecretAccessKey 一对是长期凭证
//（在 IAM 控制台创建，长期有效）；若 SessionToken 非空，则说明这是 AWS STS
//（安全令牌服务）签发的临时凭证——好比酒店房卡：有时效、可随时作废、用完就换。
type Credentials struct {
	// AccessKeyID：AWS 访问密钥 ID，公开的账号标识（类似"用户名"）。
	AccessKeyID     string
	// SecretAccessKey：与 AccessKeyID 配对的秘密访问密钥（类似"密码"），
	// 参与所有签名运算，但绝不随请求发送。
	SecretAccessKey string
	// SessionToken 为 STS 临时凭证的会话令牌，使用长期凭证时为空。
	// （已有注释保留，补充：）非空时会随请求写入 X-Amz-Security-Token 标头并参与签名。
	SessionToken string
}
