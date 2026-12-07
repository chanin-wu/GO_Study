// 文件导读（子项目：components/encryption/argon2id）
// ------------------------------------------------------------
// 本文件是该子项目的演示程序（main 入口）；核心封装在同目录的 argon2id.go
// （Params/DeriveKey/Verify），单元测试在 argon2id_test.go。
//
// 【大背景：为什么需要 Argon2id？】
// 系统存储用户口令时绝不能存明文。做法是把口令"绞碎"成哈希值保存：
// 哈希像一台绞肉机——进去容易、出来难，而且不可逆，无法从肉馅还原出原来的肉。
// 但普通哈希（MD5/SHA256）算得太快，显卡一秒能穷举几十亿次口令。
// Argon2id（RFC 9106，2015 年密码哈希竞赛冠军算法）故意设计得又慢又吃内存：
// 每算一次都要占一大块内存并跑多轮迭代，攻击者暴力破解的成本被抬到极高。
//
// 【KDF 是什么？】
// KDF（Key Derivation Function，密钥派生函数）：输入口令和盐，输出一串"密钥"
// （这里叫 Tag）。相同输入永远得到相同输出——登录时重新算一遍再比较即可，
// 全程不需要知道"原口令长什么样"。
//
// 【盐是什么？】
// 盐是一段随机数，像给每碗粥加不同的调料：即使两个用户口令相同，
// 加了不同盐算出的哈希也完全不同，攻击者预先算好的"彩虹表"就失效了。
//
// 【本文件演示两件事】
// 1. demoKnownVector：用 RFC 9106 固定测试向量验证封装算得对不对。
//    "固定测试向量"就像考卷的标准答案：输入固定（password/somesalt，t=3，
//    m=64KiB，p=2，T=32），标准输出也固定，我们算出的结果必须一模一样。
// 2. demoPasswordHashing：用 RFC 9106 第二推荐参数（t=3, p=4, m=64MiB，
//    128 位盐, 256 位 Tag）演示真实场景：生成随机盐 → 派生哈希 → Verify 校验。
//
// 【执行流程】
// 1. main 先调用 demoKnownVector 做正确性验证。
// 2. 再调用 demoPasswordHashing 演示口令哈希与校验（含错误口令返回 false）。
package main

// 【Go 语法】import 导入标准库包，各包分工：
// - crypto/rand：密码学安全的随机数生成器（区别于 math/rand 的伪随机），
//   生成盐必须用它，保证盐不可预测；
// - encoding/base64：把字节切片编码成 base64 字符串（用可打印字符表示二进制数据）；
// - encoding/hex：把字节切片编码成十六进制字符串（如 "c790..."），便于和测试向量比对；
// - fmt：打印输出；time：计时。
import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"
)

// main 是整个演示的入口：先验证算法实现正确，再做口令哈希演示。
// 【Go 语法】package main 程序的执行起点就是 main 函数。
func main() {
	demoKnownVector()
	// 打印一个空行，把两段演示的输出隔开，更易读。
	fmt.Println()
	demoPasswordHashing()
}

// demoKnownVector 使用一组固定输入验证 x/crypto/argon2 的调用结果。
// 【为什么要做这一步？】手写封装最容易犯"参数传错顺序""理解偏差"这类错误，
// 拿固定测试向量（标准答案）做回归比对，能第一时间发现算错。
func demoKnownVector() {
	// 打印本段演示的标题。
	fmt.Println("==================== 1. x/crypto/argon2 固定测试向量 ====================")

	// 【Go 语法】[]byte("password") 把字符串转成字节切片。
	// 密码学函数都按"字节"处理数据，所以字符串要显式转成 []byte。
	// password：待派生的口令。
	password := []byte("password")
	// salt：盐。测试向量规定盐就是字符串 "somesalt"（8 字节）；
	// 真实场景应改用 crypto/rand 生成随机盐（见下面 demoPasswordHashing）。
	salt := []byte("somesalt")
	// params：参数结构体（定义在 argon2id.go），四个字段的含义：
	// - Time=3：迭代 3 轮（同一块内存反复"刷题"3 遍，越久越难暴力猜）；
	// - Memory=64：内存 64 KiB（注意单位是 KiB！64 MiB 要写成 64*1024）；
	// - Parallelism=2：2 路并行；
	// - KeyLen=32：输出 32 字节的 Tag。
	// 这些值是固定测试向量指定的，一个都不能改。
	params := Params{
		Time:        3,
		Memory:      64, // 64 KiB
		Parallelism: 2,
		KeyLen:      32,
	}

	// 调用我们封装的 DeriveKey 计算 Tag。
	// 中间两个 nil 是 secret 和 associatedData——本封装不支持它们，必须传 nil。
	// 【Go 语法】if err != nil：Go 惯用错误处理，出错就打印并结束本函数。
	tag, err := DeriveKey(password, salt, nil, nil, params)
	if err != nil {
		fmt.Println("计算失败:", err)
		return
	}

	// 官方测试向量的期望输出（十六进制字符串），相当于"标准答案"。
	// 【Go 语法】const 声明常量：编译期确定，之后不可修改。
	const expected = "c7904b6301d03676acbd4dd657486c42509ccc6d0113fce6495ef4b693392fbf"
	// 打印所用参数，方便人工核对。
	fmt.Printf("参数: t=%d, m=%d KiB, p=%d, T=%d\n", params.Time, params.Memory, params.Parallelism, params.KeyLen)
	// hex.EncodeToString 把 Tag 字节切片编码成十六进制字符串（每字节 2 个字符）。
	fmt.Println("Tag:", hex.EncodeToString(tag))
	// 比对：我们的输出与标准答案是否一致。一致说明封装正确。
	if hex.EncodeToString(tag) == expected {
		fmt.Println("固定测试向量比对：一致")
	} else {
		fmt.Println("固定测试向量比对：不一致，期望", expected)
	}
}

// demoPasswordHashing 演示使用 RFC 9106 推荐参数对口令做哈希与校验。
// 采用第二推荐参数：t=3, p=4, m=64 MiB, 128 位盐, 256 位 Tag。
// 【真实场景】注册时算一次哈希存库；登录时用同样参数再算一次比对。
func demoPasswordHashing() {
	fmt.Println("==================== 2. 口令哈希与校验 ====================")

	// 用户输入的口令，转成字节切片供密码学函数使用。
	password := []byte("correct horse battery staple")
	// 【Go 语法】make([]byte, 16) 创建长度为 16 的字节切片（元素初始全为 0），
	// 用来装 16 字节（128 位）的随机盐。
	salt := make([]byte, 16)
	// rand.Read 把盐切片填满密码学安全的随机字节。
	// 【Go 语法】这里用 _ 忽略第一个返回值（实际写入的字节数），只关心 err；
	// 随机数生成失败极罕见但必须处理——盐必须是真随机，不能凑合。
	if _, err := rand.Read(salt); err != nil {
		fmt.Println("生成随机盐失败:", err)
		return
	}

	// RFC 9106 第二推荐参数（第一推荐更激进：m=2GiB，普通机器跑起来太慢）：
	// t=3 轮迭代、m=64MiB 内存、p=4 并行、输出 32 字节。
	// "又慢又吃内存"正是安全性的来源：攻击者每猜一个口令也要付出同样的代价。
	params := Params{
		Time:        3,
		Memory:      64 * 1024, // 64 MiB
		Parallelism: 4,
		KeyLen:      32,
	}

	// 计时开始：Argon2id 故意很慢，这里测一下推荐参数在本机跑一次要多久。
	start := time.Now()
	// 派生 Tag：同样传 nil 表示不使用 secret/associatedData。
	tag, err := DeriveKey(password, salt, nil, nil, params)
	if err != nil {
		fmt.Println("计算失败:", err)
		return
	}
	elapsed := time.Since(start)

	// 打印参数与结果。盐和 Tag 都用 base64 编码成可读字符串展示。
	// 真实系统通常把"参数+盐+Tag"一起存（类似 PHC 格式），登录时取出来重新派生比对。
	fmt.Printf("参数: t=%d, m=%d KiB, p=%d, T=%d\n", params.Time, params.Memory, params.Parallelism, params.KeyLen)
	fmt.Println("盐 (base64):", base64.StdEncoding.EncodeToString(salt))
	fmt.Println("Tag (base64):", base64.StdEncoding.EncodeToString(tag))
	fmt.Println("耗时:", elapsed)

	// Verify：用正确口令+同样的盐和参数重新派生，与存的 Tag 常量时间比较，应返回 true。
	ok, err := Verify(password, salt, nil, nil, tag, params)
	if err != nil {
		fmt.Println("校验失败:", err)
		return
	}
	fmt.Println("口令校验:", ok)

	// 换错误口令再校验一次：派生出的 Tag 必然不同，应返回 false。
	// 【Go 语法】这里再次用 = 给已有变量重新赋值。
	// 注意：即使口令错误，Verify 也要老老实实算完一遍 Argon2id——
	// 这既防时序侧信道，也顺带拖慢了攻击者的在线猜测速度。
	ok, err = Verify([]byte("wrong password"), salt, nil, nil, tag, params)
	if err != nil {
		fmt.Println("校验失败:", err)
		return
	}
	fmt.Println("错误口令校验:", ok)
}
