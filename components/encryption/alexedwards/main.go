// 文件导读（子项目：components/encryption/alexedwards）
// ------------------------------------------------------------
// 本文件演示第三方库 github.com/alexedwards/argon2id 的用法。这个库把 Argon2id
// 口令哈希封装成"三件套"：CreateHash 生成哈希、ComparePasswordAndHash 校验口令、
// CheckHash 校验口令并返回哈希里记录的旧参数。
//
// 【为什么需要口令哈希？先打个比方】
// 网站绝不能把用户的明文口令直接存进数据库——万一数据库被拖走，口令就全泄露了。
// 正确做法：把口令喂进一台"绞肉机"（哈希函数），只保存绞出来的"肉馅"（哈希值）。
// 绞肉机的特点：进去容易、出来难，而且不可逆——没法从肉馅还原出原来的肉。
// 用户登录时把输入的口令再绞一次，比较两份肉馅是否一致即可，全程不需要知道原口令。
//
// 【为什么不用普通哈希（MD5/SHA256），而要用 Argon2id？】
// 普通哈希算得飞快，显卡一秒能穷举几十亿次口令，拖库后暴力破解毫无压力。
// Argon2id 是 2015 年密码哈希竞赛（PHC）的冠军算法（标准文档 RFC 9106），
// 它"故意设计得又慢又吃内存"：本例每算一次要占 64 MiB 内存、跑 3 轮迭代。
// 攻击者每猜一个口令也得付出同样的时间和内存，暴力破解成本被抬到极高。
//
// 【PHC 格式：一串"自带说明书"的哈希字符串】
// $argon2id$v=19$m=65536,t=3,p=4$<base64编码的盐>$<base64编码的哈希值>
//  └算法名   └版本  └参数(m内存,t轮数,p并行度)  └盐           └派生密钥
// 参数和盐都写在字符串里，将来升级参数（如内存翻倍）时旧哈希依然能解析、能校验，
// 这就为"透明升级"（老用户下次登录时悄悄用新参数重新哈希）打下了基础。
//
// 【什么是盐？】
// 盐是一段随机数据，计算哈希时掺进口令里，像给每碗粥加不同的调料：
// 即使两个用户口令相同，存下的哈希也完全不同，
// 攻击者预先算好的"彩虹表"（口令→哈希对照表）就查不到答案了。
//
// 【本文件用到的三个库函数】
// 1. CreateHash：生成随机盐 → 派生哈希 → 拼成 PHC 格式字符串，一步到位。
// 2. ComparePasswordAndHash：从 PHC 串里解析参数和盐 → 重新派生 → 比较。
// 3. CheckHash：校验口令的同时返回哈希里记录的旧参数，便于判断参数是否过旧、
//    要不要做"透明升级"。
//
// 【执行流程】
// 1. 准备示例口令和一组参数（64 MiB 内存、3 轮、4 并行、16 字节盐、32 字节输出）。
// 2. CreateHash 生成 PHC 哈希串并统计耗时。
// 3. 正确口令校验应返回 true，错误口令校验应返回 false。
// 4. CheckHash 取出哈希中记录的旧参数并打印。
package main

// 【Go 语法】import：导入本文件要用到的包，括号里可以一次列多个。
// - fmt：格式化输出（Println 打印一行，Printf 按格式模板打印）。
// - time：取当前时间、计算耗时。
// - github.com/alexedwards/argon2id：第三方库（需先 go get 下载），
//   它在 Go 官方扩展库 x/crypto/argon2 之上，封装了"盐+参数+PHC 编码+校验"整条流水线。
import (
	"fmt"
	"time"

	"github.com/alexedwards/argon2id"
)

// 【Go 语法】func main：程序入口。可执行程序必须是 package main 且包含 main 函数，
// 运行 go run . 或编译出的二进制时，都从这里开始执行。
func main() {
	// 打印演示标题。
	fmt.Println("==================== alexedwards/argon2id 口令哈希 ====================")

	// 【Go 语法】:= 是"声明并赋值"的简写，编译器自动推断变量类型。
	// 这里准备要被哈希的示例口令（字符串类型）。
	password := "correct horse battery staple"

	// 【Go 语法】&argon2id.Params{...}：
	// - Params 是库里定义的结构体（struct），把一组相关参数打包成一个类型；
	// - & 是"取地址"运算符，得到指向该结构体的指针 *argon2id.Params，
	//   库函数要求传指针，便于直接读取这份参数而不必拷贝一份。
	// 【每个参数什么含义？】它们共同决定"绞肉机"有多费力：
	// - Memory=64*1024 即 64 MiB：每次哈希要占用的内存（越大越抗 GPU 破解）；
	// - Iterations=3：迭代轮数，同一块内存反复算 3 遍（越久越难猜）；
	// - Parallelism=4：并行度，允许 4 个"工人"同时干活（利用多核加速）；
	// - SaltLength=16：随机盐的长度 16 字节（128 位，保证盐不会撞重）；
	// - KeyLength=32：最终输出的哈希长度 32 字节（256 位）。
	// 【Go 语法】64 * 1024 是常量表达式，编译期就计算出结果。
	params := &argon2id.Params{
		Memory:      64 * 1024, // 64 MiB
		Iterations:  3,
		Parallelism: 4,
		SaltLength:  16,
		KeyLength:   32,
	}

	// 记录开始时间，稍后测量耗时——Argon2id 故意慢，"慢"正是它的安全价值。
	start := time.Now()

	// CreateHash：一步完成"生成随机盐 → 派生哈希 → 拼 PHC 字符串"。
	// 【Go 语法】Go 函数可以返回多个值，惯用法是"结果值 + error"；
	// 【Go 语法】if err != nil 是 Go 处理错误的标准姿势：出错了就打印并 return 退出。
	hash, err := argon2id.CreateHash(password, params)
	if err != nil {
		fmt.Println("生成哈希失败:", err)
		return
	}
	// time.Since(start) 返回从 start 到现在经过的时长。
	elapsed := time.Since(start)

	// 打印结果。hash 这一整串"自带"算法名、版本、参数、盐和哈希值，
	// 存数据库时原样保存它即可，不用再单独存参数和盐。
	fmt.Println("PHC 哈希:", hash)
	fmt.Println("耗时:", elapsed)
	fmt.Println("说明：哈希串自带算法、版本、参数、盐和派生密钥；也可直接使用 argon2id.DefaultParams。")

	// 校验第一步：用"当初的正确口令"比对，预期返回 true。
	// 库会自动从 hash 字符串里解析出盐和参数，再用同样参数重新派生、比较。
	match, err := argon2id.ComparePasswordAndHash(password, hash)
	if err != nil {
		fmt.Println("校验失败:", err)
		return
	}
	fmt.Println("正确口令校验:", match)

	// 校验第二步：故意用错误口令比对，预期返回 false。
	// 【Go 语法】这里用 = 而非 :=：match 和 err 之前已声明过，这里只是重新赋值。
	match, err = argon2id.ComparePasswordAndHash("wrong password", hash)
	if err != nil {
		fmt.Println("校验失败:", err)
		return
	}
	fmt.Println("错误口令校验:", match)

	// CheckHash：作用类似 ComparePasswordAndHash，但会额外返回哈希里记录的参数 oldParams。
	// 【Go 语法】一个函数可以一次返回三个值：是否匹配 + 旧参数结构体 + 错误。
	// 【用途】若哈希是多年前用"旧参数"（比如内存只给 4 MiB）生成的，
	// 校验通过后检查 oldParams 是否低于当前安全标准；是，就用新参数重新哈希存库——
	// 用户毫无感知，这就是"透明升级"。
	match, oldParams, err := argon2id.CheckHash(password, hash)
	if err != nil {
		fmt.Println("CheckHash 失败:", err)
		return
	}
	// 【Go 语法】Printf 的格式化动词：%v 打印布尔值 true/false，%d 打印整数，
	// \n 表示换行。这里把旧参数逐项打印出来，方便和当前推荐参数对比。
	fmt.Printf("CheckHash: match=%v, m=%d, t=%d, p=%d, saltLen=%d, keyLen=%d\n",
		match, oldParams.Memory, oldParams.Iterations, oldParams.Parallelism, oldParams.SaltLength, oldParams.KeyLength)
}
