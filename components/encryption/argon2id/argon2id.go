package main

// Argon2id 基于 golang.org/x/crypto/argon2 的实现。
//
// x/crypto/argon2 是 Argon2 的底层 KDF：
//   - Key 实现 Argon2i，IDKey 实现 Argon2id；
//   - 只返回原始派生密钥，不负责盐、PHC 编码和校验；
//   - 不支持 RFC 9106 中的 secret（K）和 associated data（X）。
//
// 参考文档：
// https://pkg.go.dev/golang.org/x/crypto/argon2
// https://www.rfc-editor.org/rfc/rfc9106
//
// ------------------------------------------------------------
// 【文件导读】
// 本文件是子项目 components/encryption/argon2id 的核心封装：
// 给 golang.org/x/crypto/argon2（Go 官方扩展库）的 Argon2id 函数
// 套上一层"参数校验 + 错误处理 + 常量时间校验"的外壳，让它更好用也更安全。
//
// 【大白话理解 Argon2id】
// 它是一台"故意很慢、很吃内存的绞肉机"：把口令和盐搅在一起，
// 输出一串谁也无法反推的"肉馅"（Tag，即派生密钥）。网站只存肉馅不存肉，
// 登录时把用户输入的口令再绞一次，比对两份肉馅是否一致即可。
// 慢和吃内存是故意的：攻击者想暴力穷举口令，每猜一次也得付出同样的代价，
// 显卡算力再强也得"租大内存刷题"，成本被抬到极高——这正是它的安全价值。
//
// 【本文件提供的三样东西】
// 1. Params 结构体：把 4 个关键参数打包（t 迭代/m 内存/p 并行/T 输出长度）。
// 2. DeriveKey：先校验参数，再调用底层 IDKey 计算 Argon2id 标签。
// 3. Verify：重新派生 + 常量时间比较，防"时序攻击"侧信道。
//
// 【使用流程】
// 1. 准备口令 []byte 和随机盐 []byte（盐要用 crypto/rand 生成）。
// 2. 选一组参数填进 Params（推荐值见 RFC 9106 或同目录 main.go 的演示）。
// 3. 注册时调 DeriveKey 得到 Tag，与盐、参数一起存库。
// 4. 登录时调 Verify 重新派生并比较，返回 true 即口令正确。
//
// 【一个已知限制】
// RFC 9106 还允许传入 secret（K）和 associated data（X）两个可选输入，
// 但底层 x/crypto/argon2 没有实现它们，所以本封装在它们非空时直接报错拒绝：
// 接口形状与 RFC 保持一致，行为则明确可预期，绝不"悄悄忽略"。

// 【Go 语法】import 导入依赖包：前三行是标准库，最后一行是官方扩展库 golang.org/x/crypto。
// - crypto/subtle：提供"常量时间"比较函数，专为密码学场景设计（见下面 Verify）；
// - errors：用一句话创建简单的错误值；
// - fmt：格式化输出，也用来生成带数值的错误信息；
// - golang.org/x/crypto/argon2：Argon2 底层实现，其中 IDKey 就是 Argon2id 本体。
import (
	"crypto/subtle"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

// Version 是 Argon2 版本号 0x13。
// 【Go 语法】const 定义常量：编译期确定、之后不可修改。
// 0x13 是十六进制的 19，对应 PHC 哈希串里的 v=19。
// 这里直接复用底层库的常量而不是手写数字，保证两边永远一致。
const Version = argon2.Version

// Params 对应 RFC 9106 的 Argon2 参数。
// 【Go 语法】struct（结构体）把几个相关字段打包成一个新类型，
// 这四个字段共同决定"绞肉机"有多费力、产出多少。
// 【调参直觉】想更难破解：加大 Memory（吃内存）或 Time（跑更多轮）；
// 想利用多核加速：调大 Parallelism。三者都要在"安全"与"用户等待时间"间权衡。
type Params struct {
	// Time 是迭代次数 t（passes），必须 >= 1。
	// 大白话：同一块内存上的计算重复做几遍。轮数越多越慢越难猜，
	// 但太慢用户会等恼火，口令存储一般 3~4 轮起步。
	Time uint32
	// Memory 是内存大小 m，单位为 KiB，必须 >= 8*Parallelism。
	// 大白话：每次哈希要"租"多大一块内存来工作。Argon2 是"内存困难"算法，
	// 内存越大，GPU/ASIC 这类"算力强、内存少"的破解设备越吃亏。
	Memory uint32
	// Parallelism 是并行度 p（lane 数），x/crypto 使用 uint8。
	// 大白话：允许几个"工人"同时干活。工人多能吃满多核 CPU，
	// 但 RFC 要求内存至少是工人数的 8 倍（KiB），给每人留够工作区。
	Parallelism uint8
	// KeyLen 是输出标签长度 T（字节），必须 >= 4。
	// 大白话：最终"肉馅"有多少。口令存储常用 32 字节（256 位）。
	KeyLen uint32
}

// DeriveKey 调用 x/crypto/argon2 的 IDKey 计算 Argon2id 标签。
//
// secret 和 associatedData 仅为保持与原实现相同的函数签名而保留；
// x/crypto/argon2 不支持这两个输入，非空时返回错误。
// 【Go 语法】看函数签名：password, salt, secret, associatedData []byte 表示
// 前四个参数类型相同，可以合并写成一行；返回值 ([]byte, error) 是
// Go 的经典组合"结果 + 错误"。
// 【在大流程中的角色】本函数就是"绞肉机"的投料口：进去 口令+盐+参数，出来 Tag。
func DeriveKey(password, salt, secret, associatedData []byte, params Params) ([]byte, error) {
	// 第一步：先校验参数是否合法。不校验就把非法参数喂给底层库，
	// 轻则算出无意义的结果，重则底层 panic 让整个程序崩溃。
	// 【Go 语法】if err := ...; err != nil 是 if 的"初始化语句 + 条件"写法：
	// err 只在 if 作用域内有效；出错就把错误层层向上抛，由调用方决定怎么处理。
	if err := validateInputs(secret, associatedData, params); err != nil {
		return nil, err
	}
	// 第二步：调用底层 IDKey（Argon2id 本体）计算并返回标签。
	// 底层参数顺序是 IDKey(password, salt, time, memory, parallelism, keyLen)，
	// 封装层替调用方把结构体字段逐一展开传入，调用方就不用背这串顺序了。
	// 【Go 语法】return 底层结果, nil：正常路径错误值为 nil（表示没有错误）。
	return argon2.IDKey(
		password,
		salt,
		params.Time,
		params.Memory,
		params.Parallelism,
		params.KeyLen,
	), nil
}

// validateInputs 检查参数与输入是否合法，任何一条不满足就返回描述清晰的错误。
// 它是"绞肉机"的安全门：坏参数进不来，避免产出垃圾 Tag 或让程序崩溃。
// 【Go 语法】小写字母开头的函数/类型只在本包内可见（包级私有），
// 外部包无法调用——这是 Go 的访问控制惯例。
// 【Go 语法】error 是内置的接口类型，errors.New 用一句话造一个 error 值；
// fmt.Errorf 还能往错误信息里嵌入 %d 等格式化出来的数值。
func validateInputs(secret, associatedData []byte, params Params) error {
	// 迭代次数至少 1：0 轮等于"根本不绞"，毫无安全性可言。
	if params.Time < 1 {
		return errors.New("argon2id: 迭代次数 Time 必须大于 0")
	}
	// 并行度至少 1：0 个工人没法干活。
	if params.Parallelism < 1 {
		return errors.New("argon2id: 并行度 Parallelism 必须大于 0")
	}
	// RFC 规定内存至少是并行度的 8 倍：每个"工人"至少分到 8 KiB 工作区。
	// 【Go 语法】uint32(...) 是类型转换：Parallelism 是 uint8，
	// 不转成 uint32 就没法和 Memory（uint32）做运算。
	if params.Memory < 8*uint32(params.Parallelism) {
		return fmt.Errorf("argon2id: 内存 Memory 至少为 8*Parallelism = %d KiB", 8*uint32(params.Parallelism))
	}
	// 输出至少 4 字节：这是 RFC 9106 的最低要求，太短的 Tag 更容易被碰撞攻击。
	if params.KeyLen < 4 {
		return errors.New("argon2id: 输出长度 KeyLen 至少为 4 字节")
	}
	// 【Go 语法】len(x) 返回切片的元素个数。
	// 底层库不支持 secret(K)/associatedData(X)，这两个可选输入必须为空；
	// 若非空却"看起来被接受了"，属于危险的行为不一致——直接报错更诚实。
	if len(secret) > 0 || len(associatedData) > 0 {
		return errors.New("argon2id: x/crypto/argon2 不支持 secret 或 associatedData")
	}
	// 【Go 惯例】返回 nil 表示"没有任何错误"。
	return nil
}

// Verify 以常量时间比较重新派生出的标签与 expected。
// 【使用场景】登录校验：用户输入口令后，用库里存的盐+参数重新派生一个 Tag，
// 与数据库里存的 Tag 比较。true=口令正确，false=口令错误。
// 【为什么必须"常量时间"比较？】
// 普通的 == 比较遇到第一个不同字节就提前返回：不匹配得越早，耗时越短。
// 攻击者能靠精确计时"猜出"前多少字节是对的，一个字节一个字节试出整个 Tag——
// 这叫时序攻击（一种侧信道攻击）。
// subtle.ConstantTimeCompare 无论对错都花一样的时间，不给攻击者任何线索，
// 就像阅卷老师不管对错都批满固定时间，你猜不出他是在哪儿停笔的。
func Verify(password, salt, secret, associatedData, expected []byte, params Params) (bool, error) {
	// 先检查待比较的 expected 长度是否与参数声明的输出长度一致：
	// 长度不对说明数据被破坏或参数存错了，直接报错比默默返回 false 更能暴露问题。
	// 【Go 语法】uint32(len(expected))：len 返回 int，要转成 uint32 才能与 KeyLen 比较。
	if uint32(len(expected)) != params.KeyLen {
		return false, fmt.Errorf("argon2id: 期望标签长度为 %d，实际为 %d", params.KeyLen, len(expected))
	}

	// 用调用方给的口令、盐、参数重新跑一遍 Argon2id，得到"刚出炉"的 Tag。
	// 这一步必须真的算：系统里从不保存明文口令，也没有任何捷径可验证。
	tag, err := DeriveKey(password, salt, secret, associatedData, params)
	if err != nil {
		return false, err
	}
	// 常量时间比较：完全一致返回 1，否则返回 0，耗时与内容无关。
	// 【Go 语法】== 1 把整数结果转成 bool；函数最终返回 (bool, error) 两个值。
	return subtle.ConstantTimeCompare(tag, expected) == 1, nil
}
