// 文件导读（子项目：components/encryption/argon2id —— 单元测试）
// ------------------------------------------------------------
// 本文件是 argon2id.go 的"考试卷"：用一组自动化测试证明封装没写错。
// 【Go 语法】测试文件约定：文件名以 _test.go 结尾、测试函数以 Test 开头、
// 参数是 *testing.T（一个指向测试上下文对象的指针，通过它调用 Errorf 等方法）；
// 用 go test 命令运行（例：go test ./encryption/...）。
// 失败时用 t.Errorf（标记失败但继续往下）或 t.Fatalf（标记失败并立刻终止当前测试）。
//
// 【本文件覆盖的五张考卷】
// 1. TestKnownVector：固定测试向量回归——用标准答案核对 Tag，
//    专防"参数顺序传错/理解偏差"这类最隐蔽的错误。
// 2. TestAgainstXCrypto：多组参数下，把封装输出与底层库 IDKey 的直接输出对比，
//    证明封装是"透明转发"，没有偷偷改变任何行为。
// 3. TestVerify：正误两条路——正确口令应通过；把存好的 Tag 翻转一个字节
//    （哪怕只错 1 个 bit）也必须不通过。
// 4. TestInvalidParams：表驱动测试——喂 4 种非法参数，每一种都必须被拒绝。
// 5. TestRejectsSecretAndAssociatedData：非空 secret/associatedData 必须报错。
//
// 【执行流程】运行 go test 后五个测试依次执行，全部通过则输出 ok。
package main

// 【Go 语法】测试文件也要 import：
// - bytes：提供字节切片比较函数 bytes.Equal；
// - encoding/hex：把 Tag 编码成十六进制字符串，方便与标准答案比对；
// - testing：Go 测试框架本体，提供 *testing.T 等工具；
// - golang.org/x/crypto/argon2：直接调底层库来"交叉对答案"。
import (
	"bytes"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/argon2"
)

// 固定输入用于回归验证：password/somesalt, t=3, m=64 KiB, p=2, T=32。
// 【考点】固定测试向量相当于官方给定的标准答案，我们的封装必须算出一模一样的 Tag。
func TestKnownVector(t *testing.T) {
	// 与演示程序 demoKnownVector 相同的一组固定参数。
	params := Params{Time: 3, Memory: 64, Parallelism: 2, KeyLen: 32}
	// 用固定口令和固定盐派生 Tag。
	// 【Go 语法】[]byte("password")：字符串转字节切片；
	// 两个 nil 分别表示不传 secret 和 associatedData。
	tag, err := DeriveKey([]byte("password"), []byte("somesalt"), nil, nil, params)
	if err != nil {
		t.Fatalf("DeriveKey 失败: %v", err)
	}

	// 标准答案（十六进制字符串）。const 常量编译期确定，不可修改。
	const want = "c7904b6301d03676acbd4dd657486c42509ccc6d0113fce6495ef4b693392fbf"
	// 把算出的 Tag 编码成十六进制再与答案比对；不一致就报告失败并打印两边的值。
	// 【Go 语法】got := ... 写在 if 的初始化语句里，got 只在 if/else 中可见。
	if got := hex.EncodeToString(tag); got != want {
		t.Errorf("Tag 不一致\n得到: %s\n期望: %s", got, want)
	}
}

// 与 x/crypto/argon2 的 IDKey 做多参数交叉验证。
// 【考点】固定向量通过了还不够——怕某些参数组合下出问题。
// 于是换多组不同参数，把封装输出与"直接调底层库"的输出逐字节对比，
// 两者必须完全一致，证明封装只是转发、没有引入任何偏差。
func TestAgainstXCrypto(t *testing.T) {
	// 各组参数共用的固定口令与盐（16 字节），保证只考察参数差异带来的变化。
	password := []byte("correct horse battery staple")
	salt := []byte("0123456789abcdef")

	// 【Go 语法】切片字面量：一组 Params 结构体排成列表。
	// 参数刻意选得五花八门（不同轮数/内存/并行度/输出长度），覆盖越广越放心。
	cases := []Params{
		{Time: 1, Memory: 32, Parallelism: 1, KeyLen: 32},
		{Time: 3, Memory: 64, Parallelism: 4, KeyLen: 32},
		{Time: 2, Memory: 128, Parallelism: 4, KeyLen: 64},
		{Time: 1, Memory: 256, Parallelism: 8, KeyLen: 100},
		{Time: 3, Memory: 512, Parallelism: 4, KeyLen: 16},
		{Time: 1, Memory: 8192, Parallelism: 2, KeyLen: 24},
	}

	// 【Go 语法】for _, params := range cases：遍历切片；
	// _ 丢弃用不上的元素下标，params 是当前这一组参数。
	for _, params := range cases {
		// 用封装算一份结果。
		got, err := DeriveKey(password, salt, nil, nil, params)
		if err != nil {
			t.Fatalf("DeriveKey(%+v) 失败: %v", params, err)
		}
		// 用底层库直接算一份"参考答案"。
		// 【Go 语法】%+v 打印结构体时会带字段名（如 {Time:1 Memory:32 ...}），便于排查。
		want := argon2.IDKey(password, salt, params.Time, params.Memory, params.Parallelism, params.KeyLen)
		// 逐字节比较；只要有一个字节不同就报告失败，并分别用 %x（十六进制）打印两份结果。
		if !bytes.Equal(got, want) {
			t.Errorf("参数 %+v 结果不一致\n得到: %x\n期望: %x", params, got, want)
		}
	}
}

// TestVerify 验证 Verify 的两种结局：正确口令通过、被篡改的标签不通过。
func TestVerify(t *testing.T) {
	password := []byte("p@ssw0rd")
	salt := []byte("0123456789abcdef")
	// 用最小合法参数（算得最快）即可，测试没必要真跑 64 MiB 内存。
	params := Params{Time: 1, Memory: 32, Parallelism: 1, KeyLen: 32}

	// 先派生一份 Tag，充当"数据库里存的那份哈希"。
	tag, err := DeriveKey(password, salt, nil, nil, params)
	if err != nil {
		t.Fatalf("DeriveKey 失败: %v", err)
	}

	// 正向用例：口令正确，Verify 必须返回 true。
	ok, err := Verify(password, salt, nil, nil, tag, params)
	if err != nil {
		t.Fatalf("Verify 失败: %v", err)
	}
	if !ok {
		t.Error("正确口令校验失败")
	}

	// 反向用例：构造一份"被篡改的 Tag"。
	// 【Go 语法】append([]byte(nil), tag...) 是复制切片的惯用法：
	// 先拿一个 nil 空切片，再把 tag 的所有元素一个个 append 进去，
	// 得到内容相同但相互独立的新切片——改它不会影响原 tag。
	wrongTag := append([]byte(nil), tag...)
	// 【Go 语法】^= 是按位异或赋值：首字节与 0xFF 异或后，8 个 bit 全部翻转。
	// 故意只改 1 个字节，考验：哪怕只错一点点也必须校验失败。
	wrongTag[0] ^= 0xFF
	// 用被篡改的 Tag 校验：必须返回 false（且不报错）。
	ok, err = Verify(password, salt, nil, nil, wrongTag, params)
	if err != nil {
		t.Fatalf("Verify 失败: %v", err)
	}
	if ok {
		t.Error("错误标签不应校验通过")
	}
}

// TestInvalidParams 验证"安全门"：4 种非法参数都必须被参数校验拒绝。
// 【Go 语法】表驱动测试是 Go 最常用的测试写法：
// 把用例排成切片，循环逐个跑；以后新增用例只需加一行数据。
func TestInvalidParams(t *testing.T) {
	password := []byte("password")
	salt := []byte("salt")
	// 一组合法参数，留作"对照组"：非法参数全被拒绝后，还要证明合法的能通过。
	base := Params{Time: 1, Memory: 32, Parallelism: 4, KeyLen: 32}

	// 每个用例 = 名字 + 一组故意弄错的参数（这里用匿名结构体切片来打包两者）。
	tests := []struct {
		name   string
		params Params
	}{
		{name: "Time 为 0", params: Params{Time: 0, Memory: 32, Parallelism: 4, KeyLen: 32}},
		{name: "Parallelism 为 0", params: Params{Time: 1, Memory: 32, Parallelism: 0, KeyLen: 32}},
		{name: "Memory 小于 8p", params: Params{Time: 1, Memory: 31, Parallelism: 4, KeyLen: 32}},
		{name: "KeyLen 小于 4", params: Params{Time: 1, Memory: 32, Parallelism: 4, KeyLen: 3}},
	}

	// 【Go 语法】t.Run(名字, 子测试函数) 会生成带名字的子测试，
	// 测试报告里能精确看到哪条用例挂了，比一锅炖清晰得多。
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// 预期返回错误：若 err 竟然是 nil，说明"坏参数被放行"，测试失败。
			// 【Go 语法】这里传给 t.Run 的是匿名函数（闭包），它捕获了外层的 tt 变量。
			if _, err := DeriveKey(password, salt, nil, nil, tt.params); err == nil {
				t.Errorf("参数 %+v 应当返回错误", tt.params)
			}
		})
	}

	// 对照组：合法参数必须不报错——保证"安全门"没有把好人也拦下来。
	if _, err := DeriveKey(password, salt, nil, nil, base); err != nil {
		t.Fatalf("合法参数不应报错: %v", err)
	}
}

// TestRejectsSecretAndAssociatedData 验证封装对"不支持的输入"态度明确：
// 底层 x/crypto/argon2 不支持 secret(K)/associatedData(X)，
// 传非空值就必须立刻报错，而不是悄悄忽略、造成"看似生效实则没用"的隐患。
func TestRejectsSecretAndAssociatedData(t *testing.T) {
	params := Params{Time: 1, Memory: 32, Parallelism: 1, KeyLen: 32}

	// 用例 1：传非空 secret —— 必须返回错误。
	if _, err := DeriveKey([]byte("password"), []byte("salt"), []byte("secret"), nil, params); err == nil {
		t.Error("非空 secret 应返回错误")
	}
	// 用例 2：传非空 associatedData —— 也必须返回错误。
	if _, err := DeriveKey([]byte("password"), []byte("salt"), nil, []byte("associated-data"), params); err == nil {
		t.Error("非空 associatedData 应返回错误")
	}
}
