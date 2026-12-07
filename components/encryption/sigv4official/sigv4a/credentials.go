// ───────────────────────────────── 文件导读 ─────────────────────────────────
// 本文件是 sigv4a 门面包的"私钥车间"，也是本子项目的核心文件。它解决一个
// 关键问题：SigV4a 并不直接拿 SecretAccessKey 当签名钥匙，而是按 AWS 规范，
// 用你的凭证"磨"出一把 ECDSA P-256 私钥来盖章。
//
// 生活化比喻：SecretAccessKey 是一块金属原料；本文件是一台"磨钥匙机"
// （KDF，密钥派生函数），按标准工艺把原料磨成合法的椭圆曲线私钥；
// ecdsaCache 是门面旁的"挂钩"，磨好的钥匙挂上去，同一个 AccessKeyID
// 下次来直接取，不用重新磨。
//
// 磨钥匙工艺（NIST SP 800-108 计数器模式 KDF）：
//   1. 原料钥匙 = "AWS4A" 前缀 + SecretAccessKey；
//   2. 固定输入 = 轮次计数器 || Label("AWS4-ECDSA-P256-SHA256") || 0x00 ||
//      Context(AccessKeyID+轮次字节) || 输出位长度（大端 4 字节）；
//   3. 以原料钥匙对固定输入做 HMAC-SHA256，得到 256 位大整数 c；
//   4. 若 c >= n-2（n 为曲线阶）则钢坯过大报废，换下一轮计数器重磨
//      （最多 0xFF = 255 轮）；
//   5. 合格则私钥 d = c + 1，再用"私钥 × 基点"点乘算出公钥坐标。
//
// 主要内容导览：
//   1. p256 / nMinusTwoP256 —— P-256 曲线对象与"合格线" n-2；
//   2. ecdsaCache / Derive  —— 带互斥锁的私钥缓存；
//   3. derivePrivateKey     —— 磨钥匙主流程（含不合格重试）；
//   4. deriveHMACKey        —— 通用计数器模式 KDF（支持多块输出）。
// ─────────────────────────────────────────────────────────────────────────────
package sigv4a

// 【Go 语法】import 分两组：标准库在上、项目包在下。速览：
//   crypto/ecdsa、crypto/elliptic —— ECDSA 签名与 P-256 椭圆曲线；
//   crypto/hmac、crypto/sha256    —— HMAC-SHA256（KDF 的核心运算）；
//   encoding/binary               —— 整数与字节按大端序互转；
//   math/big                      —— 任意精度大整数（曲线坐标是 256 位大数）；
//   sync                          —— 互斥锁等并发原语；
//   hash                          —— 哈希函数的通用接口。
import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"math/big"
	"sync"

	"components/encryption/sigv4official/credentials"
)

// 【Go 语法】var (...) 括号写法可以一次声明多个包级变量；包级变量整个包
// 都能用（包括同包的测试文件），且只在程序初始化时赋值一次。
//
// p256 是 NIST P-256 椭圆曲线对象（SigV4a 规定使用的曲线）。可以把椭圆曲线
// 想象成一张布满"点"的特殊棋盘：点与点之间有定义好的"加法"规则，
// 私钥是一个数，公钥是这个数在棋盘上"走"出来的一个点。
//
// nMinusTwoP256 = n - 2，其中 n 是曲线的"阶"（可理解为主群里点的总数）。
// KDF 磨出来的大数 c 必须严格小于 n-2，这样派生私钥 d = c+1 才落在
// 合法范围 [1, n-1] 内——相当于先画一条"合格线"，超线的钢坯报废重磨。
var (
	p256          = elliptic.P256()
	nMinusTwoP256 = new(big.Int).Sub(p256.Params().N, big.NewInt(2))
)

// 【Go 语法】sync.Mutex 是互斥锁：同一时刻只允许一个 goroutine 进入
// Lock/Unlock 之间夹的区域（临界区），防止两个 goroutine 同时读写缓存
// 把数据改乱。锁的典型搭配是"Lock + defer Unlock"。
//
// ecdsaCache 是 ECDSA 私钥缓存：派生私钥要做多轮 HMAC 和大数运算，比较
// 费时，所以磨好的钥匙按 AccessKeyID 挂在缓存上复用——就像把配好的钥匙
// 挂在门边的固定挂钩上，下次直接取。结构只有三样：一把锁 + 当前缓存的
// AccessKeyID + 当前缓存的私钥（只记住最近一个凭证，对这个门面够用）。
//
// ecdsaCache 按 AccessKeyID 缓存派生出的 ECDSA 私钥。
type ecdsaCache struct {
	// mu 是互斥锁，保护下面两个字段不被并发读写。
	mu   sync.Mutex
	// akid 是当前缓存对应的 AccessKeyID（相当于挂钩上的标签）。
	akid string
	// priv 是缓存的私钥本体（挂在挂钩上的钥匙）。
	priv *ecdsa.PrivateKey
}

// Derive 返回凭证对应的 ECDSA 私钥。
// 相同 AccessKeyID 会复用缓存；AccessKeyID 变化时重新派生。
//
// 【Go 语法】(c *ecdsaCache) 是指针接收者：方法内对 c 字段的修改
// （更新缓存）会真实作用于调用方持有的那个缓存对象。
func (c *ecdsaCache) Derive(creds credentials.Credentials) (*ecdsa.PrivateKey, error) {
	// 第 1 步：进门前先上锁（同一时刻只放一个 goroutine 进来）。
	c.mu.Lock()
	// 【Go 语法】defer 把"解锁"登记为"本函数返回前必做的事"：无论从哪里
	// return 都会执行，杜绝"中途返回忘了开锁"造成的死锁。
	defer c.mu.Unlock()

	// 第 2 步：缓存命中——AccessKeyID 没变，挂钩上的钥匙直接取走用。
	if creds.AccessKeyID == c.akid {
		return c.priv, nil
	}

	// 第 3 步：未命中（第一次使用或换了凭证）——现场磨一把新钥匙。
	priv, err := derivePrivateKey(creds)
	if err != nil {
		return nil, err
	}
	// 第 4 步：把新钥匙挂上挂钩（更新缓存），供下次复用。
	c.akid = creds.AccessKeyID
	c.priv = priv
	return priv, nil
}

// derivePrivateKey 按 SigV4a 规范从 AccessKeyID/SecretAccessKey 派生 P-256 私钥。
//
// 大白话：这是"磨钥匙"主流程——一轮轮试 KDF，磨出落在合法范围内的钢坯
// 才算成功。规范要点：
//   原料钥匙 inputKey = "AWS4A" 前缀 + SecretAccessKey；
//   Context = AccessKeyID || 轮次计数器（1 字节）；
//   Label = 算法名 "AWS4-ECDSA-P256-SHA256"；
//   输出 = 256 位（32 字节），解释成大整数 c；
//   合格条件 c < n-2；此时私钥 d = c + 1。
func derivePrivateKey(creds credentials.Credentials) (*ecdsa.PrivateKey, error) {
	// 第 1 步：备原料——把固定前缀 "AWS4A" 和秘密密钥拼成 KDF 的原料钥匙。
	// 【Go 语法】append(切片A, 切片B...) 的第二个 ... 是"展开"语法：
	// 把 B 的所有元素逐个追加到 A 的尾部。
	inputKey := append([]byte("AWS4A"), []byte(creds.SecretAccessKey)...)
	// 预分配 Context 缓冲：容量 = AccessKeyID 长度 + 1 字节计数器。
	// 【Go 语法】make([]byte, 0, N) 创建"长度 0、容量 N"的切片，
	// 后面每轮循环用 context[:0] 清空复用，避免反复申请内存。
	context := make([]byte, 0, len(creds.AccessKeyID)+1)

	// 第 2 步：最多磨 0xFF（255）轮。counter 会拼进 Context，
	// 每轮改变 counter 就得到不同的"磨法"，产出不同的大数。
	for counter := 1; counter <= 0xFF; counter++ {
		// 清空复用切片：[:0] 只把长度归零，底层内存还在，接着往里追加即可。
		context = context[:0]
		// Context = AccessKeyID || 计数器字节（本轮的"个性化配方"）。
		context = append(context, creds.AccessKeyID...)
		// 计数器转成 1 字节拼到尾部（counter ≤ 255，刚好装进 1 字节）。
		context = append(context, byte(counter))

		// 第 3 步：本轮 KDF——用 HMAC-SHA256 磨出 256 位的"钥匙钢坯" key。
		// p256.Params().BitSize 是 P-256 的位长（256）。
		key, err := deriveHMACKey(sha256.New, p256.Params().BitSize, inputKey, []byte(algorithm), context)
		if err != nil {
			return nil, err
		}

		// 第 4 步：把 32 字节钢坯解释成 256 位大整数 c。
		// 【Go 语法】big.Int 是任意精度大整数（普通 int 只有 64 位，装不下
		// 256 位的曲线数值）；SetBytes 按大端序把字节串变成大数。
		c := new(big.Int).SetBytes(key)
		// 合格线检查：c >= n-2 就太大了（加 1 后会越过合法范围），
		// 本轮钢坯报废，continue 进入下一轮重磨。
		// 【Go 语法】big.Int 不能直接用 >= 比较，要用 Cmp 方法：
		// 返回 1/0/-1 分别表示大于/等于/小于。
		if c.Cmp(nMinusTwoP256) >= 0 {
			continue
		}

		// 第 5 步：磨出合格钢坯！私钥 d = c + 1（规范规定的最后一步偏移）。
		d := new(big.Int).Add(c, big.NewInt(1))
		// 用私钥 d 组装 ecdsa.PrivateKey 结构（先装上"钥匙齿形" D）。
		privateKey := &ecdsa.PrivateKey{D: d}
		// 标记这把私钥属于 P-256 曲线。
		privateKey.Curve = p256
		// 椭圆曲线点乘：公钥 = d × 基点 G，即"私钥 × 基点 = 公钥"。
		// 比喻：G 是摩天轮的固定起点，d 是要转的圈数（256 位大数），
		// 转完落下的位置就是公钥坐标 (X, Y)。正着转容易、只看终点反推
		// 转了多少圈极难——这正是 ECDSA 安全性的根基。
		// 【Go 语法】ScalarBaseMult 返回两个值（X、Y 坐标），用多重赋值
		// 一次接住；d.Bytes() 把大数转回字节串。
		privateKey.X, privateKey.Y = p256.ScalarBaseMult(d.Bytes())
		// 返回磨好的成品钥匙。
		return privateKey, nil
	}

	// 255 轮都磨不出合格钢坯——理论上概率约等于零，属于防御性兜底。
	return nil, fmt.Errorf("sigv4a: KDF 计数器耗尽，无法派生私钥")
}

// deriveHMACKey 实现 NIST SP 800-108 计数器模式 KDF。
//
//	K(i) = HMAC(K, [i]_4 || Label || 0x00 || Context || [L]_4)
//
// 【Go 语法】hashFunc func() hash.Hash 是"函数类型参数"：传进来一个能构造
// 哈希对象的函数（本文件传 sha256.New）——Go 里函数是一等公民，可以像
// 普通值一样传来传去。
//
// KDF 比喻：HMAC 像一台研磨机，一次只能磨出固定长度（32 字节）的"粉末"；
// 当需要的钥匙钢坯更长（或理论上任意长）时，就把"第几轮"的编号混进原料，
// 一轮轮磨、粉末首尾相接，凑够所需长度——这就是"计数器模式"。
// 固定输入的官方配方：4 字节大端轮次编号 || 用途标签 || 固定分隔字节 0x00
// || 场景信息 Context || 4 字节大端的输出位长度。标签/场景不同，磨出的
// 钥匙完全不同，互相隔离。
//
// 参数速览：hashFunc 选哈希算法；bitLen 要多少位输出；key 原料钥匙；
// label 用途标签；context 场景信息。
func deriveHMACKey(hashFunc func() hash.Hash, bitLen int, key, label, context []byte) ([]byte, error) {
	// 参数校验：位长度必须是正数，且不超过 2^31-1（0x7FFFFFFF），
	// 防止离谱的大值把内存撑爆。
	if bitLen <= 0 || bitLen > 0x7FFFFFFF {
		return nil, fmt.Errorf("sigv4a: 非法的 KDF 输出位长度 %d", bitLen)
	}

	// 单块输出长度：SHA-256 一次磨出 32 字节（256 位）。
	hashSize := hashFunc().Size()
	// 需要磨几块？向上取整公式：目标位数 ÷ 单块位数，除不尽就多磨一块。
	// 例：要 256 位 → 1 块；要 257 位 → 2 块。
	// 技巧：先加"分母-1"再整除，等价于向上取整。
	blocks := (bitLen + hashSize*8 - 1) / (hashSize * 8)

	// 组装固定输入 fixedInput = Label || 0x00 || Context || [L]_4。
	// 先按各段总长预分配容量，后面一路 append 不用中途扩容。
	fixedInput := make([]byte, 0, len(label)+1+len(context)+4)
	// 第 1 段：Label（这里就是算法名），表明这把钥匙"是给谁用的"。
	fixedInput = append(fixedInput, label...)
	// 第 2 段：固定分隔字节 0x00，隔开 Label 和 Context，防止拼接歧义。
	fixedInput = append(fixedInput, 0x00)
	// 第 3 段：Context（AccessKeyID + 轮次字节），表明"在哪个场景用"。
	fixedInput = append(fixedInput, context...)
	// 第 4 段：输出位长度 L 的 4 字节大端编码。
	// 【Go 语法】binary.BigEndian 是大端字节序：高位字节放前面（就像我们写
	// 数字按"千百十个"的顺序）。AppendUint32 把 32 位整数追加到字节切片。
	fixedInput = binary.BigEndian.AppendUint32(fixedInput, uint32(bitLen))

	// 轮次编号的 4 字节缓冲（[i]_4）：声明成定长数组，循环里反复复用。
	var counterBytes [4]byte
	// 输出切片：预分配"块数 × 单块长度"的容量，循环里只追加不扩容。
	output := make([]byte, 0, blocks*hashSize)
	// 创建研磨机：以 key 为钥匙、hashFunc 为底层哈希的 HMAC 计算器。
	mac := hmac.New(hashFunc, key)
	// 逐块研磨：计数器 i 从 1 开始（规范要求，不是从 0）。
	for i := 1; i <= blocks; i++ {
		// 把本轮编号 i 写进 4 字节大端缓冲 counterBytes。
		binary.BigEndian.PutUint32(counterBytes[:], uint32(i))
		// 清空研磨机的内部状态（复位），保证每一轮都从零开始喂料。
		mac.Reset()
		// 先喂 4 字节轮次编号 [i]_4，再喂整段固定输入。
		mac.Write(counterBytes[:])
		mac.Write(fixedInput)
		// mac.Sum(output) 的语义：把本轮磨出的 32 字节"粉末"追加到 output
		// 尾部并返回新切片。传 output（而不是 nil）就是在"接着堆粉末"——
		// 循环结束后 output = 第1块 || 第2块 || ... || 第blocks块。
		output = mac.Sum(output)
	}

	// 最后按需截取：只保留前 bitLen/8 字节（向上取整多磨的边角料剪掉）。
	// 【Go 语法】切片表达式 output[:n] 取前 n 个元素。
	return output[:bitLen/8], nil
}
