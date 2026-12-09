// go.mod 是 Go 项目的"身份证 + 购物清单"。
// Go 语言靠这个文件知道：这个项目叫什么名字、用哪个版本的 Go、
// 以及需要从网上下载哪些别人写好的工具包（专业说法叫"依赖"）。

// module 后面是模块名，相当于项目的唯一名字。
// 这里叫 kms，所以其他项目要用 import "kms" 来引入它。
module kms

// go 1.23.0 表示这个项目至少需要 Go 1.23.0 版本才能编译。
// 你电脑上是 Go 1.27.4，比它新，所以完全没问题。
go 1.23.0

// require 表示"我需要这个包"。
// github.com/hashicorp/vault-client-go 是 HashiCorp 官方写的 Vault 客户端工具包，
// 我们不用自己从零写 HTTP 请求去跟 Vault 通信，直接用它就行。
// v0.4.3 是具体版本号。
require github.com/hashicorp/vault-client-go v0.4.3

// 下面这些是"间接依赖"：
// 我们并没有直接用它们，但上面那个 vault-client-go 内部用到了，
// 所以 Go 自动帮我们记下来。你不需要管它们，也不要手动删除。
// 末尾的 // indirect 就是"间接"的意思。
require (
	github.com/hashicorp/go-cleanhttp v0.5.2 // indirect
	github.com/hashicorp/go-retryablehttp v0.7.1 // indirect
	github.com/hashicorp/go-rootcerts v1.0.2 // indirect
	github.com/hashicorp/go-secure-stdlib/strutil v0.1.2 // indirect
	github.com/mitchellh/go-homedir v1.1.0 // indirect
	github.com/ryanuber/go-glob v1.0.0 // indirect
	golang.org/x/sys v0.4.0 // indirect
	golang.org/x/time v0.0.0-20220922220347-f3bd1da661af // indirect
)
