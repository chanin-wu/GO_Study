<!-- 目录架构总览 （主架构图） -->

flowchart TB
ROOT["components/encryption 加密学习组件"]

    subgraph ARGON["argon2id 子项目 —— 口令哈希（手写封装）"]
        A1["main.go<br/>演示：固定测试向量 + 口令哈希/校验"]
        A2["argon2id.go<br/>核心封装：参数校验 + DeriveKey + Verify"]
        A3["argon2id_test.go<br/>单元测试"]
    end

    subgraph ALEX["alexedwards 子项目 —— 第三方库用法演示"]
        B1["main.go<br/>CreateHash / ComparePasswordAndHash / CheckHash"]
    end

    subgraph SIG4["sigv4 子项目 —— 手写 AWS 签名（单 package main）"]
        C1["main.go<br/>复现 3 个 AWS 官方示例"]
        C2["sigv4.go<br/>SigV4：Sign + Presign + 共享工具"]
        C3["sigv4a.go<br/>SigV4a：ECDSA 多区域签名"]
        C4["sigv4_test.go"]
        C5["sigv4a_test.go"]
    end

    subgraph OFF["sigv4official 子项目 —— 仿官方 smithy-go 分层实现"]
        D1["main.go<br/>演示程序"]
        D2["credentials 包<br/>凭证结构（最底层地基）"]
        D3["v4 包<br/>公共配置选项（函数式选项模式）"]
        D4["internal/v4 包<br/>共享签名核心（仅本模块可用）"]
        D5["sigv4 包<br/>SigV4 门面（HMAC 收尾）"]
        D6["sigv4a 包<br/>SigV4a 门面（ECDSA 收尾 + 私钥缓存）"]
    end

    subgraph VERIFY["sigv4-verify 子项目 —— 官方签发 + 自写验签（只要 v4）"]
        E1["main.go<br/>演示：Header 签名 / 预签名 URL / 篡改拒绝"]
        E2["signer.go<br/>薄封装：直接调用官方 aws-http-auth/sigv4"]
        E3["verifier.go<br/>自写验签：重建规范请求 → 重算签名 → hmac.Equal"]
        E4["verifier_test.go<br/>官方固定向量 + 9 种篡改拒绝测试"]
    end

    XC[("golang.org/x/crypto/argon2<br/>官方扩展库")]
    AWS[("github.com/aws/smithy-go/aws-http-auth v1.2.2<br/>官方库，仅用 sigv4")]
    LIB[("github.com/alexedwards/argon2id<br/>第三方库")]

    ROOT --- ARGON
    ROOT --- ALEX
    ROOT --- SIG4
    ROOT --- OFF
    ROOT --- VERIFY

    A1 --> A2
    A3 --> A2
    A2 -.底层调用.-> XC
    B1 -.调用.-> LIB

    C1 --> C2
    C1 --> C3
    C4 --> C2
    C5 --> C3
    C3 -.复用同包共享工具.-> C2

    D1 --> D5
    D1 --> D6
    D5 --> D4
    D6 --> D4
    D5 --> D2
    D6 --> D2
    D4 --> D3

    E1 --> E2
    E1 --> E3
    E4 --> E3
    E2 -.官方签发.-> AWS

<!-- SigV4 / SigV4a 签名流程 ——两个子项目共用的六步核心 -->

flowchart LR
A["HTTP 请求"] --> B["① 构造规范请求<br/>方法/URI/查询串/标头/负载哈希"]
B --> C["② SHA-256 求指纹"]
C --> D["③ 拼接待签字符串<br/>算法+时间+凭证范围+指纹"]
D --> E{"④⑤ 选签名变体"}
E -->|"SigV4（对称）"| F["HMAC-SHA256 四连派生密钥<br/>kDate→kRegion→kService→kSigning"]
E -->|"SigV4a（非对称）"| G["KDF 从凭证派生<br/>ECDSA P-256 私钥"]
F --> H["⑥ 签名写入<br/>Authorization 头 / 预签名 URL"]
G --> H

<!-- argon2id 口令哈希流程 -->

flowchart LR
P["用户口令"] --> M["Argon2id 绞肉机<br/>t 迭代 + m 内存 + p 并行"]
S["随机盐"] --> M
M --> T["派生密钥 Tag"]
T --> ST["注册：存库（盐+参数+Tag）"]
P2["登录时再输入口令"] --> V["用同样参数重新派生"]
S --> V
V --> CMP{"常量时间比较<br/>两份 Tag 一致？"}
CMP -->|一致| OK["口令正确"]
CMP -->|不一致| NO["口令错误"]
