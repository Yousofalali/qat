# QAT Shield — AI 智能体运行时熔断开关与可验证 SHA-256 回执链

**语言：** [语言索引](INDEX.md) · [English](../../README.md) · [العربية](README.ar.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Deutsch](README.de.md) · [Français](README.fr.md) · [Español](README.es.md) · [Português](README.pt-BR.md)

**智能体执行动作。QAT 留下可核验的裁决与回执。**

**QAT Shield** 是 **QAT**（قَطّ）的公开产品名：在智能体工具调用真正落地之前做运行时拦截，并为每次裁决写入可用 **SHA-256** 离线复算的回执链。规范站点：[https://qat.steadywrk.app](https://qat.steadywrk.app)。开源仓库：[Yousofalali/qat](https://github.com/Yousofalali/qat)。维护者：**Yousof Al-Ali Al-Malkawi**（يوسف العلي الملكاوي），**STEADYWRK** / SteadyWrk。

本文面向 **MCP 开发者** 与 **企业安全团队**：要的是默认拒绝的策略门、可审计的调用证据，以及不依赖厂商控制台的离线核验。

## 给 MCP 与智能体开发者

编码智能体和 MCP 服务器把“建议”变成了“执行”。提示词不是边界。可观测性日志通常由同一运行时写出，事后很难当作独立证据。

QAT Shield 把控制面放在智能体之外：

- **默认拒绝。** 没有有效能力范围，就不放行。Ed25519 能力令牌绑定操作、目标与 TTL，并可在调用前吊销。
- **卡住 stdio MCP。** `qat proxy -- <server>` 裁决每一次 `tools/call`。拒绝时返回 JSON-RPC 错误，子进程看不到这次调用。
- **改写客户端配置。** `qat wrap` 把已发现的 stdio MCP 启动命令换成经 `qat proxy` 拉起；`qat wrap --undo` 可恢复。
- **只存摘要。** 回执保留参数的摘要，不落原始参数。
- **离线核验。** `qat proof verify` 检查签名的 Sijill `.qat-proof`。规范站点上的会话回执是 SHA-256 哈希链；若要发现整文件重写，需钉扎链头，或导出签名证明。

公开站点演示的是预工具钩子路径：退出码 `0` 放行，`2` 阻断。本仓库当前树提供的是开源核：范围、代理、账本与证明校验。命令以 [COMMANDS.md](../COMMANDS.md) 为准。当前树没有 `qat kill` 命令。

## 给企业安全与平台团队

- 策略、回执和签名账本可留在自有环境，核验不需要托管账户。
- 账本记录对规范原文同时计算 **BLAKE3** 与 **SHA-256**，并以 Ed25519 签名。对外沟通可以说“SHA-256 回执链”；实现细节以 [QAT_PROOF_SPEC.md](../QAT_PROOF_SPEC.md) 为准。
- 未钉扎公钥时，`qat proof verify` 只证明文件在内嵌公钥下自洽。交给审计方时使用 `--public-key`。
- 这不是内核沙箱。绕过钩子或代理的工具不在覆盖范围内。硬隔离仍需虚拟机或容器。
- 把回执映射到控制框架，只说明证据能支撑哪一句控制陈述，不构成认证。

## 快速开始

```bash
git clone https://github.com/Yousofalali/qat
cd qat
cargo build --release -p qat-cli --locked
```

随后阅读：[QUICKSTART](../QUICKSTART.md) · [COMMANDS](../COMMANDS.md) · [PROOF SPEC](../QAT_PROOF_SPEC.md) · [MCP](../../mcp/README.md) · [THREAT MODEL](../THREAT_MODEL.md) · [CLAIMS](../CLAIMS.md)。

公开产品页与交互演示：[https://qat.steadywrk.app](https://qat.steadywrk.app)。

## 明确不声称的事项

- 不是任意代码沙箱，不是大模型，不是漏洞扫描器。
- 模式规则匹配的是参数形态，不是命令意图。
- 会话回执可被能改写文件的人重算；要检测重写，需外部钉扎或签名证明。
- 不声称生产就绪、认证合规或市场排序。已发布测量见 [CLAIMS.md](../CLAIMS.md)。
- Linux / Ring-0 运行时在已发布声明集中仍为未验证。

## 许可

原创代码以 Apache-2.0 发布；eBPF 例外见 [NOTICE](../../NOTICE)。

维护者：**Yousof Al-Ali Al-Malkawi** · [https://qat.steadywrk.app](https://qat.steadywrk.app) · [https://github.com/Yousofalali/qat](https://github.com/Yousofalali/qat)
