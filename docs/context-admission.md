# Context Admission v1

Context Admission 是独立于 Prompt Admission 的企业安全合同。它只回答“某一份外部上下文的精确内容是否允许进入后续模型上下文”，不授予 Tool、Secret、Tenant、Role、Route 或 Runtime 能力，也不修改正文。

## Source Owner

| Source | 负责调用 Guard 的可信边界 | v1 行为 |
| --- | --- | --- |
| `tool_result` | Native Model 由 `praxis-llm-gateway`；其他 Coding Agent 由 Runtime 外的 Enterprise Adapter | 提取纯文本并逐项评估；未知 Tool Result Wire Type 拒绝 |
| `web` | Web Fetch/Search Broker | 在返回内容进入 Runtime 或模型前评估 |
| `knowledge_base` | Knowledge/KB Source Owner | 检索结果按文档片段评估，不把跨租户索引或原始查询权限交给 Guard |
| `repository` | Repository/Git Broker 或 Runtime 外 Enterprise Adapter | 代码/文档片段按有界文本评估；Guard 不取得 Git Credential |
| `attachment` | Upload/Attachment Source Owner | 只有经过可信类型识别与文本提取的内容可评估；图片、音频、压缩包和未支持文件保持安全不可用 |

低信任 Runtime、浏览器、模型输出和 Tool Result 不能持有 Guard Workload Credential，不能通过自报 `tenant_id` 扩大范围。调用服务使用自己的 Workload Identity 换取当前 Tenant、Audience `praxis-llm-guard`、唯一 Grant `guard_context:evaluate`、短 TTL 的 Service Principal Token；Guard 从已验证 Principal 注入 Tenant。

## 精确绑定

每次请求固定绑定：

- `contract_version=context-admission-v1`；
- Idempotency Key；
- Runtime、Workspace、Request；
- Route Key 与 Route Revision；
- Context ID、Source、Media Type；
- Context 原文及其服务端计算的 SHA-256 Digest。

响应必须回绑 Contract、Context ID、Source 和 Digest。只有 `allowed=true && verdict=allow` 可以继续；`sanitize`、`approval`、`block`、`quarantine`、超时、Guard 不可用、响应歧义或绑定变化全部 fail closed。相同 Idempotency Key 只有精确相同事实才能重放，换正文或绑定返回冲突。

## 数据最小化

- Context 原文只存在于当前有界 HTTP 请求和检测内存中，不写 Decision、Audit、Log、Metric、Trace 或错误响应。
- `guard_context_decisions` 只保存 Tenant、Idempotency Fingerprint、Context Digest、低敏判定与响应。
- Audit 只保存 Source、Verdict、Risk、Policy Revision 和 Detector Release。
- 二进制内容不得为了“能调用模型”而 Base64 后直接送入文本检测器；缺可信提取器时返回安全不可用。

## 协议演进

Gateway 当前显式支持 OpenAI Responses `function_call_output`、OpenAI Chat `role=tool|function` 和 Anthropic `tool_result`。Provider 协议出现新的 Tool Output 类型时，必须先增加 Typed Parser、Context Admission 和负向测试；默认分支拒绝，不能把未知类型当普通消息透传。

参考：OpenAI Responses 将应用工具结果表示为 `function_call_output`，Anthropic Messages 将客户端工具结果表示为 `tool_result`。实现仍以仓库中固定版本的 Typed Wire Contract 和安全测试为准，不能依赖远程文档运行时变化。
