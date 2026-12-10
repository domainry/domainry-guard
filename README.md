# Praxis LLM Guard

`praxis-llm-guard` 是 Praxis 的统一 Conversation 守卫与反作弊服务。Enterprise Adapter 在消息进入低信任 Runtime 前调用 Guard；Coding-only 组合不启用 Guard，也不伪造空准入结果。

它不代理模型 Provider，不持有模型凭据，也不重复扫描规划、摘要、记忆压缩或模型重试。Goose Runtime 的工具调用安全检查仍是独立的执行阶段纵深防御。

Guard 是 Rust 实现的独立 HTTP 服务。企业业务只能通过版本化 HTTP Contract 调用规则、分类、人工复核和消费接口。Runtime 可以在正式版本发布后通过包依赖复用公开的纯验签模块，但不能导入规则引擎、HTTP Client、数据库或服务凭据。

## 当前边界

- `POST /v1/conversation-messages/evaluate`：幂等评估一条 Conversation 消息。
- `POST /v1/contexts/evaluate`：使用独立 `context-admission-v1` 合同评估 Tool Result、Web、KB、Repository 或 Attachment 文本；只接受精确 `guard_context:evaluate` Service Grant，不与 Prompt Admission 混用，也不签 Runtime Message Artifact。Source Owner 与失败语义见 [`docs/context-admission.md`](docs/context-admission.md)。
- `POST /api/guard-management/v1/conversation-messages/simulate`：使用调用方提交的未发布 Policy/Detector Definition 只读模拟测试场景；不接受调用方提交 Tenant，不签 Artifact、不消费 Nonce、不写生产 Decision/Finding/Review/Release/Audit 账本，响应不回显场景正文或身份事实。
- `GET /api/guard-management/v1/conversation-message-decisions/{decision_id}`：回查不含消息原文和 Token 的脱敏判定证据。
- `GET /api/guard-management/v1/security-findings/{finding_id}`：回查阻断、待审或隔离 Finding 的脱敏证据。
- `GET /api/guard-management/v1/security-findings`：按认证主体的 Tenant 列出待复核或已复核 Finding，作为企业管理面的人工复核队列；不返回消息正文。
- `POST /api/guard-management/v1/security-findings/{finding_id}/review`：对 Finding 做一次最终人工批准或拒绝；接口只保存复核结论，不把 AdmissionToken 返回管理端。批准后，原消息以同一 `message_id` 和相同事实精确重试时才签发一次性 Admission。
- `POST /api/guard-management/v1/security-feedback`：记录 `false_positive`、`false_negative` 或 `confirmed_threat`，只接受与原 Decision 身份和消息摘要一致的反馈。
- `GET /v1/admission-trust-bundle`：只向具有 Admission 管理权限的受信部署/控制面发布完整 Ed25519 验签公钥集合；部署系统原子写入只读文件并挂载给 Runtime，Runtime 不联网取钥也不持有 Guard Service Token。
- `POST /v1/admissions/consume`：使用稳定 `consumption_id` 幂等消费一次性 Admission nonce；相同消费事务可在 Runtime 崩溃后安全重试，不同事务重放、撤销或过期均拒绝。
- `POST /api/guard-management/v1/policy-releases`、`GET /api/guard-management/v1/policy-releases`：创建和查询不可变的签名策略发布。
- `POST /api/guard-management/v1/policy-releases/{release_id}/activate|deactivate`：按 1–100% 确定性灰度激活，停用新版本即可回落到仍激活的旧版本；必须用列表或创建响应里的 `revision` 发送强 `If-Match: "<revision>"`，旧版本提交返回冲突。
- `POST /api/guard-management/v1/detector-releases`、`GET /api/guard-management/v1/detector-releases`：创建和查询不可变的签名检测器规则包。
- `POST /api/guard-management/v1/detector-releases/{release_id}/activate|deactivate`：灰度发布或回滚检测器规则包，同样要求强 `If-Match` 版本栅栏。
- `GET /live`：进程存活检查；`GET /ready`：包含当前 Host Database 探活的就绪检查。
- `GET /metrics`：带服务凭据抓取的低基数 Prometheus 判定、错误、延迟和检测器版本指标，不包含 tenant/user/message 标签。
- 服务间调用只接受 `praxis-identity` 签发、最长五分钟、`audience=praxis-llm-guard` 且带精确 Resource/Action Grant 的 Ed25519 Service Principal；不再存在调用方清单、长期静态 Bearer 或可替任意 Tenant 的万能 Token。`evaluate` 的 Grant 按 `desktop|web|mobile|agent|automation|integration|api` 分开，声明错误来源不能复用权限。
- 管理 API 与服务数据面使用不同路由和传输策略。14 个 Human 路由由 `praxis-protocol v9.5` 的正式 Axum 执行包逐端点校验精确 Origin、Bearer-only、禁止 Cookie/调用方身份 Header、Content-Type/Content-Length、重复 JSON 字段、字段内容类型、查询白名单、`Idempotency-Key` 与安全响应头；`/v1` 服务端点拒绝浏览器 Origin，不获得管理 CORS。
- 管理请求先解析 Session 和当前 Access Bundle，高风险复核、反馈、策略/检测器创建与启停还必须通过 Identity `/identity/reauthorize` 在线复核同一用户、对象、动作和授权版本。管理限流使用数据库时间和 `tenant + user + endpoint policy` CAS Bucket，数据库异常时 fail closed；传输、鉴权和限流拒绝只记录稳定原因、主体标识、授权版本、策略和 Origin SHA-256，不记录 Cookie、Bearer、幂等键、Prompt、规则表达式或请求体。
- `evaluate` 同时要求 `X-Praxis-Subject-Token`，Guard 自己向 Identity 解析 Human Session 和 Access Bundle，并要求 Service Principal 与 Human Principal 的 Tenant 完全相同。请求 JSON 不再接收 tenant/user/organization/role/device；这些事实由 Guard 从已验证 Principal 注入。管理 API 只接受 Human Bearer，租户和 Actor 同样不从 Body、Query 或转发 Header 获取。
- Host Database 只持久化请求指纹、移除 Admission Artifact 后的判定响应、Artifact 摘要、一次性 Nonce 和脱敏证据索引，不持久化可用的 Admission Artifact、原始消息、工具结果、附件正文或最近会话正文。精确幂等重试根据已保存的不可变事实、Nonce 和到期时间确定性重建相同签名 Artifact；数据库泄漏不能直接得到尚未消费的 Bearer Artifact。
- Contract 只为当前可执行的 `allow` 判定签发短期 Admission Artifact。Artifact 精确绑定 Workspace、Session、Conversation Revision、Message ID、`prompt|steer` 用途、Run ID、完整规范化消息摘要、附件/上下文摘要和企业 Principal 事实。Runtime 只核对自己拥有的运行时事实；Enterprise Adapter 负责从可信 Identity Principal 派生并核对 tenant/organization/user/role/device/source，不能相信 Client 自报值。当前没有正文 sanitizer，因此验签器显式拒绝 `sanitize`，避免把未净化原文送入 Agent。
- ACP 消息中实际面向 Agent 的图片、内嵌文本资源和 Resource Link 与正文一起判定：图片和二进制身份绑定字节摘要，内嵌文本正文直接进入检测器。后续 Tool Result、Web、代码库和知识库内容不混入原 Prompt 请求，而由各 Source Owner 在内容进入 Runtime 或模型前通过独立 Context Admission 逐项评估；低信任 Runtime 不持有 Guard Service Credential。
- Admission Artifact 固定为 `key_id.payload.signature`，签名同时覆盖 `key_id` 与 payload，并固定核对 `issuer=praxis-llm-guard`、`audience=praxis-code-runtime`。Guard 保存不可变历史公钥；受信部署/控制面用自己的 Guard 凭据取得完整 Trust Bundle，原子写入只读文件并挂载给 Runtime 验签模块。Runtime 不为取公钥而持有 Guard Service Token、不按未知 Key ID 临时联网取钥，也不信任 Artifact 自带公钥；错误 Trust Domain、未知 Key ID、错误算法、过长 Artifact、额外 Claim、过期或超长 TTL 一律 fail closed。
- AdmissionToken 明确区分 `automatic` 与 `human_review`；人工批准 Token 还绑定 Review ID，同一 Finding 只能形成一次最终复核，Token 也只能消费一次。
- 人工批准不会把 Artifact 推给 Console 或 Client。原 Client 以同一 Message ID 和相同事实重试后，由 Enterprise Adapter 重新调用 Guard；Guard 核对最终 Review 后才签发或刷新 `human_review` Artifact。Runtime 不调用 Guard，也不保存 Guard 专用 Envelope。
- 相同租户与幂等键的精确重试返回原判定；事实变化返回冲突。
- 策略/检测器创建、激活和停用把业务写入、脱敏审计与管理幂等回执放在同一数据库事务内。回执按 Tenant、已认证用户、端点策略和 `Idempotency-Key` 摘要隔离，只持久化域分离 SHA-256，不保存原始幂等键；同键同事实返回首次响应，同键异事实返回冲突。创建和状态变更响应返回强 `ETag`，状态变更使用数据库 CAS 递增 `revision`，防止旧 Console 页面覆盖新状态。
- 同一 tenant/session/message_id 即使换了幂等键也只保留一个 Decision；消息事实一致时返回原判定，事实变化时返回 `guard.message_conflict`。
- 原判定的 AdmissionToken 过期后，精确重试保留原 `decision_id` 并原子刷新短期 Token；不会因为一次临时故障让已判定消息永久失效。
- 内置检测器 v3 会展开 URL、HTML Entity、Base64 和 Hex 文本，组合最近十条消息识别分段绕过，并把外部 Agent、Automation、Integration 的恶意指令升级为自动化滥用阻断。
- Conversation 专用规则引擎参考 `anti-fraud` 的成熟设计，支持 AND/OR/NOT 条件树、字段比较和 RE2 正则、优先级、enforce/shadow/disabled、时间窗、确定性采样以及 max/sum 风险聚合；它不复用 `anti-fraud` 的 Codeck 业务字段、MySQL/GORM、Redis、画像、黑白名单或 fail-open 行为。
- Guard 在同一进程内用分类器适配器直接调用一个必需的 Hugging Face 兼容 Prompt Injection Endpoint，并可并行调用一个实现 `conversation-message-risk-signal-v1` 的专用安全模型。模型后端只返回风险信号，不能签发 AdmissionToken，也不能代替 Guard 做最终处置。
- 分类器与安全模型配置固定携带 `release_id`、HTTP Endpoint、可选或必需的只读 Token 文件和 100–4000ms 独立超时；非本机 Endpoint 强制 HTTPS，HTTP Client 不继承环境代理且拒绝重定向，避免 Prompt 和服务凭据被转发。上游必须返回唯一 `application/json`、无 `Content-Encoding` 的精确 200 响应；有无 `Content-Length` 都使用流式硬上限读取。
- 融合策略固定取规则、分类器和安全模型风险分数的最大值，再统一套用当前 Detector Release 阈值与 Policy disposition。必需分类器超时、协议错误或版本不一致时整次判定 fail closed；可选安全模型失败时继续使用规则+分类器，并写入 `safety_model_unavailable` 原因与低基数指标。
- 风险后端只收到检测所需的消息、附件、最近上下文、Capability、来源和三类摘要，不收到 tenant/user/device/session 身份；Guard 不持有业务模型 Provider 凭据。
- Detector Release 按 tenant、可选 organization、可选 role、可选 source 匹配，规则包与阈值一起签名；签名、条件树或版本不可解析时 fail closed。没有激活的企业规则包时使用代码内置的签名边界之外默认规则包。
- 策略按 tenant、可选 organization、可选 role、可选 source 的具体度与优先级匹配，再把 `low/medium/high/critical` 风险映射为处置；发布定义由 Guard Ed25519 密钥签名，签名或版本不可解析时判定失败并保持 fail closed。
- 当前没有正文 sanitizer，因此策略发布会拒绝 `sanitize` 风险映射，避免把未经变换的原消息错误标记为已净化。
- 策略创建、激活和停用写入独立审计表，只记录 Actor、资源 ID、动作、版本与灰度比例，不复制 Conversation 正文。
- 检测器规则包的创建、激活和停用也写入同一脱敏审计流，只记录规则数量、版本、Actor 和灰度比例。
- Guard 对阻断、待审、隔离、高风险放行、人工复核和安全反馈写入脱敏审计事件；事件只包含 ID、原因码、风险、策略和检测器版本，不包含消息或附件正文。
- `/metrics` 除判定量与延迟外还暴露待复核 Finding 数、人工复核结果以及三类安全反馈计数，所有指标保持低基数，不使用 tenant、user、session 或 message 标签。
- `contract/*.schema.json` 是跨语言 HTTP Contract 的发布源。调用方按 HTTP Contract 发送消息并核对 Decision、消息事实、Ed25519 Admission Artifact 和消费回执；Rust Runtime 只能在验签包正式发布后使用版本化包依赖，禁止 path/replace/vendor 或复制源码。
- Prompt Injection 分类器适配器位于 `praxis-llm-guard` 进程内部，负责组合当前消息、最近用户消息和本次附件文本，调用 Hugging Face 兼容 Endpoint 并把模型标签规范化为 0–100 风险分；它不是独立服务、没有额外端口，也不接触 Admission 签名能力。
- 生产 `/evaluate` 只有取得当前来源对应 `guard_message.evaluate_<source>` Service Grant、并同时提交当前 Human Subject Token 的 Enterprise Adapter 可以调用，因为该接口可能签发可执行的 Admission Artifact。独立 `conversation-message-simulation-v1` 管理权限不能复用生产入口；模拟 Contract 直接验证未发布 Policy/Detector Definition，但不签 Artifact、不消费 Nonce、不写生产 Decision/Finding/Review/Release/Audit 账本，响应只返回摘要、风险、原因码和被测 Release 身份，不回显场景正文或企业身份事实。

## 本地运行

服务固定默认监听 `127.0.0.1:31930`，每个进程只打开一个 Host Database 连接池。本地默认使用数据目录中的固定 SQLite 文件，生产可切换 PostgreSQL、MySQL 或 TiDB，业务服务和 HTTP Contract 不按数据库分叉：

```bash
cargo run --package praxis-llm-guard
```

`praxis-llm-guard` 二进制只启动 HTTP daemon，没有命令行参数、子命令、离线扫描或第二种运行模式。端口固定为 `31930`；本地默认只监听 `127.0.0.1`。数据库配置为：

- `DATABASE_DRIVER=sqlite`：只接受绝对路径 `APP_DB_PATH`，拒绝 DSN 和 Schema；
- `DATABASE_DRIVER=postgres`：要求 `DATABASE_DSN`，可选 `DATABASE_SCHEMA`；
- `DATABASE_DRIVER=mysql|tidb`：要求 `DATABASE_DSN`，拒绝文件路径和独立 Schema；TiDB 强制悲观事务并拒绝隔离检查绕过。

部署系统还提供 `PRAXIS_LLM_GUARD_LISTEN_HOST`、`PRAXIS_LLM_GUARD_DATA_DIR`、`PRAXIS_IDENTITY_ENDPOINT`、`PRAXIS_IDENTITY_RUNTIME_ISSUER`、`PRAXIS_IDENTITY_TRUST_BUNDLE_FILE`、`PRAXIS_LLM_GUARD_MANAGEMENT_ORIGINS`，以及可选的 `PRAXIS_LLM_GUARD_DEVELOPMENT_HTTP_HOSTS`、`PRAXIS_LLM_GUARD_SIGNING_KEY_FILE` 和 `PRAXIS_LLM_GUARD_RISK_BACKENDS_FILE`。配置不能改变端口或启动第二种进程形态。DSN 只存在于进程配置和编排 Secret，`Debug`、日志及稳定错误均不输出 DSN、用户名、密码、SQL 或驱动原始错误。

`PRAXIS_IDENTITY_TRUST_BUNDLE_FILE` 是 Identity 发布的只读 JWKS。Guard 在本地严格校验 Service JWT 的 `typ`、算法、Key ID、签名、Issuer、Audience、Principal Type、Tenant、Authorization Revision、Assurance、短 TTL 和精确 Grant；Human Bearer 不在 Guard 本地猜测结构，而是通过无代理、拒绝重定向、有界响应的 Identity HTTP Client 解析 Session 和 Access Bundle。生产 Identity Endpoint 强制 HTTPS；本地 HTTP Host 必须逐项写进开发 Allowlist。

签名私钥、分类器 Token 和安全模型 Token 统一使用句柄级安全读取：拒绝符号链接、硬链接、非普通文件、可写父目录、组/其他用户可访问的私密文件、打开/读取换文件竞态和超限内容；Unix 打开使用 `O_NOFOLLOW|O_CLOEXEC`，读取完成后重新核对文件句柄、原路径和父目录。敏感缓冲区使用清零内存，含 Token 的内部结构不实现 `Debug`，避免错误链或临时诊断打印泄漏 LLM/服务凭据。配置文件和 JWKS 允许只读共享，但同样拒绝硬链接、组/其他用户可写和换文件竞态。

`PRAXIS_LLM_GUARD_RISK_BACKENDS_FILE` 使用 `guard-risk-backends-v1`，示例见 `risk-backends.example.json`。开发环境不配置时仍可只运行确定性规则；生产启用风险后端时 classifier 必须标记为 `required=true`，其 `endpoint` 直接指向 Hugging Face 兼容分类 Endpoint，`token_file` 可按上游鉴权要求提供；safety model 可以省略或按企业策略设为必需。

默认数据目录是 `~/.praxis-llm-guard`。服务首次启动只创建 Ed25519 Admission 签名密钥；Guard 不生成、不挂载也不接受长期调用方 Token。

签名密钥通过文件或编排系统 Secret 轮换，替换后重启 Guard 即可；Guard 启动时把当前公钥按派生 `key_id` 归档到数据目录，并继续发布全部历史公钥。旧私钥不会复制进公钥环，旧 Token 和仍在使用的策略/检测器 Release 只依赖历史公钥完成验证。

容器镜像使用 `deploy/Containerfile` 构建，仍只启动这一个 HTTP 进程。Guard 只挂载 Identity 公钥 JWKS、Admission 签名密钥和风险后端所需的独立 Secret；Code Node 和用户 Runtime 不挂载 Guard、Identity 或风险模型凭据，只能获得非敏感的只读 Admission 公钥 Trust Bundle。

生产部署只启动 `praxis-llm-guard`，固定监听 `31930`。Guard 直接读取分类上游 Token 并调用配置的模型 Endpoint；分类器超时、上游失败、响应过大或标签不受支持时，整条 Conversation 消息保持 pending 并 fail closed。不存在 `31931`、内部服务 Token、sidecar 或第二个 Guard 镜像。

## 接入顺序

```text
Client 提交稳定 message_id
  → Enterprise Adapter 验证 Identity Principal，并获取 Runtime 当前 Conversation Revision
  → Adapter 通过 HTTP 调 Guard EvaluateConversationMessage
  → Adapter 核对 allow Artifact 与企业事实，并用稳定 consumption_id 幂等消费 nonce
  → Adapter 把原消息和签名 Artifact 一起交给 Runtime
  → Runtime 离线验签并精确核对 Workspace/Session/Revision/Message/Use/Run/Canonical Digest
  → Runtime 使用自己的 message_commands 账本原子提交消息 Event 与 queued Run（或 Steer 交接）
  → 启动 Run 或加入 Steer Queue
```

被 `block`、`require_approval` 或 `quarantine` 的消息不得进入 Agent 可见历史，不得创建/Steer Run，也不得触发模型或工具调用。
Guard 服务 Token 只存在于受信 Adapter 内存中，Client 不直接调用 Guard、不接收 Artifact，也不能通过 ACP 参数声明消息已经安全放行。Guard 或分类模型不可用时新消息 fail closed；已经持久化的 Runtime Run/Event 恢复不依赖 Guard。
Prompt 的 queued Run、消息 Event 和 `message_commands` 使用 Runtime 自己的事务提交；进程在 Agent 启动前退出时，同一 `message_id` 只恢复原 Run，不创建第二个 Run。已经进入 running 的 Run 在重启后明确失败，不会自动重复执行可能已经产生外部副作用的工具调用。
