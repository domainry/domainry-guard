# Domainry Guard

`domainry-guard` 是 Domainry 的统一 Conversation 守卫与反作弊服务。每一条来自用户、设备、外部 Agent、Automation 或 Integration 的消息，在进入 Agent 可见会话历史以及创建或 Steer Run 之前，都必须取得与消息摘要绑定的准入判定。

它不代理模型 Provider，不持有模型凭据，也不重复扫描规划、摘要、记忆压缩或模型重试。Goose Runtime 的工具调用安全检查仍是独立的执行阶段纵深防御。

Guard 是 Rust 实现的独立 HTTP 服务。业务服务只能通过版本化 HTTP Contract/SDK 调用它，不能导入服务端规则引擎、复制规则源码或在本进程内绕过准入判定。

## 当前边界

- `POST /v1/conversation-messages/evaluate`：幂等评估一条 Conversation 消息。
- `GET /v1/conversation-message-decisions/{decision_id}`：回查不含消息原文和 Token 的脱敏判定证据。
- `GET /v1/security-findings/{finding_id}`：回查阻断、待审或隔离 Finding 的脱敏证据。
- `GET /v1/security-findings`：按租户列出待复核或已复核 Finding，作为企业管理面的人工复核队列；不返回消息正文。
- `POST /v1/security-findings/{finding_id}/review`：对 Finding 做一次最终人工批准或拒绝；接口只保存复核结论，不把 AdmissionToken 返回管理端。批准后，原消息以同一 `message_id` 和相同事实精确重试时才签发一次性 Admission。
- `POST /v1/security-feedback`：记录 `false_positive`、`false_negative` 或 `confirmed_threat`，只接受与原 Decision 身份和消息摘要一致的反馈。
- `GET /v1/admission-keys/current`：发布当前 Ed25519 AdmissionToken 验签公钥。
- `GET /v1/admission-keys/{key_id}`：按 Token 携带的 `key_id` 获取当前或历史验签公钥；未知密钥必须 fail closed。
- `POST /v1/admissions/consume`：使用稳定 `consumption_id` 幂等消费一次性 Admission nonce；相同消费事务可在 Runtime 崩溃后安全重试，不同事务重放、撤销或过期均拒绝。
- `POST /v1/policy-releases`、`GET /v1/policy-releases`：创建和查询不可变的签名策略发布。
- `POST /v1/policy-releases/{release_id}/activate|deactivate`：按 1–100% 确定性灰度激活，停用新版本即可回落到仍激活的旧版本。
- `POST /v1/detector-releases`、`GET /v1/detector-releases`：创建和查询不可变的签名检测器规则包。
- `POST /v1/detector-releases/{release_id}/activate|deactivate`：灰度发布或回滚检测器规则包。
- `GET /live`：进程存活检查；`GET /ready`：包含 SQLite 探活的就绪检查。
- `GET /metrics`：带服务凭据抓取的低基数 Prometheus 判定、错误、延迟和检测器版本指标，不包含 tenant/user/message 标签。
- 服务凭据使用 `guard-service-callers-v1` 清单绑定稳定 caller、允许的操作和允许声明的消息来源；Runtime、Automation、Integration、Console、Evaluation 和 Monitoring 必须使用不同 Token，不能共享凭据或互相伪造 `source`。
- SQLite 只持久化请求指纹、判定响应和脱敏证据索引，不持久化原始消息、附件正文或最近会话正文；证据只保存摘要、分类、来源身份和策略版本。
- Contract 为 `allow`/`sanitize` 判定定义短期 AdmissionToken；当前没有正文 sanitizer，因此可发布策略只会签发 `allow`。Runtime 必须在持久化消息和创建/Steer Run 前验证 token、tenant/organization/user/role/device/source、消息摘要、附件摘要、Conversation Revision、上下文摘要、Session 和 Message 身份；未来启用 `sanitize` 前还必须把净化后正文及其摘要纳入签名事实。
- ACP 消息中实际面向 Agent 的图片、内嵌文本资源和 Resource Link 与正文一起判定：图片和二进制身份绑定字节摘要，内嵌文本正文直接进入检测器；未进入本次 Conversation 的后续网页、代码库、工具输出和知识库内容不由 Guard 重复扫描。
- AdmissionToken 固定为 `key_id.payload.signature`，签名同时覆盖 `key_id` 与 payload。Guard 在数据目录保存不可变历史公钥，Runtime 按 `key_id` 精确获取并缓存可信公钥，拒绝未知密钥。
- AdmissionToken 明确区分 `automatic` 与 `human_review`；人工批准 Token 还绑定 Review ID，同一 Finding 只能形成一次最终复核，Token 也只能消费一次。
- 人工批准不会主动把 Token 推给 Console 或 Client；Runtime 保留隔离 Envelope，原 Client 精确重试时由 Runtime 重新调用 Guard，Guard 核对最终 Review 后才向 Runtime 签发或刷新 `human_review` AdmissionToken。
- 相同租户与幂等键的精确重试返回原判定；事实变化返回冲突。
- 同一 tenant/session/message_id 即使换了幂等键也只保留一个 Decision；消息事实一致时返回原判定，事实变化时返回 `guard.message_conflict`。
- 原判定的 AdmissionToken 过期后，精确重试保留原 `decision_id` 并原子刷新短期 Token；不会因为一次临时故障让已判定消息永久失效。
- 内置检测器 v3 会展开 URL、HTML Entity、Base64 和 Hex 文本，组合最近十条消息识别分段绕过，并把外部 Agent、Automation、Integration 的恶意指令升级为自动化滥用阻断。
- Conversation 专用规则引擎参考 `anti-fraud` 的成熟设计，支持 AND/OR/NOT 条件树、字段比较和 RE2 正则、优先级、enforce/shadow/disabled、时间窗、确定性采样以及 max/sum 风险聚合；它不复用 `anti-fraud` 的 Codeck 业务字段、MySQL/GORM、Redis、画像、黑白名单或 fail-open 行为。
- Guard 在同一进程内用分类器适配器直接调用一个必需的 Hugging Face 兼容 Prompt Injection Endpoint，并可并行调用一个实现 `conversation-message-risk-signal-v1` 的专用安全模型。模型后端只返回风险信号，不能签发 AdmissionToken，也不能代替 Guard 做最终处置。
- 分类器与安全模型配置固定携带 `release_id`、HTTP Endpoint、可选或必需的只读 Token 文件和 100–4000ms 独立超时；非本机 Endpoint 强制 HTTPS 并拒绝重定向，避免服务凭据被转发。
- 融合策略固定取规则、分类器和安全模型风险分数的最大值，再统一套用当前 Detector Release 阈值与 Policy disposition。必需分类器超时、协议错误或版本不一致时整次判定 fail closed；可选安全模型失败时继续使用规则+分类器，并写入 `safety_model_unavailable` 原因与低基数指标。
- 风险后端只收到检测所需的消息、附件、最近上下文、Capability、来源和三类摘要，不收到 tenant/user/device/session 身份；Guard 不持有业务模型 Provider 凭据。
- Detector Release 按 tenant、可选 organization、可选 role、可选 source 匹配，规则包与阈值一起签名；签名、条件树或版本不可解析时 fail closed。没有激活的企业规则包时使用代码内置的签名边界之外默认规则包。
- 策略按 tenant、可选 organization、可选 role、可选 source 的具体度与优先级匹配，再把 `low/medium/high/critical` 风险映射为处置；发布定义由 Guard Ed25519 密钥签名，签名或版本不可解析时判定失败并保持 fail closed。
- 当前没有正文 sanitizer，因此策略发布会拒绝 `sanitize` 风险映射，避免把未经变换的原消息错误标记为已净化。
- 策略创建、激活和停用写入独立审计表，只记录 Actor、资源 ID、动作、版本与灰度比例，不复制 Conversation 正文。
- 检测器规则包的创建、激活和停用也写入同一脱敏审计流，只记录规则数量、版本、Actor 和灰度比例。
- Guard 对阻断、待审、隔离、高风险放行、人工复核和安全反馈写入脱敏审计事件；事件只包含 ID、原因码、风险、策略和检测器版本，不包含消息或附件正文。
- `/metrics` 除判定量与延迟外还暴露待复核 Finding 数、人工复核结果以及三类安全反馈计数，所有指标保持低基数，不使用 tenant、user、session 或 message 标签。
- `rust/domainry-guard-sdk` 与 Go `contract`/`client` 包都提供版本化 Contract、HTTP Client、跨语言一致的摘要计算和 Ed25519 AdmissionToken 本地验签；`evaluate_and_verify` / `EvaluateAndVerify` 同时核对 Decision、消息事实和签名 Claims，并在密钥轮换时按 Token 的 `key_id` 获取并校验历史公钥。Go 调用方通过 `ConsumeVerifiedAdmission` 再核对消费回执中的 Decision、nonce 与稳定 `consumption_id`，调用服务不复制 Guard 协议字段和签名逻辑。
- Prompt Injection 分类器适配器位于 `domainry-guard` 进程内部，负责组合当前消息、最近用户消息和本次附件文本，调用 Hugging Face 兼容 Endpoint 并把模型标签规范化为 0–100 风险分；它不是独立服务、没有额外端口，也不接触 Admission 签名能力。
- 检测器发布门禁由 `domainry-evaluation` 的可复用 CI 工作流直接调用本服务 HTTP Contract；Evaluation 使用独立、只允许 `evaluate + source=api` 的 caller Token，覆盖正常消息、Prompt Injection、越权、工具/审批绕过和受保护数据披露。Guard 与 Evaluation 都不增加 Guard 专用 CLI，门禁报告删除 AdmissionToken 和场景正文，并要求每条 Decision 可证明命中待发布 Detector Release。

## 本地运行

服务固定默认监听 `127.0.0.1:31930`，并只使用数据目录中的一个 SQLite 数据库：

```bash
cargo run --package domainry-guard
```

`domainry-guard` 二进制只启动 HTTP daemon，没有命令行参数、子命令、离线扫描或第二种运行模式。端口固定为 `31930`；本地默认只监听 `127.0.0.1`。部署系统只通过 `DOMAINRY_GUARD_LISTEN_HOST`、`DOMAINRY_GUARD_DATA_DIR`、`DOMAINRY_GUARD_CALLERS_FILE`、可选的 `DOMAINRY_GUARD_SIGNING_KEY_FILE` 和 `DOMAINRY_GUARD_RISK_BACKENDS_FILE` 提供运行环境，不能改变端口或启动第二种进程形态。

`DOMAINRY_GUARD_CALLERS_FILE` 默认是数据目录内的 `service-callers.json`，使用 `guard-service-callers-v1`，示例见 `service-callers.example.json`。清单中的 Token 文件必须是绝对路径、普通文件且权限不得对 group/other 开放；Token 只加载到进程内存。允许 `evaluate` 的 caller 必须显式列出 `allowed_sources`，不允许 `evaluate` 的管理或监控 caller 不得声明来源。

`DOMAINRY_GUARD_RISK_BACKENDS_FILE` 使用 `guard-risk-backends-v1`，示例见 `risk-backends.example.json`。开发环境不配置时仍可只运行确定性规则；生产启用风险后端时 classifier 必须标记为 `required=true`，其 `endpoint` 直接指向 Hugging Face 兼容分类 Endpoint，`token_file` 可按上游鉴权要求提供；safety model 可以省略或按企业策略设为必需。

默认数据目录是 `~/.domainry-guard`。服务首次启动只创建 Ed25519 Admission 签名密钥；调用方 Token 必须由部署系统生成并分别挂载，Guard 不自动生成或共享万能服务 Token。

签名密钥通过文件或编排系统 Secret 轮换，替换后重启 Guard 即可；Guard 启动时把当前公钥按派生 `key_id` 归档到数据目录，并继续发布全部历史公钥。旧私钥不会复制进公钥环，旧 Token 和仍在使用的策略/检测器 Release 只依赖历史公钥完成验证。

容器镜像使用 `deploy/Containerfile` 构建，仍只启动这一个 HTTP 进程。部署时 Guard 读取调用方清单和各 caller 的只读 Token；Code Node 只挂载 Runtime caller 的 Token，并只把它注入 Runtime 进程内存，不写入 Workspace 或 Agent Shell 环境。

生产部署只启动 `domainry-guard`，固定监听 `31930`。Guard 直接读取分类上游 Token 并调用配置的模型 Endpoint；分类器超时、上游失败、响应过大或标签不受支持时，整条 Conversation 消息保持 pending 并 fail closed。不存在 `31931`、内部服务 Token、sidecar 或第二个 Guard 镜像。

## 接入顺序

```text
Client 提交稳定 message_id
  → Runtime/职业服务完成身份鉴权并持久化 pending Envelope
  → 服务端通过 HTTP 调 Guard EvaluateConversationMessage
  → 服务端验证 allow AdmissionToken 并幂等消费 nonce
  → 原子提交 Conversation Message Event、Envelope processed 与 queued Run（或 Steer 交接）
  → 启动 Run 或加入 Steer Queue
```

被 `block`、`require_approval` 或 `quarantine` 的消息不得进入 Agent 可见历史，不得创建/Steer Run，也不得触发模型或工具调用。
Guard 服务 Token 只存在于调用服务内存中，Client 不直接调用 Guard、不接收 AdmissionToken，也不能通过 ACP 参数声明消息已经安全放行。调用超时或 Guard 不可用时 pending Envelope 保留，精确重试继续使用同一个 message_id 和幂等身份。
Prompt 的 queued Run、消息 Event 和 Envelope 状态使用同一个 Runtime SQLite 事务提交；进程在 Agent 启动前退出时，同一 `message_id` 只恢复原 Run，不创建第二个 Run。已经进入 running 的 Run 在重启后明确失败，不会自动重复执行可能已经产生外部副作用的工具调用。
