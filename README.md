# Application Risk Audit Skill

一个用于 Codex 的应用风险审查 Skill，把“检查程序风险”拆成可执行、可验证的工作流：

- 源码、依赖、密钥、IaC、许可证和模型文件风险；
- Web/API 黑盒测试，包括授权、越权和 API 模糊测试；
- 死代码、重复代码、未使用依赖与安全重构；
- 单元测试、性质测试、模糊测试与崩溃验证；
- SBOM、签名、构建来源、仓库安全和运行时保障。

本项目只包含方法、工具路由、安全边界和报告规范，不复制或再分发第三方工具。所有工具链接到各自上游仓库。

## 可选 GitHub MCP

当证据已经在 GitHub 仓库中时，可选用官方 `github/github-mcp-server` 读取仓库元数据、Pull Request 和 Code Security 告警。应使用只读模式、最小 toolset 和只覆盖目标仓库的细粒度授权。

MCP 不是扫描引擎，也不是 Skill 的必需依赖。不能用 GitHub MCP 直接审查任意的本地目录，更不应为了让它“看得见”而把含凭据、内部地址、人员数据、生产记录或未公开漏洞的本地程序包上传到 GitHub。详细边界见 `references/github-mcp.md`。

## 安装

将整个 `application-risk-audit` 目录放入 Codex Skills 目录，例如：

```powershell
Copy-Item -Recurse . "$env:USERPROFILE\.codex\skills\application-risk-audit"
```

重新打开 Codex 后，可通过 `$application-risk-audit` 显式调用，也可以让 Codex 根据任务自动选择。

## 豆包、DeepSeek 和通用 Agent

没有 Codex Skill 自动发现能力的平台可使用 `adapters/`：

- `adapters/system-prompt.zh-CN.md` 是可粘贴到系统提示词、自定义 Agent、Bot 指令或 Workflow 节点的中文审计提示词。
- `adapters/mcp-host.example.json` 是支持本地 stdio MCP 的通用配置示例。
- `adapters/README.zh-CN.md` 说明豆包、DeepSeek 官方入口、本地模型和第三方 Agent 宿主的接入边界。

模型本身不必原生支持 MCP；真正需要支持 MCP 的是执行工具的宿主程序。只有聊天和文件上传、不能执行本地工具的入口只能按提示词分析用户提供的文本，不能直接启动 Windows MCP 进程。

## 部门应用验收 MCP

`inspection-mcp/` 是面向部门 AI 生成程序和自制工具的受控验收 MCP。它提供固定业务工具，用于登记文件/目录/ZIP、文件清点、静态风险检查、动态任务排队、发现查询和报告；不提供任意 Shell，也不在 MCP 宿主机运行被审查程序。

首期集成内置高风险规则分析器，并为 Gitleaks、Semgrep、Trivy、OSV-Scanner 和 jscpd 提供受控适配。外部扫描器默认关闭，必须由管理员安装并显式配置。详细安装、配置、工具和安全边界见 `inspection-mcp/README.md`。

`inspection-sandbox-worker/` 是独立的丢弃式 VM 运行 Worker。它从 spool 读取固定任务，在清理后的环境变量和一次性目录中运行目标，限制时间并终止进程树，采集进程、网络、打开文件、文件变化、Windows 用户启动项和脱敏日志。Worker 的隔离标记缺失时拒绝执行目标。部署和证据格式见 `inspection-sandbox-worker/README.md`。

`inspection-sandbox-attestor/` 属于 VM 外的可信编排主机，只接收已停止 VM 的 request/result，核对任务绑定后使用 Guest 无法访问的 Ed25519 私钥签名结果。

`inspection-release-gate/` 是独立确定性发布门禁。它不调用 LLM，不信任 MCP verdict；只有严格验签的沙箱结果、完成的必需引擎和满足当前政策时才能输出 `allow`。MCP 始终返回 `automatic_release_authorized=false`，不拥有发布权限。

`inspection-sandbox-protocol/` 是四个组件共同依赖的 canonical payload digest 实现，统一 path 规范化、完整相对路径全局排序、文件大小和 SHA-256 规则，避免跨组件摘要漂移。

## 使用示例

```text
Use $application-risk-audit to audit this repository. Focus on source security,
dependencies, secret exposure, dead code, tests, and release supply-chain risk.
```

```text
使用 $application-risk-audit 审查这个 API，但只允许对测试环境执行只读请求。
```

## 关键安全边界

- 审查模式保持只读；只有用户要求修复时才修改代码。
- 不安装或构建不可信仓库之前，先检查依赖、构建钩子和生命周期脚本。
- 主动扫描、写入型 API 测试和状态化模糊测试只对明确授权的测试目标执行。
- 扫描器结果必须经过可达性、权限、部署条件和攻击路径验证。
- 报告不包含原始密钥、Cookie、Token、个人数据或生产数据。

## 许可证与合法复用

本仓库中由项目作者创作和发布的 Skill 指令、说明文档、规则、配置模板以及后续新增的自研 MCP 适配代码采用 MIT License。任何人都可以在遵守 `LICENSE` 中版权和许可声明保留条件的前提下使用、复制、修改、合并、发布、分发、再许可或销售。

`references/github-mcp.md` 只链接并说明官方 `github/github-mcp-server`，没有复制或重新许可其源码。官方本地服务器本身采用 MIT License；使用或再分发它时，应遵守并保留其上游版权声明，详见 `THIRD_PARTY_NOTICES.md`。MIT 不自动覆盖 GitHub 官方托管服务、账号数据、商标、API 条款或组织政策。

本许可证用于明确授予复用权利，不表示代码通过安全认证，也不提供法律意见。
