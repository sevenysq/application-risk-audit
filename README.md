# Application Risk Audit Skill

一个用于 Codex 的应用风险审查 Skill，把“检查程序风险”拆成可执行、可验证的工作流：

- 源码、依赖、密钥、IaC、许可证和模型文件风险；
- Web/API 黑盒测试，包括授权、越权和 API 模糊测试；
- 死代码、重复代码、未使用依赖与安全重构；
- 单元测试、性质测试、模糊测试与崩溃验证；
- SBOM、签名、构建来源、仓库安全和运行时保障。

本项目只包含方法、工具路由、安全边界和报告规范，不复制或再分发第三方工具。所有工具链接到各自上游仓库。

## 安装

将整个 `application-risk-audit` 目录放入 Codex Skills 目录，例如：

```powershell
Copy-Item -Recurse . "$env:USERPROFILE\.codex\skills\application-risk-audit"
```

重新打开 Codex 后，可通过 `$application-risk-audit` 显式调用，也可以让 Codex 根据任务自动选择。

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
