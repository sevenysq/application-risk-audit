# Application Inspection MCP

面向部门内部 AI 生成程序和自制工具的受控验收 MCP。登记文件、目录、ZIP 或脚本包后，MCP 负责隔离登记、文件清点、静态风险检查、标准化发现、动态任务排队和审查报告。

本项目是 `application-risk-audit` Skill 的执行层，不提供任意 Shell，也不在 MCP 宿主电脑上运行被审查程序。动态任务由独立的 `inspection-sandbox-worker` 在丢弃式 VM 中执行。

## 为什么选这些组件

| 组件 | 首期用途 | 选择原因 |
|---|---|---|
| 内置 Analyzer | HTA、VBS、PowerShell、JS、Python、安装钩子、模型文件和高置信 Secret 规则 | 零外部依赖，可直接处理部门常见的 Windows 自制工具，并对证据脱敏 |
| Gitleaks | 当前目录 Secret 扫描 | 本地运行、规则成熟、无需把源码发给云端 |
| Semgrep | 多语言静态分析 | 规则透明，可由部门维护本地规则包；只有管理员明确配置规则路径后才启用 |
| Trivy | 依赖、配置和 Secret 基线 | 一个工具覆盖多个初期审查面，适合先建立统一证据 |
| OSV-Scanner | 依赖已知漏洞 | OSV 数据来源透明；作为 Trivy 之外的锁文件核对器 |
| jscpd | 重复代码 | 适合评估 AI 大量复制和重复生成代码的维护风险 |

外部工具默认全部关闭。它们由管理员安装并写入 `INSPECTION_MCP_ENGINES` 后才运行，MCP 不会自动下载和执行工具。

## 当前工具

- `get_capabilities`：查看数据目录、允许路径、限制和可用引擎。
- `register_artifact`：将允许目录内的文件、目录或 ZIP 复制到隔离区并计算哈希。
- `list_artifacts`：列出已登记制品。
- `inspect_artifact`：识别脚本、可执行文件、依赖、模型、压缩包和 Agent/MCP 配置。
- `run_static_audit`：运行内置 Analyzer 和已配置的外部引擎。
- `get_audit`：读取结论、严重度统计和引擎状态。
- `get_findings`：按最低严重度读取标准化、脱敏的发现。
- `generate_report`：输出 Markdown 审查报告。
- `generate_sandbox_plan`：生成隔离运行要求，不执行程序。
- `submit_sandbox_run`：把已登记制品中的一个固定目标排入独立 Worker 队列。
- `get_sandbox_run`：读取 Worker 状态、进程、网络、文件、启动项和动态发现。
- `list_sandbox_runs`：列出审查任务关联的沙箱作业。

## 安装

Python 3.11 或更高版本：

```powershell
cd inspection-mcp
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
```

受控或联网受限环境可以先按已测试版本安装运行时：

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.lock
.\.venv\Scripts\python.exe -m pip install --no-deps -e .
```

Linux/macOS：

```bash
cd inspection-mcp
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
```

设置至少一个允许登记的路径根目录。MCP 不会接受这个范围之外的路径：

```powershell
$env:INSPECTION_MCP_DATA_DIR = 'D:\AppInspection\data'
$env:INSPECTION_MCP_ALLOWED_ROOTS = 'D:\EmployeeSubmissions'
$env:INSPECTION_MCP_SANDBOX_SPOOL_DIR = 'D:\AppInspection\sandbox-spool'
$env:INSPECTION_MCP_SANDBOX_PUBLIC_KEY_PATH = 'D:\AppInspection\keys\attestor-public.pem'
$env:INSPECTION_MCP_ENGINES = 'gitleaks,trivy'
.\.venv\Scripts\application-inspection-mcp.exe
```

多个允许根目录使用操作系统路径分隔符：Windows 用分号，Linux/macOS 用冒号。

Semgrep 需要管理员指定本地规则文件，避免 MCP 静默联网下载规则：

```powershell
$env:INSPECTION_MCP_SEMGREP_CONFIG = 'D:\AppInspection\rules\department.yml'
```

## MCP 宿主配置示例

通用 MCP 客户端格式：

```json
{
  "mcpServers": {
    "application-inspection": {
      "command": "<ABSOLUTE_PATH_TO_VENV>/Scripts/python.exe",
      "args": ["-m", "app_inspection_mcp"],
      "env": {
        "INSPECTION_MCP_DATA_DIR": "<ABSOLUTE_PATH_TO_DATA>",
        "INSPECTION_MCP_ALLOWED_ROOTS": "<ABSOLUTE_PATH_TO_SUBMISSIONS>",
        "INSPECTION_MCP_SANDBOX_SPOOL_DIR": "<ABSOLUTE_PATH_TO_SPOOL>",
        "INSPECTION_MCP_SANDBOX_PUBLIC_KEY_PATH": "<ABSOLUTE_PATH_TO_ATTESTOR_PUBLIC_KEY>",
        "INSPECTION_MCP_ENGINES": "gitleaks,trivy"
      }
    }
  }
}
```

不同豆包、DeepSeek、Codex 或其他 MCP 宿主可能使用不同配置字段，应按宿主文档转换。模型本身无需原生支持 MCP，宿主必须支持本地 stdio MCP。

## 安全边界

- 输入路径必须位于 `INSPECTION_MCP_ALLOWED_ROOTS`。
- 登记时复制文件并计算 SHA-256；不直接运行原目录中的文件。
- 拒绝符号链接、加密 ZIP、路径穿越、超限文件和超限总量。
- 外部扫描器以固定参数、`shell=False`、超时和清理后的环境变量运行。
- 不会把父进程中的 Token 类环境变量传给外部扫描器。
- Secret 证据只记录规则、文件和行号，不记录匹配值。
- MCP 进程不执行目标；`submit_sandbox_run` 只把任务写入 spool，执行由独立 VM Worker 完成。
- spool 配置还必须提供固定 Ed25519 公钥。控制端严格校验结果 Schema、nonce、请求摘要、payload 摘要、结果 SHA-256 和签名；未验签结果状态为 `unverified`，不会合并进结论。
- Worker 必须由 VM 镜像和防火墙强制无凭据、无生产网络、可丢弃；Worker 的环境标记不替代基础设施隔离。
- 未发现静态问题不能解释为程序安全；报告结论会保留动态未测试的限制。

## 结论含义

- `blocked`：发现 Critical。
- `remediation_required`：发现 High，至少修复后重新审查。
- `manual_review_required`：只有 Medium，需要人工复核部署条件。
- `insufficient_evidence_no_dynamic_test`：没有 High/Critical，但当前版本未做动态测试，不能自动放行。
- `conditional_pass_bounded_scope`：静态和已验签沙箱任务均未发现 Medium 以上发现；该字段仍不是发布许可，`automatic_release_authorized` 固定为 `false`。

## 独立沙箱 Worker

仓库中的 `inspection-sandbox-worker/` 是独立 Worker 包，部署到一次性 Windows 或 Linux VM：

- Windows 一次性 VM：进程树、文件、注册表、启动项、服务和网络；
- Linux 容器/VM：依赖安装、测试、Fuzz 和运行时行为；
- 限制运行时间，超时终止目标及新出现的子进程；
- 清理环境变量，不向目标提供控制端 Token；
- 输出进程、连接、打开文件、工作区和一次性目录变化、Windows 用户启动项变化；
- 生成动态发现并合并到原有静态审查结论。

Worker 只能从一次性 VM 使用。它要求镜像预置 `INSPECTION_SANDBOX_MODE=isolated`、`INSPECTION_SANDBOX_NETWORK=disabled`、`INSPECTION_SANDBOX_EPHEMERAL=true`，缺少任一标记时拒绝执行目标。

生产自动发布只能由独立的 `inspection-release-gate` 读取验签证据并重新执行确定性政策；Skill 和 MCP 的结论不进入发布授权链。

本项目采用仓库根目录 MIT License。第三方扫描器由各自项目授权，本项目不分发其源码。
