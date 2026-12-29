# 豆包、DeepSeek 与通用 Agent 适配说明

本目录用于让没有 Codex Skill 自动发现能力的模型或 Agent 宿主复用
`application-risk-audit`。项目来源：
[sevenysq/application-risk-audit](https://github.com/sevenysq/application-risk-audit)。

## 文件

- `system-prompt.zh-CN.md`：可粘贴到系统提示词、自定义 Agent、Bot 指令或
  Workflow 节点的自包含审计提示词。
- `mcp-host.example.json`：支持标准 MCP 配置的本地宿主示例。不同产品的字段和
  密钥注入语法可能不同，必须按宿主文档转换。

## 豆包

若使用的豆包产品或平台允许自定义 Agent、系统提示词或工作流指令：

1. 将 `system-prompt.zh-CN.md` 的完整内容放入系统提示词/Agent 指令。
2. 上传待审查仓库或文件，或在有文件工具的工作流中授权访问目标。
3. 若工作流支持本地 stdio MCP，再按宿主配置格式接入
   `application-risk-audit-github-mcp` 中的官方服务器。

只有聊天和文件上传能力、没有本地工具执行的豆包入口，只能按提示词做文本审查，
不能直接调用 Windows MCP 程序。

## DeepSeek

DeepSeek 官方模型 API 负责推理，不等于自带 MCP 宿主：

1. 使用 API 时，把 `system-prompt.zh-CN.md` 放入 `system` 角色内容。
2. 使用官方聊天入口时，将提示词放入自定义指令、知识/提示词区域，或作为首条
   用户消息提交。
3. 需要工具执行时，使用支持本地 stdio MCP 的桌面 Agent 或自建 Agent。由宿主
   启动 `github-mcp-server.exe`，再把工具描述和结果接入 DeepSeek 模型。

本地部署 DeepSeek 权重时可采用相同方式：模型只负责推理，本地 Agent 负责文件
和 MCP 工具权限。

## 通用 MCP 边界

- MCP Server 与模型厂商无关；宿主必须支持执行本地 stdio 进程。
- 当前配套 MCP 包为 Windows x64，固定只读模式并只暴露
  `repos,pull_requests,code_security`。
- Token 保存在本地宿主或环境变量中，不写入提示词、聊天或仓库。
- MCP 查询结果会进入模型上下文。使用云端豆包或 DeepSeek 时，私有代码和告警
  数据会发送给对应模型服务；必须遵守组织的数据和隐私政策。
- 本地 MCP 仍需要访问 GitHub API。国内网络不可达或企业禁止外联时，应使用获准
  的代理或把目标放到企业 Git 平台并更换对应 MCP。

## 许可证

本目录和项目原创内容采用根目录 MIT License；第三方工具和模型平台仍适用各自
许可证与服务条款。
