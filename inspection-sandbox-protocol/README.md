# Application Inspection Sandbox Protocol

所有 MCP、Worker、Attestor 和 Release Gate 共用的一套 canonical payload digest 实现。

规则：

- 只接受普通目录和普通文件；
- 拒绝符号链接；
- 每项只包含 `path`、`size`、`sha256`；
- 所有相对路径使用 `/`；
- 文件列表始终按完整相对路径全局排序；
- 对规范化 JSON 做 SHA-256。

该包没有第三方运行时依赖。修改摘要规则必须同步提升协议版本并运行跨组件一致性测试。
