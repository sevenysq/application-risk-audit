# Application Inspection Release Gate

独立的确定性发布门禁。它不调用 LLM，不读取 Skill 的结论，也不信任 MCP 返回的 `verdict` 字符串；门禁重新读取审查制品、引擎状态和已验签沙箱证据，根据政策输出 `allow` 或 `deny`。

## 默认政策

```json
{
  "policy_id": "department-default",
  "version": 1,
  "required_static_engines": ["builtin"],
  "require_verified_sandbox": true,
  "minimum_verified_sandbox_runs": 1,
  "require_zero_exit_code": true,
  "deny_severities": ["critical", "high", "medium"]
}
```

以下任一条件都会拒绝：

- 必需静态引擎未完成；
- 静态发现达到拒绝严重度；
- 缺少已验签且隔离有效的沙箱结果；
- 沙箱结果未验签；
- Worker 结果签名、任务 nonce、请求摘要、payload 哈希或结果哈希不匹配；
- 目标非零退出或超时；
- 已验签动态发现达到拒绝严重度；
- 静态审查失败。

## 执行

```powershell
application-inspection-release-gate `
  --data-dir D:\AppInspection\data `
  --allowed-root D:\EmployeeSubmissions `
  --public-key D:\AppInspection\keys\attestor-public.pem `
  --audit-id aud-... `
  --candidate-path D:\ProtectedRelease\candidate-directory `
  --policy D:\AppInspection\policy.json `
  --output D:\AppInspection\decisions\release-decision.json `
  --decision-key D:\AppInspection\keys\gate-decision-private.pem `
  --signer-id production-release-gate
```

退出码：

- `0`：`allow`，可以交给发布控制器执行；
- `3`：`deny`，不得发布；
- `2`：输入、验签或配置错误，同样 fail closed。

`release-decision.json.sig` 使用独立 Ed25519 密钥签署 `decision_sha256`。生产发布控制器只接受固定公钥验证通过的决策文件，不解析聊天文本、MCP 报告或模型输出。

## 发布控制器边界

Release Gate 只产生决策，不能自行访问生产、修改仓库或部署制品。发布控制器执行以下不可省略的检查：

- 决策制品哈希与当前待发布制品一致；
- Gate 直接读取受保护待发布目录、单文件或 ZIP，自行遍历/安全解压并计算 path/size/SHA-256 摘要；接受可替换 manifest 作为唯一依据的路径已移除；摘要不匹配已验签 payload 时拒绝；`artifact_digest` 被签入 decision；
- 决策签名来自受信任公钥；
- 决策未过期且 policy digest 是当前生产政策；
- 生产部署系统不再接受人工修改过的 decision JSON；
- 发布动作记录 audit ID、job ID、decision digest 和制品 digest。

本项目采用仓库根目录 MIT License。
