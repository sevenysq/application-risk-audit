# Application Inspection Sandbox Attestor

在丢弃式 Guest 之外运行的可信结果证明器。Guest 停止后，证明器校验 request/result 绑定、计算结果文件哈希，并使用 Guest 无法访问的 Ed25519 私钥签发 `attestation.json`。

证明器属于 VM 编排主机，不属于 Guest 镜像，也不与受检目标共同运行。

## 密钥

```powershell
application-inspection-sandbox-attestor generate-key `
  --private-key D:\AppInspection\keys\attestor-private.pem `
  --public-key D:\AppInspection\keys\attestor-public.pem
```

私钥只保存在编排主机的高权限密钥目录。控制 MCP 只配置公钥路径。生产部署应使用硬件密钥库或 HSM 托管私钥。

## 签名

在 Worker 结果从已停止的 VM 导出后：

```powershell
application-inspection-sandbox-attestor attest `
  --job-dir D:\AppInspection\vm-export\job `
  --result-dir D:\AppInspection\vm-export\result `
  --private-key D:\AppInspection\keys\attestor-private.pem `
  --signer-id prod-vm-orchestrator
```

签名前严格检查：

- 从导出目录独立重新计算 `payload/` 的 path/size/SHA-256 摘要，并与 request/result 比对；
- request 字段与类型；
- 64 位 nonce、payload digest 和 request digest；
- job、artifact、audit、target、platform 绑定；
- completed 结果必须带有效隔离报告和全部核心证据字段；
- refused/failed 结果必须包含错误信息。

## 签名内容

签名覆盖：

- `job_id`
- `nonce`
- `request_digest`
- `payload_digest`
- `result_sha256`
- `signer_id`
- `signed_at`
- `algorithm=Ed25519`
- `schema_version=1`

`result_sha256` 是 Worker 生成的 `result.json` 原始字节哈希。控制 MCP 重新计算哈希、验证签名和当前任务绑定后，才会接受动态证据。

本项目采用仓库根目录 MIT License。
