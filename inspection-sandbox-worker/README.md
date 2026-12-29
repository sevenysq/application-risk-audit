# Application Inspection Sandbox Worker

独立运行在丢弃式 Windows 或 Linux VM 中的审查 Worker。控制 MCP 只负责把固定格式任务放入 spool；目标程序、解释器和安装器只在这个 Worker 内运行。

## 设计边界

- Worker 不监听网络端口，只读取本地 job 目录并写入 result 目录。
- 目标程序使用清理后的环境变量和一次性 HOME/Temp，不继承控制端 Token。
- 目标必须运行在与 Worker 不同的 UID/SID 下；Worker 会解析并比较实际操作系统的 UID/SID，而不只相信用户名配置。
- VM 镜像必须关闭生产网络访问，并在每个任务后恢复快照。
- Worker 不执行任意命令字符串，只根据目标文件扩展名选择固定解释器和固定参数。

## 隔离标记

一次性 VM 镜像必须设置：

```text
INSPECTION_SANDBOX_MODE=isolated
INSPECTION_SANDBOX_NETWORK=disabled
INSPECTION_SANDBOX_EPHEMERAL=true
INSPECTION_SANDBOX_TARGET_USER=sandbox
INSPECTION_SANDBOX_TARGET_PASSWORD=<VM-local-target-account-password>
INSPECTION_SANDBOX_TARGET_DOMAIN=.
```

缺少任一标记时，`run-job` 和 `watch` 将目标状态写为 `refused`，目标程序不会启动。生产部署还应在虚拟机管理层强制无凭据、无生产网络、一次性磁盘和任务后回滚。

Worker 与目标使用不同系统账号。Linux Worker 需要 root 才能切换到目标低权限用户；Windows 通过独立本地账号和 `Start-Process -Credential` 启动目标。目标环境不继承目标账号密码。

## 安装

Python 3.11 或更高版本：

```powershell
cd inspection-sandbox-worker
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.lock
.\.venv\Scripts\python.exe -m pip install --no-deps -e .
```

Linux/macOS 使用相同步骤和 `.venv/bin/python`。

## 检查运行环境

```powershell
.\.venv\Scripts\application-inspection-sandbox-worker.exe inspect
```

有效隔离配置返回退出码 0，并输出平台、Python 版本、Worker 版本和隔离标记。

## 单任务执行

Job 目录结构：

```text
job-name/
|-- request.json
`-- payload/
    `-- target-file
```

`request.json`：

```json
{
  "schema_version": 1,
  "job_id": "job-202612290001-abcd1234",
  "artifact_id": "art-202612290001-1234abcd",
  "audit_id": "aud-202612290001-abcdef12",
  "nonce": "64位小写十六进制随机值",
  "payload_digest": "根据 payload 全部文件 path/size/sha256 计算的 64 位摘要",
  "platform": "windows",
  "target": "tool.ps1",
  "timeout_seconds": 60
}
```

执行：

```powershell
.\.venv\Scripts\application-inspection-sandbox-worker.exe run-job `
  --job-dir C:\Sandbox\job `
  --result-dir C:\Sandbox\result
```

Worker 将 `payload` 复制到本地一次性工作区，在固定解释器中运行目标，并输出：

Worker 在执行前重新计算实际 `payload/` 目录摘要，与 `request.payload_digest` 不一致时以 `payload_digest_mismatch` 拒绝执行。Attestor 在 VM 停止后从导出目录再次计算相同摘要。

- `result.json`：任务状态、退出码、超时、命令、隔离标记和动态发现；
- `stdout.log`、`stderr.log`：按输出上限截断并脱敏；
- 进程事件：新进程 PID、父 PID、用户、可执行文件、命令行；
- 网络事件：目标进程树观察到的本地/远程地址和状态；
- 文件事件：目标进程当前打开的文件；
- 文件变化：工作区、一次性 HOME 和 Temp 的新增、修改、删除及哈希；
- Windows 启动项变化：当前用户 Run/RunOnce 注册表键；
- 动态发现：持久化、非回环网络连接、高能力子进程和一次性目录写入。

Windows 启动项监控读取目标 SID 对应的 `HKEY_USERS\<SID>`，而不是 Worker 的 HKCU。若目标 hive 未加载或不可读，结果标记 `coverage_complete=false`，自动发布 Gate 默认拒绝。

## 单任务模式

```powershell
.\.venv\Scripts\application-inspection-sandbox-worker.exe serve-one `
  --inbox C:\SandboxSpool\inbox `
  --outbox C:\SandboxSpool\outbox
```

`serve-one` 只处理一个 job 后退出；`watch` 是兼容别名，行为相同。生产编排层在该进程退出、结果导出后销毁 VM，禁止在同台 VM 处理第二个任务。

## 固定目标类型

Windows：

- PS1：`powershell.exe -File`
- HTA：`mshta.exe`
- VBS：`wscript.exe //B`
- BAT/CMD：`cmd.exe /c call`
- MSI：`msiexec.exe /i /qn /norestart`
- EXE：直接启动
- Python：Worker 的 Python `-I`
- JS：Node.js

Linux：

- Shell、Python、Node.js 和具备执行权限的二进制。

不支持的扩展名写为 `failed`，不会启动进程。

## 时间限制与进程终止

- `timeout_seconds` 只允许 1 到 300 秒。
- 超时后终止目标、观察到的后代进程和运行期间新出现的进程。
- 输出和事件数量受上限约束；完整限制写入 `result.json`。
- 事件采集采用有限频率轮询，短时进程和连接可能未观察到。该限制是审查证据的一部分。

## 控制 MCP 集成

控制端配置：

```powershell
$env:INSPECTION_MCP_SANDBOX_SPOOL_DIR = 'D:\AppInspection\sandbox-spool'
```

MCP 工具：

- `submit_sandbox_run`：将制品中的一个明确目标排入 inbox；
- `get_sandbox_run`：读取 queued、running 或最终 Worker 证据；
- `list_sandbox_runs`：按审查任务列出动态作业。

MCP 主机不执行目标。Worker 完成动态审查后，`get_audit` 和 `generate_report` 会合并动态发现并重新计算结论。

## 运行证据的结论

- 持久化变化：High；
- 非回环网络连接：Medium；
- PowerShell、cmd、wscript、mshta、certutil、bitsadmin、rundll32、regsvr32、curl 等子进程：Medium，低置信度候选；
- 一次性 HOME/Temp 写入：Low；
- 已完成沙箱且未发现 Medium 以上问题时，结论为 `conditional_pass_bounded_scope`，只表示有限测试范围通过，不代表完整系统安全。

本项目采用仓库根目录 MIT License。运行时依赖为 `psutil==7.2.2`。
