# 终端外联感知 Agent Demo

在一台 Windows 电脑上演示进程级 TCP 感知。C++17 Agent 读取连接表，Go 网关处理批次和规则，PostgreSQL 16 保存事件与制品。Vue 3 控制台提供事件筛选、证据包下载和季度 XLSX 导出。

[事件数据契约](docs/event-contract.md) · [需求差距](docs/requirements-gap.md) · [分阶段开发路线图](docs/development-roadmap.md)

## 1. 构建并启动

**双击项目根目录的 `Start-Demo.cmd`**。它会检查构建产物，启动 Docker Desktop、PostgreSQL、网关和 Windows Agent，加载本季度的 4 条规则样例。如果本季度还没有现场记录，会自动采集一条真实回环连接，然后打开浏览器。重复双击会复用运行中的 Demo。

启动期间可在窗口查看进度。演示结束后，在启动窗口按 **Enter** 停止该窗口启动的网关和 Agent。直接关闭窗口时，该窗口启动的 Agent 也会自动退出。PostgreSQL 继续运行，数据保留。网关和 Agent 日志位于 `.demo/launcher-*.err` 与 `.demo/launcher-*.log`。

首次构建需要 Windows 10/11 x64、Visual Studio 2022 C++ Build Tools（MSVC x64 和 Windows SDK）、CMake 3.24+、Go 1.27.4 或更新版本、Node.js 22.12+ 和带 Compose 的 Docker Desktop。构建脚本也识别工作区的 `.dev-tools/go/bin/go.exe` 及 Visual Studio 自带的 CMake。

也可以在项目目录打开 PowerShell，分别构建并启动网关。

```powershell
.\deploy\build.ps1
.\deploy\start.ps1
```

浏览器打开 [本机控制台](http://127.0.0.1:8080)。网关与 PostgreSQL 端口分别为 `127.0.0.1:8080` 和 `127.0.0.1:55432`。可设置 `DEMO_DATABASE_URL` 连接 PostgreSQL 16 中用于 Demo 的专用数据库。默认数据库保存在 Compose 数据卷中，重启可继续查看原有事件。

升级现有 Demo 时，先备份数据库并停止旧网关，重新构建后用 `Start-Demo.cmd` 启动。网关启动时按版本运行数据库迁移。历史事件 ID 和证据包可继续使用，旧事件缺失的批次和采集环境标为历史未知。

## 2. 采集一条真实连接

一键启动已包含 Agent，可直接双击项目根目录的 `Run-Live.cmd` 复演。手动启动网关时，先另开一个 PowerShell 窗口启动 Agent。

```powershell
.\deploy\run-agent.ps1
```

双击 `Run-Live.cmd` 或在 PowerShell 执行下面的命令发起受控回环连接。入口为这次运行开启独立的 PowerShell 会话。连接保持 12 秒，窗口会打印发起进程 PID。

```powershell
.\Run-Live.cmd
```

在控制台切换到 **现场 TCP**。预期新增一条目的地址为 `127.0.0.1:18081` 的记录，PID 与脚本打印值相同。单凭非常规端口和首次出现的依据，连接合计最高 15 分。用 IPv6 演示时，两条命令都加上 `-TargetIP ::1`。如果使用局域网内已授权的监听服务，两条命令配置相同的 `-TargetIP` 和 `-TargetPort`，发起连接的脚本再加 `-ExternalListener`。

停止网关后再执行连接脚本，可以在 `.demo/agent-queue` 中看到待发批次。重启网关后，Agent 补报原事件，批次在收到确认后移出队列。同一目的端点在历史窗口内再次出现时，R-06 不计分。快照间隔为 2 秒，采样间隙内结束的短连接可能漏采。

**主机标识。** 现场 Agent 默认取主板序列号与 Windows 系统卷序列号的 SHA-256。硬件信息不可用时使用 Windows 安装标识计算摘要。网关只接收摘要。可用 `agent\build\Release\outbound-agent.exe --print-host-id` 查看当前 ID。批量克隆的系统应配置每台唯一的 `DEMO_HOST_ID`，手动运行也可用 `--host-id`。从旧版升级后，原 `demo-win-01` 的事件和判定保留，新主机 ID 独立建立首次发现基线。确需延续旧单机基线可给这台电脑显式设置旧 ID。

**队列恢复。** 两种模式各自最多保留 200 MiB 待发批次。网关不可达、限流或确认条数不符时保留原文件，按 1、2、4 秒逐次退避，最长间隔 6 小时。坏 JSON、异常文件长度和网关明确拒绝的批次移至该队列的 `rejected` 子目录。文件名记录拒绝原因，原内容保留供排查。隔离文件由操作人管理，容量独立于待发队列。两种模式都保留已落盘的批次，队满时记录 `queue_full`。

`connections.state` 同时保存活动套接字和提交中的原始批次。用同一队列、主机和目标重启，已确认进程启动时间的持续连接只计一次。读不到进程启动时间时，重启后会重新观测。Agent 停机期间，同一进程若断开又复用完全相同的两端地址和端口，快照无法区分两段连接。

### 单台 Windows 全机 TCP

结束原启动窗口后，双击 `Start-Full-TCP.cmd` 打开「终端观测」的 TCP 连接页签。Agent 每 2 秒读取 IPv4 和 IPv6 连接表，记录处于已建立状态的进程套接字。控制台显示本端、对端、PID、进程路径和观测时间。对端范围按回环、私有或链路本地、其他地址筛选。可双击 `Run-Live.cmd` 产生回环测试连接，两端的进程套接字各有一条观测。

双击启动后，确认 Windows UAC 即可启用 ETW，捕捉短连接并查看建立方向和断开时间。ETW Connect 表示出站，Accept 表示入站。仅有快照或断开依据的现存套接字显示方向未知。取消 UAC 后，启动器会继续运行普通权限下可用的采集通道。

全机模式下，ETW 确认的出站 TCP 会进入规则判定，前提是本端和对端为不同的单播地址，且排除回环和链路本地地址。局域网私有地址也在判定范围内。全机与固定目标模式分别记录 R-06 的首次目的地址和端口。判定完成后，在「连接事件」选择「全机出站」，可用原事件 ID 查询规则、生成证据包。导出时选「全机出站」可单独汇总这部分记录。仅有入站、回环或方向未知依据的记录显示「已观测」。

#### 查看一条全机现场判定

1. 更新构建产物后停止原启动窗口，再双击 `Start-Full-TCP.cmd` 并确认 UAC。等网关和 Agent 启动后再建立连接。
2. 在这台电脑上连接一台你有权限访问、已启用远程桌面的局域网电脑。也可运行 `Test-NetConnection -ComputerName <对端IP> -Port 3389`，确认 `TcpTestSucceeded` 为 `True`。非运维主机的 3389 端口线索可触发 R-04，单凭端口或工具名最高 20 分。
3. 在「连接事件」选择「现场 TCP」「全机出站」，按对端 IP、端口和时间打开详情。生成证据包后可下载 ZIP。导出风险 CSV 或季度 XLSX 时选择「全机出站」，确保 UTC 日期覆盖这次连接。

也可连接自己管理的其他机器上已监听的 `18081`，例如运行 `Run-Live.cmd -TargetIP <对端IP> -TargetPort 18081 -ExternalListener`。全机模式把非常规端口及历史窗口内首次观测合并计分，两项同时命中时合计 15 分。双击 `Run-Live.cmd` 使用的是本机回环地址，可在全机「终端观测」中查到。

两种启动模式共用启动锁。结束当前窗口后再切换，已有数据保存在库里。全机待发批次保存到 `.demo/agent-queue-full`，容量为 200 MiB。达到容量时，`.demo/launcher-agent.log` 的 `queue_full` 记录该轮未能写入的观测数，已落盘批次等待补报。采样日志还记录两个地址族的读取状态及每轮耗时。

### 黑白名单与风险样本库

默认规则分值与名单在 `rules/field.yaml`。保存后重启网关，新判定会保存规则版本、配置摘要、原规则分、名单命中依据与最终分。两个名单均从空配置开始，用已核对的业务信息填充。下面的地址和主机是示例。

```yaml
allowlist:
  - id: approved-maintenance
    reason: 已核对的维护连接
    host_id: office-win-01
    process_path: 'C:\Windows\System32\mstsc.exe'
    destination: '192.0.2.20:3389'
denylist:
  - id: confirmed-endpoint
    reason: 已核对的风险对端
    destination: '192.0.2.90:4444'
risk_library_path: ''
```

黑名单命中后为 100 分，优先于白名单。白名单须同时匹配主机、完整进程路径及目的 IP 和端口，命中后为普通且保留原规则命中。两个名单均可增加 `domain`，要求已有唯一、精确匹配的 DNS 候选。黑名单可增加 `host_id` 和 `process_path` 限定范围。同一名单内多条符合时使用配置顺序第一条。IPv6 目的地址使用 `[IPv6]:端口` 格式。已有 `business_groups` 仍按 R-01 减 20 分。

名单可填写 `expires_at: "2027-03-01T00:00:00Z"`，网关从该 UTC 时刻起停止应用这条名单。风险样本包 v2 使用 [JSON Schema](server/risk-library.schema.json)，以复核时间为起点保留 90 天的自动匹配有效期。复核将风险改为可信或证据不足时，新包带上撤销记录。切换网关的 `risk_library_path` 至新包并重启后，后续判定采用新版本。

### 默认评分与历史回测

常规启动加载 `rules/field.yaml` 的 `field-evidence-2`。它合并非常规端口与首次观测分值，在远控和代理规则中区分端口、名称与进程实例证据，仅对能关联到同一进程实例和唯一目标的 DNS 候选计异常分。R-06 按连接发生前 168 小时查询同来源、同主机、同模式的已判定记录。历史窗口内缺少可用记录时，首次观测记为未知。业务豁免由精确白名单给出。

默认规则使用 [MISP 公共 DNS 与共享 CDN 快照](rules/warninglists/README.md) 给目的地址添加分类标签。远控通信参考取自 LOLRMM 的 [AnyDesk](https://lolrmm.io/api/tools/anydesk.json) 与 [TeamViewer](https://lolrmm.io/api/tools/teamviewer.json) 条目，选取可执行文件名和相关服务域名。条目作者分别是 Ali Alwashali、Nasreddine Bencherchali，以及 Nasreddine Bencherchali、Michael Haag。 [LOLRMM 许可](https://github.com/magicsword-io/LOLRMM/blob/main/LICENSE)

进程名匹配且同一实例的唯一 DNS 候选命中服务域名时，详情和线索包会记录工具名称、域名、DNS 记录 ID 与来源更新日期。社区标签只作为证据参考，新规则和回测仍使用原有计分和名单优先级。

项目 PostgreSQL 运行时，回测以只读事务从已判定的全机出站记录抽样。先选已复核记录，再尽量覆盖不同的主机、进程和对端。CSV 提供逐条分数和状态对照，JSON 保存命中细目及人工标签。样本文件含本机连接信息，建议留在忽略目录 `.demo` 下。

```powershell
& .\.demo\gateway.exe backtest -per-status 20 -snapshot .demo\backtest-input.json -output .demo\backtest-report.json -csv .demo\backtest.csv
& .\.demo\gateway.exe backtest -input .demo\backtest-input.json -output .demo\backtest-repeat.json
```

可用 `-baseline` 指定与现场归档对应的规则 YAML。默认回测基线仍为 `rules/demo.yaml`（`demo-5`），`demo-4` 可从提交 `486a37e` 取出。已切换的新记录可用 `-baseline rules/field.yaml` 复验。回测使用已归档的目的地址历史及 DNS 候选，早期记录没有窗口快照时，R-06 作为未知处理并标记缺项，人工未研判的记录标记为 `unreviewed`。

在「连接事件」的现场 TCP 详情中点「记录研判」，填写结论和依据。页面的「导出风险样本库」打包所有最新结论为「确认有风险」的现场记录，记录原事件、规则判定、研判依据和匹配范围。将下载的 JSON 路径写入 `risk_library_path` 后重启网关。相对路径以规则文件所在目录为准。同主机、进程、目的端点及可用的唯一域名匹配时，参考命中把分数至少提高到 40 分，原有规则仍可升为预警。进程路径缺失的确认样本可留作证据。已导出的样本包保留生成时的结论，改判后可重新导出。

### DNS、UDP 与资产观测

双击 `Start-Full-TCP.cmd` 会自动开启上下文采集。在「终端观测」切换 **TCP 连接、DNS 查询、UDP 本地端点或资产快照**。每个页签的「字段说明」解释常用字段，单条「详情」显示该记录的字段和值。DNS 可以按查询结果筛选，UDP 可以按绑定范围筛选，资产可以按类别筛选。展开「更多筛选」可按主机或 PID 查找。TCP 详情会显示规则判定，或说明这条「已观测」记录为什么没有进入「连接事件」。

DNS 使用 Windows DNS Client ETW 完成事件。UDP 每 15 秒读取本地绑定 IP、端口、PID 和可用的 IPv6 范围 ID。安装或解压 osquery 5.24.x 后，将 `DEMO_OSQUERY_PATH` 指向 `osqueryi.exe`。启动器每 15 分钟采集进程、当前登录、USB 驱动关联设备和已安装软件。需要跳过 UAC 时，可从 PowerShell 运行 `./Start-Full-TCP.cmd -NoEtw`。

使用 `./Start-Demo.cmd -CollectContext -EnableEtw` 可在固定目标模式采集 DNS，为新入库的 TCP 事件提供 R-03、R-05 所需证据。同主机、PID 和答案 IP 在连接前 5 分钟内匹配时，记录候选域名。多个候选保留在详情中，R-03 只使用唯一候选。DNS、UDP 和资产均通过 Schema 3 上报，接口和字段见 [数据契约](docs/event-contract.md)。

## 3. 回放规则样例

```powershell
.\deploy\run-replay.ps1
.\deploy\run-replay.ps1
```

空库首次返回 `{"inserted":4,"duplicates":0}`，再次返回 `{"inserted":0,"duplicates":4}`。使用 `field-evidence-2` 首次导入时，4 条样例均为普通。已有同季度样例时保留原判定。回放默认使用当前 UTC 季度，可用 `-Quarter YYYY-Qn` 指定。控制台以浏览器本地时区显示事件时间及筛选日期，报表季度按 UTC 计算。场景由固定数据生成，执行回放时只向本机网关上报记录。

新判定保存启用的规则编号、依据和配置摘要，历史判定继续用于报告重算。

| 规则 | Demo 判定依据 |
| --- | --- |
| R-01 | 未登记的非常规端口计 15 分，命中 `business_groups` 时最低减到 0 分。与 R-06 同时命中时只取较高分。 |
| R-02 | 匹配代理程序名或指定的完整路径。仅有名称线索最高 20 分，指定路径与进程启动时间共同支持时计 35 分。 |
| R-03 | 唯一 DNS 候选命中云盘域名，业务域名可豁免。域名库随规则版本更新。 |
| R-04 | 端口或进程名线索最高 20 分，指定路径和进程启动时间共同支持时计 35 分。运维组豁免本规则。 |
| R-05 | 同一进程实例的唯一 DNS 候选命中超长或高熵子域特征时计 35 分。详情给出 DNS 未加分的依据。 |
| R-06 | 在连接发生前的历史窗口内，有同主机、同来源、同模式记录，且其中未见同一目的 IP 和端口时计 10 分。 |

## 4. 下载证据包与季度报告

打开一条事件的 **详情 → 生成证据包 → 下载证据包**。ZIP 含连接快照、进程元数据、规则判定和清单。复制页面显示的 SHA-256，用脚本与下载文件比对。

```powershell
.\deploy\verify-evidence.ps1 -Zip 'C:\path\to\evidence.zip' -ExpectedSha256 '<从详情复制 SHA-256>'
```

点击 **导出季度报告**，选择 UTC 季度、来源和采集环境。XLSX 的「统计摘要」按来源显示事件数，规则命中次数单独统计。「事件明细」列出待研判和预警，「口径附录」记录统计范围、规则版本和各级阈值。选择首次按 `field-evidence-2` 入库的回放样例时，摘要为共 4 条普通，明细为空。

### 生成事件线索包

在「连接事件」或「终端观测 → TCP 连接」点 **按线索核查**，输入对端 IP、本地起止时间和可选端口，查询现场的全机 TCP 记录。可跨页勾选最多 50 条，确认后填写可选的线索说明并下载 ZIP。也可在连接列表或详情手工选入记录，再从「线索包」生成。

`summary.txt` 和 `lead.json`（版本 3）按主机和对端汇总所选记录，列出每组首末观测时间及原始事件 ID。记录保留进程实例、DNS 候选、原规则判定和人工复核。查询时间窗、入包观测范围和采集状态分别列出。`manifest.json` 记录文件 SHA-256。

新版 Agent 定期上报 TCP 快照、TCP ETW 和 DNS ETW 状态。线索包按所选现场主机、采集模式和核查时间窗列出状态区间，对已知停止、检测到丢失和缺报分别说明。固定目标的状态只用于对应 IP 和端口。缺报时段及未上报过状态的旧记录保留为未知。上报区间用于说明采集状态，已知丢失只定位到上报区间，实际流量的完整性还需结合原始证据核对。

「最近生成的线索包」可以下载旧包，或按原事件生成新版。新版保留上一版的包 ID，列出 DNS 候选增减、人工复核修订号及采集状态证据变化。ZIP 供本机 Demo 使用。

## 5. 交付风险 CSV

点击 **导出风险 CSV**，选择 UTC 起止日期、来源和环境。起止日期均包含。CSV 版本 1 使用 `date_utc,environment,source,status,event_count` 五列，按 UTC 观测日期、环境、来源和风险等级统计唯一事件数。

在控制台核对计数时，将「日期口径」设为 UTC，再应用同一日期范围、来源和环境。最近一次导出可点 **查看交付记录**，查看网关运行账户、导出时间、字段清单和文件 SHA-256。**按原事件重算** 使用原先选中的事件和判定，生成一条关联的交付记录。后来补报的事件会计入新查询和新导出。

点击证据包或交付记录中的 **访问记录** 可查看最近 50 次申请或下载请求，展开可见网关运行账户和字段清单。数据库迁移 004 从升级后开始记录；较早制品的历史访问无法补录。下载记录表示网关收到了请求。

## 事件粒度和字段字典

一条 TCP 事件代表某台 Windows 终端上的一个进程套接字的一次连接。固定目标和回放使用 Schema 1，全机 TCP 使用带生命周期的 Schema 2。DNS、UDP 本地端点和资产各自按 Schema 3 的观测粒度上报。网关保留首次成功入库的批次。 [数据契约](docs/event-contract.md)

| 字段 | 含义 |
| --- | --- |
| `event_id` | 稳定的事件 ULID，同一事件重传沿用此 ID |
| `host_id`、`pid`、`process_path` | 终端标识、进程 ID、进程路径。路径不可读时为 `null` |
| `src_ip`、`src_port`、`dst_ip`、`dst_port`、`protocol` | TCP 连接五元组 |
| `ts_utc` | UTC 观测时刻，也是报表季度和 CSV 日期的归属依据 |
| `source` | `live` 表示现场 TCP，`replay` 表示固定样例 |
| `capture_mode`、`peer_scope`、`direction` | 全机为 `full`，返回对端范围。ETW Connect 和 Accept 分别给出 `outbound` 和 `inbound`，缺少建立依据时返回 `unknown`。历史与固定目标省略模式时按固定目标查询 |
| `tcp.snapshot`、`tcp.open_kind`、`tcp.opened_at`、`tcp.closed_at` | 全机事件记录快照依据及 ETW 建立、断开信息。生命周期补传沿用原事件 ID |
| `src_scope_id`、`dst_scope_id` | 全机 IPv6 记录可带的本端及对端接口范围 ID |
| `environment` | 网关写入 `demo` 表示演示环境，旧记录为 `unknown` |
| `batch` | 首次入库的批次 ID、`schema_ver`、`agent_ver` 和 UTC 接收时间。旧记录缺失时为 `null` |
| `assessment_batch_id` | 全机连接触发判定的批次 ID，可能来自 ETW 补传 |
| `rule_version`、`thresholds`、`status` | 判定时的规则版本、待研判与预警分值下限、最终事件状态 |

## 接口

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | `/healthz` | 检查网关和数据库 |
| POST | `/v1/events` | 接收 Schema 1、2、3 的批次，最多 200 条且解压后最多 1 MiB，支持 JSON 和 gzip |
| GET | `/v1/events` | 按 `from`、`to`、`host_id`、`source`、`environment`、`status`、`pid`、`event_id`、`destination_ip` 和 `destination_port` 筛选，每页 50 条。全机观测传 `capture_mode=full`，可加 `peer_scope`。已判定的连接用 `view=risk` 查询，可再按 `capture_mode` 筛选 |
| GET | `/v1/events/summary` | 汇总同一查询范围的状态计数。全机观测包含 `observed` 以及存在的其他状态 |
| GET | `/v1/events/{id}` | 读取连接观测和已保存的规则判定 |
| GET | `/v1/context` | 按 `kind`、RFC3339 的 `from`、`to` 及可选的 `host_id`、`pid`、`q`、`asset_category` 查询观测记录，以游标翻页 |
| POST | `/v1/events/{id}/evidence` | 生成或返回已有的证据包，响应含摘要和下载地址 |
| POST | `/v1/reports` | 接收 `quarter` 及可选的 `source`、`environment`、`capture_mode`，返回就绪的 XLSX 和交付记录 ID |
| POST | `/v1/products/outbound-risk-daily/exports` | 接收 `from_date`、`to_date`（`YYYY-MM-DD`）及可选的 `source`、`environment`、`capture_mode`，返回就绪的 CSV 和交付记录 ID |
| GET | `/v1/exports/{id}` | 查看交付记录和下载地址 |
| GET | `/v1/artifacts/{id}/access` | 查看证据包、XLSX 或 CSV 最近 50 次访问 |
| POST | `/v1/exports/{id}/reproduce` | 按原导出的事件集合与判定生成新的交付记录 |

上报使用 `batch_id`、`schema_ver`、`agent_ver`、`events`。事件字段为 `event_id`、`host_id`、`ts_utc`、`pid`、`process_path`、`src_ip`、`src_port`、`dst_ip`、`dst_port`、`protocol` 和 `source`。时间筛选接收 RFC3339，起点包含，终点排除。来源值为 `live` 和 `replay`，省略时查询全部来源。状态值为 `normal`、`review` 和 `alert`。

在两个前台窗口按 Ctrl+C 停止网关和 Agent。数据库可用 `docker compose -f deploy/compose.yaml stop` 停止，已有事件会随卷保留。

控制台默认从当前 UTC 季度起点所在的本地日期查至今天。列表和摘要均传 `pagination=cursor`、`from`、`to`，时间窗最长 180 天。列表每页默认 50 条，API 可用 `limit=1..1000` 调整，下一页传响应中的 `next_cursor` 作为 `cursor` 并沿用筛选条件。新事件插入前面时，继续翻页仍从上次的时间和事件 ID 之后读取。旧客户端使用原 `page` 参数可继续查询。

## 回归验证

构建后可用下方命令做单机验收。第一条从独立空库启动两个入口，检查样例计数、制品摘要和报告重算。第二条需要确认 Windows UAC，启用 ETW，使用独立库和队列检查 TCP 生命周期、断网补报、DNS、UDP、资产及 30 分钟运行指标。第二条依赖已启动的项目 PostgreSQL 和 osquery 5.24.x。 [阶段 0 验收记录](docs/acceptance/demo-closeout.md)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\deploy\test-demo.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\deploy\test-tcp-lifecycle.ps1 -IncludeContext -Minutes 30
```

构建完成、项目 PostgreSQL 已启动后，在项目根目录的 PowerShell 运行以下命令。测试会使用临时队列、回环 TCP 连接和独立的 PostgreSQL schema，覆盖永久拒绝、临时失败、确认条数错误、Agent 重启、并发翻页、旧证据下载及季度报告重算。

```powershell
$env:DEMO_TEST_AGENT_EXE = (Resolve-Path 'agent/build/Release/outbound-agent.exe').Path
$env:DEMO_TEST_DATABASE_URL = 'postgres://demo:demo-local-only@127.0.0.1:55432/outbound_demo?sslmode=disable'
$env:GOCACHE = Join-Path $PWD '.dev-tools/go-build'
$env:GOMODCACHE = Join-Path $PWD '.dev-tools/go-mod'
$goExe = if (Test-Path '.dev-tools/go/bin/go.exe') { (Resolve-Path '.dev-tools/go/bin/go.exe').Path } else { 'go.exe' }
& $goExe -C server test -mod=readonly -count=1 -v ./...
```
