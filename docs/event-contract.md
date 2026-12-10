# 终端观测数据契约

## TCP 连接

一条记录代表一台主机上一个进程套接字的一次连接。回环两端各自占用一个套接字，即使位于同一进程也有两条记录。批次按 `batch_id` 重传，统计按 `event_id` 去重。命中多条规则时，各规则分别计次。

| 现场用例 | 期望入库 | 方向依据 |
| --- | --- | --- |
| 30 毫秒回环连接 | 客户端、服务端各 1 条 | Connect 对应出站，Accept 对应入站 |
| 跨多个采样周期的回环连接 | 仍为 2 条；快照和 ETW 补充同一 ID | 详情同时列出两种通道 |
| 采集前已经建立的套接字 | 每端首次看见时各 1 条 | 仅快照或断开事件时方向未知 |
| PID 重用，进程启动时间发生变化 | 新进程获得新事件 ID | 单独记录其建立事件 |
| Agent 重启时持续连接仍在 | 恢复能确认身份的活动套接字及其原 ID | 保留上次已采到的依据 |
| 网关停机后恢复 | 按队列内原始批次和事件 ID 补报 | 回放顺序不改变最终字段 |

Schema 1 沿用既有字段和幂等口径。Schema 2 用于现场全机 TCP，在同一事件上附加 `tcp` 对象：

| 字段 | 含义 |
| --- | --- |
| `ts_utc` | 首条上报的观测时刻，事件排序及归属时间在后续补充中固定 |
| `tcp.snapshot` | 值为 true 表示连接表也观测到该套接字 |
| `tcp.open_kind`、`tcp.opened_at` | 建立事件类型和 UTC 时间。connect / accept 分别来自 ETW Connect / Accept |
| `tcp.closed_at` | ETW Disconnect 的 UTC 时间。快照中套接字消失时不推算断开时刻 |
| `direction` | 网关读出时根据建立事件返回 outbound、inbound 或 unknown |

补充观测使用原始主机、PID、进程路径、端点、观测时间和事件 ID。网关在批次事务中合并相容的生命周期字段，发生冲突时拒绝整批。旧批次再次到达不会清空已知字段。首次入库批次继续作为事件来源。

全机记录在收到 ETW Connect 后判定一次。本端和对端须为不同的单播地址，两端均排除回环、链路本地和未指定地址。局域网私有地址可参与判定。先到的快照保留「已观测」状态，收到合并后的方向依据再沿用原 ID 和首次入库批次保存判定、命中依据和触发判定批次 ID。旧观测在收到相容的生命周期补充时可进入判定流程，安装新版时历史记录不作批量补判。全机 R-06 按主机、目的 IP 和端口查找此前已判定的全机记录。

`GET /v1/events?capture_mode=full` 查询全机观测。列表和摘要加 `view=risk` 时查询已判定连接，可用 `capture_mode` 按模式筛选，列表也可用 `event_id` 精确查找。风险 CSV 和季度 XLSX 自 v2 起沿用这一判定范围，导出请求可指定 `capture_mode`。季度 XLSX 的统计包含所有匹配判定，明细列出预警和待研判事件。旧导出沿用归档的事件集合、判定与产品版本重算。证据 ZIP 冻结生成时的内容，判定后可为同一事件生成带判定的新证据包，已有观测包仍能用原制品 ID 下载。

全机「已观测」记录返回 `assessment_exclusion`。`missing_connect` 表示缺少出站建立事件，`inbound` 表示入站，`loopback` 表示回环，`same_address` 表示两端 IP 相同，`address_scope` 表示地址不在判定范围，`historical` 表示已有出站依据且仍保留历史观测状态。

## 判定名单与风险样本库

现场连接的最终分数按黑名单、白名单、风险样本库、普通规则的优先级确定。名单命中后保存 `policy_match`，包括条目或样本 ID、匹配范围、原因及原规则分。`rule_sha256` 记录实际读取的 YAML 文件摘要，样本库匹配另保存库 ID 和摘要。回放继续按样例规则计算。

`PUT /v1/events/{id}/review` 保存已判定现场 TCP 的人工结论。请求字段为 `verdict`（`risk`、`trusted` 或 `uncertain`）、`note`、`previous_revision`。首次保存使用 `0`，后续使用详情返回的 `review.revision`。每次更新创建一个修订，保留确认当时的事件和规则判定。

`POST /v1/risk-library/exports` 接收 `{}`，生成版本化 JSON 数据包并返回下载地址、样本数、可匹配样本数和 SHA-256。包内只收录最新结论为 `risk` 的现场记录，已有包的内容按原下载 ID 固定。可匹配条目使用已确认事件的主机、完整进程路径、目的 IP、端口，以及采集到的唯一 DNS 候选（如有）。加载后命中条目按至少 40 分提供待研判依据。

v2 包内的 `samples` 保存风险样本，`valid_until` 为人工复核后 90 天。曾判为风险且最新复核改判的事件通过 `revocations` 提供事件 ID 和改判修订，导出回复中的 `revoked_count` 给出条数。只有撤销记录时也能导出。网关加载一个完整版本，替换路径并重启后采用该版本的可命中条目。v1 包仍可加载。字段约定见 [JSON Schema](../server/risk-library.schema.json)。

## DNS、UDP 和资产的观测粒度

`POST /v1/events` 的 Schema 3 接收以下观测。每项有 `event_id`、`host_id`、`ts_utc` 和 `kind`，入库保留首次接收批次。重传去重，同 ID 内容冲突会拒绝整批。

| 种类 | 一条观测描述 | 业务字段 |
| --- | --- | --- |
| `dns` | Windows DNS Client ETW 报告的一次查询完成 | 可用的 PID、查询名、查询类型、状态和所有 IP 答案 |
| `udp_endpoint` | 采样时一个进程的 UDP 本地绑定端点 | PID、本地 IP、端口、IPv6 范围 ID |
| `asset` | 本次 osquery 快照的一项资产或会话观测 | 类别、进程 PID 和路径、登录账号与类型、USB 设备标识，或软件名和版本等对应字段 |
| `capture_status` | 主机在一段时间内报告的采集状态 | `capture_status` 内的区间起点、模式、各采集通道状态和检测到的丢失 |

对 DNS、UDP 和资产，使用 `GET /v1/context` 按 `kind`、可选的 `host_id`、必填的 RFC3339 `from` 和 `to` 查询。`from` 包含在范围内，`to` 为独占上界。范围最多 180 天，按观测时间倒序每页返回 100 条，下一页使用 `next_cursor` 并沿用相同的筛选条件。采集状态可随新版线索包查看。

`pid` 精确匹配进程编号，资产查询中匹配进程快照的 PID。`q` 在 DNS 中匹配域名的一部分，在 UDP 中匹配本地 IP 的一部分或完整端口，在资产中匹配名称、版本等属性值的一部分。文字匹配忽略大小写。`asset_category` 可指定 `process`、`login`、`device` 或 `software`。

`group` 可在 DNS 中筛选 `answered`（成功且采集到 IP）、`no_ip`（成功但未采集到 IP）或 `failed`（Windows 返回非零状态码）。UDP 可按 `any_address`（通配地址）、`loopback`（本机回环）或 `specific`（指定本机地址）筛选。分组条件在翻页前应用，不改变原始记录。

判定时，根据同主机、PID、目的 IP 和之前 5 分钟内已入库的 DNS 成功答案生成候选。固定目标使用事件时间，全机使用 ETW 建立时间。匹配依据随判定保留 DNS 事件 ID、域名和观测时间，判定完成后到达的 DNS 记录仍可独立查询。尚未判定、且方向非入站的全机详情可显示查询时已入库的 DNS 候选。三类观测各自在自己的粒度上计数。

TCP 及 DNS 观测可附带可选的 UTC `process_started_at`。两边启动时间相同才记录 `dns_matches[].process_verified`，已知启动时间冲突的候选排除。候选评分使用该标记和唯一目标域名判定 R-05。新判定保存 `assessment_inputs` 和用于复核的 `warninglist_matches`，证据包随原判定保存。`backtest` 读取现场归档或其快照，在独立输出中比较原判定和候选规则。

默认的 `field-evidence-2` 在 `assessment_inputs.destination_history` 保存 R-06 的窗口起止与状态。全机连接按 ETW 建立时间查询，固定目标按观测时间查询。范围为连接发生前 168 小时，终点不含，只查看同来源、同主机和同模式的已判定记录。状态为 `seen_in_window`、`new_in_window` 或 `history_unavailable`，表示已有同端点记录、有可用记录且其中未见本端点、或没有可用历史。窗口中的观测记录仅代表实际已记录的活动。`rule_notes` 提供 R-05 和 R-06 的可读依据。历史回测缺少可用的窗口快照时保留未知。

## 核查范围与采集状态

`capture_status.from_utc` 至顶层 `ts_utc` 表示半开 UTC 区间，单条报告最长一分钟。`capture_mode` 为 `full` 或 `targeted`。固定目标报告须带 `target_ip` 和 `target_port`。`tcp_snapshot`、`tcp_etw`、`dns_etw` 分别描述 TCP 快照、TCP 生命周期与 DNS 采集，取 `collecting`、`stopped` 或 `unknown`。TCP 快照还可为 `partial`，表示全机 IPv4 和 IPv6 中只有一类成功。报告没有进程归属。

`etw_lost` 是该区间报告的共享 ETW 丢失计数增量。`tcp_queue_dropped` 和 `dns_queue_dropped` 是各类采集记录因队列满被丢弃的增量。计数归属于原始报告区间。未检测到可计数丢失的区间仍可能有未观测的数据。

新版线索包的 `evidence_scope.capture_details` 将所选现场记录的主机和采集范围与原查询时间窗相交，保留通道状态、停采、丢失与缺报区间及原始报告。报告彼此冲突时保留冲突证据。包内状态用于复核当时已收到的采集证据，补报后可以按原事件生成新版。历史 ZIP 继续按归档下载。
