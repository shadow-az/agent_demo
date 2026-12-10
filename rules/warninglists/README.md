# MISP 对端参考名单快照

四份文件保留 MISP Warninglists 的上游原始字节，采用 CC0 1.0。候选规则将公共 DNS 与共享 CDN 命中作为对端参考标签。网关记录命中文件的版本和 SHA-256，回测 JSON 同时记录所加载的快照摘要。

| 文件 | 上游版本 | SHA-256 |
| --- | --- | --- |
| [public-dns-v4.json](https://github.com/MISP/misp-warninglists/blob/8bd204821679b1bcdf8516cc88e1cbac5da461e0/lists/public-dns-v4/list.json) | 20260829 | `6608341052aad821a41e8b1d3d0f1e4e991dc1abb2aab633c4e11c9ed5978ecc` |
| [public-dns-v6.json](https://github.com/MISP/misp-warninglists/blob/8bd204821679b1bcdf8516cc88e1cbac5da461e0/lists/public-dns-v6/list.json) | 20260829 | `5f4c759eaf35bbc5d395d44c106df83d9132d8812bd2b64563d12b4184f9a9c4` |

[上游许可](https://github.com/MISP/misp-warninglists/tree/8bd204821679b1bcdf8516cc88e1cbac5da461e0#license)

Cloudflare 和 Fastly 使用 MISP Warninglists 提交 `154896d7bf00be5c336e2aed5c60862e60c40a17`。名单分类是 `known`，表示已知的共享基础设施。

| 文件 | 上游版本 | SHA-256 |
| --- | --- | --- |
| [cloudflare-cidr.json](https://raw.githubusercontent.com/MISP/misp-warninglists/154896d7bf00be5c336e2aed5c60862e60c40a17/lists/cloudflare/list.json) | 20261014 | `5871c8b2bd48356dff7a6a601a1a10c9e170d649e4c8ed06a1edef32549cdcfa` |
| [fastly-cidr.json](https://raw.githubusercontent.com/MISP/misp-warninglists/154896d7bf00be5c336e2aed5c60862e60c40a17/lists/fastly/list.json) | 20261014 | `ed627918d38dee6e4ba6818f3d8adcf34452b40aebacab6426759b318c255dda` |
