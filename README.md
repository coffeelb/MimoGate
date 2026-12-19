# MimoGate

**MimoGate** (`luci-app-mimogate`) is a minimal, lightweight LuCI app for [Mihomo](https://github.com/MetaCubeX/mihomo) on OpenWrt (`firewall4` / `nftables`).

It pairs **clean multi-node & subscription management** with **non-intrusive raw YAML routing** and **high-performance nftables transparent proxying**, offering a predictable, low-overhead router proxy experience built around Mihomo's native strengths.

> [!NOTE]
> The LuCI interface design and layout take inspiration from [HomeProxy](https://github.com/immortalwrt/homeproxy) (HP). Special thanks to the HomeProxy project.

---

## Highlights & Features

- **Multi-Node & Native Subscription Management**
  - Manage multiple manual **Proxy nodes** (`Hysteria2`, `VLESS` with Reality/WS/gRPC/HTTPUpgrade, `Trojan`, `Shadowsocks`, `TUIC`, `AnyTLS`, `SOCKS5`, `HTTP`, and **Raw Proxy YAML / JSON** for WireGuard, `dialer-proxy`, etc.) with per-node enable/disable switches and a client-side **batch share-link importer** (`vless://`, `hy2://`, `hysteria2://`, `trojan://`, `ss://`, `tuic://`, `anytls://`, `socks://`, `socks5://`).
  - Manage **Subscriptions** compiled into native Mihomo `proxy-providers:` with built-in lazy `health-check`, customizable update intervals, regex include/exclude filters, and optional **Pull via** (`DIRECT` or any enabled manual node).
  - **Manual-First Default Groups & Live Outbound Switcher**: When `config.yaml` omits `proxy-groups:`, MimoGate automatically synthesizes `main-out` (`select`) and `auto`:
    - **Manual nodes present** (with or without subscriptions): `auto` uses `fallback` strictly following the **Node management** order (`manual #1 → manual #2 → ...`) so your primary manual node is always used first without IP flapping; if subscriptions are also enabled and all manual nodes fail, it automatically fails over to a hidden `sub-auto` (`url-test`) group picking the fastest healthy subscription node (switching back once a manual node recovers). Only 1 enabled manual node with no subscriptions routes directly without `auto`.
    - **Subscriptions only** (no enabled manual nodes): `auto` uses `url-test` across all enabled subscriptions to select the lowest-latency healthy node.
    - **Persisted Selection**: Unless you explicitly configure `profile:` in `config.yaml`, MimoGate sets `profile.store-selected: true` so Mihomo persists your active outbound selection in `/etc/mimogate/cache.db` across restarts, reloads, and upgrades (falling back to the group default, `auto`, if a previously selected node is removed). During runtime, you can hot-switch active nodes anytime on **Proxy settings** over the root-only Unix control socket (`/var/run/mimogate/api.sock`) with zero service restart, staying bi-directionally synchronized with Zashboard. Power users who define custom `proxy-groups:` in `config.yaml` keep full control, validated via `mihomo -t`.

- **Minimal & Non-Intrusive Raw YAML**
  - Preserves your saved `/etc/mimogate/config.yaml` intact (or falls back to the built-in `/usr/share/mimogate/config.default.yaml` skeleton out of the box) and compiles runtime overrides into `/var/run/mimogate/mimogate.yaml` using OpenWrt `ucode`.
  - Rejects UI/runtime-managed top-level sections (`proxies`, `proxy-providers`, `tproxy-port`, `tun`, `log-level`, `external-controller*`, `external-ui*`, `secret`, `routing-mark`) in `config.yaml` with clear errors so there is a single unambiguous source of truth.

- **Dedicated nftables Transparent Proxy & One-Click TProxy / TUN Switching**
  - Switch directly between **TProxy** (default, TCP + UDP on port `7893`) and **TUN** (`mimogate0`, with Linux GSO) in **Proxy settings**, managing its own `table inet mimogate` firewall rules and policy routing without relying on Mihomo's `auto-route` / `auto-redirect`.
  - **TProxy TCP Socket Fast-Path & Lean nftables Hot-Path**: Established TProxy TCP flows match `socket transparent 1 socket wildcard 0` (`kmod-nft-socket`) early in `prerouting` to bypass ACL, port, private-range, and China IP lookups without consuming conntrack mark bits.
  - **Kernel-Level Mainland China IP Bypass**: Ships with a bundled mainland China IPv4/IPv6 CIDR dataset (`cn.nft`) that bypasses Mihomo directly in nftables to significantly reduce core load. Supports one-click online updates in LuCI, validated with `nft -c` before caching.
  - **Selective Port & Range Interception**: Only intercepts common ports by default (`53, 80, 443, 853, 3478, 3479, 5222, 5349, 8443, 19302, 19305`) while bypassing all other ports, keeping bulk traffic away from the proxy core. Supports single ports and port ranges (e.g. `1-65535`) in LuCI Proxy settings. When `dns.enhanced-mode: fake-ip` is configured in `config.yaml`, MimoGate automatically detects the fake-ip IPv4/IPv6 ranges and routes them to the proxy regardless of port.
  - **Smart Local & Forwarded Traffic Bypass**: Automatically bypasses private/reserved addresses, DHCP, and inbound port forwards (DNAT). Intercepts router-originated traffic using the same port list (and fake-ip range matching) while exempting DHCPv4/DHCPv6 and NTP (UDP 123), and allowing bypass via packet mark `0x20000000` (e.g., for router-based VPN clients like WireGuard).

- **LAN Access Control (ACL) & Global Proxy Clients**
  - Supports selecting specific LAN/VLAN **Listen interfaces** (pre-selects the `lan` device by default, with at least one interface required; you can switch to or add other LAN/VLAN interfaces), and in `fake-ip` mode automatically bypasses router DNS for unselected downstream VLANs so they receive real IPs.
  - Supports three ACL modes: **All LAN devices**, **Bypass listed devices**, and **Proxy listed devices only** by **MAC, IPv4, IPv6, or CIDR**, with a built-in online device picker that filters out router local addresses.
  - **Global Proxy Clients**: Force all public TCP/UDP traffic (skipping port filters and mainland bypass rules) through the proxy for listed devices (prefer IPv4/IPv6/CIDR so Mihomo `rules:` also bypass mainland routing).
  - For bypassed LAN devices, automatically DNATs their router-bound IPv4 DNS queries (port 53) to a direct DNS server (`223.5.5.5` by default; customizable via UCI `mimogate.config.direct_dns`) and rejects router-bound IPv6 DNS queries so dual-stack clients immediately fall back to direct IPv4 DNS without hitting Mihomo DNS (note: local `.lan` hostnames are not resolved by `dnsmasq` for bypassed devices).

- **Synchronous Lifecycle, Auto fw4 Check & procd Supervision**
  - Synchronously validates YAML, verifies `firewall4` include rules (auto-reloading `firewall` if missing), prepares TUN/TProxy policy routing, loads `table inet mimogate`, and updates `dnsmasq` forwarding (skipping redundant `dnsmasq` restarts when unchanged, with automatic rollback on failure) before raising kernel socket buffers (`rmem_max` / `wmem_max` ≥ 7.5 MB) and launching `mihomo` directly under `procd` (with 128 KiB rolling log trimming).

- **Integrated Zashboard Web UI & Live Log Level Control**
  - One-click toggle in Proxy settings for the Mihomo External Controller API and [Zashboard](https://github.com/Zephyruso/zashboard) dashboard (disabled by default; automatically downloads the latest release assets on first use), with customizable port, secret (with reveal/hide toggle), and a quick-launch button.
  - **Status & logs** provides Baidu/Google connectivity checks, stacked **MimoGate log** and **Mihomo log** panels, and live `log-level` (`error` / `warning` / `info` / `debug`) switching (automatically restarting MimoGate when running).

- **Clean & Intuitive LuCI Experience (Inspired by HomeProxy)**
  - Organized into four pages: **Proxy settings** (live status bar + instant outbound switcher + Basic settings / Access control tabs), **Node management** (Proxy nodes + batch share-link import + Subscriptions), **Configuration editor** (raw YAML editor + validation + default skeleton), and **Status & logs** (connectivity check + live log level + stacked log panels).
  - Supports English and Simplified Chinese (`zh_Hans`) as well as OpenWrt dark mode. All RPC methods enforce an OpenWrt `root` administrator session.

---

## Repository Structure

```text
.
├── luci-app-mimogate/   # MimoGate LuCI app (depends on luci-base, luci-app-firewall, mihomo, ip-full, kmod-tun, kmod-nft-tproxy, kmod-nft-socket, firewall4, ca-bundle, ucode-mod-socket)
└── mihomo-meta/         # OpenWrt package for Mihomo core (MetaCubeX/mihomo, built with with_gvisor)
```

---

## Build & Installation

Designed for OpenWrt / ImmortalWrt firmware using `firewall4` (`nftables`), recommended OpenWrt 23.05+ / 24.10+ / 25.12+.

Clone this repository into your OpenWrt source tree under `package/` (or include it as a custom feed):

```bash
git clone https://github.com/coffeelb/mimogate.git package/mimogate
make menuconfig
```

Select the packages in `menuconfig`:
- `LuCI` -> `3. Applications` -> `luci-app-mimogate`
- `Network` -> `mihomo-meta` (optional if you already use another `mihomo` package)

Compile the packages:

```bash
make package/mimogate/mihomo-meta/compile V=s
make package/mimogate/luci-app-mimogate/compile V=s
```

---

## Quick Start

1. Log in to OpenWrt LuCI and navigate to **Services -> MimoGate -> Node management**.
2. Add one or more **Proxy nodes** (manually or via **Import share links**) and/or add a **Subscription**, then click **Save & Apply**.
3. Go to **Proxy settings**, choose **Inbound mode** (`TProxy` on port `7893` or `TUN` on `mimogate0`), enable **Proxy switch**, and click **Save & Apply** to start the service — the built-in DNS/routing skeleton works out of the box without editing YAML.
4. Switch active nodes right from **Current outbound** on **Proxy settings** without restarting Mihomo (changes sync automatically with Zashboard if enabled).
5. *(Optional)* Customize DNS, `rule-providers`, `rules`, or custom `proxy-groups` on **Configuration editor**, and monitor status, connectivity, and logs on **Status & logs**.

> [!IMPORTANT]
> **Upgrading from 0.2.x**:
> `proxies` and `proxy-providers` are now managed on the **Node management** page (alongside `tproxy-port`, `tun`, `log-level`, `external-controller*`, `external-ui*`, `secret`, and `routing-mark` managed in **Proxy settings** / **Status & logs**). If you upgraded with a previously saved `/etc/mimogate/config.yaml`, move your nodes/subscriptions to **Node management** and remove top-level `proxies:` and `proxy-providers:` from **Configuration editor** (any custom `proxy-groups:` you wrote in `config.yaml` will continue to be preserved).

---

## Technical Notes & Reserved Values

- **Configuration Limits**: The web editor supports single-document YAML files up to `48 KiB`. Top-level `proxies`, `proxy-providers`, `tproxy-port`, `tun`, `log-level`, `external-controller*`, `external-ui*`, `secret`, and `routing-mark` are managed by MimoGate and rejected in `config.yaml`.
- **Reserved System Values**: MimoGate uses route table and policy routing priority `10900`, packet mark bits `0x40000000` (TUN/TProxy) and `0x20000000` (Core) — all disjoint from SingGate for safe coexistence — and `firewall4`'s automatic includes. Please avoid conflicts with other custom firewall scripts.
- **Key Paths**:
  - Config files (preserved across `sysupgrade`): `/etc/config/mimogate`, `/etc/mimogate/config.yaml`
  - Mainland China IP cache: `/etc/mimogate/cn.nft` (bundled snapshot at `/usr/share/mimogate/cn.nft`)
  - Runtime config & control socket: `/var/run/mimogate/mimogate.yaml`, `/var/run/mimogate/api.sock`
  - Runtime logs: `/var/log/mimogate/mimogate.log`, `/var/log/mimogate/mihomo.log`

### Firewall IPv6 Behavior

MimoGate does not override `ipv6` or `dns.ipv6` in `config.yaml`. The **IPv6 support** switch in LuCI operates purely in nftables and policy routing:

| LuCI **IPv6 support** | `ipv6` in `config.yaml` | Effective Behavior |
| :---: | :---: | :--- |
| **Enabled** | **`true`** | **Full dual-stack proxy**: Both Mihomo and the firewall handle IPv6 (mainland China IPv6 still goes direct via `@cn6`). |
| **Disabled** | **`true`** | **IPv4 proxy with instant fallback**: Mihomo can still use IPv6 itself (e.g., IPv6 proxy nodes / upstream DNS); mainland China IPv6 stays direct, while proxied overseas IPv6 is rejected in the firewall so clients immediately fall back to IPv4 via the proxy. |
| **Enabled** | **`false` (or omitted)** | **`config.yaml` takes effect**: Mihomo disables IPv6 (`mimogate0` has no global IPv6 address); the firewall detects this, skips IPv6 policy routing, bypasses IPv6, and logs a reminder without breaking connectivity. |
| **Disabled** | **`false` (or omitted)** | **IPv4-only proxy**: Mihomo disables IPv6, and the firewall rejects proxied overseas IPv6 (preventing leaks or stalls even if `dns.ipv6` is still enabled) while keeping mainland China IPv6 direct. |

---

## Acknowledgments

- [HomeProxy](https://github.com/immortalwrt/homeproxy) (HP) — LuCI interface design and layout inspiration
- [MetaCubeX / mihomo](https://github.com/MetaCubeX/mihomo) — Core proxy engine
- [MetaCubeX / meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) — Mainland China IP / domain rule datasets
- [Zephyruso / zashboard](https://github.com/Zephyruso/zashboard) — Integrated web dashboard
- [OpenWrt-nikki](https://github.com/nikkinikki-org/OpenWrt-nikki) — Reference for the `mihomo-meta` package Makefile

---

## License

- `luci-app-mimogate` is licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`).
- The bundled `cn.nft` is generated from `MetaCubeX/meta-rules-dat` and distributed under [GPL-3.0](LICENSE).
- `mihomo-meta` is licensed under `GPL-3.0+`.
