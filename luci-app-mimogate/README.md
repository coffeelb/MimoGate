minimal LuCI app for Mihomo: service control + raw YAML config editor

## Firewall, TProxy, and TUN

MimoGate uses its own nftables table and policy routes. Use Mihomo with
`-post-up` and `-post-down` support and a single YAML document containing either
a top-level `tproxy-port` (default in `config.default.yaml`, TCP+UDP on port
`7893`) or an enabled `tun:` section (not both). MimoGate automatically detects
the mode and configures nftables and policy routing accordingly (`tproxy to
:<port>` + `local default dev lo` for TProxy, `mimogate0` for TUN). The app
keeps the saved YAML intact and generates a runtime copy at
`/var/run/mimogate/mimogate.yaml` with `routing-mark` set to `0x20000000`.

To switch from the default `tproxy-port` to `tun`, remove `tproxy-port: 7893`
and paste:

```yaml
tun:
  enable: true
  stack: mips
  gso: true
  gso-max-size: 65536
  auto-route: false
  auto-redirect: false
  auto-detect-interface: true
  dns-hijack:
    - any:53
    - tcp://any:53
```

The `ports` list in `/etc/config/mimogate` selects LAN and router-originated TCP/UDP ports
(DHCPv4/DHCPv6 client traffic and real-IP NTP on UDP 123 are always exempted;
router-originated VPN clients such as WireGuard can also set packet mark
`0x20000000` to bypass MimoGate). Private and local destinations, inbound
port forwards, and mainland China destinations are bypassed. The app uses
route table and priority 10900, packet mark bits `0x40000000` and
`0x20000000`, and firewall4's automatic includes. Reserve these values
for MimoGate. The original YAML's TUN route selection options do not
control this firewall.

MimoGate loads a cached mainland China IPv4/IPv6 list when present, or
falls back to the bundled snapshot. Manual updates in LuCI validate and
save the new list to cache so it takes effect on the next restart.

The bundled cn.nft is generated from MetaCubeX/meta-rules-dat at
https://github.com/MetaCubeX/meta-rules-dat/blob/ca7d9d641cf31a25d465861d8af0352e6721b6e0/geo/geoip/cn.list
and is distributed under GPL-3.0 (see LICENSE).
