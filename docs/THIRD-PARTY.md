# Credits and licences

MeshGate is free software under [AGPL-3.0](../LICENSE). It stands on the work
below. Every project here allows use, redistribution and commercial use; the
last column says what each asks for in return. Licences were read at the listed
versions in December 2026.

## MeshGate is a fork

| Project | Author | Licence | What MeshGate took | Conditions |
|---|---|---|---|---|
| [C-Tunnel](https://github.com/CIAUB/C-Tunnel) | CIAUB | AGPL-3.0 + Section 7 terms | **MeshGate is a fork of it** | Keep the line "Based on C-Tunnel by CIAUB" and its link in NOTICE and README. The C-Tunnel name and logo may not be used for a modified version. |
| [BackPack](https://github.com/AminMGMT/BackPack) | Amin Mohammadi (AminMGMT) | AGPL-3.0 + Section 7 terms | Ported code: the Manage menu, health checks, SOCKS5/HTTP proxy, schedule, netscore, the PCK carrier and the design of the reverse port-forward engine (`pkg/l4`) | Keep the line "Based on BackPack by Amin Mohammadi (AminMGMT)" and its link in NOTICE and README. The BackPack name and logo may not be used for a modified version. |

AGPL-3.0 also means: whoever distributes MeshGate, or lets others use a
modified version over a network, must offer them its complete source code under
the same licence.

## Add-on programs

These are separate programs by other authors, **not forks and not part of
MeshGate**. MeshGate's releases do not contain them. A server downloads the
author's own, unmodified release file when a tunnel first needs it, checks it
against a pinned SHA-256 and runs it. The hub can keep a copy of that file for
servers that cannot reach GitHub.

| Methods | Project | Author | Version | Licence |
|---|---|---|---|---|
| `backhaul`, `backhaul-*` | [Backhaul](https://github.com/Musixal/Backhaul) | Musixal | 0.7.2 | AGPL-3.0 |
| `backpack`, `backpack-*` | [BackPack](https://github.com/AminMGMT/BackPack) | Amin Mohammadi (AminMGMT) | 2.0.0 | AGPL-3.0 |
| `frp` | [frp](https://github.com/fatedier/frp) | fatedier | 0.72.1 | Apache-2.0 |
| `rathole` | [rathole](https://github.com/rathole-org/rathole) | rapiz1 and the rathole contributors | 0.5.0 | Apache-2.0 |
| `chisel` | [chisel](https://github.com/jpillora/chisel) | Jaime Pillora | 1.12.0 | MIT |
| `gost` | [gost](https://github.com/go-gost/gost) | ginuerzh | 3.3.3 | MIT |
| `hysteria2` | [Hysteria 2](https://github.com/apernet/hysteria) | Toby and apernet | 2.14.0 | MIT |
| `pingtunnel` | [pingtunnel](https://github.com/esrrhs/pingtunnel) | zhao xin (esrrhs) | 3.1 | MIT |
| `udp2raw` | [udp2raw](https://github.com/wangyu-/udp2raw) | Yu Wang (wangyu-) | 20261129.0 | MIT |
| `paqet` | [paqet](https://github.com/hanselime/paqet) | hanselime | 1.0.0-alpha.21 | MIT |
| `xray`, `xray-reality` | [Xray-core](https://github.com/XTLS/Xray-core) | XTLS (Project X) | 26.11.9 | MPL-2.0 |
| `waterwall` | [WaterWall](https://github.com/radkesvat/WaterWall) | radkesvat | 1.6.3 | MPL-2.0 |

If you pass these files on yourself:

- **MIT, Apache-2.0:** include the project's licence text (and its NOTICE, if it
  has one).
- **MPL-2.0:** tell recipients where the source is: the links above.
- **AGPL-3.0:** offer the source of exactly that version: the links above.

## Go modules inside MeshGate's programs

| Module | Licence |
|---|---|
| Go standard library, golang.org/x/crypto, net, sys, time | BSD-3-Clause |
| [gorilla/websocket](https://github.com/gorilla/websocket) | BSD-2-Clause |
| [pkg/errors](https://github.com/pkg/errors) | BSD-2-Clause |
| [nfltr/quic-go](https://github.com/nfltr/quic-go), a fork of [quic-go](https://github.com/quic-go/quic-go) | MIT |
| [xtaci/kcp-go](https://github.com/xtaci/kcp-go), [xtaci/smux](https://github.com/xtaci/smux) | MIT |
| [klauspost/reedsolomon](https://github.com/klauspost/reedsolomon), [klauspost/cpuid](https://github.com/klauspost/cpuid) | MIT |
| [tjfoc/gmsm](https://github.com/tjfoc/gmsm) | Apache-2.0 |

Their full texts are in [THIRD_PARTY_LICENSES](../THIRD_PARTY_LICENSES), which
is also in every offline bundle.

## MeshGate's own transports

All other methods are MeshGate's or C-Tunnel's own code, or features of the
Linux kernel (GRE, IPIP, VXLAN, GENEVE, WireGuard, IPsec and others). Methods
named after a protocol, such as `openvpn-dco`, `stun-turn` or `quic-v1`, only
imitate how it looks on the wire and contain none of its projects' code.

Something missing or wrong? Please open an issue.
