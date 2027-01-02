# Settings parity map — vc32800 (2026-12-31)

> Historical vc32800 snapshot. Current tree is vc32900; rows below
> were not re-verified for vc32900. Current state:
> docs/CHUNK-VC32900-LAGGING-GAPS.md.

Reference scope is the documented PattNG settings scope in
the workspace (settings/scan/additions reports). The P88
feature list itself is not in the workspace: P88-specific
items stay **unverified**, nothing guessed. Original
implementation only; no PattNG code/UI/data/keys copied.
Phone proof 0/870 for every row.

| Category | Reference items | vc32800 state |
|---|---|---|
| UI | delete confirm, two-column, all-group tab, dynamic color, themes, languages | In code (pattUiCard, appearance, 16 languages); phone layout/RTL/dynamic-color unproven |
| VPN | prefer IPv6, local DNS, VPN interface address, MTU, Hev TUN + log/timeouts, Mode rows | In code; Hev TUN added vc32800 (default off, pinned 2.21.0); phone unproven |
| Mode | proxy-only, kill switch, Share VPN with LAN, Root | Proxy-only/kill switch in code; Share-VPN-LAN Mode row added vc32800 (authenticated only); Root gated — prior no-Root decision, needs Ali's fresh decision |
| Core | sniffing/routeOnly, local proxy, HTTP proxy to VPN, Allow LAN, dynamic port, SOCKS port/user/pass, SOCKS UDP, log level, domain strategy | In code (pattCoreCard); phone unproven |
| Observatory | leastPing/leastLoad, intervals, method, sampling, timeout, port hopping, Aether port | In code; phone unproven |
| DNS | remote/VPN/direct DNS, parallel, serve-stale, validate region, host mappings, FakeDNS | In code (pattDnsCard); pinned-core acceptance on device unproven |
| Routing | LAN bypass, block QUIC, Iran-direct, per-app, custom rules | In code; phone unproven |
| Advanced/App | connect after boot, exit-IP auto-check, system VPN settings, real-delay URL, concurrent tests, conn-info URL, auto-delete/auto-sort/auto-test, allowInsecure per profile | In code; allowInsecure works via consent TOFU pin capture vc32800; phone unproven |
| Aether editor | five modes, scan mode, exit-node, finalMask/dialMode, Psiphon inside Aether, NAT64, new WARP keys | In code; all modes on phone unproven; Psiphon exit must be the user-selected country |
| Scan | manual endpoint scan, first healthy, preservation, real cancellation | In code; real scan + WireGuard-over-MASQUE phone unproven |
| Update | stable/pre-release channel, notify-only update (no in-app install) | In code; final feed/signature/APK unproven; P88 details unverified |

Deliberately not present (Ali's vc32700 removals, held):
sing-box, TUIC/Naive/AnyTLS/ShadowTLS, standalone Psiphon,
Clash YAML import, FLAG_SECURE.
