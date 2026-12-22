module meshvpn.local/server

go 1.26.0

require (
	github.com/sagernet/sing v0.9.7-0.20261206004712-46da6330808e
	github.com/sagernet/sing-box v1.14.9
	github.com/sagernet/sing-tun v0.9.7-0.20261210153310-9920e8469dfc
	meshvpn.local/core v0.0.0
	meshvpn.local/engine v0.0.0
	meshvpn.local/spec v0.0.0
	modernc.org/sqlite v1.62.0
)

require (
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	golang.org/x/sys v0.49.0 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)

// Local workspace modules; replaced by real module paths when repositories are split (ADR-0013).
replace (
	meshvpn.local/core => ../core
	meshvpn.local/engine => ../engine
	meshvpn.local/spec => ../spec
)

// Engine base: sing-box-lx (ADR-0023, ADR-0029), fetched into
// engine/third_party/sing-box-lx by engine/third_party/fetch.sh.
replace (
	github.com/metacubex/utls => ../engine/third_party/sing-box-lx/submodules/utls
	github.com/sagernet/gvisor => ../engine/third_party/sing-box-lx/submodules/gvisor
	github.com/sagernet/sing-box => ../engine/third_party/sing-box-lx
	github.com/sagernet/sing-quic => ../engine/third_party/sing-quic
	github.com/sagernet/sing-vmess => ../engine/third_party/sing-vmess
	github.com/sagernet/sing-tun => ../engine/third_party/sing-box-lx/submodules/sing-tun
	github.com/sagernet/wireguard-go => ../engine/third_party/sing-box-lx/submodules/wireguard-go
)
