//go:build windows

package discovery

import (
	"fmt"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ifTypeEthernetCsmacd   = 6
	ifTypePPP              = 23
	ifTypeSoftwareLoopback = 24
	ifTypePropVirtual      = 53
	ifTypeIEEE80211        = 71
	ifTypeTunnel           = 131
)

// AdapterInfo describes a Windows network adapter inspected via IP Helper.
type AdapterInfo struct {
	FriendlyName string
	Description  string
	IfType       uint32
	OperStatus   uint32
	IPv4Metric   uint32
	HasUnicast   bool
	HasGateway   bool
}

// NetworkSnapshot summarizes the active physical uplink and any active third-party VPN adapters.
type NetworkSnapshot struct {
	PhysicalInterface string   `json:"physical_interface"`
	PhysicalAdapter   string   `json:"physical_adapter"`
	ActiveVPNs        []string `json:"active_vpns"`
}

var vpnKeywords = []string{
	"wintun", "wireguard", "amnezia", "openvpn", "tap-windows", "tap-", "tun",
	"wg", "tailscale", "zerotier", "nekoray", "nekobox", "sing-tun", "sing-box",
	"clash", "v2ray", "outline", "proton", "nordvpn", "nordlynx", "mullvad",
	"expressvpn", "surfshark", "cloudflare", "warp", "fortinet", "fortissl",
	"cisco", "anyconnect", "globalprotect", "palo alto", "pulse", "juniper",
	"windscribe", "adguard", "kaspersky", "radmin vpn", "hamachi", "vpn",
}

var nonPhysicalKeywords = []string{
	"hyper-v", "vethernet", "vmware", "virtualbox", "wsl", "docker",
	"bluetooth", "wan miniport", "teredo", "6to4", "isatap", "npcap",
	"loopback", "kernel debug", "virtual", "km-test",
}

// DetectNetwork inspects active Windows adapters and returns the best physical interface
// plus any active third-party VPN adapters (excluding ownTunName).
func DetectNetwork(ownTunName string) (NetworkSnapshot, error) {
	adapters, err := listAdapters()
	if err != nil {
		return NetworkSnapshot{}, err
	}
	return classifyAdapters(adapters, ownTunName), nil
}

func listAdapters() ([]AdapterInfo, error) {
	bufLen := uint32(32 * 1024)
	flags := uint32(windows.GAA_FLAG_INCLUDE_GATEWAYS)
	for i := 0; i < 4; i++ {
		buf := make([]byte, bufLen)
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, aa, &bufLen)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("GetAdaptersAddresses: %w", err)
		}

		var out []AdapterInfo
		for cur := aa; cur != nil; cur = cur.Next {
			out = append(out, AdapterInfo{
				FriendlyName: windows.UTF16PtrToString(cur.FriendlyName),
				Description:  windows.UTF16PtrToString(cur.Description),
				IfType:       cur.IfType,
				OperStatus:   cur.OperStatus,
				IPv4Metric:   cur.Ipv4Metric,
				HasUnicast:   cur.FirstUnicastAddress != nil,
				HasGateway:   cur.FirstGatewayAddress != nil,
			})
		}
		return out, nil
	}
	return nil, fmt.Errorf("GetAdaptersAddresses: buffer overflow after retries")
}

func classifyAdapters(adapters []AdapterInfo, ownTunName string) NetworkSnapshot {
	snap := NetworkSnapshot{}
	ownLower := strings.ToLower(strings.TrimSpace(ownTunName))
	var physCandidates []AdapterInfo
	vpnSeen := make(map[string]struct{})

	for _, a := range adapters {
		if a.OperStatus != windows.IfOperStatusUp || a.IfType == ifTypeSoftwareLoopback {
			continue
		}
		nameLower := strings.ToLower(strings.TrimSpace(a.FriendlyName))
		if nameLower == "" || (ownLower != "" && nameLower == ownLower) {
			continue
		}

		if isNonPhysicalNonVPN(a) {
			continue
		}

		if isExternalVPN(a) {
			if a.HasUnicast || a.HasGateway {
				label := formatVPNLabel(a)
				key := strings.ToLower(label)
				if _, ok := vpnSeen[key]; !ok {
					vpnSeen[key] = struct{}{}
					snap.ActiveVPNs = append(snap.ActiveVPNs, label)
				}
			}
			continue
		}

		if isPhysicalType(a.IfType) && a.HasUnicast {
			physCandidates = append(physCandidates, a)
		}
	}

	sort.SliceStable(snap.ActiveVPNs, func(i, j int) bool {
		return strings.ToLower(snap.ActiveVPNs[i]) < strings.ToLower(snap.ActiveVPNs[j])
	})

	sort.SliceStable(physCandidates, func(i, j int) bool {
		ai, aj := physCandidates[i], physCandidates[j]
		if ai.HasGateway != aj.HasGateway {
			return ai.HasGateway
		}
		if ai.IPv4Metric != aj.IPv4Metric {
			return ai.IPv4Metric < aj.IPv4Metric
		}
		if ai.IfType != aj.IfType {
			return ai.IfType == ifTypeEthernetCsmacd
		}
		return strings.ToLower(ai.FriendlyName) < strings.ToLower(aj.FriendlyName)
	})

	if len(physCandidates) > 0 {
		best := physCandidates[0]
		snap.PhysicalInterface = best.FriendlyName
		snap.PhysicalAdapter = best.Description
	}
	return snap
}

func isPhysicalType(ifType uint32) bool {
	return ifType == ifTypeEthernetCsmacd || ifType == ifTypeIEEE80211
}

func isNonPhysicalNonVPN(a AdapterInfo) bool {
	if isExternalVPN(a) {
		return false
	}
	combined := strings.ToLower(a.FriendlyName + " " + a.Description)
	for _, kw := range nonPhysicalKeywords {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

func isExternalVPN(a AdapterInfo) bool {
	if a.IfType == ifTypeTunnel || a.IfType == ifTypePPP || a.IfType == ifTypePropVirtual {
		// Exclude Windows system tunnel transition technologies (Teredo/6to4/ISATAP)
		combined := strings.ToLower(a.FriendlyName + " " + a.Description)
		for _, sysKw := range []string{"teredo", "6to4", "isatap", "wan miniport", "kernel debug"} {
			if strings.Contains(combined, sysKw) {
				return false
			}
		}
		return true
	}
	combined := strings.ToLower(a.FriendlyName + " " + a.Description)
	for _, kw := range vpnKeywords {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

func formatVPNLabel(a AdapterInfo) string {
	name := strings.TrimSpace(a.FriendlyName)
	desc := strings.TrimSpace(a.Description)
	if desc == "" || strings.EqualFold(name, desc) {
		return name
	}
	return fmt.Sprintf("%s (%s)", name, desc)
}
