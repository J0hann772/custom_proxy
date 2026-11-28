//go:build windows

package discovery

import (
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

func TestClassifyAdaptersDetectsPhysicalAndExternalVPNs(t *testing.T) {
	adapters := []AdapterInfo{
		{
			FriendlyName: "Loopback Pseudo-Interface 1",
			Description:  "Software Loopback Interface 1",
			IfType:       ifTypeSoftwareLoopback,
			OperStatus:   windows.IfOperStatusUp,
			HasUnicast:   true,
		},
		{
			FriendlyName: "CustomProxy",
			Description:  "Wintun Userspace Tunnel",
			IfType:       ifTypePropVirtual,
			OperStatus:   windows.IfOperStatusUp,
			IPv4Metric:   0,
			HasUnicast:   true,
		},
		{
			FriendlyName: "AmneziaVPN",
			Description:  "AmneziaVPN Tunnel",
			IfType:       ifTypePropVirtual,
			OperStatus:   windows.IfOperStatusUp,
			IPv4Metric:   5,
			HasUnicast:   true,
		},
		{
			FriendlyName: "OpenVPN TAP",
			Description:  "TAP-Windows Adapter V9",
			IfType:       ifTypeEthernetCsmacd,
			OperStatus:   windows.IfOperStatusUp,
			IPv4Metric:   10,
			HasUnicast:   true,
			HasGateway:   true,
		},
		{
			FriendlyName: "vEthernet (WSL)",
			Description:  "Hyper-V Virtual Ethernet Adapter",
			IfType:       ifTypeEthernetCsmacd,
			OperStatus:   windows.IfOperStatusUp,
			IPv4Metric:   15,
			HasUnicast:   true,
		},
		{
			FriendlyName: "Беспроводная сеть",
			Description:  "Intel(R) Wi-Fi 6 AX201",
			IfType:       ifTypeIEEE80211,
			OperStatus:   windows.IfOperStatusUp,
			IPv4Metric:   35,
			HasUnicast:   true,
			HasGateway:   true,
		},
		{
			FriendlyName: "Ethernet",
			Description:  "Realtek Gaming 2.5GbE Family Controller",
			IfType:       ifTypeEthernetCsmacd,
			OperStatus:   windows.IfOperStatusUp,
			IPv4Metric:   25,
			HasUnicast:   true,
			HasGateway:   true,
		},
		{
			FriendlyName: "Ethernet 2",
			Description:  "USB Ethernet",
			IfType:       ifTypeEthernetCsmacd,
			OperStatus:   windows.IfOperStatusDown,
			IPv4Metric:   5,
			HasUnicast:   true,
			HasGateway:   true,
		},
	}

	snap := classifyAdapters(adapters, "CustomProxy")
	if snap.PhysicalInterface != "Ethernet" {
		t.Fatalf("expected physical interface Ethernet, got %q", snap.PhysicalInterface)
	}
	if len(snap.ActiveVPNs) != 2 {
		t.Fatalf("expected 2 external VPNs (excluding self CustomProxy), got %v", snap.ActiveVPNs)
	}
	if !slices.Contains(snap.ActiveVPNs, "AmneziaVPN (AmneziaVPN Tunnel)") {
		t.Fatalf("expected AmneziaVPN in ActiveVPNs, got %v", snap.ActiveVPNs)
	}
	if !slices.Contains(snap.ActiveVPNs, "OpenVPN TAP (TAP-Windows Adapter V9)") {
		t.Fatalf("expected OpenVPN TAP in ActiveVPNs, got %v", snap.ActiveVPNs)
	}
}
