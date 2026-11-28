//go:build windows

package wfp

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modfwpuclnt = windows.NewLazySystemDLL("fwpuclnt.dll")

	procFwpmEngineOpen0               = modfwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0              = modfwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0         = modfwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0        = modfwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0         = modfwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmProviderAdd0              = modfwpuclnt.NewProc("FwpmProviderAdd0")
	procFwpmProviderDeleteByKey0      = modfwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procFwpmSubLayerAdd0              = modfwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerDeleteByKey0      = modfwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmFilterAdd0                = modfwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteById0         = modfwpuclnt.NewProc("FwpmFilterDeleteById0")
	procFwpmFilterCreateEnumHandle0   = modfwpuclnt.NewProc("FwpmFilterCreateEnumHandle0")
	procFwpmFilterEnum0               = modfwpuclnt.NewProc("FwpmFilterEnum0")
	procFwpmFilterDestroyEnumHandle0  = modfwpuclnt.NewProc("FwpmFilterDestroyEnumHandle0")
	procFwpmGetAppIdFromFileName0     = modfwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0               = modfwpuclnt.NewProc("FwpmFreeMemory0")
)

const (
	rpcCAuthnDefault uint32 = 0xFFFFFFFF

	fwpMatchEqual    uint32 = 0
	fwpMatchNotEqual uint32 = 10

	fwpUint8          uint32 = 2
	fwpUint16         uint32 = 3
	fwpUint32         uint32 = 4
	fwpUint64         uint32 = 5
	fwpByteBlobType   uint32 = 13
	fwpV4AddrMask     uint32 = 256
	fwpActionBlock uint32 = 0x00001001
	fwpActionPerm  uint32 = 0x00001002

	fwpErrAlreadyExists = 0x80320009
	fwpErrNotFound      = 0x8032000D

	ipProtoUDP uint8 = 17
)

var (
	// CustomProxy dedicated Provider & SubLayer GUIDs
	providerGUID = windows.GUID{Data1: 0x8d4a2b10, Data2: 0x71e4, Data3: 0x4b93, Data4: [8]byte{0x9a, 0x11, 0x4c, 0x7b, 0x22, 0x90, 0x1f, 0x01}}
	subLayerGUID = windows.GUID{Data1: 0x8d4a2b10, Data2: 0x71e4, Data3: 0x4b93, Data4: [8]byte{0x9a, 0x11, 0x4c, 0x7b, 0x22, 0x90, 0x1f, 0x02}}

	layerALEAuthConnectV4 = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	layerALEAuthConnectV6 = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}

	condALEAppID             = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	condIPRemoteAddress      = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	condIPRemotePort         = windows.GUID{Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a, Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
	condIPProtocol           = windows.GUID{Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a, Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}
	condIPLocalInterface     = windows.GUID{Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969, Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}}
)

type fwpmDisplayData0 struct {
	Name        *uint16
	Description *uint16
}

type fwpmSession0 struct {
	SessionKey           windows.GUID
	DisplayData          fwpmDisplayData0
	Flags                uint32
	TxnWaitTimeoutInMSec uint32
	ProcessId            uint32
	Sid                  *windows.SID
	Username             *uint16
	KernelMode           int32
}

type fwpByteBlob struct {
	Size uint32
	Data *uint8
}

type fwpmProvider0 struct {
	ProviderKey  windows.GUID
	DisplayData  fwpmDisplayData0
	Flags        uint32
	ProviderData fwpByteBlob
	ServiceName  *uint16
}

type fwpmSubLayer0 struct {
	SubLayerKey  windows.GUID
	DisplayData  fwpmDisplayData0
	Flags        uint32
	ProviderKey  *windows.GUID
	ProviderData fwpByteBlob
	Weight       uint16
}

type fwpValue0 struct {
	Type  uint32
	Value uintptr
}

type fwpmFilterCondition0 struct {
	FieldKey       windows.GUID
	MatchType      uint32
	ConditionValue fwpValue0
}

type fwpmAction0 struct {
	Type  uint32
	Value windows.GUID
}

type fwpmFilter0 struct {
	FilterKey           windows.GUID
	DisplayData         fwpmDisplayData0
	Flags               uint32
	ProviderKey         *windows.GUID
	ProviderData        fwpByteBlob
	LayerKey            windows.GUID
	SubLayerKey         windows.GUID
	Weight              fwpValue0
	NumFilterConditions uint32
	FilterCondition     *fwpmFilterCondition0
	Action              fwpmAction0
	Offset1             [4]byte
	Context             windows.GUID
	Reserved            *windows.GUID
	FilterId            uint64
	EffectiveWeight     fwpValue0
}

type fwpV4AddrAndMask struct {
	Addr uint32
	Mask uint32
}

type fwpmFilterEnumTemplate0 struct {
	ProviderKey             *windows.GUID
	LayerKey                windows.GUID
	EnumType                uint32
	Flags                   uint32
	ProviderContextTemplate uintptr
	NumFilterConditions     uint32
	FilterCondition         *fwpmFilterCondition0
	ActionMask              uint32
	CalloutKey              *windows.GUID
}

type Policy struct {
	ProtectedExePaths []string
	TunInterfaceLUID  uint64
	BlockFakeIP       bool
	BlockSTUNWebRTC   bool
	BlockIPv6         bool
}

type Guard struct {
	mu       sync.Mutex
	active   bool
	filterID []uint64
}

func NewGuard() *Guard {
	return &Guard{}
}

func fwpCall(proc *windows.LazyProc, args ...uintptr) error {
	r1, _, _ := proc.Call(args...)
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	return nil
}

func openEngine() (uintptr, error) {
	var engine uintptr
	session := fwpmSession0{
		TxnWaitTimeoutInMSec: 5000,
	}
	if err := fwpCall(procFwpmEngineOpen0, 0, uintptr(rpcCAuthnDefault), 0, uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&engine))); err != nil {
		return 0, fmt.Errorf("FwpmEngineOpen0: %w", err)
	}
	return engine, nil
}

func ensureProviderAndSubLayer(engine uintptr) error {
	name, _ := windows.UTF16PtrFromString("CustomProxy")
	desc, _ := windows.UTF16PtrFromString("CustomProxy Fail-Closed Kill Switch")
	prov := fwpmProvider0{
		ProviderKey: providerGUID,
		DisplayData: fwpmDisplayData0{Name: name, Description: desc},
	}
	err := fwpCall(procFwpmProviderAdd0, engine, uintptr(unsafe.Pointer(&prov)), 0)
	if err != nil && err != syscall.Errno(fwpErrAlreadyExists) {
		return fmt.Errorf("FwpmProviderAdd0: %w", err)
	}

	sub := fwpmSubLayer0{
		SubLayerKey: subLayerGUID,
		DisplayData: fwpmDisplayData0{Name: name, Description: desc},
		ProviderKey: &providerGUID,
		Weight:      0xFFFF,
	}
	err = fwpCall(procFwpmSubLayerAdd0, engine, uintptr(unsafe.Pointer(&sub)), 0)
	if err != nil && err != syscall.Errno(fwpErrAlreadyExists) {
		return fmt.Errorf("FwpmSubLayerAdd0: %w", err)
	}
	return nil
}

// ResetAll removes every WFP filter, sublayer, and provider created by CustomProxy.
func ResetAll() error {
	engine, err := openEngine()
	if err != nil {
		return err
	}
	defer fwpCall(procFwpmEngineClose0, engine)

	if err := fwpCall(procFwpmTransactionBegin0, engine, 0); err != nil {
		return fmt.Errorf("FwpmTransactionBegin0: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = fwpCall(procFwpmTransactionAbort0, engine)
		}
	}()

	if err := deleteAllProviderFilters(engine); err != nil {
		return err
	}
	_ = fwpCall(procFwpmSubLayerDeleteByKey0, engine, uintptr(unsafe.Pointer(&subLayerGUID)))
	_ = fwpCall(procFwpmProviderDeleteByKey0, engine, uintptr(unsafe.Pointer(&providerGUID)))

	if err := fwpCall(procFwpmTransactionCommit0, engine); err != nil {
		return fmt.Errorf("FwpmTransactionCommit0: %w", err)
	}
	committed = true
	return nil
}

func deleteAllProviderFilters(engine uintptr) error {
	for _, layer := range []windows.GUID{layerALEAuthConnectV4, layerALEAuthConnectV6} {
		tmpl := fwpmFilterEnumTemplate0{
			ProviderKey: &providerGUID,
			LayerKey:    layer,
			ActionMask:  0xFFFFFFFF,
		}
		var enumHandle uintptr
		if err := fwpCall(procFwpmFilterCreateEnumHandle0, engine, uintptr(unsafe.Pointer(&tmpl)), uintptr(unsafe.Pointer(&enumHandle))); err != nil {
			continue
		}
		for {
			var entries **fwpmFilter0
			var numReturned uint32
			if err := fwpCall(procFwpmFilterEnum0, engine, enumHandle, 64, uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&numReturned))); err != nil {
				break
			}
			if numReturned == 0 || entries == nil {
				break
			}
			ptrs := unsafe.Slice(entries, numReturned)
			for _, f := range ptrs {
				if f != nil && f.ProviderKey != nil && *f.ProviderKey == providerGUID {
					_ = fwpCall(procFwpmFilterDeleteById0, engine, uintptr(f.FilterId))
				}
			}
			fwpCall(procFwpmFreeMemory0, uintptr(unsafe.Pointer(&entries)))
			if numReturned < 64 {
				break
			}
		}
		_ = fwpCall(procFwpmFilterDestroyEnumHandle0, engine, enumHandle)
	}
	return nil
}

// ApplyPolicy atomically replaces CustomProxy WFP filters with the given fail-closed policy.
func (g *Guard) ApplyPolicy(p Policy) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	engine, err := openEngine()
	if err != nil {
		return err
	}
	defer fwpCall(procFwpmEngineClose0, engine)

	if err := fwpCall(procFwpmTransactionBegin0, engine, 0); err != nil {
		return fmt.Errorf("FwpmTransactionBegin0: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = fwpCall(procFwpmTransactionAbort0, engine)
		}
	}()

	_ = deleteAllProviderFilters(engine)
	if err := ensureProviderAndSubLayer(engine); err != nil {
		return err
	}

	var addedIDs []uint64

	// 1. Permit our own service executable so outbound tunnels can connect on physical NICs.
	if selfExe, selfErr := os.Executable(); selfErr == nil {
		if id, err := addAppFilter(engine, layerALEAuthConnectV4, selfExe, 0, fwpActionPerm, 250, "Permit self v4"); err == nil {
			addedIDs = append(addedIDs, id)
		}
		if id, err := addAppFilter(engine, layerALEAuthConnectV6, selfExe, 0, fwpActionPerm, 250, "Permit self v6"); err == nil {
			addedIDs = append(addedIDs, id)
		}
	}

	// 2. For each protected exe, permit via Wintun LUID (high weight) and block on non-Wintun (lower weight).
	for _, exe := range p.ProtectedExePaths {
		if p.TunInterfaceLUID != 0 {
			if id, err := addAppFilter(engine, layerALEAuthConnectV4, exe, p.TunInterfaceLUID, fwpActionPerm, 150, "Permit app via Wintun v4"); err == nil {
				addedIDs = append(addedIDs, id)
			}
		}
		if id, err := addAppFilter(engine, layerALEAuthConnectV4, exe, 0, fwpActionBlock, 50, "Block app direct v4"); err == nil {
			addedIDs = append(addedIDs, id)
		}
		if p.BlockIPv6 {
			if id, err := addAppFilter(engine, layerALEAuthConnectV6, exe, 0, fwpActionBlock, 50, "Block app v6"); err == nil {
				addedIDs = append(addedIDs, id)
			}
		}
		if p.BlockSTUNWebRTC {
			for _, stunPort := range []uint16{3478, 3479, 5349, 19302} {
				if id, err := addAppUDPPortBlock(engine, exe, stunPort); err == nil {
					addedIDs = append(addedIDs, id)
				}
			}
		}
	}

	// 3. Block FakeIP range (198.18.0.0/15) on non-Wintun interfaces so FakeIP never leaks to physical NIC.
	if p.BlockFakeIP {
		if id, err := addFakeIPBlock(engine, p.TunInterfaceLUID); err == nil {
			addedIDs = append(addedIDs, id)
		}
	}

	if err := fwpCall(procFwpmTransactionCommit0, engine); err != nil {
		return fmt.Errorf("FwpmTransactionCommit0: %w", err)
	}
	committed = true
	g.filterID = addedIDs
	g.active = true
	return nil
}

func (g *Guard) Clear() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.active = false
	g.filterID = nil
	return ResetAll()
}

func (g *Guard) Active() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.active
}

func getAppID(exePath string) (*fwpByteBlob, func(), error) {
	utf16Path, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return nil, nil, err
	}
	var blob *fwpByteBlob
	if err := fwpCall(procFwpmGetAppIdFromFileName0, uintptr(unsafe.Pointer(utf16Path)), uintptr(unsafe.Pointer(&blob))); err != nil {
		return nil, nil, err
	}
	return blob, func() {
		fwpCall(procFwpmFreeMemory0, uintptr(unsafe.Pointer(&blob)))
	}, nil
}

func addAppFilter(engine uintptr, layer windows.GUID, exePath string, ifLUID uint64, action uint32, weight uint8, label string) (uint64, error) {
	appBlob, freeBlob, err := getAppID(exePath)
	if err != nil {
		return 0, err
	}
	defer freeBlob()

	conds := []fwpmFilterCondition0{
		{
			FieldKey:  condALEAppID,
			MatchType: fwpMatchEqual,
			ConditionValue: fwpValue0{
				Type:  fwpByteBlobType,
				Value: uintptr(unsafe.Pointer(appBlob)),
			},
		},
	}
	var luidCopy uint64
	if ifLUID != 0 {
		luidCopy = ifLUID
		conds = append(conds, fwpmFilterCondition0{
			FieldKey:  condIPLocalInterface,
			MatchType: fwpMatchEqual,
			ConditionValue: fwpValue0{
				Type:  fwpUint64,
				Value: uintptr(unsafe.Pointer(&luidCopy)),
			},
		})
	}

	return commitFilter(engine, layer, conds, action, weight, label)
}

func addAppUDPPortBlock(engine uintptr, exePath string, port uint16) (uint64, error) {
	appBlob, freeBlob, err := getAppID(exePath)
	if err != nil {
		return 0, err
	}
	defer freeBlob()

	proto := ipProtoUDP
	conds := []fwpmFilterCondition0{
		{
			FieldKey:  condALEAppID,
			MatchType: fwpMatchEqual,
			ConditionValue: fwpValue0{
				Type:  fwpByteBlobType,
				Value: uintptr(unsafe.Pointer(appBlob)),
			},
		},
		{
			FieldKey:  condIPProtocol,
			MatchType: fwpMatchEqual,
			ConditionValue: fwpValue0{
				Type:  fwpUint8,
				Value: uintptr(proto),
			},
		},
		{
			FieldKey:  condIPRemotePort,
			MatchType: fwpMatchEqual,
			ConditionValue: fwpValue0{
				Type:  fwpUint16,
				Value: uintptr(port),
			},
		},
	}
	return commitFilter(engine, layerALEAuthConnectV4, conds, fwpActionBlock, 200, fmt.Sprintf("Block STUN UDP/%d", port))
}

func addFakeIPBlock(engine uintptr, tunLUID uint64) (uint64, error) {
	pfx := netip.MustParsePrefix("198.18.0.0/15")
	addrBytes := pfx.Addr().As4()
	maskVal := ^uint32(0) << (32 - pfx.Bits())
	addrMask := fwpV4AddrAndMask{
		Addr: binary.BigEndian.Uint32(addrBytes[:]),
		Mask: maskVal,
	}

	conds := []fwpmFilterCondition0{
		{
			FieldKey:  condIPRemoteAddress,
			MatchType: fwpMatchEqual,
			ConditionValue: fwpValue0{
				Type:  fwpV4AddrMask,
				Value: uintptr(unsafe.Pointer(&addrMask)),
			},
		},
	}
	var luidCopy uint64
	if tunLUID != 0 {
		luidCopy = tunLUID
		conds = append(conds, fwpmFilterCondition0{
			FieldKey:  condIPLocalInterface,
			MatchType: fwpMatchNotEqual,
			ConditionValue: fwpValue0{
				Type:  fwpUint64,
				Value: uintptr(unsafe.Pointer(&luidCopy)),
			},
		})
	}
	return commitFilter(engine, layerALEAuthConnectV4, conds, fwpActionBlock, 100, "Block FakeIP physical egress")
}

func commitFilter(engine uintptr, layer windows.GUID, conds []fwpmFilterCondition0, action uint32, weight uint8, label string) (uint64, error) {
	namePtr, _ := windows.UTF16PtrFromString(label)
	var filterID uint64
	filter := fwpmFilter0{
		DisplayData: fwpmDisplayData0{Name: namePtr},
		ProviderKey: &providerGUID,
		LayerKey:    layer,
		SubLayerKey: subLayerGUID,
		Weight: fwpValue0{
			Type:  fwpUint8,
			Value: uintptr(weight),
		},
		NumFilterConditions: uint32(len(conds)),
		FilterCondition:     &conds[0],
		Action: fwpmAction0{
			Type: action,
		},
	}
	if err := fwpCall(procFwpmFilterAdd0, engine, uintptr(unsafe.Pointer(&filter)), 0, uintptr(unsafe.Pointer(&filterID))); err != nil {
		return 0, fmt.Errorf("FwpmFilterAdd0 (%s): %w", label, err)
	}
	return filterID, nil
}
