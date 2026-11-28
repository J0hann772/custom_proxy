//go:build windows

package discovery

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modUser32Icon           = windows.NewLazySystemDLL("user32.dll")
	modGdi32Icon            = windows.NewLazySystemDLL("gdi32.dll")
	procPrivateExtractIcons = modUser32Icon.NewProc("PrivateExtractIconsW")
	procDestroyIconWin      = modUser32Icon.NewProc("DestroyIcon")
	procGetIconInfo         = modUser32Icon.NewProc("GetIconInfo")
	procCreateCompatibleDC  = modGdi32Icon.NewProc("CreateCompatibleDC")
	procDeleteDC            = modGdi32Icon.NewProc("DeleteDC")
	procGetObjectW          = modGdi32Icon.NewProc("GetObjectW")
	procGetDIBits           = modGdi32Icon.NewProc("GetDIBits")
	procDeleteObject        = modGdi32Icon.NewProc("DeleteObject")
)

type winIconInfo struct {
	fIcon    int32
	xHotspot uint32
	yHotspot uint32
	hbmMask  windows.Handle
	hbmColor windows.Handle
}

type winBitmap struct {
	bmType       int32
	bmWidth      int32
	bmHeight     int32
	bmWidthBytes int32
	bmPlanes     uint16
	bmBitsPixel  uint16
	bmBits       uintptr
}

type winBitmapInfoHeader struct {
	biSize          uint32
	biWidth         int32
	biHeight        int32
	biPlanes        uint16
	biBitCount      uint16
	biCompression   uint32
	biSizeImage     uint32
	biXPelsPerMeter int32
	biYPelsPerMeter int32
	biClrUsed       uint32
	biClrImportant  uint32
}

var (
	iconCacheMu sync.RWMutex
	iconCache   = make(map[string]string)
)

// ExtractExeIcons extracts 32x32 PNG data URLs for executable paths, caching results in memory.
func ExtractExeIcons(paths []string) map[string]string {
	out := make(map[string]string, len(paths))
	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		key := strings.ToLower(filepath.Clean(p))

		iconCacheMu.RLock()
		cached, ok := iconCache[key]
		iconCacheMu.RUnlock()
		if ok {
			if cached != "" {
				out[p] = cached
			}
			continue
		}

		dataURL := extractSingleExeIcon(p)
		iconCacheMu.Lock()
		iconCache[key] = dataURL
		iconCacheMu.Unlock()
		if dataURL != "" {
			out[p] = dataURL
		}
	}
	return out
}

func extractSingleExeIcon(exePath string) string {
	pathPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return ""
	}
	var hIcon windows.Handle
	var iconID uint32
	r1, _, _ := procPrivateExtractIcons.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		0,
		32,
		32,
		uintptr(unsafe.Pointer(&hIcon)),
		uintptr(unsafe.Pointer(&iconID)),
		1,
		0,
	)
	if r1 == 0 || r1 == 0xFFFFFFFF || hIcon == 0 {
		return ""
	}
	defer procDestroyIconWin.Call(uintptr(hIcon))

	return hIconToPNGDataURL(hIcon)
}

func hIconToPNGDataURL(hIcon windows.Handle) string {
	var info winIconInfo
	ok, _, _ := procGetIconInfo.Call(uintptr(hIcon), uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		return ""
	}
	if info.hbmMask != 0 {
		defer procDeleteObject.Call(uintptr(info.hbmMask))
	}
	if info.hbmColor != 0 {
		defer procDeleteObject.Call(uintptr(info.hbmColor))
	}
	if info.hbmColor == 0 {
		return ""
	}

	var bmp winBitmap
	got, _, _ := procGetObjectW.Call(uintptr(info.hbmColor), unsafe.Sizeof(bmp), uintptr(unsafe.Pointer(&bmp)))
	if got == 0 || bmp.bmWidth <= 0 || bmp.bmHeight <= 0 || bmp.bmWidth > 256 || bmp.bmHeight > 256 {
		return ""
	}

	w := int(bmp.bmWidth)
	h := int(bmp.bmHeight)
	hdc, _, _ := procCreateCompatibleDC.Call(0)
	if hdc == 0 {
		return ""
	}
	defer procDeleteDC.Call(hdc)

	bmi := winBitmapInfoHeader{
		biSize:        uint32(unsafe.Sizeof(winBitmapInfoHeader{})),
		biWidth:       int32(w),
		biHeight:      -int32(h), // top-down DIB
		biPlanes:      1,
		biBitCount:    32,
		biCompression: 0, // BI_RGB
	}
	pixels := make([]byte, w*h*4)
	lines, _, _ := procGetDIBits.Call(
		hdc,
		uintptr(info.hbmColor),
		0,
		uintptr(h),
		uintptr(unsafe.Pointer(&pixels[0])),
		uintptr(unsafe.Pointer(&bmi)),
		0, // DIB_RGB_COLORS
	)
	if lines == 0 {
		return ""
	}

	hasAlpha := false
	for i := 3; i < len(pixels); i += 4 {
		if pixels[i] != 0 {
			hasAlpha = true
			break
		}
	}

	var maskPixels []byte
	if !hasAlpha && info.hbmMask != 0 {
		maskPixels = make([]byte, w*h*4)
		mLines, _, _ := procGetDIBits.Call(
			hdc,
			uintptr(info.hbmMask),
			0,
			uintptr(h),
			uintptr(unsafe.Pointer(&maskPixels[0])),
			uintptr(unsafe.Pointer(&bmi)),
			0,
		)
		if mLines == 0 {
			maskPixels = nil
		}
	}

	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			off := (y*w + x) * 4
			b := pixels[off]
			g := pixels[off+1]
			r := pixels[off+2]
			a := pixels[off+3]
			if !hasAlpha {
				if maskPixels != nil && maskPixels[off] == 0 {
					a = 255
				} else if maskPixels == nil {
					a = 255
				} else {
					a = 0
				}
			}
			img.Pix[off] = r
			img.Pix[off+1] = g
			img.Pix[off+2] = b
			img.Pix[off+3] = a
		}
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}
