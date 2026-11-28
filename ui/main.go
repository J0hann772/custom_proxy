//go:build windows

package main

import (
	"embed"
	"log"
	"os"

	"custom-proxy/service/pkg/daemon"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

//go:embed all:frontend/dist
var assets embed.FS

//go:embed build/windows/icon.ico
var trayIconBytes []byte

func main() {
	handled, err := daemon.HandleCLI(os.Args[1:])
	if err != nil {
		log.Fatal(err)
	}
	if handled {
		return
	}

	startMinimized := false
	for _, arg := range os.Args[1:] {
		if arg == "--minimized" {
			startMinimized = true
		}
	}

	app := NewApp(startMinimized)

	err = wails.Run(&options.App{
		Title:             "CustomProxy",
		Width:             1120,
		Height:            740,
		MinWidth:          900,
		MinHeight:         600,
		StartHidden:       startMinimized,
		HideWindowOnClose: true,
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "CustomProxy-SingleInstance-Lock",
			OnSecondInstanceLaunch: func(_ options.SecondInstanceData) {
				app.showWindow()
			},
		},
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		BackgroundColour: &options.RGBA{R: 17, G: 19, B: 23, A: 1},
		OnStartup:        app.startup,
		OnBeforeClose:    app.beforeClose,
		OnShutdown:       app.shutdown,
		Bind: []interface{}{
			app,
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
