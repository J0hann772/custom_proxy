//go:build windows

package daemon

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"custom-proxy/service/internal/config"
	"custom-proxy/service/internal/core"
	"custom-proxy/service/internal/ipc"
	"custom-proxy/service/internal/wfp"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const ServiceName = "CustomProxySvc"

// HandleCLI checks if the process was started as a Windows Service or with a daemon CLI flag.
// Returns handled=true when the caller should exit instead of launching the GUI.
func HandleCLI(args []string) (handled bool, err error) {
	isService, svcErr := svc.IsWindowsService()
	if svcErr == nil && isService {
		return true, RunService(defaultConfigPath())
	}

	fs := flag.NewFlagSet("custom-proxy", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	serviceMode := fs.Bool("service", false, "Run as Windows Service")
	consoleMode := fs.Bool("console", false, "Run interactively in console mode")
	resetWFP := fs.Bool("reset-wfp", false, "Remove all CustomProxy WFP filters and exit")
	installSvc := fs.Bool("install", false, "Install Windows Service")
	installAndStart := fs.Bool("install-and-start", false, "Install or update Windows Service and start it")
	uninstallSvc := fs.Bool("uninstall", false, "Uninstall Windows Service")
	cfgPath := fs.String("config", defaultConfigPath(), "Path to config.json")

	if parseErr := fs.Parse(args); parseErr != nil {
		// Unknown flags should not crash GUI launch; ignore unless explicit daemon flag matched.
		return false, nil
	}

	switch {
	case *resetWFP:
		return true, wfp.ResetAll()
	case *installSvc:
		return true, InstallOrUpdate(false)
	case *installAndStart:
		return true, InstallOrUpdate(true)
	case *uninstallSvc:
		return true, Uninstall()
	case *serviceMode:
		return true, RunService(*cfgPath)
	case *consoleMode:
		return true, RunConsole(*cfgPath)
	default:
		return false, nil
	}
}

func defaultConfigPath() string {
	return filepath.Join(config.DefaultDataDir(), "config.json")
}

func setupServiceLogger() (*os.File, error) {
	dir := config.DefaultDataDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "service.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	log.SetOutput(io.MultiWriter(os.Stderr, f))
	return f, nil
}

func RunConsole(cfgPath string) error {
	logFile, _ := setupServiceLogger()
	if logFile != nil {
		defer logFile.Close()
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	ipcSrv, manager, err := bootRuntime(ctx, cfgPath, false, cancel)
	if err != nil {
		return err
	}
	defer func() {
		_ = ipcSrv.Close()
		_ = manager.Stop(false)
	}()

	log.Printf("CustomProxy service running in console mode (IPC: %s)", ipc.PipeName)
	<-ctx.Done()
	log.Println("Shutting down...")
	return nil
}

func RunService(cfgPath string) error {
	logFile, _ := setupServiceLogger()
	if logFile != nil {
		defer logFile.Close()
	}
	return svc.Run(ServiceName, &winService{cfgPath: cfgPath})
}

func bootRuntime(ctx context.Context, cfgPath string, autoStart bool, onShutdown func()) (*ipc.Server, *core.Manager, error) {
	cfg, err := config.LoadConfig(cfgPath)
	if err != nil {
		return nil, nil, err
	}
	manager := core.NewManager()
	ipcSrv := ipc.NewServer(cfgPath, cfg, manager)
	ipcSrv.SetOnShutdown(onShutdown)
	if err := ipcSrv.Start(ctx); err != nil {
		return nil, nil, err
	}

	if autoStart && cfg.Global.ProxyEnabled && cfg.Global.AutoReconnectOnBoot && len(cfg.Outbounds) > 0 {
		if err := ipcSrv.StartCore(); err != nil {
			log.Printf("auto-start core warning: %v", err)
		}
	}
	return ipcSrv, manager, nil
}

type winService struct {
	cfgPath string
}

func (s *winService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ipcSrv, manager, err := bootRuntime(ctx, s.cfgPath, true, cancel)
	if err != nil {
		log.Printf("service boot failed: %v", err)
		return false, 1
	}

	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for {
		select {
		case <-ctx.Done():
			changes <- svc.Status{State: svc.StopPending}
			_ = ipcSrv.Close()
			_ = manager.Stop(false)
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				_ = ipcSrv.Close()
				_ = manager.Stop(false)
				return false, 0
			}
		}
	}
}

// InstallOrUpdate registers (or updates BinaryPathName of) the Windows Service to run the current binary with --service.
func InstallOrUpdate(startNow bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	desiredBinPath := fmt.Sprintf(`"%s" --service`, exe)

	var s *mgr.Service
	existing, openErr := m.OpenService(ServiceName)
	if openErr == nil {
		s = existing
		cfg, cfgErr := s.Config()
		if cfgErr == nil && cfg.BinaryPathName != desiredBinPath {
			cfg.BinaryPathName = desiredBinPath
			_ = s.UpdateConfig(cfg)
		}
	} else {
		s, err = m.CreateService(ServiceName, exe, mgr.Config{
			DisplayName:      "CustomProxy Routing Service",
			Description:      "Fail-closed Wintun/WFP AI proxy routing and connection freeze service.",
			StartType:        mgr.StartAutomatic,
			DelayedAutoStart: true,
			BinaryPathName:   desiredBinPath,
		})
		if err != nil {
			return err
		}
		_ = s.SetRecoveryActions([]mgr.RecoveryAction{
			{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		}, 60)
	}
	defer s.Close()

	if !startNow {
		return nil
	}

	st, qErr := s.Query()
	if qErr == nil && st.State == svc.Running {
		return nil
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("start service: %w", err)
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err == nil && st.State == svc.Running {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("service did not enter Running state in time")
}

func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return err
	}
	defer s.Close()
	_, _ = s.Control(svc.Stop)
	if err := s.Delete(); err != nil {
		return err
	}
	return wfp.ResetAll()
}
