// Package main implements the DNS proxy system tray application that manages
// the SUID root DNS helper binary and provides a user interface for monitoring
// DNS privacy proxy status and statistics.
package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/getlantern/systray"
)

// Stats represents the statistics returned by the DNS helper
type Stats struct {
	UDPQueries uint64        `json:"udp_queries"`
	TCPQueries uint64        `json:"tcp_queries"`
	Errors     uint64        `json:"errors"`
	Uptime     time.Duration `json:"uptime_seconds"`
	Running    bool          `json:"running"`
}

// TrayApp manages the system tray interface and helper process
type TrayApp struct {
	// helperCmd is the running DNS helper process
	helperCmd *exec.Cmd

	// helperPath is the path to the DNS helper binary
	helperPath string

	// statsURL is the HTTP endpoint for fetching statistics
	statsURL string

	// httpClient for fetching stats from helper
	httpClient *http.Client

	// Menu items for dynamic updates
	statusItem *systray.MenuItem
	statsItem  *systray.MenuItem
	uptimeItem *systray.MenuItem
	quitItem   *systray.MenuItem

	// Current stats for display
	lastStats Stats
}

// NewTrayApp creates a new tray application instance
func NewTrayApp() *TrayApp {
	// Determine helper binary path
	// First try: same directory as tray app (for development)
	// Second try: app bundle Contents/MacOS/ (for packaged app)
	var helperPath string

	exePath, err := os.Executable()
	if err != nil {
		slog.Error("Cannot determine executable path", "error", err)
		os.Exit(1)
	}

	exeDir := filepath.Dir(exePath)

	// Try same directory first (development)
	candidatePath := filepath.Join(exeDir, "dohproxy-helper")
	if _, err := os.Stat(candidatePath); err == nil {
		helperPath = candidatePath
	} else {
		// Try app bundle structure (packaged app)
		candidatePath = filepath.Join(exeDir, "doh-proxy-helper")
		if _, err := os.Stat(candidatePath); err == nil {
			helperPath = candidatePath
		} else {
			slog.Error("Cannot find doh-proxy-helper binary", "tried", []string{
				filepath.Join(exeDir, "doh-proxy-helper"),
			})
			os.Exit(1)
		}
	}

	slog.Info("Found DNS helper", "path", helperPath)

	// Verify helper has SUID bit set
	if !isHelperSUID(helperPath) {
		slog.Warn("DNS helper may not have SUID permissions",
			"path", helperPath,
			"hint", "Run: sudo chown root:wheel "+helperPath+" && sudo chmod u+s "+helperPath)
	}

	return &TrayApp{
		helperPath: helperPath,
		statsURL:   "http://127.0.0.1:8080/stats",
		httpClient: &http.Client{
			Timeout: 2 * time.Second, // Quick timeout for stats requests
		},
	}
}

// isHelperSUID checks if the helper binary has SUID root permissions
func isHelperSUID(path string) bool {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return true // Skip check on other platforms
	}

	info, err := os.Stat(path)
	if err != nil {
		return false
	}

	// Check if SUID bit is set (mode & 0o4000)
	return info.Mode()&os.ModeSetuid != 0
}

// startHelper launches the DNS helper process
func (app *TrayApp) startHelper() error {
	if app.helperCmd != nil {
		// Helper already running
		return nil
	}

	slog.Info("Starting DNS helper", "path", app.helperPath)

	// Create command to launch helper
	app.helperCmd = exec.Command(app.helperPath,
		"--listen=127.0.0.1:53",
		"--upstream=https://1.1.1.1/dns-query",
		"--stats=127.0.0.1:8080",
	)

	// Start the helper process
	err := app.helperCmd.Start()
	if err != nil {
		slog.Error("Failed to start DNS helper", "error", err)
		app.helperCmd = nil
		return fmt.Errorf("starting DNS helper: %w", err)
	}

	slog.Info("DNS helper started", "pid", app.helperCmd.Process.Pid)

	// Monitor helper process in background
	go app.monitorHelper()

	// Wait a moment for helper to start up
	time.Sleep(500 * time.Millisecond)

	return nil
}

// stopHelper terminates the DNS helper process
func (app *TrayApp) stopHelper() error {
	if app.helperCmd == nil {
		return nil
	}

	slog.Info("Stopping DNS helper")

	// Send SIGTERM for graceful shutdown
	err := app.helperCmd.Process.Signal(syscall.SIGTERM)
	if err != nil {
		slog.Error("Failed to send SIGTERM to helper", "error", err)
		// Force kill if SIGTERM failed
		app.helperCmd.Process.Kill()
	}

	// Wait for process to exit (with timeout)
	done := make(chan error, 1)
	go func() {
		done <- app.helperCmd.Wait()
	}()

	select {
	case <-done:
		slog.Info("DNS helper stopped gracefully")
	case <-time.After(5 * time.Second):
		slog.Warn("Helper didn't stop gracefully, force killing")
		app.helperCmd.Process.Kill()
		app.helperCmd.Wait()
	}

	app.helperCmd = nil
	return nil
}

// monitorHelper watches the helper process and handles unexpected exits
func (app *TrayApp) monitorHelper() {
	if app.helperCmd == nil {
		return
	}

	// Wait for helper process to exit
	err := app.helperCmd.Wait()

	// If we get here, helper has exited
	slog.Info("DNS helper process exited", "error", err)
	app.helperCmd = nil

	// Update tray status to show helper is down
	if app.statusItem != nil {
		app.statusItem.SetTitle("Status: Helper Stopped")
	}
}

// fetchStats retrieves current statistics from the helper via HTTP
func (app *TrayApp) fetchStats() (Stats, error) {
	var stats Stats

	resp, err := app.httpClient.Get(app.statsURL)
	if err != nil {
		return stats, fmt.Errorf("HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return stats, fmt.Errorf("HTTP %d: %s", resp.StatusCode, resp.Status)
	}

	err = json.NewDecoder(resp.Body).Decode(&stats)
	if err != nil {
		return stats, fmt.Errorf("JSON decode failed: %w", err)
	}

	return stats, nil
}

// updateTrayStatus periodically updates the tray menu with current statistics
func (app *TrayApp) updateTrayStatus() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		// Fetch current stats from helper
		stats, err := app.fetchStats()
		if err != nil {
			// Helper not responding - show offline status
			if app.statusItem != nil {
				app.statusItem.SetTitle("Status: Offline")
			}
			if app.statsItem != nil {
				app.statsItem.SetTitle("Stats: Unavailable")
			}
			if app.uptimeItem != nil {
				app.uptimeItem.SetTitle("Uptime: N/A")
			}
			continue
		}

		// Update menu items with current stats
		app.lastStats = stats

		if app.statusItem != nil {
			if stats.Running {
				app.statusItem.SetTitle("Status: Running")
			} else {
				app.statusItem.SetTitle("Status: Starting...")
			}
		}

		if app.statsItem != nil {
			statsText := fmt.Sprintf("Queries: UDP=%d, TCP=%d, Errors=%d",
				stats.UDPQueries, stats.TCPQueries, stats.Errors)
			app.statsItem.SetTitle(statsText)
		}

		if app.uptimeItem != nil {
			uptimeText := fmt.Sprintf("Uptime: %v", stats.Uptime.Round(time.Second))
			app.uptimeItem.SetTitle(uptimeText)
		}
	}
}

// onReady initializes the system tray interface
func (app *TrayApp) onReady() {
	// Set tray icon and tooltip
	systray.SetTitle("DNS")
	systray.SetTooltip("DNS Privacy Proxy")

	// Create menu items
	app.statusItem = systray.AddMenuItem("Status: Starting...", "Current proxy status")
	app.statusItem.Disable()

	app.statsItem = systray.AddMenuItem("Stats: Loading...", "Query statistics")
	app.statsItem.Disable()

	app.uptimeItem = systray.AddMenuItem("Uptime: N/A", "Helper uptime")
	app.uptimeItem.Disable()

	systray.AddSeparator()

	// Add restart option for when things go wrong
	restartItem := systray.AddMenuItem("Restart Helper", "Restart the DNS helper process")

	// Add item for loginitem management
	systray.AddSeparator()

	// Add login item toggle
	loginToggleItem := systray.AddMenuItem("Start at Login", "Launch automatically when you log in")

	// Initialize checkbox state based on current status
	go func() {
		status := GetLoginItemStatus()
		switch status {
		case StatusEnabled:
			loginToggleItem.Check()
		case StatusRequiresApproval:
			loginToggleItem.SetTitle("Start at Login (Needs Approval)")
			loginToggleItem.Uncheck()
		default:
			loginToggleItem.Uncheck()
		}
	}()

	// Handle toggle clicks
	go func() {
		for range loginToggleItem.ClickedCh {
			status := GetLoginItemStatus()

			switch status {
			case StatusEnabled:
				// Currently enabled, disable it
				err := DisableLoginItem()
				if err != nil {
					slog.Error("Failed to disable login item", "error", err)
				} else {
					loginToggleItem.Uncheck()
					loginToggleItem.SetTitle("Start at Login")
					slog.Info("Login item disabled")
				}

			case StatusRequiresApproval:
				// Waiting for user approval in System Settings
				slog.Warn("Login item requires approval in System Settings",
					"hint", "Open System Settings → General → Login Items")
				// Optionally open System Settings directly:
				// exec.Command("open", "x-apple.systempreferences:com.apple.LoginItems-Settings.extension").Run()

			default:
				// Not registered, enable it
				err := EnableLoginItem()
				if err != nil {
					slog.Error("Failed to enable login item", "error", err)
				} else {
					// Check if it needs approval
					newStatus := GetLoginItemStatus()
					if newStatus == StatusRequiresApproval {
						loginToggleItem.SetTitle("Start at Login (Needs Approval)")
						slog.Info("Login item registered but needs user approval in System Settings")
					} else if newStatus == StatusEnabled {
						loginToggleItem.Check()
						loginToggleItem.SetTitle("Start at Login")
						slog.Info("Login item enabled")
					}
				}
			}
		}
	}()

	// Add quit menu item
	systray.AddSeparator()
	app.quitItem = systray.AddMenuItem("Quit", "Quit the DNS proxy")

	// Start the DNS helper
	err := app.startHelper()
	if err != nil {
		slog.Error("Failed to start helper during tray initialization", "error", err)
		app.statusItem.SetTitle("Status: Failed to Start")
	}

	// Start status update goroutine
	go app.updateTrayStatus()

	// Handle restart menu item
	go func() {
		for range restartItem.ClickedCh {
			slog.Info("Restart requested from tray menu")
			app.stopHelper()
			time.Sleep(1 * time.Second) // Brief pause
			err := app.startHelper()
			if err != nil {
				slog.Error("Failed to restart helper", "error", err)
			}
		}
	}()

	// Handle quit menu item
	go func() {
		<-app.quitItem.ClickedCh
		slog.Info("Quit requested from system tray")

		// Stop the helper before quitting
		err := app.stopHelper()
		if err != nil {
			slog.Error("Error stopping helper during quit", "error", err)
		}

		systray.Quit()
	}()
}

// onExit handles cleanup when the system tray is shutting down
func (app *TrayApp) onExit() {
	slog.Info("System tray shutting down")

	// Ensure helper is stopped
	if app.helperCmd != nil {
		slog.Info("Stopping helper during tray exit")
		app.stopHelper()
	}
}

func main() {
	slog.Info("DNS Privacy Proxy Tray starting")

	// Create tray application
	app := NewTrayApp()

	// Context not needed for systray.Run() - it handles its own lifecycle

	// Handle the case where systray fails to initialize
	defer func() {
		if r := recover(); r != nil {
			slog.Error("System tray panic", "error", r)
			app.stopHelper() // Ensure helper is stopped
		}
	}()

	// Run system tray (this blocks until quit)
	systray.Run(app.onReady, app.onExit)

	slog.Info("Tray application shutdown complete")
}
