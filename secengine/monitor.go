package secengine

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// InfraSnapshot holds real runtime, OS, disk, and PostgreSQL infrastructure metrics.
type InfraSnapshot struct {
	CollectedAt     time.Time      `json:"collected_at"`
	Hostname        string         `json:"hostname"`
	OS              string         `json:"os"`
	Arch            string         `json:"arch"`
	NumCPU          int            `json:"num_cpu"`
	LoadAvg1m       float64        `json:"load_avg_1m"`
	LoadAvg5m       float64        `json:"load_avg_5m"`
	LoadAvg15m      float64        `json:"load_avg_15m"`
	MemTotalMB      uint64         `json:"mem_total_mb"`
	MemAvailableMB  uint64         `json:"mem_available_mb"`
	MemUsedPct      float64        `json:"mem_used_pct"`
	GoHeapAllocMB   float64        `json:"go_heap_alloc_mb"`
	GoGoroutines    int            `json:"go_goroutines"`
	DiskTotalGB     float64        `json:"disk_total_gb"`
	DiskFreeGB      float64        `json:"disk_free_gb"`
	DiskUsedPct     float64        `json:"disk_used_pct"`
	DBConnected     bool           `json:"db_connected"`
	DBOpenConns     int            `json:"db_open_conns"`
	DBInUseConns    int            `json:"db_in_use_conns"`
	ActiveScans     int            `json:"active_scans"`
	MaxConcurrent   int            `json:"max_concurrent"`
	ToolsAvailable  int            `json:"tools_available"`
	ToolsTotal      int            `json:"tools_total"`
	Alerts          []InfraAlert   `json:"alerts"`
	SourceNotes     string         `json:"source_notes"`
}

// InfraAlert describes a real threshold alert derived from live telemetry.
type InfraAlert struct {
	Level   string `json:"level"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// CollectInfraSnapshot reads real Linux/Go/PostgreSQL metrics without fabricating values.
func CollectInfraSnapshot(ctx context.Context, db *sql.DB, eng *Engine) InfraSnapshot {
	snap := InfraSnapshot{
		CollectedAt:  time.Now().UTC(),
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		NumCPU:       runtime.NumCPU(),
		GoGoroutines: runtime.NumGoroutine(),
		SourceNotes:  "Métricas reais lidas de /proc/loadavg, /proc/meminfo, syscall.Statfs('/'), runtime.MemStats e PostgreSQL.",
	}
	if h, err := os.Hostname(); err == nil {
		snap.Hostname = h
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	snap.GoHeapAllocMB = float64(ms.HeapAlloc) / (1024 * 1024)

	// Load average (Linux /proc/loadavg)
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 3 {
			snap.LoadAvg1m, _ = strconv.ParseFloat(fields[0], 64)
			snap.LoadAvg5m, _ = strconv.ParseFloat(fields[1], 64)
			snap.LoadAvg15m, _ = strconv.ParseFloat(fields[2], 64)
		}
	}

	// Memory (Linux /proc/meminfo)
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		var totalKB, availKB uint64
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					totalKB, _ = strconv.ParseUint(fields[1], 10, 64)
				}
			} else if strings.HasPrefix(line, "MemAvailable:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					availKB, _ = strconv.ParseUint(fields[1], 10, 64)
				}
			}
		}
		if totalKB > 0 {
			snap.MemTotalMB = totalKB / 1024
			snap.MemAvailableMB = availKB / 1024
			used := float64(totalKB-availKB) / float64(totalKB) * 100.0
			snap.MemUsedPct = float64(int(used*10)) / 10
		}
	}

	// Disk usage on root filesystem
	var stat syscall.Statfs_t
	if err := syscall.Statfs("/", &stat); err == nil && stat.Blocks > 0 {
		total := float64(stat.Blocks) * float64(stat.Bsize)
		free := float64(stat.Bavail) * float64(stat.Bsize)
		snap.DiskTotalGB = float64(int((total/(1024*1024*1024))*10)) / 10
		snap.DiskFreeGB = float64(int((free/(1024*1024*1024))*10)) / 10
		usedPct := (1.0 - free/total) * 100.0
		snap.DiskUsedPct = float64(int(usedPct*10)) / 10
	}

	if eng != nil {
		snap.MaxConcurrent = cap(eng.sem)
		eng.mu.Lock()
		snap.ActiveScans = len(eng.cancels)
		eng.mu.Unlock()
	}

	if db != nil {
		pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := db.PingContext(pingCtx); err == nil {
			snap.DBConnected = true
			st := db.Stats()
			snap.DBOpenConns = st.OpenConnections
			snap.DBInUseConns = st.InUse
			_ = db.QueryRowContext(pingCtx, `SELECT COUNT(*) FILTER (WHERE status='available'), COUNT(*) FROM tool_integrations`).Scan(&snap.ToolsAvailable, &snap.ToolsTotal)
		}
	}

	// Real alerts based on live measurements
	if !snap.DBConnected && db != nil {
		snap.Alerts = append(snap.Alerts, InfraAlert{Level: "critical", Code: "DB_UNREACHABLE", Message: "Banco PostgreSQL inacessível no healthcheck."})
	}
	if snap.MemUsedPct >= 88 {
		snap.Alerts = append(snap.Alerts, InfraAlert{Level: "warning", Code: "HIGH_MEMORY", Message: fmt.Sprintf("Uso de memória RAM elevado: %.1f%%.", snap.MemUsedPct)})
	}
	if snap.DiskUsedPct >= 85 {
		snap.Alerts = append(snap.Alerts, InfraAlert{Level: "warning", Code: "LOW_DISK", Message: fmt.Sprintf("Armazenamento acima de 85%% (%.1f%% usado, %.1f GB livres).", snap.DiskUsedPct, snap.DiskFreeGB)})
	}
	if snap.NumCPU > 0 && snap.LoadAvg1m > float64(snap.NumCPU)*1.5 {
		snap.Alerts = append(snap.Alerts, InfraAlert{Level: "warning", Code: "HIGH_CPU_LOAD", Message: fmt.Sprintf("Carga de CPU (1m) elevada: %.2f em %d vCPUs.", snap.LoadAvg1m, snap.NumCPU)})
	}
	if snap.Alerts == nil {
		snap.Alerts = []InfraAlert{}
	}
	return snap
}
