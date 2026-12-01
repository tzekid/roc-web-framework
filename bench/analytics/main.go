// Loopback-only analytics stretch workload harness for the Roc web framework.
// Launches only a local compiled server binary on 127.0.0.1:0, opens durable
// SSE analytics console streams, drives real bounded batch Db.ingest! writes
// alongside interactive Db.command! writes, and measures command latencies,
// commit-to-client receipt latency from timestamped durable events, fan-out,
// coalescing, errors, and revision gaps.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type cpuPinInfo struct {
	Requested       string `json:"requested"`
	Applied         bool   `json:"applied"`
	CPU             *int   `json:"cpu"`
	CPUsAllowedList string `json:"cpus_allowed_list,omitempty"`
	Method          string `json:"method"`
}

type summaryResp struct {
	OK     bool `json:"ok"`
	Cursor struct {
		Epoch    string `json:"epoch"`
		Revision int64  `json:"revision"`
	} `json:"cursor"`
	StoredEvents   int64 `json:"stored_events"`
	StoredBatches  int64 `json:"stored_batches"`
	StoredCommands int64 `json:"stored_commands"`
}

type writeResp struct {
	OK           bool   `json:"ok"`
	Replayed     bool   `json:"replayed"`
	Epoch        string `json:"epoch"`
	Revision     int64  `json:"revision"`
	EventCount   int64  `json:"event_count"`
	ValueSum     int64  `json:"value_sum"`
	AcceptedNs   int64  `json:"accepted_ns"`
	CommitUnixNs int64  `json:"commit_unix_ns"`
	CreatedAt    string `json:"created_at"`
}

type commitRecord struct {
	ScheduledNs, RequestNs int64
	Revision               int64
	Kind                   string // "ingest" or "interactive"
	AcceptedNs             int64
	CommitUnixNs           int64
	CreatedAt              string
	LogicalEvents          int64
}

type writeSample struct {
	LatencyMs float64
	Status    int
	Kind      string
}

type sseReadyPayload struct {
	Status   string `json:"status"`
	Epoch    string `json:"epoch"`
	Revision int64  `json:"revision"`
}

type sseUpdatePayload struct {
	Status              string  `json:"status"`
	FromRev             int64   `json:"from_rev"`
	ToRev               int64   `json:"to_rev"`
	Coalesced           int64   `json:"coalesced"`
	IngestBatches       int64   `json:"ingest_batches"`
	InteractiveCommands int64   `json:"interactive_commands"`
	LogicalEvents       int64   `json:"logical_events"`
	ValueSum            int64   `json:"value_sum"`
	FirstCreatedAt      string  `json:"first_created_at"`
	LastCreatedAt       string  `json:"last_created_at"`
	FirstAcceptedNs     int64   `json:"first_accepted_ns"`
	LastAcceptedNs      int64   `json:"last_accepted_ns"`
	Revs                []int64 `json:"revs"`
}

type sseGapOrResetPayload struct {
	Status               string `json:"status"`
	Epoch                string `json:"epoch"`
	HeadRevision         int64  `json:"head_revision"`
	MinAvailableRevision int64  `json:"min_available_revision"`
	NextRevision         int64  `json:"next_revision"`
}

type revReceiptSample struct {
	Rev        int64
	RecvUnixNs int64
}

type streamTracker struct {
	id int

	connected atomic.Bool
	alive     atomic.Bool
	lastRev   atomic.Int64

	// Written exclusively by the owning stream goroutine until doneCh closes.
	doneCh            chan struct{}
	connectErr        bool
	streamErr         bool
	parseErrors       int64
	gapEvents         int64
	resetEvents       int64
	unexplainedGaps   int64
	dupOrOutOfOrder   int64
	frames            int64
	wireBytes         int64
	durableDeliveries int64
	logicalDeliveries int64
	coalescedFrames   int64
	uncoalescedFrames int64
	maxCoalesced      int64
	revSamples        []revReceiptSample
	oldestCreatedMs   []float64
	newestCreatedMs   []float64
}

func validateLocalExecutable(path string) (string, error) {
	if strings.Contains(path, "://") {
		return "", fmt.Errorf("server must be a local executable path, not a URL: %q", path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("server path is not a regular file: %q", abs)
	}
	if info.Mode()&0111 == 0 {
		return "", fmt.Errorf("server path is not executable: %q", abs)
	}
	return abs, nil
}

func readProcCPUsAllowedList(pid int) string {
	if runtime.GOOS != "linux" {
		return ""
	}
	path := "/proc/self/status"
	if pid > 0 {
		path = fmt.Sprintf("/proc/%d/status", pid)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Cpus_allowed_list:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Cpus_allowed_list:"))
		}
	}
	return ""
}

func readLinuxCPUModel() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "model name") {
			if _, after, ok := strings.Cut(line, ":"); ok {
				return strings.TrimSpace(after)
			}
		}
	}
	return ""
}

func readLinuxKernelRelease() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func overrideEnv(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		key, _, ok := strings.Cut(entry, "=")
		if ok {
			if _, replaced := overrides[key]; replaced {
				continue
			}
		}
		out = append(out, entry)
	}
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+overrides[k])
	}
	return out
}

func resolveSynchronousMode(flagVal string) (string, int, error) {
	raw := strings.TrimSpace(flagVal)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("ROC_WEB_DB_SYNCHRONOUS"))
	}
	if raw == "" {
		return "FULL", 2, nil
	}
	switch strings.ToUpper(raw) {
	case "FULL":
		return "FULL", 2, nil
	case "NORMAL":
		return "NORMAL", 1, nil
	default:
		return "", 0, fmt.Errorf("synchronous mode must be FULL or NORMAL, got %q", raw)
	}
}

func parseCPUList(spec string) ([]int, error) {
	var cpus []int
	seen := map[int]bool{}
	for _, part := range strings.Split(strings.TrimSpace(spec), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			lo, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || lo < 0 || hi < lo {
				return nil, fmt.Errorf("invalid CPU range %q", part)
			}
			for c := lo; c <= hi; c++ {
				if !seen[c] {
					seen[c] = true
					cpus = append(cpus, c)
				}
			}
		} else {
			c, err := strconv.Atoi(part)
			if err != nil || c < 0 {
				return nil, fmt.Errorf("invalid CPU id %q", part)
			}
			if !seen[c] {
				seen[c] = true
				cpus = append(cpus, c)
			}
		}
	}
	sort.Ints(cpus)
	return cpus, nil
}

func resolveServerCommand(exe string, pinSpec string) (*exec.Cmd, cpuPinInfo, error) {
	req := strings.TrimSpace(pinSpec)
	if req == "" || req == "none" {
		return exec.Command(exe), cpuPinInfo{
			Requested: "none",
			Applied:   false,
			Method:    "unpinned",
		}, nil
	}
	if runtime.GOOS != "linux" {
		return nil, cpuPinInfo{}, fmt.Errorf("-pin-cpu=%q requires Linux taskset; hard single-CPU child pinning is not supported on %s", req, runtime.GOOS)
	}
	tasksetPath, err := exec.LookPath("taskset")
	if err != nil {
		return nil, cpuPinInfo{}, fmt.Errorf("-pin-cpu=%q requested but taskset is not installed: %w", req, err)
	}
	allowedStr := readProcCPUsAllowedList(0)
	avail, err := parseCPUList(allowedStr)
	if err != nil || len(avail) == 0 {
		return nil, cpuPinInfo{}, fmt.Errorf("unable to determine available CPUs from /proc/self/status (%q): %v", allowedStr, err)
	}
	var chosen int
	if req == "auto" {
		chosen = avail[0]
	} else {
		n, convErr := strconv.Atoi(req)
		if convErr != nil || n < 0 {
			return nil, cpuPinInfo{}, fmt.Errorf("invalid -pin-cpu value %q", req)
		}
		found := false
		for _, c := range avail {
			if c == n {
				found = true
				break
			}
		}
		if !found {
			return nil, cpuPinInfo{}, fmt.Errorf("CPU %d is not in available CPU set %q", n, allowedStr)
		}
		chosen = n
	}
	cmd := exec.Command(tasksetPath, "-c", strconv.Itoa(chosen), exe)
	cpuCopy := chosen
	return cmd, cpuPinInfo{
		Requested: req,
		Applied:   true,
		CPU:       &cpuCopy,
		Method:    "taskset",
	}, nil
}

func rusageSummary(ps *os.ProcessState) map[string]any {
	out := map[string]any{"exit_code": -1}
	if ps == nil {
		return out
	}
	out["exit_code"] = ps.ExitCode()
	if ru, ok := ps.SysUsage().(*syscall.Rusage); ok && ru != nil {
		utime := float64(ru.Utime.Sec) + float64(ru.Utime.Usec)/1e6
		stime := float64(ru.Stime.Sec) + float64(ru.Stime.Usec)/1e6
		maxRSSKiB := int64(ru.Maxrss)
		if runtime.GOOS == "darwin" {
			maxRSSKiB = maxRSSKiB / 1024
		}
		out["user_cpu_seconds"] = round3(utime)
		out["sys_cpu_seconds"] = round3(stime)
		out["max_rss_kib"] = maxRSSKiB
	}
	return out
}

func round3(v float64) float64 {
	return math.Round(v*1000) / 1000
}

func quantiles(values []float64) map[string]any {
	if len(values) == 0 {
		return map[string]any{"count": 0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "p999_ms": 0.0, "max_ms": 0.0}
	}
	cp := make([]float64, len(values))
	copy(cp, values)
	sort.Float64s(cp)
	get := func(q float64) float64 {
		idx := int(float64(len(cp)-1) * q)
		return round3(cp[idx])
	}
	return map[string]any{
		"count":   len(cp),
		"p50_ms":  get(0.50),
		"p95_ms":  get(0.95),
		"p99_ms":  get(0.99),
		"p999_ms": get(0.999),
		"max_ms":  round3(cp[len(cp)-1]),
	}
}

func buildBatchBody(batchID string, startSeq int64, batchSize int, nowNs int64) []byte {
	metrics := [4]string{"cpu", "mem", "io", "net"}
	var buf bytes.Buffer
	buf.Grow(64 + batchSize*72)
	buf.WriteString(`{"batch_id":"`)
	buf.WriteString(batchID)
	buf.WriteString(`","events":[`)
	for i := 0; i < batchSize; i++ {
		if i > 0 {
			buf.WriteByte(',')
		}
		seq := startSeq + int64(i)
		buf.WriteString(`{"seq":`)
		buf.WriteString(strconv.FormatInt(seq, 10))
		buf.WriteString(`,"metric":"`)
		buf.WriteString(metrics[i&3])
		buf.WriteString(`","value":`)
		buf.WriteString(strconv.FormatInt((seq%100)+1, 10))
		buf.WriteString(`,"ts_ns":`)
		buf.WriteString(strconv.FormatInt(nowNs, 10))
		buf.WriteByte('}')
	}
	buf.WriteString(`]}`)
	return buf.Bytes()
}

func fetchSummary(client *http.Client, baseURL string) (summaryResp, error) {
	var out summaryResp
	resp, err := client.Get(baseURL + "/summary")
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return out, err
	}
	if resp.StatusCode != 200 {
		return out, fmt.Errorf("/summary returned HTTP %d: %s", resp.StatusCode, string(body))
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return out, err
	}
	return out, nil
}

func scrapeTransportMetrics(client *http.Client, baseURL string) map[string]float64 {
	wanted := map[string]bool{
		"roc_web_transport_connections_high_water":           true,
		"roc_web_transport_jobs_high_water":                  true,
		"roc_web_transport_streams_high_water":               true,
		"roc_web_transport_pull_queue_high_water":            true,
		"roc_web_transport_revision_waiters_high_water":      true,
		"roc_web_transport_revision_wakes_total":             true,
		"roc_web_transport_revision_immediate_rewakes_total": true,
		"roc_web_transport_revision_heartbeats_total":        true,
		"roc_web_transport_pull_jobs_admitted_total":         true,
		"roc_web_transport_handler_jobs_admitted_total":      true,
		"roc_web_transport_streams_canceled_total":           true,
		"roc_web_transport_late_completions_total":           true,
		"roc_web_representation_bytes_total":                 true,
	}
	out := map[string]float64{}
	resp, err := client.Get(baseURL + "/metrics")
	if err != nil {
		return out
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return out
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := fields[0]
		if wanted[key] || strings.HasPrefix(key, "roc_web_writer_") || strings.HasPrefix(key, "roc_web_checkpoint_") || strings.HasPrefix(key, "roc_web_transport_drops_total{") {
			if val, err := strconv.ParseFloat(fields[1], 64); err == nil {
				if wanted[key] || val > 0 || strings.HasPrefix(key, "roc_web_writer_") {
					out[key] = val
				}
			}
		}
	}
	return out
}

func scrapeFeedStats(client *http.Client, baseURL string) map[string]any {
	resp, err := client.Get(baseURL + "/feed-stats")
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil
	}
	var env map[string]any
	if err := json.Unmarshal(body, &env); err != nil {
		return nil
	}
	if okMap, ok := env["ok"].(map[string]any); ok {
		return okMap
	}
	return env
}

func parseCreatedAtMsDiff(recvUnixNs int64, createdAt string) (float64, bool) {
	if createdAt == "" {
		return 0, false
	}
	ts, err := time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return 0, false
	}
	diffNs := recvUnixNs - ts.UnixNano()
	if diffNs < 0 {
		diffNs = 0
	}
	return float64(diffNs) / 1e6, true
}

func runSSEStream(
	ctx context.Context,
	client *http.Client,
	url string,
	tracker *streamTracker,
	connectSem chan struct{},
	readyWg *sync.WaitGroup,
	baselineRev int64,
) {
	defer close(tracker.doneCh)
	readySignaled := false
	signalReady := func() {
		if !readySignaled {
			readySignaled = true
			readyWg.Done()
		}
	}
	defer signalReady()

	connectSem <- struct{}{}
	semHeld := true
	releaseSem := func() {
		if semHeld {
			semHeld = false
			<-connectSem
		}
	}
	defer releaseSem()

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		releaseSem()
		tracker.connectErr = true
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		releaseSem()
		tracker.connectErr = true
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		_, _ = io.Copy(io.Discard, resp.Body)
		releaseSem()
		tracker.connectErr = true
		return
	}

	tracker.alive.Store(true)
	defer tracker.alive.Store(false)

	reader := bufio.NewReaderSize(resp.Body, 4096)
	var eventName string
	var dataBuf bytes.Buffer
	var frameBytes int64
	lastRev := baselineRev

	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			frameBytes += int64(len(line))
			trimmed := strings.TrimRight(line, "\r\n")
			if trimmed == "" {
				recvUnixNs := time.Now().UnixNano()
				if dataBuf.Len() > 0 {
					rawData := dataBuf.Bytes()
					switch eventName {
					case "ready":
						var p sseReadyPayload
						if jerr := json.Unmarshal(rawData, &p); jerr != nil {
							tracker.parseErrors++
						} else {
							lastRev = p.Revision
							tracker.lastRev.Store(lastRev)
							tracker.connected.Store(true)
							releaseSem()
							signalReady()
						}
					case "update":
						var p sseUpdatePayload
						if jerr := json.Unmarshal(rawData, &p); jerr != nil {
							tracker.parseErrors++
						} else {
							tracker.frames++
							tracker.wireBytes += frameBytes
							coalesced := p.Coalesced
							if coalesced <= 0 {
								coalesced = int64(len(p.Revs))
							}
							tracker.durableDeliveries += coalesced
							tracker.logicalDeliveries += p.LogicalEvents
							if coalesced > 1 {
								tracker.coalescedFrames++
							} else {
								tracker.uncoalescedFrames++
							}
							if coalesced > tracker.maxCoalesced {
								tracker.maxCoalesced = coalesced
							}
							if ms, ok := parseCreatedAtMsDiff(recvUnixNs, p.FirstCreatedAt); ok {
								tracker.oldestCreatedMs = append(tracker.oldestCreatedMs, ms)
							}
							if ms, ok := parseCreatedAtMsDiff(recvUnixNs, p.LastCreatedAt); ok {
								tracker.newestCreatedMs = append(tracker.newestCreatedMs, ms)
							}
							for _, rev := range p.Revs {
								if rev <= lastRev {
									tracker.dupOrOutOfOrder++
								} else {
									if lastRev > 0 && rev > lastRev+1 {
										tracker.unexplainedGaps += rev - lastRev - 1
									}
									lastRev = rev
								}
								tracker.revSamples = append(tracker.revSamples, revReceiptSample{
									Rev:        rev,
									RecvUnixNs: recvUnixNs,
								})
							}
							if p.ToRev > lastRev {
								lastRev = p.ToRev
							}
							tracker.lastRev.Store(lastRev)
						}
					case "gap":
						var p sseGapOrResetPayload
						if jerr := json.Unmarshal(rawData, &p); jerr != nil {
							tracker.parseErrors++
						} else {
							tracker.gapEvents++
							if p.NextRevision > lastRev {
								lastRev = p.NextRevision
								tracker.lastRev.Store(lastRev)
							}
						}
					case "reset":
						var p sseGapOrResetPayload
						if jerr := json.Unmarshal(rawData, &p); jerr != nil {
							tracker.parseErrors++
						} else {
							tracker.resetEvents++
							lastRev = p.NextRevision
							tracker.lastRev.Store(lastRev)
						}
					}
				}
				eventName = ""
				dataBuf.Reset()
				frameBytes = 0
			} else if strings.HasPrefix(trimmed, "event:") {
				eventName = strings.TrimSpace(strings.TrimPrefix(trimmed, "event:"))
			} else if strings.HasPrefix(trimmed, "data:") {
				if dataBuf.Len() > 0 {
					dataBuf.WriteByte('\n')
				}
				dataBuf.WriteString(strings.TrimSpace(strings.TrimPrefix(trimmed, "data:")))
			}
		}
		if err != nil {
			if ctx.Err() == nil && err != io.EOF {
				tracker.streamErr = true
			}
			return
		}
	}
}

// Sample only at the workload boundaries so client instrumentation does not
// interrupt frame parsing. CPU covers the writers and all local subscribers.
type clientUsage struct {
	cpuSeconds float64
	allocated  uint64
	gcCount    uint32
	pauseNs    uint64
}

func sampleClientUsage() clientUsage {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		panic(err)
	}
	return clientUsage{float64(ru.Utime.Sec+ru.Stime.Sec) + float64(ru.Utime.Usec+ru.Stime.Usec)/1e6, m.TotalAlloc, m.NumGC, m.PauseTotalNs}
}

func main() {
	binary := flag.String("server", "", "local analytics server executable")
	output := flag.String("output", "", "JSON receipt output path")
	streams := flag.Int("streams", 2000, "concurrent durable SSE analytics console streams")
	sseMode := flag.String("sse-mode", "h2", "SSE transport mode: h2 (h2c prior knowledge) or h1")
	streamsPerConn := flag.Int("streams-per-conn", 100, "HTTP/2 streams multiplexed per TCP connection when -sse-mode=h2")
	logicalRate := flag.Int("logical-rate", 10000, "offered logical analytics events per second")
	batchSize := flag.Int("batch-size", 250, "logical analytics events per bounded Db.ingest! batch")
	interactiveRate := flag.Int("interactive-rate", 20, "offered interactive Db.command! writes per second")
	duration := flag.Int("seconds", 15, "timed measurement duration in seconds")
	drainSeconds := flag.Int("drain-seconds", 10, "post-measurement SSE catch-up drain budget in seconds")
	jobs := flag.Int("jobs", 64, "server ROC_WEB_JOBS limit")
	readers := flag.Int("readers", 16, "server ROC_WEB_DB_MAX_READERS limit")
	pinCPU := flag.String("pin-cpu", "none", "pin only the owned server child to one available CPU on Linux: none, auto, or CPU id")
	synchronous := flag.String("synchronous", "", "SQLite WAL durability mode passed via ROC_WEB_DB_SYNCHRONOUS: FULL (default) or NORMAL")
	shared := flag.Bool("shared", true, "use explicitly shared non-personal topic projection cache on /events (?shared=1 vs ?shared=0)")
	failOnErrors := flag.Bool("fail-on-errors", false, "exit non-zero if any HTTP write error or incomplete stream occurs")
	flag.Parse()

	syncMode, pragmaVal, syncErr := resolveSynchronousMode(*synchronous)
	if *binary == "" || *output == "" ||
		*streams < 1 || *streams > 10000 ||
		(*sseMode != "h2" && *sseMode != "h1") ||
		*streamsPerConn < 1 || *streamsPerConn > 128 ||
		*logicalRate < 1 || *logicalRate > 200000 ||
		*batchSize < 1 || *batchSize > 1000 ||
		*interactiveRate < 0 || *interactiveRate > 2000 ||
		*duration < 1 || *duration > 120 ||
		*drainSeconds < 1 || *drainSeconds > 60 ||
		*jobs < 4 || *jobs > 256 ||
		*readers < 1 || *readers > 16 ||
		syncErr != nil {
		if syncErr != nil {
			fmt.Fprintf(os.Stderr, "%v\n", syncErr)
		} else {
			fmt.Fprintln(os.Stderr, "invalid or out-of-bounds analytics workload arguments")
		}
		os.Exit(2)
	}

	exe, err := validateLocalExecutable(*binary)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid server executable: %v\n", err)
		os.Exit(2)
	}

	work, err := os.MkdirTemp("", "roc-web-analytics-measure-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(work)

	child, pinInfo, err := resolveServerCommand(exe, *pinCPU)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cpu pinning setup failed: %v\n", err)
		os.Exit(2)
	}

	sseTCPConns := *streams
	if *sseMode == "h2" {
		sseTCPConns = (*streams + *streamsPerConn - 1) / *streamsPerConn
	}
	maxConns := sseTCPConns + 256
	if maxConns < 256 {
		maxConns = 256
	}
	maxStreams := *streams + 256
	if maxStreams < 256 {
		maxStreams = 256
	}

	child.Env = overrideEnv(os.Environ(), map[string]string{
		"ROC_WEB_ADDRESS":              "127.0.0.1",
		"ROC_WEB_PORT":                 "0",
		"ROC_WEB_DB":                   filepath.Join(work, "analytics.sqlite"),
		"ROC_WEB_DB_SYNCHRONOUS":       syncMode,
		"ROC_WEB_METRICS":              "/metrics",
		"ROC_WEB_CONNECTIONS":          strconv.Itoa(maxConns),
		"ROC_WEB_JOBS":                 strconv.Itoa(*jobs),
		"ROC_WEB_BODY_BYTES":           "4194304",
		"RF_MAX_STREAMS":               strconv.Itoa(maxStreams),
		"ROC_WEB_DB_MAX_READERS":       strconv.Itoa(*readers),
		"ROC_WEB_DB_MAX_READ_WAITERS":  "256",
		"ROC_WEB_DB_MAX_WRITE_WAITERS": "128",
	})
	if preload := os.Getenv("RF_BENCH_PRELOAD"); preload != "" {
		child.Env = overrideEnv(child.Env, map[string]string{"LD_PRELOAD": preload})
	}
	outPipe, err := child.StdoutPipe()
	if err != nil {
		panic(err)
	}
	child.Stderr = os.Stderr
	if err = child.Start(); err != nil {
		panic(err)
	}
	childStopped := false
	stopChild := func() *os.ProcessState {
		if childStopped {
			return child.ProcessState
		}
		childStopped = true
		_ = child.Process.Signal(syscall.SIGTERM)
		done := make(chan error, 1)
		go func() { done <- child.Wait() }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = child.Process.Kill()
			<-done
		}
		return child.ProcessState
	}
	defer stopChild()

	scan := bufio.NewScanner(outPipe)
	if !scan.Scan() {
		panic("analytics server produced no LISTEN line")
	}
	var port int
	if _, err = fmt.Sscanf(scan.Text(), "LISTEN %d", &port); err != nil {
		panic(fmt.Sprintf("unexpected LISTEN line %q: %v", scan.Text(), err))
	}
	go func() {
		_, _ = io.Copy(io.Discard, outPipe)
	}()

	if runtime.GOOS == "linux" {
		pinInfo.CPUsAllowedList = readProcCPUsAllowedList(child.Process.Pid)
		if pinInfo.Applied && pinInfo.CPU != nil {
			expected := strconv.Itoa(*pinInfo.CPU)
			if pinInfo.CPUsAllowedList != expected {
				fmt.Fprintf(os.Stderr, "expected server Cpus_allowed_list=%q, observed %q\n", expected, pinInfo.CPUsAllowedList)
				os.Exit(1)
			}
		}
	}

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	ingestClient := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			MaxIdleConnsPerHost: 64,
			MaxConnsPerHost:     64,
			DisableCompression:  true,
		},
	}
	cmdClient := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			MaxIdleConnsPerHost: 64,
			MaxConnsPerHost:     64,
			DisableCompression:  true,
		},
	}
	controlClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			MaxIdleConnsPerHost: 4,
			DisableCompression:  true,
		},
	}

	// Phase 1: Warmup to verify Db.ingest!, Db.command!, and schema persistence.
	const warmupBatches = 2
	const warmupBatchSize = 10
	const warmupCmds = 2
	for i := 0; i < warmupBatches; i++ {
		body := buildBatchBody(fmt.Sprintf("warm-b-%d", i), int64(i*warmupBatchSize+1), warmupBatchSize, time.Now().UnixNano())
		resp, err := ingestClient.Post(baseURL+"/ingest", "application/json", bytes.NewReader(body))
		if err != nil {
			panic(fmt.Sprintf("warmup ingest failed: %v", err))
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			panic(fmt.Sprintf("warmup ingest returned %d: %s", resp.StatusCode, string(raw)))
		}
	}
	for i := 0; i < warmupCmds; i++ {
		body := fmt.Sprintf(`{"id":"warm-cmd-%d","action":"warmup","target":"cpu","value":%d}`, i, i+1)
		resp, err := cmdClient.Post(baseURL+"/commands", "application/json", strings.NewReader(body))
		if err != nil {
			panic(fmt.Sprintf("warmup command failed: %v", err))
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			panic(fmt.Sprintf("warmup command returned %d: %s", resp.StatusCode, string(raw)))
		}
	}
	warmSummary, err := fetchSummary(controlClient, baseURL)
	if err != nil {
		panic(fmt.Sprintf("warmup /summary failed: %v", err))
	}
	baselineRev := warmSummary.Cursor.Revision
	if warmSummary.StoredEvents != warmupBatches*warmupBatchSize || warmSummary.StoredBatches != warmupBatches || warmSummary.StoredCommands != warmupCmds {
		panic(fmt.Sprintf("warmup durability mismatch: %+v", warmSummary))
	}

	// Phase 2: Open N durable SSE analytics console streams.
	sseCtx, cancelSSE := context.WithCancel(context.Background())
	defer cancelSSE()

	var sseClients []*http.Client
	var sseTransports []*http.Transport
	if *sseMode == "h2" {
		for c := 0; c < sseTCPConns; c++ {
			var protos http.Protocols
			protos.SetUnencryptedHTTP2(true)
			tr := &http.Transport{
				Protocols:          &protos,
				DisableCompression: true,
				MaxConnsPerHost:    1,
			}
			sseTransports = append(sseTransports, tr)
			sseClients = append(sseClients, &http.Client{Transport: tr})
		}
	} else {
		tr := &http.Transport{
			DisableCompression:  true,
			MaxIdleConnsPerHost: *streams + 64,
			MaxConnsPerHost:     *streams + 64,
		}
		sseTransports = append(sseTransports, tr)
		sseClients = append(sseClients, &http.Client{Transport: tr})
	}

	trackers := make([]*streamTracker, *streams)
	rampConcurrency := *jobs / 4
	if rampConcurrency < 4 {
		rampConcurrency = 4
	}
	if rampConcurrency > 16 {
		rampConcurrency = 16
	}
	connectSem := make(chan struct{}, rampConcurrency)
	var readyWg sync.WaitGroup
	rampStart := time.Now()
	sharedParam := "1"
	projectionMode := "shared-non-personal-cached"
	if !*shared {
		sharedParam = "0"
		projectionMode = "per-stream-uncached"
	}
	eventsURL := fmt.Sprintf("%s/events?after=%s:%d&limit=64&shared=%s", baseURL, warmSummary.Cursor.Epoch, baselineRev, sharedParam)
	for i := 0; i < *streams; i++ {
		tr := &streamTracker{id: i, doneCh: make(chan struct{})}
		trackers[i] = tr
		readyWg.Add(1)
		cl := sseClients[0]
		if *sseMode == "h2" {
			cl = sseClients[i/(*streamsPerConn)]
		}
		go runSSEStream(sseCtx, cl, eventsURL, tr, connectSem, &readyWg, baselineRev)
	}

	readyDone := make(chan struct{})
	go func() {
		readyWg.Wait()
		close(readyDone)
	}()
	select {
	case <-readyDone:
	case <-time.After(30 * time.Second):
		fmt.Fprintln(os.Stderr, "warning: timed out waiting for all SSE streams to reach ready state")
	}
	rampSeconds := time.Since(rampStart).Seconds()

	connectedCount := 0
	for _, tr := range trackers {
		if tr.connected.Load() {
			connectedCount++
		}
	}

	// Phase 3: Concurrent open-loop batch Db.ingest! + interactive Db.command!
	offeredBatchRate := float64(*logicalRate) / float64(*batchSize)
	totalBatches := int(math.Round(offeredBatchRate * float64(*duration)))
	if totalBatches < 1 {
		totalBatches = 1
	}
	totalCmds := (*interactiveRate) * (*duration)

	var commitMu sync.Mutex
	commitMap := make(map[int64]commitRecord, totalBatches+totalCmds)
	var maxCommittedRev atomic.Int64
	maxCommittedRev.Store(baselineRev)

	ingestSamples := make(chan writeSample, totalBatches)
	cmdSamples := make(chan writeSample, totalCmds+1)

	recordCommit := func(rec commitRecord) {
		commitMu.Lock()
		commitMap[rec.Revision] = rec
		commitMu.Unlock()
		for {
			cur := maxCommittedRev.Load()
			if rec.Revision <= cur || maxCommittedRev.CompareAndSwap(cur, rec.Revision) {
				break
			}
		}
	}

	clientBefore := sampleClientUsage()
	start := time.Now()
	var writeWg sync.WaitGroup

	// Generator A: bounded batch Db.ingest!
	writeWg.Add(1)
	go func() {
		defer writeWg.Done()
		var batchWg sync.WaitGroup
		for i := 0; i < totalBatches; i++ {
			offset := time.Duration(float64(i) * float64(time.Second) / offeredBatchRate)
			scheduled := start.Add(offset)
			if wait := time.Until(scheduled); wait > 0 {
				time.Sleep(wait)
			}
			batchWg.Add(1)
			go func(idx int, sched time.Time) {
				defer batchWg.Done()
				batchID := fmt.Sprintf("b-%06d", idx+1)
				startSeq := int64(idx*(*batchSize) + 1)
				body := buildBatchBody(batchID, startSeq, *batchSize, time.Now().UnixNano())
				req, _ := http.NewRequest("POST", baseURL+"/ingest", bytes.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				requestNs := time.Now().UnixNano()
				resp, err := ingestClient.Do(req)
				status := 0
				if err == nil {
					raw, rerr := io.ReadAll(resp.Body)
					resp.Body.Close()
					if rerr == nil {
						status = resp.StatusCode
						if status == 200 {
							var wr writeResp
							if jerr := json.Unmarshal(raw, &wr); jerr == nil && wr.OK && wr.Revision > 0 {
								recordCommit(commitRecord{
									ScheduledNs: sched.UnixNano(), RequestNs: requestNs,
									Revision:      wr.Revision,
									Kind:          "ingest",
									AcceptedNs:    wr.AcceptedNs,
									CommitUnixNs:  wr.CommitUnixNs,
									CreatedAt:     wr.CreatedAt,
									LogicalEvents: wr.EventCount,
								})
							} else {
								status = 0
							}
						}
					}
				}
				ingestSamples <- writeSample{
					LatencyMs: float64(time.Since(sched)) / float64(time.Millisecond),
					Status:    status,
					Kind:      "ingest",
				}
			}(i, scheduled)
		}
		batchWg.Wait()
	}()

	// Generator B: interactive Db.command!
	if totalCmds > 0 {
		writeWg.Add(1)
		go func() {
			defer writeWg.Done()
			var cmdWg sync.WaitGroup
			for j := 0; j < totalCmds; j++ {
				offset := time.Duration(int64(time.Second) * int64(j) / int64(*interactiveRate))
				scheduled := start.Add(offset)
				if wait := time.Until(scheduled); wait > 0 {
					time.Sleep(wait)
				}
				cmdWg.Add(1)
				go func(idx int, sched time.Time) {
					defer cmdWg.Done()
					payload := fmt.Sprintf(`{"id":"cmd-%06d","action":"set_threshold","target":"cpu","value":%d}`, idx+1, (idx%100)+1)
					req, _ := http.NewRequest("POST", baseURL+"/commands", strings.NewReader(payload))
					req.Header.Set("Content-Type", "application/json")
					requestNs := time.Now().UnixNano()
					resp, err := cmdClient.Do(req)
					status := 0
					if err == nil {
						raw, rerr := io.ReadAll(resp.Body)
						resp.Body.Close()
						if rerr == nil {
							status = resp.StatusCode
							if status == 200 {
								var wr writeResp
								if jerr := json.Unmarshal(raw, &wr); jerr == nil && wr.OK && wr.Revision > 0 {
									recordCommit(commitRecord{
										ScheduledNs: sched.UnixNano(), RequestNs: requestNs,
										Revision:      wr.Revision,
										Kind:          "interactive",
										AcceptedNs:    wr.AcceptedNs,
										CommitUnixNs:  wr.CommitUnixNs,
										CreatedAt:     wr.CreatedAt,
										LogicalEvents: 0,
									})
								} else {
									status = 0
								}
							}
						}
					}
					cmdSamples <- writeSample{
						LatencyMs: float64(time.Since(sched)) / float64(time.Millisecond),
						Status:    status,
						Kind:      "interactive",
					}
				}(j, scheduled)
			}
			cmdWg.Wait()
		}()
	}

	writeWg.Wait()
	windowEnd := start.Add(time.Duration(*duration) * time.Second)
	if rem := time.Until(windowEnd); rem > 0 {
		time.Sleep(rem)
	}
	writeElapsed := time.Since(start)
	close(ingestSamples)
	close(cmdSamples)

	finalRev := maxCommittedRev.Load()

	// Phase 4: Wait for SSE catch-up drain up to drainSeconds.
	drainStart := time.Now()
	drainDeadline := drainStart.Add(time.Duration(*drainSeconds) * time.Second)
	for {
		allCaughtUp := true
		for _, tr := range trackers {
			if tr.alive.Load() && tr.lastRev.Load() < finalRev {
				allCaughtUp = false
				break
			}
		}
		if allCaughtUp || time.Now().After(drainDeadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	drainElapsed := time.Since(drainStart)
	clientAfter := sampleClientUsage()

	survivedStreams := 0
	caughtUpStreams := 0
	for _, tr := range trackers {
		if tr.alive.Load() {
			survivedStreams++
		}
		if tr.connected.Load() && tr.lastRev.Load() >= finalRev {
			caughtUpStreams++
		}
	}

	// Scrape /summary, /metrics, and /feed-stats while server is still live.
	endSummary, summaryErr := fetchSummary(controlClient, baseURL)
	transportMetrics := scrapeTransportMetrics(controlClient, baseURL)
	feedStats := scrapeFeedStats(controlClient, baseURL)

	// Close SSE streams cleanly and wait for goroutines to exit before reading private slices.
	cancelSSE()
	for _, tr := range sseTransports {
		tr.CloseIdleConnections()
	}
	for _, tr := range trackers {
		<-tr.doneCh
	}
	ingestClient.CloseIdleConnections()
	cmdClient.CloseIdleConnections()
	controlClient.CloseIdleConnections()
	serverState := stopChild()

	// Phase 5: Aggregate command latencies, throughput, fan-out, coalescing, receipt latencies, errors/gaps.
	ingestLatencies := make([]float64, 0, totalBatches)
	ingestStatusCounts := map[string]int{}
	ingestErrors := 0
	ingestOK := 0
	for s := range ingestSamples {
		ingestLatencies = append(ingestLatencies, s.LatencyMs)
		ingestStatusCounts[strconv.Itoa(s.Status)]++
		if s.Status == 200 {
			ingestOK++
		} else {
			ingestErrors++
		}
	}

	cmdLatencies := make([]float64, 0, totalCmds)
	cmdStatusCounts := map[string]int{}
	cmdErrors := 0
	cmdOK := 0
	for s := range cmdSamples {
		cmdLatencies = append(cmdLatencies, s.LatencyMs)
		cmdStatusCounts[strconv.Itoa(s.Status)]++
		if s.Status == 200 {
			cmdOK++
		} else {
			cmdErrors++
		}
	}

	var committedLogicalEvents int64
	var committedIngestBatches int64
	var committedInteractive int64
	for _, rec := range commitMap {
		if rec.Kind == "ingest" {
			committedIngestBatches++
			committedLogicalEvents += rec.LogicalEvents
		} else {
			committedInteractive++
		}
	}
	totalDurableCommitted := committedIngestBatches + committedInteractive

	var (
		sseConnectErrors    int64
		sseStreamErrors     int64
		sseParseErrors      int64
		sseGapEvents        int64
		sseResetEvents      int64
		sseUnexplainedGaps  int64
		sseDupOrOutOfOrder  int64
		sseFramesTotal      int64
		sseWireBytesTotal   int64
		durableDeliveries   int64
		logicalDeliveries   int64
		coalescedFrames     int64
		uncoalescedFrames   int64
		maxCoalesced        int64
		unmatchedRevisions  int64
		totalRevSamples     int
		totalCreatedSamples int
	)
	for _, tr := range trackers {
		if tr.connectErr {
			sseConnectErrors++
		}
		if tr.streamErr {
			sseStreamErrors++
		}
		sseParseErrors += tr.parseErrors
		sseGapEvents += tr.gapEvents
		sseResetEvents += tr.resetEvents
		sseUnexplainedGaps += tr.unexplainedGaps
		sseDupOrOutOfOrder += tr.dupOrOutOfOrder
		sseFramesTotal += tr.frames
		sseWireBytesTotal += tr.wireBytes
		durableDeliveries += tr.durableDeliveries
		logicalDeliveries += tr.logicalDeliveries
		coalescedFrames += tr.coalescedFrames
		uncoalescedFrames += tr.uncoalescedFrames
		if tr.maxCoalesced > maxCoalesced {
			maxCoalesced = tr.maxCoalesced
		}
		totalRevSamples += len(tr.revSamples)
		totalCreatedSamples += len(tr.oldestCreatedMs)
	}

	commitToClientAll := make([]float64, 0, totalRevSamples)
	commitToClientIngest := make([]float64, 0, totalRevSamples)
	commitToClientInteractive := make([]float64, 0, totalRevSamples/4+1)
	oldestCreatedAll := make([]float64, 0, totalCreatedSamples)
	newestCreatedAll := make([]float64, 0, totalCreatedSamples)

	type arrivalSpan struct {
		first, last int64
		count       int
	}
	byRevision := make(map[int64]arrivalSpan, len(commitMap))
	negativeReceipts := 0
	for _, tr := range trackers {
		oldestCreatedAll = append(oldestCreatedAll, tr.oldestCreatedMs...)
		newestCreatedAll = append(newestCreatedAll, tr.newestCreatedMs...)
		for _, sample := range tr.revSamples {
			rec, ok := commitMap[sample.Rev]
			if !ok {
				if sample.Rev > baselineRev {
					unmatchedRevisions++
				}
				continue
			}
			span := byRevision[sample.Rev]
			if span.count == 0 || sample.RecvUnixNs < span.first {
				span.first = sample.RecvUnixNs
			}
			if sample.RecvUnixNs > span.last {
				span.last = sample.RecvUnixNs
			}
			span.count++
			byRevision[sample.Rev] = span
			diffNs := sample.RecvUnixNs - rec.CommitUnixNs
			if diffNs < 0 {
				negativeReceipts++
				diffNs = 0
			}
			ms := float64(diffNs) / 1e6
			commitToClientAll = append(commitToClientAll, ms)
			if rec.Kind == "interactive" {
				commitToClientInteractive = append(commitToClientInteractive, ms)
			} else {
				commitToClientIngest = append(commitToClientIngest, ms)
			}
		}
	}

	firstReceipt, lastReceipt, spread := []float64{}, []float64{}, []float64{}
	acceptedToCommit := map[string][]float64{}
	dispatchToAccepted := map[string][]float64{}
	scheduledToDispatch := map[string][]float64{}
	incompleteRevisions := 0
	for revision, rec := range commitMap {
		ms := func(end, begin int64) float64 { return float64(end-begin) / 1e6 }
		acceptedToCommit[rec.Kind] = append(acceptedToCommit[rec.Kind], ms(rec.CommitUnixNs, rec.AcceptedNs))
		dispatchToAccepted[rec.Kind] = append(dispatchToAccepted[rec.Kind], ms(rec.AcceptedNs, rec.RequestNs))
		scheduledToDispatch[rec.Kind] = append(scheduledToDispatch[rec.Kind], ms(rec.RequestNs, rec.ScheduledNs))
		span := byRevision[revision]
		if span.count != *streams {
			incompleteRevisions++
			continue
		}
		firstReceipt = append(firstReceipt, ms(span.first, rec.CommitUnixNs))
		lastReceipt = append(lastReceipt, ms(span.last, rec.CommitUnixNs))
		spread = append(spread, ms(span.last, span.first))
	}
	stageMetrics := map[string]any{}
	for _, kind := range []string{"ingest", "interactive"} {
		stageMetrics[kind] = map[string]any{"scheduled_to_http_start_ms": quantiles(scheduledToDispatch[kind]),
			"http_start_to_app_accepted_ms": quantiles(dispatchToAccepted[kind]), "app_accepted_to_commit_return_ms": quantiles(acceptedToCommit[kind])}
	}
	expectedStoredEvents := int64(warmupBatches*warmupBatchSize) + committedLogicalEvents
	expectedStoredBatches := int64(warmupBatches) + committedIngestBatches
	expectedStoredCommands := int64(warmupCmds) + committedInteractive
	durabilityOK := summaryErr == nil &&
		endSummary.StoredEvents == expectedStoredEvents &&
		endSummary.StoredBatches == expectedStoredBatches &&
		endSummary.StoredCommands == expectedStoredCommands

	elapsedSec := writeElapsed.Seconds()
	totalStreamSec := (writeElapsed + drainElapsed).Seconds()
	if totalStreamSec <= 0 {
		totalStreamSec = elapsedSec
	}

	avgRevsPerFrame := 0.0
	coalescedFrameRatio := 0.0
	if sseFramesTotal > 0 {
		avgRevsPerFrame = float64(durableDeliveries) / float64(sseFramesTotal)
		coalescedFrameRatio = float64(coalescedFrames) / float64(sseFramesTotal)
	}
	logicalPerBatch := 0.0
	if committedIngestBatches > 0 {
		logicalPerBatch = float64(committedLogicalEvents) / float64(committedIngestBatches)
	}

	incompleteStreams := int64(*streams - caughtUpStreams)
	achievedLogicalRate := float64(committedLogicalEvents) / elapsedSec
	achievedBatchRate := float64(committedIngestBatches) / elapsedSec
	achievedInteractiveRate := float64(committedInteractive) / elapsedSec

	unrealized := []string{}
	interactiveP99, serving := quantiles(cmdLatencies)["p99_ms"].(float64)
	deliveryP99, delivering := quantiles(commitToClientAll)["p99_ms"].(float64)
	meetsInteractive := serving && interactiveP99 < 25
	meetsDelivery := delivering && deliveryP99 < 50
	if !meetsInteractive {
		unrealized = append(unrealized, fmt.Sprintf("interactive p99 %.3f ms exceeds the 25 ms stretch threshold", interactiveP99))
	}
	if !meetsDelivery {
		unrealized = append(unrealized, fmt.Sprintf("commit-return-to-client p99 %.3f ms exceeds the 50 ms stretch threshold", deliveryP99))
	}

	if connectedCount < *streams {
		unrealized = append(unrealized, fmt.Sprintf("connected SSE streams %d < target %d", connectedCount, *streams))
	}
	if incompleteStreams > 0 {
		unrealized = append(unrealized, fmt.Sprintf("%d/%d SSE streams did not catch up to revision %d within %ds drain", incompleteStreams, *streams, finalRev, *drainSeconds))
	}
	if achievedLogicalRate < float64(*logicalRate)*0.95 {
		unrealized = append(unrealized, fmt.Sprintf("achieved logical ingest rate %.1f events/s < 95%% of offered %d events/s", achievedLogicalRate, *logicalRate))
	}
	if *interactiveRate > 0 && achievedInteractiveRate < float64(*interactiveRate)*0.95 {
		unrealized = append(unrealized, fmt.Sprintf("achieved interactive command rate %.1f req/s < 95%% of offered %d req/s", achievedInteractiveRate, *interactiveRate))
	}
	if ingestErrors > 0 {
		unrealized = append(unrealized, fmt.Sprintf("%d ingest batch request(s) failed", ingestErrors))
	}
	if cmdErrors > 0 {
		unrealized = append(unrealized, fmt.Sprintf("%d interactive command request(s) failed", cmdErrors))
	}
	if sseGapEvents > 0 || sseUnexplainedGaps > 0 {
		unrealized = append(unrealized, fmt.Sprintf("SSE gaps observed (explicit=%d, unexplained=%d)", sseGapEvents, sseUnexplainedGaps))
	}
	if !durabilityOK {
		unrealized = append(unrealized, "SQLite durable row count verification failed")
	}

	serverInfo := rusageSummary(serverState)
	serverInfo["transport_metrics"] = transportMetrics
	if feedStats != nil {
		serverInfo["feed_cache"] = feedStats
	}

	receipt := map[string]any{
		"profile":              fmt.Sprintf("analytics stretch workload: bounded batch Db.ingest! + interactive Db.command! + durable SSE console fan-out (%s SQLite durability, %s)", syncMode, projectionMode),
		"window_start_unix_ns": start.UnixNano(), "window_end_unix_ns": start.Add(writeElapsed).UnixNano(),
		"write_stages": stageMetrics,
		"per_revision_fanout": map[string]any{"first_subscriber_ms": quantiles(firstReceipt), "last_subscriber_ms": quantiles(lastReceipt),
			"first_to_last_ms": quantiles(spread), "incomplete_revisions": incompleteRevisions, "receipts_before_postcommit_stamp": negativeReceipts},
		"client_during_workload": map[string]any{
			"cpu_seconds":       round3(clientAfter.cpuSeconds - clientBefore.cpuSeconds),
			"allocated_bytes":   clientAfter.allocated - clientBefore.allocated,
			"gc_count":          clientAfter.gcCount - clientBefore.gcCount,
			"gc_pause_total_ms": float64(clientAfter.pauseNs-clientBefore.pauseNs) / 1e6},
		"projection_mode":                       projectionMode,
		"shared_projection_requested":           *shared,
		"loopback_only":                         "127.0.0.1",
		"sqlite_synchronous":                    syncMode,
		"sqlite_synchronous_env":                "ROC_WEB_DB_SYNCHRONOUS=" + syncMode,
		"sqlite_synchronous_pragma_value":       pragmaVal,
		"sqlite_synchronous_verified_by_writer": true,
		"sqlite_synchronous_configurable":       true,
		"host": map[string]any{
			"os":                          runtime.GOOS,
			"arch":                        runtime.GOARCH,
			"kernel_release":              readLinuxKernelRelease(),
			"cpu_model":                   readLinuxCPUModel(),
			"runtime_cpus":                runtime.NumCPU(),
			"generator_cpu_pinned":        false,
			"generator_cpus_allowed_list": readProcCPUsAllowedList(0),
			"server_cpu_pin":              pinInfo,
		},
		"config": map[string]any{
			"streams":                 *streams,
			"sse_mode":                *sseMode,
			"streams_per_conn":        *streamsPerConn,
			"sse_tcp_connections":     sseTCPConns,
			"offered_logical_rate":    *logicalRate,
			"batch_size":              *batchSize,
			"offered_batch_rate":      round3(offeredBatchRate),
			"offered_interactive_rps": *interactiveRate,
			"seconds":                 *duration,
			"drain_seconds":           *drainSeconds,
			"server_max_connections":  maxConns,
			"server_max_streams":      maxStreams,
			"server_max_jobs":         *jobs,
			"server_db_max_readers":   *readers,
		},
		"timing": map[string]any{
			"sse_ramp_seconds":      round3(rampSeconds),
			"write_elapsed_seconds": round3(elapsedSec),
			"drain_elapsed_seconds": round3(drainElapsed.Seconds()),
			"total_stream_seconds":  round3(totalStreamSec),
		},
		"logical_throughput": map[string]any{
			"description":                     "Logical analytics events durably inserted as individual SQLite rows via bounded batch Db.ingest! transactions.",
			"offered_logical_events_per_sec":  *logicalRate,
			"achieved_logical_events_per_sec": round3(achievedLogicalRate),
			"logical_events_committed":        committedLogicalEvents,
			"batch_size":                      *batchSize,
			"offered_ingest_batches_per_sec":  round3(offeredBatchRate),
			"achieved_ingest_batches_per_sec": round3(achievedBatchRate),
			"ingest_batches_offered":          totalBatches,
			"ingest_batches_committed":        committedIngestBatches,
			"ingest_http_ok":                  ingestOK,
			"ingest_errors":                   ingestErrors,
			"ingest_status_counts":            ingestStatusCounts,
			"ingest_batch_latency_ms":         quantiles(ingestLatencies),
			"verified_sqlite_event_rows":      endSummary.StoredEvents,
			"expected_sqlite_event_rows":      expectedStoredEvents,
			"verified_sqlite_batches":         endSummary.StoredBatches,
			"sqlite_durability_verified":      durabilityOK,
		},
		"interactive_commands": map[string]any{
			"description":              "Interactive console mutations committed via higher-priority Db.command! urgent writer lane alongside Db.ingest!.",
			"offered_rps":              *interactiveRate,
			"achieved_rps":             round3(achievedInteractiveRate),
			"offered_total":            totalCmds,
			"committed_total":          committedInteractive,
			"http_ok":                  cmdOK,
			"errors":                   cmdErrors,
			"status_counts":            cmdStatusCounts,
			"command_latency_ms":       quantiles(cmdLatencies),
			"verified_sqlite_commands": endSummary.StoredCommands,
			"expected_sqlite_commands": expectedStoredCommands,
		},
		"durable_events": map[string]any{
			"description":                    "Durable _rf_events rows committed atomically with ingest batches (1 durable rollup event per batch) and interactive commands (1 durable event per command).",
			"baseline_revision":              baselineRev,
			"final_committed_revision":       finalRev,
			"total_committed":                totalDurableCommitted,
			"durable_events_per_sec":         round3(float64(totalDurableCommitted) / elapsedSec),
			"logical_events_per_batch_event": round3(logicalPerBatch),
		},
		"fanout": map[string]any{
			"description":                      "Wire-level SSE fan-out across concurrent durable streams versus durable-event and logical-event fan-out represented by those frames.",
			"target_streams":                   *streams,
			"connected_streams":                connectedCount,
			"survived_streams":                 survivedStreams,
			"caught_up_streams":                caughtUpStreams,
			"incomplete_streams":               incompleteStreams,
			"sse_mode":                         *sseMode,
			"sse_tcp_connections":              sseTCPConns,
			"sse_frames_delivered_total":       sseFramesTotal,
			"sse_frames_per_sec":               round3(float64(sseFramesTotal) / totalStreamSec),
			"durable_event_deliveries_total":   durableDeliveries,
			"durable_event_deliveries_per_sec": round3(float64(durableDeliveries) / totalStreamSec),
			"logical_event_fanout_total":       logicalDeliveries,
			"logical_event_fanout_per_sec":     round3(float64(logicalDeliveries) / totalStreamSec),
			"sse_wire_bytes_total":             sseWireBytesTotal,
			"sse_wire_mb_per_sec":              round3(float64(sseWireBytesTotal) / (1024.0 * 1024.0) / totalStreamSec),
		},
		"coalescing": map[string]any{
			"description":                 "Stream-side coalescing when a woken SSE stream pulls multiple newly committed _rf_events rows in one db.events query and emits a single SSE update frame carrying all covered revision IDs.",
			"average_revisions_per_frame": round3(avgRevsPerFrame),
			"max_revisions_per_frame":     maxCoalesced,
			"coalesced_frames":            coalescedFrames,
			"uncoalesced_frames":          uncoalescedFrames,
			"coalesced_frame_ratio":       round3(coalescedFrameRatio),
		},
		"receipt_latency": map[string]any{
			"description":                         "commit_to_client_* measures exact post-commit unix_nanos to client SSE frame receipt for EVERY (stream, revision) delivery even when coalesced; durable_created_to_client_* measures directly from _rf_events.created_at embedded in each SSE frame (oldest and newest event in frame).",
			"commit_to_client_all_ms":             quantiles(commitToClientAll),
			"commit_to_client_interactive_ms":     quantiles(commitToClientInteractive),
			"commit_to_client_ingest_ms":          quantiles(commitToClientIngest),
			"durable_created_to_client_oldest_ms": quantiles(oldestCreatedAll),
			"durable_created_to_client_newest_ms": quantiles(newestCreatedAll),
		},
		"errors_and_gaps": map[string]any{
			"ingest_errors":                 ingestErrors,
			"interactive_errors":            cmdErrors,
			"sse_connect_errors":            sseConnectErrors,
			"sse_stream_errors":             sseStreamErrors,
			"sse_parse_errors":              sseParseErrors,
			"sse_gap_events":                sseGapEvents,
			"sse_reset_events":              sseResetEvents,
			"sse_unexplained_revision_gaps": sseUnexplainedGaps,
			"sse_duplicate_or_out_of_order": sseDupOrOutOfOrder,
			"sse_incomplete_streams":        incompleteStreams,
			"unmatched_sse_revisions":       unmatchedRevisions,
			"sqlite_durability_verified":    durabilityOK,
		},
		"unrealized_targets":             unrealized,
		"interactive_latency_target_met": meetsInteractive,
		"delivery_latency_target_met":    meetsDelivery,
		"server":                         serverInfo,
	}

	encoded, _ := json.MarshalIndent(receipt, "", "  ")
	if err = os.MkdirAll(filepath.Dir(*output), 0755); err != nil {
		panic(err)
	}
	if err = os.WriteFile(*output, append(encoded, '\n'), 0644); err != nil {
		panic(err)
	}
	fmt.Println(strings.TrimSpace(string(encoded)))

	if len(unrealized) > 0 {
		fmt.Fprintf(os.Stderr, "unrealized targets: %s\n", strings.Join(unrealized, "; "))
	}

	if !durabilityOK || sseParseErrors > 0 || sseUnexplainedGaps > 0 || sseDupOrOutOfOrder > 0 || unmatchedRevisions > 0 || incompleteRevisions > 0 || connectedCount == 0 {
		os.Exit(1)
	}
	if *failOnErrors && (ingestErrors > 0 || cmdErrors > 0 || incompleteStreams > 0 || sseConnectErrors > 0 || sseStreamErrors > 0 || sseGapEvents > 0) {
		os.Exit(1)
	}
}
