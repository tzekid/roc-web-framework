// Fixed-arrival-rate load against a disposable, loopback-only approval queue.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type result struct {
	seq             int
	offsetNs        int64
	scheduledUnixNs int64
	startUnixNs     int64
	endUnixNs       int64
	latency         time.Duration
	pacerDelay      time.Duration
	launchDelay     time.Duration
	sendDelay       time.Duration
	connWait        time.Duration
	ttfb            time.Duration
	httpRTT         time.Duration
	inFlightAtSend  int32
	status          int
	write           bool
	connReused      bool
}

type sampleRecord struct {
	Seq             int     `json:"seq"`
	Method          string  `json:"method"`
	OffsetMs        float64 `json:"offset_ms"`
	ScheduledUnixNs int64   `json:"scheduled_unix_ns"`
	StartUnixNs     int64   `json:"start_unix_ns"`
	EndUnixNs       int64   `json:"end_unix_ns"`
	Status          int     `json:"status"`
	TotalMs         float64 `json:"total_ms"`
	PacerDelayMs    float64 `json:"pacer_delay_ms"`
	LaunchDelayMs   float64 `json:"launch_delay_ms"`
	SendDelayMs     float64 `json:"send_delay_ms"`
	ConnWaitMs      float64 `json:"conn_wait_ms"`
	TTFBMs          float64 `json:"ttfb_ms"`
	HTTPRTTMs       float64 `json:"http_rtt_ms"`
	ConnReused      bool    `json:"conn_reused"`
	InFlightAtSend  int32   `json:"in_flight_at_send"`
}

type windowSummary struct {
	Second       int     `json:"second"`
	StartUnixNs  int64   `json:"start_unix_ns"`
	EndUnixNs    int64   `json:"end_unix_ns"`
	Count        int     `json:"count"`
	Reads        int     `json:"reads"`
	Writes       int     `json:"writes"`
	Errors       int     `json:"errors"`
	AllP50Ms     float64 `json:"all_p50_ms"`
	AllP99Ms     float64 `json:"all_p99_ms"`
	AllMaxMs     float64 `json:"all_max_ms"`
	ReadP99Ms    float64 `json:"read_p99_ms"`
	ReadMaxMs    float64 `json:"read_max_ms"`
	WriteP99Ms   float64 `json:"write_p99_ms"`
	WriteMaxMs   float64 `json:"write_max_ms"`
	LaunchP99Ms  float64 `json:"launch_p99_ms"`
	LaunchMaxMs  float64 `json:"launch_max_ms"`
	RTTP99Ms     float64 `json:"rtt_p99_ms"`
	RTTMaxMs     float64 `json:"rtt_max_ms"`
	MaxInFlight  int32   `json:"max_in_flight"`
	TotalGt25Ms  int     `json:"total_gt_25ms"`
	RTTGt25Ms    int     `json:"rtt_gt_25ms"`
	LaunchGt10Ms int     `json:"launch_gt_10ms"`
}

type metricsSnapshot struct {
	raw    map[string]uint64
	writer []string
}

type cpuPinInfo struct {
	Requested       string `json:"requested"`
	Applied         bool   `json:"applied"`
	CPU             *int   `json:"cpu"`
	CPUsAllowedList string `json:"cpus_allowed_list,omitempty"`
	Method          string `json:"method"`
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
			return nil, cpuPinInfo{}, fmt.Errorf("invalid -pin-cpu value %q (use none, auto, or a non-negative CPU id)", req)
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

func rusageSummary(ps *os.ProcessState, elapsedSeconds float64) map[string]any {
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
		out["user_cpu_seconds"] = utime
		out["sys_cpu_seconds"] = stime
		if elapsedSeconds > 0 {
			out["cpu_utilization_of_one_vcpu"] = (utime + stime) / elapsedSeconds
		}
		out["max_rss_kib"] = maxRSSKiB
	}
	return out
}

func durationMs(d time.Duration) float64 {
	if d < 0 {
		return 0
	}
	return float64(d) / float64(time.Millisecond)
}

func roundMs(v float64) float64 {
	return float64(int64(v*1000+0.5)) / 1000
}

func fetchMetrics(client *http.Client, address string) metricsSnapshot {
	snap := metricsSnapshot{
		raw:    map[string]uint64{},
		writer: []string{},
	}
	resp, err := client.Get(address + "/_qualification/metrics")
	if err != nil {
		return snap
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return snap
	}
	scanner := bufio.NewScanner(io.LimitReader(resp.Body, 256*1024))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "roc_web_writer_") ||
			strings.HasPrefix(line, "roc_web_transport_jobs_") ||
			strings.HasPrefix(line, "roc_web_checkpoint_") ||
			strings.HasPrefix(line, "roc_web_storage_") ||
			strings.Contains(line, "shed_total") {
			snap.writer = append(snap.writer, line)
		}
		if idx := strings.LastIndexByte(line, ' '); idx > 0 {
			name := strings.TrimSpace(line[:idx])
			valStr := strings.TrimSpace(line[idx+1:])
			if v, parseErr := strconv.ParseUint(valStr, 10, 64); parseErr == nil {
				snap.raw[name] = v
			}
		}
	}
	return snap
}

func metricDelta(post, pre map[string]uint64, key string) uint64 {
	pv := post[key]
	bv := pre[key]
	if pv >= bv {
		return pv - bv
	}
	return pv
}

func statSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return -1
	}
	return info.Size()
}

func summarizeFloat64s(values []float64) map[string]any {
	n := len(values)
	if n == 0 {
		return map[string]any{
			"count": 0, "mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "p999_ms": 0.0, "max_ms": 0.0,
		}
	}
	cp := make([]float64, n)
	var sum float64
	for i, v := range values {
		cp[i] = v
		sum += v
	}
	sort.Float64s(cp)
	get := func(q float64) float64 {
		return cp[int(float64(n-1)*q)]
	}
	return map[string]any{
		"count":   n,
		"mean_ms": sum / float64(n),
		"p50_ms":  get(0.50),
		"p95_ms":  get(0.95),
		"p99_ms":  get(0.99),
		"p999_ms": get(0.999),
		"max_ms":  cp[n-1],
	}
}

func quantileOf(values []float64, q float64) float64 {
	n := len(values)
	if n == 0 {
		return 0
	}
	cp := make([]float64, n)
	copy(cp, values)
	sort.Float64s(cp)
	return cp[int(float64(n-1)*q)]
}

func maxOf(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	m := values[0]
	for _, v := range values[1:] {
		if v > m {
			m = v
		}
	}
	return m
}

func toSampleRecord(r result) sampleRecord {
	method := "GET"
	if r.write {
		method = "POST"
	}
	return sampleRecord{
		Seq:             r.seq,
		Method:          method,
		OffsetMs:        roundMs(float64(r.offsetNs) / 1e6),
		ScheduledUnixNs: r.scheduledUnixNs,
		StartUnixNs:     r.startUnixNs,
		EndUnixNs:       r.endUnixNs,
		Status:          r.status,
		TotalMs:         roundMs(durationMs(r.latency)),
		PacerDelayMs:    roundMs(durationMs(r.pacerDelay)),
		LaunchDelayMs:   roundMs(durationMs(r.launchDelay)),
		SendDelayMs:     roundMs(durationMs(r.sendDelay)),
		ConnWaitMs:      roundMs(durationMs(r.connWait)),
		TTFBMs:          roundMs(durationMs(r.ttfb)),
		HTTPRTTMs:       roundMs(durationMs(r.httpRTT)),
		ConnReused:      r.connReused,
		InFlightAtSend:  r.inFlightAtSend,
	}
}

func selectTopSamples(samples []result, limit int, filter func(result) bool, score func(result) time.Duration) []sampleRecord {
	filtered := make([]result, 0, limit+1)
	for _, s := range samples {
		if filter != nil && !filter(s) {
			continue
		}
		if len(filtered) < limit {
			filtered = append(filtered, s)
			if len(filtered) == limit {
				sort.Slice(filtered, func(i, j int) bool {
					return score(filtered[i]) > score(filtered[j])
				})
			}
			continue
		}
		if score(s) > score(filtered[limit-1]) {
			filtered[limit-1] = s
			for i := limit - 1; i > 0 && score(filtered[i]) > score(filtered[i-1]); i-- {
				filtered[i], filtered[i-1] = filtered[i-1], filtered[i]
			}
		}
	}
	sort.Slice(filtered, func(i, j int) bool {
		return score(filtered[i]) > score(filtered[j])
	})
	out := make([]sampleRecord, len(filtered))
	for i, s := range filtered {
		out[i] = toSampleRecord(s)
	}
	return out
}

func buildMethodBreakdown(samples []result) map[string]any {
	n := len(samples)
	totals := make([]float64, 0, n)
	pacers := make([]float64, 0, n)
	launches := make([]float64, 0, n)
	sends := make([]float64, 0, n)
	connWaits := make([]float64, 0, n)
	ttfbs := make([]float64, 0, n)
	rtts := make([]float64, 0, n)
	totalGt10, totalGt25, totalGt50, totalGt100 := 0, 0, 0, 0
	rttGt10, rttGt25, rttGt50, rttGt100 := 0, 0, 0, 0
	for _, s := range samples {
		t := durationMs(s.latency)
		rtt := durationMs(s.httpRTT)
		totals = append(totals, t)
		pacers = append(pacers, durationMs(s.pacerDelay))
		launches = append(launches, durationMs(s.launchDelay))
		sends = append(sends, durationMs(s.sendDelay))
		connWaits = append(connWaits, durationMs(s.connWait))
		ttfbs = append(ttfbs, durationMs(s.ttfb))
		rtts = append(rtts, rtt)
		if t > 10 {
			totalGt10++
		}
		if t > 25 {
			totalGt25++
		}
		if t > 50 {
			totalGt50++
		}
		if t > 100 {
			totalGt100++
		}
		if rtt > 10 {
			rttGt10++
		}
		if rtt > 25 {
			rttGt25++
		}
		if rtt > 50 {
			rttGt50++
		}
		if rtt > 100 {
			rttGt100++
		}
	}
	return map[string]any{
		"total_ms":        summarizeFloat64s(totals),
		"pacer_delay_ms":  summarizeFloat64s(pacers),
		"launch_delay_ms": summarizeFloat64s(launches),
		"send_delay_ms":   summarizeFloat64s(sends),
		"conn_wait_ms":    summarizeFloat64s(connWaits),
		"ttfb_ms":         summarizeFloat64s(ttfbs),
		"http_rtt_ms":     summarizeFloat64s(rtts),
		"total_tail_counts": map[string]int{
			"gt_10ms":  totalGt10,
			"gt_25ms":  totalGt25,
			"gt_50ms":  totalGt50,
			"gt_100ms": totalGt100,
		},
		"http_rtt_tail_counts": map[string]int{
			"gt_10ms":  rttGt10,
			"gt_25ms":  rttGt25,
			"gt_50ms":  rttGt50,
			"gt_100ms": rttGt100,
		},
	}
}

func buildRuntimeCorrelation(pre, post metricsSnapshot, dbLive, walLive, shmLive, dbPost, walPost int64) map[string]any {
	laneSummary := func(lane string) map[string]any {
		completed := metricDelta(post.raw, pre.raw, fmt.Sprintf(`roc_web_writer_completed_total{lane="%s"}`, lane))
		rejected := metricDelta(post.raw, pre.raw, fmt.Sprintf(`roc_web_writer_rejected_total{lane="%s"}`, lane))
		waitNs := metricDelta(post.raw, pre.raw, fmt.Sprintf(`roc_web_writer_wait_nanoseconds_total{lane="%s"}`, lane))
		workNs := metricDelta(post.raw, pre.raw, fmt.Sprintf(`roc_web_writer_work_nanoseconds_total{lane="%s"}`, lane))
		waitMaxNs := post.raw[fmt.Sprintf(`roc_web_writer_wait_nanoseconds_max{lane="%s"}`, lane)]
		workMaxNs := post.raw[fmt.Sprintf(`roc_web_writer_work_nanoseconds_max{lane="%s"}`, lane)]
		qHW := post.raw[fmt.Sprintf(`roc_web_writer_queue_high_water{lane="%s"}`, lane)]
		waitMeanMs := 0.0
		workMeanMs := 0.0
		if completed > 0 {
			waitMeanMs = float64(waitNs) / float64(completed) / 1e6
			workMeanMs = float64(workNs) / float64(completed) / 1e6
		}
		return map[string]any{
			"completed_delta":     completed,
			"rejected_delta":      rejected,
			"queue_high_water":    qHW,
			"wait_total_ms_delta": float64(waitNs) / 1e6,
			"wait_mean_ms":        waitMeanMs,
			"wait_max_ms":         float64(waitMaxNs) / 1e6,
			"work_total_ms_delta": float64(workNs) / 1e6,
			"work_mean_ms":        workMeanMs,
			"work_max_ms":         float64(workMaxNs) / 1e6,
		}
	}

	reqLabels := []string{"1", "5", "10", "25", "50", "100", "250", "500", "1000", "5000", "+Inf"}
	reqBuckets := make([]map[string]any, 0, len(reqLabels))
	cumByLabel := map[string]uint64{}
	for _, lbl := range reqLabels {
		key := fmt.Sprintf(`roc_web_transport_request_duration_milliseconds_bucket{le="%s"}`, lbl)
		d := metricDelta(post.raw, pre.raw, key)
		cumByLabel[lbl] = d
		reqBuckets = append(reqBuckets, map[string]any{"le_ms": lbl, "cumulative_delta": d})
	}
	reqCount := metricDelta(post.raw, pre.raw, "roc_web_transport_request_duration_milliseconds_count")
	reqSumMs := metricDelta(post.raw, pre.raw, "roc_web_transport_request_duration_milliseconds_sum")
	reqMeanMs := 0.0
	if reqCount > 0 {
		reqMeanMs = float64(reqSumMs) / float64(reqCount)
	}
	gtBucket := func(lbl string) uint64 {
		if reqCount >= cumByLabel[lbl] {
			return reqCount - cumByLabel[lbl]
		}
		return 0
	}

	extraStorage := map[string]any{}
	extraKeys := make([]string, 0)
	for k := range post.raw {
		if strings.HasPrefix(k, "roc_web_checkpoint_") || strings.HasPrefix(k, "roc_web_storage_") || strings.Contains(k, "writer_batch") || strings.Contains(k, "writer_commit") || strings.Contains(k, "writer_group") {
			extraKeys = append(extraKeys, k)
		}
	}
	sort.Strings(extraKeys)
	for _, k := range extraKeys {
		extraStorage[k] = map[string]uint64{
			"post":  post.raw[k],
			"delta": metricDelta(post.raw, pre.raw, k),
		}
	}

	out := map[string]any{
		"writer_interactive":          laneSummary("interactive"),
		"writer_ingest":               laneSummary("ingest"),
		"writer_relief_workers_total": post.raw["roc_web_writer_relief_workers_total"],
		"writer_relief_workers_delta": metricDelta(post.raw, pre.raw, "roc_web_writer_relief_workers_total"),
		"transport": map[string]any{
			"jobs_high_water":                 post.raw["roc_web_transport_jobs_high_water"],
			"connections_high_water":          post.raw["roc_web_transport_connections_high_water"],
			"handler_jobs_admitted_delta":     metricDelta(post.raw, pre.raw, "roc_web_transport_handler_jobs_admitted_total"),
			"request_duration_count_delta":    reqCount,
			"request_duration_sum_ms_delta":   reqSumMs,
			"request_duration_mean_ms":        reqMeanMs,
			"request_duration_gt_10ms_delta":  gtBucket("10"),
			"request_duration_gt_25ms_delta":  gtBucket("25"),
			"request_duration_gt_50ms_delta":  gtBucket("50"),
			"request_duration_gt_100ms_delta": gtBucket("100"),
			"request_duration_buckets_delta":  reqBuckets,
		},
		"sqlite_files": map[string]int64{
			"db_bytes_live":        dbLive,
			"wal_bytes_live":       walLive,
			"shm_bytes_live":       shmLive,
			"db_bytes_after_stop":  dbPost,
			"wal_bytes_after_stop": walPost,
		},
	}
	if len(extraStorage) > 0 {
		out["storage_and_checkpoint_metrics"] = extraStorage
	}
	return out
}

func main() {
	rate := flag.Int("rate", 500, "offered requests per second")
	duration := flag.Int("seconds", 20, "measurement duration")
	binary := flag.String("server", "", "local approval queue executable")
	output := flag.String("output", "", "JSON receipt")
	pinCPU := flag.String("pin-cpu", "none", "pin only the owned server child to one available CPU on Linux: none, auto, or CPU id")
	synchronous := flag.String("synchronous", "", "SQLite WAL durability mode passed via ROC_WEB_DB_SYNCHRONOUS: FULL (default) or NORMAL")
	flag.Parse()
	syncMode, pragmaVal, syncErr := resolveSynchronousMode(*synchronous)
	if *binary == "" || *output == "" || *rate < 1 || *rate > 5000 || *duration < 1 || *duration > 120 || syncErr != nil {
		if syncErr != nil {
			fmt.Fprintf(os.Stderr, "%v\n", syncErr)
		} else {
			fmt.Fprintln(os.Stderr, "supply -server, -output, -synchronous (FULL|NORMAL) and bounded -rate (1..5000) / -seconds (1..120)")
		}
		os.Exit(2)
	}
	exe, err := validateLocalExecutable(*binary)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid server executable: %v\n", err)
		os.Exit(2)
	}
	work, err := os.MkdirTemp("", "roc-web-approval-measure-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(work)
	dbPath := filepath.Join(work, "queue.sqlite")

	child, pinInfo, err := resolveServerCommand(exe, *pinCPU)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cpu pinning setup failed: %v\n", err)
		os.Exit(2)
	}
	child.Env = overrideEnv(os.Environ(), map[string]string{
		"ROC_WEB_ADDRESS":        "127.0.0.1",
		"ROC_WEB_PORT":           "0",
		"ROC_WEB_METRICS":        "/_qualification/metrics",
		"ROC_WEB_DB":             dbPath,
		"ROC_WEB_DB_SYNCHRONOUS": syncMode,
		"APPROVALS_EDITOR_AUTH":  "fixture-editor",
		"APPROVALS_READER_AUTH":  "fixture-reader",
	})
	if preload := os.Getenv("RF_BENCH_PRELOAD"); preload != "" {
		child.Env = overrideEnv(child.Env, map[string]string{"LD_PRELOAD": preload})
	}
	out, err := child.StdoutPipe()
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

	scan := bufio.NewScanner(out)
	if !scan.Scan() {
		panic("no listener")
	}
	var port int
	if _, err = fmt.Sscanf(scan.Text(), "LISTEN %d", &port); err != nil {
		panic(err)
	}
	go func() {
		_, _ = io.Copy(io.Discard, out)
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

	address := fmt.Sprintf("http://127.0.0.1:%d", port)
	client := http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			MaxIdleConnsPerHost: 128,
			MaxConnsPerHost:     128,
			DisableCompression:  true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, _ := http.NewRequest("GET", address+"/", nil)
	req.Header.Set("Authorization", "fixture-editor")
	r, err := client.Do(req)
	if err != nil {
		panic(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	matches := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindSubmatch(b)
	if len(matches) < 2 {
		panic("no form token")
	}
	token := string(matches[1])

	var group sync.WaitGroup
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	total := *rate * (*duration)
	observed := make(chan result, total)
	var start time.Time
	var windowStartUnixNs int64
	execute := func(seq int, scheduled time.Time, dispatched time.Time, record bool) {
		goroutineStart := time.Now()
		write := seq%10 == 0
		method, path := "GET", "/"
		var data bytes.Buffer
		content := ""
		if write {
			method = "POST"
			path = "/approvals"
			w := multipart.NewWriter(&data)
			w.WriteField("csrf", token)
			w.WriteField("key", fmt.Sprintf("%032x", seq))
			w.WriteField("title", fmt.Sprintf("review %d", seq))
			f, _ := w.CreateFormFile("attachment", "sample.bin")
			f.Write([]byte("sample contents"))
			w.Close()
			content = w.FormDataContentType()
		}
		q, _ := http.NewRequest(method, address+path, &data)
		if write {
			q.Header.Set("Authorization", "fixture-editor")
			q.Header.Set("Content-Type", content)
		} else {
			q.Header.Set("Authorization", "fixture-reader")
		}
		var gotConnAt, firstByteAt time.Time
		var connReused bool
		if record {
			trace := &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) {
					if gotConnAt.IsZero() {
						gotConnAt = time.Now()
						connReused = info.Reused
					}
				},
				GotFirstResponseByte: func() {
					if firstByteAt.IsZero() {
						firstByteAt = time.Now()
					}
				},
			}
			q = q.WithContext(httptrace.WithClientTrace(q.Context(), trace))
		}
		var curInFlight int32
		if record {
			curInFlight = inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if curInFlight <= prev || maxInFlight.CompareAndSwap(prev, curInFlight) {
					break
				}
			}
		}
		reqStart := time.Now()
		resp, e := client.Do(q)
		status := 0
		if e == nil {
			_, e = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if e == nil {
				status = resp.StatusCode
			}
		}
		doneAt := time.Now()
		if record {
			inFlight.Add(-1)
			var connWait, ttfb time.Duration
			if !gotConnAt.IsZero() && gotConnAt.After(reqStart) {
				connWait = gotConnAt.Sub(reqStart)
			}
			if !firstByteAt.IsZero() && firstByteAt.After(reqStart) {
				ttfb = firstByteAt.Sub(reqStart)
			}
			schedOffsetNs := scheduled.Sub(start).Nanoseconds()
			observed <- result{
				seq:             seq,
				offsetNs:        schedOffsetNs,
				scheduledUnixNs: windowStartUnixNs + schedOffsetNs,
				startUnixNs:     windowStartUnixNs + reqStart.Sub(start).Nanoseconds(),
				endUnixNs:       windowStartUnixNs + doneAt.Sub(start).Nanoseconds(),
				latency:         doneAt.Sub(scheduled),
				pacerDelay:      dispatched.Sub(scheduled),
				launchDelay:     goroutineStart.Sub(scheduled),
				sendDelay:       reqStart.Sub(scheduled),
				connWait:        connWait,
				ttfb:            ttfb,
				httpRTT:         doneAt.Sub(reqStart),
				inFlightAtSend:  curInFlight,
				status:          status,
				write:           write,
				connReused:      connReused,
			}
		} else if write && status != 303 {
			panic(fmt.Sprintf("warmup write %d returned HTTP %d (expected 303)", seq, status))
		}
	}
	for i := 0; i < 1000; i += 10 {
		now := time.Now()
		execute(i, now, now, false)
	}
	preMetrics := fetchMetrics(&client, address)
	start = time.Now()
	windowStartUnixNs = start.UnixNano()
	for i := 0; i < total; i++ {
		scheduled := start.Add(time.Duration(int64(time.Second) * int64(i) / int64(*rate)))
		if wait := time.Until(scheduled); wait > 0 {
			time.Sleep(wait)
		}
		dispatched := time.Now()
		group.Add(1)
		go func(n int, sched, disp time.Time) {
			defer group.Done()
			execute(n+1000, sched, disp, true)
		}(i, scheduled, dispatched)
	}
	group.Wait()
	if rem := time.Until(start.Add(time.Duration(*duration) * time.Second)); rem > 0 {
		time.Sleep(rem)
	}
	elapsed := time.Since(start)
	windowEndUnixNs := windowStartUnixNs + elapsed.Nanoseconds()
	close(observed)
	client.CloseIdleConnections()
	postMetrics := fetchMetrics(&client, address)
	dbLive := statSize(dbPath)
	walLive := statSize(dbPath + "-wal")
	shmLive := statSize(dbPath + "-shm")
	serverState := stopChild()
	dbPost := statSize(dbPath)
	walPost := statSize(dbPath + "-wal")

	samples := make([]result, 0, total)
	readSamples := make([]result, 0, total)
	writeSamples := make([]result, 0, total/10+1)
	reads, writes, all := make([]float64, 0, total), make([]float64, 0, total/10+1), make([]float64, 0, total)
	errors, readErrors, writeErrors := 0, 0, 0
	reusedConns, newConns := 0, 0
	statusCounts := map[string]int{}

	type windowBuckets struct {
		all, reads, writes, launches, rtts []float64
		count, readCount, writeCount       int
		errors                             int
		maxInFlight                        int32
		totalGt25, rttGt25, launchGt10     int
	}
	winCount := *duration
	windows := make([]windowBuckets, winCount)

	for sample := range observed {
		samples = append(samples, sample)
		ms := durationMs(sample.latency)
		launchMs := durationMs(sample.launchDelay)
		rttMs := durationMs(sample.httpRTT)
		all = append(all, ms)
		statusCounts[strconv.Itoa(sample.status)]++
		if sample.connReused {
			reusedConns++
		} else {
			newConns++
		}
		sec := int(sample.offsetNs / int64(time.Second))
		if sec < 0 {
			sec = 0
		}
		if sec >= winCount {
			sec = winCount - 1
		}
		wb := &windows[sec]
		wb.count++
		wb.all = append(wb.all, ms)
		wb.launches = append(wb.launches, launchMs)
		wb.rtts = append(wb.rtts, rttMs)
		if sample.inFlightAtSend > wb.maxInFlight {
			wb.maxInFlight = sample.inFlightAtSend
		}
		if ms > 25 {
			wb.totalGt25++
		}
		if rttMs > 25 {
			wb.rttGt25++
		}
		if launchMs > 10 {
			wb.launchGt10++
		}
		if sample.write {
			writeSamples = append(writeSamples, sample)
			writes = append(writes, ms)
			wb.writeCount++
			wb.writes = append(wb.writes, ms)
			if sample.status != 303 {
				errors++
				writeErrors++
				wb.errors++
			}
		} else {
			readSamples = append(readSamples, sample)
			reads = append(reads, ms)
			wb.readCount++
			wb.reads = append(wb.reads, ms)
			if sample.status != 200 {
				errors++
				readErrors++
				wb.errors++
			}
		}
	}

	windowSummaries := make([]windowSummary, winCount)
	for i := 0; i < winCount; i++ {
		wb := &windows[i]
		winStart := windowStartUnixNs + int64(i)*int64(time.Second)
		winEnd := winStart + int64(time.Second)
		if i == winCount-1 && windowEndUnixNs > winEnd {
			winEnd = windowEndUnixNs
		}
		windowSummaries[i] = windowSummary{
			Second:       i,
			StartUnixNs:  winStart,
			EndUnixNs:    winEnd,
			Count:        wb.count,
			Reads:        wb.readCount,
			Writes:       wb.writeCount,
			Errors:       wb.errors,
			AllP50Ms:     roundMs(quantileOf(wb.all, 0.50)),
			AllP99Ms:     roundMs(quantileOf(wb.all, 0.99)),
			AllMaxMs:     roundMs(maxOf(wb.all)),
			ReadP99Ms:    roundMs(quantileOf(wb.reads, 0.99)),
			ReadMaxMs:    roundMs(maxOf(wb.reads)),
			WriteP99Ms:   roundMs(quantileOf(wb.writes, 0.99)),
			WriteMaxMs:   roundMs(maxOf(wb.writes)),
			LaunchP99Ms:  roundMs(quantileOf(wb.launches, 0.99)),
			LaunchMaxMs:  roundMs(maxOf(wb.launches)),
			RTTP99Ms:     roundMs(quantileOf(wb.rtts, 0.99)),
			RTTMaxMs:     roundMs(maxOf(wb.rtts)),
			MaxInFlight:  wb.maxInFlight,
			TotalGt25Ms:  wb.totalGt25,
			RTTGt25Ms:    wb.rttGt25,
			LaunchGt10Ms: wb.launchGt10,
		}
	}

	reuseRatio := 0.0
	if len(samples) > 0 {
		reuseRatio = float64(reusedConns) / float64(len(samples))
	}
	diagnostics := map[string]any{
		"latency_breakdown": map[string]any{
			"all":         buildMethodBreakdown(samples),
			"reads_get":   buildMethodBreakdown(readSamples),
			"writes_post": buildMethodBreakdown(writeSamples),
		},
		"connection_reuse": map[string]any{
			"reused":               reusedConns,
			"new":                  newConns,
			"reuse_ratio":          reuseRatio,
			"max_client_in_flight": maxInFlight.Load(),
		},
		"windows_1s": windowSummaries,
		"worst_samples": map[string]any{
			"overall_top_16":     selectTopSamples(samples, 16, nil, func(r result) time.Duration { return r.latency }),
			"reads_top_10":       selectTopSamples(samples, 10, func(r result) bool { return !r.write }, func(r result) time.Duration { return r.latency }),
			"writes_top_10":      selectTopSamples(samples, 10, func(r result) bool { return r.write }, func(r result) time.Duration { return r.latency }),
			"launch_delay_top_8": selectTopSamples(samples, 8, nil, func(r result) time.Duration { return r.launchDelay }),
		},
		"runtime_correlation": buildRuntimeCorrelation(preMetrics, postMetrics, dbLive, walLive, shmLive, dbPost, walPost),
	}

	quant := func(values []float64) map[string]float64 {
		sort.Float64s(values)
		get := func(x float64) float64 {
			if len(values) == 0 {
				return 0
			}
			return values[int(float64(len(values)-1)*x)]
		}
		return map[string]float64{"p50_ms": get(.5), "p95_ms": get(.95), "p99_ms": get(.99), "p999_ms": get(.999)}
	}
	receipt := map[string]any{
		"window_start_unix_ns": windowStartUnixNs, "window_end_unix_ns": windowEndUnixNs,
		"profile":                               fmt.Sprintf("approval queue, 90%% HTML reads and 10%% authenticated multipart writes, %s SQLite durability, 100 warm rows", syncMode),
		"loopback_only":                         "127.0.0.1",
		"sqlite_synchronous":                    syncMode,
		"sqlite_synchronous_env":                "ROC_WEB_DB_SYNCHRONOUS=" + syncMode,
		"sqlite_synchronous_pragma_value":       pragmaVal,
		"sqlite_synchronous_verified_by_writer": true,
		"sqlite_synchronous_configurable":       true,
		"os":                                    runtime.GOOS,
		"arch":                                  runtime.GOARCH,
		"kernel_release":                        readLinuxKernelRelease(),
		"cpu_model":                             readLinuxCPUModel(),
		"runtime_cpus":                          runtime.NumCPU(),
		"generator_cpu_pinned":                  false,
		"generator_cpus_allowed_list":           readProcCPUsAllowedList(0),
		"server_cpu_pin":                        pinInfo,
		"offered_rps":                           *rate,
		"seconds":                               *duration,
		"elapsed_seconds":                       elapsed.Seconds(),
		"requests":                              total,
		"read_count":                            len(reads),
		"write_count":                           len(writes),
		"achieved_rps":                          float64(total-errors) / elapsed.Seconds(),
		"errors":                                errors,
		"read_errors":                           readErrors,
		"write_errors":                          writeErrors,
		"status_counts":                         statusCounts,
		"writer_and_admission_metrics":          postMetrics.writer,
		"worker_override":                       os.Getenv("ROC_WEB_WORKERS"),
		"all":                                   quant(all),
		"reads":                                 quant(reads),
		"writes":                                quant(writes),
		"server":                                rusageSummary(serverState, elapsed.Seconds()),
		"diagnostics":                           diagnostics,
	}
	encoded, _ := json.MarshalIndent(receipt, "", "  ")
	if err = os.MkdirAll(filepath.Dir(*output), 0755); err != nil {
		panic(err)
	}
	if err = os.WriteFile(*output, append(encoded, '\n'), 0644); err != nil {
		panic(err)
	}
	fmt.Println(strings.TrimSpace(string(encoded)))
	if errors != 0 {
		fmt.Fprintf(os.Stderr, "workload returned %d unexpected HTTP outcome(s)\n", errors)
		os.Exit(1)
	}
}
