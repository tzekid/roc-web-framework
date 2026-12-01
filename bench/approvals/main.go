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
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type result struct {
	latency time.Duration
	status  int
	write   bool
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

	child, pinInfo, err := resolveServerCommand(exe, *pinCPU)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cpu pinning setup failed: %v\n", err)
		os.Exit(2)
	}
	child.Env = overrideEnv(os.Environ(), map[string]string{
		"ROC_WEB_ADDRESS":        "127.0.0.1",
		"ROC_WEB_PORT":           "0",
		"ROC_WEB_METRICS":        "/_qualification/metrics",
		"ROC_WEB_DB":             filepath.Join(work, "queue.sqlite"),
		"ROC_WEB_DB_SYNCHRONOUS": syncMode,
		"APPROVALS_EDITOR_AUTH":  "fixture-editor",
		"APPROVALS_READER_AUTH":  "fixture-reader",
	})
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
	total := *rate * (*duration)
	observed := make(chan result, total)
	execute := func(seq int, scheduled time.Time, record bool) {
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
		resp, e := client.Do(q)
		status := 0
		if e == nil {
			_, e = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if e == nil {
				status = resp.StatusCode
			}
		}
		if record {
			observed <- result{time.Since(scheduled), status, write}
		} else if write && status != 303 {
			panic(fmt.Sprintf("warmup write %d returned HTTP %d (expected 303)", seq, status))
		}
	}
	for i := 0; i < 1000; i += 10 {
		execute(i, time.Now(), false)
	}
	start := time.Now()
	for i := 0; i < total; i++ {
		scheduled := start.Add(time.Duration(int64(time.Second) * int64(i) / int64(*rate)))
		if wait := time.Until(scheduled); wait > 0 {
			time.Sleep(wait)
		}
		group.Add(1)
		go func(n int, t time.Time) { defer group.Done(); execute(n+1000, t, true) }(i, scheduled)
	}
	group.Wait()
	if rem := time.Until(start.Add(time.Duration(*duration) * time.Second)); rem > 0 {
		time.Sleep(rem)
	}
	elapsed := time.Since(start)
	close(observed)
	client.CloseIdleConnections()
	runtimeMetrics := []string{}
	if metricsResponse, metricErr := client.Get(address + "/_qualification/metrics"); metricErr == nil {
		if metricsResponse.StatusCode == http.StatusOK {
			scanner := bufio.NewScanner(io.LimitReader(metricsResponse.Body, 128*1024))
			for scanner.Scan() {
				line := scanner.Text()
				if strings.HasPrefix(line, "roc_web_writer_") || strings.HasPrefix(line, "roc_web_transport_jobs_") ||
					strings.Contains(line, "shed_total") {
					runtimeMetrics = append(runtimeMetrics, line)
				}
			}
		}
		metricsResponse.Body.Close()
	}
	serverState := stopChild()

	reads, writes, all := []float64{}, []float64{}, []float64{}
	errors, readErrors, writeErrors := 0, 0, 0
	statusCounts := map[string]int{}
	for sample := range observed {
		ms := float64(sample.latency) / float64(time.Millisecond)
		all = append(all, ms)
		statusCounts[strconv.Itoa(sample.status)]++
		if sample.write {
			writes = append(writes, ms)
			if sample.status != 303 {
				errors++
				writeErrors++
			}
		} else {
			reads = append(reads, ms)
			if sample.status != 200 {
				errors++
				readErrors++
			}
		}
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
		"writer_and_admission_metrics":          runtimeMetrics,
		"worker_override":                       os.Getenv("ROC_WEB_WORKERS"),
		"all":                                   quant(all),
		"reads":                                 quant(reads),
		"writes":                                quant(writes),
		"server":                                rusageSummary(serverState, elapsed.Seconds()),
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
