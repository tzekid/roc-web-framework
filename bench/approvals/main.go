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

func main() {
	rate := flag.Int("rate", 500, "offered requests per second")
	duration := flag.Int("seconds", 20, "measurement duration")
	binary := flag.String("server", "", "local approval queue executable")
	output := flag.String("output", "", "JSON receipt")
	flag.Parse()
	if *binary == "" || *output == "" || *rate < 1 || *rate > 5000 || *duration < 1 || *duration > 120 {
		panic("supply server, output and bounded rate/duration")
	}
	work, err := os.MkdirTemp("", "roc-web-approval-measure-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(work)
	exe, err := filepath.Abs(*binary)
	if err != nil {
		panic(err)
	}
	child := exec.Command(exe)
	child.Env = append(os.Environ(), "ROC_WEB_ADDRESS=127.0.0.1", "ROC_WEB_PORT=0", "ROC_WEB_DB="+filepath.Join(work, "queue.sqlite"), "APPROVALS_EDITOR_AUTH=fixture-editor", "APPROVALS_READER_AUTH=fixture-reader")
	out, err := child.StdoutPipe()
	if err != nil {
		panic(err)
	}
	child.Stderr = os.Stderr
	if err = child.Start(); err != nil {
		panic(err)
	}
	defer func() { child.Process.Signal(syscall.SIGTERM); child.Wait() }()
	scan := bufio.NewScanner(out)
	if !scan.Scan() {
		panic("no listener")
	}
	var port int
	if _, err = fmt.Sscanf(scan.Text(), "LISTEN %d", &port); err != nil {
		panic(err)
	}
	address := fmt.Sprintf("http://127.0.0.1:%d", port)
	client := http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 128, MaxConnsPerHost: 128, DisableCompression: true}, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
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
	elapsed := time.Since(start)
	close(observed)
	reads, writes, all := []float64{}, []float64{}, []float64{}
	errors := 0
	for sample := range observed {
		ms := float64(sample.latency) / float64(time.Millisecond)
		all = append(all, ms)
		if sample.write {
			writes = append(writes, ms)
			if sample.status != 303 {
				errors++
			}
		} else {
			reads = append(reads, ms)
			if sample.status != 200 {
				errors++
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
	receipt := map[string]any{"profile": "approval queue, 90% HTML reads and 10% authenticated multipart writes, FULL SQLite durability, 100 warm rows", "os": runtime.GOOS, "arch": runtime.GOARCH, "runtime_cpus": runtime.NumCPU(), "offered_rps": *rate, "seconds": *duration, "requests": total, "achieved_rps": float64(total-errors) / elapsed.Seconds(), "errors": errors, "all": quant(all), "reads": quant(reads), "writes": quant(writes)}
	encoded, _ := json.MarshalIndent(receipt, "", "  ")
	if err = os.WriteFile(*output, append(encoded, '\n'), 0644); err != nil {
		panic(err)
	}
	fmt.Println(strings.TrimSpace(string(encoded)))
	if errors != 0 {
		panic("workload returned an unexpected HTTP outcome")
	}
}
