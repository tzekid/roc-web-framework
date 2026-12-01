// Run inside a Linux guest with CPUID masked to the original x86-64 ISA.
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	cpu, e := os.ReadFile("/proc/cpuinfo")
	if e != nil || strings.Contains(" "+string(cpu)+" ", " avx2 ") {
		panic("missing CPU evidence or unexpected AVX2")
	}
	cmd := exec.Command("/app")
	cmd.Env = []string{"ROC_WEB_ADDRESS=127.0.0.1", "ROC_WEB_PORT=0"}
	cmd.Stderr = os.Stderr
	out, e := cmd.StdoutPipe()
	if e != nil {
		panic(e)
	}
	if e = cmd.Start(); e != nil {
		panic(e)
	}
	defer cmd.Process.Kill()
	lines := bufio.NewScanner(out)
	if !lines.Scan() {
		panic("no listener")
	}
	var port int
	if _, e = fmt.Sscanf(lines.Text(), "LISTEN %d", &port); e != nil {
		panic(e)
	}
	addr := fmt.Sprintf("http://127.0.0.1:%d", port)
	c := http.Client{Timeout: 10 * time.Second}
	var group sync.WaitGroup
	errors := make(chan error, 8)
	for i := 0; i < 8; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for j := 0; j < 5; j++ {
				r, e := c.Get(addr + "/")
				if e != nil {
					errors <- e
					return
				}
				b, e := io.ReadAll(r.Body)
				r.Body.Close()
				if e != nil || r.StatusCode != 200 || string(b) != "Hello from Roc!" {
					errors <- fmt.Errorf("GET returned %d %q", r.StatusCode, b)
					return
				}
				binary := bytes.Repeat([]byte{0, 255, 1, 128}, 1024)
				r, e = c.Post(addr+"/echo", "application/octet-stream", bytes.NewReader(binary))
				if e != nil {
					errors <- e
					return
				}
				b, e = io.ReadAll(r.Body)
				r.Body.Close()
				if e != nil || r.StatusCode != 200 || !bytes.Equal(b, binary) {
					errors <- fmt.Errorf("binary echo mismatch")
					return
				}
				r, e = c.Get(addr + "/missing")
				if e != nil {
					errors <- e
					return
				}
				io.Copy(io.Discard, r.Body)
				r.Body.Close()
				if r.StatusCode != 404 {
					errors <- fmt.Errorf("unexpected 404 response: %d", r.StatusCode)
					return
				}
			}
		}()
	}
	group.Wait()
	close(errors)
	for err := range errors {
		panic(err)
	}
	fmt.Println("Guest completed 120 requests; sending SIGTERM.")
	if e = cmd.Process.Signal(syscall.SIGTERM); e != nil {
		panic(e)
	}
	if e = cmd.Wait(); e != nil {
		panic(e)
	}
	fmt.Println("ROC_BASELINE_PASS")
}
