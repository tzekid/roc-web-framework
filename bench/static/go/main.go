package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	fmt.Printf("LISTEN %d\n", listener.Addr().(*net.TCPAddr).Port)
	server := &http.Server{Handler: http.StripPrefix("/assets/", http.FileServer(http.Dir(os.Args[1]))), ReadHeaderTimeout: 5 * time.Second}
	if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
		panic(err)
	}
}
