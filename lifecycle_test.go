package scimgateway

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/marcelom97/scimgateway/config"
	"github.com/marcelom97/scimgateway/internal/testutil"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// Start could not be stopped. Shutdown stops it gracefully, and Start then
// returns nil rather than http.ErrServerClosed
func TestShutdownStopsStart(t *testing.T) {
	port := freePort(t)
	gw := New(&config.Config{
		Gateway: config.GatewayConfig{BaseURL: "http://127.0.0.1", Port: port},
		Plugins: []config.PluginConfig{{Name: "p", Auth: &config.AuthConfig{Type: "none"}}},
	})
	gw.RegisterPlugin(testutil.NewMemoryPlugin("p"))

	done := make(chan error, 1)
	go func() { done <- gw.Start() }()

	url := "http://127.0.0.1:" + itoa(port) + "/p/Users"
	var resp *http.Response
	var err error
	for range 50 {
		if resp, err = http.Get(url); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("the server did not start: %v", err)
	}
	resp.Body.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := gw.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Start returned %v after Shutdown, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return after Shutdown")
	}
	if _, err := http.Get(url); err == nil {
		t.Error("the server still answers after Shutdown")
	}
}

func TestShutdownWithoutStart(t *testing.T) {
	if err := New(baseConfig()).Shutdown(context.Background()); err != nil {
		t.Errorf("Shutdown without Start: %v", err)
	}
}

func itoa(n int) string {
	return strconv.Itoa(n)
}
