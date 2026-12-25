package scimgateway_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// slowStore takes its time, and says when its request was cancelled
type slowStore struct {
	scim.Store[scim.User]
	delay time.Duration
}

func (s slowStore) Create(ctx context.Context, u *scim.User, o scim.CreateOptions) (*scim.User, error) {
	select {
	case <-time.After(s.delay):
	case <-ctx.Done():
		return nil, fmt.Errorf("cancelled: %w", ctx.Err())
	}
	return s.Store.Create(ctx, u, o)
}

func timedGateway(t *testing.T, limit, delay time.Duration, logs io.Writer) http.Handler {
	t.Helper()
	b := scimtest.NewMemoryBackend().Backend()
	b.Users = slowStore{b.Users, delay}
	if logs == nil {
		logs = io.Discard
	}
	gw, err := scimgateway.New(scimgateway.Options{BaseURL: "https://id.example.com", Logger: slog.New(slog.NewTextHandler(logs, nil)), Limits: scimgateway.Limits{BodyReadTimeout: limit}})
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Mount("hr", b, auth.Bearer("a-long-enough-token")); err != nil {
		t.Fatal(err)
	}
	return gw
}

// dial sends the raw request and returns the status of the answer, how long
// it took, and the connection
func dial(t *testing.T, srv *httptest.Server, raw string) (int, time.Duration, net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	_, _ = io.WriteString(conn, raw)
	r := bufio.NewReader(conn)
	status := answer(t, r)
	return status, time.Since(start), conn, r
}

func answer(t *testing.T, r *bufio.Reader) int {
	t.Helper()
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Errorf("no answer: %v", err)
		return 0
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

const (
	authorized = "Host: x\r\nAuthorization: Bearer a-long-enough-token\r\n"
	complete   = `{"userName":"ann"}`
)

// A client that sends its body slowly, or stops, holds a connection and a
// goroutine only for Limits.BodyReadTimeout: with or without credentials,
// whatever it asks for and however it frames the body.
func TestSlowBodies(t *testing.T) {
	srv := httptest.NewServer(timedGateway(t, 150*time.Millisecond, 0, nil))
	t.Cleanup(srv.Close) // after the parallel subtests
	for name, c := range map[string]struct {
		raw    string
		status int
	}{
		"stops":               {"POST /hr/Users HTTP/1.1\r\n" + authorized + "Content-Length: 100\r\n\r\n{\"userName\":", 408},
		"sends nothing":       {"PATCH /hr/Users/1 HTTP/1.1\r\n" + authorized + "Content-Length: 100\r\n\r\n", 408},
		"chunked":             {"POST /hr/Users HTTP/1.1\r\n" + authorized + "Transfer-Encoding: chunked\r\n\r\n5\r\n{\"use\r\n", 408},
		"bulk":                {"POST /hr/Bulk HTTP/1.1\r\n" + authorized + "Content-Length: 100\r\n\r\n{", 408},
		"search":              {"POST /hr/.search HTTP/1.1\r\n" + authorized + "Content-Length: 100\r\n\r\n{", 408},
		"no credentials":      {"POST /hr/Users HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{", 401},
		"no such mount":       {"POST /nothing/Users HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{", 404},
		"a body nobody reads": {"GET /hr/ServiceProviderConfig HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{", 200},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			status, took, _, r := dial(t, srv, c.raw)
			if status != c.status || took > 2*time.Second {
				t.Errorf("%d after %v, want %d after 150ms", status, took, c.status)
			}
			if _, err := r.ReadByte(); err != io.EOF {
				t.Errorf("the connection is still open: %v", err)
			}
		})
	}
}

// The limit is on the client, not on the backend: it ends with the body
func TestASlowStoreIsNotCancelled(t *testing.T) {
	srv := httptest.NewUnstartedServer(timedGateway(t, 100*time.Millisecond, 400*time.Millisecond, nil))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	plain := httptest.NewServer(srv.Config.Handler)
	defer plain.Close()

	post := "POST /hr/Users HTTP/1.1\r\n" + authorized + fmt.Sprintf("Content-Length: %d\r\n\r\n", len(complete)) + complete
	status, took, conn, r := dial(t, plain, post)
	if status != 201 || took < 400*time.Millisecond {
		t.Errorf("HTTP/1.1: %d after %v", status, took)
	}
	time.Sleep(200 * time.Millisecond) // nor does the limit outlive its request
	if _, err := io.WriteString(conn, "GET /hr/Users HTTP/1.1\r\n"+authorized+"\r\n"); err != nil {
		t.Error(err)
	}
	if status := answer(t, r); status != 200 {
		t.Errorf("the next request on the connection: %d", status)
	}

	send := func(body io.Reader) *http.Response {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL+"/hr/Users", body)
		req.Header.Set("Authorization", "Bearer a-long-enough-token")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp
	}
	if resp := send(strings.NewReader(`{"userName":"eve"}`)); resp.StatusCode != 201 || resp.ProtoMajor != 2 {
		t.Errorf("%s: %d", resp.Proto, resp.StatusCode)
	}
	stuck, w := io.Pipe()
	defer func() { _ = w.Close() }()
	go func() { _, _ = io.WriteString(w, `{"userName":`) }()
	if resp := send(stuck); resp.StatusCode != 408 {
		t.Errorf("%s with a slow body: %d", resp.Proto, resp.StatusCode)
	}
}

// A shorter ReadTimeout of the application's own server stays in force
func TestTheServersOwnReadTimeoutIsKept(t *testing.T) {
	srv := httptest.NewUnstartedServer(timedGateway(t, 5*time.Second, 0, nil))
	srv.Config.ReadTimeout = 200 * time.Millisecond
	srv.Start()
	defer srv.Close()
	status, took, _, _ := dial(t, srv, "POST /hr/Users HTTP/1.1\r\n"+authorized+"Content-Length: 100\r\n\r\n{")
	if status != 408 || took > 2*time.Second {
		t.Errorf("%d after %v", status, took)
	}
}

// Middleware that hides the connection switches the limit off. The gateway
// says so, once, and says what to do.
func TestMiddlewareThatHidesTheConnection(t *testing.T) {
	var logs bytes.Buffer
	gw := timedGateway(t, 0, 0, &logs)
	type hidden struct{ http.ResponseWriter }
	for _, u := range []string{"ann", "bob"} {
		r := httptest.NewRequest("POST", "/hr/Users", strings.NewReader(`{"userName":"`+u+`"}`))
		r.Header.Set("Authorization", "Bearer a-long-enough-token")
		w := httptest.NewRecorder()
		if gw.ServeHTTP(hidden{w}, r); w.Code != 201 {
			t.Errorf("%d %s", w.Code, w.Body)
		}
	}
	if n := strings.Count(logs.String(), "BodyReadTimeout"); n != 1 || !strings.Contains(logs.String(), "Unwrap") {
		t.Errorf("logged %d times: %s", n, &logs)
	}
}
