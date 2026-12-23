package sing

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	vCore "github.com/InazumaV/V2bX/core"
	"github.com/InazumaV/V2bX/limiter"
	anytls "github.com/sagernet/sing-anytls"
	M "github.com/sagernet/sing/common/metadata"
)

func scaleUsers(t *testing.T) []panel.UserInfo {
	t.Helper()
	if os.Getenv("V2BX_SCALE_TEST") != "1" {
		t.Skip("set V2BX_SCALE_TEST=1 to run the loopback load test")
	}
	users := make([]panel.UserInfo, 5000)
	for i := range users {
		users[i] = panel.UserInfo{Id: i + 1, Uuid: fmt.Sprintf("c0ffee00-0000-4000-8000-%012d", i+1)}
	}
	return users
}

// Measure allocations across the whole loopback process, including clients
// and echo servers. Keep both samples outside the timed transfer.
func scaleAllocations(t *testing.T) func() {
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	return func() {
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		t.Logf("transfer allocations=%.2f MiB GCs=%d", float64(after.TotalAlloc-before.TotalAlloc)/(1<<20), after.NumGC-before.NumGC)
	}
}

// TestAnyTLSScale runs on loopback only. Opt in because both sides of 500
// proxy sessions and the echo server need a high file descriptor limit.
func TestAnyTLSScale(t *testing.T) {
	const tag = "anytls-scale"
	const active = 500
	users := scaleUsers(t)
	cert, key := writeTestCertificate(t)
	echo := M.ParseSocksaddr(startEchoServer(t))
	port := freeTCPPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	limiter.Init()
	defer limiter.DeleteLimiter(tag)
	sc := conf.NewSingConfig()
	sc.LogConfig.Level = "error"
	// Use the configured regex list when comparing a deployment's route rules.
	var rules []string
	if path := os.Getenv("V2BX_SCALE_REGEX"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(data, &rules); err != nil {
			t.Fatal(err)
		}
	} else {
		rules = []string{"blocked[0-9]+[.]invalid$"}
	}
	expressions, err := json.Marshal(rules)
	if err != nil {
		t.Fatal(err)
	}
	sc.OriginalPath = filepath.Join(t.TempDir(), "origin.json")
	if err = os.WriteFile(sc.OriginalPath, []byte(fmt.Sprintf(`{"route":{"rules":[{"action":"sniff"},{"domain_regex":%s,"action":"reject"}]}}`, expressions)), 0600); err != nil {
		t.Fatal(err)
	}
	core, err := New(&conf.CoreConfig{Type: "sing", SingConfig: sc})
	if err != nil {
		t.Fatal(err)
	}
	s := core.(*Sing)
	if err = s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	opts := conf.Options{}
	if err = json.Unmarshal([]byte(fmt.Sprintf(`{"Core":"sing","ListenIP":"127.0.0.1","CertConfig":{"CertMode":"file","CertFile":%q,"KeyFile":%q}}`, cert, key)), &opts); err != nil {
		t.Fatal(err)
	}
	info := &panel.NodeInfo{Type: "anytls", Security: panel.Tls, Common: &panel.CommonNode{ServerPort: port}, AnyTls: &panel.AnyTlsNode{}}
	if err = s.AddNode(tag, info, &opts); err != nil {
		t.Fatal(err)
	}
	defer s.DelNode(tag)
	l := limiter.AddLimiter(tag, &conf.LimitConfig{}, users, nil)
	if err = l.UpdateRule(&panel.Rules{Regexp: []string{"blocked.invalid"}}); err != nil {
		t.Fatal(err)
	}
	add := func(list []panel.UserInfo) {
		if _, err := s.AddUsers(&vCore.AddUsersParams{Tag: tag, Users: list, NodeInfo: info}); err != nil {
			t.Fatal(err)
		}
	}
	add(users)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dialer := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}} // self-signed loopback only
	clients := make([]*anytls.Client, active)
	conns := make([]net.Conn, active)
	defer func() {
		for i, c := range clients {
			if conns[i] != nil {
				conns[i].Close()
			}
			if c != nil {
				c.Close()
			}
		}
	}()
	for i := range clients {
		clients[i], err = anytls.NewClient(anytls.ClientOptions{Password: users[i].Uuid, DialOut: func(ctx context.Context) (net.Conn, error) { return dialer.DialContext(ctx, "tcp", addr) }})
		if err != nil {
			t.Fatal(err)
		}
	}
	run := func(work func(i int) error) time.Duration {
		var wg sync.WaitGroup
		ready := make(chan struct{})
		for i := range active {
			wg.Go(func() {
				<-ready
				if err := work(i); err != nil {
					t.Errorf("client %d: %v", i, err)
				}
			})
		}
		start := time.Now()
		close(ready)
		wg.Wait()
		if t.Failed() {
			t.FailNow()
		}
		return time.Since(start)
	}
	exchange := func(c net.Conn, send, recv []byte) error {
		if _, e := c.Write(send); e != nil {
			return e
		}
		if _, e := io.ReadFull(c, recv); e != nil {
			return e
		}
		if !bytes.Equal(send, recv) {
			return fmt.Errorf("echo mismatch")
		}
		return nil
	}
	var headerBytes [active]int64
	connectTime := run(func(i int) error {
		c, e := clients[i].DialContext(ctx, echo)
		if e != nil {
			return e
		}
		conns[i] = c
		deadline, _ := ctx.Deadline()
		if e = c.SetDeadline(deadline); e != nil {
			return e
		}
		req := []byte(fmt.Sprintf("GET / HTTP/1.1\r\nHost: media%d.example.net\r\n\r\n", i%50))
		headerBytes[i] = int64(len(req))
		return exchange(c, req, make([]byte, len(req)))
	})
	// Churn only unrelated accounts. Existing sessions must continue to work.
	removed := users[len(users)-100:]
	if err = s.DelUsers(removed, tag, info); err != nil {
		t.Fatal(err)
	}
	l.UpdateUser(tag, nil, removed)
	add(removed)
	l.UpdateUser(tag, removed, nil)
	report := scaleAllocations(t)
	const rounds = 32
	times := make([]time.Duration, active*rounds)
	run(func(i int) error {
		p := bytes.Repeat([]byte{byte(i)}, 256)
		reply := make([]byte, len(p))
		for j := range rounds {
			start := time.Now()
			if e := exchange(conns[i], p, reply); e != nil {
				return e
			}
			times[i*rounds+j] = time.Since(start)
		}
		return nil
	})
	slices.Sort(times)
	const size = 32 * 1024
	elapsed := run(func(i int) error {
		block := bytes.Repeat([]byte{byte(i)}, size)
		reply := make([]byte, len(block))
		for j := range rounds {
			block[0] = byte(j)
			if e := exchange(conns[i], block, reply); e != nil {
				return e
			}
		}
		return nil
	})
	report()
	t.Logf("%d/%d users, connect=%s, 256B echo p50=%s p95=%s, 32KiB echo %.1f MiB/s per direction", active, len(users), connectTime, times[len(times)/2], times[len(times)*95/100], float64(active*rounds*size)/(1<<20)/elapsed.Seconds())
	// The last write can finish on the client before the accounting callback runs.
	for deadline := time.Now().Add(3 * time.Second); ; {
		traffic, e := s.GetUserTrafficSlice(tag, false)
		if e != nil {
			t.Fatal(e)
		}
		seen := make(map[int]bool, active)
		for _, v := range traffic {
			if v.UID < 1 || v.UID > active {
				t.Fatalf("unexpected user %d", v.UID)
			}
			want := headerBytes[v.UID-1] + rounds*(256+size)
			if v.Upload == want && v.Download == want {
				seen[v.UID] = true
			} else if time.Now().After(deadline) {
				t.Fatalf("user %d up=%d down=%d, want %d per direction", v.UID, v.Upload, v.Download, want)
			}
		}
		if len(seen) == active {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("traffic accounted for %d/%d users", len(seen), active)
		}
		time.Sleep(time.Millisecond * 10)
	}
}
