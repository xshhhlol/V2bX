package panel

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/InazumaV/V2bX/conf"
	"github.com/vmihailenco/msgpack/v5"
)

type snapshotTransport struct {
	payload []byte
	mime    string
}

func (t *snapshotTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{Request: r, StatusCode: 200, Header: http.Header{"Content-Type": []string{t.mime}, "Etag": []string{"new"}}, Body: io.NopCloser(bytes.NewReader(t.payload)), ContentLength: int64(len(t.payload))}, nil
}

func snapshotClient(tb testing.TB) (*Client, *snapshotTransport) {
	tb.Helper()
	client, err := New(&conf.ApiConfig{APIHost: "http://127.0.0.1", NodeType: "anytls", NodeID: 1})
	if err != nil {
		tb.Fatal(err)
	}
	tr := &snapshotTransport{mime: "application/json"}
	client.client.SetTransport(tr)
	return client, tr
}

func TestCompleteSnapshots(t *testing.T) {
	c, tr := snapshotClient(t)
	for _, bad := range []string{`{}`, `{"users":null}`, `{"users":[{}]}`, `{"users":[]`, `{"users":[]}x`, `{"users":[{"id":1,"uuid":"a"}]`, `{"users":[],"users":[]}`} {
		tr.payload = []byte(bad)
		if _, e := c.GetUserList(); e == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	tr.payload = []byte(`{"users":[{"id":1,"uuid":"a","device_limit":null,"alive_ip":2}]}`)
	got, e := c.GetUserList()
	if e != nil || len(got) != 1 || got[0].AliveIP != 2 {
		t.Fatal(got, e)
	}
	tr.payload = []byte(`{"users":[]}`)
	if u, err := c.GetUserList(); err != nil || u == nil || len(u) > 0 {
		t.Fatal(u, err)
	}
	tr.mime = "application/x-msgpack"
	tr.payload, e = msgpack.Marshal(UserListBody{Users: []UserInfo{}})
	if e != nil {
		t.Fatal(e)
	}
	if u, err := c.GetUserList(); err != nil || u == nil || len(u) > 0 {
		t.Fatal(u, err)
	}
	tr.payload = append(tr.payload, 0)
	if _, e = c.GetUserList(); e == nil {
		t.Fatal("accepted trailing msgpack")
	}
	if c.userEtag != "" {
		t.Fatal("acknowledged uncommitted users")
	}
	c.ConfirmUsers()
	if c.userEtag != "new" {
		t.Fatal("missing ETag")
	}
}

func BenchmarkPanelUserSnapshot5000(b *testing.B) {
	c, tr := snapshotClient(b)
	var w bytes.Buffer
	w.WriteString(`{"users":[`)
	for i := 1; i <= 5000; i++ {
		if i > 1 {
			w.WriteByte(',')
		}
		fmt.Fprintf(&w, `{"id":%d,"uuid":"c0ffee00-0000-4000-8000-%012d","device_limit":3,"speed_limit":60,"alive_ip":1}`, i, i)
	}
	w.WriteString("]}")
	tr.payload = w.Bytes()
	b.ReportAllocs()
	for b.Loop() {
		users, e := c.GetUserList()
		if e != nil || len(users) != 5000 || users[4999].Id != 5000 || users[1].DeviceLimit != 3 {
			b.Fatal(e)
		}
	}
}

func TestRedactRetryURL(t *testing.T) {
	l := panelLogger{token: "local/test"}
	if got := l.message("retry %v then %v", "?token=local%2Ftest", "local/test"); got != "retry ?token=[redacted] then [redacted]" {
		t.Fatal("URL token visible")
	}
}
