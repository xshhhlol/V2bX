package hy2

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	"go.uber.org/zap"
)

func TestHy2MasqueradeNodeLifecycle(t *testing.T) {
	// Bind temporary local addresses so the second TCP binding can be made to
	// fail predictably, then reuse both ports across several node reloads.
	reserve := func() net.Listener {
		t.Helper()
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	https, plain := reserve(), reserve()
	tlsAddr, httpAddr := https.Addr().String(), plain.Addr().String()
	https.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := udp.LocalAddr().(*net.UDPAddr).Port
	udp.Close()
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	certs := httptest.NewTLSServer(http.NotFoundHandler())
	certs.Close()
	cert := certs.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	opts := &conf.Options{ListenIP: "127.0.0.1", CertConfig: &conf.CertConfig{
		CertMode: "file",
		CertFile: write("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})),
		KeyFile:  write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
	}}
	setConfig := func(extra string) {
		opts.Hysteria2ConfigPath = write("server.yaml", []byte(fmt.Sprintf("masquerade:\n  type: string\n  listenHTTPS: %s\n  listenHTTP: %s\n  string:\n    statusCode: 201\n    content: welcome\n%s", tlsAddr, httpAddr, extra)))
	}
	info := &panel.NodeInfo{Common: &panel.CommonNode{ServerPort: port}, Hysteria2: &panel.Hysteria2Node{}}
	h := &Hysteria2{Hy2nodes: make(map[string]Hysteria2node), Logger: zap.NewNop()}
	defer h.Close()
	const tag = "masq"
	setConfig("")
	if err := h.AddNode(tag, info, opts); err == nil {
		t.Fatal("port conflict did not fail synchronously")
	}
	plain.Close()
	setConfig("udpIdleTimeout: 1s\n")
	if err := h.AddNode(tag, info, opts); err == nil {
		t.Fatal("invalid QUIC config accepted")
	}
	setConfig("")
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}
	c := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	defer c.CloseIdleConnections()
	for i := range 4 {
		if err := h.AddNode(tag, info, opts); err != nil {
			t.Fatalf("reload %d: %v", i, err)
		}
		if i%2 == 0 {
			for _, url := range []string{"http://" + httpAddr + "/", "https://" + tlsAddr + "/"} {
				resp, err := c.Get(url)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || string(body) != "welcome" || resp.StatusCode != 201 || resp.Header.Get("Alt-Svc") != fmt.Sprintf(`h3=":%d"; ma=2592000`, port) {
					t.Fatalf("invalid masquerade response %s: %s %s %v", url, resp.Status, body, err)
				}
			}
		}
		if err := h.DelNode(tag); err != nil {
			t.Fatal(err)
		}
	}
	for _, addr := range []string{httpAddr, tlsAddr} {
		l, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		l.Close()
	}
}
