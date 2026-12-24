package hy2

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/correctnet"
	"go.uber.org/zap"
)

// Hysteria v2.14.1 extras/masq/server.go owns listeners inside ListenAndServe.
// A reloadable node needs explicit handles for rollback, replacement and Close.
// Bind all sockets before starting any goroutine or publishing the node.
type masqListeners struct {
	endpoints []masqEndpoint
	once      sync.Once
	err       error
}

type masqEndpoint struct {
	server   *http.Server
	listener net.Listener
}

func (n *Hysteria2node) bindMasquerade(c *serverConfig, config *server.TLSConfig, conn net.PacketConn, handler http.Handler) (io.Closer, error) {
	m := c.Masquerade
	if m.ListenHTTPS == "" {
		if m.ListenHTTP != "" {
			return nil, fmt.Errorf("masquerade.listenHTTPS having only HTTP server without HTTPS is not supported")
		}
		return nil, nil
	}
	tcp := &masqListeners{}
	altSvc := fmt.Sprintf(`h3=":%d"; ma=2592000`, extractPortFromAddr(conn.LocalAddr().String()))
	logged := &masqHandlerLogWrapper{H: handler, Logger: n.Logger}
	tcpHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writer := masqAltSvcWriter{ResponseWriter: w, value: altSvc}
		// As in extras/masq, advertise support for WebSocket upgrades only
		// when the underlying protocol actually allows hijacking.
		if hj, ok := w.(http.Hijacker); ok {
			logged.ServeHTTP(struct {
				*masqAltSvcWriter
				http.Hijacker
			}{&writer, hj}, r)
		} else {
			logged.ServeHTTP(&writer, r)
		}
	})
	tlsListener, err := correctnet.Listen("tcp", m.ListenHTTPS)
	if err != nil {
		return nil, fmt.Errorf("masquerade.listenHTTPS: %w", err)
	}
	tcp.endpoints = append(tcp.endpoints, masqEndpoint{
		server:   &http.Server{Handler: tcpHandler, TLSConfig: &tls.Config{Certificates: config.Certificates, GetCertificate: config.GetCertificate}},
		listener: tlsListener,
	})
	if m.ListenHTTP != "" {
		listener, err := correctnet.Listen("tcp", m.ListenHTTP)
		if err != nil {
			_ = tcp.Close()
			return nil, fmt.Errorf("masquerade.listenHTTP: %w", err)
		}
		handler := tcpHandler
		if m.ForceHTTPS {
			port := extractPortFromAddr(tlsListener.Addr().String())
			handler = func(w http.ResponseWriter, r *http.Request) {
				host := r.Host
				if port != 0 && port != 443 {
					host = fmt.Sprintf("%s:%d", host, port)
				}
				http.Redirect(w, r, "https://"+host+r.RequestURI, http.StatusMovedPermanently)
			}
		}
		tcp.endpoints = append(tcp.endpoints, masqEndpoint{server: &http.Server{Handler: handler}, listener: listener})
	}
	return tcp, nil
}

func (m *masqListeners) serve(logger *zap.Logger) {
	for _, endpoint := range m.endpoints {
		go func() {
			var err error
			if endpoint.server.TLSConfig != nil {
				err = endpoint.server.ServeTLS(endpoint.listener, "", "")
			} else {
				err = endpoint.server.Serve(endpoint.listener)
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				logger.Error("masquerade listener stopped", zap.String("listen", endpoint.listener.Addr().String()), zap.Error(err))
			}
		}()
	}
}

func (m *masqListeners) Close() error {
	m.once.Do(func() {
		for _, endpoint := range m.endpoints {
			m.err = errors.Join(m.err, endpoint.server.Close())
			// Serve may not have started when validation fails or a node
			// is removed immediately after creation.
			if err := endpoint.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				m.err = errors.Join(m.err, err)
			}
		}
	})
	return m.err
}

type masqAltSvcWriter struct {
	http.ResponseWriter
	value string
}

func (w *masqAltSvcWriter) WriteHeader(status int) {
	w.Header().Set("Alt-Svc", w.value)
	w.ResponseWriter.WriteHeader(status)
}
