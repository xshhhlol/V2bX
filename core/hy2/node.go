package hy2

import (
	"fmt"
	"strings"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	"github.com/apernet/hysteria/core/v2/server"
	"github.com/spf13/viper"
	"go.uber.org/zap"
)

type Hysteria2node struct {
	Hy2server     server.Server
	Tag           string
	Logger        *zap.Logger
	EventLogger   server.EventLogger
	TrafficLogger server.TrafficLogger
}

func (h *Hysteria2) AddNode(tag string, info *panel.NodeInfo, config *conf.Options) error {
	var c serverConfig
	v := viper.New()
	if len(config.Hysteria2ConfigPath) != 0 {
		v.SetConfigFile(config.Hysteria2ConfigPath)
		if err := v.ReadInConfig(); err != nil {
			return err
		}
		if err := v.Unmarshal(&c); err != nil {
			return err
		}
	}
	traffic := &HookServer{
		Tag:                   tag,
		logger:                h.Logger,
		ReportMinTrafficBytes: config.ReportMinTraffic * 1024,
	}
	n := Hysteria2node{
		Tag:    tag,
		Logger: h.Logger,
		EventLogger: &serverLogger{
			sessionAdmission: true,
			Tag:              tag,
			logger:           h.Logger,
		},
		TrafficLogger: traffic,
	}

	hyconfig, err := n.getHyConfig(info, config, &c)
	if err != nil {
		return err
	}
	hyconfig.Authenticator = traffic
	s, err := server.NewServer(hyconfig)
	if err != nil {
		_ = hyconfig.Conn.Close()
		if hyconfig.Cleanup != nil {
			_ = hyconfig.Cleanup.Close()
		}
		return err
	}
	n.Hy2server = s
	h.nodesMu.Lock()
	if _, exists := h.Hy2nodes[tag]; exists {
		h.nodesMu.Unlock()
		_ = s.Close()
		return fmt.Errorf("hy2 node %q already exists", tag)
	}
	if tcp, ok := hyconfig.Cleanup.(*masqListeners); ok {
		tcp.serve(n.Logger)
	}
	h.Hy2nodes[tag] = n
	h.nodesMu.Unlock()
	go func() {
		if err := s.Serve(); err != nil {
			if !strings.Contains(err.Error(), "quic: server closed") {
				h.Logger.Error("Server Error", zap.Error(err))
			}
		}
	}()
	return nil
}

func (h *Hysteria2) DelNode(tag string) error {
	h.nodesMu.Lock()
	node, ok := h.Hy2nodes[tag]
	delete(h.Hy2nodes, tag)
	h.nodesMu.Unlock()
	if !ok {
		return nil
	}
	return node.close()
}

func (n *Hysteria2node) close() error {
	if hook, ok := n.TrafficLogger.(*HookServer); ok {
		hook.drain()
	}
	if n.Hy2server == nil {
		return nil
	}
	return n.Hy2server.Close()
}
