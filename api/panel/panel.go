package panel

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/InazumaV/V2bX/conf"
	"github.com/go-resty/resty/v2"
)

// Panel is the interface for different panel's api.

type Client struct {
	client           *resty.Client
	poll             context.Context
	cancel           context.CancelFunc
	APIHost          string
	APISendIP        string
	Token            string
	NodeType         string
	NodeId           int
	nodeEtag         string
	userEtag         string
	pendingUserEtag  string
	lastUserCount    int
	responseBodyHash string
	UserList         *UserListBody
	AliveMap         *AliveMap
}

func New(c *conf.ApiConfig) (*Client, error) {
	var client *resty.Client
	if c.APISendIP != "" {
		client = resty.NewWithLocalAddr(&net.TCPAddr{
			IP: net.ParseIP(c.APISendIP),
		})
	} else {
		client = resty.New()
	}
	client.SetRetryCount(3)
	if c.Timeout > 0 {
		client.SetTimeout(time.Duration(c.Timeout) * time.Second)
	} else {
		client.SetTimeout(5 * time.Second)
	}
	// Resty logs transport failures before its OnError hooks. Never write
	// the API key from a retry URL to the service log.
	client.SetLogger(panelLogger{token: c.Key})

	client.SetBaseURL(c.APIHost)
	// Check node type
	c.NodeType = strings.ToLower(c.NodeType)
	switch c.NodeType {
	case "v2ray":
		c.NodeType = "vmess"
	case
		"vmess",
		"trojan",
		"shadowsocks",
		"hysteria",
		"hysteria2",
		"tuic",
		"anytls",
		"vless":
	default:
		return nil, fmt.Errorf("unsupported Node type: %s", c.NodeType)
	}
	// set params
	client.SetQueryParams(map[string]string{
		"node_type": c.NodeType,
		"node_id":   strconv.Itoa(c.NodeID),
		"token":     c.Key,
	})
	poll, cancel := context.WithCancel(context.Background())
	return &Client{
		poll: poll, cancel: cancel,
		client:    client,
		Token:     c.Key,
		APIHost:   c.APIHost,
		APISendIP: c.APISendIP,
		NodeType:  c.NodeType,
		NodeId:    c.NodeID,
		UserList:  &UserListBody{},
		AliveMap:  &AliveMap{},
	}, nil
}

func (c *Client) StopPolling() {
	if c.cancel != nil {
		c.cancel()
	}
}

type panelLogger struct{ token string }

func (l panelLogger) message(f string, v ...any) string {
	text := fmt.Sprintf(f, v...)
	if l.token == "" {
		return text
	}
	return strings.NewReplacer(url.QueryEscape(l.token), "[redacted]", l.token, "[redacted]").Replace(text)
}
func (l panelLogger) Errorf(f string, v ...any) { logrus.Error(l.message(f, v...)) }
func (l panelLogger) Warnf(f string, v ...any)  { logrus.Warn(l.message(f, v...)) }
func (l panelLogger) Debugf(f string, v ...any) { logrus.Debug(l.message(f, v...)) }
