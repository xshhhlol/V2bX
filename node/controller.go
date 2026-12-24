package node

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/task"
	"github.com/InazumaV/V2bX/conf"
	vCore "github.com/InazumaV/V2bX/core"
	"github.com/InazumaV/V2bX/limiter"
	log "github.com/sirupsen/logrus"
)

type Controller struct {
	server                    vCore.Core
	apiClient                 *panel.Client
	tag                       string
	reloading                 bool
	nodeDown                  bool
	visits                    limiter.VisitMonitor
	visitEtag                 string
	stopVisits                context.CancelFunc
	visitDone                 chan struct{}
	limiter                   *limiter.Limiter
	stateMu                   sync.Mutex // serializes local snapshots with node replacement, never held across reporting HTTP
	traffic                   map[int]int64
	queued                    map[int][2]int64
	pending                   panel.ReportBatch
	visitPending              panel.ReportBatch
	visitCount                int
	visitInterval             chan time.Duration
	aliveAt                   time.Time
	embeddedAlive             map[int]int
	userList                  []panel.UserInfo
	aliveMap                  map[int]int
	info                      *panel.NodeInfo
	nodeInfoMonitorPeriodic   *task.Task
	userReportPeriodic        *task.Task
	renewCertPeriodic         *task.Task
	dynamicSpeedLimitPeriodic *task.Task
	onlineIpReportPeriodic    *task.Task
	*conf.Options
}

// NewController return a Node controller with default parameters.
func NewController(server vCore.Core, api *panel.Client, config *conf.Options) *Controller {
	controller := &Controller{
		server:    server,
		Options:   config,
		apiClient: api,
	}
	return controller
}

// Start implement the Start() function of the service interface
func (c *Controller) Start() (startErr error) {
	// First fetch Node Info
	var err error
	node, err := c.apiClient.GetNodeInfo()
	if err != nil {
		return fmt.Errorf("get node info error: %s", err)
	}
	if node == nil {
		return fmt.Errorf("missing initial node config")
	}
	// Update user
	c.userList, err = c.apiClient.GetUserList()
	if err != nil {
		return fmt.Errorf("get user list error: %s", err)
	}
	if c.userList == nil {
		return fmt.Errorf("no initial user snapshot")
	}
	if err = validateAccounts(node.Type, c.userList); err != nil {
		return err
	}
	alive, aliveErr := c.apiClient.GetUserAlive()
	c.updateAlive(c.userList, alive, aliveErr)
	if len(c.Options.Name) == 0 {
		c.tag = c.buildNodeTag(node)
	} else {
		c.tag = c.Options.Name
	}

	// add limiter
	l := limiter.AddLimiter(c.tag, &c.LimitConfig, c.userList, c.aliveMap)
	defer func() {
		if startErr != nil {
			limiter.DeleteLimiter(c.tag)
		}
	}()
	// add rule limiter
	if err = l.UpdateRule(&node.Rules); err != nil {
		return fmt.Errorf("update rule error: %s", err)
	}
	c.limiter = l
	if c.auditNode() {
		l.SetVisits(&c.visits)
		c.refreshVisits(context.Background())
	}
	if node.Security == panel.Tls {
		err = c.requestCert()
		if err != nil {
			return fmt.Errorf("request cert error: %s", err)
		}
	}
	// Add new tag
	err = c.server.AddNode(c.tag, node, c.Options)
	if err != nil {
		return fmt.Errorf("add new node error: %s", err)
	}
	added, err := c.server.AddUsers(&vCore.AddUsersParams{
		Tag:      c.tag,
		Users:    c.userList,
		NodeInfo: node,
	})
	if err != nil {
		_ = c.server.DelNode(c.tag)
		return fmt.Errorf("add users error: %s", err)
	}
	log.WithField("tag", c.tag).Infof("Added %d new users", added)
	c.apiClient.ConfirmUsers()
	c.apiClient.ConfirmNode(node)
	c.info = node
	if c.auditNode() {
		c.startVisits(node.PullInterval)
	}
	c.startTasks(node)
	return nil
}

// Close implement the Close() function of the service interface
func (c *Controller) Close() error {
	c.apiClient.StopPolling()
	for _, job := range []*task.Task{c.nodeInfoMonitorPeriodic, c.userReportPeriodic, c.renewCertPeriodic, c.dynamicSpeedLimitPeriodic, c.onlineIpReportPeriodic} {
		if job != nil {
			job.CloseAndWait()
		}
	}
	if c.stopVisits != nil {
		c.stopVisits()
		<-c.visitDone
	}
	defer limiter.DeleteLimiter(c.tag)
	var closeErr error
	if !c.nodeDown {
		c.queueTraffic(vCore.DrainUserTraffic(c.server, c.tag))
		closeErr = c.server.DelNode(c.tag)
		c.nodeDown = closeErr == nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.flushTraffic(ctx); err != nil {
		log.WithField("tag", c.tag).WithError(err).Error("Unconfirmed traffic at shutdown")
	}
	if c.stopVisits != nil {
		c.flushVisits(ctx)
	}
	return closeErr
}

func (c *Controller) buildNodeTag(node *panel.NodeInfo) string {
	return fmt.Sprintf("[%s]-%s:%d", c.apiClient.APIHost, node.Type, node.Id)
}

func (c *Controller) auditNode() bool {
	switch c.apiClient.NodeType {
	case "anytls", "tuic", "hysteria2":
		return true
	}
	return false
}
