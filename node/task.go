package node

import (
	"fmt"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/task"
	vCore "github.com/InazumaV/V2bX/core"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/gofrs/uuid/v5"
	log "github.com/sirupsen/logrus"
)

func (c *Controller) startTasks(node *panel.NodeInfo) {
	c.nodeInfoMonitorPeriodic = &task.Task{Interval: node.PullInterval, Execute: c.nodeInfoMonitor}
	c.userReportPeriodic = &task.Task{Interval: node.PushInterval, Execute: c.reportUserTrafficTask}
	if node.Security == panel.Tls {
		switch c.CertConfig.CertMode {
		case "none", "", "file", "self":
		default:
			c.renewCertPeriodic = &task.Task{Interval: 24 * time.Hour, Execute: c.renewCertTask}
			_ = c.renewCertPeriodic.Start(true)
		}
	}
	if c.LimitConfig.EnableDynamicSpeedLimit {
		cfg := c.LimitConfig.DynamicSpeedLimitConfig
		if cfg == nil || cfg.Periodic <= 0 || cfg.Traffic <= 0 || cfg.ExpireTime <= 0 || cfg.SpeedLimit <= 0 {
			log.WithField("tag", c.tag).Warn("Ignoring incomplete dynamic speed limit")
		} else {
			c.traffic = make(map[int]int64)
			c.dynamicSpeedLimitPeriodic = &task.Task{Interval: time.Duration(cfg.Periodic) * time.Second, Execute: c.SpeedChecker}
			_ = c.dynamicSpeedLimitPeriodic.Start(false)
		}
	}
	_ = c.nodeInfoMonitorPeriodic.Start(false)
	_ = c.userReportPeriodic.Start(false)
}

func (c *Controller) confirmNode(n *panel.NodeInfo) {
	if c.nodeInfoMonitorPeriodic != nil {
		c.nodeInfoMonitorPeriodic.SetInterval(n.PullInterval)
	}
	if c.userReportPeriodic != nil {
		c.userReportPeriodic.SetInterval(n.PushInterval)
	}
	if c.visitInterval != nil && n.PullInterval > 0 && n.PullInterval != c.info.PullInterval {
		select {
		case <-c.visitInterval:
		default:
		}
		c.visitInterval <- n.PullInterval
	}
	c.info = n
	c.apiClient.ConfirmNode(n)
}

// A full replacement must be validated before the working listener is removed.
func validateAccounts(kind string, users []panel.UserInfo) error {
	if kind != "anytls" && kind != "tuic" && kind != "hysteria2" {
		return nil
	}
	var names map[string]struct{}
	var keys map[[16]byte]struct{}
	if kind == "tuic" {
		keys = make(map[[16]byte]struct{}, len(users))
	} else {
		names = make(map[string]struct{}, len(users))
	}
	ids := make(map[int]struct{}, len(users))
	for i, u := range users {
		if _, ok := ids[u.Id]; ok {
			return fmt.Errorf("duplicate user ID at index %d", i)
		}

		ids[u.Id] = struct{}{}
		if kind == "tuic" {
			key, err := uuid.FromString(u.Uuid)
			if err != nil {
				return fmt.Errorf("invalid TUIC UUID at index %d", i)
			}
			if _, exists := keys[key]; exists {
				return fmt.Errorf("duplicate TUIC UUID at index %d", i)
			}
			keys[key] = struct{}{}
		} else {
			if _, exists := names[u.Uuid]; exists {
				return fmt.Errorf("duplicate credential at index %d", i)
			}
			names[u.Uuid] = struct{}{}
		}
	}
	return nil
}

// A previously validated snapshot cannot acquire a duplicate by deletion
// alone. Keep single-account changes off the full validation map path.
func validateChange(kind string, users, added []panel.UserInfo) error {
	if len(added) == 0 {
		return nil
	}
	if len(added) > 1 {
		return validateAccounts(kind, users)
	}
	if kind != "tuic" && kind != "anytls" && kind != "hysteria2" {
		return nil
	}
	// TUIC also validates normalized UUIDs against its live index before
	// publishing the batch. The textual identity is retained for billing.
	var matches int
	for _, u := range users {
		if u.Id == added[0].Id || u.Uuid == added[0].Uuid {
			matches++
			if matches > 1 {
				return fmt.Errorf("duplicate panel account")
			}
		}
	}
	return validateAccounts(kind, added)
}

func (c *Controller) nodeInfoMonitor() error {
	if err := c.syncNode(); err != nil {
		log.WithField("tag", c.tag).WithError(err).Error("Node synchronization failed, will retry")
	}
	return nil
}

func (c *Controller) syncNode() error {
	n, err := c.apiClient.GetNodeInfo()
	if err != nil {
		return err
	}
	users, err := c.apiClient.GetUserList()
	if err != nil {
		return err
	}
	alive, aliveErr := c.apiClient.GetUserAlive()
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if n != nil && !c.reloading && n.SameConfiguration(c.info) {
		if err = c.limiter.UpdateRule(&n.Rules); err != nil {
			return err
		}
		c.confirmNode(n)
		n = nil
	}
	if n != nil {
		if err = limiter.ValidateRules(&n.Rules); err != nil {
			return err
		}
		if users != nil {
			if err = validateAccounts(n.Type, users); err != nil {
				return err
			}
		}
		if n.Security == panel.Tls {
			if err = c.requestCert(); err != nil {
				return err
			}
		}
		c.reloading = true
		c.apiClient.ForgetNode()
		if !c.nodeDown {
			c.queueTraffic(vCore.DrainUserTraffic(c.server, c.tag))
			if err = c.server.DelNode(c.tag); err != nil {
				return err
			}
			c.nodeDown = true
		}
		snapshot := users
		if snapshot == nil {
			snapshot = c.userList
		}
		c.updateAlive(users, alive, aliveErr)
		// Tag is stable for the life of this controller (panel, type, node ID).
		c.limiter = limiter.AddLimiter(c.tag, &c.LimitConfig, snapshot, c.aliveMap)
		if c.auditNode() {
			c.limiter.SetVisits(&c.visits)
		}
		if err = c.limiter.UpdateRule(&n.Rules); err != nil {
			return err
		}
		if err = c.server.AddNode(c.tag, n, c.Options); err != nil {
			return err
		}
		c.nodeDown = false
		if _, err = c.server.AddUsers(&vCore.AddUsersParams{Tag: c.tag, NodeInfo: n, Users: snapshot}); err != nil {
			return err
		}
		c.reloading = false
		c.confirmNode(n)
	} else {
		if c.reloading {
			return fmt.Errorf("waiting for a full node configuration")
		}
		if users != nil {
			deleted, added, limits := compareUserList(c.userList, users)
			if len(deleted)+len(added) > 0 {
				if err = validateChange(c.info.Type, users, added); err != nil {
					return err
				}
				if err = vCore.ApplyUsers(c.server, &vCore.AddUsersParams{Tag: c.tag, Users: added, NodeInfo: c.info}, deleted); err != nil {
					return err
				}
				c.limiter.UpdateUser(c.tag, added, deleted)
				for _, u := range deleted {
					delete(c.traffic, u.Id)
				}
			}
			if len(limits) > 0 {
				c.limiter.UpdateLimits(c.tag, limits)
			}
		}
		c.updateAlive(users, alive, aliveErr)
		if c.aliveMap != nil {
			c.limiter.SetAlive(c.aliveMap)
		}
	}
	if users != nil {
		c.userList = users
		c.apiClient.ConfirmUsers()
	}
	return nil
}

// This panel returns an empty alivelist and embeds counts in user records.
// Keep those counts across a 304, but expire stale data after the panel's
// 120-second online cache lifetime if the endpoint remains unavailable.
func (c *Controller) updateAlive(users []panel.UserInfo, alive map[int]int, err error) {
	if users != nil {
		c.embeddedAlive = nil
		for _, u := range users {
			if u.AliveIP > 0 {
				if c.embeddedAlive == nil {
					c.embeddedAlive = make(map[int]int)
				}
				c.embeddedAlive[u.Id] = u.AliveIP
			}
		}
	}
	if err != nil {
		log.WithField("tag", c.tag).WithError(err).Warn("Online snapshot unavailable")
		if c.aliveAt.IsZero() {
			c.aliveAt = time.Now()
		}
		if users != nil && len(c.embeddedAlive) > 0 {
			c.aliveMap = c.embeddedAlive
			c.aliveAt = time.Now()
		}
		if time.Since(c.aliveAt) >= 120*time.Second {
			c.aliveMap = make(map[int]int)
		}
		return
	}
	c.aliveAt = time.Now()
	if len(alive) == 0 && len(c.embeddedAlive) > 0 {
		alive = c.embeddedAlive
	}
	c.aliveMap = alive
}

// Traffic reset by the report task belongs to this window exactly once.
// Subtract the previous non-reset sample when the two intervals differ.
func (c *Controller) SpeedChecker() error {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.traffic == nil || c.nodeDown {
		return nil
	}
	sample, err := c.server.GetUserTrafficSlice(c.tag, false)
	if err != nil {
		log.WithError(err).Warn("Sample traffic")
		return nil
	}
	next := make(map[int]int64, len(sample))
	for _, t := range sample {
		n := t.Upload + t.Download
		c.traffic[t.UID] += n
		next[t.UID] -= n
	}
	cfg := c.LimitConfig.DynamicSpeedLimitConfig
	expiry := time.Now().Add(time.Duration(cfg.ExpireTime) * time.Minute)
	for _, u := range c.userList {
		if c.traffic[u.Id] >= cfg.Traffic {
			if err := c.limiter.UpdateDynamicSpeedLimit(c.tag, u.Uuid, cfg.SpeedLimit, expiry); err != nil {
				log.WithError(err).Warn("Update dynamic speed limit")
			}
		}
	}
	c.traffic = next
	return nil
}
