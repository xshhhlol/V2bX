package core

import (
	"errors"

	"github.com/InazumaV/V2bX/api/panel"
)

// Pass through Selector so the same batch semantics apply to mixed-core nodes.
func ApplyUsers(c Core, p *AddUsersParams, deleted []panel.UserInfo) error {
	if s, ok := c.(*Selector); ok {
		target, found := s.nodes.Load(p.Tag)
		if !found {
			return errors.New("node not found")
		}
		c = target.(Core)
	}
	if a, ok := c.(interface {
		ApplyUsers(*AddUsersParams, []panel.UserInfo) error
	}); ok {
		return a.ApplyUsers(p, deleted)
	}
	return ApplyUsersSequentially(c, p, deleted)
}

func ApplyUsersSequentially(c Core, p *AddUsersParams, deleted []panel.UserInfo) error {
	if len(deleted) > 0 {
		if err := c.DelUsers(deleted, p.Tag, p.NodeInfo); err != nil {
			return err
		}
	}
	if len(p.Users) > 0 {
		if _, err := c.AddUsers(p); err != nil {
			if len(deleted) > 0 {
				rollback := *p
				rollback.Users = deleted
				_, restore := c.AddUsers(&rollback)
				return errors.Join(err, restore)
			}
			return err
		}
	}
	return nil
}

// DrainUserTraffic is terminal. Only call immediately before removing a node.
func DrainUserTraffic(c Core, tag string) []panel.UserTraffic {
	if s, ok := c.(*Selector); ok {
		target, found := s.nodes.Load(tag)
		if !found {
			return nil
		}
		c = target.(Core)
	}
	if d, ok := c.(interface {
		DrainUserTraffic(string) []panel.UserTraffic
	}); ok {
		return d.DrainUserTraffic(tag)
	}
	users, _ := c.GetUserTrafficSlice(tag, true)
	return users
}
