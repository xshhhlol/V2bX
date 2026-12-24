package tuic

import "net"

// attachAccount synchronizes the end of authentication with removal.
// A credential may have changed while the TLS handshake was in progress.
func (s *serverSession[U]) attachAccount(id [16]byte, user U, password string) error {
	s.userAccess.Lock()
	defer s.userAccess.Unlock()
	select {
	case <-s.connDone:
		return net.ErrClosed
	default:
	}
	if current, ok := s.userMap[id]; !ok || current != user || s.passwordMap[user] != password {
		return net.ErrClosed
	}
	if s.sessions == nil {
		s.sessions = make(map[U]map[*serverSession[U]]struct{})
	}
	if s.sessions[user] == nil {
		s.sessions[user] = make(map[*serverSession[U]]struct{})
	}
	s.sessions[user][s] = struct{}{}
	s.authUser = user
	close(s.authDone)
	return nil
}

func (s *Service[U]) revokeLocked(user U, revoked []*serverSession[U]) []*serverSession[U] {
	for session := range s.sessions[user] {
		revoked = append(revoked, session)
	}
	delete(s.sessions, user)
	return revoked
}

// The inbound validates all indices before calling. Closing a session may
// invoke callbacks, so the registry lock must be released first.
func (s *Service[U]) ApplyUserChanges(removed [][16]byte, users []U, ids [][16]byte, passwords []string) {
	if len(users) != len(ids) || len(users) != len(passwords) {
		return
	}
	var revoked []*serverSession[U]
	s.userAccess.Lock()
	if len(s.userMap) == 0 {
		s.userMap = make(map[[16]byte]U, len(users))
		s.passwordMap = make(map[U]string, len(users))
	}
	for _, id := range removed {
		if old, ok := s.userMap[id]; ok {
			revoked = s.revokeLocked(old, revoked)
			delete(s.userMap, id)
			delete(s.passwordMap, old)
		}
	}
	for i, user := range users {
		s.userMap[ids[i]] = user
		s.passwordMap[user] = passwords[i]
	}
	s.userAccess.Unlock()
	for _, session := range revoked {
		session.closeWithError(net.ErrClosed)
	}
}
