package relay

import (
	"net/netip"
	"strings"
)

// Owners: which player a socket belongs to.
//
// Most of the relay knows a player by IP address, which is one player per address, until two people in
// one home play together: their PCs share the home's public address (2026-12-18, DORIAN_D and his
// brother linebacker). A lookup by IP alone can then hand one player's socket to the other, and the log
// names them after whichever logged in last. The NAT service knows better: each game sends its login
// name with its address requests, and tells each of its sockets their address. It passes that on
// (SetOwner), and lookups made for a named player (PeerAddrFor) take only that player's sockets, or
// sockets no player has claimed yet. A socket's owner is never guessed while two players share its IP.
// With one player per address nothing changes.

// SetOwner records that the socket real belongs to the player name (case is ignored).
func (r *Relay) SetOwner(real netip.AddrPort, name string) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return
	}
	real = netip.AddrPortFrom(real.Addr().Unmap(), real.Port())
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.byReal[real]; e != nil {
		e.owner = name
	}
}

// soleOwner is the one player whose sockets are at ip, or "" when none or several are. r.mu is held.
func (r *Relay) soleOwner(ip netip.Addr) string {
	owner := ""
	for a, e := range r.byReal {
		if a.Addr() != ip || e.owner == "" {
			continue
		}
		if owner != "" && owner != e.owner {
			return ""
		}
		owner = e.owner
	}
	return owner
}

// sharedIP reports whether sockets of more than one player are at ip. r.mu is held.
func (r *Relay) sharedIP(ip netip.Addr) bool {
	owner := ""
	for a, e := range r.byReal {
		if a.Addr() != ip || e.owner == "" {
			continue
		}
		if owner != "" && owner != e.owner {
			return true
		}
		owner = e.owner
	}
	return false
}

// PeerAddrFor is PeerAddr for a named player: only that player's sockets (or unclaimed ones at its
// address) stand for it.
func (r *Relay) PeerAddrFor(name, playerIP string, hint netip.AddrPort, viewerIP string) (netip.AddrPort, bool) {
	return r.peerAddr(strings.ToLower(strings.TrimSpace(name)), playerIP, hint, viewerIP)
}

// forName is the name a lookup for player name at ip filters by: only while two players' sockets share
// ip. With one player at an address the relay works by IP exactly as before, so a login name spelled
// differently in the NAT service and the lobby can never hide a player's sockets. r.mu is held.
func (r *Relay) forName(name string, ip netip.Addr) string {
	if name == "" || !r.sharedIP(ip) {
		return ""
	}
	return name
}

// mine reports whether the endpoint can stand for the player name at player (name "": any). r.mu is held.
func mine(e *endpoint, player netip.Addr, name string) bool {
	return e != nil && e.real.Addr() == player && (name == "" || e.owner == "" || e.owner == name)
}

// latest is the player's most recently seen socket: its own before unclaimed ones. r.mu is held.
func (r *Relay) latest(player netip.Addr, name string) *endpoint {
	var best *endpoint
	bestOwned := false
	for _, e := range r.byReal {
		if !mine(e, player, name) {
			continue
		}
		owned := name != "" && e.owner == name
		if best == nil || (owned && !bestOwned) || (owned == bestOwned && e.seen.After(best.seen)) {
			best, bestOwned = e, owned
		}
	}
	return best
}

// adopt gives a socket that just got a relay port the owner of its address, when only one player is
// there. r.mu is held.
func (r *Relay) adopt(e *endpoint) {
	if e != nil && e.owner == "" && e.real.IsValid() {
		e.owner = r.soleOwner(e.real.Addr())
	}
}

// ownerName is the name the lobby gave the socket's owner, or "". r.mu is held.
func (r *Relay) ownerName(a netip.AddrPort) string {
	e := r.byReal[a]
	if e == nil || e.owner == "" {
		return ""
	}
	if n, ok := r.d.display[e.owner]; ok {
		return n
	}
	return e.owner
}

// SocketOwner is the owner of a real socket ("" when unknown) and whether it has a relay port.
func (r *Relay) SocketOwner(real netip.AddrPort) (string, bool) {
	real = netip.AddrPortFrom(real.Addr().Unmap(), real.Port())
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.byReal[real]
	if e == nil {
		return "", false
	}
	return e.owner, true
}
