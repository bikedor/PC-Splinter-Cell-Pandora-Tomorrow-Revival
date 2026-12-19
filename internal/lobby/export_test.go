package lobby

// Test hooks for the external test package.

// WatchDedicated is the watch state of a dedicated server list.
func WatchDedicated(list []Dedicated) []*dedicatedState {
	w := make([]*dedicatedState, len(list))
	for i, d := range list {
		w[i] = &dedicatedState{Dedicated: d}
	}
	return w
}

// ProbeDedicated probes the watched dedicated servers once.
func (l *Lobby) ProbeDedicated(w []*dedicatedState) { l.probeDedicated(w) }

// HasRoom reports whether room id is open.
func (l *Lobby) HasRoom(id int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.findRoom(id) != nil
}

// RoomPlayers is the player count of room id (0 if it isn't open).
func (l *Lobby) RoomPlayers(id int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r := l.findRoom(id); r != nil {
		return r.nbPlayers
	}
	return 0
}

// RoomMemberCount is how many clients are in room id.
func (l *Lobby) RoomMemberCount(id int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.roomMembers(id))
}

// RoomMap is room id's map id ("" if it isn't open).
func (l *Lobby) RoomMap(id int) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r := l.findRoom(id); r != nil && r.ptInfo != nil {
		return r.ptInfo.MapID()
	}
	return ""
}

// RoomJoinable is room id's game state as the server list shows it: room info offset 16 (1 J, 0 I).
func (l *Lobby) RoomJoinable(id int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r := l.findRoom(id); r != nil && len(r.groupInfo) >= 20 {
		return int(r.groupInfo[16])
	}
	return -1
}
func Travelling(st DedicatedStatus) bool { return st.travelling() }

// RoomGameType is room id's game mode as the server list shows it: room info offset 4 (1 Extraction,
// 2 Sabotage, 3 Neutralization), or -1.
func (l *Lobby) RoomGameType(id int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r := l.findRoom(id); r != nil && r.ptInfo != nil {
		return int(r.ptInfo.GameType())
	}
	return -1
}

// RoomMapName is room id's map name as the server list shows it, or "".
func (l *Lobby) RoomMapName(id int) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r := l.findRoom(id); r != nil && r.ptInfo != nil {
		return r.ptInfo.MapName()
	}
	return ""
}
