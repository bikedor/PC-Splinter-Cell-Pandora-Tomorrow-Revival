// Package gsconnect serves gsconnect.ubisoft.com: gsinit.php returns the game's servers.ini with the
// services' address filled in for each request.
package gsconnect

import (
	_ "embed"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/challenge"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/logx"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/netsrv"
)

//go:embed static/servers.ini
var serversINI string

//go:embed static/GS.ini
var splinterCellINI string

var (
	// a game id: Heroes V and its expansions send HEROES_ and 16 hex digits, one per game and version
	gameID = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	// both keep the line's ending: a Windows checkout embeds servers.ini with CRLF lines
	ipLine   = regexp.MustCompile(`(?m)^(\w+IP\d+)=[^\r\n]*`)
	portLine = regexp.MustCompile(`(?m)^\w+Port\d+=\d+(\r?)$`)
)

// Splinter Cell: Chaos Theory ids, served their own file as the reference does.
var splinterCell = map[string]bool{
	"SPLINTERCELL3PS2US": true, "SPLINTERCELL3PC": true, "SPLINTERCELL3PCCOOP": true, "SPLINTERCELL3PCADVERS": true,
}

// Handler serves gsinit.php.
type Handler struct {
	Log *logx.Logger
	// Host is the services' address (UBIGS_HOST); empty means the local address the request arrived on.
	Host string
	// PortOffset moves the services' ports.
	PortOffset int
	// ServerID is added to servers.ini as ServerID=<hex>: HommaRe derives its login token from it.
	ServerID string
	// Nonces issue the LoginNonce=<hex> of each reply (HommaRe's login challenge); nil: none.
	Nonces *challenge.Nonces
	// Headers, if set, adds headers to every reply (e.g. CORS for a browser client).
	Headers func(h http.Header, r *http.Request)
}

// ServersINI returns servers.ini with every *IP<n> line set to host (unless empty) and every
// *Port<n> line moved by offset.
func ServersINI(host string, offset int, extra ...string) string {
	ini := serversINI
	if len(extra) > 0 {
		// the file has the [Servers] section only, so the keys go at its end
		ini = strings.TrimRight(ini, "\r\n") + "\n" + strings.Join(extra, "\n") + "\n"
	}
	if host != "" {
		ini = ipLine.ReplaceAllString(ini, "${1}="+host)
	}
	if offset != 0 {
		ini = portLine.ReplaceAllStringFunc(ini, func(line string) string {
			body := strings.TrimSuffix(line, "\r")
			key, value, _ := strings.Cut(body, "=")
			n, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				return line
			}
			return key + "=" + strconv.Itoa(n+offset) + line[len(body):]
		})
	}
	return ini
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.Headers != nil {
		h.Headers(w.Header(), r)
	}
	h.Log.Infof("%s %s %s", netsrv.HostIP(remoteAddr(r)), r.Method, r.URL.RequestURI())
	// one path segment, as the reference's /<php_filename> route
	name := strings.TrimPrefix(r.URL.Path, "/")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if name == "" || strings.Contains(name, "/") {
		http.NotFound(w, r)
		return
	}
	dp, ok := r.URL.Query()["dp"]
	if !ok || len(dp) == 0 {
		http.Error(w, "Missing game id", http.StatusBadRequest)
		return
	}
	if name != "gsinit.php" {
		h.Log.Infof("unknown request for %s", name)
		http.Error(w, "Unknown request", http.StatusBadRequest)
		return
	}
	var file, body string
	switch {
	case splinterCell[dp[0]]:
		file, body = "GS.ini", splinterCellINI
	case gameID.MatchString(dp[0]):
		// any other game (Heroes V, its expansions, any version) gets the services; their address is
		// where this request arrived
		var extra []string
		if h.ServerID != "" {
			extra = append(extra, "ServerID="+h.ServerID)
		}
		if h.Nonces != nil {
			extra = append(extra, "LoginNonce="+h.Nonces.Issue(netsrv.HostIP(remoteAddr(r))))
		}
		file, body = "servers.ini", ServersINI(h.host(r), h.PortOffset, extra...)
		h.Log.Infof("serving servers.ini for %s:\n%s", dp[0], body)
	default:
		h.Log.Infof("malformed game id %q", dp[0])
		http.Error(w, "Malformed game id", http.StatusBadRequest)
		return
	}
	// close the connection after the reply: PT's own HTTP code (shadowstrike_static_retail.exe
	// 0x10a6c9d0) reads until the server closes it, or for 15 s, so a kept-alive connection made every
	// login wait 15 s between gsinit and the router (2026-12-05)
	w.Header().Set("Connection", "close")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename="+file)
	w.Write([]byte(body))
}

func (h *Handler) host(r *http.Request) string {
	if h.Host != "" {
		return h.Host
	}
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		return netsrv.HostIP(a)
	}
	return ""
}

type addr string

func (a addr) Network() string { return "tcp" }
func (a addr) String() string  { return string(a) }

func remoteAddr(r *http.Request) net.Addr { return addr(r.RemoteAddr) }
