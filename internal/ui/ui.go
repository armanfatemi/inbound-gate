// Package ui serves the optional web UI on the admin listener: a static
// single-page app under /ui/ and the JSON API it reads under /ui/api/v1/.
//
// Safety rules, all enforced here:
//
//   - Every response carries a strict Content-Security-Policy and related
//     headers. The front end has no inline scripts or styles and loads
//     nothing from other origins.
//   - With server.admin_token_env set, every API call needs
//     "Authorization: Bearer <token>". The front end keeps the token in
//     session storage and sends it as a header, never as a cookie, so other
//     sites cannot make requests on the operator's behalf.
//   - Without a token the UI is read-only: the release and drop routes are
//     not registered, config validation keeps the listener on loopback, and
//     requests whose Host is not a local name are refused, so a web page
//     cannot reach the UI through DNS rebinding.
package ui

import (
	"context"
	"crypto/subtle"
	"embed"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/history"
	"github.com/armanfatemi/inbound-gate/internal/store"
)

//go:embed static
var staticFS embed.FS

// CSP is the Content-Security-Policy sent with every UI response.
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// Actions are the operator actions the UI can take on held events.
// *gate.Gate implements them.
type Actions interface {
	Release(ctx context.Context, id, by string) error
	Drop(ctx context.Context, id, by string) error
}

// Options are what the UI reads from.
type Options struct {
	Config  func() *config.Config // the one in use now; a reload replaces it
	Store   *store.Store
	History *history.Recorder
	Actions Actions
	Version string
	Now     func() time.Time
}

// Server serves the UI and its API.
type Server struct {
	opts    Options
	token   string
	mux     *http.ServeMux
	streams atomic.Int32
}

// New builds the UI server. Write routes exist only when the config has an
// admin token.
func New(opts Options) *Server {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	s := &Server{opts: opts, token: opts.Config().Server.AdminToken, mux: http.NewServeMux()}

	api := http.NewServeMux()
	for _, rt := range s.routes() {
		if !s.registered(rt) {
			continue
		}
		h := rt.handle
		api.HandleFunc(rt.method+" "+apiPrefix+rt.path, func(w http.ResponseWriter, r *http.Request) { h(s, w, r) })
	}
	api.HandleFunc(apiPrefix+"/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "no such API route")
	})
	s.mux.Handle(apiPrefix+"/", s.authenticate(api))

	static, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err) // the embedded directory always exists
	}
	files := http.StripPrefix("/ui", http.FileServerFS(static))
	s.mux.HandleFunc("/ui/", func(w http.ResponseWriter, r *http.Request) {
		// No directory listings: only the app's entry point ends in a slash.
		if strings.HasSuffix(r.URL.Path, "/") && r.URL.Path != "/ui/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	})
	return s
}

// ServeHTTP serves everything under /ui/.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", CSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	if s.token == "" && !localHost(r.Host) {
		writeError(w, http.StatusForbidden, "this UI has no sign-in, so it only answers to localhost, 127.0.0.1 or [::1]; set server.admin_token_env to reach it by another name")
		return
	}
	s.mux.ServeHTTP(w, r)
}

// CloseStreams ends open live-update streams, so the server can shut down.
func (s *Server) CloseStreams() { s.opts.History.CloseSubscriptions() }

// Mount serves the UI under /ui/ and redirects / to it, in front of the
// existing admin handler, which keeps every other path.
func Mount(admin http.Handler, ui *Server) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/ui/", ui)
	mux.Handle("GET /{$}", http.RedirectHandler("/ui/", http.StatusFound))
	mux.Handle("/", admin)
	return mux
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	want := []byte("Bearer " + s.token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if s.token != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, "sign in with the admin token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// localHost reports whether a Host header names this machine: localhost or
// a loopback IP, with or without a port. A DNS-rebinding page sends its own
// host name, which never matches.
func localHost(host string) bool {
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(h, "["), "]"))
	return err == nil && a.Unmap().IsLoopback()
}
