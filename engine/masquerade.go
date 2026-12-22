package engine

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// hy2Site serves the operator's Hysteria2 masquerade directory on a loopback
// port, which the Hysteria2 inbounds reverse-proxy unauthenticated probes to.
// The engine's own file masquerade is not used: it lists directories, follows
// symlinks, serves dotfiles and fails inbound creation on an unreadable
// directory. The directory is read per request only, so its state never
// affects Apply.
type hy2Site struct {
	dir    string
	log    *slog.Logger
	url    string
	srv    *http.Server
	broken atomic.Bool
}

func startHy2Site(dir string, log *slog.Logger) (*hy2Site, error) {
	if log == nil {
		log = slog.Default()
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("server/engine: listen hy2 masquerade site: %w", err)
	}
	s := &hy2Site{dir: dir, log: log, url: "http://" + l.Addr().String()}
	s.srv = &http.Server{
		Handler:           s,
		ErrorLog:          stdlog.New(io.Discard, "", 0),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	s.checkIndex()
	go func() { _ = s.srv.Serve(l) }()
	return s, nil
}

func (s *hy2Site) close() error { return s.srv.Close() }

// checkIndex logs once each time the site's index page stops being servable.
func (s *hy2Site) checkIndex() {
	f, _, _, err := openSiteFile(s.dir, "")
	if err == nil {
		_ = f.Close()
		s.broken.Store(false)
		return
	}
	if !s.broken.Swap(true) {
		s.log.Warn("hy2 masquerade site has no servable index.html; probes get 404", "dir", s.dir, "err", err)
	}
}

func (s *hy2Site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		s.checkIndex()
	}
	f, info, isDir, err := openSiteFile(s.dir, name)
	if err != nil {
		// The same 404 as with masquerade off.
		http.NotFound(w, r)
		return
	}
	defer func() { _ = f.Close() }()
	if isDir && name != "" && !strings.HasSuffix(r.URL.Path, "/") {
		// Keep the page's relative links working.
		http.Redirect(w, r, (&url.URL{Path: "/" + name + "/"}).String(), http.StatusMovedPermanently)
		return
	}
	http.ServeContent(w, r, info.Name(), info.ModTime(), f)
}

// openSiteFile opens the regular file that serves the slash path name under
// dir; a directory is served by its index.html (isDir). Dotfiles and symlinks
// below dir are refused; dir itself may be a symlink.
func openSiteFile(dir, name string) (f *os.File, info fs.FileInfo, isDir bool, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, false, err
	}
	defer func() { _ = root.Close() }()

	var parts []string
	if name != "" {
		parts = strings.Split(name, "/")
	}
	rel := "."
	lstat := func(part string) error {
		if strings.HasPrefix(part, ".") || strings.Contains(part, `\`) {
			return fs.ErrNotExist
		}
		rel = filepath.Join(rel, part)
		if info, err = root.Lstat(rel); err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return fs.ErrNotExist
		}
		return nil
	}
	for _, part := range parts {
		if err := lstat(part); err != nil {
			return nil, nil, false, err
		}
	}
	if len(parts) == 0 || info.IsDir() {
		isDir = true
		if err := lstat("index.html"); err != nil {
			return nil, nil, false, err
		}
	}
	if !info.Mode().IsRegular() {
		return nil, nil, false, errors.New("not a regular file")
	}
	if f, err = root.Open(rel); err != nil {
		return nil, nil, false, err
	}
	return f, info, isDir, nil
}
