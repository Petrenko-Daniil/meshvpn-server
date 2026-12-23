package authority

import (
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
)

// newSiteHandler returns the handler for site requests (requests outside all
// accepted API and subscription base paths; ADR-0043 §2.3). When siteDir is
// empty, every path and method receives a plain 404 (http.NotFound).
func newSiteHandler(siteDir string, log *slog.Logger) http.Handler {
	if siteDir == "" {
		return http.HandlerFunc(http.NotFound)
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	sh := &staticSiteHandler{dir: siteDir, log: log}
	sh.checkIndex()
	return sh
}

// staticSiteHandler serves the operator's static site directory per request.
// Dotfiles, symlinks below dir, and directory listings are refused; dir itself
// may be a symlink. When index.html is missing or unreadable, requests fall
// back to plain 404.
type staticSiteHandler struct {
	dir    string
	log    *slog.Logger
	broken atomic.Bool
}

func (s *staticSiteHandler) checkIndex() {
	f, _, _, err := openSiteFile(s.dir, "")
	if err == nil {
		_ = f.Close()
		s.broken.Store(false)
		return
	}
	if !s.broken.Swap(true) {
		s.log.Warn("authority site_dir has no servable index.html; site requests get 404", "dir", s.dir, "err", err)
	}
}

func (s *staticSiteHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		s.checkIndex()
	}
	f, info, isDir, err := openSiteFile(s.dir, name)
	if err != nil {
		s.serveNotFound(w, r)
		return
	}
	defer func() { _ = f.Close() }()
	if isDir && name != "" && !strings.HasSuffix(r.URL.Path, "/") {
		w.Header().Set("Location", (&url.URL{Path: "/" + name + "/"}).String())
		w.WriteHeader(http.StatusMovedPermanently)
		return
	}
	http.ServeContent(w, r, info.Name(), info.ModTime(), f)
}

func (s *staticSiteHandler) serveNotFound(w http.ResponseWriter, r *http.Request) {
	f, _, isDir, err := openSiteFile(s.dir, "404.html")
	if err != nil || isDir {
		if f != nil {
			_ = f.Close()
		}
		http.NotFound(w, r)
		return
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusNotFound)
	if r.Method == http.MethodGet {
		_, _ = io.Copy(w, f)
	}
}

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
