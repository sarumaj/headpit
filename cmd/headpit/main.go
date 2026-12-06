// SPDX-License-Identifier: GPL-3.0-or-later

// Command headpit runs a lightweight web interface for Headscale, unifying device/user/key/policy
// management with Tailscale SSH approval and temporary root grants.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"git.ciepiela.org/dawid/headpit/internal/config"
	"git.ciepiela.org/dawid/headpit/internal/grants"
	"git.ciepiela.org/dawid/headpit/internal/headscale"
	"git.ciepiela.org/dawid/headpit/internal/pending"
	"git.ciepiela.org/dawid/headpit/internal/web"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "version", "-version", "--version", "-v":
		fmt.Println(version)
		return 0
	case "check":
		return runCheck(args[1:])
	case "serve":
		return runServe(args[1:])
	case "help", "-h", "--help":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "headpit: unknown command %q\n", args[0])
		usage()
		return 2
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: headpit <serve|check|version> [flags]")
	fmt.Fprintln(os.Stderr, "  serve   -config PATH   run the HTTP server")
	fmt.Fprintln(os.Stderr, "  check   -config PATH   validate configuration and required files")
	fmt.Fprintln(os.Stderr, "  version                print version")
}

func runCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to YAML configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "headpit check: %v\n", err)
		return 1
	}
	if err := cfg.CheckFiles(); err != nil {
		fmt.Fprintf(os.Stderr, "headpit check: %v\n", err)
		return 1
	}
	fmt.Println("ok")
	return 0
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to YAML configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		logger.Error("load config", "err", err)
		return 1
	}

	hs := headscale.NewClient(cfg.Headscale.URL, cfg.Headscale.APIKeyFile, cfg.Headscale.Timeout)
	pend := pending.NewTracker(cfg.SSH.PendingFile, cfg.SSH.PendingWindow)
	if cfg.SSH.DecisionsFile != "" {
		if err := pend.Persist(cfg.SSH.DecisionsFile, time.Now()); err != nil {
			logger.Warn("decisions before this start are forgotten", "err", err)
		}
	}
	gr := grants.NewStore(cfg.Grants.Dir, cfg.Grants.SettingsFile)
	srv, err := web.New(cfg, hs, pend, gr, version, logger)
	if err != nil {
		logger.Error("init web server", "err", err)
		return 1
	}

	if cfg.Auth.DevUser != "" {
		logger.Warn("auth.dev_user is set: every request without the identity header acts as that person",
			"dev_user", cfg.Auth.DevUser)
	}

	ln, cleanup, err := listen(cfg.Listen)
	if err != nil {
		logger.Error("listen", "addr", cfg.Listen, "err", err)
		return 1
	}
	defer cleanup()

	httpSrv := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("headpit listening", "addr", cfg.Listen, "base_path", cfg.BasePath, "version", version)
		errCh <- httpSrv.Serve(ln)
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("serve", "err", err)
			return 1
		}
	case <-ctx.Done():
		logger.Info("shutting down")
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}
	return 0
}

// firstListenFD is the first socket systemd hands over (SD_LISTEN_FDS_START).
const firstListenFD = 3

func listen(addr string) (net.Listener, func(), error) {
	if addr == config.ListenSystemd {
		ln, err := systemdListener(firstListenFD)
		if err != nil {
			return nil, func() {}, err
		}
		return ln, func() { _ = ln.Close() }, nil
	}
	if sock, ok := strings.CutPrefix(addr, "unix:"); ok {
		_ = os.Remove(sock)
		ln, err := net.Listen("unix", sock)
		if err != nil {
			return nil, func() {}, err
		}
		if err := os.Chmod(sock, 0o660); err != nil {
			_ = ln.Close()
			return nil, func() {}, err
		}
		return ln, func() {
			_ = ln.Close()
			_ = os.Remove(sock)
		}, nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, func() {}, err
	}
	return ln, func() { _ = ln.Close() }, nil
}

// systemdListener takes the socket systemd passed (a .socket unit, socket activation): the
// unit, not headpit, decides who may connect, e.g. only nginx's group.
func systemdListener(fd uintptr) (net.Listener, error) {
	pid, err := strconv.Atoi(os.Getenv("LISTEN_PID"))
	if err != nil || pid != os.Getpid() {
		return nil, errors.New("listen: systemd, but systemd passed no socket (LISTEN_PID): start headpit through its .socket unit")
	}
	if n, err := strconv.Atoi(os.Getenv("LISTEN_FDS")); err != nil || n != 1 {
		return nil, fmt.Errorf("listen: systemd expects exactly one socket, got LISTEN_FDS=%q", os.Getenv("LISTEN_FDS"))
	}
	// Not for headpit's children.
	_ = os.Unsetenv("LISTEN_PID")
	_ = os.Unsetenv("LISTEN_FDS")
	_ = os.Unsetenv("LISTEN_FDNAMES")
	f := os.NewFile(fd, "systemd-socket")
	ln, err := net.FileListener(f)
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("listen: systemd socket: %w", err)
	}
	return ln, nil
}
