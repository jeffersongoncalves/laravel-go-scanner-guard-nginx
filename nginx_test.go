package scannerguardnginx_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"

	sg "github.com/jeffersongoncalves/laravel-go-scanner-guard"
	sgnginx "github.com/jeffersongoncalves/laravel-go-scanner-guard-nginx"
)

func TestContents(t *testing.T) {
	at := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	entries := []sg.DenylistEntry{
		{IP: "185.177.72.0/24", Reason: "static"},
		{IP: "203.0.113.7", Reason: "scanner_path", ExpiresAt: &at},
	}
	if got, want := sgnginx.Contents(entries), "deny 185.177.72.0/24; # static\ndeny 203.0.113.7; # scanner_path, expires 2026-11-20T10:00:00Z\n"; got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if got := sgnginx.Contents(nil); got != "" {
		t.Errorf("empty = %q", got)
	}
}

func TestThePackageReadsTheEnvAndSyncs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "denylist")
	sink := sgnginx.New()
	client := laraveltest.New(t, laravel.Options{Packages: []laravel.Package{
		sg.New(func(cfg *sg.Config) { cfg.Sinks = append(cfg.Sinks, sink) }),
		sink,
	}}, laraveltest.Env(map[string]string{"SCANNER_GUARD_NGINX_PATH": path}))

	sinks := sg.From(client.Context()).Sinks()
	if len(sinks) != 1 || sinks[0].Name() != "nginx" {
		t.Fatalf("sinks = %v", sinks)
	}
	entries := []sg.DenylistEntry{{IP: "203.0.113.7", Reason: "static"}}
	if err := sinks[0].Sync(client.Context(), entries); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != sgnginx.Contents(entries) {
		t.Errorf("file = %q, %v", b, err)
	}
}
