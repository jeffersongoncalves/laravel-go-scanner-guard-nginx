// Package scannerguardnginx is the nginx denylist sink for laravel-go-scanner-guard: every banned IP and IPBlocklist entry as an nginx deny line, so banned
// scanners stop at nginx.
package scannerguardnginx

import (
	"context"
	"strings"

	laravel "go.laravel.com"

	sg "github.com/jeffersongoncalves/laravel-go-scanner-guard"
)

// Config is where the file goes and how nginx reloads it.
type Config struct {
	// SCANNER_GUARD_NGINX_PATH, default storage/app/scanner-guard/denylist.conf (relative to the working directory).
	Path string
	// SCANNER_GUARD_NGINX_RELOAD_COMMAND, e.g. "sudo nginx -s reload". "" = no reload.
	ReloadCommand string
}

// DefaultConfig is the config without env vars.
func DefaultConfig() Config { return Config{Path: "storage/app/scanner-guard/denylist.conf"} }

// Contents is `deny <ip>; # <reason>[, expires <time>]` per entry.
func Contents(entries []sg.DenylistEntry) string {
	var b strings.Builder
	for _, entry := range entries {
		b.WriteString("deny " + entry.IP + "; " + sg.Comment(entry) + "\n")
	}
	return b.String()
}

// Sink is the package (it reads SCANNER_GUARD_NGINX_*) and the denylist sink: register it and hand
// it to scanner-guard's Config.Sinks.
type Sink struct {
	configure []func(cfg *Config)
	config    Config
}

// New returns the sink. Configure functions run after the env is read.
func New(configure ...func(cfg *Config)) *Sink {
	s := &Sink{configure: configure}
	s.load(func(string) string { return "" })
	return s
}

func (s *Sink) load(env func(name string) string) {
	cfg := DefaultConfig()
	if path := strings.TrimSpace(env("SCANNER_GUARD_NGINX_PATH")); path != "" {
		cfg.Path = path
	}
	cfg.ReloadCommand = strings.TrimSpace(env("SCANNER_GUARD_NGINX_RELOAD_COMMAND"))
	for _, configure := range s.configure {
		configure(&cfg)
	}
	s.config = cfg
}

// Register reads SCANNER_GUARD_NGINX_*.
func (s *Sink) Register(app *laravel.Registrar) error {
	env := app.Env()
	s.load(func(name string) string { return env.String(name, "") })
	return nil
}

// Config returns the settings in use.
func (s *Sink) Config() Config { return s.config }

// Name is "nginx".
func (*Sink) Name() string { return "nginx" }

// Sync writes the file when it changed, then runs the reload command.
func (s *Sink) Sync(_ context.Context, entries []sg.DenylistEntry) error {
	return sg.SyncFile(s.config.Path, Contents(entries), s.config.ReloadCommand)
}
