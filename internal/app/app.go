// Package app wires configuration, connection, audit log and services.
package app

import (
	"github.com/jessonzzz/ldapctl/internal/account"
	"github.com/jessonzzz/ldapctl/internal/audit"
	"github.com/jessonzzz/ldapctl/internal/config"
	"github.com/jessonzzz/ldapctl/internal/directory"
	"github.com/jessonzzz/ldapctl/internal/group"
)

// Options carries the global command-line values.
type Options struct {
	ConfigPath string
	LogPath    string
	URI        string
	BindDN     string
	BindPass   string
	BaseDN     string
}

// App bundles the configured services.
type App struct {
	Config *config.Config
	Store  *directory.Store
	Audit  *audit.Logger
	Users  *account.Service
	Groups *group.Service
}

// Open resolves the configuration, connects and binds.
func Open(opt Options) (*App, error) {
	cfg, err := config.Load(opt.ConfigPath, config.Overrides{
		URI:      opt.URI,
		BindDN:   opt.BindDN,
		BindPass: opt.BindPass,
		BaseDN:   opt.BaseDN,
	})
	if err != nil {
		return nil, err
	}

	store, err := directory.Open(cfg.LDAP)
	if err != nil {
		return nil, err
	}

	logger, err := audit.Open(config.LogPath(opt.LogPath))
	if err != nil {
		_ = store.Close()
		return nil, err
	}

	groups := group.New(store, cfg)
	return &App{
		Config: cfg,
		Store:  store,
		Audit:  logger,
		Users:  account.New(store, cfg, groups),
		Groups: groups,
	}, nil
}

// Close releases the connection and the log file.
func (a *App) Close() {
	if a.Store != nil {
		_ = a.Store.Close()
	}
	if a.Audit != nil {
		_ = a.Audit.Close()
	}
}
