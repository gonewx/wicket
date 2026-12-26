// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/gonewx/wicket/internal/handlekey"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
)

// SetHandleStorage chooses which keys authorization codes, refresh tokens,
// reference tokens, device codes and user codes are stored under and found by.
// Choose by deployment:
//
//   - A new deployment whose stores hold no grants: storage.HandleStorageHashedOnly.
//   - Every instance of v0.25.0 or earlier is stopped before this version
//     starts: storage.HandleStorageHashed.
//   - A rolling update, also with a single replica: storage.HandleStorageRaw
//     until no instance of v0.25.0 or earlier is running, then
//     storage.HandleStorageHashed in a second deployment.
//
// A host that injects an authorization code, refresh token, reference token or
// device flow store has to choose, or Freeze fails; otherwise the default is
// storage.HandleStorageHashed. It must be called before Freeze and panics on
// an undeclared value.
func (c *ServerConfig) SetHandleStorage(value storage.HandleStorage) {
	c.mustBeMutable("SetHandleStorage")
	if !value.Valid() {
		panic(fmt.Sprintf("SetHandleStorage: undeclared value %d", int(value)))
	}
	c.handleStorage = value
	c.handleStorageChosen = true
}

// HandleStorage reports the chosen handle storage.
func (c *ServerConfig) HandleStorage() storage.HandleStorage {
	if c == nil {
		return storage.HandleStorageHashed
	}
	return c.handleStorage
}

// requireHandleStorage panics when the host injected a store of handles and did
// not choose. The store may hold records of an earlier version, or serve an
// instance of one that runs next to this server, and nothing else would tell
// the host that such an instance does not find what this one stores.
func (c *ServerConfig) requireHandleStorage() {
	if c.handleStorageChosen {
		return
	}
	var injected []string
	for _, store := range []struct {
		name     string
		injected bool
	}{
		{"authorization code store", c.authorizationCodeStoreProvider != nil},
		{"refresh token store", c.refreshTokenStoreProvider != nil},
		{"reference token store", c.referenceTokenStoreProvider != nil},
		{"device flow store", c.deviceFlowStoreProvider != nil},
	} {
		if store.injected {
			injected = append(injected, store.name)
		}
	}
	if len(injected) == 0 {
		return
	}
	panic("handle storage not chosen, but the host injected: " + strings.Join(injected, ", ") + `.
Call ServerConfig.SetHandleStorage before Freeze:
- new deployment, the stores hold no grants: storage.HandleStorageHashedOnly
- existing deployment, every instance of v0.25.0 or earlier is stopped before this one starts: storage.HandleStorageHashed
- existing deployment, rolling update (also with a single replica), two steps:
  1. deploy this version with storage.HandleStorageRaw to every instance
  2. once no instance of v0.25.0 or earlier is running, change to storage.HandleStorageHashed and deploy again
While v0.25.0 or earlier runs next to HandleStorageHashed it misses revocations and refresh token reuse.`)
}

// warnHandleStorage logs what leaves handles recoverable from the stores.
func (c *ServerConfig) warnHandleStorage(logger *slog.Logger) {
	if c.handleStorage == storage.HandleStorageRaw {
		logger.Warn("new grants are stored under their handles, which whoever reads the stores can use; once no instance of v0.25.0 or earlier is running, call SetHandleStorage with storage.HandleStorageHashed")
	}
}

// handleKeys tells a store decorator how to derive the keys of handles. The
// choices are read on every use, because the host makes them after the
// container is built.
func (c *ServerConfig) handleKeys(logger *slog.Logger, clock services.SystemClock) handlekey.Keys {
	notice := &unhashedHandleNotice{logger: logger, clock: clock}
	return handlekey.Keys{
		Storage:       c.HandleStorage,
		FoundUnhashed: notice.found,
	}
}

// unhashedHandleNoticeInterval is the shortest time between two notices about
// one kind of handle.
const unhashedHandleNoticeInterval = time.Hour

// unhashedHandleNotice logs that a record stored under its handle was used
// although new ones are stored under a hash, so that the host can tell how long
// such records stay in use. Neither the handle nor its key is logged.
type unhashedHandleNotice struct {
	logger *slog.Logger
	clock  services.SystemClock

	mu   sync.Mutex
	last map[storage.HandleKind]time.Time
}

func (n *unhashedHandleNotice) found(kind storage.HandleKind) {
	// User codes live for minutes, together with their device code.
	if n.logger == nil || n.clock == nil || kind == storage.HandleKindUserCode {
		return
	}
	now := n.clock.Now()
	n.mu.Lock()
	last, noticed := n.last[kind]
	due := !noticed || now.Sub(last) >= unhashedHandleNoticeInterval
	if due {
		if n.last == nil {
			n.last = map[storage.HandleKind]time.Time{}
		}
		n.last[kind] = now
	}
	n.mu.Unlock()
	if due {
		n.logger.Info("Grant stored under its unhashed handle was used", slog.String("kind", string(kind)))
	}
}
