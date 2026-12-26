// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"fmt"
	"log/slog"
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
// The default is storage.HandleStorageHashed. It must be called before Freeze
// and panics on an undeclared value.
func (c *ServerConfig) SetHandleStorage(value storage.HandleStorage) {
	c.mustBeMutable("SetHandleStorage")
	if !value.Valid() {
		panic(fmt.Sprintf("SetHandleStorage: undeclared value %d", int(value)))
	}
	c.handleStorage = value
}

// HandleStorage reports the chosen handle storage.
func (c *ServerConfig) HandleStorage() storage.HandleStorage {
	if c == nil {
		return storage.HandleStorageHashed
	}
	return c.handleStorage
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
