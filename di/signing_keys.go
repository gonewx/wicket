// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/gonewx/wicket/internal/signing"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/tokens"
)

// The keys of the host are checked twice. Freeze reads every signing
// credential store once and fails when a credential cannot sign with its
// algorithm; the high security profile and the warnings about algorithms judge
// the same credentials. Afterwards every read goes through the functions the
// key material service gets with RestrictKeys, because a store may hand out
// another key at any time: a key that cannot be used is then withheld, so that
// it fails neither the key set document nor the validation of tokens.

// How long Freeze waits for each signing credential store of the host. The
// limit of the high security profile is longer, because a store that does not
// answer then fails the start. Tests shorten both.
var (
	signingCredentialReadLimit                    = 5 * time.Second
	highSecurityProfileSigningCredentialReadLimit = 30 * time.Second
)

// maxWithheldKeyWarnings is how many withheld keys are logged one by one.
// Anonymous requests lead to the check, and a store may hand out another key
// each time.
const maxWithheldKeyWarnings = 100

// signingCredentialRead is what one signing credential store of the host
// answered at start. credential is nil while the store holds none; err is safe
// to log.
type signingCredentialRead struct {
	nilStore   bool
	credential *tokens.SigningCredentials
	err        error
}

// requireUsableSigningCredentials panics with every signing credential of the
// host that cannot sign, and every nil in the list of stores, at once. It
// returns what the stores answered, so that nothing reads them again; a store
// that failed is left to the caller. With automatic key management the stores
// are not used and not read.
func (c *ServerConfig) requireUsableSigningCredentials(keyManagement keymgmt.Config) []signingCredentialRead {
	reads := c.readHostSigningCredentials(keyManagement)
	var problems []string
	for index, read := range reads {
		if read.nilStore {
			problems = append(problems, fmt.Sprintf("signing credential store %d is nil", index))
		} else if read.credential != nil {
			if err := signing.CheckCredential(read.credential); err != nil {
				problems = append(problems, fmt.Sprintf("signing credential of store %d: %s", index, err))
			}
		}
	}
	if len(problems) > 0 {
		panic("signing credentials cannot be used: " + strings.Join(problems, "; "))
	}
	return reads
}

func (c *ServerConfig) readHostSigningCredentials(keyManagement keymgmt.Config) []signingCredentialRead {
	if keyManagement.Enabled {
		return nil
	}
	limit := signingCredentialReadLimit
	if c.HighSecurityProfileEnabled() {
		limit = highSecurityProfileSigningCredentialReadLimit
	}
	return readSigningCredentials(c.SigningCredentialStores(), limit)
}

// readSigningCredentials returns the answer of each of stores, in their order.
// All are asked at the same time, so none takes time from another. A store that
// has not answered after limit is given up, even when it goes on after its
// context has ended; its goroutine then stays until it returns. A panic of a
// store in time is a panic of the caller.
func readSigningCredentials(stores []storage.SigningCredentialStore, limit time.Duration) []signingCredentialRead {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	type outcome struct {
		read     signingCredentialRead
		panicked any
	}
	outcomes := make([]chan outcome, len(stores))
	for index, store := range stores {
		// Buffered, so that a late answer does not hold its goroutine.
		outcomes[index] = make(chan outcome, 1)
		go func() {
			var result outcome
			defer func() {
				result.panicked = recover()
				outcomes[index] <- result
			}()
			result.read = readSigningCredential(ctx, store)
		}()
	}
	reads := make([]signingCredentialRead, len(stores))
	for index := range outcomes {
		var result outcome
		select {
		case result = <-outcomes[index]:
		case <-ctx.Done():
			// An answer that came while an earlier store was waited for counts.
			select {
			case result = <-outcomes[index]:
			default:
				result.read.err = storeerr.Wrap("read signing credentials", ctx.Err())
			}
		}
		if result.panicked != nil {
			panic(result.panicked)
		}
		reads[index] = result.read
	}
	return reads
}

func readSigningCredential(ctx context.Context, store storage.SigningCredentialStore) signingCredentialRead {
	if holdsNil(store) {
		return signingCredentialRead{nilStore: true}
	}
	credential, err := store.GetSigningCredentials(ctx)
	if err != nil {
		return signingCredentialRead{err: storeerr.Wrap("read signing credentials", err)}
	}
	return signingCredentialRead{credential: credential}
}

// holdsNil reports whether value is nil or an interface that holds a nil
// pointer or function. A nil map or slice may be a working value of its type.
func holdsNil(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	return (v.Kind() == reflect.Pointer || v.Kind() == reflect.Func) && v.IsNil()
}

// withheldKey names a key that was withheld and logged.
type withheldKey struct {
	message, kid, reason string
}

// withheldKeys holds what was logged about the withheld keys of a server.
type withheldKeys struct {
	mu     sync.Mutex
	logged map[withheldKey]struct{}
	full   bool
}

// report logs key once, and nothing more than a notice after
// maxWithheldKeyWarnings of them.
func (w *withheldKeys) report(logger *slog.Logger, key withheldKey) {
	switch isNew, full := w.add(key); {
	case full:
		logger.Warn("more keys are withheld; no further one is logged")
	case isNew:
		logger.Warn(key.message, slog.String("kid", key.kid), slog.String("reason", key.reason))
	}
}

// add reports whether key is to be logged, or that it is the first one beyond
// the limit.
func (w *withheldKeys) add(key withheldKey) (isNew, full bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, logged := w.logged[key]; logged || w.full {
		return false, false
	}
	if len(w.logged) == maxWithheldKeyWarnings {
		w.full = true
		return false, true
	}
	if w.logged == nil {
		w.logged = map[withheldKey]struct{}{}
	}
	w.logged[key] = struct{}{}
	return true, false
}

// usesCredential reports whether the server may sign with credential.
func (c *ServerConfig) usesCredential(credential *tokens.SigningCredentials, logger *slog.Logger) bool {
	err := signing.CheckCredential(credential)
	if err != nil {
		c.withheldKeys.report(logger, withheldKey{
			message: "signing credential withheld: it cannot sign with its algorithm; the next usable credential signs instead",
			kid:     credential.Kid,
			reason:  err.Error(),
		})
	}
	return err == nil
}

// usesValidationKey reports whether the server publishes key and accepts
// tokens signed with it.
func (c *ServerConfig) usesValidationKey(key *models.SecurityKeyInfo, logger *slog.Logger) bool {
	err := signing.CheckValidationKey(key)
	if err != nil {
		c.withheldKeys.report(logger, withheldKey{
			message: "validation key withheld: it is not published, and tokens signed with it are refused",
			kid:     key.KeyId,
			reason:  err.Error(),
		})
	}
	return err == nil
}
