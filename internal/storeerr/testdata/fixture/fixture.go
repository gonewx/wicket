// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package fixture exercises the storage error redaction gate. It is
// type-checked by gate_test.go and never built.
package fixture

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/gonewx/wicket/dynamicscheme"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

type deps struct {
	clients   storage.ClientStore
	sessions  session.Store
	providers dynamicscheme.ProviderStore
	messages  storage.MessageStore[string]
	logger    *slog.Logger
}

func bareReturn(ctx context.Context, d deps) error {
	_, err := d.clients.FindClientById(ctx, "id") // verdict: 违规
	if err != nil {
		return err // violation
	}
	return nil
}

func wrapW(ctx context.Context, d deps) error {
	if err := d.sessions.DeleteSession(ctx, "sid"); err != nil { // verdict: 违规
		return fmt.Errorf("delete: %w", err) // violation
	}
	return nil
}

func join(ctx context.Context, d deps, other error) error {
	err := d.sessions.TouchSession(ctx, "sid", time.Time{}) // verdict: 违规
	if err != nil {
		return errors.Join(other, err) // violation
	}
	return nil
}

func logged(ctx context.Context, d deps) {
	if _, err := d.sessions.GetSession(ctx, "sid"); err != nil { // verdict: 违规
		d.logger.Warn("lookup failed", slog.Any("error", err)) // violation
	}
}

func loggedText(ctx context.Context, d deps) {
	if _, err := d.sessions.GetSession(ctx, "sid"); err != nil { // verdict: 违规
		d.logger.Warn("lookup failed", slog.String("error", err.Error())) // violation
	}
}

func directReturn(ctx context.Context, d deps) (*models.Client, error) {
	return d.clients.FindClientById(ctx, "id") // verdict: 违规 // violation
}

func directArgument(d deps) error {
	return fmt.Errorf("delete: %w", d.providers.DeleteProvider("scheme")) // verdict: 违规 // violation
}

func namedResult(d deps) (err error) {
	_, err = d.providers.AllProviders() // verdict: 违规
	return                              // violation
}

func storedInField(d deps, holder *struct{ err error }) {
	_, holder.err = d.providers.AllProviders() // verdict: 违规 // violation
}

func allowedWithoutReason(ctx context.Context, d deps) error {
	if _, err := d.messages.Read(ctx, "handle"); err != nil { // verdict: 违规
		//storeerr:allow
		return err // violation
	}
	return nil
}

func allowedWithReason(ctx context.Context, d deps) error {
	if _, err := d.messages.Read(ctx, "handle"); err != nil { // verdict: 豁免
		//storeerr:allow the caller only compares it with a sentinel
		return err
	}
	return nil
}

func allowedOnCall(ctx context.Context, d deps) error {
	//storeerr:allow handed to an unexported helper that redacts it
	_, err := d.clients.FindClientById(ctx, "id") // verdict: 豁免
	if err != nil {
		return helperRedacts(err)
	}
	return nil
}

func helperRedacts(err error) error { return storeerr.Wrap("find client", err) }

func redacted(ctx context.Context, d deps) error {
	_, err := d.clients.FindClientById(ctx, "id") // verdict: 已脱敏
	if errors.Is(err, storage.ErrNotFound) {
		return nil
	}
	var target *storeerr.OpError
	if errors.As(err, &target) || err == nil {
		return nil
	}
	d.logger.Warn("lookup failed", storeerr.Attr(err))
	return storeerr.Wrap("find client", err)
}

func redactedThenReused(ctx context.Context, d deps, other func() error) error {
	err := d.sessions.DeleteSession(ctx, "sid") // verdict: 已脱敏
	if err != nil {
		return storeerr.Fixed("delete session failed", err)
	}
	err = other()
	return err
}

func reassignedFromHelper(ctx context.Context, d deps, answer func(error) (bool, error)) error {
	_, err := d.sessions.GetSession(ctx, "sid") // verdict: 违规
	conflict, err := answer(err)                // violation
	if conflict {
		return nil
	}
	return err
}

func compared(ctx context.Context, d deps) bool {
	_, err := d.sessions.GetSession(ctx, "sid") // verdict: 仅比较
	return err == nil
}

func comparedInline(d deps) bool {
	return d.providers.DeleteProvider("scheme") != nil // verdict: 仅比较
}

func ignored(ctx context.Context, d deps) {
	_ = d.sessions.DeleteSession(ctx, "sid") // verdict: 忽略
	d.sessions.DeleteSession(ctx, "sid")     // verdict: 忽略
}

func generic[S storage.ClientStore](ctx context.Context, store S) error {
	_, err := store.FindClientById(ctx, "id") // verdict: 违规
	return err                                // violation
}

// Decorator forwards ClientStore; its forwarding call is exempt.
type Decorator struct{ inner storage.ClientStore }

func (d *Decorator) FindClientById(ctx context.Context, id string) (*models.Client, error) {
	return d.inner.FindClientById(ctx, id) // verdict: 装饰器
}

// Entry reaches a port directly.
func Entry(ctx context.Context, d deps) error {
	return redacted(ctx, d)
}

// EntryThroughHelper reaches a port through unexported helpers.
func EntryThroughHelper(ctx context.Context, d deps) error {
	return indirect(ctx, d)
}

func indirect(ctx context.Context, d deps) error { return wrapW(ctx, d) }

// NotAnEntry reaches a port only through another exported function.
func NotAnEntry(ctx context.Context, d deps) error { return Entry(ctx, d) }

// Service has an exported method reaching a port.
type Service struct{ d deps }

func (s *Service) Run(ctx context.Context) bool { return compared(ctx, s.d) }

func reassignedInNestedBlock(ctx context.Context, d deps, c bool, other func() error) error {
	_, err := d.sessions.GetSession(ctx, "sid") // verdict: 违规
	if c {
		err = other()
	}
	return err // violation
}

func loopBackEdge(ctx context.Context, d deps) error {
	var err error
	for i := 0; i < 2; i++ {
		if err != nil {
			return err // violation
		}
		_, err = d.sessions.GetSession(ctx, "sid") // verdict: 违规
	}
	return nil
}

func loopKilledBeforeCall(ctx context.Context, d deps, other func() error) error {
	var err error
	for i := 0; i < 2; i++ {
		err = other()
		if err != nil {
			return err
		}
		_, err = d.sessions.GetSession(ctx, "sid") // verdict: 已脱敏
		if err != nil {
			return storeerr.Wrap("get session", err)
		}
		err = other()
	}
	return err
}

func closureBeforeCall(ctx context.Context, d deps) error {
	var err error
	defer func() {
		if err != nil {
			d.logger.Warn("failed", "error", err) // violation
		}
	}()
	_, err = d.sessions.GetSession(ctx, "sid") // verdict: 违规
	if err != nil {
		return storeerr.Wrap("get session", err)
	}
	err = nil
	return err
}

func assignedInClosure(ctx context.Context, d deps) error {
	var err error
	func() {
		_, err = d.sessions.GetSession(ctx, "sid") // verdict: 违规
	}()
	return err // violation
}

func methodValue(ctx context.Context, d deps) error {
	get := d.sessions.GetSession // verdict: 违规 // violation
	_, err := get(ctx, "sid")
	return err
}

func methodExpression(ctx context.Context, d deps) error {
	find := storage.ClientStore.FindClientById // verdict: 违规 // violation
	_, err := find(d.clients, ctx, "id")
	return err
}

func methodExpressionCalled(ctx context.Context, d deps) error {
	_, err := storage.ClientStore.FindClientById(d.clients, ctx, "id") // verdict: 违规
	return err                                                         // violation
}

var packageLevel = func(ctx context.Context, d deps) error {
	_, err := d.sessions.GetSession(ctx, "sid") // verdict: 违规
	return err                                  // violation
}

func variableOp(ctx context.Context, d deps, id string) error {
	_, err := d.clients.FindClientById(ctx, id) // verdict: 违规
	if err != nil {
		return storeerr.Wrap("find client "+id, err) // violation
	}
	return nil
}

// NotADecorator has a method named like the port method but does not
// implement the port.
type NotADecorator struct{ inner storage.ClientStore }

func (s *NotADecorator) FindClientById(ctx context.Context, id string, extra int) (*models.Client, error) {
	return s.inner.FindClientById(ctx, id) // verdict: 违规 // violation
}

// LoggingDecorator implements the port but logs the raw error.
type LoggingDecorator struct {
	inner  storage.ClientStore
	logger *slog.Logger
}

func (s *LoggingDecorator) FindClientById(ctx context.Context, id string) (*models.Client, error) {
	client, err := s.inner.FindClientById(ctx, id) // verdict: 违规
	if err != nil {
		s.logger.Warn("lookup failed", "error", err) // violation
		return nil, err                              // violation
	}
	return client, nil
}

// RedactingStore implements the port and redacts the error it forwards; it
// is judged as any other caller.
type RedactingStore struct{ inner storage.ClientStore }

func (s *RedactingStore) FindClientById(ctx context.Context, id string) (*models.Client, error) {
	client, err := s.inner.FindClientById(ctx, id) // verdict: 已脱敏
	return client, storeerr.Wrap("find client", err)
}

func loggedThroughErrorAttr(ctx context.Context, d deps) {
	if _, err := d.sessions.GetSession(ctx, "sid"); err != nil { // verdict: 违规
		d.logger.Warn("lookup failed", storeerr.ErrorAttr(err)) // violation
	}
}

func comparedWithSentinel(ctx context.Context, d deps) bool {
	_, err := d.clients.FindClientById(ctx, "id") // verdict: 违规
	return err == storage.ErrNotFound             // violation
}

func typeAsserted(ctx context.Context, d deps) bool {
	_, err := d.clients.FindClientById(ctx, "id") // verdict: 违规
	_, ok := err.(*storeerr.OpError)              // violation
	return ok
}

func switchedOn(ctx context.Context, d deps) bool {
	_, err := d.clients.FindClientById(ctx, "id") // verdict: 违规
	switch err {                                  // violation
	case storage.ErrNotFound:
		return true
	}
	return false
}

func breakSkipsKill(ctx context.Context, d deps, other func() error) error {
	var err error
	for {
		_, err = d.sessions.GetSession(ctx, "sid") // verdict: 违规
		if err != nil {
			break
		}
		err = other()
		break
	}
	return err // violation
}

func continueSkipsKill(ctx context.Context, d deps, other func() error, n int) error {
	var err error
	for i := 0; i < n; i++ {
		_, err = d.sessions.GetSession(ctx, "sid") // verdict: 违规
		if err != nil {
			continue
		}
		err = other()
	}
	return err // violation
}

func breakBeforeLaterKill(ctx context.Context, d deps, other func() error, n int) error {
	_, err := d.sessions.GetSession(ctx, "sid") // verdict: 已脱敏
	if err != nil {
		d.logger.Warn("lookup failed", storeerr.Attr(err))
	}
	switch n {
	case 1:
		break
	}
	err = other()
	return err
}

func runChecked(ctx context.Context, d deps, check func(context.Context, deps) bool) bool {
	return check(ctx, d)
}

// EntryThroughFunctionValue reaches a port call through a function value
// handed to a helper.
func EntryThroughFunctionValue(ctx context.Context, d deps) bool {
	return runChecked(ctx, d, compared)
}

func (s *Service) check(ctx context.Context, d deps) bool { return compared(ctx, d) }

// RunThroughMethodValue reaches a port call through a method value handed to
// a helper.
func (s *Service) RunThroughMethodValue(ctx context.Context) bool {
	return runChecked(ctx, s.d, s.check)
}

// EntryThroughFunctionVariable reaches a port call through a package-level
// variable holding a function literal.
func EntryThroughFunctionVariable(ctx context.Context, d deps) error {
	return packageLevel(ctx, d)
}

// ExportedFunctionVariable is itself an entry.
var ExportedFunctionVariable = func(ctx context.Context, d deps) bool {
	return d.providers.DeleteProvider("scheme") != nil // verdict: 仅比较
}
