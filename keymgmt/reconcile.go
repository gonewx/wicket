// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package keymgmt

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/gonewx/wicket/internal/storeerr"
	core_models "github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/tokens"
)

const (
	// maxReconcileSteps bounds the transitions of one refresh ahead of the
	// cleanup.
	maxReconcileSteps = 16

	// crowdedRecords is the number of unexpired records from which creating a
	// key for want of a usable one is logged as unusual.
	crowdedRecords = 8
	// freeRecords is the number of unexpired records from which such a key has
	// to wait 1, 2, 4, ... minutes after the newest record.
	freeRecords = 16
	// maxRecords is the number of unexpired records at which no key is created.
	maxRecords = 48

	// createPause is how long no key is created after a new key turned out
	// unusable when read back; it doubles each time.
	createPause = time.Hour

	// noticeInterval is how often a lasting condition is logged again.
	noticeInterval = time.Hour
)

// workState is what the refresh goroutine remembers between refreshes. Only
// one refresh runs at a time, so it needs no lock.
type workState struct {
	// keys holds the private keys of the last snapshot by key id. They
	// outlive a failure of the protection provider.
	keys map[string]*tokens.SigningCredentials
	// written holds the records written in the last CacheTTL by handle,
	// because the store may read from a replica that lags behind.
	written map[string]*writtenRecord
	// unconfirmed is the last created key until it was read back usable.
	unconfirmed *createdKey
	// pauses counts the created keys in a row that were not readable;
	// pausedAt and pauseFor say how long none is created.
	pauses   int
	pausedAt time.Time
	pauseFor time.Duration

	readFailures      int
	protectionChecked bool

	// notices holds the lasting conditions already logged, by topic.
	notices map[string]notice
}

// notice is a lasting condition as it was last logged.
type notice struct {
	state string
	at    time.Time
}

// The topics of notices.
const (
	noticeNoKey      = "no signing key"
	noticeHeldBack   = "creation held back"
	noticeFailed     = "creation failed"
	noticeSubstitute = "another algorithm signs"
)

// noteworthy reports whether to log a lasting condition: at once when it is new
// or its state has changed, and then hourly.
func (w *workState) noteworthy(topic, state string, now time.Time) bool {
	last, known := w.notices[topic]
	if known && last.state == state && !now.Before(last.at) && now.Before(last.at.Add(noticeInterval)) {
		return false
	}
	if w.notices == nil {
		w.notices = map[string]notice{}
	}
	w.notices[topic] = notice{state: state, at: now}
	return true
}

type writtenRecord struct {
	record *Record
	at     time.Time
	// created marks a record this process created; seen is set once the store
	// returned it. A created record is added to what the store returns until
	// it was seen: one that disappears later was removed by the host.
	created bool
	seen    bool
}

type createdKey struct {
	handle   string
	kid      string
	at       time.Time
	notAfter time.Time
	reported bool
}

// pass is one refresh: the records as this instance knows them, and what
// became of its writes.
type pass struct {
	m   *Manager
	ctx context.Context
	now time.Time

	records []*Record
	// opened memoizes the recovered private keys by handle; nil means the
	// private key cannot be recovered.
	opened map[string]*tokens.SigningCredentials

	// attempted is set once this refresh tried to create a key; created is
	// the handle of that key and bootstrap whether it was made for want of a
	// usable one.
	attempted bool
	created   string
	bootstrap bool
	// heldBack is set when a limit on the number of keys kept this refresh
	// from creating one.
	heldBack bool
	// createFailed is set when a key could not be generated or protected.
	createFailed bool
	// failure is the redacted error that kept the refresh from completing.
	failure error
	// conflicted holds the version at which an update of a handle was refused.
	conflicted map[string]uint64
}

// earlier orders records by creation. Stores may keep times to the second
// only, so the public id decides between equal times.
func earlier(a, b *Record) bool {
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return a.CreatedAt.Before(b.CreatedAt)
	}
	return a.PublicID < b.PublicID
}

func sortByCreation(records []*Record) {
	slices.SortFunc(records, func(a, b *Record) int {
		switch {
		case earlier(a, b):
			return -1
		case earlier(b, a):
			return 1
		}
		return 0
	})
}

// read loads the records and overlays the recent writes of this process. It
// then checks the last created key, so that a store that loses keys is noticed
// before the next one is created. The error is redacted.
func (p *pass) read() error {
	listed, err := p.m.store.List(p.ctx)
	if err != nil {
		return storeerr.Wrap("list key records", err)
	}
	stored := make(map[string]*Record, len(listed))
	records := make([]*Record, 0, len(listed)+1)
	for _, r := range listed {
		if r != nil {
			stored[r.Handle] = r
			records = append(records, r)
		}
	}
	p.confirmCreated(stored)

	work := &p.m.work
	for handle, w := range work.written {
		if p.now.Before(w.at) {
			w.at = p.now
		}
		if p.now.Sub(w.at) >= p.m.cfg.CacheTTL {
			delete(work.written, handle)
			continue
		}
		current := stored[handle]
		switch {
		case current != nil:
			w.seen = true
			if w.record.Version > current.Version {
				records[slices.Index(records, current)] = copyRecord(w.record)
			}
		case w.created && !w.seen:
			records = append(records, copyRecord(w.record))
		}
	}
	p.records = records
	p.opened = map[string]*tokens.SigningCredentials{}
	return nil
}

// confirmCreated checks that the last created key comes back from the store in
// a usable form, and pauses the creation of keys when it does not.
func (p *pass) confirmCreated(stored map[string]*Record) {
	work := &p.m.work
	key := work.unconfirmed
	if key == nil {
		return
	}
	if p.now.Before(key.at) {
		key.at = p.now
	}
	r := stored[key.handle]
	reason := "the store returns the new key without a usable private key"
	if r == nil {
		if p.now.Sub(key.at) < p.m.cfg.CacheTTL {
			return
		}
		reason = "the store does not return the new key"
	} else if p.readsBack(r, key) {
		work.unconfirmed = nil
		work.pauses = 0
		work.pauseFor = 0
		return
	}
	if key.reported {
		return
	}
	key.reported = true
	work.pausedAt = p.now
	work.pauseFor = createPause << min(work.pauses, 20)
	work.pauses++
	p.m.log(slog.LevelError, "a new signing key cannot be used after it was read back; no key is created for a while",
		"kid", key.kid, "reason", reason, "retryAt", p.now.Add(work.pauseFor))
}

// readsBack reports whether the stored form of a created key is usable. It
// looks only at the record, not at keys held in memory.
func (p *pass) readsBack(r *Record, key *createdKey) bool {
	if r.Purpose != PurposeTokenSigning || !p.m.algorithmAllowed(r.Algorithm) || validateWindow(r) != nil {
		return false
	}
	switch r.Phase {
	case PhaseCandidate, PhaseActive:
		if r.expired(p.now) && p.now.Before(key.notAfter) {
			return false
		}
	case PhaseRetained, PhaseRetired:
	default:
		return false
	}
	_, err := p.m.protector.open(r)
	return err == nil
}

// creationPaused reports whether an unusable new key holds back creation.
func (p *pass) creationPaused() bool {
	work := &p.m.work
	if work.pauseFor == 0 {
		return false
	}
	if p.now.Before(work.pausedAt) {
		work.pausedAt = p.now
	}
	return p.now.Before(work.pausedAt.Add(work.pauseFor))
}

// credential recovers the signing credential of a record, or nil. When the
// provider fails, the key of the last snapshot takes its place, provided it
// still belongs to the public key of the record.
func (p *pass) credential(r *Record) *tokens.SigningCredentials {
	if credential, ok := p.opened[r.Handle]; ok {
		return credential
	}
	var credential *tokens.SigningCredentials
	signer, err := p.m.protector.open(r)
	if err != nil {
		p.m.logKeyOnce(r, "the private key of a signing key cannot be recovered or does not match its public key")
		if known := p.m.work.keys[r.PublicID]; known != nil && known.Algorithm == r.Algorithm && matchesPublic(known.Key, r.PublicMaterial) {
			credential = known
		}
	} else if made, err := tokens.NewSigningCredentials(signer, tokens.WithAlgorithm(r.Algorithm), tokens.WithKid(r.PublicID)); err == nil {
		credential = made
	}
	p.opened[r.Handle] = credential
	return credential
}

// usable reports whether this instance can sign with an active or candidate
// record: a valid, unexpired record of an allowed algorithm whose private key
// it can recover. NotBefore plays no part: an active key was found ripe by
// some instance, whose clock may be ahead of this one.
func (p *pass) usable(r *Record) bool {
	if r.Phase != PhaseActive && r.Phase != PhaseCandidate {
		return false
	}
	if r.Purpose != PurposeTokenSigning || r.expired(p.now) || validateWindow(r) != nil {
		return false
	}
	if !p.m.algorithmAllowed(r.Algorithm) {
		if r.Phase == PhaseActive {
			p.m.logKeyOnce(r, "an active key uses an algorithm that is no longer allowed; it does not sign but stays published")
		}
		return false
	}
	return p.credential(r) != nil
}

// usableKeys returns the usable active and candidate records, oldest first.
func (p *pass) usableKeys() (actives, candidates []*Record) {
	for _, r := range p.records {
		if !p.usable(r) {
			continue
		}
		if r.Phase == PhaseActive {
			actives = append(actives, r)
		} else {
			candidates = append(candidates, r)
		}
	}
	sortByCreation(actives)
	sortByCreation(candidates)
	return actives, candidates
}

func (p *pass) ofDefaultAlgorithm(r *Record) bool {
	return r.Algorithm == p.m.cfg.DefaultAlgorithm
}

// rotated returns the usable records that decide whether a new key is due:
// those of the default algorithm, as new keys are of that one. While there is
// none, such as after a change of DefaultAlgorithm, all of them count.
func (p *pass) rotated(actives, candidates []*Record) ([]*Record, []*Record) {
	if !slices.ContainsFunc(actives, p.ofDefaultAlgorithm) && !slices.ContainsFunc(candidates, p.ofDefaultAlgorithm) {
		return actives, candidates
	}
	return ofAlgorithm(actives, p.m.cfg.DefaultAlgorithm), ofAlgorithm(candidates, p.m.cfg.DefaultAlgorithm)
}

func ofAlgorithm(records []*Record, algorithm string) []*Record {
	return slices.DeleteFunc(slices.Clone(records), func(r *Record) bool { return r.Algorithm != algorithm })
}

// superseded reports whether a key of the algorithm of r that was created no
// earlier is among actives, which are sorted by creation.
func superseded(r *Record, actives []*Record) bool {
	same := ofAlgorithm(actives, r.Algorithm)
	return len(same) > 0 && !earlier(same[len(same)-1], r)
}

// published reports whether a key has been published long enough for every
// instance and relying party to know it.
func (p *pass) published(r *Record) bool {
	return !p.now.Before(r.CreatedAt.Add(p.m.effectiveLead()))
}

// ripe reports whether a key has been published long enough and its time to
// sign has come.
func (p *pass) ripe(r *Record) bool {
	return !p.now.Before(r.NotBefore) && p.published(r)
}

// standIn returns the candidate to sign with now because the default algorithm
// has no active key, for instance after the host withdrew it. It does not wait
// for its NotBefore, which was chosen to follow that key, but has to be
// published long enough. Of several the one meant to sign first is taken.
func (p *pass) standIn(actives, candidates []*Record) *Record {
	if slices.ContainsFunc(actives, p.ofDefaultAlgorithm) {
		return nil
	}
	var first *Record
	for _, c := range ofAlgorithm(candidates, p.m.cfg.DefaultAlgorithm) {
		if p.published(c) && (first == nil || c.NotBefore.Before(first.NotBefore)) {
			first = c
		}
	}
	return first
}

// advance applies the transitions signing depends on, one at a time.
func (p *pass) advance() {
	for i := 0; i < maxReconcileSteps; i++ {
		if !p.step() {
			return
		}
	}
	p.m.log(slog.LevelWarn, "key lifecycle reconciliation stopped before convergence", "steps", maxReconcileSteps)
}

// step applies the most urgent transition and reports whether to look again.
func (p *pass) step() bool {
	actives, candidates := p.usableKeys()

	if c := p.standIn(actives, candidates); c != nil {
		return p.activate(c)
	}

	// Nothing can sign: put the oldest candidate to use, or create one. A new
	// key starts as a candidate, so that instances that create one at the same
	// time settle on the oldest.
	if len(actives) == 0 {
		if len(candidates) > 0 {
			return p.activate(candidates[0])
		}
		return p.m.cfg.AutoCreate && p.create(nil)
	}

	// A ripe candidate replaces older keys of its algorithm.
	for _, c := range slices.Backward(candidates) {
		if p.ripe(c) && !superseded(c, actives) {
			return p.activate(c)
		}
	}

	// The last usable key nears its end: create its successor, unless one is
	// waiting already. A key of another algorithm is no successor, see rotated.
	// Only candidates this instance can use count, so those of
	// others do not hold back its own. A waiting candidate counts even when it
	// is close to its end itself: a new key would not outrank it, and would be
	// dropped below and created again by every refresh.
	rotatedActives, waiting := p.rotated(actives, candidates)
	if last := p.lastToExpire(rotatedActives, waiting); len(waiting) == 0 && p.rotationDue(last) && p.create(last) {
		return true
	}

	// Another instance was faster: drop the key this refresh created.
	for i, c := range ofAlgorithm(candidates, p.m.cfg.DefaultAlgorithm) {
		if c.Handle == p.created && (i > 0 || p.bootstrap) {
			next := copyRecord(c)
			next.Phase = PhaseRetired
			return p.update(next, "signing key retired in favour of one created at the same time")
		}
	}
	return false
}

// lastToExpire returns the usable record that expires last, or nil when one
// does not expire at all.
func (p *pass) lastToExpire(actives, candidates []*Record) *Record {
	var last *Record
	for _, r := range slices.Concat(actives, candidates) {
		if r.NotAfter.IsZero() {
			return nil
		}
		if last == nil || r.NotAfter.After(last.NotAfter) {
			last = r
		}
	}
	return last
}

func (p *pass) rotationDue(last *Record) bool {
	return last != nil && !p.now.Before(last.NotAfter.Add(-p.m.rotationWindow()))
}

// activate moves a candidate into the active phase.
func (p *pass) activate(r *Record) bool {
	next := copyRecord(r)
	next.Phase = PhaseActive
	if start := p.now.Add(-p.m.cfg.ClockSkew); !p.ripe(r) && next.NotBefore.After(start) {
		next.NotBefore = start
	}
	if !p.published(r) && r.Handle != p.created {
		p.m.log(slog.LevelWarn, "activating a signing key before it was published long enough, because no other key can sign",
			append(keyAttrs(r), "publishedFor", p.now.Sub(r.CreatedAt))...)
	}
	return p.update(next, "signing key activated")
}

// update writes a changed record and reports whether to go on: after a lost
// race the records are read again. message is logged on success.
func (p *pass) update(next *Record, message string) bool {
	expected := next.Version
	err := p.m.store.Update(p.ctx, copyRecord(next), expected)
	switch {
	case err == nil:
		next.Version = expected + 1
		p.wrote(next, false)
		for i, r := range p.records {
			if r.Handle == next.Handle {
				p.records[i] = next
			}
		}
		p.logTransition(next, message)
		return true
	case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrDuplicateKey), errors.Is(err, ErrRecordNotFound):
		if version, again := p.conflicted[next.Handle]; again && version == expected {
			// The store keeps answering with an outdated record.
			p.fail("update key record", storeerr.Wrap("update key record", err))
			return false
		}
		if p.conflicted == nil {
			p.conflicted = map[string]uint64{}
		}
		p.conflicted[next.Handle] = expected
		return p.reread()
	default:
		p.fail("update key record", storeerr.Wrap("update key record", err))
		return false
	}
}

func (p *pass) reread() bool {
	if err := p.read(); err != nil {
		p.fail("list key records", err)
		return false
	}
	return true
}

// fail records a redacted store error and logs its type.
func (p *pass) fail(operation string, err error) {
	p.failure = err
	if p.m.base.Err() == nil {
		p.m.log(slog.LevelWarn, "a key store operation failed", "operation", operation, storeerr.Attr(err))
	}
}

// wrote remembers a record this process has just written.
func (p *pass) wrote(r *Record, created bool) {
	work := &p.m.work
	if work.written == nil {
		work.written = map[string]*writtenRecord{}
	}
	entry := work.written[r.Handle]
	if entry == nil {
		entry = &writtenRecord{created: created}
		work.written[r.Handle] = entry
	}
	entry.record = copyRecord(r)
	entry.at = p.now
}

func (p *pass) logTransition(r *Record, message string) {
	args := keyAttrs(r)
	switch r.Phase {
	case PhaseRetained, PhaseRetired:
		if !r.RetainUntil.IsZero() {
			args = append(args, "retainUntil", r.RetainUntil)
		} else {
			args = append(args, "notAfter", r.NotAfter)
		}
	default:
		args = append(args, "notBefore", r.NotBefore, "notAfter", r.NotAfter)
	}
	p.m.log(slog.LevelInfo, message, args...)
}

// unexpired returns the active and candidate records before NotAfter, whether
// or not this instance can use them. They count towards the limits.
func (p *pass) unexpired() []*Record {
	var out []*Record
	for _, r := range p.records {
		if (r.Phase == PhaseActive || r.Phase == PhaseCandidate) && !r.expired(p.now) {
			out = append(out, r)
		}
	}
	return out
}

// mayCreate applies the limits on the number of keys. They follow from the
// stored records, so they hold across restarts and instances.
func (p *pass) mayCreate(bootstrap bool) bool {
	if p.attempted || p.creationPaused() {
		return false
	}
	unexpired := p.unexpired()
	n := len(unexpired)
	usable := 0
	var newest, firstExpiry time.Time
	for _, r := range unexpired {
		if p.usable(r) {
			usable++
		}
		if r.CreatedAt.After(newest) && !r.CreatedAt.After(p.now.Add(p.m.cfg.ClockSkew)) {
			newest = r.CreatedAt
		}
		if !r.NotAfter.IsZero() && (firstExpiry.IsZero() || r.NotAfter.Before(firstExpiry)) {
			firstExpiry = r.NotAfter
		}
	}
	if n >= maxRecords {
		p.heldBack = true
		if !p.m.work.noteworthy(noticeHeldBack, "limit", p.now) {
			return false
		}
		args := []any{"unexpired", n, "usable", usable}
		if !firstExpiry.IsZero() {
			args = append(args, "firstExpiry", firstExpiry)
		}
		p.m.log(slog.LevelError, "no signing key is created: the store holds too many unexpired key records", args...)
		return false
	}
	if !bootstrap {
		return true
	}
	if n >= freeRecords && !newest.IsZero() {
		// The shift is capped where the duration would overflow.
		retryAt := newest.Add(time.Minute << min(n-freeRecords, 24))
		if p.now.Before(retryAt) {
			p.heldBack = true
			if p.m.work.noteworthy(noticeHeldBack, retryAt.UTC().Format(time.RFC3339Nano), p.now) {
				p.m.log(slog.LevelError, "no signing key is created yet: the store holds many unexpired key records this instance cannot use",
					"unexpired", n, "usable", usable, "retryAt", retryAt)
			}
			return false
		}
	}
	if n >= crowdedRecords {
		p.m.log(slog.LevelWarn, "the store holds many unexpired key records this instance cannot use; check whether the data protection key changes with every deployment",
			"unexpired", n, "usable", usable)
	}
	return true
}

// missingReason says why no stored key can sign.
func (p *pass) missingReason() string {
	reason := "there is no key"
	for _, r := range p.unexpired() {
		if p.m.algorithmAllowed(r.Algorithm) {
			return "the private keys cannot be recovered"
		}
		reason = "the algorithms of the keys are not allowed"
	}
	return reason
}

// create stores a new candidate and reads the records again. With a
// predecessor the key is its successor and is published before it signs;
// without one it is needed at once.
func (p *pass) create(predecessor *Record) bool {
	bootstrap := predecessor == nil
	if !p.mayCreate(bootstrap) {
		return false
	}
	p.attempted = true
	record, err := p.newRecord(predecessor)
	if err != nil {
		p.failure = err
		cause := "the key could not be generated"
		if errors.Is(err, ErrProtectorUnavailable) {
			cause = "the data protection provider does not return the private key it was given"
		}
		p.createFailed = true
		if p.m.work.noteworthy(noticeFailed, cause, p.now) {
			p.m.log(slog.LevelWarn, "a signing key could not be created", "reason", cause)
		}
		return false
	}
	reason := p.missingReason()
	err = p.m.store.Create(p.ctx, copyRecord(record))
	switch {
	case err == nil:
		record.Version = 1
		p.created, p.bootstrap = record.Handle, bootstrap
		p.m.work.unconfirmed = &createdKey{handle: record.Handle, kid: record.PublicID, at: p.now, notAfter: record.NotAfter}
		p.wrote(record, true)
		p.records = append(p.records, record)
		p.logTransition(record, "signing key created")
		if bootstrap {
			p.m.log(slog.LevelWarn, "a signing key is used without having been published ahead",
				append(keyAttrs(record), "reason", reason)...)
		}
	case errors.Is(err, ErrDuplicateKey), errors.Is(err, ErrVersionConflict), errors.Is(err, ErrRecordNotFound):
		p.fail("create key record", storeerr.Wrap("create key record", err))
	default:
		p.fail("create key record", storeerr.Wrap("create key record", err))
		return false
	}
	return p.reread()
}

// newRecord generates and protects a key. The private key is recovered from
// its protected form before anything is stored.
func (p *pass) newRecord(predecessor *Record) (*Record, error) {
	alg := p.m.cfg.DefaultAlgorithm
	// The text of an error of the random source stays out of the result.
	gen, err := generateKey(alg, p.m.entropy)
	if err != nil {
		return nil, storeerr.Fixed("keymgmt: a signing key could not be generated", err)
	}
	handle, err := p.m.newHandle()
	if err != nil {
		return nil, storeerr.Fixed("keymgmt: a signing key could not be generated", err)
	}
	record := &Record{
		Handle:         handle,
		PublicID:       gen.publicID,
		Purpose:        PurposeTokenSigning,
		Algorithm:      alg,
		Phase:          PhaseCandidate,
		CreatedAt:      p.now,
		PublicMaterial: gen.publicDER,
	}
	if predecessor == nil {
		// Instances of any version may use the key at once.
		record.NotBefore = p.now.Add(-p.m.cfg.ClockSkew)
		record.NotAfter = p.now.Add(p.m.cfg.RotationInterval)
	} else {
		// The priority of a key of another algorithm is what the host gave
		// that algorithm, not the default one.
		if predecessor.Algorithm == alg {
			record.Priority = predecessor.Priority
		}
		// A successor created early is published longer, but does not sign
		// earlier: that would shorten the use of every key.
		record.NotBefore = p.now.Add(p.m.effectiveLead())
		if start := predecessor.NotAfter.Add(-p.m.handover()); start.After(record.NotBefore) {
			record.NotBefore = start
		}
		record.NotAfter = record.NotBefore.Add(p.m.cfg.RotationInterval)
	}
	if err := p.m.protector.seal(record, gen.privateDER); err != nil {
		return nil, err
	}
	return record, validateWindow(record)
}

func (m *Manager) newHandle() (string, error) {
	buf := make([]byte, 16)
	if _, err := io.ReadFull(m.entropy, buf); err != nil {
		return "", fmt.Errorf("generate key handle: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// buildSnapshot turns the records into what callers are served.
func (p *pass) buildSnapshot() *snapshot {
	m := p.m
	actives, candidates := p.usableKeys()
	snap := &snapshot{
		builtAt:    p.now,
		freshUntil: p.now.Add(m.cfg.CacheTTL),
		staleUntil: p.now.Add(m.staleLimit()),
	}
	signing := p.signingRecords(actives, candidates)
	p.reportSubstitute(signing)
	for _, r := range signing {
		snap.signing = append(snap.signing, SigningCandidate{
			Credential: p.credential(r),
			Priority:   r.Priority,
			NotBefore:  r.NotBefore,
			NotAfter:   r.NotAfter,
			CreatedAt:  r.CreatedAt,
		})
	}
	for _, c := range snap.signingAt(p.now, m.cfg.AllowMultipleActive) {
		if !c.NotAfter.IsZero() && c.NotAfter.Before(snap.freshUntil) {
			snap.freshUntil = c.NotAfter
		}
	}
	if len(snap.signing) == 0 {
		snap.freshUntil = p.now
		snap.signingErr = ErrNoSigningKey
		switch {
		case p.failure != nil:
			snap.signingErr = errors.Join(ErrNoSigningKey, p.failure)
		case !m.cfg.AutoCreate:
			snap.signingErr = fmt.Errorf("%w: automatic creation disabled and no active key", ErrNoSigningKey)
		}
	}
	rotatedActives, waiting := p.rotated(actives, candidates)
	if last := p.lastToExpire(rotatedActives, waiting); !m.cfg.AutoCreate && len(waiting) == 0 && p.rotationDue(last) {
		m.log(slog.LevelWarn, "the active signing key is about to expire and has no successor",
			append(keyAttrs(last), "notAfter", last.NotAfter)...)
	}

	snap.validation, snap.validationErr = m.buildValidation(p.records, p.now)
	if len(snap.validation) == 0 && snap.validationErr == nil {
		snap.validationErr = p.failure
	}

	m.work.keys = map[string]*tokens.SigningCredentials{}
	for _, r := range slices.Concat(actives, candidates) {
		m.work.keys[r.PublicID] = p.credential(r)
	}
	return snap
}

// reportSubstitute logs every hour while keys can sign, but none of the default
// algorithm. The manager makes no key of it before the last of the others nears
// its end, and none at all when that key does not expire.
func (p *pass) reportSubstitute(signing []*Record) {
	if len(signing) == 0 || slices.ContainsFunc(signing, p.ofDefaultAlgorithm) {
		delete(p.m.work.notices, noticeSubstitute)
		return
	}
	if p.m.work.noteworthy(noticeSubstitute, signing[0].PublicID, p.now) {
		p.m.log(slog.LevelWarn, "no key of the default algorithm can sign; clients without an algorithm list get another one until the next rotation",
			append(keyAttrs(signing[0]), "defaultAlgorithm", p.m.cfg.DefaultAlgorithm)...)
	}
}

// signingRecords picks the records to sign with, best first: the ripe active
// ones by the selection rule. When none is ripe it is the oldest one, so that
// instances that started together agree. A candidate that was published long
// enough stands in when it could not be activated for a failure of the store.
func (p *pass) signingRecords(actives, candidates []*Record) []*Record {
	var ripe []*Record
	if c := p.standIn(actives, candidates); c != nil {
		p.logNotActivated(c)
		ripe = append(ripe, c)
	}
	for _, r := range actives {
		if p.ripe(r) {
			ripe = append(ripe, r)
		}
	}
	if len(ripe) > 0 {
		slices.SortStableFunc(ripe, func(a, b *Record) int {
			switch {
			case p.lessPreferred(a, b):
				return -1
			case p.lessPreferred(b, a):
				return 1
			}
			return 0
		})
		return ripe
	}
	if len(actives) > 0 {
		return actives[:1]
	}
	for _, r := range candidates {
		if p.ripe(r) {
			p.logNotActivated(r)
			return []*Record{r}
		}
	}
	return nil
}

func (p *pass) logNotActivated(r *Record) {
	p.m.log(slog.LevelWarn, "signing with a key whose activation could not be stored",
		append(keyAttrs(r), "publishedFor", p.now.Sub(r.CreatedAt))...)
}

// buildValidation produces JWKS-facing public key material for candidate,
// active and retained keys. A candidate publishes from creation so its kid is
// resolvable before it may sign, and NotBefore never hides a key: another
// instance, whose clock is ahead, may already sign with it. A key whose record
// is damaged is left out with a warning; this instance does not sign with it
// either. When that leaves no key at all it is an error.
func (m *Manager) buildValidation(records []*Record, now time.Time) ([]*core_models.SecurityKeyInfo, error) {
	var out []*core_models.SecurityKeyInfo
	omitted := 0
	for _, r := range records {
		if r == nil || !r.withinPublishWindow(now, m.cfg.ClockSkew) {
			continue
		}
		if validateWindow(r) != nil {
			m.logKeyOnce(r, "leaving a key with an invalid order of times out of the key set")
			omitted++
			continue
		}
		pub, err := recoverPublicKey(r.PublicMaterial)
		if err != nil {
			m.logKeyOnce(r, "leaving a key with a damaged public key out of the key set")
			omitted++
			continue
		}
		out = append(out, &core_models.SecurityKeyInfo{
			Key:              pub,
			SigningAlgorithm: r.Algorithm,
			KeyId:            r.PublicID,
		})
	}
	if len(out) == 0 && omitted > 0 {
		return nil, fmt.Errorf("no validation key survived: %d key(s) had unusable public material", omitted)
	}
	slices.SortStableFunc(out, func(a, b *core_models.SecurityKeyInfo) int { return strings.Compare(a.KeyId, b.KeyId) })
	return out, nil
}

// cleanUp moves records whose time is over into their next phase, after the
// result was published. It uses what is left of the refresh and stops at the
// first failure; the next refresh goes on. All transitions but one follow from
// the clock, so any instance may make them.
func (p *pass) cleanUp() {
	actives, _ := p.usableKeys()
	for _, r := range slices.Clone(p.records) {
		if p.ctx.Err() != nil {
			return
		}
		next, message := p.overdue(r, actives)
		if next == nil {
			continue
		}
		expected := next.Version
		err := p.m.store.Update(p.ctx, copyRecord(next), expected)
		switch {
		case err == nil:
			next.Version = expected + 1
			p.wrote(next, false)
			p.logTransition(next, message)
		case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrRecordNotFound), errors.Is(err, ErrDuplicateKey):
			// Another instance took care of the record.
		default:
			if p.ctx.Err() == nil {
				p.fail("update key record", storeerr.Wrap("update key record", err))
			}
			return
		}
	}
}

// overdue returns the changed record when its phase has ended, or nil.
func (p *pass) overdue(r *Record, actives []*Record) (*Record, string) {
	skew := p.m.cfg.ClockSkew
	past := func(t time.Time) bool { return !t.IsZero() && !p.now.Before(t.Add(skew)) }
	next := copyRecord(r)
	switch r.Phase {
	case PhaseActive:
		if !past(r.NotAfter) {
			return nil, ""
		}
		next.Phase = PhaseRetained
		if next.RetainUntil.IsZero() {
			next.RetainUntil = p.now.Add(p.m.cfg.RetentionDuration)
		}
		return next, "signing key expired; it stays published"
	case PhaseRetained:
		if !past(r.RetainUntil) {
			return nil, ""
		}
		next.Phase = PhaseRetired
		return next, "retained key retired"
	case PhaseCandidate:
		if past(r.NotAfter) {
			next.Phase = PhaseRetired
			return next, "candidate key expired unused"
		}
		// A candidate this instance cannot use may be the next key of others.
		outdated := !p.now.Before(r.CreatedAt.Add(2*p.m.effectiveLead())) && superseded(r, actives)
		if !outdated || !p.usable(r) {
			return nil, ""
		}
		next.Phase = PhaseRetired
		return next, "candidate key retired, a newer key is active"
	}
	return nil, ""
}

// lessPreferred orders records best-first by the single selection rule: only a
// higher priority puts another algorithm before the default one.
func (p *pass) lessPreferred(a, b *Record) bool {
	if a.Priority != b.Priority {
		return a.Priority > b.Priority
	}
	if x, y := p.ofDefaultAlgorithm(a), p.ofDefaultAlgorithm(b); x != y {
		return x
	}
	if !a.NotBefore.Equal(b.NotBefore) {
		return a.NotBefore.After(b.NotBefore)
	}
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return a.CreatedAt.After(b.CreatedAt)
	}
	return a.PublicID < b.PublicID
}
