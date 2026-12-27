// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/internal/authtime"
	"github.com/gonewx/wicket/internal/loginreceipt"
	"github.com/gonewx/wicket/internal/storeerr"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// loginClockTolerance is how far the clock that wrote auth_time may be behind
// the clock of this server.
const loginClockTolerance = 60 * time.Second

// refusedLogin is a reason for which a request that returned from the login
// page is refused, as logged, with what the host can do about it.
type refusedLogin struct{ reason, advice string }

var (
	loginTimeUnknown = refusedLogin{"auth_time unknown",
		"give auth_time when the login page calls SignIn"}
	loginNotNewer = refusedLogin{"auth_time not newer than the previous session",
		"the login page has to authenticate the user again and must not write the old auth_time"}
	loginBeforeRequest = refusedLogin{"auth_time before the request",
		"the session is older than the request, or the clock of the login page is slow"}
	loginWithoutSubject = refusedLogin{"no sub",
		"the ticket needs a sub claim"}
	loginWithoutProvider = refusedLogin{"no idp",
		"give idp when the login page calls SignIn"}
	loginOfAnotherUser = refusedLogin{"other user than id_token_hint",
		"the user the hint names has to log in"}
	loginTooOld = refusedLogin{"session too old",
		"the session exceeds max_age or UserSsoLifetime"}
)

// RecordLoginEntry makes Handle demand the login a request asks for with
// prompt=login, prompt=select_account, max_age or id_token_hint, or the client
// with UserSsoLifetime. When the user is sent to the login page, the account
// creation page or another page, the return URL carries a receipt of when that
// was and who was logged in. A request that returns gets no further unless the
// receipt and the session show what the request asks for; it is refused rather
// than sent to the login page again and again.
//
// The receipts are signed with the credential of keys and verified with its
// validation keys. A processKey that is not empty is used instead, for a
// server that has no signing credential: such receipts are only good for the
// process that issued them. The request validator has to be wrapped by
// validators/impl.NewAuthorizeLoginEvidenceValidator with the same keys.
//
// Without this call a request counts as logged in once it was sent to the
// login page.
func (g *AuthorizeInteractionResponseGenerator) RecordLoginEntry(keys services.KeyMaterialService, processKey []byte) {
	g.receipts = loginreceipt.New(keys, processKey)
}

// withLoginReceipt completes interaction with the receipt the request has to
// return with: a new one on the way to a page that logs the user in, the one
// received on the way to the consent page.
func (g *AuthorizeInteractionResponseGenerator) withLoginReceipt(ctx context.Context, req *validators_models.ValidatedAuthorizeRequest, interaction *responses_models.InteractionResponse) *responses_models.InteractionResponse {
	if g.receipts == nil || req == nil || req.Raw == nil || interaction.IsError() {
		return interaction
	}
	if interaction.IsConsent {
		if len(req.LoginReceipts) > 0 {
			req.Raw[loginreceipt.Parameter] = slices.Clone(req.LoginReceipts)
		}
		return interaction
	}
	if !interaction.IsLogin && !interaction.IsRedirect() || !asksForLoginEvidence(req) {
		return interaction
	}

	now := g.clock.Now()
	subject := ""
	authenticatedAt := int64(0)
	if extensions.ClaimsPrincipalIsAuthenticated(req.Subject) {
		subject = sessionSubject(req)
		authenticatedAt, _ = authtime.Of(req.Subject, now)
	}
	receipt, err := g.receipts.Issue(ctx, req.IssuerName, loginreceipt.NewContent(now, authenticatedAt, subject), req.ToOptimizedRawValues())
	if err != nil {
		g.logger.Log(ctx, storeerr.Level(ctx, err), "Login receipt cannot be issued, the user is not sent to the login page",
			slog.String("clientId", req.ClientId), storeerr.ErrorAttr(err), storeerr.Elapsed(ctx))
		// The cause stays reachable, so that whoever answers the request can tell
		// a fault from a caller that left; its text is not passed on.
		return &responses_models.InteractionResponse{Error: storeerr.Fixed(responses_models.ErrInteractionUnavailable.Error(),
			errors.Join(responses_models.ErrInteractionUnavailable, err))}
	}
	req.Raw.Set(loginreceipt.Parameter, receipt)
	return interaction
}

// asksForLoginEvidence reports whether req has to show on its return that the
// user logged in, or at least visited the page.
func asksForLoginEvidence(req *validators_models.ValidatedAuthorizeRequest) bool {
	return req.Raw.Get(wicket.SuppressedPrompt) != "" || req.MaxAge != nil || req.HintedSubjectId != "" ||
		req.Client != nil && req.Client.UserSsoLifetime > 0
}

// requiredLogin decides about the login stage of a request whose login
// evidence is recorded, see RecordLoginEntry.
func (g *AuthorizeInteractionResponseGenerator) requiredLogin(req *validators_models.ValidatedAuthorizeRequest) *responses_models.InteractionResponse {
	// The prompt the client sent counts, not what is left of it: enforced
	// acr_values suppress login as well, for a request that never asked for it.
	newLogin := slices.Contains(req.OriginalPromptModes, wicket.PromptModesLogin) || req.MaxAge != nil && *req.MaxAge == 0
	prompted := slices.Contains(req.OriginalPromptModes, wicket.PromptModesLogin) || slices.Contains(req.OriginalPromptModes, wicket.PromptModesSelectAccount)
	lost := lostLoginReceipt(req)
	// again: the request has not been to the login page, or too long ago.
	again := req.LoginReceiptState == "" || req.LoginReceiptState == loginreceipt.StateExpired

	refusal := wicket.AuthorizeErrorsLoginRequired
	if !newLogin && prompted {
		refusal = wicket.AuthorizeErrorsAccountSelectionRequired
	}
	loggedIn, uncertain, why := g.loggedInSince(req)

	if !extensions.ClaimsPrincipalIsAuthenticated(req.Subject) {
		if lost && prompted {
			return g.refuseLogin(req, refusal, why)
		}
		return sendToLogin(req)
	}
	if newLogin || prompted {
		switch {
		case again:
			return sendToLogin(req)
		case lost:
			return g.refuseLogin(req, refusal, why)
		case newLogin && uncertain:
			return sendToLogin(req)
		case newLogin && !loggedIn:
			return g.refuseLogin(req, refusal, why)
		}
	}

	unmet := func(why refusedLogin) *responses_models.InteractionResponse {
		if again {
			return sendToLogin(req)
		}
		return g.refuseLogin(req, wicket.AuthorizeErrorsLoginRequired, why)
	}

	subject := sessionSubject(req)
	if subject == "" {
		return unmet(loginWithoutSubject)
	}
	if !g.subjectActive(req) {
		return sendToLogin(req)
	}
	if req.HintedSubjectId != "" && req.HintedSubjectId != subject {
		return unmet(loginOfAnotherUser)
	}
	if provider := extensions.GetIdentityProviderFromPrincipal(req.Subject); !providerAccepted(req, provider) {
		if provider == "" {
			return unmet(loginWithoutProvider)
		}
		return sendToLogin(req)
	}

	if g.sessionWithinLimits(req) || loggedIn {
		return &responses_models.InteractionResponse{}
	}
	switch {
	case again || uncertain:
		return sendToLogin(req)
	case req.LoginReceiptState == loginreceipt.StateMissing && req.ConsentAnswered:
		// The session was recent enough when the request went to the consent
		// page, without a receipt, and grew too old there. The answer is
		// used up, so this happens once.
		return sendToLogin(req)
	case lost && why != loginTimeUnknown:
		why = loginTooOld
	}
	return g.refuseLogin(req, wicket.AuthorizeErrorsLoginRequired, why)
}

// loggedInSince reports whether the user logged in since the request was sent
// to the login page. When that is uncertain, the clock of the login page may
// be slow, or the session may be from just before the request. Otherwise why
// says what speaks against it.
func (g *AuthorizeInteractionResponseGenerator) loggedInSince(req *validators_models.ValidatedAuthorizeRequest) (loggedIn, uncertain bool, why refusedLogin) {
	authenticatedAt, known := authtime.Of(req.Subject, g.clock.Now())
	if !known {
		return false, false, loginTimeUnknown
	}
	if req.LoginReceiptState != loginreceipt.StateValid {
		return false, false, loginBeforeRequest
	}
	entry := loginreceipt.Content{IssuedAt: req.LoginRequestedAt, PreviousAuthenticationTime: req.PreviousAuthenticationTime, User: req.LoginRequestedBy}
	switch {
	case authenticatedAt <= entry.PreviousAuthenticationTime:
		return false, false, loginNotNewer
	case authenticatedAt < entry.IssuedAt-int64(loginClockTolerance/time.Second):
		return false, false, loginBeforeRequest
	case authenticatedAt >= entry.IssuedAt || entry.IssuedTo(sessionSubject(req)):
		return true, false, refusedLogin{}
	}
	return false, true, loginBeforeRequest
}

// sessionWithinLimits reports whether the session is recent enough for max_age
// and for the client's UserSsoLifetime. max_age=0 asks for a new login instead.
func (g *AuthorizeInteractionResponseGenerator) sessionWithinLimits(req *validators_models.ValidatedAuthorizeRequest) bool {
	now := g.clock.Now()
	authenticatedAt, known := authtime.Of(req.Subject, now)
	within := func(seconds int) bool {
		return known && !olderThan(now, authenticatedAt, seconds)
	}
	if req.MaxAge != nil && *req.MaxAge > 0 && !within(*req.MaxAge) {
		return false
	}
	return req.Client == nil || req.Client.UserSsoLifetime <= 0 || within(req.Client.UserSsoLifetime)
}

// olderThan reports whether more than limit seconds passed since
// authenticatedAt. A limit too long for a time.Duration is none.
func olderThan(now time.Time, authenticatedAt int64, limit int) bool {
	if int64(limit) > math.MaxInt64/int64(time.Second) {
		return false
	}
	return now.Sub(time.Unix(authenticatedAt, 0)) > time.Duration(limit)*time.Second
}

// providerAccepted reports whether provider, the identity provider of the
// session, is one the request and the client accept. An unknown one satisfies
// no restriction.
func providerAccepted(req *validators_models.ValidatedAuthorizeRequest, provider string) bool {
	if requested := req.GetIdP(); requested != "" && requested != provider {
		return false
	}
	if req.Client == nil {
		return true
	}
	if !req.Client.EnableLocalLogin && (provider == "" || provider == wicket.LocalIdentityProvider) {
		return false
	}
	return len(req.Client.IdentityProviderRestrictions) == 0 || provider != "" && slices.Contains(req.Client.IdentityProviderRestrictions, provider)
}

// sessionSubject is the sub of the session, or "" when it is not a text.
func sessionSubject(req *validators_models.ValidatedAuthorizeRequest) string {
	if req.Subject == nil || len(req.Subject.Identities) == 0 {
		return ""
	}
	claim := req.Subject.Identities[0].FindFirst(wicket.JwtClaimTypesSubject)
	if claim == nil {
		return ""
	}
	subject, _ := claim.Value.(string)
	return subject
}

// lostLoginReceipt reports whether req returned from an interaction without a
// receipt that can be read. A new visit to the login page would lose the next
// one as well.
func lostLoginReceipt(req *validators_models.ValidatedAuthorizeRequest) bool {
	switch req.LoginReceiptState {
	case "", loginreceipt.StateValid, loginreceipt.StateExpired:
		return false
	}
	return true
}

// sendToLogin answers with the login page. The login and select_account
// prompts are suppressed for the return.
func sendToLogin(req *validators_models.ValidatedAuthorizeRequest) *responses_models.InteractionResponse {
	suppressed := slices.Clone(req.SuppressedPromptModes)
	for _, prompt := range req.PromptModes {
		if (prompt == wicket.PromptModesLogin || prompt == wicket.PromptModesSelectAccount) && !slices.Contains(suppressed, prompt) {
			suppressed = append(suppressed, prompt)
		}
	}
	if len(suppressed) > len(req.SuppressedPromptModes) {
		req.SuppressedPromptModes = suppressed
		if req.Raw != nil {
			req.Raw.Set(wicket.SuppressedPrompt, strings.Join(suppressed, " "))
		}
		req.PromptModes = slices.DeleteFunc(slices.Clone(req.PromptModes), func(prompt string) bool {
			return slices.Contains(suppressed, prompt)
		})
	}
	return &responses_models.InteractionResponse{IsLogin: true}
}

func (g *AuthorizeInteractionResponseGenerator) refuseLogin(req *validators_models.ValidatedAuthorizeRequest, refusal error, why refusedLogin) *responses_models.InteractionResponse {
	receipt := req.LoginReceiptState
	// Anybody can open an address that says the login page was visited. That a
	// user who is logged in is refused points at the login page.
	level := slog.LevelInfo
	if extensions.ClaimsPrincipalIsAuthenticated(req.Subject) {
		level = slog.LevelWarn
	}
	g.logger.Log(context.Background(), level, "Authorization request refused, the required login did not take place",
		slog.String("clientId", req.ClientId), slog.String("receipt", receipt),
		slog.String("reason", why.reason), slog.String("advice", why.advice))
	return &responses_models.InteractionResponse{Error: refusal}
}
