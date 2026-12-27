// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/handlers/results"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/services"
)

// userInfoDPoP holds what the userinfo endpoint needs to accept DPoP bound
// access tokens.
type userInfoDPoP struct {
	verifier *dpop.Verifier
	registry replay.Registry
	options  dpop.Options
	clock    services.SystemClock
	// algorithms is what the algs parameter of a challenge lists.
	algorithms []string
	// externalBase is the trusted external base URL set by
	// SetDPoPExternalBaseUrl; "" derives the htu from the request.
	externalBase string
	// nonces is set by SetDPoPNonces; nil leaves server nonces off.
	nonces *dpop.NonceSealer
	// surface names the side the nonces of a request are issued for, the
	// one the token endpoint uses.
	surface func(*http.Request) (string, bool)
}

// SetDPoP makes the userinfo endpoint accept access tokens presented with
// the DPoP authorization scheme (RFC 9449 section 7). Such a request has to
// carry a proof for the request whose ath matches the token and whose key
// is the one the token's cnf.jkt names; the registry then records the proof
// identifier. Every rejection on that path, and the rejection of a DPoP
// bound token presented as a bearer token, is answered with a DPoP
// challenge. A request presenting no access token is answered with a
// bearer and a DPoP challenge. Without it the handler never reads the DPoP
// scheme or header. Server nonces are demanded only after SetDPoPNonces.
func (h *UserInfoHandler) SetDPoP(verifier *dpop.Verifier, registry replay.Registry, options dpop.Options, clock services.SystemClock) {
	algorithms := slices.Clone(options.SigningAlgorithms)
	if len(algorithms) == 0 {
		algorithms = dpop.DefaultOptions().SigningAlgorithms
	}
	h.dpop = &userInfoDPoP{
		verifier: verifier, registry: registry, options: options, clock: clock, algorithms: algorithms,
		surface: authorizationServerNonceSurface,
	}
}

// SetDPoPNonces makes the endpoint demand a server nonce (RFC 9449 section
// 8) in every proof presented with the DPoP scheme, checked by sealer on the
// surface the token endpoint uses, so the nonces of either endpoint are
// accepted by the other. A proof without an accepted nonce is answered with
// a use_dpop_nonce challenge carrying a fresh nonce in the DPoP-Nonce
// header; no other response carries one. It must follow SetDPoP, whose
// options have to set RequireNonce; it panics otherwise.
func (h *UserInfoHandler) SetDPoPNonces(sealer *dpop.NonceSealer) {
	if h.dpop == nil {
		panic("SetDPoPNonces requires SetDPoP")
	}
	if !h.dpop.options.RequireNonce {
		panic(dpopNoncesWithoutRequireNonce)
	}
	h.dpop.nonces = sealer
}

// SetDPoPExternalBaseUrl makes the endpoint expect the htu claim of a
// proof to name base, without its trailing slashes, followed by the escaped
// path of the request, as the token endpoint does (see
// TokenHandler.SetDPoPExternalBaseUrl). An empty base restores the
// derivation from the request. It must follow SetDPoP.
func (h *UserInfoHandler) SetDPoPExternalBaseUrl(base string) {
	if h.dpop == nil {
		panic("SetDPoPExternalBaseUrl requires SetDPoP")
	}
	h.dpop.externalBase = base
}

// carriesFormAccessToken reports whether a form body also presents an access
// token, which a request using the Authorization header must not do
// (RFC 6750 section 2). A body that cannot be read counts as presenting one.
func carriesFormAccessToken(r *http.Request) bool {
	if !extensions.HasApplicationFormContentType(r) {
		return false
	}
	if err := r.ParseForm(); err != nil {
		return true
	}
	return r.PostForm.Has(wicket.AuthenticationSchemesFormPostBearer)
}

// processDPoP serves a request presenting its access token with the DPoP
// scheme. The stages run in order: the stateless proof checks (ath
// included), the server nonce once SetDPoPNonces was called, token
// validation, the cnf.jkt match, the certificate binding, and only then the
// registration of the proof identifier.
func (h *UserInfoHandler) processDPoP(w http.ResponseWriter, r *http.Request, token string, malformed bool) error {
	d := h.dpop
	if malformed || carriesFormAccessToken(r) {
		return d.challenge(w, r, wicket.ProtectedResourceErrorsInvalidRequest, "")
	}

	proof, err := d.verifier.VerifyForResource(r.Header.Values(wicket.DPoPHeaderName), r.Method, requestEndpointUri(d.externalBase, r), token, d.clock.Now())
	if err != nil {
		h.logDPoPRejection(slog.LevelInfo, err.Error())
		return d.challenge(w, r, wicket.TokenErrorsInvalidDPoPProof, "")
	}
	if d.nonces != nil {
		if written, err := h.checkDPoPNonce(w, r, &proof); written {
			return err
		}
	}

	validationResult, err := h.requestValidator.ValidateRequest(r.Context(), token)
	if err != nil {
		return fmt.Errorf("validate userinfo request: %w", err)
	}
	if validationResult.Error != nil {
		return d.challenge(w, r, validationResult.Error, validationResult.Description)
	}
	if validationResult.TokenValidationResult == nil {
		h.logDPoPRejection(slog.LevelWarn, "no token claims")
		return d.challenge(w, r, wicket.ProtectedResourceErrorsInvalidToken, "")
	}
	tokenClaims := validationResult.TokenValidationResult.Claims
	thumbprint, bound, err := boundThumbprint(tokenClaims)
	verdict := dpop.BindingNotBound
	if err == nil {
		verdict = dpop.JudgeBinding(&proof, thumbprint, bound)
	}
	switch verdict {
	case dpop.BindingNotBound:
		// A confirmation that cannot be read is refused as not bound.
		h.logDPoPRejection(slog.LevelWarn, "token not bound to a proof key")
		return d.challenge(w, r, wicket.ProtectedResourceErrorsInvalidToken, "")
	case dpop.BindingThumbprintMismatch:
		h.logDPoPRejection(slog.LevelWarn, "proof key does not match the token")
		return d.challenge(w, r, wicket.ProtectedResourceErrorsInvalidToken, "")
	}
	if err := h.checkCertificateBinding(r, tokenClaims); err != nil {
		return d.challenge(w, r, wicket.ProtectedResourceErrorsInvalidToken, "")
	}

	err = dpop.Register(r.Context(), d.registry, proof, d.options, d.clock.Now())
	switch {
	case err == nil:
	case errors.Is(err, dpop.ErrReplayedProof):
		h.logDPoPRejection(slog.LevelWarn, "replay")
		return d.challenge(w, r, wicket.TokenErrorsInvalidDPoPProof, "")
	default:
		if h.logger != nil {
			logRegistrationFailure(r.Context(), h.logger, err)
		}
		writeClientAuthenticationUnavailable(w)
		return nil
	}

	return h.respond(w, r, validationResult)
}

// checkDPoPNonce checks the server nonce of proof, which passed the
// stateless checks. An accepted nonce sets the deadline the registration
// expiry accounts for; a missing or refused one is answered with a
// use_dpop_nonce challenge carrying a fresh nonce, the only response of the
// endpoint carrying one. A nonce that cannot be checked or issued, the
// issuer unknown included, ends the request with a server error. written
// reports that a response was written.
func (h *UserInfoHandler) checkDPoPNonce(w http.ResponseWriter, r *http.Request, proof *dpop.Proof) (written bool, err error) {
	d := h.dpop
	surface, ok := d.surface(r)
	if !ok {
		return true, h.dpopNonceUnavailable(w, r, errors.New("issuer unavailable"))
	}
	reason := "nonce missing"
	if proof.Nonce != "" {
		deadline, err := d.nonces.Check(proof.Nonce, surface, d.clock.Now())
		switch {
		case err == nil:
			proof.NonceDeadline = deadline
			return false, nil
		case !errors.Is(err, dpop.ErrInvalidNonce):
			return true, h.dpopNonceUnavailable(w, r, err)
		}
		reason = err.Error()
	}
	nonce, err := d.nonces.Issue(surface, d.clock.Now())
	if err != nil {
		return true, h.dpopNonceUnavailable(w, r, err)
	}
	h.logDPoPRejection(slog.LevelInfo, reason)
	challenge := results.NewDPoPChallengeResult(wicket.TokenErrorsUseDPoPNonce, dpopNonceRequiredDescription, d.algorithms)
	challenge.Nonce = nonce
	return true, challenge.Execute(w, r)
}

// dpopNonceUnavailable answers a request whose server nonce cannot be
// checked or issued with the fixed server error. Only the type of the
// innermost cause is recorded.
func (h *UserInfoHandler) dpopNonceUnavailable(w http.ResponseWriter, r *http.Request, cause error) error {
	dpopVerdict{outcome: dpopUnavailable, cause: cause}.log(r.Context(), h.logger)
	writeClientAuthenticationUnavailable(w)
	return nil
}

// rejectBoundBearer refuses a token bound to a DPoP proof key, or one whose
// confirmation cannot be read, presented as a bearer token (RFC 9449
// section 7.2). It reports whether a response was written. While DPoP is
// enabled the refusal is a DPoP challenge, otherwise a bearer one.
func (h *UserInfoHandler) rejectBoundBearer(w http.ResponseWriter, r *http.Request, tokenClaims []*claims.Claim) (written bool, err error) {
	thumbprint, bound, err := boundThumbprint(tokenClaims)
	if err == nil && dpop.JudgeBinding(nil, thumbprint, bound) == dpop.BindingAccepted {
		return false, nil
	}
	if h.dpop != nil {
		h.logDPoPRejection(slog.LevelWarn, "bearer token bound to a proof key or with a malformed confirmation")
		return true, h.dpop.challenge(w, r, wicket.ProtectedResourceErrorsInvalidToken, "")
	}
	return true, results.NewProtectedResourceErrorResult(wicket.ProtectedResourceErrorsInvalidToken, "").Execute(w, r)
}

// boundThumbprint returns the proof key thumbprint the cnf claim of a token
// binds it to. A token without a cnf claim, or whose cnf has no jkt, is not
// bound; a malformed cnf, or more than one cnf claim, is an error.
func boundThumbprint(tokenClaims []*claims.Claim) (thumbprint string, bound bool, err error) {
	var cnf []any
	for _, claim := range tokenClaims {
		if claim != nil && claim.Type == wicket.JwtClaimTypesConfirmation {
			cnf = append(cnf, claim.Value)
		}
	}
	switch len(cnf) {
	case 0:
		return "", false, nil
	case 1:
		if cnf[0] == nil {
			// A cnf claim that is present but null is not a confirmation.
			return "", false, dpop.ErrMalformedConfirmation
		}
		return dpop.ConfirmationThumbprint(cnf[0])
	default:
		return "", false, errMultipleConfirmations
	}
}

func (d *userInfoDPoP) challenge(w http.ResponseWriter, r *http.Request, code error, description string) error {
	return results.NewDPoPChallengeResult(code, description, d.algorithms).Execute(w, r)
}

// logDPoPRejection records why a DPoP request was refused: as a warning when
// its token was valid, since a token without the key it is bound to may have
// been stolen, and as information when only the proof was judged, since anybody
// can send one. Neither the token nor the proof is part of the record.
func (h *UserInfoHandler) logDPoPRejection(level slog.Level, reason string) {
	if h.logger != nil {
		h.logger.Log(context.Background(), level, "userinfo DPoP request rejected", slog.String("reason", reason))
	}
}
