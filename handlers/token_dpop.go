// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/handlers/results"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/replay"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// dpopProofRequiredDescription is the error description answering a client
// that has to present a DPoP proof and presented none.
const dpopProofRequiredDescription = "DPoP proof required"

// dpopNonceRequiredDescription is the error description answering a proof
// without an accepted server nonce.
const dpopNonceRequiredDescription = "DPoP proof must carry the server nonce"

// nonceSurfacePrefix precedes the issuer in the surface server nonces of
// the authorization server are issued for.
const nonceSurfacePrefix = "authorization-server "

// dpopAcceptance holds what an endpoint needs to accept DPoP proofs: the
// token endpoint and the pushed authorization request endpoint.
type dpopAcceptance struct {
	verifier *dpop.Verifier
	registry replay.Registry
	options  dpop.Options
	clock    services.SystemClock

	// nonces is set by SetDPoPNonces; nil leaves server nonces off.
	nonces *dpop.NonceSealer
	// surface names the side the nonces of a request are issued for.
	surface func(*http.Request) (string, bool)
	// externalBase is the trusted external base URL set by
	// SetDPoPExternalBaseUrl; "" derives the htu from the request.
	externalBase string
}

func newDPoPAcceptance(verifier *dpop.Verifier, registry replay.Registry, options dpop.Options, clock services.SystemClock) *dpopAcceptance {
	return &dpopAcceptance{verifier: verifier, registry: registry, options: options, clock: clock, surface: authorizationServerNonceSurface}
}

// SetDPoP makes the token endpoint accept DPoP proofs (RFC 9449). Without
// it the handler never reads the DPoP header. The registry records proof
// identifiers; it is only called for a proof that passed every stateless
// check and whose client authenticated.
func (h *TokenHandler) SetDPoP(verifier *dpop.Verifier, registry replay.Registry, options dpop.Options, clock services.SystemClock) {
	h.dpop = newDPoPAcceptance(verifier, registry, options, clock)
}

// SetDPoPExternalBaseUrl makes the token endpoint expect the htu claim of
// a proof to name base, without its trailing slashes, followed by the
// escaped path of the request, instead of the URL the request was received
// on. It serves a deployment behind a proxy that terminates TLS or strips a
// path prefix; base is trusted as given. An empty base restores the
// derivation from the request. It must follow SetDPoP.
func (h *TokenHandler) SetDPoPExternalBaseUrl(base string) {
	if h.dpop == nil {
		panic("SetDPoPExternalBaseUrl requires SetDPoP")
	}
	h.dpop.externalBase = base
}

// SetDPoPNonces makes the token endpoint demand a server nonce (RFC 9449
// section 8) in every DPoP proof, issued and checked by sealer. Every
// response to a request carrying a DPoP header then carries a fresh nonce
// in the DPoP-Nonce header. It must follow SetDPoP, whose options have to
// set RequireNonce: the verifier only reads the nonce claim of a proof
// while RequireNonce is set, so it panics otherwise.
func (h *TokenHandler) SetDPoPNonces(sealer *dpop.NonceSealer) {
	if h.dpop == nil {
		panic("SetDPoPNonces requires SetDPoP")
	}
	if !h.dpop.options.RequireNonce {
		panic(dpopNoncesWithoutRequireNonce)
	}
	h.dpop.nonces = sealer
}

// dpopNoncesWithoutRequireNonce is the panic text of a SetDPoPNonces call
// whose SetDPoP options did not set RequireNonce.
const dpopNoncesWithoutRequireNonce = "SetDPoPNonces requires SetDPoP with options.RequireNonce set"

// authorizationServerNonceSurface names the surface the nonces of r are
// issued for: the issuer. The main route and its mutual TLS alias accept
// each other's nonces only while they share the issuer, that is when
// IssuerUri is configured or the alias is served on the same origin; an
// alias on its own host (MutualTls.DomainName) without IssuerUri has its
// own issuer and issues its own nonces, so a client is challenged once per
// host. It reports false when the issuer cannot be
// determined; there is no fallback.
func authorizationServerNonceSurface(r *http.Request) (string, bool) {
	scope := hosting.ScopeFrom(r.Context())
	if scope == nil {
		return "", false
	}
	issuers, ok := godi.Get[services.IssuerNameService](scope)
	if !ok || issuers == nil {
		return "", false
	}
	issuer := issuers.GetCurrent()
	if issuer == "" {
		return "", false
	}
	return nonceSurfacePrefix + issuer, true
}

// dpopOutcome is the verdict of a DPoP stage.
type dpopOutcome int

const (
	// dpopAccepted lets the request go on, with the accepted proof or
	// without one when the request carries none.
	dpopAccepted dpopOutcome = iota
	// dpopProofInvalid refuses a proof that is invalid or was replayed.
	dpopProofInvalid
	// dpopNonceRequired refuses a proof without an accepted server nonce.
	dpopNonceRequired
	// dpopUnavailable ends the request because a backing seam failed.
	dpopUnavailable
)

// dpopVerdict is what a DPoP stage decided. It writes nothing; every
// endpoint answers it in its own way.
type dpopVerdict struct {
	outcome dpopOutcome
	// proof is the accepted proof, nil when the request carries none.
	proof *dpop.Proof
	// nonce is the fresh server nonce the response has to carry in the
	// DPoP-Nonce header, empty when none is to be sent.
	nonce string
	// reason says why a proof was refused.
	reason string
	// cause is the failure of the backing seam.
	cause error
	// registering reports that cause arose registering the proof.
	registering bool
}

// statelessStages runs the DPoP stages that change no state, in order: a
// fresh server nonce is issued, the proof is verified, and its server
// nonce is checked.
func (d *dpopAcceptance) statelessStages(r *http.Request) dpopVerdict {
	nonces := d.nonces != nil && len(r.Header.Values(wicket.DPoPHeaderName)) > 0
	var surface, nonce string
	if nonces {
		var ok bool
		if surface, ok = d.surface(r); !ok {
			return dpopVerdict{outcome: dpopUnavailable, cause: errors.New("issuer unavailable")}
		}
		var err error
		if nonce, err = d.nonces.Issue(surface, d.clock.Now()); err != nil {
			return dpopVerdict{outcome: dpopUnavailable, cause: err}
		}
	}

	proof, err := d.verifyProof(r)
	if err != nil {
		return dpopVerdict{outcome: dpopProofInvalid, nonce: nonce, reason: err.Error()}
	}
	if proof == nil || !nonces {
		return dpopVerdict{outcome: dpopAccepted, proof: proof, nonce: nonce}
	}

	if proof.Nonce == "" {
		return dpopVerdict{outcome: dpopNonceRequired, nonce: nonce, reason: "nonce missing"}
	}
	deadline, err := d.nonces.Check(proof.Nonce, surface, d.clock.Now())
	switch {
	case err == nil:
		proof.NonceDeadline = deadline
		return dpopVerdict{outcome: dpopAccepted, proof: proof, nonce: nonce}
	case errors.Is(err, dpop.ErrInvalidNonce):
		return dpopVerdict{outcome: dpopNonceRequired, nonce: nonce, reason: err.Error()}
	default:
		// No nonce is sent when the nonces cannot be checked.
		return dpopVerdict{outcome: dpopUnavailable, cause: err}
	}
}

// register records the identifier of proof, which passed every stateless
// stage. A replayed identifier makes the proof invalid; any other failure
// of the registry makes the request unavailable.
func (d *dpopAcceptance) register(r *http.Request, proof dpop.Proof) dpopVerdict {
	err := dpop.Register(r.Context(), d.registry, proof, d.options, d.clock.Now())
	switch {
	case err == nil:
		return dpopVerdict{outcome: dpopAccepted, proof: &proof}
	case errors.Is(err, dpop.ErrReplayedProof):
		return dpopVerdict{outcome: dpopProofInvalid, reason: "replay"}
	default:
		return dpopVerdict{outcome: dpopUnavailable, cause: err, registering: true}
	}
}

// log records a refusal or a failure of v for the request of ctx; an
// acceptance is not recorded. The proof and its identifier are never part of
// the record.
func (v dpopVerdict) log(ctx context.Context, logger *slog.Logger) {
	if logger == nil {
		return
	}
	switch v.outcome {
	case dpopProofInvalid, dpopNonceRequired:
		// Anybody can send a proof, and a public client replay its own.
		logger.Info("DPoP proof rejected", slog.String("reason", v.reason))
	case dpopUnavailable:
		if v.registering {
			logRegistrationFailure(ctx, logger, v.cause)
			return
		}
		// The key source error may carry anything, so only the type of
		// the innermost cause is recorded.
		cause := v.cause
		for next := errors.Unwrap(cause); next != nil; next = errors.Unwrap(cause) {
			cause = next
		}
		logger.Error("DPoP server nonce unavailable", slog.String("error_type", fmt.Sprintf("%T", cause)))
	}
}

// dpopStatelessStages runs the stateless DPoP stages for the token
// endpoint. It returns the accepted proof, or nil when r carries none.
// written reports that a response was already written.
func (h *TokenHandler) dpopStatelessStages(w http.ResponseWriter, r *http.Request) (proof *dpop.Proof, written bool, err error) {
	v := h.dpop.statelessStages(r)
	if v.nonce != "" {
		w.Header().Set(wicket.DPoPNonceHeaderName, v.nonce)
	}
	v.log(r.Context(), h.logger)
	switch v.outcome {
	case dpopProofInvalid:
		return nil, true, writeInvalidDPoPProof(w, r)
	case dpopNonceRequired:
		return nil, true, writeUseDPoPNonce(w, r)
	case dpopUnavailable:
		writeClientAuthenticationUnavailable(w)
		return nil, true, nil
	}
	return v.proof, false, nil
}

// writeUseDPoPNonce answers a proof without an accepted server nonce. The
// fresh nonce is already in the response header.
func writeUseDPoPNonce(w http.ResponseWriter, r *http.Request) error {
	response := responses_models.NewTokenErrorResponse()
	response.Error = wicket.TokenErrorsUseDPoPNonce
	response.ErrorDescription = dpopNonceRequiredDescription
	return results.NewTokenErrorResult(response).Execute(w, r)
}

// verifyProof runs the stateless checks of the DPoP proof of r. It returns
// the accepted proof, or nil when r carries none.
func (d *dpopAcceptance) verifyProof(r *http.Request) (*dpop.Proof, error) {
	values := r.Header.Values(wicket.DPoPHeaderName)
	if len(values) == 0 {
		return nil, nil
	}
	proof, err := d.verifier.Verify(values, r.Method, requestEndpointUri(d.externalBase, r), d.clock.Now())
	if err != nil {
		return nil, err
	}
	return &proof, nil
}

// requestEndpointUri is the URI the proof's htu claim has to name: the
// trusted external base followed by the escaped path of the request when
// one is set; otherwise the base URL of the request followed by that path,
// so the main route and its mutual TLS alias each stand for themselves.
func requestEndpointUri(externalBase string, r *http.Request) string {
	if externalBase != "" {
		return dpop.EndpointUri(externalBase, r)
	}
	if scope := hosting.ScopeFrom(r.Context()); scope != nil {
		if urls, ok := godi.Get[services.ServerUrls](scope); ok && urls != nil {
			return dpop.EndpointUri(urls.BaseUrl(), r)
		}
	}
	return dpop.EndpointUri(dpop.RequestOrigin(r), r)
}

// writeInvalidDPoPProof answers a request whose proof is invalid or was
// replayed.
func writeInvalidDPoPProof(w http.ResponseWriter, r *http.Request) error {
	response := responses_models.NewTokenErrorResponse()
	response.Error = wicket.TokenErrorsInvalidDPoPProof
	return results.NewTokenErrorResult(response).Execute(w, r)
}

// enforceAndRegister runs the DPoP stages that follow client authentication:
// a client that requires DPoP is refused without a proof, and the identifier
// of a presented proof is registered. written reports that a response was
// already written.
func (h *TokenHandler) enforceAndRegister(w http.ResponseWriter, r *http.Request, client *storage_models.Client, proof *dpop.Proof) (written bool, err error) {
	if proof == nil {
		if client != nil && client.RequireDPoP {
			response := responses_models.NewTokenErrorResponse()
			response.Error = wicket.TokenErrorsInvalidRequest
			response.ErrorDescription = dpopProofRequiredDescription
			return true, results.NewTokenErrorResult(response).Execute(w, r)
		}
		return false, nil
	}
	v := h.dpop.register(r, *proof)
	v.log(r.Context(), h.logger)
	switch v.outcome {
	case dpopProofInvalid:
		return true, writeInvalidDPoPProof(w, r)
	case dpopUnavailable:
		writeClientAuthenticationUnavailable(w)
		return true, nil
	}
	return false, nil
}

// logRegistrationFailure records that the identifier of a proof could not be
// registered. The text of the underlying error may carry the registry key, so
// only its type is recorded.
func logRegistrationFailure(ctx context.Context, logger *slog.Logger, err error) {
	logger.Log(ctx, storeerr.Level(ctx, err), "DPoP proof could not be registered",
		slog.String("error_type", fmt.Sprintf("%T", registrationCause(err))), storeerr.Elapsed(ctx))
}

// registrationCause returns the registry failure a registration error wraps,
// or err itself when it wraps none.
func registrationCause(err error) error {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		if causes := joined.Unwrap(); len(causes) > 0 {
			return causes[len(causes)-1]
		}
	}
	return err
}
