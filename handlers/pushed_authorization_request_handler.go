// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/handlers/results"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/services"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// PushedAuthorizationPusher stores the parameters of a pushed authorization
// request. pushedauth.Service implements it.
type PushedAuthorizationPusher interface {
	// Push stores parameters for client and returns the request_uri and its
	// lifetime in seconds.
	Push(ctx context.Context, client *storage_models.Client, parameters url.Values) (string, int, error)
}

var _ PushedAuthorizationPusher = (*pushedauth.Service)(nil)

// pushedClientAuthenticationParameters authenticate the push; they are
// removed before the parameters are validated and stored.
var pushedClientAuthenticationParameters = []string{
	"client_secret",
	"client_assertion",
	"client_assertion_type",
}

// pushedDPoPKeyMismatchDescription answers a push whose dpop_jkt names
// another key than its DPoP proof.
const pushedDPoPKeyMismatchDescription = "dpop_jkt does not match the DPoP proof"

// pushedAuthorizationServerErrorBody is the whole body of a push that failed
// for an infrastructure reason.
const pushedAuthorizationServerErrorBody = "Internal Server Error\n"

// PushedAuthorizationRequestHandler serves the pushed authorization request
// endpoint of RFC 9126: an authenticated client posts the parameters of an
// authorization request and receives the request_uri that stands for them.
// It is only routed while pushed authorization requests are enabled.
type PushedAuthorizationRequestHandler struct {
	clientValidator  validators.ClientSecretValidator
	requestValidator validators.AuthorizeRequestValidator
	pusher           PushedAuthorizationPusher
	logger           *slog.Logger

	// dpop is set by SetDPoP; nil leaves the DPoP header unread.
	dpop *dpopAcceptance
}

// NewPushedAuthorizationRequestHandler builds the handler. clientValidator is
// the client authenticator every authenticated endpoint uses.
func NewPushedAuthorizationRequestHandler(
	clientValidator validators.ClientSecretValidator,
	requestValidator validators.AuthorizeRequestValidator,
	pusher PushedAuthorizationPusher,
	logger *slog.Logger,
) *PushedAuthorizationRequestHandler {
	return &PushedAuthorizationRequestHandler{
		clientValidator:  clientValidator,
		requestValidator: requestValidator,
		pusher:           pusher,
		logger:           logger,
	}
}

// SetDPoP makes the endpoint accept a DPoP proof in the DPoP header (RFC
// 9449 section 10.1): the proof is checked as at the token endpoint, its key
// binds the authorization code when the push carries no dpop_jkt, and a
// dpop_jkt naming another key is refused. Without it the handler never
// reads the DPoP header. The registry records proof identifiers, in the
// same space as the token endpoint; it is only called for a push that
// passed every other check.
func (h *PushedAuthorizationRequestHandler) SetDPoP(verifier *dpop.Verifier, registry replay.Registry, options dpop.Options, clock services.SystemClock) {
	h.dpop = newDPoPAcceptance(verifier, registry, options, clock)
}

// SetDPoPExternalBaseUrl makes the endpoint expect the htu claim of a
// proof to name base, without its trailing slashes, followed by the escaped
// path of the request, as the token endpoint does (see
// TokenHandler.SetDPoPExternalBaseUrl). An empty base restores the
// derivation from the request. It must follow SetDPoP.
func (h *PushedAuthorizationRequestHandler) SetDPoPExternalBaseUrl(base string) {
	if h.dpop == nil {
		panic("SetDPoPExternalBaseUrl requires SetDPoP")
	}
	h.dpop.externalBase = base
}

// SetDPoPNonces makes the endpoint demand a server nonce (RFC 9449 section
// 8) in every DPoP proof, issued and checked by sealer on the surface the
// token endpoint uses, so the nonces of either endpoint are accepted by the
// other. Every response to a push carrying a DPoP header then carries a
// fresh nonce in the DPoP-Nonce header. It must follow SetDPoP, whose
// options have to set RequireNonce; it panics otherwise.
func (h *PushedAuthorizationRequestHandler) SetDPoPNonces(sealer *dpop.NonceSealer) {
	if h.dpop == nil {
		panic("SetDPoPNonces requires SetDPoP")
	}
	if !h.dpop.options.RequireNonce {
		panic(dpopNoncesWithoutRequireNonce)
	}
	h.dpop.nonces = sealer
}

func (h *PushedAuthorizationRequestHandler) Process(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodPost {
		return results.NewMethodNotAllowedResult(http.MethodPost).Execute(w, r)
	}
	if !extensions.HasApplicationFormContentType(r) {
		return results.NewStatusCodeResult(http.StatusUnsupportedMediaType).Execute(w, r)
	}
	if err := r.ParseForm(); err != nil {
		return writePushedAuthorizationError(w, wicket.AuthorizeErrorsInvalidRequest, "")
	}

	// Every stateless DPoP stage, the server nonce challenge included, runs
	// before client authentication, as at the token endpoint.
	var proof *dpop.Proof
	if h.dpop != nil {
		v := h.dpop.statelessStages(r)
		if written, err := h.answerDPoP(w, r, v); written || err != nil {
			return err
		}
		proof = v.proof
	}

	clientResult := h.clientValidator.Validate(r)
	if clientResult != nil && errors.Is(clientResult.Error, clientassertion.ErrAuthenticationUnavailable) {
		writeClientAuthenticationUnavailable(w)
		return nil
	}
	if clientResult == nil || clientResult.Error != nil || clientResult.Client == nil {
		h.debug("pushed authorization client authentication failed")
		return results.NewClientAuthenticationErrorResult(authorizationChallenge(r)).Execute(w, r)
	}
	client := clientResult.Client

	// RFC 9126 section 2.1 carries the parameters in the request body; the
	// query string is never consulted.
	parameters := make(url.Values, len(r.PostForm))
	for key, list := range r.PostForm {
		parameters[key] = slices.Clone(list)
	}
	if ids, present := parameters[wicket.AuthorizeRequestClientId]; present {
		if len(ids) != 1 || ids[0] != client.ClientId {
			return writePushedAuthorizationError(w, wicket.AuthorizeErrorsInvalidRequest, "client_id does not match the authenticated client")
		}
	} else {
		parameters.Set(wicket.AuthorizeRequestClientId, client.ClientId)
	}
	for _, name := range pushedClientAuthenticationParameters {
		delete(parameters, name)
	}
	// The key of the proof binds the authorization code as if it had been
	// pushed as dpop_jkt; a pushed dpop_jkt is kept and compared below.
	if proof != nil {
		if _, present := parameters[wicket.AuthorizeRequestDPoPJkt]; !present {
			parameters.Set(wicket.AuthorizeRequestDPoPJkt, proof.Thumbprint)
		}
	}

	working := make(url.Values, len(parameters))
	for key, list := range parameters {
		working[key] = slices.Clone(list)
	}
	validation := refuseRepeatedParameters(working, func() *validators_models.AuthorizeRequestValidationResult {
		return h.requestValidator.Validate(r.Context(), working, nil, validators.AuthorizeRequestPhasePush)
	})
	if validation == nil {
		writePushedAuthorizationServerError(w)
		return nil
	}
	if validation.Error != nil {
		if errors.Is(validation.Error, wicket.AuthorizeErrorsServerError) {
			writePushedAuthorizationServerError(w)
			return nil
		}
		h.debug("pushed authorization request rejected", slog.String("clientId", client.ClientId), slog.String("error", validation.Error.Error()))
		return writePushedAuthorizationError(w, validation.Error, validation.Description)
	}

	// The effective dpop_jkt, a request object merged in, has to name the
	// key of the proof; the proof identifier is registered only once the
	// push is otherwise accepted.
	if proof != nil {
		if validation.ValidatedRequest == nil {
			if h.logger != nil {
				h.logger.Error("pushed authorization request validator returned no validated request", slog.String("clientId", client.ClientId))
			}
			writePushedAuthorizationServerError(w)
			return nil
		}
		if validation.ValidatedRequest.DPoPKeyThumbprint != proof.Thumbprint {
			h.debug("pushed authorization request rejected", slog.String("clientId", client.ClientId), slog.String("error", pushedDPoPKeyMismatchDescription))
			return writePushedAuthorizationError(w, wicket.AuthorizeErrorsInvalidRequest, pushedDPoPKeyMismatchDescription)
		}
		if written, err := h.answerDPoP(w, r, h.dpop.register(r, *proof)); written || err != nil {
			return err
		}
	}

	requestURI, expiresIn, err := h.pusher.Push(r.Context(), client, parameters)
	if err != nil {
		if h.logger != nil {
			h.logger.Log(r.Context(), storeerr.Level(r.Context(), err), "pushed authorization request could not be stored",
				slog.String("clientId", client.ClientId), storeerr.ErrorAttr(err), storeerr.Elapsed(r.Context()))
		}
		writePushedAuthorizationServerError(w)
		return nil
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusCreated)
	return json.NewEncoder(w).Encode(struct {
		RequestUri string `json:"request_uri"`
		ExpiresIn  int    `json:"expires_in"`
	}{RequestUri: requestURI, ExpiresIn: expiresIn})
}

// answerDPoP writes the response a DPoP verdict calls for. The fresh server
// nonce goes into the response header whatever follows. written reports
// that a response was written.
func (h *PushedAuthorizationRequestHandler) answerDPoP(w http.ResponseWriter, r *http.Request, v dpopVerdict) (written bool, err error) {
	if v.nonce != "" {
		w.Header().Set(wicket.DPoPNonceHeaderName, v.nonce)
	}
	v.log(r.Context(), h.logger)
	switch v.outcome {
	case dpopProofInvalid:
		return true, writePushedAuthorizationError(w, wicket.TokenErrorsInvalidDPoPProof, "")
	case dpopNonceRequired:
		return true, writePushedAuthorizationError(w, wicket.TokenErrorsUseDPoPNonce, dpopNonceRequiredDescription)
	case dpopUnavailable:
		writeClientAuthenticationUnavailable(w)
		return true, nil
	}
	return false, nil
}

func (h *PushedAuthorizationRequestHandler) debug(msg string, args ...any) {
	if h.logger != nil {
		h.logger.Debug(msg, args...)
	}
}

// writePushedAuthorizationError writes the 400 error response of RFC 9126
// section 2.3.
func writePushedAuthorizationError(w http.ResponseWriter, protocolError error, description string) error {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusBadRequest)
	body := map[string]string{"error": protocolError.Error()}
	if description != "" {
		body["error_description"] = description
	}
	return json.NewEncoder(w).Encode(body)
}

// writePushedAuthorizationServerError answers a push that failed for an
// infrastructure reason, without any detail of the failure.
func writePushedAuthorizationServerError(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte(pushedAuthorizationServerErrorBody))
}
