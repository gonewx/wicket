// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
)

// managementAttempts is how many writes a read, an update or a deletion of
// a client configuration tries before it gives up on revision conflicts.
const managementAttempts = 5

// errNotAuthorized reports that a client configuration request is not
// authorized: the client is not registered, its registration carries no
// registration access token digest, or the presented token does not match
// it. The response does not tell these apart (RFC 7592 sections 2.1, 2.2).
var errNotAuthorized = errors.New("the registration access token is not accepted")

// serverManagedMembers are the members of a client information response
// an update request must not carry (RFC 7592 section 2.2).
var serverManagedMembers = []string{
	memberRegistrationAccessToken,
	memberRegistrationClientUri,
	memberClientSecretExpiresAt,
	memberClientIdIssuedAt,
}

// usesSecret tells whether a client authenticates with a client secret. It
// reads the method the client information response renders, so reads,
// updates and responses classify a client the same way.
func usesSecret(client *models.Client) bool {
	return authenticationMethod(client) == wicket.EndpointAuthenticationMethodsBasicAuthentication
}

// authorizedRegistration loads the registration of clientId and checks the
// digest of the presented registration access token against it. A missing
// registration, a registration without a digest and a digest mismatch all
// fail with errNotAuthorized; any other error is the store's.
func (h *handler) authorizedRegistration(ctx context.Context, clientId string, digest string) (*models.ClientRegistration, error) {
	registration, err := h.services.Store.FindClientRegistration(ctx, clientId)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, errNotAuthorized
	}
	if err != nil {
		return nil, storeerr.Wrap("find client registration", err)
	}
	if registration == nil || registration.Client == nil || registration.RegistrationAccessTokenDigest == "" ||
		!utils.TimeConstantCompare(registration.RegistrationAccessTokenDigest, digest) {
		return nil, errNotAuthorized
	}
	return registration, nil
}

// authenticateManagement authenticates a client configuration request with
// its registration access token and returns the registration of clientId
// with the presented token and its digest. When it returns no registration
// it has answered the request.
func (h *handler) authenticateManagement(w http.ResponseWriter, r *http.Request, clientId string) (*models.ClientRegistration, string, string) {
	token := bearerToken(r)
	if token == "" {
		writeUnauthorized(w, false)
		return nil, "", ""
	}
	// The digest is computed before the lookup, so every refusal below
	// takes about the same time.
	digest := RegistrationAccessTokenDigest(token)
	registration, err := h.authorizedRegistration(r.Context(), clientId, digest)
	if err != nil {
		h.writeManagementFailure(w, r, clientId, "client registration could not be loaded", err)
		return nil, "", ""
	}
	return registration, token, digest
}

// writeManagementFailure answers a client configuration request that failed:
// with 401 invalid_token when it is not authorized or its client vanished,
// with 500 otherwise. err is a store error already redacted where the store
// was called (storeerr); the log records only its Go type under errorType.
func (h *handler) writeManagementFailure(w http.ResponseWriter, r *http.Request, clientId string, message string, err error) {
	if errors.Is(err, errNotAuthorized) || errors.Is(err, storage.ErrNotFound) {
		writeUnauthorized(w, true)
		return
	}
	if h.services.Logger != nil {
		h.services.Logger.Log(r.Context(), storeerr.Level(r.Context(), err), message,
			slog.String("client_id", clientId), storeerr.Attr(err), storeerr.Elapsed(r.Context()))
	}
	writeServerError(w)
}

// readClient answers a client read request (RFC 7592 section 2.1). A client
// authenticating with a secret is issued a new one on every read: the read
// writes the client back with its revision and, on a revision conflict,
// reloads the registration, authenticates the request against it again and
// issues another secret, up to managementAttempts writes. The secret
// answered is the one the request committed.
func (h *handler) readClient(w http.ResponseWriter, r *http.Request, clientId string) error {
	registration, token, digest := h.authenticateManagement(w, r, clientId)
	if registration == nil {
		return nil
	}
	ctx := r.Context()
	for attempt := 1; ; attempt++ {
		if !usesSecret(registration.Client) {
			h.writeClientInformation(w, r, http.StatusOK, h.clientInformation(registration, issuedCredentials{accessToken: token}))
			return nil
		}
		secret, err := issueSecret(registration.Client)
		if err != nil {
			h.logClientError("client secret could not be issued", clientId, err)
			writeServerError(w)
			return nil
		}
		_, err = h.services.Store.UpdateClientRegistration(ctx, registration, registration.Revision)
		if err == nil {
			h.writeClientInformation(w, r, http.StatusOK, h.clientInformation(registration, issuedCredentials{secret: secret, accessToken: token}))
			return nil
		}
		if !errors.Is(err, storage.ErrVersionConflict) || attempt == managementAttempts {
			h.writeManagementFailure(w, r, clientId, "client secret could not be rotated", storeerr.Wrap("update client registration", err))
			return nil
		}
		registration, err = h.authorizedRegistration(ctx, clientId, digest)
		if err != nil {
			h.writeManagementFailure(w, r, clientId, "client registration could not be reloaded", err)
			return nil
		}
	}
}

// updateClient answers a client update request (RFC 7592 section 2.2). The
// metadata is mapped and validated by the rules of registration and
// replaces the client's metadata; members left out are cleared. The client
// keeps its identifier, its enablement and, while it keeps authenticating
// with a secret, its secrets; a client that starts authenticating with a
// secret is issued one. The registration access token is not changed. The
// client is written back with its revision; on a revision conflict the
// registration is reloaded and the update is checked again, up to
// managementAttempts writes.
func (h *handler) updateClient(w http.ResponseWriter, r *http.Request, clientId string) error {
	if !hasJsonContentType(r) {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return nil
	}
	registration, token, digest := h.authenticateManagement(w, r, clientId)
	if registration == nil {
		return nil
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return nil
		}
		return h.writeRegistrationError(w, r, invalidMetadata("the request body could not be read"))
	}
	request, refusal := parseMetadataRequest(body)
	if refusal != nil {
		return h.writeRegistrationError(w, r, refusal)
	}
	presentedSecret, refusal := checkUpdateRequest(request, clientId)
	if refusal != nil {
		return h.writeRegistrationError(w, r, refusal)
	}

	ctx := r.Context()
	for attempt := 1; ; attempt++ {
		update, credentials, refusal, err := h.updatedRegistration(request, registration, presentedSecret)
		if err != nil {
			h.logClientError("client secret could not be issued", clientId, err)
			writeServerError(w)
			return nil
		}
		if refusal != nil {
			return h.writeRegistrationError(w, r, refusal)
		}
		credentials.accessToken = token
		_, err = h.services.Store.UpdateClientRegistration(ctx, update, registration.Revision)
		if err == nil {
			h.writeClientInformation(w, r, http.StatusOK, h.clientInformation(update, credentials))
			return nil
		}
		if !errors.Is(err, storage.ErrVersionConflict) || attempt == managementAttempts {
			h.writeManagementFailure(w, r, clientId, "client registration could not be updated", storeerr.Wrap("update client registration", err))
			return nil
		}
		registration, err = h.authorizedRegistration(ctx, clientId, digest)
		if err != nil {
			h.writeManagementFailure(w, r, clientId, "client registration could not be reloaded", err)
			return nil
		}
	}
}

// deleteClient answers a client delete request (RFC 7592 section 2.3). The
// registration is removed with its revision; on a revision conflict it is
// reloaded and the request authenticated against it again, up to
// managementAttempts removals. The removal leaves a tombstone: from then on
// the client id, its secrets and its registration access token are refused.
// Once the registration is gone, the grants the client left in the stores
// are revoked; a failure there answers 500 and leaves the registration
// deleted, and the host retries the revocation through the grant revoker.
func (h *handler) deleteClient(w http.ResponseWriter, r *http.Request, clientId string) error {
	registration, _, digest := h.authenticateManagement(w, r, clientId)
	if registration == nil {
		return nil
	}
	if h.services.GrantRevoker == nil {
		// Deleting the registration without revoking the client's grants
		// would leave them for no one to clean up.
		h.logClientError("client registration could not be deleted", clientId,
			errors.New("no client grant revoker is configured"))
		writeServerError(w)
		return nil
	}

	ctx := r.Context()
	for attempt := 1; ; attempt++ {
		err := h.services.Store.RemoveClientRegistration(ctx, clientId, registration.Revision)
		if err == nil {
			break
		}
		if !errors.Is(err, storage.ErrVersionConflict) || attempt == managementAttempts {
			h.writeManagementFailure(w, r, clientId, "client registration could not be deleted", storeerr.Wrap("remove client registration", err))
			return nil
		}
		registration, err = h.authorizedRegistration(ctx, clientId, digest)
		if err != nil {
			h.writeManagementFailure(w, r, clientId, "client registration could not be reloaded", err)
			return nil
		}
	}

	// The revoker logs its own failures.
	if err := h.services.GrantRevoker.Revoke(ctx, clientId); err != nil {
		writeServerError(w)
		return nil
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// checkUpdateRequest checks the members of an update request that only an
// update has: it must not carry the members the server manages, its
// client_id must be the client's, and a client_secret has to be a string.
// It returns the presented client secret, nil when there is none.
func checkUpdateRequest(request metadataRequest, clientId string) (*string, *registrationError) {
	for _, name := range serverManagedMembers {
		if request.has(name) {
			return nil, invalidMetadata("%s must not be sent in an update", name)
		}
	}
	value, present, refusal := request.string(memberClientId)
	if refusal != nil {
		return nil, refusal
	}
	if !present || value != clientId {
		return nil, invalidMetadata("%s does not name the client", memberClientId)
	}
	secret, present, refusal := request.string(memberClientSecret)
	if refusal != nil {
		return nil, refusal
	}
	if !present {
		return nil, nil
	}
	return &secret, nil
}

// updatedRegistration builds the registration an update writes back from
// the request and the stored registration, and validates its client as it
// will be stored. It returns a refusal of the request, or an error when a
// client secret could not be issued.
func (h *handler) updatedRegistration(request metadataRequest, stored *models.ClientRegistration, presentedSecret *string) (*models.ClientRegistration, issuedCredentials, *registrationError, error) {
	var credentials issuedCredentials
	// A presented client secret has to be one of the client's; the server
	// never takes a secret the client chose.
	if presentedSecret != nil && !holdsSecret(stored.Client, *presentedSecret) {
		return nil, credentials, invalidMetadata("%s is not the secret of the client", memberClientSecret), nil
	}
	registered, refusal := clientFromMetadata(request, h.options, h.services.HighSecurityProfileEnabled, h.invalidRedirectUriPrefixes())
	if refusal != nil {
		return nil, credentials, refusal, nil
	}
	client := registered.client
	client.ClientId = stored.Client.ClientId
	// An update does not enable a client the host disabled.
	client.Enabled = stored.Client.Enabled
	switch {
	case usesSecret(client) && usesSecret(stored.Client):
		client.ClientSecrets = stored.Client.ClientSecrets
	case usesSecret(client):
		secret, err := issueSecret(client)
		if err != nil {
			return nil, credentials, nil, err
		}
		credentials.secret = secret
	default:
		client.ClientSecrets = nil
	}
	if refusal := h.validate(client); refusal != nil {
		return nil, credentials, refusal, nil
	}
	return &models.ClientRegistration{
		Client:                        client,
		Revision:                      stored.Revision,
		RegistrationAccessTokenDigest: stored.RegistrationAccessTokenDigest,
		RegistrationTime:              stored.RegistrationTime,
	}, credentials, nil, nil
}

// holdsSecret tells whether secret is one of the shared secrets of client.
func holdsSecret(client *models.Client, secret string) bool {
	hashed := utils.Sha256(secret)
	held := false
	for _, stored := range client.ClientSecrets {
		if stored != nil && stored.Type == wicket.SecretTypesSharedSecret && utils.TimeConstantCompare(stored.Value, hashed) {
			held = true
		}
	}
	return held
}

func (h *handler) logClientError(message string, clientId string, err error) {
	if h.services.Logger != nil {
		h.services.Logger.Error(message, slog.String("client_id", clientId), storeerr.ErrorAttr(err))
	}
}
