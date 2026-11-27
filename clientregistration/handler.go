// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

const (
	// maxRequestBodyBytes bounds the registration request body.
	maxRequestBodyBytes = 1 << 20
	// registrationAttempts is how many client identifiers a registration
	// tries before it gives up on identifier collisions.
	registrationAttempts = 3
	// serverErrorBody is the body of a registration that failed for an
	// infrastructure reason; it carries no detail of the failure.
	serverErrorBody = "The client registration could not be completed."
)

// handler serves the client registration endpoint (RFC 7591 section 3).
type handler struct {
	services di.ClientRegistrationServices
	options  Options
}

func newHandler(services di.ClientRegistrationServices, options Options) *handler {
	return &handler{services: services, options: options}
}

// invalidRedirectUriPrefixes returns the URI prefixes registration and
// update refuse in redirect_uris, client_uri, logo_uri and
// backchannel_logout_uri: those of the host's validation options, or of the
// default options when the services carry none or a list without a
// non-empty prefix (fail closed: such a list never turns the scheme check
// off).
func (h *handler) invalidRedirectUriPrefixes() []string {
	if h.services.Validation == nil || !slices.ContainsFunc(h.services.Validation.InvalidRedirectUriPrefixes, func(prefix string) bool { return prefix != "" }) {
		return config_options.NewValidationOptions().InvalidRedirectUriPrefixes
	}
	return h.services.Validation.InvalidRedirectUriPrefixes
}

// Process serves the client registration endpoint and, on the same route
// with the client_id query parameter, the client configuration endpoint
// (RFC 7592 section 2). POST registers a client whatever its query; GET
// reads, PUT updates and DELETE deletes the configuration of the client the
// query names. Other methods are answered with 405.
func (h *handler) Process(w http.ResponseWriter, r *http.Request) error {
	// The query alone names the client: the form helpers would read a PUT
	// body.
	clientId := r.URL.Query().Get(memberClientId)
	switch {
	case r.Method == http.MethodPost:
		return h.registerClient(w, r)
	case clientId == "":
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return nil
	case r.Method == http.MethodGet:
		return h.readClient(w, r, clientId)
	case r.Method == http.MethodPut:
		return h.updateClient(w, r, clientId)
	case r.Method == http.MethodDelete:
		return h.deleteClient(w, r, clientId)
	default:
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodPut+", "+http.MethodDelete)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return nil
	}
}

// registerClient answers a client registration request: POST with a JSON
// object of client metadata. The request is first submitted to the
// admission policy, then its metadata is mapped onto a client, which has to
// pass the client configuration validator before credentials are issued and
// it is stored.
func (h *handler) registerClient(w http.ResponseWriter, r *http.Request) error {
	if !hasJsonContentType(r) {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return nil
	}

	token := bearerToken(r)
	admitted, err := h.options.Admission.Admit(r.Context(), token)
	if err != nil {
		h.logError("client registration admission failed", err)
		writeServerError(w)
		return nil
	}
	if !admitted {
		writeUnauthorized(w, token != "")
		return nil
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return nil
		}
		return h.writeRegistrationError(w, invalidMetadata("the request body could not be read"))
	}
	request, refusal := parseMetadataRequest(body)
	if refusal != nil {
		return h.writeRegistrationError(w, refusal)
	}
	registered, refusal := clientFromMetadata(request, h.options, h.services.HighSecurityProfileEnabled, h.invalidRedirectUriPrefixes())
	if refusal != nil {
		return h.writeRegistrationError(w, refusal)
	}
	credentials, err := issueCredentials(registered)
	if err != nil {
		h.logError("client registration credentials could not be issued", err)
		writeServerError(w)
		return nil
	}
	if refusal := h.validate(registered.client); refusal != nil {
		return h.writeRegistrationError(w, refusal)
	}

	response, err := h.register(r, registered.client, credentials)
	if err != nil {
		h.logError("client registration could not be stored", err)
		writeServerError(w)
		return nil
	}
	h.writeClientInformation(w, http.StatusCreated, response)
	return nil
}

// writeClientInformation writes a client information response (RFC 7591
// section 3.2.1, RFC 7592 section 3). The status is written first, so a
// failure to write the body is only logged.
func (h *handler) writeClientInformation(w http.ResponseWriter, status int, response map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(response); err != nil {
		h.logError("client information response could not be written", err)
	}
}

// validate submits client to the client configuration validator the
// runtime applies to every loaded client, and while the high security
// profile is enabled also to its conflict list, so that a host replacing
// the validator cannot let a conflicting client register.
func (h *handler) validate(client *models.Client) *registrationError {
	if h.services.Validator != nil {
		validation := validators_contexts.NewClientConfigurationValidationContext(client)
		h.services.Validator.Validate(validation)
		if !validation.IsValid {
			return invalidMetadata("%s", validation.ErrorMessage)
		}
	}
	if h.services.HighSecurityProfileEnabled {
		if conflicts := validators_impl.HighSecurityProfileConflicts(client); len(conflicts) > 0 {
			return invalidMetadata("client conflicts with the high security profile: %s", strings.Join(conflicts, "; "))
		}
	}
	return nil
}

// issuedCredentials are the values issued to a client in clear text; they
// appear in the response only.
type issuedCredentials struct {
	// secret is the client secret, "" when none is issued.
	secret string
	// accessToken is the registration access token.
	accessToken string
}

// issueCredentials gives a client built from metadata its client
// identifier and, when it authenticates with one, its client secret, stored
// hashed; it also issues the registration access token. The client then
// looks as every read path will see it.
func issueCredentials(registered *registeredClient) (issuedCredentials, error) {
	var credentials issuedCredentials
	clientId, err := newCredential()
	if err != nil {
		return credentials, err
	}
	registered.client.ClientId = clientId
	if registered.issueSecret {
		credentials.secret, err = issueSecret(registered.client)
		if err != nil {
			return credentials, err
		}
	}
	credentials.accessToken, err = newCredential()
	return credentials, err
}

// issueSecret gives a client a fresh client secret as its only secret,
// stored hashed and without expiration, and returns the secret in clear
// text.
func issueSecret(client *models.Client) (string, error) {
	secret, err := newCredential()
	if err != nil {
		return "", err
	}
	stored := models.NewSecret()
	stored.Type = wicket.SecretTypesSharedSecret
	stored.Value = utils.Sha256(secret)
	client.ClientSecrets = []*models.Secret{stored}
	return secret, nil
}

// register stores a validated client with the digest of its registration
// access token and returns the client information response. A client
// identifier that is already taken is replaced by a fresh one, up to
// registrationAttempts identifiers in all.
func (h *handler) register(r *http.Request, client *models.Client, credentials issuedCredentials) (map[string]any, error) {
	registration := &models.ClientRegistration{
		Client:                        client,
		RegistrationAccessTokenDigest: RegistrationAccessTokenDigest(credentials.accessToken),
		RegistrationTime:              h.services.Clock.Now(),
	}

	stored := false
	for attempt := 0; attempt < registrationAttempts && !stored; attempt++ {
		if attempt > 0 {
			clientId, err := newCredential()
			if err != nil {
				return nil, err
			}
			client.ClientId = clientId
		}
		_, err := h.services.Store.RegisterClient(r.Context(), registration)
		switch {
		case err == nil:
			stored = true
		case errors.Is(err, storage.ErrDuplicateHandle):
			h.logWarn("client registration drew a client identifier that is taken", attempt+1)
		default:
			return nil, storeerr.Wrap("register client", err)
		}
	}
	if !stored {
		return nil, errors.New("every client identifier drawn was taken")
	}

	return h.clientInformation(registration, credentials), nil
}

// clientInformation is the client information response of a stored
// registration: the metadata of its client, when the client identifier was
// issued, the registration access token and the client configuration
// endpoint, and the client secret when the request issued one.
func (h *handler) clientInformation(registration *models.ClientRegistration, credentials issuedCredentials) map[string]any {
	response := clientMetadata(registration.Client)
	response[memberClientIdIssuedAt] = registration.RegistrationTime.Unix()
	if credentials.secret != "" {
		response[memberClientSecret] = credentials.secret
		response[memberClientSecretExpiresAt] = 0
	}
	response[memberRegistrationAccessToken] = credentials.accessToken
	response[memberRegistrationClientUri] = registrationClientUri(h.services.BaseUrl, registration.Client.ClientId)
	return response
}

// registrationClientUri is the client configuration endpoint of a client:
// the client registration route with the client_id query parameter.
func registrationClientUri(baseUrl string, clientId string) string {
	query := url.Values{memberClientId: []string{clientId}}
	return utils.RemoveTrailingSlash(baseUrl) + utils.EnsureLeadingSlash(wicket.ProtocolRoutePathsClientRegistration) + "?" + query.Encode()
}

func (h *handler) logError(message string, err error) {
	if h.services.Logger != nil {
		h.services.Logger.Error(message, storeerr.ErrorAttr(err))
	}
}

func (h *handler) logWarn(message string, attempt int) {
	if h.services.Logger != nil {
		h.services.Logger.Warn(message, slog.Int("attempt", attempt))
	}
}

// hasJsonContentType reports whether the request body is declared as
// application/json; media type parameters are ignored.
func hasJsonContentType(r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mediaType == "application/json"
}

// bearerToken returns the token of a Bearer Authorization header, or "".
func bearerToken(r *http.Request) string {
	scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// writeUnauthorized refuses a request the admission policy did not admit,
// or a client configuration request whose registration access token is not
// accepted (RFC 6750 section 3): a request without a token is challenged
// without an error code, a request with a refused token with invalid_token.
func writeUnauthorized(w http.ResponseWriter, presentedToken bool) {
	challenge := "Bearer"
	if presentedToken {
		challenge = `Bearer error="invalid_token"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusUnauthorized)
}

// writeRegistrationError writes the error response of RFC 7591 section
// 3.2.2. The status is written first, so a failure to write the body is
// only logged.
func (h *handler) writeRegistrationError(w http.ResponseWriter, refusal *registrationError) error {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusBadRequest)
	if err := json.NewEncoder(w).Encode(map[string]string{
		"error":             refusal.code,
		"error_description": refusal.description,
	}); err != nil {
		h.logError("client registration error response could not be written", err)
	}
	return nil
}

// writeServerError answers a registration that failed for an
// infrastructure reason, without any detail of the failure.
func writeServerError(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte(serverErrorBody))
}
