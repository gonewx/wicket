// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientcert

import (
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// ClientAuthenticator authenticates clients registered for a mutual TLS
// method and hands every other client to the wrapped validator. A client
// registered for a mutual TLS method can authenticate in no other way.
type ClientAuthenticator struct {
	inner         validators.ClientSecretValidator
	clients       storage.ClientStore
	source        CertificateSource
	options       Options
	methodEnabled func(string) bool
	clock         services.SystemClock
	logger        *slog.Logger
	// maxClientIdLength is set by SetMaxClientIdLength; 0 sets no limit.
	maxClientIdLength int
}

var _ validators.ClientSecretValidator = (*ClientAuthenticator)(nil)

// NewClientAuthenticator wraps inner. methodEnabled reports whether a mutual
// TLS method is available in the assembly; a nil source reads the TLS
// connection.
func NewClientAuthenticator(
	inner validators.ClientSecretValidator,
	clients storage.ClientStore,
	source CertificateSource,
	options Options,
	methodEnabled func(string) bool,
	clock services.SystemClock,
	logger *slog.Logger,
) *ClientAuthenticator {
	if source == nil {
		source = ConnectionCertificateSource{}
	}
	return &ClientAuthenticator{
		inner:         inner,
		clients:       clients,
		source:        source,
		options:       options,
		methodEnabled: methodEnabled,
		clock:         clock,
		logger:        logger,
	}
}

// SetMaxClientIdLength leaves a request whose client_id is longer than length
// to the wrapped validator, without a query of the client store. It must be
// called before the authenticator is used.
func (a *ClientAuthenticator) SetMaxClientIdLength(length int) { a.maxClientIdLength = length }

// Validate authenticates the client of the request. Every failure has the
// same shape: invalid_client without a description.
func (a *ClientAuthenticator) Validate(request *http.Request) *validators_models.ClientSecretValidationResult {
	form := formValues(request)
	clientId := form.Get("client_id")
	if clientId == "" || a.maxClientIdLength > 0 && len(clientId) > a.maxClientIdLength {
		return a.delegate(request)
	}
	client, err := extensions.FindEnabledClientById(request.Context(), a.clients, clientId)
	if err != nil && !extensions.IsClientRejected(err) {
		if a.logger != nil {
			ctx := request.Context()
			a.logger.Log(ctx, storeerr.Level(ctx, err), "client store failed while loading client",
				slog.String("client_id", clientId), storeerr.ErrorAttr(err), storeerr.Elapsed(ctx))
		}
		return unavailable(err)
	}
	if err != nil || client == nil || !IsCertificateMethod(client.TokenEndpointAuthMethod) {
		return a.delegate(request)
	}

	if form.Get("client_secret") != "" || form.Get("client_assertion") != "" ||
		form.Get("client_assertion_type") != "" || hasBasicAuthorization(request) {
		a.info("client registered for mutual TLS presented another credential", client.ClientId)
		return failed()
	}
	method := client.TokenEndpointAuthMethod
	if a.methodEnabled == nil || !a.methodEnabled(method) {
		a.info("client registered for a mutual TLS method that is not enabled", client.ClientId)
		return failed()
	}
	certificates := a.source.ClientCertificates(request)
	if len(certificates) == 0 || certificates[0] == nil {
		a.info("client registered for mutual TLS presented no certificate", client.ClientId)
		return failed()
	}
	leaf := certificates[0]

	switch method {
	case wicket.EndpointAuthenticationMethodsTlsClientAuth:
		if !chainTrusted(certificates, a.options.TrustedAuthorities, a.clock.Now()) {
			a.info("client certificate chain rejected", client.ClientId)
			return failed()
		}
		if matches, reason := subjectMatches(client, leaf); !matches {
			a.subjectMismatch(client.ClientId, reason)
			return failed()
		}
	default:
		if !registeredCertificateMatches(client.Jwks, leaf) {
			a.info("client certificate rejected", client.ClientId)
			return failed()
		}
	}

	result := validators_models.NewClientSecretValidationResult()
	result.Client = client
	result.Secret = &models.ParsedSecret{Id: clientId, Type: wicket.ParsedSecretTypesX509Certificate}
	return result
}

// delegate runs the wrapped validator and refuses its success for a client
// registered for a mutual TLS method.
func (a *ClientAuthenticator) delegate(request *http.Request) *validators_models.ClientSecretValidationResult {
	result := a.inner.Validate(request)
	if result != nil && result.Error == nil && result.Client != nil && IsCertificateMethod(result.Client.TokenEndpointAuthMethod) {
		a.info("client registered for mutual TLS authenticated in another way", result.Client.ClientId)
		return failed()
	}
	return result
}

// subjectMismatch records that the presented certificate does not carry the
// registered subject. With a reason it is a warning, because the registration
// or the certificate of the client may have to change. The certificate may be an impostor's, so nothing
// of its content is recorded and nothing in it is suggested as a value.
func (a *ClientAuthenticator) subjectMismatch(clientId string, reason string) {
	const message = "client certificate subject does not match the registration"
	if reason == "" {
		a.info(message, clientId)
		return
	}
	advice := "; compare the registration with the client's own certificate, not with the one presented"
	if reason == reasonSubjectTooLarge {
		advice = "; the subject presented is beyond the limits, and another registered name does not help: if the client's own certificate is, it needs another one or a registered subject alternative name"
	}
	if a.logger != nil {
		a.logger.Warn(message+advice,
			slog.String("client_id", clientId), slog.String("reason", reason))
	}
}

func (a *ClientAuthenticator) info(message string, clientId string) {
	if a.logger != nil {
		a.logger.Info(message, slog.String("client_id", clientId))
	}
}

func failed() *validators_models.ClientSecretValidationResult {
	result := validators_models.NewClientSecretValidationResult()
	result.Error = wicket.TokenErrorsInvalidClient
	return result
}

// unavailable reports that the client could not be loaded because the client
// store failed, which is neither an invalid client nor a success.
func unavailable(err error) *validators_models.ClientSecretValidationResult {
	result := validators_models.NewClientSecretValidationResult()
	result.Error = fmt.Errorf("%w: %w", clientassertion.ErrAuthenticationUnavailable, err)
	return result
}

// formValues returns the body parameters of a form encoded request, or nil
// for any other request.
func formValues(request *http.Request) url.Values {
	if request == nil {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return nil
	}
	if request.PostForm == nil {
		if err := request.ParseForm(); err != nil {
			return nil
		}
	}
	return request.PostForm
}

func hasBasicAuthorization(request *http.Request) bool {
	header := request.Header.Get("Authorization")
	return len(header) >= 6 && strings.EqualFold(header[:6], "Basic ")
}
