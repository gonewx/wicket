// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/internal/redirecturi"
	"github.com/gonewx/wicket/netguard"
	"github.com/gonewx/wicket/storage/models"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// Client metadata member names (RFC 7591 section 2, RFC 8705 sections 2.1.2
// and 3.4, RFC 9449 section 5.2, RFC 9126 section 6, OpenID Connect Dynamic
// Client Registration 1.0 section 2, OpenID Connect Back-Channel Logout 1.0
// section 2.2 and OpenID Connect Client-Initiated Backchannel Authentication
// Flow - Core 1.0 section 4).
const (
	memberRedirectUris                          = "redirect_uris"
	memberTokenEndpointAuthMethod               = "token_endpoint_auth_method"
	memberGrantTypes                            = "grant_types"
	memberResponseTypes                         = "response_types"
	memberScope                                 = "scope"
	memberClientName                            = "client_name"
	memberClientUri                             = "client_uri"
	memberLogoUri                               = "logo_uri"
	memberJwks                                  = "jwks"
	memberJwksUri                               = "jwks_uri"
	memberSoftwareStatement                     = "software_statement"
	memberTokenEndpointAuthSigningAlg           = "token_endpoint_auth_signing_alg"
	memberTlsClientAuthSubjectDn                = "tls_client_auth_subject_dn"
	memberTlsClientAuthSanDns                   = "tls_client_auth_san_dns"
	memberTlsClientAuthSanUri                   = "tls_client_auth_san_uri"
	memberTlsClientAuthSanIp                    = "tls_client_auth_san_ip"
	memberTlsClientAuthSanEmail                 = "tls_client_auth_san_email"
	memberTlsClientCertificateBoundAccessTokens = "tls_client_certificate_bound_access_tokens"
	memberDPoPBoundAccessTokens                 = "dpop_bound_access_tokens"
	memberRequirePushedAuthorizationRequests    = "require_pushed_authorization_requests"
	memberInitiateLoginUri                      = "initiate_login_uri"
	memberBackchannelLogoutUri                  = "backchannel_logout_uri"
	memberBackchannelLogoutSessionRequired      = "backchannel_logout_session_required"
	memberBackchannelAuthRequestSigningAlg      = "backchannel_authentication_request_signing_alg"
)

// Members of the client information response (RFC 7591 section 3.2.1 and
// RFC 7592 section 3).
const (
	memberClientId                = "client_id"
	memberClientSecret            = "client_secret"
	memberClientIdIssuedAt        = "client_id_issued_at"
	memberClientSecretExpiresAt   = "client_secret_expires_at"
	memberRegistrationAccessToken = "registration_access_token"
	memberRegistrationClientUri   = "registration_client_uri"
)

// registrationError is a refusal of a registration request with an error
// code and description of RFC 7591 section 3.2.2.
type registrationError struct {
	code        string
	description string
}

func (e *registrationError) Error() string {
	return e.code + ": " + e.description
}

func invalidMetadata(format string, args ...any) *registrationError {
	return &registrationError{code: wicket.ClientRegistrationErrorsInvalidClientMetadata, description: fmt.Sprintf(format, args...)}
}

func invalidRedirectUri(format string, args ...any) *registrationError {
	return &registrationError{code: wicket.ClientRegistrationErrorsInvalidRedirectUri, description: fmt.Sprintf(format, args...)}
}

// metadataRequest is the JSON object of a registration request, member by
// member. A member whose value is null counts as absent.
type metadataRequest map[string]json.RawMessage

// parseMetadataRequest reads a registration request body that must be a
// single JSON object.
func parseMetadataRequest(body []byte) (metadataRequest, *registrationError) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, invalidMetadata("the request body is not a JSON object")
	}
	// Unmarshal refuses anything after the object.
	var request metadataRequest
	if err := json.Unmarshal(trimmed, &request); err != nil {
		return nil, invalidMetadata("the request body is not a single JSON object")
	}
	for name, value := range request {
		if string(bytes.TrimSpace(value)) == "null" {
			delete(request, name)
		}
	}
	return request, nil
}

func (m metadataRequest) has(name string) bool {
	_, ok := m[name]
	return ok
}

func (m metadataRequest) string(name string) (string, bool, *registrationError) {
	raw, ok := m[name]
	if !ok {
		return "", false, nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", true, invalidMetadata("%s is not a string", name)
	}
	return value, true, nil
}

func (m metadataRequest) strings(name string) ([]string, bool, *registrationError) {
	raw, ok := m[name]
	if !ok {
		return nil, false, nil
	}
	var values []string
	if err := json.Unmarshal(raw, &values); err != nil {
		return nil, true, invalidMetadata("%s is not an array of strings", name)
	}
	return values, true, nil
}

func (m metadataRequest) bool(name string) (bool, *registrationError) {
	raw, ok := m[name]
	if !ok {
		return false, nil
	}
	var value bool
	if err := json.Unmarshal(raw, &value); err != nil {
		return false, invalidMetadata("%s is not a boolean", name)
	}
	return value, nil
}

// registeredClient is a client built from a registration request, with
// whether a client secret has to be issued for it.
type registeredClient struct {
	client      *models.Client
	issueSecret bool
}

// supportedGrantTypes are the grant_types values a client may register.
var supportedGrantTypes = []string{
	wicket.GrantTypeAuthorizationCode,
	wicket.GrantTypeClientCredentials,
	wicket.GrantTypeRefreshToken,
}

// clientFromMetadata maps the metadata of a registration request onto a new
// client. It checks the wire format of the request only: member types, the
// values this server supports, redirection URIs and the consistency of the
// grant and response types. Every rule on the resulting configuration is
// left to the client configuration validator.
//
// A registered client always requires the consent of the user. A public
// client gets the origins of its http and https redirection URIs as allowed
// cross-origin origins only when the options turn PublicClientCors on.
// highSecurityProfile applies the limits of the profile. A redirection URI
// that starts with one of invalidRedirectUriPrefixes is refused with
// invalid_redirect_uri; a client_uri, logo_uri or backchannel_logout_uri that
// does with invalid_client_metadata, whatever RefusePrivateNetworkUris and the
// security profile say.
func clientFromMetadata(request metadataRequest, options Options, highSecurityProfile bool, invalidRedirectUriPrefixes []string) (*registeredClient, *registrationError) {
	if request.has(memberSoftwareStatement) {
		return nil, &registrationError{
			code:        wicket.ClientRegistrationErrorsUnapprovedSoftwareStatement,
			description: "this server approves no software statement",
		}
	}

	client := models.NewClient()
	client.Enabled = true
	client.RequireConsent = true
	// OpenID Connect Back-Channel Logout 1.0 section 2.2: the session
	// requirement defaults to false when it is not registered.
	client.BackChannelLogoutSessionRequired = false
	if highSecurityProfile {
		client.AuthorizationCodeLifetime = validators_impl.HighSecurityProfileMaxAuthorizationCodeLifetime
	}
	registered := &registeredClient{client: client}

	if err := mapAuthenticationMethod(request, registered); err != nil {
		return nil, err
	}
	grantTypes, err := mapGrantTypes(request, client)
	if err != nil {
		return nil, err
	}
	if err := checkResponseTypes(request, grantTypes); err != nil {
		return nil, err
	}
	if err := mapRedirectUris(request, client, options, grantTypes, highSecurityProfile, invalidRedirectUriPrefixes); err != nil {
		return nil, err
	}
	if err := mapScope(request, client, options); err != nil {
		return nil, err
	}
	if err := mapKeys(request, client); err != nil {
		return nil, err
	}
	if err := mapStrings(request, client); err != nil {
		return nil, err
	}
	if err := mapFlags(request, client); err != nil {
		return nil, err
	}
	if err := checkUriSchemes(client, invalidRedirectUriPrefixes); err != nil {
		return nil, err
	}
	if err := checkLogoutUri(client); err != nil {
		return nil, err
	}
	if options.RefusePrivateNetworkUris || highSecurityProfile {
		if err := checkOutboundUris(client); err != nil {
			return nil, err
		}
	}
	if options.PublicClientCors && !client.RequireClientSecret {
		client.AllowedCorsOrigins = redirectOrigins(client.RedirectUris)
	}
	return registered, nil
}

// checkUriSchemes refuses a client_uri, logo_uri or backchannel_logout_uri
// that starts with one of refusedPrefixes (see
// redirecturi.HasRefusedPrefix), so that a javascript: or data: URI never
// reaches a consent page or the back-channel logout. An empty value is
// skipped; the form of the URI is otherwise left to checkOutboundUris.
func checkUriSchemes(client *models.Client, refusedPrefixes []string) *registrationError {
	members := []struct {
		name  string
		value string
	}{
		{memberClientUri, client.ClientUri},
		{memberLogoUri, client.LogoUri},
		{memberBackchannelLogoutUri, client.BackChannelLogoutUri},
	}
	for _, member := range members {
		if member.value != "" && redirecturi.HasRefusedPrefix(member.value, refusedPrefixes) {
			return invalidMetadata("%s uses a refused scheme", member.name)
		}
	}
	return nil
}

// checkLogoutUri refuses a backchannel_logout_uri that is not an absolute http
// or https URI with a host, or has a fragment or user information. A client
// without authentication may not use http (OpenID Connect Back-Channel Logout
// 1.0 section 2.2).
func checkLogoutUri(client *models.Client) *registrationError {
	value := client.BackChannelLogoutUri
	if value == "" {
		return nil
	}
	parsed, err := url.Parse(value)
	if err != nil || !redirecturi.IsAbsolute(value) || parsed.Scheme != "http" && parsed.Scheme != "https" {
		return invalidMetadata("%s must be an absolute http or https URI without a fragment", memberBackchannelLogoutUri)
	}
	if redirecturi.HasForbiddenCharacter(value) {
		return invalidMetadata("%s contains a character that has to be percent-encoded", memberBackchannelLogoutUri)
	}
	if redirecturi.HasUserInformation(value) {
		return invalidMetadata("%s contains user information", memberBackchannelLogoutUri)
	}
	if parsed.Scheme == "http" && !client.RequireClientSecret {
		return invalidMetadata("%s must use https for a client without authentication", memberBackchannelLogoutUri)
	}
	return nil
}

// checkOutboundUris refuses a jwks_uri, backchannel_logout_uri, client_uri
// or logo_uri that is not an https URI with a host, or whose host is a
// literal non-public address (see netguard.IsRefusedHostLiteral). A name is
// not refused here; the outbound clients judge the address it resolves to.
func checkOutboundUris(client *models.Client) *registrationError {
	members := []struct {
		name  string
		value string
	}{
		{memberJwksUri, client.JwksUri},
		{memberBackchannelLogoutUri, client.BackChannelLogoutUri},
		{memberClientUri, client.ClientUri},
		{memberLogoUri, client.LogoUri},
	}
	for _, member := range members {
		if member.value == "" {
			continue
		}
		parsed, err := url.Parse(member.value)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return invalidMetadata("%s must be an absolute https URI", member.name)
		}
		if netguard.IsRefusedHostLiteral(parsed.Hostname()) {
			return invalidMetadata("%s must not name a private, loopback or other non-public address", member.name)
		}
	}
	return nil
}

// mapAuthenticationMethod maps token_endpoint_auth_method. The secret
// methods leave the client's method empty and ask for a secret; the model
// does not tell client_secret_basic from client_secret_post.
func mapAuthenticationMethod(request metadataRequest, registered *registeredClient) *registrationError {
	method, present, err := request.string(memberTokenEndpointAuthMethod)
	if err != nil {
		return err
	}
	if !present {
		method = wicket.EndpointAuthenticationMethodsBasicAuthentication
	}
	switch method {
	case wicket.EndpointAuthenticationMethodsNone:
		registered.client.RequireClientSecret = false
	case wicket.EndpointAuthenticationMethodsBasicAuthentication, wicket.EndpointAuthenticationMethodsPostBody:
		registered.issueSecret = true
	case wicket.EndpointAuthenticationMethodsPrivateKeyJwt,
		wicket.EndpointAuthenticationMethodsTlsClientAuth,
		wicket.EndpointAuthenticationMethodsSelfSignedTlsClientAuth:
		registered.client.TokenEndpointAuthMethod = method
	default:
		return invalidMetadata("%s %q is not supported", memberTokenEndpointAuthMethod, method)
	}
	return nil
}

// mapGrantTypes maps grant_types and returns the registered values without
// duplicates. refresh_token allows offline access; the other values are the
// client's grant types.
func mapGrantTypes(request metadataRequest, client *models.Client) ([]string, *registrationError) {
	values, present, err := request.strings(memberGrantTypes)
	if err != nil {
		return nil, err
	}
	if !present {
		values = []string{wicket.GrantTypeAuthorizationCode}
	}
	if len(values) == 0 {
		return nil, invalidMetadata("%s is empty", memberGrantTypes)
	}
	var grantTypes, allowed []string
	for _, value := range values {
		if !slices.Contains(supportedGrantTypes, value) {
			return nil, invalidMetadata("%s value %q is not supported", memberGrantTypes, value)
		}
		if slices.Contains(grantTypes, value) {
			continue
		}
		grantTypes = append(grantTypes, value)
		if value == wicket.GrantTypeRefreshToken {
			client.AllowOfflineAccess = true
			continue
		}
		allowed = append(allowed, value)
	}
	if allowed == nil {
		allowed = []string{}
	}
	if err := client.SetAllowedGrantTypes(allowed); err != nil {
		return nil, invalidMetadata("%s: %s", memberGrantTypes, err.Error())
	}
	return grantTypes, nil
}

// checkResponseTypes checks response_types: code is the only supported
// value, and a submitted list must agree with the grant types (RFC 7591
// section 2.1). The response types are not stored; they follow from the
// grant types.
func checkResponseTypes(request metadataRequest, grantTypes []string) *registrationError {
	values, present, err := request.strings(memberResponseTypes)
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	for _, value := range values {
		if value != wicket.ResponseTypesCode {
			return invalidMetadata("%s value %q is not supported", memberResponseTypes, value)
		}
	}
	if slices.Contains(values, wicket.ResponseTypesCode) != slices.Contains(grantTypes, wicket.GrantTypeAuthorizationCode) {
		return invalidMetadata("%s and %s are inconsistent", memberResponseTypes, memberGrantTypes)
	}
	return nil
}

// mapRedirectUris maps redirect_uris: every value must be an absolute URI
// without a fragment (see redirecturi.IsAbsolute), hold only characters that
// can stand in a URI (see redirecturi.HasForbiddenCharacter) and not start
// with one of invalidRedirectUriPrefixes (see redirecturi.HasRefusedPrefix).
// An http or https URI must not hold user information, and an http URI needs a
// loopback host (RFC 9700 section 2.6), which is localhost only without the
// high security profile. A client of the authorization code grant must
// register at least one.
func mapRedirectUris(request metadataRequest, client *models.Client, options Options, grantTypes []string, highSecurityProfile bool, invalidRedirectUriPrefixes []string) *registrationError {
	httpHosts := "127.0.0.1, [::1] or localhost"
	if highSecurityProfile {
		httpHosts = "127.0.0.1 or [::1]"
	}
	values, _, err := request.strings(memberRedirectUris)
	if err != nil {
		return &registrationError{code: wicket.ClientRegistrationErrorsInvalidRedirectUri, description: err.description}
	}
	limit := options.MaxRedirectUris
	if limit == 0 {
		limit = DefaultMaxRedirectUris
	}
	if len(values) > limit {
		return invalidRedirectUri("%s holds %d values, more than %d", memberRedirectUris, len(values), limit)
	}
	for _, value := range values {
		if strings.Contains(value, "#") {
			return invalidRedirectUri("redirect URI %q contains a fragment", value)
		}
		if redirecturi.HasForbiddenCharacter(value) {
			return invalidRedirectUri("redirect URI %q contains a character that has to be percent-encoded", value)
		}
		if !redirecturi.IsAbsolute(value) {
			return invalidRedirectUri("redirect URI %q is not an absolute URI", value)
		}
		if redirecturi.HasRefusedPrefix(value, invalidRedirectUriPrefixes) {
			return invalidRedirectUri("redirect URI %q uses a refused scheme", value)
		}
		if redirecturi.HasUserInformation(value) {
			return invalidRedirectUri("redirect URI %q contains user information", value)
		}
		if redirecturi.IsHttpBeyondLoopback(value, !highSecurityProfile) {
			return invalidRedirectUri("redirect URI %q uses http with a host other than %s", value, httpHosts)
		}
	}
	if len(values) == 0 && slices.Contains(grantTypes, wicket.GrantTypeAuthorizationCode) {
		return invalidRedirectUri("%s is required for the %s grant type", memberRedirectUris, wicket.GrantTypeAuthorizationCode)
	}
	client.RedirectUris = values
	return nil
}

// mapScope maps scope, a space separated list, onto the allowed scopes. An
// absent scope takes the default scopes.
func mapScope(request metadataRequest, client *models.Client, options Options) *registrationError {
	scope, present, err := request.string(memberScope)
	if err != nil {
		return err
	}
	if !present {
		client.AllowedScopes = slices.Clone(options.DefaultScopes)
		return nil
	}
	var scopes []string
	for _, value := range strings.Fields(scope) {
		if !slices.Contains(options.AllowedScopes, value) {
			return invalidMetadata("%s value %q is not allowed", memberScope, value)
		}
		if !slices.Contains(scopes, value) {
			scopes = append(scopes, value)
		}
	}
	client.AllowedScopes = scopes
	return nil
}

// mapKeys maps jwks, which must be a JWK Set of public keys, and jwks_uri; they
// must not both be present (RFC 7591 section 2).
func mapKeys(request metadataRequest, client *models.Client) *registrationError {
	if request.has(memberJwks) && request.has(memberJwksUri) {
		return invalidMetadata("%s and %s must not both be present", memberJwks, memberJwksUri)
	}
	if raw, ok := request[memberJwks]; ok {
		var document map[string]json.RawMessage
		if err := json.Unmarshal(raw, &document); err != nil || document == nil {
			return invalidMetadata("%s is not a JSON object", memberJwks)
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, raw); err != nil {
			return invalidMetadata("%s is not a JSON object", memberJwks)
		}
		if err := checkPublicKeys(raw, document["keys"]); err != nil {
			return err
		}
		if hasOversizedRsaKey(document["keys"]) {
			return invalidMetadata("%s holds an RSA key of more than %d bits", memberJwks, maxRsaModulusBits)
		}
		client.Jwks = compact.String()
	}
	jwksUri, _, err := request.string(memberJwksUri)
	if err != nil {
		return err
	}
	client.JwksUri = jwksUri
	return nil
}

// privateKeyMembers are the members that hold private or symmetric keys (RFC
// 7518 section 6, RFC 8037 section 2; priv is that of the AKP key type).
var privateKeyMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

// checkPublicKeys refuses a JWK Set without keys, or with a private or symmetric
// key (OpenID Connect Dynamic Client Registration 1.0 section 2). keys is its
// keys member. A type of key it does not know is accepted (RFC 7517 section 5).
// A member given twice is refused because only the last one is looked at, while
// set is stored as it is. The descriptions hold nothing of a key.
func checkPublicKeys(set, keys json.RawMessage) *registrationError {
	if duplicate, err := hasDuplicateMember(json.NewDecoder(bytes.NewReader(set))); err != nil || duplicate {
		return invalidMetadata("%s holds an object with a member given twice", memberJwks)
	}
	var members []json.RawMessage
	if json.Unmarshal(keys, &members) != nil || len(members) == 0 {
		return invalidMetadata("%s holds no array keys with at least one key", memberJwks)
	}
	for i, member := range members {
		var key map[string]json.RawMessage
		var keyType string
		if json.Unmarshal(member, &key) != nil || json.Unmarshal(key["kty"], &keyType) != nil || keyType == "" {
			return invalidMetadata("%s: key %d is not an object with a kty", memberJwks, i+1)
		}
		private := func(name string) bool { _, ok := key[name]; return ok }
		if keyType == "oct" || slices.ContainsFunc(privateKeyMembers, private) {
			return invalidMetadata("%s: key %d is a private or symmetric key", memberJwks, i+1)
		}
	}
	return nil
}

// hasDuplicateMember reads one JSON value and reports whether an object in it,
// at any depth, has two members of the same name. Names are compared unescaped.
func hasDuplicateMember(decoder *json.Decoder) (bool, error) {
	token, err := decoder.Token()
	if err != nil {
		return false, err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return false, nil
	}
	names := map[json.Token]bool{}
	for decoder.More() {
		if delimiter == '{' {
			name, err := decoder.Token()
			if err != nil || names[name] {
				return true, err
			}
			names[name] = true
		}
		if duplicate, err := hasDuplicateMember(decoder); err != nil || duplicate {
			return duplicate, err
		}
	}
	_, err = decoder.Token() // the end of the object or array
	return false, err
}

// maxRsaModulusBits is the largest RSA modulus a registered key may have, the
// limit client assertion verification applies.
const maxRsaModulusBits = 8192

// hasOversizedRsaKey reports whether keys, the keys member of a JWK Set, holds
// an RSA key above maxRsaModulusBits. Members it cannot read are left to the
// assertion verification, which never uses them.
func hasOversizedRsaKey(keys json.RawMessage) bool {
	var members []json.RawMessage
	if json.Unmarshal(keys, &members) != nil {
		return false
	}
	for _, member := range members {
		var key struct {
			Modulus string `json:"n"`
		}
		if json.Unmarshal(member, &key) != nil {
			continue
		}
		modulus, err := base64.RawURLEncoding.DecodeString(key.Modulus)
		if err == nil && new(big.Int).SetBytes(modulus).BitLen() > maxRsaModulusBits {
			return true
		}
	}
	return false
}

// mapStrings maps the string members that are stored as they are.
func mapStrings(request metadataRequest, client *models.Client) *registrationError {
	targets := []struct {
		name   string
		target *string
	}{
		{memberClientName, &client.ClientName},
		{memberClientUri, &client.ClientUri},
		{memberLogoUri, &client.LogoUri},
		{memberTlsClientAuthSubjectDn, &client.TlsClientAuthSubjectDn},
		{memberTlsClientAuthSanDns, &client.TlsClientAuthSanDns},
		{memberTlsClientAuthSanUri, &client.TlsClientAuthSanUri},
		{memberTlsClientAuthSanIp, &client.TlsClientAuthSanIp},
		{memberTlsClientAuthSanEmail, &client.TlsClientAuthSanEmail},
		{memberInitiateLoginUri, &client.InitiateLoginUri},
		{memberBackchannelLogoutUri, &client.BackChannelLogoutUri},
		{memberBackchannelAuthRequestSigningAlg, &client.BackchannelAuthenticationRequestSigningAlgorithm},
	}
	for _, member := range targets {
		value, _, err := request.string(member.name)
		if err != nil {
			return err
		}
		*member.target = value
	}
	algorithm, present, err := request.string(memberTokenEndpointAuthSigningAlg)
	if err != nil {
		return err
	}
	if present {
		client.TokenEndpointAuthSigningAlgorithms = []string{algorithm}
	}
	return nil
}

// mapFlags maps the boolean members; each defaults to false.
func mapFlags(request metadataRequest, client *models.Client) *registrationError {
	targets := []struct {
		name   string
		target *bool
	}{
		{memberTlsClientCertificateBoundAccessTokens, &client.TlsClientCertificateBoundAccessTokens},
		{memberDPoPBoundAccessTokens, &client.RequireDPoP},
		{memberRequirePushedAuthorizationRequests, &client.RequirePushedAuthorizationRequests},
		{memberBackchannelLogoutSessionRequired, &client.BackChannelLogoutSessionRequired},
	}
	for _, member := range targets {
		value, err := request.bool(member.name)
		if err != nil {
			return err
		}
		*member.target = value
	}
	return nil
}

// redirectOrigins returns the distinct origins of the http and https
// redirection URIs, in the order of the URIs. An origin is the lower-case
// scheme and host, with the port unless it is the default port of the
// scheme.
func redirectOrigins(redirectUris []string) []string {
	var origins []string
	for _, raw := range redirectUris {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Host == "" {
			continue
		}
		scheme := strings.ToLower(parsed.Scheme)
		if scheme != "http" && scheme != "https" {
			continue
		}
		hostname := strings.ToLower(parsed.Hostname())
		port := parsed.Port()
		host := hostname
		switch {
		case port != "" && !(scheme == "http" && port == "80") && !(scheme == "https" && port == "443"):
			host = net.JoinHostPort(hostname, port)
		case strings.Contains(hostname, ":"):
			host = "[" + hostname + "]"
		}
		origin := scheme + "://" + host
		if !slices.Contains(origins, origin) {
			origins = append(origins, origin)
		}
	}
	return origins
}

// clientMetadata renders the registered metadata of a stored client, the
// metadata part of the client information response (RFC 7591 section
// 3.2.1). It reads the client alone, never the request it came from.
func clientMetadata(client *models.Client) map[string]any {
	document := map[string]any{
		memberClientId:                              client.ClientId,
		memberTokenEndpointAuthMethod:               authenticationMethod(client),
		memberGrantTypes:                            grantTypes(client),
		memberTlsClientCertificateBoundAccessTokens: client.TlsClientCertificateBoundAccessTokens,
		memberDPoPBoundAccessTokens:                 client.RequireDPoP,
		memberRequirePushedAuthorizationRequests:    client.RequirePushedAuthorizationRequests,
		memberBackchannelLogoutSessionRequired:      client.BackChannelLogoutSessionRequired,
	}
	if responseTypes := responseTypes(client); len(responseTypes) > 0 {
		document[memberResponseTypes] = responseTypes
	}
	if len(client.RedirectUris) > 0 {
		document[memberRedirectUris] = slices.Clone(client.RedirectUris)
	}
	if len(client.AllowedScopes) > 0 {
		document[memberScope] = strings.Join(client.AllowedScopes, " ")
	}
	if client.Jwks != "" {
		document[memberJwks] = json.RawMessage(client.Jwks)
	}
	if len(client.TokenEndpointAuthSigningAlgorithms) > 0 {
		document[memberTokenEndpointAuthSigningAlg] = client.TokenEndpointAuthSigningAlgorithms[0]
	}
	for name, value := range map[string]string{
		memberClientName:                       client.ClientName,
		memberClientUri:                        client.ClientUri,
		memberLogoUri:                          client.LogoUri,
		memberJwksUri:                          client.JwksUri,
		memberTlsClientAuthSubjectDn:           client.TlsClientAuthSubjectDn,
		memberTlsClientAuthSanDns:              client.TlsClientAuthSanDns,
		memberTlsClientAuthSanUri:              client.TlsClientAuthSanUri,
		memberTlsClientAuthSanIp:               client.TlsClientAuthSanIp,
		memberTlsClientAuthSanEmail:            client.TlsClientAuthSanEmail,
		memberInitiateLoginUri:                 client.InitiateLoginUri,
		memberBackchannelLogoutUri:             client.BackChannelLogoutUri,
		memberBackchannelAuthRequestSigningAlg: client.BackchannelAuthenticationRequestSigningAlgorithm,
	} {
		if value != "" {
			document[name] = value
		}
	}
	return document
}

// authenticationMethod tells the token endpoint authentication method of a
// client: its registered method, none for a public client and
// client_secret_basic for a client authenticating with a secret.
func authenticationMethod(client *models.Client) string {
	switch {
	case client.TokenEndpointAuthMethod != "":
		return client.TokenEndpointAuthMethod
	case !client.RequireClientSecret:
		return wicket.EndpointAuthenticationMethodsNone
	default:
		return wicket.EndpointAuthenticationMethodsBasicAuthentication
	}
}

// grantTypes tells the grant types of a client: its allowed grant types,
// followed by refresh_token when it is allowed offline access.
func grantTypes(client *models.Client) []string {
	values := slices.Clone(client.AllowedGrantTypes())
	if values == nil {
		values = []string{}
	}
	if client.AllowOfflineAccess && !slices.Contains(values, wicket.GrantTypeRefreshToken) {
		values = append(values, wicket.GrantTypeRefreshToken)
	}
	return values
}

// responseTypes tells the response types that follow from the grant types
// of a client (RFC 7591 section 2.1).
func responseTypes(client *models.Client) []string {
	if slices.Contains(client.AllowedGrantTypes(), wicket.GrantTypeAuthorizationCode) {
		return []string{wicket.ResponseTypesCode}
	}
	return nil
}
