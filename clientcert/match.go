// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientcert

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/gonewx/wicket/internal/distinguishedname"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// chainTrusted verifies the leaf against the trusted authorities, with the
// other presented certificates as intermediates, for client authentication
// at the given time.
func chainTrusted(certificates []*x509.Certificate, roots *x509.CertPool, now time.Time) bool {
	if roots == nil || len(certificates) == 0 || certificates[0] == nil {
		return false
	}
	intermediates := x509.NewCertPool()
	for _, certificate := range certificates[1:] {
		if certificate != nil {
			intermediates.AddCert(certificate)
		}
	}
	_, err := certificates[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err == nil
}

// Reasons why the subject of a certificate does not match although the
// client's own certificate may have been presented. They are written to the
// log only.
const (
	reasonUnreadableSubject     = "unreadable_subject"
	reasonSubjectTooLarge       = "subject_too_large"
	reasonValueNeedsHexadecimal = "value_needs_hexadecimal_form"
	reasonReversedOrder         = "reversed_order"
	reasonFormOfEarlierVersions = "form_of_earlier_versions"
)

// subjectMatches compares the leaf against the single subject attribute the
// client registered. A client registering none or more than one never
// matches. The reason is empty for a match, and for a mismatch that has no
// explanation of its own.
func subjectMatches(client *storage_models.Client, leaf *x509.Certificate) (matches bool, reason string) {
	registered := 0
	for _, value := range []string{
		client.TlsClientAuthSubjectDn,
		client.TlsClientAuthSanDns,
		client.TlsClientAuthSanUri,
		client.TlsClientAuthSanIp,
		client.TlsClientAuthSanEmail,
	} {
		if value != "" {
			registered++
		}
	}
	if registered != 1 {
		return false, ""
	}
	if client.TlsClientAuthSubjectDn != "" {
		return subjectNameMatches(client.TlsClientAuthSubjectDn, leaf)
	}
	return alternativeNameMatches(client, leaf), ""
}

// subjectNameMatches compares the subject in the certificate with a
// registered RFC 4514 name.
func subjectNameMatches(value string, leaf *x509.Certificate) (matches bool, reason string) {
	registered, err := distinguishedname.Parse(value)
	if err != nil {
		// The client configuration validator refuses such a client.
		return false, ""
	}
	subject, err := distinguishedname.FromDER(leaf.RawSubject)
	switch {
	case errors.Is(err, distinguishedname.ErrEncodingTooLong), errors.Is(err, distinguishedname.ErrTooManyAttributes):
		return false, reasonSubjectTooLarge
	case err != nil:
		return false, reasonUnreadableSubject
	case registered.Equal(subject):
		return true, ""
	case subject.HasUndecodedValue() && !registered.HasUndecodedValue():
		return false, reasonValueNeedsHexadecimal
	case registered.Equal(subject.Reversed()):
		return false, reasonReversedOrder
	case leaf.Subject.String() == value:
		return false, reasonFormOfEarlierVersions
	default:
		return false, ""
	}
}

// alternativeNameMatches compares the subject alternative names of the leaf
// with the one the client registered.
func alternativeNameMatches(client *storage_models.Client, leaf *x509.Certificate) bool {
	switch {
	case client.TlsClientAuthSanDns != "":
		return slices.ContainsFunc(leaf.DNSNames, func(name string) bool {
			return strings.EqualFold(name, client.TlsClientAuthSanDns)
		})
	case client.TlsClientAuthSanUri != "":
		for _, uri := range leaf.URIs {
			if uri != nil && uri.String() == client.TlsClientAuthSanUri {
				return true
			}
		}
		return false
	case client.TlsClientAuthSanIp != "":
		expected := net.ParseIP(client.TlsClientAuthSanIp)
		if expected == nil {
			return false
		}
		return slices.ContainsFunc(leaf.IPAddresses, expected.Equal)
	default:
		return slices.Contains(leaf.EmailAddresses, client.TlsClientAuthSanEmail)
	}
}

// registeredCertificateMatches reports whether the leaf is, byte for byte,
// the first x5c member of a key in the client's inline JWK Set.
func registeredCertificateMatches(jwks string, leaf *x509.Certificate) bool {
	if jwks == "" {
		return false
	}
	var set struct {
		Keys []struct {
			X5c []string `json:"x5c"`
		} `json:"keys"`
	}
	if err := json.Unmarshal([]byte(jwks), &set); err != nil {
		return false
	}
	for _, key := range set.Keys {
		if len(key.X5c) == 0 {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(key.X5c[0])
		if err != nil {
			continue
		}
		if bytes.Equal(der, leaf.Raw) {
			return true
		}
	}
	return false
}
