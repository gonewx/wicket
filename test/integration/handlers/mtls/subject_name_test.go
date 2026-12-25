// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package mtls

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

var (
	oidCommonName         = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidOrganization       = asn1.ObjectIdentifier{2, 5, 4, 10}
	oidOrganizationalUnit = asn1.ObjectIdentifier{2, 5, 4, 11}
	oidDomainComponent    = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
)

// logBuffer collects the log of a server.
type logBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

// records returns the records whose message contains message.
func (b *logBuffer) records(t *testing.T, message string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.Lines(b.String()) {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if text, _ := record["msg"].(string); strings.Contains(text, message) {
			out = append(out, record)
		}
	}
	return out
}

func attribute(oid asn1.ObjectIdentifier, value any) pkix.RelativeDistinguishedNameSET {
	return pkix.RelativeDistinguishedNameSET{{Type: oid, Value: value}}
}

// rawSubject encodes relative names in the order of a certificate.
func rawSubject(t *testing.T, names ...pkix.RelativeDistinguishedNameSET) []byte {
	t.Helper()
	der, err := asn1.Marshal(pkix.RDNSequence(names))
	if err != nil {
		t.Fatalf("marshal subject: %v", err)
	}
	return der
}

const presentedSerial = "918273645546372819"

func certificateWithSubject(t *testing.T, subject []byte, parent *issued) *x509.Certificate {
	t.Helper()
	number, _ := new(big.Int).SetString(presentedSerial, 10)
	return issue(t, &x509.Certificate{
		SerialNumber: number,
		RawSubject:   subject,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, parent).cert
}

func subjectScene(t *testing.T, registered string, logs *logBuffer) *scene {
	t.Helper()
	o := sceneOptions{enable: true, mutualTls: true, register: func(c *storage_models.Client) { c.TlsClientAuthSubjectDn = registered }}
	if logs != nil {
		o.logs = logs
	}
	return newScene(t, o)
}

func (s *scene) authenticate(certificate *x509.Certificate) reply {
	s.t.Helper()
	return s.post(integration_common.TokenEndpoint, tokenRequest(pkiClientId, nil), presented{certificates: []*x509.Certificate{certificate}})
}

func TestSubjectNameComparesEveryAttribute(t *testing.T) {
	directory := func(container string) []byte {
		return rawSubject(t, attribute(oidDomainComponent, "com"), attribute(oidDomainComponent, "corp"),
			attribute(oidCommonName, container), attribute(oidCommonName, "payroll"))
	}
	t.Run("two common names", func(t *testing.T) {
		s := subjectScene(t, "CN=payroll,CN=Service Accounts,DC=corp,DC=com", nil)
		mustIssueToken(t, "own certificate", s.authenticate(certificateWithSubject(t, directory("Service Accounts"), &s.root)))
		mustBeInvalidClient(t, "another common name", s.authenticate(certificateWithSubject(t, directory("Users"), &s.root)))
	})
	t.Run("a registration as Go prints it", func(t *testing.T) {
		own := certificateWithSubject(t, directory("Service Accounts"), nil)
		s := subjectScene(t, own.Subject.String(), nil)
		mustBeInvalidClient(t, "another common name", s.authenticate(certificateWithSubject(t, directory("Users"), &s.root)))
	})
	t.Run("two organizational units", func(t *testing.T) {
		units := func(first, second string) []byte {
			return rawSubject(t, attribute(oidOrganization, "Example"), attribute(oidOrganizationalUnit, first),
				attribute(oidOrganizationalUnit, second), attribute(oidCommonName, "payroll"))
		}
		s := subjectScene(t, "CN=payroll,OU=Batch,OU=Finance,O=Example", nil)
		mustIssueToken(t, "own certificate", s.authenticate(certificateWithSubject(t, units("Finance", "Batch"), &s.root)))
		mustBeInvalidClient(t, "units swapped", s.authenticate(certificateWithSubject(t, units("Batch", "Finance"), &s.root)))
		mustBeInvalidClient(t, "another unit", s.authenticate(certificateWithSubject(t, units("Finance", "Other"), &s.root)))
	})
	t.Run("reversed order", func(t *testing.T) {
		s := subjectScene(t, "CN=payroll,O=Example", nil)
		mustIssueToken(t, "own certificate", s.authenticate(certificateWithSubject(t,
			rawSubject(t, attribute(oidOrganization, "Example"), attribute(oidCommonName, "payroll")), &s.root)))
		mustBeInvalidClient(t, "reversed", s.authenticate(certificateWithSubject(t,
			rawSubject(t, attribute(oidCommonName, "payroll"), attribute(oidOrganization, "Example")), &s.root)))
	})
	t.Run("UniversalString", func(t *testing.T) {
		universal := asn1.RawValue{Tag: 28, Bytes: []byte{0, 0, 0, 'o', 0, 0, 0, 'k'}}
		s := subjectScene(t, "CN=#1C080000006F0000006B", nil)
		mustIssueToken(t, "own certificate", s.authenticate(certificateWithSubject(t,
			rawSubject(t, attribute(oidCommonName, universal)), &s.root)))
		mustBeInvalidClient(t, "the same letters as text", s.authenticate(certificateWithSubject(t,
			rawSubject(t, attribute(oidCommonName, "ok")), &s.root)))
	})
	t.Run("value that is not text", func(t *testing.T) {
		teletex := asn1.RawValue{Tag: asn1.TagT61String, Bytes: []byte("payroll")}
		s := subjectScene(t, "CN=#1407706179726F6C6C", nil)
		mustIssueToken(t, "own certificate", s.authenticate(certificateWithSubject(t,
			rawSubject(t, attribute(oidCommonName, teletex)), &s.root)))
		mustBeInvalidClient(t, "the same letters as text", s.authenticate(certificateWithSubject(t,
			rawSubject(t, attribute(oidCommonName, "payroll")), &s.root)))
		mustBeInvalidClient(t, "the hexadecimal form as text", s.authenticate(certificateWithSubject(t,
			rawSubject(t, attribute(oidCommonName, "#1407706179726F6C6C")), &s.root)))
	})
}

// numberedAttributes is one relative name with count attributes of different
// types.
func numberedAttributes(count int, value string) pkix.RelativeDistinguishedNameSET {
	var out pkix.RelativeDistinguishedNameSET
	for number := range count {
		out = append(out, pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{1, 2, 3, number}, Value: value})
	}
	return out
}

func numberedRegistration(count int, value string) string {
	var written []string
	for number := range count {
		written = append(written, "1.2.3."+strconv.Itoa(number)+"="+value)
	}
	return strings.Join(written, "+")
}

func TestSubjectNamesWithinTheLimits(t *testing.T) {
	name := strings.Repeat("a", 8189)
	s := subjectScene(t, "CN="+name, nil)
	mustIssueToken(t, "8192 bytes", s.authenticate(certificateWithSubject(t, rawSubject(t, attribute(oidCommonName, name)), &s.root)))
	mustBeInvalidClient(t, "a longer name", s.authenticate(certificateWithSubject(t, rawSubject(t, attribute(oidCommonName, name+"a")), &s.root)))

	s = subjectScene(t, numberedRegistration(32, "v"), nil)
	mustIssueToken(t, "32 attributes", s.authenticate(certificateWithSubject(t, rawSubject(t, numberedAttributes(32, "v")), &s.root)))
}

func TestSubjectMismatchNamesTheReason(t *testing.T) {
	const message = "client certificate subject does not match the registration"
	const presentedName, presentedUnit = "presented-name-73", "presented-unit-73"
	teletex := asn1.RawValue{Tag: asn1.TagT61String, Bytes: []byte(presentedName)}
	general := rawSubject(t, attribute(oidOrganization, presentedUnit), attribute(oidCommonName, presentedName))
	specific := rawSubject(t, attribute(oidCommonName, presentedName), attribute(oidOrganization, presentedUnit))
	mixed := rawSubject(t, attribute(oidCommonName, presentedName), attribute(oidDomainComponent, "corp"), attribute(oidOrganization, presentedUnit))
	printed := func(subject []byte) string { return certificateWithSubject(t, subject, nil).Subject.String() }

	tests := map[string]struct {
		registered string
		subject    []byte
		reason     string
	}{
		"subject with an empty set": {"CN=own", []byte{0x30, 0x02, 0x31, 0x00}, "unreadable_subject"},
		"value that is not text":    {"CN=own", rawSubject(t, attribute(oidCommonName, teletex)), "value_needs_hexadecimal_form"},
		"UniversalString":           {"CN=own", rawSubject(t, attribute(oidCommonName, asn1.RawValue{Tag: 28, Bytes: []byte{0, 0, 0, 'o', 0, 0, 0, 'w', 0, 0, 0, 'n'}})), "value_needs_hexadecimal_form"},
		"too long subject":          {"CN=own", rawSubject(t, attribute(oidCommonName, presentedName+strings.Repeat("a", 33_000))), "unreadable_subject"},
		"too many attributes":       {"CN=own", rawSubject(t, numberedAttributes(33, presentedName)), "unreadable_subject"},
		"data after a value":        {"CN=a", []byte{0x30, 0x0e, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, 'a', 0x05, 0x00}, "unreadable_subject"},
		"reversed order":            {"O=" + presentedUnit + ",CN=" + presentedName, general, "reversed_order"},
		"form of earlier versions":  {printed(mixed), mixed, "form_of_earlier_versions"},
		// The first reason that applies is given.
		"value that is not text, in reversed order": {"O=" + presentedUnit + ",CN=" + presentedName,
			rawSubject(t, attribute(oidOrganization, presentedUnit), attribute(oidCommonName, teletex)), "value_needs_hexadecimal_form"},
		"form of earlier versions, in reversed order": {printed(specific), specific, "reversed_order"},
		"another subject": {"CN=own", general, ""},
		"another subject, hexadecimal registration": {"CN=#14036F776E", rawSubject(t, attribute(oidCommonName, teletex)), ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			logs := &logBuffer{}
			s := subjectScene(t, tt.registered, logs)
			mustBeInvalidClient(t, name, s.authenticate(certificateWithSubject(t, tt.subject, &s.root)))

			records := logs.records(t, message)
			if len(records) != 1 {
				t.Fatalf("%d records, want 1: %s", len(records), logs.String())
			}
			record := records[0]
			if record["client_id"] != pkiClientId {
				t.Fatalf("record = %v, want the client", record)
			}
			if tt.reason == "" {
				if _, ok := record["reason"]; ok || record["level"] != "INFO" {
					t.Fatalf("record = %v, want level INFO without a reason", record)
				}
			} else if record["level"] != "WARN" || record["reason"] != tt.reason {
				t.Fatalf("record = %v, want level WARN with reason %s", record, tt.reason)
			}
			// The last value is the beginning of the presented name in
			// hexadecimal.
			for _, value := range []string{presentedName, presentedUnit, presentedSerial, "70726573656e746564"} {
				if strings.Contains(strings.ToLower(logs.String()), value) {
					t.Fatalf("the log shows %q of the presented certificate: %s", value, logs.String())
				}
			}
		})
	}
}

func TestUnreadableSubjectNameDisablesTheClient(t *testing.T) {
	for name, tt := range map[string]struct{ registered, cause string }{
		"semicolon":                 {"CN=payroll;O=Example", ""},
		"quoted":                    {`CN="payroll"`, ""},
		"slash form":                {"/O=Example/CN=payroll", ""},
		"unknown type":              {"CN=payroll,S=Bavaria", ""},
		"repeated type":             {"CN=payroll,OU=A+OU=C", ""},
		"too long":                  {"CN=payroll,O=" + strings.Repeat("a", 8180), "the name is longer than 8192 bytes"},
		"too long, many attributes": {numberedRegistration(60_000, "v"), "the name is longer than 8192 bytes"},
		"too many attributes":       {numberedRegistration(33, "v"), "a relative name has more than 32 attributes"},
	} {
		t.Run(name, func(t *testing.T) {
			logs := &logBuffer{}
			s := subjectScene(t, tt.registered, logs)
			mustBeInvalidClient(t, name, s.authenticate(certificateWithSubject(t,
				rawSubject(t, attribute(oidOrganization, "Example"), attribute(oidCommonName, "payroll")), &s.root)))
			for _, record := range logs.records(t, "Invalid client configuration") {
				text, _ := record["errorMessage"].(string)
				if record["level"] == "ERROR" && record["clientId"] == pkiClientId && strings.Contains(text, "is not an RFC 4514 distinguished name: "+tt.cause) {
					return
				}
			}
			t.Fatalf("the log does not name the unreadable value: %s", logs.String())
		})
	}
}

func TestCommonSubjectRegistrationsKeepWorking(t *testing.T) {
	address, _ := url.Parse("https://client.example.test/app")
	template := func() *x509.Certificate {
		return &x509.Certificate{
			Subject: pkix.Name{
				Country: []string{"US"}, Province: []string{"Texas"}, Locality: []string{"Austin"},
				Organization: []string{"Example, Inc."}, OrganizationalUnit: []string{"Payments"}, CommonName: "payroll",
			},
			ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			KeyUsage:       x509.KeyUsageDigitalSignature,
			DNSNames:       []string{"client.example.test"},
			URIs:           []*url.URL{address},
			IPAddresses:    []net.IP{net.ParseIP("192.0.2.10")},
			EmailAddresses: []string{"client@example.test"},
		}
	}
	printed := issue(t, template(), nil).cert.Subject.String()
	for name, register := range map[string]func(*storage_models.Client){
		"subject as Go prints it": func(c *storage_models.Client) { c.TlsClientAuthSubjectDn = printed },
		"dns name":                func(c *storage_models.Client) { c.TlsClientAuthSanDns = "client.example.test" },
		"uri":                     func(c *storage_models.Client) { c.TlsClientAuthSanUri = "https://client.example.test/app" },
		"ip address":              func(c *storage_models.Client) { c.TlsClientAuthSanIp = "192.0.2.10" },
		"email address":           func(c *storage_models.Client) { c.TlsClientAuthSanEmail = "client@example.test" },
	} {
		t.Run(name, func(t *testing.T) {
			s := newScene(t, sceneOptions{enable: true, mutualTls: true, register: register})
			mustIssueToken(t, name, s.authenticate(issue(t, template(), &s.root).cert))
		})
	}
}
