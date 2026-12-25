// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package models

// AuthorizeRequestLoginEvidence is what an authorize request says about the
// login of its user: the receipt it returned from an interaction with, and the
// user its id_token_hint names. The request validator
// AuthorizeLoginEvidenceValidator records it.
type AuthorizeRequestLoginEvidence struct {
	// LoginReceiptState is what became of the receipt: "missing",
	// "repeated", "not verified", "issued for other parameters", "valid" or
	// "expired". It is empty unless the request returned from an interaction.
	LoginReceiptState string
	// LoginReceipts are the receipts as received.
	LoginReceipts []string

	// LoginRequestedAt is when the user was sent to the login page, in
	// seconds. This and the next two fields are set for a valid receipt.
	LoginRequestedAt int64
	// PreviousAuthenticationTime is the auth_time of the session there was
	// then, or 0 without one or when the time was unknown.
	PreviousAuthenticationTime int64
	// LoginRequestedBy is a digest of the user logged in then, or "" when
	// nobody was.
	LoginRequestedBy string

	// HintedSubjectId is the subject of a valid id_token_hint.
	HintedSubjectId string

	// ConsentAnswered reports that the user answered the consent page before
	// this request.
	ConsentAnswered bool
}
