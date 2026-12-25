// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import "crypto/rand"

// signsWithoutCredential reports whether the server was assembled without any
// source of signing credentials: neither automatic key management nor a
// signing credential store. A configured store that returns nothing is a
// fault and not such an assembly.
func (c *ServerConfig) signsWithoutCredential(managedKeys bool) bool {
	return !managedKeys && c.signingCredentialStoresProvider == nil
}

// verifiesWithoutKey reports whether the server was assembled without any
// source of validation keys either, and so cannot have issued an identity
// token that it could verify.
func (c *ServerConfig) verifiesWithoutKey() bool {
	return c.signsWithoutCredential(c.KeyManagementEnabled()) && c.validationKeysStoresProvider == nil
}

// loginReceiptProcessKey returns the key that authenticates the receipts of
// users sent to the login page while the server has no source of signing
// credentials, and nil otherwise. The key lives as long as the process.
func (c *ServerConfig) loginReceiptProcessKey() []byte {
	if !c.signsWithoutCredential(c.KeyManagementEnabled()) {
		return nil
	}
	c.loginReceiptProcessKeyOnce.Do(func() {
		c.loginReceiptProcessKeyValue = make([]byte, 32)
		_, _ = rand.Read(c.loginReceiptProcessKeyValue) // never fails
	})
	return c.loginReceiptProcessKeyValue
}
