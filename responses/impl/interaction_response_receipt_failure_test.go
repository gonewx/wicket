// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/tokens"
	validators_models "github.com/gonewx/wicket/validators/models"
)

type unreadableSigningKeys struct {
	services.KeyMaterialService
	err error
}

func (k unreadableSigningKeys) GetSigningCredentials(context.Context, []string) (*tokens.SigningCredentials, error) {
	return nil, k.err
}

// Without a receipt the user could not return from the login page. The keys
// that cannot be read are a fault of the server.
func TestLoginReceiptFailureIsLoggedAtError(t *testing.T) {
	t.Parallel()

	logs := &bytes.Buffer{}
	g := buildGenerator(fixedClock(time.Unix(1_800_000_000, 0)), nil, nil)
	g.logger = slog.New(slog.NewTextHandler(logs, nil))
	g.RecordLoginEntry(unreadableSigningKeys{err: errors.New("keys unavailable")}, nil)
	req := &validators_models.ValidatedAuthorizeRequest{ValidatedRequest: &validators_models.ValidatedRequest{
		ClientId: "web", Raw: url.Values{wicket.SuppressedPrompt: {wicket.PromptModesLogin}},
	}}

	interaction := g.withLoginReceipt(context.Background(), req, &responses_models.InteractionResponse{IsLogin: true})

	require.ErrorIs(t, interaction.Error, responses_models.ErrInteractionUnavailable)
	require.Contains(t, logs.String(), "level=ERROR msg=\"Login receipt cannot be issued, the user is not sent to the login page\" clientId=web")
}
