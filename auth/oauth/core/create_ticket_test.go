// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core_test

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/oauth"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	claimspkg "github.com/gonewx/wicket/claims"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type staticCoreOptionsMonitor struct {
	opts *oauthcore.Options
}

func (m *staticCoreOptionsMonitor) CurrentValue() (*oauthcore.Options, error) {
	return m.opts, nil
}

func (m *staticCoreOptionsMonitor) Get(_ string) (*oauthcore.Options, error) {
	return m.opts, nil
}

type fixedCoreClock struct {
	at time.Time
}

func (c fixedCoreClock) Now() time.Time { return c.at }

func TestCreateTicketCreatingTicketEvent(t *testing.T) {
	t.Parallel()

	errVeto := errors.New("creating ticket vetoed")

	tests := map[string]struct {
		onCreatingTicket func(*oauthcore.CreatingTicketContext[*oauthcore.Options]) error
		wantErr          error
	}{
		"default event issues a ticket": {},
		"event error vetoes the ticket": {
			onCreatingTicket: func(*oauthcore.CreatingTicketContext[*oauthcore.Options]) error {
				return errVeto
			},
			wantErr: errVeto,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			opts := oauthcore.NewOptions()
			evts := oauthcore.NewEvents[*oauthcore.Options]()
			if tc.onCreatingTicket != nil {
				evts.OnCreatingTicket = tc.onCreatingTicket
			}
			opts.SetEvents(evts)
			// NewCreatingTicketContext rejects a nil backchannel; no HTTP call is made.
			opts.SetBackchannel(&http.Client{})

			h := oauthcore.NewHandler[*oauthcore.Options](
				&staticCoreOptionsMonitor{opts: opts},
				slog.Default(),
				fixedCoreClock{at: time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)},
			)
			req := httptest.NewRequest(http.MethodGet, "http://testhost/challenge", nil)
			w := httptest.NewRecorder()
			require.NoError(t, h.Initialize(req, w, &auth.Scheme{Name: "OAuth", HandlerType: "OAuthHandler"}))

			identity := claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("OAuth"))
			tokens := &oauth.TokenResponse{AccessToken: "tok", TokenType: "Bearer"}
			ticket, err := h.CreateTicket(identity, auth.NewProperties(), tokens)

			if tc.wantErr != nil {
				require.Error(t, err)
				assert.Nil(t, ticket)
				assert.ErrorIs(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, ticket)
			assert.Equal(t, "OAuth", ticket.Scheme)
		})
	}
}
