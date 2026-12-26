package gcp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/spiffe/spire-identity-exchange/pkg/validator"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testAudience = "spire-identity-exchange"
	testEmail    = "my-function@my-project.iam.gserviceaccount.com"
	testSub      = "111122223333444455550"
)

type staticKeyProvider struct{ key crypto.PublicKey }

func (p staticKeyProvider) GetKey(context.Context, string) (crypto.PublicKey, error) {
	return p.key, nil
}

func TestConfig_ValidateConfig(t *testing.T) {
	tests := []struct {
		name     string
		audience []string
		accounts []string
		errMsg   string
	}{
		{name: "user_created_email", audience: []string{testAudience}, accounts: []string{testEmail}},
		{name: "compute_default_email", audience: []string{testAudience}, accounts: []string{"123456-compute@developer.gserviceaccount.com"}},
		{name: "app_engine_default_email", audience: []string{testAudience}, accounts: []string{"my-project@appspot.gserviceaccount.com"}},
		{name: "unique_id", audience: []string{testAudience}, accounts: []string{testSub}},
		{name: "no_audiences", accounts: []string{testEmail}, errMsg: "at least one audience"},
		{name: "no_accounts", audience: []string{testAudience}, errMsg: "allowedServiceAccounts must be specified"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{Audiences: tt.audience, AllowedServiceAccounts: tt.accounts}
			err := cfg.ValidateConfig()
			_, newErr := NewValidator(cfg)
			if tt.errMsg != "" {
				require.ErrorContains(t, err, tt.errMsg)
				require.ErrorContains(t, newErr, tt.errMsg)
				return
			}
			assert.NoError(t, err)
			assert.NoError(t, newErr)
		})
	}
}

func TestValidator(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	subSelector := SelectorType + ":sub:" + testSub
	emailSelector := SelectorType + ":email:" + testEmail

	tests := []struct {
		name      string
		allowed   string
		signer    *rsa.PrivateKey
		overrides map[string]interface{} // nil value removes the claim
		selectors []string
		errMsg    string
	}{
		{
			name:      "allowed_by_email",
			allowed:   testEmail,
			selectors: []string{subSelector, emailSelector}},
		{
			name:      "allowed_by_unique_id",
			allowed:   testSub,
			selectors: []string{subSelector, emailSelector}},
		{
			name:      "unique_id_without_email",
			allowed:   testSub,
			overrides: map[string]interface{}{"email": nil, "email_verified": nil},
			selectors: []string{subSelector},
		},
		{
			name:      "unique_id_with_unverified_email_omits_email_selector",
			allowed:   testSub,
			overrides: map[string]interface{}{"email_verified": false},
			selectors: []string{subSelector},
		},
		{
			name:      "unverified_email_rejected",
			allowed:   testEmail,
			overrides: map[string]interface{}{"email_verified": false},
			errMsg:    "not in the allowed list",
		},
		{
			name:      "missing_email_verified_rejected",
			allowed:   testEmail,
			overrides: map[string]interface{}{"email_verified": nil},
			errMsg:    "not in the allowed list",
		},
		{
			name:      "wrong_audience",
			allowed:   testEmail,
			overrides: map[string]interface{}{"aud": "someone-else"},
			errMsg:    "audience mismatch",
		},
		{
			name:      "wrong_issuer",
			allowed:   testEmail,
			overrides: map[string]interface{}{"iss": "https://example.com"},
			errMsg:    "token validation failed",
		},
		{
			name:      "expired",
			allowed:   testEmail,
			overrides: map[string]interface{}{"exp": time.Now().Add(-time.Hour).Unix()},
			errMsg:    "token validation failed",
		},
		{
			name:    "wrong_signature",
			allowed: testEmail,
			signer:  otherKey,
			errMsg:  "token validation failed"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := gojwt.MapClaims{
				"iss":            Issuer,
				"aud":            testAudience,
				"azp":            testSub,
				"sub":            testSub,
				"email":          testEmail,
				"email_verified": true,
				"iat":            time.Now().Unix(),
				"exp":            time.Now().Add(time.Hour).Unix(),
			}
			for k, val := range tt.overrides {
				if val == nil {
					delete(claims, k)
				} else {
					claims[k] = val
				}
			}
			signer := tt.signer
			if signer == nil {
				signer = key
			}
			unsigned := gojwt.NewWithClaims(gojwt.SigningMethodRS256, claims)
			unsigned.Header["kid"] = "test-kid"
			token, err := unsigned.SignedString(signer)
			require.NoError(t, err)

			v, err := NewValidator(Config{
				Audiences:              []string{testAudience},
				AllowedServiceAccounts: []string{tt.allowed},
				KeyProvider:            staticKeyProvider{key: &key.PublicKey},
			})
			require.NoError(t, err)

			got, err := v.Validate(context.Background(), token, validator.Purpose{})
			if tt.errMsg != "" {
				require.ErrorContains(t, err, tt.errMsg)
				return
			}
			require.NoError(t, err)

			var selectors []string
			for _, s := range v.GenerateSelectors(got) {
				selectors = append(selectors, s.Type+":"+s.Value)
			}
			assert.Equal(t, tt.selectors, selectors)
		})
	}
}
