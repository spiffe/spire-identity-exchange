package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/spiffe/spire-identity-exchange/pkg/validator"
)

func TestNewValidator(t *testing.T) {
	tests := []struct {
		name      string
		cfg       Config
		expectErr bool
		errMsg    string
	}{
		{
			name: "valid_config_with_owners",
			cfg: Config{
				Audiences:               []string{"test-aud"},
				AllowedRepositoryOwners: []string{"my-org"},
				AllowHTTP:               true,
				IssuerURL:               "http://localhost",
			},
			expectErr: false,
		},
		{
			name: "valid_config_with_repos",
			cfg: Config{
				Audiences:           []string{"test-aud"},
				AllowedRepositories: []string{"my-org/my-repo"},
				AllowHTTP:           true,
				IssuerURL:           "http://localhost",
			},
			expectErr: false,
		},
		{
			name: "default_issuer",
			cfg: Config{
				Audiences:               []string{"test-aud"},
				AllowedRepositoryOwners: []string{"my-org"},
			},
			expectErr: false,
		},
		{
			name: "no_allowlists",
			cfg: Config{
				Audiences: []string{"test-aud"},
				IssuerURL: "https://example.com",
			},
			expectErr: true,
			errMsg:    "at least one of allowed_repositories or allowed_repository_owners must be configured",
		},
		{
			name: "valid_config_with_visibilities",
			cfg: Config{
				Audiences:                     []string{"test-aud"},
				AllowedRepositoryOwners:       []string{"my-org"},
				AllowedRepositoryVisibilities: []string{"private", "internal"},
			},
			expectErr: false,
		},
		{
			name: "unknown_visibility",
			cfg: Config{
				Audiences:                     []string{"test-aud"},
				AllowedRepositoryOwners:       []string{"my-org"},
				AllowedRepositoryVisibilities: []string{"Private"},
			},
			expectErr: true,
			errMsg:    "allowedRepositoryVisibilities",
		},
		{
			name: "empty_visibility",
			cfg: Config{
				Audiences:                     []string{"test-aud"},
				AllowedRepositoryOwners:       []string{"my-org"},
				AllowedRepositoryVisibilities: []string{"private", ""},
			},
			expectErr: true,
			errMsg:    "allowedRepositoryVisibilities",
		},
		{
			// A Forgejo instance served over http: the issuer identifies the
			// token, the discovery URL is what actually gets fetched.
			name: "http_issuer_with_https_discovery",
			cfg: Config{
				IssuerURL:               "http://forge.example.com/api/actions",
				DiscoveryURL:            "https://forge.example.com/api/actions",
				Audiences:               []string{"test-aud"},
				AllowedRepositoryOwners: []string{"my-org"},
			},
			expectErr: false,
		},
		{
			name: "http_discovery_rejected",
			cfg: Config{
				IssuerURL:               "https://example.com",
				DiscoveryURL:            "http://example.com",
				Audiences:               []string{"test-aud"},
				AllowedRepositoryOwners: []string{"my-org"},
			},
			expectErr: true,
			errMsg:    "invalid discovery URL: scheme must be https",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := NewValidator(tt.cfg)
			if tt.expectErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
				assert.Nil(t, v)
			} else {
				require.NoError(t, err)
				assert.NotNil(t, v)
			}
		})
	}
}

func TestConfig_ValidateConfig(t *testing.T) {
	tests := []struct {
		name      string
		cfg       Config
		expectErr bool
		errMsg    string
	}{
		{
			name: "valid_config",
			cfg: Config{
				IssuerURL:               "https://token.actions.githubusercontent.com",
				Audiences:               []string{"test-aud"},
				AllowedRepositoryOwners: []string{"my-org"},
			},
		},
		{
			name: "valid_visibilities",
			cfg: Config{
				Audiences:                     []string{"test-aud"},
				AllowedRepositoryOwners:       []string{"my-org"},
				AllowedRepositoryVisibilities: []string{"private", "internal"},
			},
		},
		{
			name: "unknown_visibility_rejected",
			cfg: Config{
				Audiences:                     []string{"test-aud"},
				AllowedRepositoryOwners:       []string{"my-org"},
				AllowedRepositoryVisibilities: []string{"Private"},
			},
			expectErr: true,
			errMsg:    "allowedRepositoryVisibilities",
		},
		{
			// Visibility is matched exactly; a wildcard would disable the check.
			name: "wildcard_visibility_rejected",
			cfg: Config{
				Audiences:                     []string{"test-aud"},
				AllowedRepositoryOwners:       []string{"my-org"},
				AllowedRepositoryVisibilities: []string{"*"},
			},
			expectErr: true,
			errMsg:    "allowedRepositoryVisibilities",
		},
		{
			// A missing or non-string claim reads as "", so an empty entry
			// would let a token without the claim through.
			name: "empty_visibility_rejected",
			cfg: Config{
				Audiences:                     []string{"test-aud"},
				AllowedRepositoryOwners:       []string{"my-org"},
				AllowedRepositoryVisibilities: []string{"private", ""},
			},
			expectErr: true,
			errMsg:    "allowedRepositoryVisibilities",
		},
		{
			// With a discoveryURL the issuer is only compared against the `iss`
			// claim, so its scheme is not constrained.
			name: "http_issuer_with_https_discovery_accepted",
			cfg: Config{
				IssuerURL:               "http://forge.example.com/api/actions",
				DiscoveryURL:            "https://forge.example.com/api/actions",
				Audiences:               []string{"test-aud"},
				AllowedRepositoryOwners: []string{"my-org"},
			},
		},
		{
			// Without one, the issuer is what gets fetched and inherits the
			// requirement -- reported against the field that was actually set.
			name: "http_issuer_without_discovery_rejected",
			cfg: Config{
				IssuerURL:               "http://forge.example.com/api/actions",
				Audiences:               []string{"test-aud"},
				AllowedRepositoryOwners: []string{"my-org"},
			},
			expectErr: true,
			errMsg:    "scheme must be https",
		},
		{
			name: "malformed_issuer",
			cfg: Config{
				IssuerURL:               "https://example.com?q=1",
				Audiences:               []string{"test-aud"},
				AllowedRepositoryOwners: []string{"my-org"},
			},
			expectErr: true,
			errMsg:    "query parameters are not allowed",
		},
		{
			// The discovery URL is dereferenced, so it must be https.
			name: "http_discovery_rejected",
			cfg: Config{
				IssuerURL:               "https://example.com",
				DiscoveryURL:            "http://example.com",
				Audiences:               []string{"test-aud"},
				AllowedRepositoryOwners: []string{"my-org"},
			},
			expectErr: true,
			errMsg:    "invalid discovery URL: scheme must be https",
		},
		{
			name: "no_audiences",
			cfg: Config{
				IssuerURL:               "https://example.com",
				AllowedRepositoryOwners: []string{"my-org"},
			},
			expectErr: true,
			errMsg:    "at least one audience must be specified",
		},
		{
			name: "no_allowlists",
			cfg: Config{
				IssuerURL: "https://example.com",
				Audiences: []string{"test-aud"},
			},
			expectErr: true,
			errMsg:    "at least one of allowedRepositories or allowedRepositoryOwners must be specified",
		},
		{
			name: "discovery_spiffe_id_with_plugin_socket",
			cfg: Config{
				IssuerURL:               "https://example.com",
				DiscoverySPIFFEID:       "spiffe://example.org/oidc-discovery-provider",
				AgentWorkloadSocketPath: "/plugin.sock",
				Audiences:               []string{"test-aud"},
				AllowedRepositoryOwners: []string{"my-org"},
			},
		},
		{
			name: "malformed_discovery_spiffe_id",
			cfg: Config{
				IssuerURL:               "https://example.com",
				DiscoverySPIFFEID:       "https://example.org/oidc",
				AgentWorkloadSocketPath: "/plugin.sock",
				Audiences:               []string{"test-aud"},
				AllowedRepositoryOwners: []string{"my-org"},
			},
			expectErr: true,
			errMsg:    "invalid discoverySPIFFEID",
		},
		{
			name: "discovery_spiffe_id_without_any_socket",
			cfg: Config{
				IssuerURL:               "https://example.com",
				DiscoverySPIFFEID:       "spiffe://example.org/oidc-discovery-provider",
				Audiences:               []string{"test-aud"},
				AllowedRepositoryOwners: []string{"my-org"},
			},
			expectErr: true,
			errMsg:    "workload API socket path must be available",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			err := cfg.ValidateConfig()
			if tt.expectErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestCheckAllowLists(t *testing.T) {
	tests := []struct {
		name         string
		owners       []string
		repos        []string
		visibilities []string
		raw          map[string]interface{}
		expectErr    bool
		errMsg       string
	}{
		{
			name:   "owner_allowed",
			owners: []string{"my-org"},
			raw:    map[string]interface{}{"repository_owner": "my-org"},
		},
		{
			name:      "owner_not_allowed",
			owners:    []string{"my-org"},
			raw:       map[string]interface{}{"repository_owner": "other-org"},
			expectErr: true,
			errMsg:    "repository owner",
		},
		{
			name:  "repo_allowed",
			repos: []string{"my-org/my-repo"},
			raw:   map[string]interface{}{"repository": "my-org/my-repo"},
		},
		{
			name:      "repo_not_allowed",
			repos:     []string{"my-org/my-repo"},
			raw:       map[string]interface{}{"repository": "my-org/other-repo"},
			expectErr: true,
			errMsg:    "repository",
		},
		{
			name:   "both_required_and_match",
			owners: []string{"my-org"},
			repos:  []string{"my-org/my-repo"},
			raw: map[string]interface{}{
				"repository_owner": "my-org",
				"repository":       "my-org/my-repo",
			},
		},
		{
			name:   "both_required_owner_fails",
			owners: []string{"my-org"},
			repos:  []string{"my-org/my-repo"},
			raw: map[string]interface{}{
				"repository_owner": "other-org",
				"repository":       "my-org/my-repo",
			},
			expectErr: true,
			errMsg:    "repository owner",
		},
		{
			name:   "both_required_repo_fails",
			owners: []string{"my-org"},
			repos:  []string{"my-org/my-repo"},
			raw: map[string]interface{}{
				"repository_owner": "my-org",
				"repository":       "my-org/other-repo",
			},
			expectErr: true,
			errMsg:    "repository",
		},
		{
			name:         "visibility_allowed",
			owners:       []string{"my-org"},
			visibilities: []string{"private", "internal"},
			raw: map[string]interface{}{
				"repository_owner":      "my-org",
				"repository_visibility": "internal",
			},
		},
		{
			name:         "visibility_public_rejected",
			owners:       []string{"my-org"},
			visibilities: []string{"private", "internal"},
			raw: map[string]interface{}{
				"repository_owner":      "my-org",
				"repository_visibility": "public",
			},
			expectErr: true,
			errMsg:    "repository visibility \"public\"",
		},
		{
			name:         "visibility_claim_missing_rejected",
			owners:       []string{"my-org"},
			visibilities: []string{"private", "internal"},
			raw:          map[string]interface{}{"repository_owner": "my-org"},
			expectErr:    true,
			errMsg:       "repository visibility",
		},
		{
			name:         "visibility_not_a_string_rejected",
			owners:       []string{"my-org"},
			visibilities: []string{"private"},
			raw: map[string]interface{}{
				"repository_owner":      "my-org",
				"repository_visibility": []interface{}{"private"},
			},
			expectErr: true,
			errMsg:    "repository visibility",
		},
		{
			name:         "visibility_prefix_is_not_a_match",
			owners:       []string{"my-org"},
			visibilities: []string{"private"},
			raw: map[string]interface{}{
				"repository_owner":      "my-org",
				"repository_visibility": "private-ish",
			},
			expectErr: true,
			errMsg:    "repository visibility",
		},
		{
			name:   "visibility_not_checked_when_unset",
			owners: []string{"my-org"},
			raw: map[string]interface{}{
				"repository_owner":      "my-org",
				"repository_visibility": "public",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := &Validator{
				allowedRepositoryOwners:       tt.owners,
				allowedRepositories:           tt.repos,
				allowedRepositoryVisibilities: tt.visibilities,
			}
			err := v.checkAllowLists(tt.raw)
			if tt.expectErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// loadConfig decodes a plugin config the way the config loader does.
func loadConfig(t *testing.T, doc string) (*Config, error) {
	t.Helper()
	var node yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(doc), &node))
	require.Len(t, node.Content, 1)
	cfg := &Config{}
	if err := cfg.Unmarshal(node.Content[0]); err != nil {
		return nil, err
	}
	return cfg, nil
}

func TestConfig_Unmarshal_Visibilities(t *testing.T) {
	const base = "audiences: [test-aud]\nallowedRepositoryOwners: [my-org]\n"

	tests := []struct {
		name      string
		doc       string
		expect    []string
		expectErr bool
	}{
		{
			name:   "list",
			doc:    base + "allowedRepositoryVisibilities:\n  - private\n  - internal\n",
			expect: []string{"private", "internal"},
		},
		{
			name: "unset",
			doc:  base,
		},
		{
			// The decoder drops a null item, which would leave the list empty
			// and the check off.
			name:      "only_blank_item_rejected",
			doc:       base + "allowedRepositoryVisibilities:\n  -\n",
			expectErr: true,
		},
		{
			name:      "blank_item_among_values_rejected",
			doc:       base + "allowedRepositoryVisibilities:\n  - private\n  -\n",
			expectErr: true,
		},
		{
			name:      "tilde_item_rejected",
			doc:       base + "allowedRepositoryVisibilities: [~]\n",
			expectErr: true,
		},
		{
			name:      "blank_item_behind_alias_rejected",
			doc:       "vis: &vis\n  -\n" + base + "allowedRepositoryVisibilities: *vis\n",
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := loadConfig(t, tt.doc)
			if tt.expectErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "allowedRepositoryVisibilities")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expect, cfg.AllowedRepositoryVisibilities)
		})
	}
}

// staticKeyProvider serves one public key for every key ID.
type staticKeyProvider struct {
	key crypto.PublicKey
}

func (p staticKeyProvider) GetKey(context.Context, string) (crypto.PublicKey, error) {
	return p.key, nil
}

// TestValidate_Visibility loads the config from YAML and validates signed
// tokens, so it fails if the visibility list is not carried from the config
// through to the check.
func TestValidate_Visibility(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	cfg, err := loadConfig(t, `
audiences: ["test-aud"]
allowedRepositories: ["my-org/*"]
allowedRepositoryVisibilities: ["private"]
`)
	require.NoError(t, err)
	cfg.KeyProvider = staticKeyProvider{key: &key.PublicKey}
	require.NoError(t, cfg.ValidateConfig())

	v, err := cfg.NewValidator()
	require.NoError(t, err)

	sign := func(visibility string) string {
		now := time.Now()
		token := gojwt.NewWithClaims(gojwt.SigningMethodRS256, gojwt.MapClaims{
			"iss":                   DefaultIssuer,
			"sub":                   "repo:my-org/my-repo:ref:refs/heads/main",
			"aud":                   "test-aud",
			"exp":                   now.Add(time.Hour).Unix(),
			"iat":                   now.Unix(),
			"nbf":                   now.Unix(),
			"jti":                   "jti-" + visibility,
			"repository":            "my-org/my-repo",
			"repository_owner":      "my-org",
			"repository_visibility": visibility,
		})
		token.Header["kid"] = "test-kid"
		signed, err := token.SignedString(key)
		require.NoError(t, err)
		return signed
	}

	claims, err := v.Validate(context.Background(), sign("private"), validator.X509Purpose())
	require.NoError(t, err)
	assert.Equal(t, "private", claims.GetRaw()["repository_visibility"])

	_, err = v.Validate(context.Background(), sign("public"), validator.X509Purpose())
	require.Error(t, err)
	assert.Contains(t, err.Error(), `repository visibility "public"`)
}
