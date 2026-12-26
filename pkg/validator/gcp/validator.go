// Package gcp validates Google-signed service account ID tokens, such as those
// the metadata server issues to Cloud Run functions and Cloud Run services.
package gcp

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/spiffe/spire-identity-exchange/pkg/validator"
	jwtvalidator "github.com/spiffe/spire-identity-exchange/pkg/validator/jwt"
	"go.yaml.in/yaml/v3"
)

const (
	// Issuer is the issuer of every service account ID token. It is not
	// configurable because Google always sets it to this value.
	Issuer = "https://accounts.google.com"
)

var uniqueIDPattern = regexp.MustCompile(`^[0-9]+$`)

func TokenValidatorLoaderGenerator() (validator.TokenValidatorLoader, error) {
	return &Config{}, nil
}

// Config holds configuration for the Google service account ID token validator.
type Config struct {
	Audiences []string `yaml:"audiences"`
	// AllowedServiceAccounts lists the accepted service accounts, each by its
	// email address or unique numeric ID.
	AllowedServiceAccounts []string `yaml:"allowedServiceAccounts"`
	// KeyProvider allows injecting a custom key provider. If nil, a default
	// on-demand JWKS fetching provider is used.
	KeyProvider validator.KeyProvider `yaml:"-"`
	// Metrics allows injecting a metrics collector for operation tracking.
	// If nil, metrics collection is silently skipped.
	Metrics validator.Metrics `yaml:"-"`
}

func (c *Config) Unmarshal(raw *yaml.Node) error {
	return raw.Decode(c)
}

func (c *Config) ValidateConfig() error {
	if len(c.Audiences) == 0 {
		return errors.New("at least one audience must be specified")
	}
	if len(c.AllowedServiceAccounts) == 0 {
		return errors.New("at least one of allowedServiceAccounts must be specified")
	}
	return nil
}

func (c *Config) NewValidator() (validator.TokenValidatorAndSelectorGenerator, error) {
	return NewValidator(*c)
}

type Validator struct {
	jwtValidator           *jwtvalidator.Validator
	allowedServiceAccounts []string
}

func NewValidator(cfg Config) (*Validator, error) {
	if err := cfg.ValidateConfig(); err != nil {
		return nil, err
	}

	jv, err := jwtvalidator.NewValidator(jwtvalidator.Config{
		IssuerURL:   Issuer,
		Audiences:   cfg.Audiences,
		KeyProvider: cfg.KeyProvider,
		Metrics:     cfg.Metrics,
	})
	if err != nil {
		return nil, err
	}

	return &Validator{
		jwtValidator:           jv,
		allowedServiceAccounts: cfg.AllowedServiceAccounts,
	}, nil
}

func (v *Validator) Validate(ctx context.Context, token string, purpose validator.Purpose) (validator.Claims, error) {
	claims, err := v.jwtValidator.Validate(ctx, token, purpose)
	if err != nil {
		return nil, err
	}
	if err := v.checkAllowList(claimsFromRaw(claims.GetRaw())); err != nil {
		return nil, err
	}
	return claims, nil
}

func (v *Validator) checkAllowList(c *Claims) error {
	if c.Subject != "" && slices.Contains(v.allowedServiceAccounts, c.Subject) {
		return nil
	}
	if c.Email != "" && slices.Contains(v.allowedServiceAccounts, c.Email) {
		return nil
	}
	return fmt.Errorf("service account (sub %q, verified email %q) is not in the allowed list", c.Subject, c.Email)
}
