package gcp

import (
	"fmt"

	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"github.com/spiffe/spire-identity-exchange/pkg/validator"
)

const SelectorType = "gcp_service_account"

func (v *Validator) GenerateSelectors(claims validator.Claims) []*types.Selector {
	return buildSelectors(claimsFromRaw(claims.GetRaw()))
}

func buildSelectors(c *Claims) []*types.Selector {
	var selectors []*types.Selector

	add := func(key, value string) {
		if value != "" {
			selectors = append(selectors, &types.Selector{
				Type:  SelectorType,
				Value: fmt.Sprintf("%s:%s", key, value),
			})
		}
	}

	add("sub", c.Subject)
	add("email", c.Email)

	return selectors
}
