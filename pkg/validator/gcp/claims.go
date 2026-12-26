package gcp

type Claims struct {
	// Subject is the service account's unique numeric ID.
	Subject string
	// Email is the service account's email address. It is empty unless Google
	// marked it as verified.
	Email string
}

func claimsFromRaw(raw map[string]interface{}) *Claims {
	c := &Claims{}
	c.Subject, _ = raw["sub"].(string)
	if verified, _ := raw["email_verified"].(bool); verified {
		c.Email, _ = raw["email"].(string)
	}
	return c
}
