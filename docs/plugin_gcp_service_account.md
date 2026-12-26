# Auth plugin: Google Cloud service account "gcp_service_account"

Validates [Google-signed service account ID tokens](https://docs.cloud.google.com/docs/authentication/token-types#sa-id-tokens) and generates SPIRE selectors that identify the caller by service account.

Uses the generic [JWT validator](../pkg/validator/jwt/) for signature verification, key discovery, and standard claim validation. Adds a service account allowlist and selector generation on top.

## Configuration

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `audiences` | string array | **yes** | Expected JWT audience values. At least one entry required. |
| `allowedServiceAccounts` | string array | **yes** | Service accounts allowed, each by email (e.g. `my-function@my-project.iam.gserviceaccount.com`) or unique numeric ID. At least one entry required. Entries match exactly. |

The issuer is always `https://accounts.google.com` and is not configurable.

## Selector reference

Selector type: `gcp_service_account`

| Selector key | Value format | Condition |
|---|---|---|
| `sub` | the service account's unique numeric ID | always |
| `email` | the service account's email | when the token has `email` and `email_verified` is `true` |

## Validation flow

1. **JWT signature verification** — fetches Google's JWKS via OIDC discovery and verifies the token signature.
2. **Standard claim validation** — verifies `iss`, `aud`, and `exp` (30s clock leeway).
3. **Allowlist check** — requires the token's `sub` or verified `email` to be in `allowedServiceAccounts`.

## Example configuration

```yaml
auth:
  plugins:
    gcp_service_account:
      config:
        audiences: ["spire-identity-exchange"]
        allowedServiceAccounts:
          - "my-function@my-project.iam.gserviceaccount.com"
          - "112010400000000710080"
```

## Getting a token

From inside the workload, request a token for one of the configured `audiences`:

```bash
curl -H "Metadata-Flavor: Google" \
  "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=spire-identity-exchange&format=full"
```

`format=full` is needed for the token to include the `email` claim. Without it, an account allowed only by email is rejected. If your token still lacks `email`, allow the account by unique ID, which you can look up with:

```bash
gcloud iam service-accounts describe SERVICE_ACCOUNT_EMAIL --format='value(uniqueId)'
```

## Security considerations

- Prefer the unique ID over the email, in both `allowedServiceAccounts` and registration entries. If a service account is deleted and another is created with the same email, the new one has a different ID.
- Anyone who can create ID tokens for an allowed service account (e.g. through `roles/iam.serviceAccountOpenIdTokenCreator`), or deploy code that runs as it, can obtain its SVID. Restrict both.
- Avoid allowing default service accounts, which may be shared by unrelated workloads in a project.
- Tokens are valid for one hour and cannot be revoked. This plugin does not detect replay, so a stolen token can be reused until it expires.
