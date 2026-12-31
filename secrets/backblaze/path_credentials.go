// SPDX-License-Identifier: BSD-3-Clause

package backblaze

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
	"uuid"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// Define the R functions for the keys path
func (b *backblazeB2Backend) pathCredentials() *framework.Path {
	return &framework.Path{
		Pattern:         "creds/" + framework.GenericNameRegex("role"),
		HelpSynopsis:    "Provision an application key for this role.",
		HelpDescription: "Create a Backblaze B2 application key from a saved role and return its id and secret as a lease. It needs a configured provider login and a role with capabilities.",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: "backblaze",
			OperationSuffix: "credentials",
		},
		Fields: map[string]*framework.FieldSchema{
			"role": {
				Type:        framework.TypeString,
				Description: "Name of role",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.pathKeyRead,
				Summary:  "Issue a Backblaze B2 application key.",
				DisplayAttrs: &framework.DisplayAttributes{
					OperationVerb: "issue",
				},
				Responses: map[int][]framework.Response{
					http.StatusOK: {{
						Description: "The leased application key.",
						Fields: map[string]*framework.FieldSchema{
							"application_key_id": {Type: framework.TypeString, Description: "Backblaze B2 application key id"},
							"application_key": {
								Type:        framework.TypeString,
								Description: "Backblaze B2 application key secret",
								DisplayAttrs: &framework.DisplayAttributes{
									Sensitive: true,
								},
							},
						},
					}},
				},
				// Only the active node can store what the provider hands out.
				ForwardPerformanceStandby:   true,
				ForwardPerformanceSecondary: true,
			},
		},
	}
}

// Read a new key
func (b *backblazeB2Backend) pathKeyRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if resp := refuseUnknownFields(req, d); resp != nil {
		return resp, nil
	}

	roleName := d.Get("role").(string)

	role, err := b.getRole(ctx, req.Storage, roleName)
	if err != nil {
		return nil, fmt.Errorf("error fetching role: %w", err)
	}

	if role == nil {
		return nil, errors.New("error retrieving role: role is nil")
	}

	name := uuid.New().String()
	newKeyName := fmt.Sprintf("%s%s", role.KeyNamePrefix, name)

	// Generate key
	newKey, accountID, err := b.b2ApplicationKeyCreate(ctx, req.Storage, newKeyName, *role)
	if err != nil {
		return nil, err
	}
	expiresAt := newKey.Expires()
	if expiresAt.IsZero() {
		return nil, errors.Join(errors.New("new application key has no expiration"), newKey.Delete(ctx))
	}

	// Gin up response
	resp := b.Secret(b2KeyType).Response(map[string]any{
		"application_key_id": newKey.ID(),
		"application_key":    newKey.Secret(),
	}, map[string]any{
		"application_key_id": newKey.ID(),
		"role":               roleName,
		"account_id":         accountID,
		"expires_at":         expiresAt.Format(time.RFC3339Nano),
	})

	if role.TTL > 0 {
		resp.Secret.TTL = role.TTL
	}

	remaining := time.Until(expiresAt).Truncate(time.Second)
	if remaining <= 0 {
		return nil, errors.Join(errors.New("application key expires too soon"), newKey.Delete(ctx))
	}
	resp.Secret.MaxTTL = remaining
	if role.MaxTTL > 0 && role.MaxTTL < remaining {
		resp.Secret.MaxTTL = role.MaxTTL
	}

	return resp, nil
}
