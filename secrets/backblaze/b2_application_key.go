// SPDX-License-Identifier: BSD-3-Clause

package backblaze

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	b2client "github.com/Backblaze/blazer/b2"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const b2KeyType = "b2_application_key"

func (b *backblazeB2Backend) b2ApplicationsKey() *framework.Secret {
	return &framework.Secret{
		Type: b2KeyType,
		Fields: map[string]*framework.FieldSchema{
			"application_key_id": {
				Type:        framework.TypeString,
				Description: "Application Key ID",
			},
			"application_key": {
				Type:        framework.TypeString,
				Description: "Application Key",
			},
		},
		Revoke: b.b2ApplicationKeyRevoke,
		Renew:  b.b2ApplicationKeyRenew,
	}
}

func (b *backblazeB2Backend) b2ApplicationKeyCreate(ctx context.Context, s logical.Storage,
	keyName string, role backblazeB2RoleEntry) (*b2client.Key, string, error) {

	client, accountID, err := b.getB2ClientAndAccountID(ctx, s)
	if err != nil {
		return nil, "", err
	}

	// Set key options
	var keyOpts []b2client.KeyOption

	// Set capabilities
	keyOpts = append(keyOpts, b2client.Capabilities(role.Capabilities...))

	// Let the key expire at Backblaze after the longest life its lease can have
	lifetime := b.System().MaxLeaseTTL()
	if role.MaxTTL > 0 && role.MaxTTL < lifetime {
		lifetime = role.MaxTTL
	}
	keyOpts = append(keyOpts, b2client.Lifetime(lifetime))

	// If bucketName is set, look up the bucket and create that way.
	// Else, create the key directly. This is how Blazer does it.
	if role.BucketName != "" {
		bucket, err := client.Bucket(ctx, role.BucketName)
		if err != nil {
			return nil, "", err
		}
		// Set prefix if asked for
		if role.NamePrefix != "" {
			keyOpts = append(keyOpts, b2client.Prefix(role.NamePrefix))
		}

		newKey, err := bucket.CreateKey(ctx, keyName, keyOpts...)
		if err != nil {
			return nil, "", err
		}
		return newKey, accountID, nil

	}

	newKey, err := client.CreateKey(ctx, keyName, keyOpts...)
	if err != nil {
		return nil, "", err
	}
	return newKey, accountID, nil
}

func (b *backblazeB2Backend) b2ApplicationKeyRevoke(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {

	client, accountID, err := b.getB2ClientAndAccountID(ctx, req.Storage)
	if err != nil {
		return nil, err
	}

	// Get applicationKeyId from secret internal data
	applicationKeyIdRaw, ok := req.Secret.InternalData["application_key_id"]

	if !ok {
		return nil, fmt.Errorf("secret is missing internal application_key_id")
	}

	applicationKeyId, ok := applicationKeyIdRaw.(string)
	if !ok {
		return nil, fmt.Errorf("internal application_key_id is not a string")
	}
	if issuingAccountRaw, ok := req.Secret.InternalData["account_id"]; ok {
		issuingAccountID, ok := issuingAccountRaw.(string)
		if !ok {
			return nil, errors.New("internal account_id is not a string")
		}
		if issuingAccountID != accountID {
			return nil, errors.New("application key was issued by a different Backblaze account than the configured account")
		}
	}

	// Find key
	var applicationKey *b2client.Key
	// ListKeys gives io.EOF along with the last key of the account, and alone when there is none
	keys, _, err := client.ListKeys(ctx, 1, applicationKeyId)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}

	// We should only get one, but verify
	for _, key := range keys {
		if key.ID() == applicationKeyId {
			applicationKey = key
			break
		}
	}

	if applicationKey == nil {
		// It expired or somebody deleted it: the lease has nothing left to end
		return nil, nil
	}

	if err := applicationKey.Delete(ctx); err != nil {
		return nil, err
	}

	return nil, nil
}

func (b *backblazeB2Backend) b2ApplicationKeyRenew(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	roleRaw, ok := req.Secret.InternalData["role"]
	if !ok {
		return nil, fmt.Errorf("secret is missing role internal data")
	}

	// get the role entry
	role := roleRaw.(string)
	roleEntry, err := b.getRole(ctx, req.Storage, role)
	if err != nil {
		return nil, fmt.Errorf("error retrieving role: %w", err)
	}

	if roleEntry == nil {
		return nil, errors.New("error retrieving role: role is nil")
	}

	resp := &logical.Response{Secret: req.Secret}

	if roleEntry.TTL > 0 {
		resp.Secret.TTL = roleEntry.TTL
	}
	if roleEntry.MaxTTL > 0 {
		resp.Secret.MaxTTL = roleEntry.MaxTTL
	}
	if expiresAtRaw, ok := req.Secret.InternalData["expires_at"]; ok {
		expiresAtText, ok := expiresAtRaw.(string)
		if !ok {
			return nil, errors.New("internal expires_at is not a string")
		}
		expiresAt, err := time.Parse(time.RFC3339Nano, expiresAtText)
		if err != nil {
			return nil, fmt.Errorf("invalid internal expires_at: %w", err)
		}
		remaining := time.Until(expiresAt).Truncate(time.Second)
		if remaining <= 0 {
			return nil, errors.New("application key has expired")
		}
		if !resp.Secret.IssueTime.IsZero() {
			limit := expiresAt.Sub(resp.Secret.IssueTime).Truncate(time.Second)
			if limit <= 0 {
				return nil, errors.New("application key lifetime is below one second")
			}
			if resp.Secret.MaxTTL <= 0 || resp.Secret.MaxTTL > limit {
				resp.Secret.MaxTTL = limit
			}
		}
		if resp.Secret.TTL <= 0 || resp.Secret.TTL > remaining {
			resp.Secret.TTL = remaining
		}
	}

	return resp, nil
}
