// SPDX-License-Identifier: BSD-3-Clause

package backblaze

import (
	"context"
	"errors"

	b2client "github.com/Backblaze/blazer/b2"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// Call this to set a new b2client in the backend. The caller holds b.lock.
func (b *backblazeB2Backend) newB2Client(ctx context.Context, applicationKeyID string, applicationKey string) error {

	b.Logger().Debug("newB2Client", "applicationKeyID", applicationKeyID)

	client, err := b2client.NewClient(ctx, applicationKeyID, applicationKey)

	if err != nil {
		b.Logger().Error("Error getting new b2 client", "error", err)
		return err
	}

	b.client = client
	return nil
}

// Convenience function to get the b2client
func (b *backblazeB2Backend) getB2Client(ctx context.Context, s logical.Storage) (*b2client.Client, error) {
	b.lock.Lock()
	defer b.lock.Unlock()
	return b.getB2ClientLocked(ctx, s)
}

// getB2ClientLocked is getB2Client for a caller that holds b.lock.
func (b *backblazeB2Backend) getB2ClientLocked(ctx context.Context, s logical.Storage) (*b2client.Client, error) {
	if b.client != nil {
		return b.client, nil
	}

	// We don't have a current client, look up the id and key
	// from the current configuration and create a new client

	b.Logger().Info("Getting new b2 client, fetching config")
	c, err := b.getConfig(ctx, s)
	if err != nil {
		b.Logger().Error("Error fetching configuration to make new b2client", "error", err)
		return nil, err
	}

	if c == nil {
		return nil, errors.New("backend is not configured: write config first")
	}

	if c.ApplicationKeyId == "" {
		b.Logger().Error("KeyID not set when trying to create new client")
		return nil, err
	}

	if c.ApplicationKey == "" {
		b.Logger().Error("Key not set when trying to create new client")
		return nil, err
	}

	if err := b.newB2Client(ctx, c.ApplicationKeyId, c.ApplicationKey); err != nil {
		return nil, err
	}

	return b.client, nil
}
