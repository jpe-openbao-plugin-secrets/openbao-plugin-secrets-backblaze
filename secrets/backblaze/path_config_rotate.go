// SPDX-License-Identifier: BSD-3-Clause

package backblaze

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"uuid"

	b2client "github.com/Backblaze/blazer/b2"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// Define the rotate path
func (b *backblazeB2Backend) pathConfigRotate() *framework.Path {
	return &framework.Path{
		Pattern:         "config/rotate-root",
		HelpSynopsis:    "Rotate the Backblaze B2 application key.",
		HelpDescription: "Replace the configured Backblaze B2 application key with a verified successor and delete the old key. An open deletion is finished before another key is created. It needs an account-wide key with listKeys, writeKeys, and deleteKeys capabilities, and returns no fields.",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: "backblaze",
			OperationSuffix: "root-key",
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.pathConfigRotateRootUpdate,
				Summary:  "Rotate the configured Backblaze B2 application key.",
				DisplayAttrs: &framework.DisplayAttributes{
					OperationVerb: "rotate",
				},
				Responses: map[int][]framework.Response{
					http.StatusNoContent: {{Description: "The configured key was replaced."}},
				},
				// Only the active node can store what the provider hands out.
				ForwardPerformanceStandby:   true,
				ForwardPerformanceSecondary: true,
			},
		},
	}
}

// Rotate the key
func (b *backblazeB2Backend) pathConfigRotateRootUpdate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if resp := refuseUnknownFields(req, d); resp != nil {
		return resp, nil
	}

	b.lock.Lock()
	defer b.lock.Unlock()

	// Get the current b.client before we blow it away
	client, err := b.getB2ClientLocked(ctx, req.Storage)
	if err != nil {
		return nil, err
	}

	// Fetch configuration
	c, err := b.getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if c.PendingApplicationKeyID != "" {
		pendingID := c.PendingApplicationKeyID
		if err := deleteB2ApplicationKey(ctx, client, pendingID); err != nil {
			return nil, fmt.Errorf("failed to finish deletion of previous key %s: %w", pendingID, err)
		}
		c.PendingApplicationKeyID = ""
		entry, err := logical.StorageEntryJSON(configStoragePath, c)
		if err != nil {
			return nil, fmt.Errorf("failed to generate JSON configuration: %w", err)
		}
		if err := req.Storage.Put(ctx, entry); err != nil {
			return nil, fmt.Errorf("previous key %s was deleted but its pending id could not be cleared: %w", pendingID, err)
		}
	}

	// Save the old ApplicationKeyId so we can destroy it
	oldApplicationKeyId := c.ApplicationKeyId

	// Check the key before copying its capabilities.
	oldKeys, _, err := client.ListKeys(ctx, 1, oldApplicationKeyId)
	if err != nil && !errors.Is(err, io.EOF) { // io.EOF comes along with the last key
		b.Logger().Error("Error looking up previous application key", "error", err)
		return nil, fmt.Errorf("failed to look up previous application key: %w", err)
	}

	// The list never holds the master key of the account and starts at the next key instead
	if len(oldKeys) != 1 || oldKeys[0].ID() != oldApplicationKeyId {
		return nil, errors.New("the configured key is not in the list of application keys: config needs an application key, not the master key")
	}

	if len(oldKeys[0].BucketIDs()) > 0 || oldKeys[0].Prefix() != "" {
		return nil, errors.New("the configured key is limited to a bucket or a prefix: make its successor by hand and write it to config")
	}

	newName := "rotate-" + uuid.New().String()
	walID, err := framework.PutWAL(ctx, req.Storage, "rotate-root", map[string]string{"account": b.accountID, "name": newName})
	if err != nil {
		return nil, err
	}

	// Set new key options
	var opts []b2client.KeyOption
	opts = append(opts, b2client.Capabilities(oldKeys[0].Capabilities()...))
	if end := oldKeys[0].Expires(); !end.IsZero() {
		opts = append(opts, b2client.Deadline(end))
	}

	// Create new key
	newKey, err := client.CreateKey(ctx, newName, opts...)
	if err != nil {
		return nil, fmt.Errorf("create replacement key: %w", err)
	}

	// Prove the new key before it replaces the old one
	if _, _, err := newB2APIClient(ctx, newKey.ID(), newKey.Secret(), c.Address, c.CACert); err != nil {
		return nil, errors.Join(fmt.Errorf("new application key does not work, the old one stays: %w", err), newKey.Delete(ctx))
	}

	c.ApplicationKeyId = newKey.ID()
	c.ApplicationKey = newKey.Secret()
	c.PendingApplicationKeyID = oldApplicationKeyId

	// Make a new storage entry
	entry, err := logical.StorageEntryJSON(configStoragePath, c)
	if err != nil {
		return nil, fmt.Errorf("failed to generate JSON configuration: %w", err)
	}

	b.client = nil
	b.accountID = ""

	// And store it
	if err := req.Storage.Put(ctx, entry); err != nil {
		err = fmt.Errorf("failed to persist configuration: %w", err)
		// The write can arrive in spite of an error: delete the new key only when the old one is still stored
		if stored, readErr := b.getConfig(ctx, req.Storage); readErr == nil && stored != nil && stored.ApplicationKeyId == oldApplicationKeyId {
			err = errors.Join(err, newKey.Delete(ctx))
		}
		return nil, err
	}

	if err := framework.DeleteWAL(ctx, req.Storage, walID); err != nil {
		return nil, err
	}

	// Replace client
	if _, err = b.getB2ClientLocked(ctx, req.Storage); err != nil {
		return nil, fmt.Errorf("the new key is stored, but its login failed and the old key %s is not deleted: %w", oldApplicationKeyId, err)
	}

	// Destroy old key, then clear the write-ahead id.
	b.Logger().Info("Deleting previous key", "id", oldApplicationKeyId)
	if err = oldKeys[0].Delete(ctx); err != nil {
		b.Logger().Error("Error deleting old key", "error", err)
		return nil, fmt.Errorf("the new key is in use, but the old key %s is not deleted: %w", oldApplicationKeyId, err)
	}

	c.PendingApplicationKeyID = ""
	entry, err = logical.StorageEntryJSON(configStoragePath, c)
	if err != nil {
		return nil, fmt.Errorf("failed to generate JSON configuration: %w", err)
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, fmt.Errorf("old key %s was deleted but its pending id could not be cleared: %w", oldApplicationKeyId, err)
	}

	return nil, nil
}

func (b *backblazeB2Backend) rollbackRotation(ctx context.Context, req *logical.Request, kind string, data any) error {
	record, ok := data.(map[string]any)
	name, _ := record["name"].(string)
	if kind != "rotate-root" || !ok || name == "" {
		return errors.New("invalid rotation record")
	}
	b.lock.Lock()
	defer b.lock.Unlock()

	c, err := b.getConfig(ctx, req.Storage)
	if err != nil {
		return err
	}
	if c == nil {
		return errors.New("rotation recovery needs configuration")
	}
	client, err := b.getB2ClientLocked(ctx, req.Storage)
	if err != nil {
		return err
	}
	if record["account"] != b.accountID {
		return errors.New("restore the issuing account for rotation recovery")
	}
	cursor := ""
	for {
		keys, next, err := client.ListKeys(ctx, 100, cursor)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		for _, key := range keys {
			if key.Name() == name && key.ID() != c.ApplicationKeyId && key.ID() != c.PendingApplicationKeyID {
				if err := key.Delete(ctx); err != nil {
					return err
				}
			}
		}
		if next == "" {
			return nil
		}
		cursor = next
	}
}

func deleteB2ApplicationKey(ctx context.Context, client *b2client.Client, id string) error {
	keys, _, err := client.ListKeys(ctx, 1, id)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	for _, key := range keys {
		if key.ID() == id {
			return key.Delete(ctx)
		}
	}
	return nil
}
