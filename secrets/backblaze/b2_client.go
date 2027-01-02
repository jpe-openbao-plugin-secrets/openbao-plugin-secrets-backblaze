// SPDX-License-Identifier: BSD-3-Clause

package backblaze

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	b2client "github.com/Backblaze/blazer/b2"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	maxB2ResponseBytes = 1 << 20
	b2HTTPTimeout      = 30 * time.Second
)

type boundedResponseTransport struct {
	base http.RoundTripper
}

func (t boundedResponseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, errors.New("B2 requires HTTPS")
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.Body == nil {
		return resp, nil
	}

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxB2ResponseBytes+1))
	closeErr := resp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("failed to read B2 response: %w", readErr)
	}
	if len(body) > maxB2ResponseBytes {
		return nil, errors.New("B2 response exceeds 1 MiB")
	}
	if closeErr != nil {
		return nil, fmt.Errorf("failed to close B2 response: %w", closeErr)
	}

	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

type b2HTTPClientTransport struct {
	client *http.Client
}

func (t b2HTTPClientTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.client.Do(req)
}

var errCACert = errors.New("ca_cert has to hold PEM certificates and nothing else")

// certPool returns the certificates of caCert, or nil, which stands for the system's, when it is empty.
// A config read returns ca_cert: anything but a certificate, such as a private key pasted along, is refused.
func certPool(caCert string) (*x509.CertPool, error) {
	if caCert == "" {
		return nil, nil
	}
	pool, found := x509.NewCertPool(), false
	for rest := []byte(caCert); len(bytes.TrimSpace(rest)) > 0; found = true {
		// Decode skips what stands before a block.
		if !bytes.HasPrefix(bytes.TrimSpace(rest), []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errCACert
		}
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil || block.Type != "CERTIFICATE" {
			return nil, errCACert
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errCACert
		}
		pool.AddCert(certificate)
	}
	if !found {
		return nil, errCACert
	}
	return pool, nil
}

// newB2APIClient logs in at Backblaze, or at address when it is set. caCert replaces the system's certificates when it is set.
func newB2APIClient(ctx context.Context, applicationKeyID, applicationKey, address, caCert string) (*b2client.Client, string, error) {
	pool, err := certPool(caCert)
	if err != nil {
		return nil, "", err
	}
	baseTransport := http.DefaultTransport
	if transport, ok := baseTransport.(*http.Transport); ok {
		transport = transport.Clone()
		transport.TLSClientConfig = &tls.Config{RootCAs: pool}
		baseTransport = transport
	}

	httpClient := &http.Client{
		Transport:     boundedResponseTransport{base: baseTransport},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       b2HTTPTimeout,
	}

	// Blazer accepts a transport rather than an HTTP client, so adapt the bounded client here.
	accountInfo := new(b2client.InMemoryAccountInfo)
	opts := []b2client.ClientOption{b2client.Transport(b2HTTPClientTransport{client: httpClient}), b2client.WithAccountInfo(accountInfo)}
	if address != "" {
		opts = append(opts, b2client.APIBase(address))
	}
	client, err := b2client.NewClient(ctx, applicationKeyID, applicationKey, opts...)
	if err != nil {
		return nil, "", err
	}
	auth, ok := accountInfo.AuthData()
	if !ok || auth.AccountID == "" {
		return nil, "", errors.New("B2 authorization response is missing the account id")
	}
	return client, auth.AccountID, nil
}

// Call this to set a new b2client in the backend. The caller holds b.lock.
func (b *backblazeB2Backend) newB2Client(ctx context.Context, c *backblazeB2Config) error {
	client, accountID, err := newB2APIClient(ctx, c.ApplicationKeyId, c.ApplicationKey, c.Address, c.CACert)

	if err != nil {
		b.Logger().Error("Error getting new b2 client", "error", err)
		return err
	}

	b.client = client
	b.accountID = accountID
	return nil
}

// Convenience function to get the b2client
func (b *backblazeB2Backend) getB2Client(ctx context.Context, s logical.Storage) (*b2client.Client, error) {
	b.lock.Lock()
	defer b.lock.Unlock()
	return b.getB2ClientLocked(ctx, s)
}

func (b *backblazeB2Backend) getB2ClientAndAccountID(ctx context.Context, s logical.Storage) (*b2client.Client, string, error) {
	b.lock.Lock()
	defer b.lock.Unlock()
	client, err := b.getB2ClientLocked(ctx, s)
	return client, b.accountID, err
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

	if err := b.newB2Client(ctx, c); err != nil {
		return nil, err
	}

	return b.client, nil
}
