// SPDX-License-Identifier: BSD-3-Clause

package backblaze

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/Backblaze/blazer/base"
	log "github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/helper/logging"
	"github.com/openbao/openbao/sdk/v2/logical"
)

func newCloudAcceptanceTestEnv() (*testCloudEnv, error) {
	ctx := context.Background()

	maxLease, _ := time.ParseDuration("60s")
	defaultLease, _ := time.ParseDuration("30s")
	conf := &logical.BackendConfig{
		System: &logical.StaticSystemView{
			DefaultLeaseTTLVal: defaultLease,
			MaxLeaseTTLVal:     maxLease,
		},
		Logger: logging.NewVaultLogger(log.Debug),
	}
	b, err := Factory("test")(ctx, conf)
	if err != nil {
		return nil, err
	}
	return &testCloudEnv{
		ApplicationKeyID: os.Getenv(envVarBackblazeB2ApplicationKeyID),
		ApplicationKey:   os.Getenv(envVarBackblazeB2ApplicationKey),

		Backend: b,
		Context: ctx,
		Storage: &logical.InmemStorage{},
	}, nil
}

func TestCloudAcceptanceToken(t *testing.T) {
	if !runAcceptanceTests {
		t.SkipNow()
	}

	acceptanceTestEnv, err := newCloudAcceptanceTestEnv()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("add config", acceptanceTestEnv.AddConfig)
	t.Run("add access policy role", acceptanceTestEnv.AddRole)
	t.Run("read access policy cred", acceptanceTestEnv.ReadApplicationKey)
	t.Run("read access policy cred", acceptanceTestEnv.ReadApplicationKey)
	t.Run("verify number of issued tokens", acceptanceTestEnv.VerifyNumberOfIssuedCredentials)
	t.Run("cleanup creds", acceptanceTestEnv.CleanupCreds)
}

func TestCredentialAcceptedThenRevoked(t *testing.T) {
	if !runAcceptanceTests {
		t.SkipNow()
	}
	skipIfMissingEnvVars(t, envVarBackblazeB2ApplicationKeyID, envVarBackblazeB2ApplicationKey)

	b, s := getTestBackend(t)
	if err := testConfigCreate(b, s, map[string]any{
		"application_key_id": os.Getenv(envVarBackblazeB2ApplicationKeyID),
		"application_key":    os.Getenv(envVarBackblazeB2ApplicationKey),
	}); err != nil {
		t.Fatal("could not configure the acceptance backend")
	}

	roleResp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "roles/acceptance",
		Storage:   s,
		Data:      map[string]any{"capabilities": testApplicationKeyCapabilities, "ttl": "10m", "max_ttl": "10m"},
	})
	if err != nil || (roleResp != nil && roleResp.IsError()) {
		t.Fatal("could not create the acceptance role")
	}

	issued, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "creds/acceptance",
		Storage:   s,
	})
	if err != nil || issued == nil || issued.IsError() || issued.Secret == nil {
		t.Fatal("could not issue the acceptance key")
	}
	lease := issued.Secret
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), b2HTTPTimeout)
		defer cancel()
		resp, err := b.HandleRequest(cleanupCtx, &logical.Request{
			Operation: logical.RevokeOperation,
			Path:      "creds/acceptance",
			Secret:    lease,
			Storage:   s,
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Error("could not end the acceptance lease")
		}
	})

	keyID, ok := issued.Data["application_key_id"].(string)
	if !ok || keyID == "" {
		t.Fatal("issued key id was missing")
	}
	key, ok := issued.Data["application_key"].(string)
	if !ok || key == "" {
		t.Fatal("issued key was missing")
	}
	if _, _, err := newB2APIClient(context.Background(), keyID, key, "", ""); err != nil {
		t.Fatal("Backblaze rejected the issued key")
	}

	revokeResp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.RevokeOperation,
		Path:      "creds/acceptance",
		Secret:    lease,
		Storage:   s,
	})
	if err != nil || (revokeResp != nil && revokeResp.IsError()) {
		t.Fatal("could not revoke the acceptance lease")
	}

	deadline := time.Now().Add(60 * time.Second)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			t.Fatal("Backblaze did not refuse the revoked key within 60 seconds")
		}
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		_, _, err := newB2APIClient(ctx, keyID, key, "", "")
		cancel()
		if err != nil {
			status, _ := base.Code(err)
			if status == http.StatusUnauthorized {
				return
			}
		}

		remaining = time.Until(deadline)
		if remaining <= 0 {
			t.Fatal("Backblaze did not refuse the revoked key within 60 seconds")
		}
		delay := min(time.Second, remaining)
		timer := time.NewTimer(delay)
		<-timer.C
	}
}
