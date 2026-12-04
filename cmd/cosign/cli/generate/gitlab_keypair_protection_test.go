//
// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package generate

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/sigstore/cosign/v4/pkg/cosign"
	"github.com/sigstore/cosign/v4/pkg/cosign/env"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

// placeholderPassword is an obvious stand-in. Tests compare it to the
// variable payload and never print either value.
const placeholderPassword = "placeholder"

// gitlabVariable is the JSON body the pinned GitLab client posts to
// CreateVariable. Absent booleans are not the same as true: the API
// defaults protected and masked to false.
type gitlabVariable struct {
	Key          string `json:"key"`
	Value        string `json:"value"`
	Protected    *bool  `json:"protected"`
	Masked       *bool  `json:"masked"`
	VariableType string `json:"variable_type"`
}

// TestGitLabGenerateKeyPairProtectsSigningSecrets runs generate-key-pair
// against the GitLab project and group variable APIs. The signing password
// and private key must be stored so a pipeline on an unprotected ref does
// not receive them, and the password must be masked. The posted private key
// must be the key that matches the published public key.
func TestGitLabGenerateKeyPairProtectsSigningSecrets(t *testing.T) {
	tests := []struct {
		name        string
		ref         string
		projectCode int
		groupCode   int
	}{
		{
			name:        "project variables",
			ref:         "group/project",
			projectCode: http.StatusOK,
			groupCode:   http.StatusNotFound,
		},
		{
			name:        "group variables",
			ref:         "mygroup",
			projectCode: http.StatusNotFound,
			groupCode:   http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				mu    sync.Mutex
				posts []gitlabVariable
			)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/variables"):
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Errorf("reading variable request: %v", err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					var posted gitlabVariable
					if err := json.Unmarshal(body, &posted); err != nil {
						t.Errorf("decoding variable request: %v", err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					mu.Lock()
					posts = append(posts, posted)
					mu.Unlock()
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{"key":"stored","value":"stored"}`))
				case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/projects/"):
					writeLookup(w, tt.projectCode)
				case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/groups/"):
					writeLookup(w, tt.groupCode)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(server.Close)

			t.Setenv(env.VariableGitLabToken.String(), "placeholder-token")
			t.Setenv(env.VariableGitLabHost.String(), server.URL)
			t.Setenv(env.VariablePassword.String(), placeholderPassword)

			dir := t.TempDir()
			t.Chdir(dir)

			err := GenerateKeyPairCmd(context.Background(), "", "cosign", []string{"gitlab://" + tt.ref})
			if err != nil {
				t.Fatalf("generate-key-pair gitlab://%s: %v", tt.ref, err)
			}

			published, err := os.ReadFile("cosign.pub")
			if err != nil {
				t.Fatalf("reading published public key: %v", err)
			}

			byKey := map[string]gitlabVariable{}
			for _, posted := range posts {
				byKey[posted.Key] = posted
			}

			password, ok := byKey["COSIGN_PASSWORD"]
			if !ok {
				t.Fatal("COSIGN_PASSWORD was not created")
			}
			privateKey, ok := byKey["COSIGN_PRIVATE_KEY"]
			if !ok {
				t.Fatal("COSIGN_PRIVATE_KEY was not created")
			}

			if password.Value != placeholderPassword {
				t.Error("COSIGN_PASSWORD value is not the password supplied to generate-key-pair")
			}
			if !boolTrue(password.Protected) {
				t.Error("COSIGN_PASSWORD protected is not true")
			}
			if !boolTrue(password.Masked) {
				t.Error("COSIGN_PASSWORD masked is not true")
			}

			if !boolTrue(privateKey.Protected) {
				t.Error("COSIGN_PRIVATE_KEY protected is not true")
			}
			assertPrivateKeyMatchesPublished(t, privateKey.Value, published)
		})
	}
}

func writeLookup(w http.ResponseWriter, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if code >= 200 && code < 300 {
		_, _ = w.Write([]byte(`{"id":1,"name":"ref"}`))
	}
}

func boolTrue(v *bool) bool {
	return v != nil && *v
}

func assertPrivateKeyMatchesPublished(t *testing.T, pemText string, published []byte) {
	t.Helper()
	signer, err := cosign.LoadPrivateKey([]byte(pemText), []byte(placeholderPassword), nil)
	if err != nil {
		t.Error("COSIGN_PRIVATE_KEY is not the encrypted signing key for the supplied password")
		return
	}
	pub, err := signer.PublicKey()
	if err != nil {
		t.Errorf("reading public key from stored private key: %v", err)
		return
	}
	got, err := cryptoutils.MarshalPublicKeyToPEM(pub)
	if err != nil {
		t.Errorf("encoding public key from stored private key: %v", err)
		return
	}
	if !bytes.Equal(got, published) {
		t.Error("COSIGN_PRIVATE_KEY does not match the published cosign.pub")
	}
}
