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

package gitlab_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/sigstore/cosign/v4/cmd/cosign/cli/generate"
	"github.com/sigstore/cosign/v4/pkg/cosign"
)

// passphrase is an obvious placeholder, not a credential. It meets GitLab's
// masked-variable character rules so a protected, masked password is accepted.
const passphrase = "placeholder-password"

// GitLab rejects a masked value that is not a single token of at least 8
// characters. A raw variable (the API default) uses the looser pattern; an
// expanded variable uses the Base64-plus pattern. See Ci::Maskable::REGEX and
// Ci::Maskable::MASK_AND_RAW_REGEX.
var (
	maskExpandedPattern = regexp.MustCompile(`\A[a-zA-Z0-9_+=/@:.~-]{8,}\z`)
	maskRawPattern      = regexp.MustCompile(`\A\S{8,}\z`)
)

// ciVariable is a project or group CI/CD variable as stored from the create
// request cosign's GitLab client actually sends.
type ciVariable struct {
	Scope            string
	Key              string
	Value            string
	VariableType     string
	Protected        bool
	Masked           bool
	Raw              bool
	EnvironmentScope string
}

// gitlabVariables is a stand-in for the GitLab create-variable API and for the
// CI variable builder that decides which stored variables a job receives.
//
// The filter is the one in GitLab's own source, not a guessed policy:
//
//   - omitted fields take the create-variable API defaults (protected false,
//     masked false, variable_type env_var, environment_scope "*", raw true)
//   - masked values must match Ci::Maskable
//   - HasEnvironmentScope.for_environment keeps scope "*" when the job has no
//     environment, and keeps "*" plus a matching scope when it has one
//   - Ci::Variable and Ci::GroupVariable scope unprotected is
//     where(protected: false), and Builder::Project / Builder::Group apply it
//     unless the pipeline ref is protected
//   - an env_var variable's value is the job environment value
//     (Ci::HasVariable#to_hash_variable); a file variable's value is still
//     written onto the job
type gitlabVariables struct {
	mu         sync.Mutex
	projectRef string
	groupRef   string
	vars       []ciVariable
}

func (g *gitlabVariables) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/api/v4/")
		switch r.Method {
		case http.MethodGet:
			g.get(w, r, path)
		case http.MethodPost:
			g.create(w, r, path)
		default:
			http.NotFound(w, r)
		}
	})
}

func (g *gitlabVariables) get(w http.ResponseWriter, r *http.Request, path string) {
	if rest, ok := strings.CutPrefix(path, "projects/"); ok {
		if g.projectRef != "" && rest == g.projectRef {
			writeJSON(w, http.StatusOK, map[string]int{"id": 1})
			return
		}
		http.NotFound(w, r)
		return
	}
	if rest, ok := strings.CutPrefix(path, "groups/"); ok {
		if g.groupRef != "" && rest == g.groupRef {
			writeJSON(w, http.StatusOK, map[string]int{"id": 2})
			return
		}
		http.NotFound(w, r)
		return
	}
	http.NotFound(w, r)
}

func (g *gitlabVariables) create(w http.ResponseWriter, r *http.Request, path string) {
	scope, ref, ok := variableCreateTarget(path)
	if !ok || (scope == "project" && ref != g.projectRef) || (scope == "group" && ref != g.groupRef) {
		http.NotFound(w, r)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	var req struct {
		Key              *string `json:"key"`
		Value            *string `json:"value"`
		VariableType     *string `json:"variable_type"`
		Protected        *bool   `json:"protected"`
		Masked           *bool   `json:"masked"`
		Raw              *bool   `json:"raw"`
		EnvironmentScope *string `json:"environment_scope"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Key == nil || req.Value == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"message": "key and value are required"})
		return
	}

	variable := ciVariable{
		Scope:            scope,
		Key:              *req.Key,
		Value:            *req.Value,
		VariableType:     "env_var",
		Protected:        false,
		Masked:           false,
		Raw:              true,
		EnvironmentScope: "*",
	}
	if req.VariableType != nil {
		variable.VariableType = *req.VariableType
	}
	if req.Protected != nil {
		variable.Protected = *req.Protected
	}
	if req.Masked != nil {
		variable.Masked = *req.Masked
	}
	if req.Raw != nil {
		variable.Raw = *req.Raw
	}
	if req.EnvironmentScope != nil {
		variable.EnvironmentScope = *req.EnvironmentScope
	}

	if variable.Masked && !maskPattern(variable.Raw).MatchString(variable.Value) {
		// GitLab's validation error names the field, not the value.
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"message": map[string][]string{"value": {"is invalid"}},
		})
		return
	}

	g.mu.Lock()
	g.vars = append(g.vars, variable)
	g.mu.Unlock()

	writeJSON(w, http.StatusCreated, map[string]any{
		"key":               variable.Key,
		"variable_type":     variable.VariableType,
		"protected":         variable.Protected,
		"masked":            variable.Masked,
		"raw":               variable.Raw,
		"environment_scope": variable.EnvironmentScope,
		"value":             variable.Value,
	})
}

func variableCreateTarget(path string) (scope, ref string, ok bool) {
	if rest, found := strings.CutPrefix(path, "projects/"); found && strings.HasSuffix(rest, "/variables") {
		return "project", strings.TrimSuffix(rest, "/variables"), true
	}
	if rest, found := strings.CutPrefix(path, "groups/"); found && strings.HasSuffix(rest, "/variables") {
		return "group", strings.TrimSuffix(rest, "/variables"), true
	}
	return "", "", false
}

func maskPattern(raw bool) *regexp.Regexp {
	if raw {
		return maskRawPattern
	}
	return maskExpandedPattern
}

// jobSecrets are the CI variables a pipeline job receives.
//
// protectedRef is pipeline.protected_ref? combined with the job's protected
// flag (Builder#protected_ref_for_job?). environment is the job environment
// name; an empty name is the nil environment passed for a job that declares none.
func (g *gitlabVariables) jobSecrets(protectedRef bool, environment string) []ciVariable {
	g.mu.Lock()
	defer g.mu.Unlock()

	var out []ciVariable
	for _, variable := range g.vars {
		if !scopeMatches(variable.EnvironmentScope, environment) {
			continue
		}
		// variables = variables.unprotected unless protected_ref
		if !protectedRef && variable.Protected {
			continue
		}
		out = append(out, variable)
	}
	return out
}

// scopeMatches implements HasEnvironmentScope.for_environment for the scopes
// this command writes. A nil environment keeps only "*". A named environment
// keeps "*", an exact scope, and a trailing-wildcard scope.
func scopeMatches(scope, environment string) bool {
	if environment == "" {
		return scope == "*"
	}
	if scope == "*" || scope == environment {
		return true
	}
	if strings.HasSuffix(scope, "*") && strings.HasPrefix(environment, strings.TrimSuffix(scope, "*")) {
		return true
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func TestGenerateKeyPairGitLabSecretsStayOffUnprotectedPipelines(t *testing.T) {
	// Documented gitlab:// targets. Project and group (including a subgroup
	// path) are separate create-variable calls.
	tests := []struct {
		name       string
		ref        string
		projectRef string
		groupRef   string
	}{
		{name: "project path", ref: "group/project", projectRef: "group/project"},
		{name: "project id", ref: "12345", projectRef: "12345"},
		{name: "group", ref: "mygroup", groupRef: "mygroup"},
		{name: "subgroup", ref: "parent/child", groupRef: "parent/child"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &gitlabVariables{projectRef: tt.projectRef, groupRef: tt.groupRef}
			server := httptest.NewServer(store.handler())
			t.Cleanup(server.Close)

			t.Chdir(t.TempDir())
			t.Setenv("GITLAB_HOST", server.URL)
			t.Setenv("GITLAB_TOKEN", "placeholder-token")
			t.Setenv("COSIGN_PASSWORD", passphrase)

			err := generate.GenerateKeyPairCmd(context.Background(), "", "cosign", []string{"gitlab://" + tt.ref})
			if err != nil {
				t.Fatalf("generate-key-pair gitlab://%s: %v", tt.ref, err)
			}

			assertSecretAvailableOnlyOnProtectedRefs(t, store, "COSIGN_PRIVATE_KEY", true)
			assertSecretAvailableOnlyOnProtectedRefs(t, store, "COSIGN_PASSWORD", false)
		})
	}
}

// assertSecretAvailableOnlyOnProtectedRefs checks the security property of one
// stored variable. secretPEM is true for the private key, which is a
// multi-line PEM and therefore cannot be masked.
func assertSecretAvailableOnlyOnProtectedRefs(t *testing.T, store *gitlabVariables, key string, secretPEM bool) {
	t.Helper()

	stored := findVariable(t, store, key)
	if !stored.Protected {
		t.Errorf("%s was created with protected disabled, so pipelines on unprotected branches receive it", key)
	}
	if secretPEM {
		if stored.Masked {
			t.Errorf("%s was created masked; GitLab rejects a masked value that contains newlines", key)
		}
		if !strings.Contains(stored.Value, "PRIVATE KEY") || !strings.Contains(stored.Value, "\n") {
			t.Errorf("%s stored for protected pipelines is not a multi-line PEM private key", key)
		}
	} else if !stored.Masked {
		t.Errorf("%s was created unmasked", key)
	}

	// Jobs a developer can run: a branch that is not protected, with and
	// without an environment. Scope "*" is available to both.
	for _, environment := range []string{"", "production"} {
		for _, got := range store.jobSecrets(false, environment) {
			if got.Key == key {
				t.Errorf("%s was injected into a job on an unprotected ref (environment %q)", key, environment)
			}
		}
	}

	protectedJob := store.jobSecrets(true, "")
	var onProtected *ciVariable
	for i := range protectedJob {
		if protectedJob[i].Key == key {
			onProtected = &protectedJob[i]
			break
		}
	}
	if onProtected == nil {
		t.Fatalf("%s was not available to a job on a protected ref", key)
	}

	if secretPEM {
		signer, err := cosign.LoadPrivateKey([]byte(onProtected.Value), []byte(passphrase), nil)
		if err != nil {
			t.Fatalf("%s on a protected ref is not a usable encrypted private key: %v", key, err)
		}
		if signer == nil {
			t.Fatalf("%s on a protected ref did not load", key)
		}
		return
	}
	if onProtected.Value != passphrase {
		t.Errorf("%s on a protected ref was not the passphrase supplied to generate-key-pair", key)
	}
}

func findVariable(t *testing.T, store *gitlabVariables, key string) ciVariable {
	t.Helper()
	store.mu.Lock()
	defer store.mu.Unlock()
	for _, variable := range store.vars {
		if variable.Key == key {
			return variable
		}
	}
	t.Fatalf("%s was not created", key)
	return ciVariable{}
}
