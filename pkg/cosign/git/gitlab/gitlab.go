//
// Copyright 2021 The Sigstore Authors.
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

package gitlab

import (
	"context"
	"fmt"
	"io"
	"os"
	"regexp"

	"github.com/sigstore/cosign/v4/internal/ui"
	"github.com/sigstore/cosign/v4/pkg/cosign"
	"github.com/sigstore/cosign/v4/pkg/cosign/env"
	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
)

const (
	ReferenceScheme = "gitlab"
)

type Gl struct{}

func New() *Gl {
	return &Gl{}
}

// isGroup checks if the given reference is a GitLab group by attempting to retrieve it.
// It returns true if the reference is a group, false if it's a project, and an error if neither.
func isGroup(client *gitlab.Client, ref string) (bool, error) {
	// Try to get as a project first (most common case)
	_, resp, err := client.Projects.GetProject(ref, nil)
	if err == nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return false, nil
	}

	// If project lookup failed, try as a group
	_, resp, err = client.Groups.GetGroup(ref, nil)
	if err == nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return true, nil
	}

	// Neither project nor group found
	return false, fmt.Errorf("reference %q is neither a valid project nor group", ref)
}

// maskableValue matches values GitLab accepts for masked variables on every
// supported version: at least 8 characters from the Base64 alphabet plus @:.~-.
var maskableValue = regexp.MustCompile(`\A[a-zA-Z0-9_+=/@:.~-]{8,}\z`)

type variable struct {
	key              string
	value            string
	protected        bool
	masked           bool
	environmentScope string
}

func createVariable(client *gitlab.Client, isGrp bool, ref string, v variable) error {
	var envScope *string
	if v.environmentScope != "" {
		envScope = new(v.environmentScope)
	}

	var resp *gitlab.Response
	var err error
	if isGrp {
		_, resp, err = client.GroupVariables.CreateVariable(ref, &gitlab.CreateGroupVariableOptions{
			Key:              new(v.key),
			Value:            new(v.value),
			VariableType:     new(gitlab.EnvVariableType),
			Protected:        new(v.protected),
			Masked:           new(v.masked),
			EnvironmentScope: envScope,
		})
	} else {
		_, resp, err = client.ProjectVariables.CreateVariable(ref, &gitlab.CreateProjectVariableOptions{
			Key:              new(v.key),
			Value:            new(v.value),
			VariableType:     new(gitlab.EnvVariableType),
			Protected:        new(v.protected),
			Masked:           new(v.masked),
			EnvironmentScope: envScope,
		})
	}
	if err != nil {
		return fmt.Errorf("could not create %q variable: %w", v.key, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("%s", bodyBytes)
	}
	return nil
}

func (g *Gl) PutSecret(ctx context.Context, ref string, pf cosign.PassFunc) error {
	keys, err := cosign.GenerateKeyPair(pf)
	if err != nil {
		return fmt.Errorf("generating key pair: %w", err)
	}

	token, tokenExists := env.LookupEnv(env.VariableGitLabToken)

	if !tokenExists {
		return fmt.Errorf("could not find %q", env.VariableGitLabToken.String())
	}

	var client *gitlab.Client
	if url, baseURLExists := env.LookupEnv(env.VariableGitLabHost); baseURLExists {
		client, err = gitlab.NewClient(token, gitlab.WithBaseURL(url))
		if err != nil {
			return fmt.Errorf("could not create GitLab client: %w", err)
		}
	} else {
		client, err = gitlab.NewClient(token)
		if err != nil {
			return fmt.Errorf("could not create GitLab client: %w", err)
		}
	}

	// Determine if ref is a group or project
	isGrp, err := isGroup(client, ref)
	if err != nil {
		ui.Warnf(ctx, "If you are using a self-hosted gitlab please set the \"GITLAB_HOST\" your server name.")
		return fmt.Errorf("could not determine if reference is a group or project: %w", err)
	}

	var refType string
	if isGrp {
		refType = "group"
	} else {
		refType = "project"
	}

	password := string(keys.Password())
	maskPassword := maskableValue.MatchString(password)
	if !maskPassword {
		ui.Warnf(ctx, "The password does not meet GitLab's requirements for masked variables, so \"COSIGN_PASSWORD\" will not be masked in job logs.")
	}

	if err := createVariable(client, isGrp, ref, variable{
		key:              "COSIGN_PASSWORD",
		value:            password,
		protected:        true,
		masked:           maskPassword,
		environmentScope: "*",
	}); err != nil {
		return err
	}

	ui.Infof(ctx, "Password written to \"COSIGN_PASSWORD\" %s variable", refType)

	// GitLab rejects masked values that contain newlines, so the PEM private
	// key relies on protection alone.
	if err := createVariable(client, isGrp, ref, variable{
		key:       "COSIGN_PRIVATE_KEY",
		value:     string(keys.PrivateBytes),
		protected: true,
	}); err != nil {
		return err
	}

	ui.Infof(ctx, "Private key written to \"COSIGN_PRIVATE_KEY\" %s variable", refType)
	ui.Infof(ctx, "\"COSIGN_PASSWORD\" and \"COSIGN_PRIVATE_KEY\" are protected variables: only pipelines on protected branches and tags receive them")

	if err := createVariable(client, isGrp, ref, variable{
		key:   "COSIGN_PUBLIC_KEY",
		value: string(keys.PublicBytes),
	}); err != nil {
		return err
	}

	ui.Infof(ctx, "Public key written to \"COSIGN_PUBLIC_KEY\" %s variable", refType)

	if err := os.WriteFile("cosign.pub", keys.PublicBytes, 0o600); err != nil {
		return err
	}
	ui.Infof(ctx, "Public key also written to cosign.pub")

	return nil
}

func (g *Gl) GetSecret(_ context.Context, ref string, key string) (string, error) {
	token, tokenExists := env.LookupEnv(env.VariableGitLabToken)
	var varValue string
	if !tokenExists {
		return varValue, fmt.Errorf("could not find %q", env.VariableGitLabToken.String())
	}

	var client *gitlab.Client
	var err error
	if url, baseURLExists := env.LookupEnv(env.VariableGitLabHost); baseURLExists {
		client, err = gitlab.NewClient(token, gitlab.WithBaseURL(url))
		if err != nil {
			return varValue, fmt.Errorf("could not create GitLab client): %w", err)
		}
	} else {
		client, err = gitlab.NewClient(token)
		if err != nil {
			return varValue, fmt.Errorf("could not create GitLab client: %w", err)
		}
	}

	// Determine if ref is a group or project
	isGrp, err := isGroup(client, ref)
	if err != nil {
		return varValue, fmt.Errorf("could not determine if reference is a group or project: %w", err)
	}

	// Get variable based on reference type
	if isGrp {
		groupVar, resp, err := client.GroupVariables.GetVariable(ref, key, nil)
		if err != nil {
			return varValue, fmt.Errorf("could not retrieve %q group variable: %w", key, err)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			bodyBytes, _ := io.ReadAll(resp.Body)
			return varValue, fmt.Errorf("%s", bodyBytes)
		}
		varValue = groupVar.Value
	} else {
		projectVar, resp, err := client.ProjectVariables.GetVariable(ref, key, nil)
		if err != nil {
			return varValue, fmt.Errorf("could not retrieve %q project variable: %w", key, err)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			bodyBytes, _ := io.ReadAll(resp.Body)
			return varValue, fmt.Errorf("%s", bodyBytes)
		}
		varValue = projectVar.Value
	}

	return varValue, nil
}
