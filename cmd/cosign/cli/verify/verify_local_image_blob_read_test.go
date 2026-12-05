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

package verify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
	payloadsize "github.com/sigstore/cosign/v4/internal/pkg/cosign/payload/size"
	"github.com/sigstore/cosign/v4/pkg/cosign/env"
)

// cosign verify --local-image and cosign verify-attestation --local-image both
// load every blob in the layout. A layer that is larger than
// COSIGN_MAX_ATTACHMENT_SIZE must not be read in full.

const cliOversizedBlobBytes = 1 << 20

func TestVerifyCommandLocalImageDoesNotReadOversizedBlob(t *testing.T) {
	dir := localLayoutWithOversizedBlob(t)
	pub := writeTestPublicKey(t)
	cmd := &VerifyCommand{
		KeyRef:     pub,
		LocalImage: true,
		IgnoreTlog: true,
	}
	assertLocalCommandBounded(t, dir, func() error {
		return cmd.Exec(t.Context(), []string{dir})
	})
}

func TestVerifyAttestationCommandLocalImageDoesNotReadOversizedBlob(t *testing.T) {
	dir := localLayoutWithOversizedBlob(t)
	pub := writeTestPublicKey(t)
	cmd := &VerifyAttestationCommand{
		KeyRef:     pub,
		LocalImage: true,
		IgnoreTlog: true,
	}
	assertLocalCommandBounded(t, dir, func() error {
		return cmd.Exec(t.Context(), []string{dir})
	})
}

func assertLocalCommandBounded(t *testing.T, dir string, exec func() error) {
	t.Helper()
	t.Setenv(env.VariableMaxAttachmentSize.String(), "4096")
	if got := payloadsize.MaxSize(); got != 4096 {
		t.Fatalf("COSIGN_MAX_ATTACHMENT_SIZE=4096, MaxSize()=%d", got)
	}

	var err error
	delta := measureCommandBytes(t, func() {
		err = exec()
	})
	if err == nil {
		t.Fatal("expected local verification to fail closed without a valid bundle")
	}
	if !strings.Contains(err.Error(), "no valid bundles") {
		t.Fatalf("Exec returned %v, want the local bundle scan to run", err)
	}
	if delta > uint64(cliOversizedBlobBytes)/2 {
		t.Fatalf("local verification consumed %d bytes with a %d byte blob present; COSIGN_MAX_ATTACHMENT_SIZE is %d", delta, cliOversizedBlobBytes, payloadsize.MaxSize())
	}
}

func localLayoutWithOversizedBlob(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "oci-layout"), []byte("{\"imageLayoutVersion\":\"1.0.0\"}\n"), 0o644); err != nil {
		t.Fatalf("write oci-layout: %v", err)
	}
	targetBody := []byte("{}")
	targetSum := sha256.Sum256(targetBody)
	targetHex := hex.EncodeToString(targetSum[:])
	writeLayoutBlob(t, dir, targetHex, targetBody)

	bundleBody := []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`)
	bundleSum := sha256.Sum256(bundleBody)
	bundleHex := hex.EncodeToString(bundleSum[:])
	writeLayoutBlob(t, dir, bundleHex, bundleBody)

	config := []byte("{}")
	configSum := sha256.Sum256(config)
	manifest := &v1.Manifest{
		SchemaVersion: 2,
		MediaType:     types.OCIManifestSchema1,
		Config: v1.Descriptor{
			MediaType: types.OCIConfigJSON,
			Size:      int64(len(config)),
			Digest:    v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(configSum[:])},
		},
		Layers: []v1.Descriptor{{
			MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
			Size:      int64(len(bundleBody)),
			Digest:    v1.Hash{Algorithm: "sha256", Hex: bundleHex},
		}},
		Subject: &v1.Descriptor{
			MediaType: types.OCIManifestSchema1,
			Digest:    v1.Hash{Algorithm: "sha256", Hex: targetHex},
		},
	}
	rawManifest, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal referrer: %v", err)
	}
	manifestSum := sha256.Sum256(rawManifest)
	writeLayoutBlob(t, dir, hex.EncodeToString(manifestSum[:]), rawManifest)
	writeLayoutBlob(t, dir, strings.Repeat("ab", 32), bytes.Repeat([]byte("A"), cliOversizedBlobBytes))

	index := v1.IndexManifest{
		SchemaVersion: 2,
		MediaType:     types.OCIImageIndex,
		Manifests: []v1.Descriptor{{
			MediaType: types.OCIManifestSchema1,
			Size:      int64(len(targetBody)),
			Digest:    v1.Hash{Algorithm: "sha256", Hex: targetHex},
			Annotations: map[string]string{
				"kind": "dev.cosignproject.cosign/image",
			},
		}},
	}
	rawIndex, err := json.Marshal(index)
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), rawIndex, 0o644); err != nil {
		t.Fatalf("write index.json: %v", err)
	}
	return dir
}

func writeLayoutBlob(t *testing.T, root, name string, body []byte) {
	t.Helper()
	dir := filepath.Join(root, "blobs", "sha256")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir blobs: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
		t.Fatalf("write blob: %v", err)
	}
}

func writeTestPublicKey(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "cosign.pub")
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatalf("write public key: %v", err)
	}
	return path
}

func measureCommandBytes(t *testing.T, fn func()) uint64 {
	t.Helper()
	before := commandObservedBytes(t)
	fn()
	after := commandObservedBytes(t)
	if after < before {
		t.Fatalf("byte counter went backwards: %d to %d", before, after)
	}
	return after - before
}

func commandObservedBytes(t *testing.T) uint64 {
	t.Helper()
	if runtime.GOOS == "linux" {
		data, err := os.ReadFile("/proc/self/io")
		if err != nil {
			t.Fatalf("reading /proc/self/io: %v", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if !strings.HasPrefix(line, "rchar:") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) != 2 {
				t.Fatalf("unexpected rchar line %q", line)
			}
			n, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				t.Fatalf("parsing rchar: %v", err)
			}
			return n
		}
		t.Fatal("rchar not found in /proc/self/io")
	}
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.TotalAlloc
}
