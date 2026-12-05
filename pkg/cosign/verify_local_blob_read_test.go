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

package cosign

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
	payloadsize "github.com/sigstore/cosign/v4/internal/pkg/cosign/payload/size"
	"github.com/sigstore/cosign/v4/pkg/cosign/env"
)

// Local verification must apply COSIGN_MAX_ATTACHMENT_SIZE before retaining a
// blob. These tests fail while any blob under blobs/ is loaded whole:
//   - the referrer scan (every file in blobs/sha256)
//   - the target manifest named by index.json (any digest algorithm)
//   - each selected sigstore bundle blob
//
// A stat of the path, or of the directory entry, is not enough. The bytes
// actually read have to stay bounded when the directory entry is a symlink to
// a larger file, and when stat reports a size under the limit (a pipe's size
// is zero) but the read would not stop there.

const oversizedBlobBytes = 1 << 20

func useTestAttachmentLimit(t *testing.T) {
	t.Helper()
	t.Setenv(env.VariableMaxAttachmentSize.String(), "4096")
	if got := payloadsize.MaxSize(); got != 4096 {
		t.Fatalf("COSIGN_MAX_ATTACHMENT_SIZE=4096, MaxSize()=%d", got)
	}
}

// observedBytes is a monotonic count of bytes this process has read.
// On Linux it is rchar, so streaming a blob still counts. Elsewhere it is
// cumulative heap allocation, which is what os.ReadFile does for a regular file.
func observedBytes(t *testing.T) uint64 {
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

func measureBytes(t *testing.T, fn func()) uint64 {
	t.Helper()
	before := observedBytes(t)
	fn()
	after := observedBytes(t)
	if after < before {
		t.Fatalf("byte counter went backwards: %d to %d", before, after)
	}
	return after - before
}

func measureBytesWithin(t *testing.T, limit time.Duration, fn func()) uint64 {
	t.Helper()
	before := observedBytes(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatal("timed out reading the local layout; a bounded read must return without draining the blob")
	}
	after := observedBytes(t)
	if after < before {
		t.Fatalf("byte counter went backwards: %d to %d", before, after)
	}
	return after - before
}

func requireBoundedRead(t *testing.T, blobBytes int, delta uint64) {
	t.Helper()
	// Half of the planted blob is well above the attachment limit and well
	// above the small manifests in the fixture. A full read lands above it.
	// A read capped at the limit, or a skip before reading, stays below it.
	if delta > uint64(blobBytes)/2 {
		t.Fatalf("local verification consumed %d bytes with a %d byte blob present; COSIGN_MAX_ATTACHMENT_SIZE is %d", delta, blobBytes, payloadsize.MaxSize())
	}
}

func digestHex(algo string, body []byte) string {
	switch algo {
	case "sha256":
		sum := sha256.Sum256(body)
		return hex.EncodeToString(sum[:])
	case "sha512":
		sum := sha512.Sum512(body)
		return hex.EncodeToString(sum[:])
	default:
		return ""
	}
}

func writeBlob(t *testing.T, root, algo, name string, body []byte) string {
	t.Helper()
	dir := filepath.Join(root, "blobs", algo)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir blobs: %v", err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatalf("write blob: %v", err)
	}
	return path
}

// newImageLayout writes an OCI layout whose index selects targetBody as the
// cosign image. The blob is stored at its real digest.
func newImageLayout(t *testing.T, algo string, targetBody []byte) (string, v1.Hash) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "oci-layout"), []byte("{\"imageLayoutVersion\":\"1.0.0\"}\n"), 0o644); err != nil {
		t.Fatalf("write oci-layout: %v", err)
	}
	hexSum := digestHex(algo, targetBody)
	if hexSum == "" {
		t.Fatalf("unsupported digest algorithm %s", algo)
	}
	writeBlob(t, dir, algo, hexSum, targetBody)
	target := v1.Hash{Algorithm: algo, Hex: hexSum}
	writeIndex(t, dir, target, int64(len(targetBody)))
	return dir, target
}

// newImageLayoutAt writes an index that names algo:hex without creating that blob.
func newImageLayoutAt(t *testing.T, algo, hexSum string, size int64) (string, v1.Hash) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "oci-layout"), []byte("{\"imageLayoutVersion\":\"1.0.0\"}\n"), 0o644); err != nil {
		t.Fatalf("write oci-layout: %v", err)
	}
	target := v1.Hash{Algorithm: algo, Hex: hexSum}
	writeIndex(t, dir, target, size)
	return dir, target
}

func writeIndex(t *testing.T, dir string, target v1.Hash, size int64) {
	t.Helper()
	index := v1.IndexManifest{
		SchemaVersion: 2,
		MediaType:     types.OCIImageIndex,
		Manifests: []v1.Descriptor{{
			MediaType: types.OCIManifestSchema1,
			Size:      size,
			Digest:    target,
			Annotations: map[string]string{
				"kind": "dev.cosignproject.cosign/image",
			},
		}},
	}
	raw, err := json.Marshal(index)
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), raw, 0o644); err != nil {
		t.Fatalf("write index.json: %v", err)
	}
}

// addReferrer writes a small referrer manifest whose subject is the image and
// whose only layer is a sigstore bundle blob. When body is nil, the bundle
// file is left for the caller to create at the returned path.
func addReferrer(t *testing.T, dir string, subject v1.Hash, bundleHex string, body []byte) string {
	t.Helper()
	if body != nil {
		sum := sha256.Sum256(body)
		got := hex.EncodeToString(sum[:])
		if bundleHex == "" {
			bundleHex = got
		} else if bundleHex != got {
			t.Fatalf("bundle digest is %s, body hashes to %s", bundleHex, got)
		}
		writeBlob(t, dir, "sha256", bundleHex, body)
	}
	if bundleHex == "" {
		t.Fatal("bundle digest is empty")
	}
	config := []byte("{}")
	configSum := sha256.Sum256(config)
	size := int64(0)
	if body != nil {
		size = int64(len(body))
	}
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
			Size:      size,
			Digest:    v1.Hash{Algorithm: "sha256", Hex: bundleHex},
		}},
		Subject: &v1.Descriptor{
			MediaType: types.OCIManifestSchema1,
			Digest:    subject,
		},
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal referrer: %v", err)
	}
	sum := sha256.Sum256(raw)
	writeBlob(t, dir, "sha256", hex.EncodeToString(sum[:]), raw)
	return filepath.Join(dir, "blobs", "sha256", bundleHex)
}

func layoutWithReferrer(t *testing.T) (string, v1.Hash) {
	t.Helper()
	dir, subject := newImageLayout(t, "sha256", []byte("{}"))
	addReferrer(t, dir, subject, "", []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`))
	return dir, subject
}

func oversizedPayload() []byte {
	return bytes.Repeat([]byte("A"), oversizedBlobBytes)
}

func TestHasLocalBundlesDoesNotReadOversizedBlob(t *testing.T) {
	useTestAttachmentLimit(t)
	dir, _ := layoutWithReferrer(t)
	writeBlob(t, dir, "sha256", strings.Repeat("ab", 32), oversizedPayload())

	var has bool
	var err error
	delta := measureBytes(t, func() {
		has, err = HasLocalBundles(dir)
	})
	if err != nil {
		t.Fatalf("HasLocalBundles: %v", err)
	}
	if !has {
		t.Fatal("small referrer was not detected")
	}
	requireBoundedRead(t, oversizedBlobBytes, delta)
}

func TestHasLocalAttestationBundlesDoesNotReadOversizedBlob(t *testing.T) {
	useTestAttachmentLimit(t)
	dir, _ := layoutWithReferrer(t)
	writeBlob(t, dir, "sha256", strings.Repeat("cd", 32), oversizedPayload())

	var has bool
	var err error
	delta := measureBytes(t, func() {
		has, err = HasLocalAttestationBundles(dir)
	})
	if err != nil {
		t.Fatalf("HasLocalAttestationBundles: %v", err)
	}
	if !has {
		t.Fatal("small referrer was not detected")
	}
	requireBoundedRead(t, oversizedBlobBytes, delta)
}

func TestVerifyLocalImageAttestationsDoesNotReadOversizedBlob(t *testing.T) {
	useTestAttachmentLimit(t)
	dir, _ := layoutWithReferrer(t)
	writeBlob(t, dir, "sha256", strings.Repeat("ef", 32), oversizedPayload())

	var err error
	delta := measureBytes(t, func() {
		_, _, err = VerifyLocalImageAttestations(t.Context(), dir, &CheckOpts{})
	})
	if err == nil {
		t.Fatal("expected verification to reject a layout with no valid bundle")
	}
	requireBoundedRead(t, oversizedBlobBytes, delta)
}

func TestGetLocalBundlesDoesNotReadOversizedBundleBlob(t *testing.T) {
	useTestAttachmentLimit(t)
	dir, subject := newImageLayout(t, "sha256", []byte("{}"))
	addReferrer(t, dir, subject, "", oversizedPayload())

	// The referrer manifest itself is small, so discovery must still see it
	// without depending on a full read of the bundle layer.
	has, err := HasLocalBundles(dir)
	if err != nil {
		t.Fatalf("HasLocalBundles: %v", err)
	}
	if !has {
		t.Fatal("small referrer was not detected")
	}

	delta := measureBytes(t, func() {
		_, _, err = GetLocalBundles(dir)
	})
	if err == nil {
		t.Fatal("expected no usable bundle from an oversized layer")
	}
	requireBoundedRead(t, oversizedBlobBytes, delta)
}

func TestGetLocalBundlesDoesNotReadOversizedTargetBlob(t *testing.T) {
	useTestAttachmentLimit(t)
	// sha512 keeps the target blob out of the sha256 referrer scan, so this
	// measures the explicit target read.
	dir, subject := newImageLayout(t, "sha512", oversizedPayload())
	addReferrer(t, dir, subject, "", []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`))

	has, err := HasLocalBundles(dir)
	if err != nil {
		t.Fatalf("HasLocalBundles: %v", err)
	}
	if !has {
		t.Fatal("small referrer was not detected")
	}

	delta := measureBytes(t, func() {
		_, _, err = GetLocalBundles(dir)
	})
	if err == nil {
		t.Fatal("expected the oversized target manifest to be rejected")
	}
	requireBoundedRead(t, oversizedBlobBytes, delta)
}

func TestHasLocalBundlesDoesNotFollowSymlinkToOversizedBlob(t *testing.T) {
	useTestAttachmentLimit(t)
	dir, _ := layoutWithReferrer(t)
	link := plantSymlinkBlob(t, dir, "sha256", strings.Repeat("11", 32))

	info, err := os.Lstat(link)
	if err != nil {
		t.Fatalf("lstat symlink: %v", err)
	}
	if info.Size() > int64(payloadsize.MaxSize()) {
		t.Fatalf("symlink directory entry is %d bytes; the test requires it to be under the attachment limit", info.Size())
	}
	followed, err := os.Stat(link)
	if err != nil {
		t.Fatalf("stat symlink: %v", err)
	}
	if followed.Size() <= int64(payloadsize.MaxSize()) {
		t.Fatalf("symlink target is %d bytes, want it over the attachment limit", followed.Size())
	}

	var has bool
	delta := measureBytes(t, func() {
		has, err = HasLocalBundles(dir)
	})
	if err != nil {
		t.Fatalf("HasLocalBundles: %v", err)
	}
	if !has {
		t.Fatal("small referrer was not detected")
	}
	requireBoundedRead(t, oversizedBlobBytes, delta)
}

func TestGetLocalBundlesDoesNotFollowSymlinkBundle(t *testing.T) {
	useTestAttachmentLimit(t)
	dir, subject := newImageLayout(t, "sha256", []byte("{}"))
	bundleHex := strings.Repeat("22", 32)
	link := plantSymlinkBlob(t, dir, "sha256", bundleHex)
	addReferrer(t, dir, subject, bundleHex, nil)

	info, err := os.Lstat(link)
	if err != nil {
		t.Fatalf("lstat symlink: %v", err)
	}
	if info.Size() > int64(payloadsize.MaxSize()) {
		t.Fatalf("symlink directory entry is %d bytes; the test requires it to be under the attachment limit", info.Size())
	}

	delta := measureBytes(t, func() {
		_, _, err = GetLocalBundles(dir)
	})
	if err == nil {
		t.Fatal("expected no usable bundle from an oversized layer")
	}
	requireBoundedRead(t, oversizedBlobBytes, delta)
}

func TestGetLocalBundlesDoesNotFollowSymlinkTarget(t *testing.T) {
	useTestAttachmentLimit(t)
	hexSum := strings.Repeat("ab", 64)
	dir, subject := newImageLayoutAt(t, "sha512", hexSum, oversizedBlobBytes)
	link := plantSymlinkBlob(t, dir, "sha512", hexSum)
	addReferrer(t, dir, subject, "", []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`))

	info, err := os.Lstat(link)
	if err != nil {
		t.Fatalf("lstat symlink: %v", err)
	}
	if info.Size() > int64(payloadsize.MaxSize()) {
		t.Fatalf("symlink directory entry is %d bytes; the test requires it to be under the attachment limit", info.Size())
	}

	has, err := HasLocalBundles(dir)
	if err != nil {
		t.Fatalf("HasLocalBundles: %v", err)
	}
	if !has {
		t.Fatal("small referrer was not detected")
	}

	delta := measureBytes(t, func() {
		_, _, err = GetLocalBundles(dir)
	})
	if err == nil {
		t.Fatal("expected the oversized target manifest to be rejected")
	}
	requireBoundedRead(t, oversizedBlobBytes, delta)
}

func plantSymlinkBlob(t *testing.T, root, algo, name string) string {
	t.Helper()
	outside := filepath.Join(root, "outside-"+name)
	if err := os.WriteFile(outside, oversizedPayload(), 0o644); err != nil {
		t.Fatalf("write symlink target: %v", err)
	}
	dir := filepath.Join(root, "blobs", algo)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir blobs: %v", err)
	}
	link := filepath.Join(dir, name)
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
	return link
}
