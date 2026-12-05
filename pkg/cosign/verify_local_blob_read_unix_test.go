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

//go:build unix

package cosign

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	payloadsize "github.com/sigstore/cosign/v4/internal/pkg/cosign/payload/size"
)

// A pipe reports a size under the attachment limit and then returns as many
// bytes as the reader is willing to take. Checking the size and then reading
// the path again without a cap still loads the blob.

func TestHasLocalBundlesDoesNotReadUnsizedPipeBlob(t *testing.T) {
	useTestAttachmentLimit(t)
	dir, _ := layoutWithReferrer(t)
	pipe := plantPipeBlob(t, dir, "sha256", strings.Repeat("33", 32))
	assertPipeSizeUnderLimit(t, pipe)

	var has bool
	var err error
	delta := measureBytesWithin(t, 5*time.Second, func() {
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

func TestGetLocalBundlesDoesNotReadUnsizedPipeBundle(t *testing.T) {
	useTestAttachmentLimit(t)
	dir, subject := newImageLayout(t, "sha256", []byte("{}"))
	bundleHex := strings.Repeat("44", 32)
	// The scan and the bundle read each open this path. The writer has to
	// stay open across both, or the second open blocks after the first
	// reader closes.
	pipe := plantPipeBlobKeepOpen(t, dir, "sha256", bundleHex)
	addReferrer(t, dir, subject, bundleHex, nil)
	assertPipeSizeUnderLimit(t, pipe)

	var err error
	delta := measureBytesWithin(t, 5*time.Second, func() {
		_, _, err = GetLocalBundles(dir)
	})
	if err == nil {
		t.Fatal("expected no usable bundle from an unbounded layer")
	}
	requireBoundedRead(t, oversizedBlobBytes, delta)
}

func TestGetLocalBundlesDoesNotReadUnsizedPipeTarget(t *testing.T) {
	useTestAttachmentLimit(t)
	hexSum := strings.Repeat("ab", 64)
	dir, subject := newImageLayoutAt(t, "sha512", hexSum, 0)
	pipe := plantPipeBlob(t, dir, "sha512", hexSum)
	addReferrer(t, dir, subject, "", []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`))
	assertPipeSizeUnderLimit(t, pipe)

	has, err := HasLocalBundles(dir)
	if err != nil {
		t.Fatalf("HasLocalBundles: %v", err)
	}
	if !has {
		t.Fatal("small referrer was not detected")
	}

	delta := measureBytesWithin(t, 5*time.Second, func() {
		_, _, err = GetLocalBundles(dir)
	})
	if err == nil {
		t.Fatal("expected the target manifest read to stay bounded")
	}
	requireBoundedRead(t, oversizedBlobBytes, delta)
}

func assertPipeSizeUnderLimit(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat pipe: %v", err)
	}
	if info.Size() > int64(payloadsize.MaxSize()) {
		t.Fatalf("pipe stat size = %d, want a size at or under the attachment limit", info.Size())
	}
}

func plantPipeBlob(t *testing.T, root, algo, name string) string {
	t.Helper()
	path := makePipe(t, root, algo, name)
	startPipeWriter(path, false)
	return path
}

func plantPipeBlobKeepOpen(t *testing.T, root, algo, name string) string {
	t.Helper()
	path := makePipe(t, root, algo, name)
	startPipeWriter(path, true)
	return path
}

func makePipe(t *testing.T, root, algo, name string) string {
	t.Helper()
	dir := filepath.Join(root, "blobs", algo)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir blobs: %v", err)
	}
	path := filepath.Join(dir, name)
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	return path
}

func startPipeWriter(path string, keepOpen bool) {
	payload := bytes.Repeat([]byte("P"), oversizedBlobBytes)
	go func() {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return
		}
		defer f.Close()
		// One fixed payload. A capped reader leaves this write blocked, which
		// keeps the write end open for a second open of the same pipe. An
		// uncapped reader drains it; the descriptor then closes and that
		// reader reaches EOF instead of being fed without a limit.
		_, _ = f.Write(payload)
		if keepOpen {
			time.Sleep(200 * time.Millisecond)
		}
	}()
}
