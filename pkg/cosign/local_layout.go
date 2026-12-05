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
	"fmt"
	"io"
	"math"

	payloadsize "github.com/sigstore/cosign/v4/internal/pkg/cosign/payload/size"
)

// readLocalLayoutFile reads a file from a local OCI layout, which may be
// untrusted. The size and type checks are made on the opened descriptor and
// the read itself is capped, so neither a symlink, a file that grows after the
// check, nor a FIFO or device can make it return more than
// COSIGN_MAX_ATTACHMENT_SIZE bytes.
func readLocalLayoutFile(path string) ([]byte, error) {
	maxSize := payloadsize.MaxSize()

	f, err := openLocalLayoutFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() < 0 {
		return nil, fmt.Errorf("%s has invalid size %d", path, fi.Size())
	}
	if err := payloadsize.CheckSize(uint64(fi.Size())); err != nil {
		return nil, err
	}

	readLimit := int64(math.MaxInt64)
	if maxSize < math.MaxInt64 {
		readLimit = int64(maxSize) + 1
	}
	data, err := io.ReadAll(io.LimitReader(f, readLimit))
	if err != nil {
		return nil, err
	}
	if err := payloadsize.CheckSize(uint64(len(data))); err != nil {
		return nil, err
	}
	return data, nil
}
