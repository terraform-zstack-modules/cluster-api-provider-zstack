/*
Copyright 2026 The cluster-api-provider-zstack Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package guestobserver

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
)

const watermark = "/var/lib/capz-guest/watermark"

// Walk from / with directory descriptors. No symlink traversal, writable
// parent, untrusted file owner, device, FIFO or alternate file argument.
func trusted(path string, uid int, flags int) (*os.File, error) {
	const base = syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	dir, err := syscall.Open("/", base|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, errUnavailable
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, name := range parts {
		last := i == len(parts)-1
		mode := base | syscall.O_DIRECTORY
		if last {
			mode = base | flags
		}
		fd, err := syscall.Openat(dir, name, mode, 0)
		_ = syscall.Close(dir)
		if err != nil {
			return nil, errUnavailable
		}
		var st syscall.Stat_t
		owner, kind := 0, uint32(syscall.S_IFDIR)
		if last {
			owner, kind = uid, syscall.S_IFREG
		}
		if syscall.Fstat(fd, &st) != nil || int(st.Uid) != owner || st.Mode&syscall.S_IFMT != kind ||
			st.Mode&0022 != 0 || last && st.Nlink != 1 {
			_ = syscall.Close(fd)
			return nil, errUnavailable
		}
		dir = fd
	}
	return os.NewFile(uintptr(dir), path), nil
}

func read(path string) ([]byte, error) {
	f, err := trusted(path, 0, syscall.O_RDONLY)
	if err != nil {
		return nil, errUnavailable
	}
	defer func() { _ = f.Close() }()
	const limit = 65536
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return nil, errUnavailable
	}
	return data, nil
}

// Persist only the greatest accepted issuedAt (Unix nanoseconds). The root
// provisioner creates exactly eight zero bytes once per VM, never on restart.
func claim(f *os.File, t time.Time) error {
	var buf [8]byte
	stamp := t.UnixNano()
	if stamp <= 0 || !time.Unix(0, stamp).Equal(t) {
		return errUnavailable
	}
	n, err := f.ReadAt(buf[:], 0)
	if err != nil || n != len(buf) || uint64(stamp) <= binary.BigEndian.Uint64(buf[:]) {
		return errUnavailable
	}
	binary.BigEndian.PutUint64(buf[:], uint64(stamp))
	if _, err = f.WriteAt(buf[:], 0); err != nil || f.Sync() != nil {
		return errUnavailable
	}
	return nil
}

// Run serves one bounded stdin challenge. The host launches this program
// under the dedicated non-root account with no capabilities and no_new_privs.
func Run(ctx context.Context, in io.Reader, out io.Writer) error {
	uid := os.Geteuid()
	if uid == 0 || uid != os.Getuid() {
		return errUnavailable
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return errUnavailable
	}
	for _, field := range []string{"CapPrm:\t0000000000000000\n", "CapEff:\t0000000000000000\n", "CapAmb:\t0000000000000000\n", "NoNewPrivs:\t1\n"} {
		if !strings.Contains(string(status), "\n"+field) {
			return errUnavailable
		}
	}
	data, err := io.ReadAll(io.LimitReader(in, wire.MaxBytes+1))
	if err != nil || len(data) > wire.MaxBytes {
		return errUnavailable
	}
	f, err := trusted(watermark, uid, syscall.O_RDWR)
	if err != nil {
		return errUnavailable
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || info.Mode().Perm() != 0600 || info.Size() != 8 || syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errUnavailable
	}
	o := observer{read: read, claim: func(t time.Time) error { return claim(f, t) }, transport: direct, now: time.Now}
	r, err := o.observe(ctx, data)
	if err != nil || json.NewEncoder(out).Encode(r) != nil {
		return errUnavailable
	}
	return nil
}
