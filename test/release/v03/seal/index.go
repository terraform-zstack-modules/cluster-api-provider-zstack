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

// Package seal verifies privately archived candidate bytes against an
// independently approved index. All digests address bytes, never paths.
package seal

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

const (
	Schema     = "capz-unattended-candidate/v1"
	Cloud      = "cloud"
	ZSvirt     = "zsvirt"
	Kubernetes = "v1.37.4"
	Endpoint   = "ExternalTCP"
	maxRecord  = 2 << 20
)

var (
	ErrInvalid = errors.New("unverified unattended candidate")
	sha        = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	uuid       = regexp.MustCompile("^[a-f0-9]{32}$")
	guid       = regexp.MustCompile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
	version    = regexp.MustCompile("^[0-9]+([.][0-9]+){2,3}$")
)

type Index struct {
	Schema, Manager, Node, Controller, Tools, Template, Runtime string
	FrozenAt, ValidUntil                                        time.Time
	Sites                                                       map[string]Site
}

// Connection is the independently approved site identity. Never place its
// digest in a live registration in lieu of the actual Kubernetes object UID.
type Connection struct{ Platform, Endpoint, Project, AccountUUID string }

func (c Connection) ID() string {
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || c.Endpoint != u.Scheme+"://"+u.Host ||
		(u.Scheme != "https" && !identity.PrivateHTTPOrigin(c.Endpoint)) ||
		c.Platform != Cloud && c.Platform != ZSvirt || !valid(uuid, c.AccountUUID) ||
		!regexp.MustCompile("^[a-zA-Z0-9_.-]{1,128}$").MatchString(c.Project) {
		return ""
	}
	raw, _ := json.Marshal([]string{c.Platform, c.Endpoint, c.Project, c.AccountUUID})
	return digest(raw)
}

type Site struct {
	Binding                                                                  Connection
	IdentityUID, PolicyUID                                                   string
	SiteUID, ConnectionID, Project, ServerVersion, SDK, Kubernetes, Endpoint string
	ManagerImport, NodeImport, Configuration, Rehearsal                      string
}

// Import is a signed-off readback of a platform image. The source and
// platform digests need not coincide after storage conversion.
type Import struct {
	BackupStorageID, Readback, Comparison                                                 string
	ExportCleared                                                                         bool
	SourceBytes, ExportBytes, VirtualBytes                                                int64
	Platform, ConnectionID, Project, ServerVersion, Role, Source, ImageID, PlatformDigest string
	ObservedAt                                                                            time.Time
	Ready                                                                                 bool
}

type Rehearsal struct {
	IdentityUID, PolicyUID                                             string
	Platform, SiteUID, ConnectionID, Project, Configuration            string
	TenantUID, RequestUID, Archive                                     string
	ManagerImport, NodeImport, Controller, Tools, Template, Runtime    string
	Started, Finished                                                  time.Time
	ScopedAccess, MissingGrantDenied, MissingEvidenceDenied, Reclaimed bool
}

func digest(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }
func valid(re *regexp.Regexp, s string) bool {
	return re.MatchString(s) && strings.Trim(strings.TrimPrefix(s, "sha256:"), "0-") != ""
}
func utc(t time.Time) bool { return !t.IsZero() && t.Location() == time.UTC }
func decode(raw []byte, out any) bool {
	extra, e := strict.UnmarshalStrict(raw, out)
	return e == nil && len(extra) == 0
}

func (i Index) Matches(platform, siteUID, connectionID, project, serverVersion, sdk, kubernetes, endpoint,
	manager, node, template string, from, until time.Time) bool {
	s, ok := i.Sites[platform]
	return ok && s.SiteUID == siteUID && s.ConnectionID == connectionID && s.Project == project &&
		s.ServerVersion == serverVersion && s.SDK == sdk && s.Kubernetes == kubernetes && s.Endpoint == endpoint &&
		i.Manager == manager && i.Node == node && i.Template == template && utc(from) && utc(until) &&
		!from.Before(i.FrozenAt) && from.Before(until) && !until.After(i.ValidUntil)
}

type verifier struct {
	idx   Index
	open  func(string) (io.ReadCloser, error)
	seen  map[string]bool
	sizes map[string]int64
}

func (v verifier) unique(keys ...string) bool {
	for _, key := range keys {
		if v.seen[key] {
			return false
		}
		v.seen[key] = true
	}
	return true
}

func (v verifier) read(key string, to any) error {
	if !valid(sha, key) || !v.unique(key) {
		return ErrInvalid
	}
	f, err := v.open(key)
	if err != nil || f == nil {
		return ErrInvalid
	}
	defer func() { _ = f.Close() }()
	if to != nil {
		b, e := io.ReadAll(io.LimitReader(f, maxRecord+1))
		if e != nil || len(b) > maxRecord || digest(b) != key || !decode(b, to) {
			return ErrInvalid
		}
		return nil
	}
	hash := sha256.New()
	n, e := io.Copy(hash, f)
	v.sizes[key] = n
	if e != nil || n <= 0 || fmt.Sprintf("sha256:%x", hash.Sum(nil)) != key {
		return ErrInvalid
	}
	return nil
}

func (s Site) bound(name string) bool {
	return valid(guid, s.SiteUID) && valid(guid, s.IdentityUID) &&
		valid(sha, s.ConnectionID) && valid(guid, s.PolicyUID) &&
		s.Binding.ID() == s.ConnectionID && s.Binding.Platform == name && s.Binding.Project == s.Project
}

func (v verifier) site(name, sdk string) error {
	i := v.idx
	s, ok := i.Sites[name]
	if !ok || !s.bound(name) ||
		!v.unique(s.SiteUID, s.ConnectionID, s.IdentityUID, s.PolicyUID) || strings.TrimSpace(s.Project) == "" ||
		!version.MatchString(s.ServerVersion) || s.SDK != sdk || s.Kubernetes != Kubernetes ||
		s.Endpoint != Endpoint || v.read(s.Configuration, nil) != nil {
		return ErrInvalid
	}
	var r Rehearsal
	if v.read(s.Rehearsal, &r) != nil || !r.accepted(name, i, s) || !v.unique(r.TenantUID, r.RequestUID) ||
		v.read(r.Archive, nil) != nil {
		return ErrInvalid
	}
	for role, hash := range map[string]string{"manager": s.ManagerImport, "node": s.NodeImport} {
		var m Import
		source := i.Manager
		if role == "node" {
			source = i.Node
		}
		if v.read(hash, &m) != nil || !m.Ready || m.Role != role || m.Source != source ||
			m.Platform != name || m.ConnectionID != s.ConnectionID || m.Project != s.Project ||
			m.ServerVersion != s.ServerVersion ||
			!m.valid(v) ||
			!utc(m.ObservedAt) || m.ObservedAt.After(r.Started) {
			return ErrInvalid
		}
	}
	return nil
}

func (r Rehearsal) accepted(name string, i Index, s Site) bool {
	return r.PolicyUID == s.PolicyUID && r.IdentityUID == s.IdentityUID &&
		r.Platform == name && r.SiteUID == s.SiteUID &&
		r.ConnectionID == s.ConnectionID && r.Project == s.Project &&
		r.ManagerImport == s.ManagerImport && r.NodeImport == s.NodeImport && r.Configuration == s.Configuration &&
		r.Controller == i.Controller && r.Tools == i.Tools && r.Template == i.Template && r.Runtime == i.Runtime &&
		valid(guid, r.TenantUID) && valid(guid, r.RequestUID) && utc(r.Started) && utc(r.Finished) &&
		r.Started.Before(r.Finished) && !r.Finished.After(i.FrozenAt) &&
		r.ScopedAccess && r.MissingGrantDenied && r.MissingEvidenceDenied && r.Reclaimed
}

func (i Index) check(open func(string) (io.ReadCloser, error)) error {
	if open == nil || i.Schema != Schema || !utc(i.FrozenAt) || !utc(i.ValidUntil) ||
		!i.FrozenAt.Before(i.ValidUntil) || len(i.Sites) != 2 || i.FrozenAt.After(time.Now()) {
		return ErrInvalid
	}
	v := verifier{i, open, map[string]bool{}, map[string]int64{}}
	for _, key := range []string{i.Manager, i.Node, i.Controller, i.Tools, i.Template, i.Runtime} {
		if v.read(key, nil) != nil {
			return ErrInvalid
		}
	}
	if v.site(Cloud, "v0.0.10") != nil || v.site(ZSvirt, "v1.2.0") != nil {
		return ErrInvalid
	}
	return nil
}

// Verify is an offline historical check. Use Matches to constrain each
// execution window. The trusted digest must arrive outside the archive.
func Verify(raw []byte, approved string, open func(string) (io.ReadCloser, error)) (Index, error) {
	var i Index
	if len(raw) > maxRecord || digest(raw) != approved || !decode(raw, &i) || i.check(open) != nil {
		return Index{}, ErrInvalid
	}
	return i, nil
}

// Freeze creates a proposal. The returned digest does not confer approval.
// An existing destination, including a symlink, can never be replaced.
func Freeze(path string, i Index, open func(string) (io.ReadCloser, error)) (string, error) {
	if !time.Now().Before(i.ValidUntil) || i.check(open) != nil {
		return "", ErrInvalid
	}
	raw, err := json.Marshal(i)
	if err != nil {
		return "", ErrInvalid
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if e != nil {
		return "", ErrInvalid
	}
	_, err = f.Write(raw)
	syncErr := f.Sync()
	if f.Close() != nil || err != nil || syncErr != nil {
		return "", ErrInvalid
	}
	return digest(raw), nil
}

// Readback is archived separately from the source artifact, even when
// exporting the image yields byte-identical QCOW2 data.
type Readback struct {
	Platform, ImageID, BackupStorageID, Source, PlatformDigest, Comparison string
	SourceBytes, ExportBytes, VirtualBytes                                 int64
}

func (m Import) valid(v verifier) bool {
	var r Readback
	if !m.ExportCleared || !valid(uuid, m.ImageID) || !valid(uuid, m.BackupStorageID) ||
		!v.unique(m.BackupStorageID+"/"+m.ImageID) || !valid(sha, m.PlatformDigest) ||
		m.SourceBytes != v.sizes[m.Source] || m.ExportBytes <= 0 || m.VirtualBytes <= 0 || v.read(m.Readback, &r) != nil {
		return false
	}
	if r != (Readback{m.Platform, m.ImageID, m.BackupStorageID, m.Source, m.PlatformDigest, m.Comparison,
		m.SourceBytes, m.ExportBytes, m.VirtualBytes}) {
		return false
	}
	if m.PlatformDigest == m.Source {
		return m.Comparison == "ExactQCOW2" && m.SourceBytes == m.ExportBytes
	}
	return m.Comparison == "QEMUCompare"
}
