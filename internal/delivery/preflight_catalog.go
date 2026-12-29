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

package delivery

import (
	"regexp"
	"strings"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// These projections are shared with the node catalog contract tests. Evidence
// comes from the trusted release and import records, never the user's Request.
type Dependency struct {
	Source  string `json:"source"`
	Digest  string `json:"digest"`
	Version string `json:"version"`
}
type Role struct {
	Version    string `json:"version"`
	FileDigest string `json:"fileDigest"`
}
type ImportKey struct {
	Platform     contracts.Platform `json:"platform"`
	Namespace    string             `json:"namespace"`
	ConnectionID string             `json:"connectionID"`
	Project      string             `json:"project"`
	Architecture string             `json:"architecture"`
	Version      string             `json:"version"`
}

type Mapping struct {
	ImportKey
	ConnectionSecret string `json:"connectionSecret"`
	ImageID          string `json:"imageID"`
	SourceDigest     string `json:"sourceDigest"`
	Visible          bool   `json:"visible"`
}

type Entry struct {
	Mapping
	DisplayName      string `json:"displayName"`
	RoleReportDigest string `json:"roleReportDigest"`
	State            string `json:"state"`
}

type Artifact struct {
	Synthetic  bool `json:"synthetic"`
	BuildInput struct {
		OS                     string `json:"os"`
		Source                 string `json:"source"`
		Revision               string `json:"revision"`
		SourceDigest           string `json:"sourceDigest"`
		Architecture           string `json:"architecture"`
		Kubernetes             string `json:"kubernetes"`
		LockDigest             string `json:"lockDigest"`
		OfflineImageListDigest string `json:"offlineImageListDigest"`
		Firmware               string `json:"firmware"`
		Disk                   string `json:"disk"`
		NIC                    string `json:"nic"`
		Bootstrap              string `json:"bootstrap"`
		LocalDatasource        string `json:"localDatasource"`

		Dependencies map[string]Dependency `json:"dependencies"`
	} `json:"buildInput"`
	BuildOutput struct {
		Version            string `json:"version"`
		FileDigest         string `json:"fileDigest"`
		LockDigest         string `json:"lockDigest"`
		SourceRevision     string `json:"sourceRevision"`
		Format             string `json:"format"`
		IdentityClean      bool   `json:"identityClean"`
		OfflineInitAndJoin bool   `json:"offlineInitAndJoin"`
		CompressedBytes    int64  `json:"compressedBytes"`
		VirtualBytes       int64  `json:"virtualBytes"`
	} `json:"buildOutput"`
	Roles          map[string]Role `json:"roles"`
	PlatformImport Mapping         `json:"platformImport"`
}

type ReleaseApproval struct {
	Version          string `json:"version"`
	Kubernetes       string `json:"kubernetes"`
	Architecture     string `json:"architecture"`
	SourceRevision   string `json:"sourceRevision"`
	LockDigest       string `json:"lockDigest"`
	FileDigest       string `json:"fileDigest"`
	RoleReportDigest string `json:"roleReportDigest"`
}

type Catalog struct {
	Synthetic bool            `json:"synthetic"`
	Approval  ReleaseApproval `json:"approval"`
	Imports   []Entry         `json:"imports"`
}

type Profile struct {
	contracts.Scope
	ConnectionSecret, NodeVersion, ImageID string
}

type Rejection struct{ Field, Remedy string }

var hashPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func dependencies(a Artifact) *Rejection {
	in := a.BuildInput
	required := []string{"kernel", "cloud-init", "containerd", "runc", "kubeadm", "kubelet", "calico"}
	for _, name := range required {
		dep, ok := in.Dependencies[name]
		path := "/buildInput/dependencies/" + name
		if !ok || strings.TrimSpace(dep.Version) == "" {
			return &Rejection{path, "Restore the pinned dependency"}
		}
		if strings.TrimSpace(dep.Source) == "" {
			return &Rejection{path + "/source", "Supply the upstream source"}
		}
		if !hashPattern.MatchString(dep.Digest) {
			return &Rejection{path + "/digest", "Verify the package checksum"}
		}
		if (name == "kubeadm" || name == "kubelet") && dep.Version != in.Kubernetes {
			return &Rejection{path + "/version", "Match the Kubernetes patch version"}
		}
	}
	if len(in.Dependencies) != len(required) {
		return &Rejection{"/buildInput/dependencies", "Review unexpected dependencies and approve a new lock"}
	}
	return nil
}

func verify(a Artifact, p ReleaseApproval) *Rejection {
	in, out := a.BuildInput, a.BuildOutput
	for _, check := range []struct {
		ok    bool
		field string
	}{
		{in.OS == "Ubuntu 24.04 LTS", "/buildInput/os"},
		{in.Firmware == "BIOS", "/buildInput/firmware"},
		{in.Disk == "VirtIO", "/buildInput/disk"},
		{in.NIC == "VirtIO", "/buildInput/nic"},
		{in.Bootstrap == "cloud-init", "/buildInput/bootstrap"},
		{in.LocalDatasource == "NoCloud", "/buildInput/localDatasource"},
		{strings.TrimSpace(in.Source) != "", "/buildInput/source"},
		{strings.TrimSpace(in.Revision) != "", "/buildInput/revision"},
		{hashPattern.MatchString(in.SourceDigest), "/buildInput/sourceDigest"},
		{hashPattern.MatchString(in.OfflineImageListDigest), "/buildInput/offlineImageListDigest"},
		{in.Kubernetes == p.Kubernetes && p.Kubernetes == "v1.37.4", "/buildInput/kubernetes"},
		{in.Architecture == p.Architecture && p.Architecture == "x86_64", "/buildInput/architecture"},
		{hashPattern.MatchString(p.LockDigest) && in.LockDigest == p.LockDigest, "/buildInput/lockDigest"},
		{out.LockDigest == p.LockDigest, "/buildOutput/lockDigest"},
		{out.Version == p.Version && strings.TrimSpace(p.Version) != "", "/buildOutput/version"},
		{out.SourceRevision == p.SourceRevision && strings.TrimSpace(p.SourceRevision) != "", "/buildOutput/sourceRevision"},
		{hashPattern.MatchString(p.FileDigest) && out.FileDigest == p.FileDigest, "/buildOutput/fileDigest"},
		{out.Format == "qcow2", "/buildOutput/format"},
		{out.VirtualBytes > 0, "/buildOutput/virtualBytes"},
		{out.CompressedBytes > 0, "/buildOutput/compressedBytes"},
		{out.IdentityClean, "/buildOutput/identityClean"},
		{out.OfflineInitAndJoin, "/buildOutput/offlineInitAndJoin"},
		{hashPattern.MatchString(p.RoleReportDigest), "/approval/roleReportDigest"},
	} {
		if !check.ok {
			return &Rejection{check.field, "Reconcile with verified build and role evidence"}
		}
	}
	for _, role := range []string{"init", "join"} {
		if a.Roles[role].Version != p.Version {
			return &Rejection{"/roles/" + role + "/version", "Retest both roles on the same release"}
		}
		if a.Roles[role].FileDigest != p.FileDigest {
			return &Rejection{"/roles/" + role + "/fileDigest", "Retest both roles on the same disk"}
		}
	}
	return dependencies(a)
}

const (
	platformField   = "platform"
	namespaceField  = "namespace"
	connectionField = "connectionID"
	projectField    = "project"
	imports         = "/platformImport"
	connection      = imports + "/connectionID"
	image           = imports + "/imageID"
	report          = imports + "/roleReportDigest"
)

// Use an independently approved target ID solely for field-level diagnostics.
// A record in another scope can never be returned, even if its ID matches.
func (c Catalog) mismatch(want ImportKey, id string) *Rejection {
	for _, row := range c.Imports {
		if row.ImageID != id || id == "" {
			continue
		}
		for _, part := range []struct {
			same  bool
			field string
		}{
			{row.Platform == want.Platform, platformField},
			{row.Namespace == want.Namespace, namespaceField},
			{row.ConnectionID == want.ConnectionID, connectionField},
			{row.Project == want.Project, projectField},
			{row.Architecture == want.Architecture, "architecture"},
			{row.Version == want.Version, "version"},
		} {
			if !part.same {
				return &Rejection{imports + "/" + part.field, "Recheck the registered import key"}
			}
		}
	}
	return &Rejection{imports, "Register this exact scope and version"}
}

func (c Catalog) Resolve(a Artifact, target Profile) (Mapping, *Rejection) {
	p := c.Approval
	if err := verify(a, p); err != nil {
		return Mapping{}, err
	}
	if target.Platform != contracts.Cloud && target.Platform != contracts.ZSvirt {
		return Mapping{}, &Rejection{imports + "/platform", "Select a recognized platform"}
	}
	if strings.TrimSpace(target.Namespace) == "" {
		return Mapping{}, &Rejection{imports + "/namespace", "Check the authorized namespace"}
	}
	if strings.TrimSpace(target.Project) == "" {
		return Mapping{}, &Rejection{imports + "/project", "Check the authenticated project"}
	}
	if strings.TrimSpace(target.ConnectionID) == "" {
		return Mapping{}, &Rejection{connection, "Restore the registered connection ID"}
	}
	want := ImportKey{target.Platform, target.Namespace, target.ConnectionID, target.Project, p.Architecture, target.NodeVersion}
	if want.Version != p.Version {
		return Mapping{}, &Rejection{"/nodeRelease", "Select the approved release"}
	}
	var selected *Entry
	for i := range c.Imports {
		row := &c.Imports[i]
		if row.ImportKey != want {
			continue
		}
		if selected != nil {
			return Mapping{}, &Rejection{imports, "Resolve conflicting records for this scope"}
		}
		selected = row
	}
	if selected == nil {
		return Mapping{}, c.mismatch(want, target.ImageID)
	}
	return match(*selected, target, p)
}

func match(row Entry, target Profile, p ReleaseApproval) (Mapping, *Rejection) {
	switch {
	case row.ConnectionSecret != target.ConnectionSecret || strings.TrimSpace(row.ConnectionSecret) == "":
		return Mapping{}, &Rejection{imports + "/connectionSecret", "Recheck the namespace-local reference"}
	case row.SourceDigest != p.FileDigest:
		return Mapping{}, &Rejection{imports + "/sourceDigest", "Verify the original QCOW2 digest"}
	case row.RoleReportDigest != p.RoleReportDigest:
		return Mapping{}, &Rejection{report, "Supply role evidence bound to this disk"}
	case strings.TrimSpace(row.ImageID) == "" || row.ImageID != target.ImageID:
		return Mapping{}, &Rejection{image, "Reconcile the approved target ID with the import"}
	case !row.Visible:
		return Mapping{}, &Rejection{imports + "/visible", "Refresh project visibility"}
	case row.State != "Ready":
		return Mapping{}, &Rejection{imports + "/state", "Verify current availability"}
	}
	return row.Mapping, nil
}
