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
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
)

const typeHeader = "Content-Type"

const (
	vmID       = "12345678123456781234567812345678"
	firstBoot  = "ddafea16-2019-4503-b963-6680a867a3af"
	secondBoot = "39c9705f-2764-48b4-b773-8199d45b3080"
	sensitive  = "TEST_ONLY_SENSITIVE_PLAINTEXT"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type trial struct {
	files   map[string]string
	o       observer
	now     time.Time
	data    []byte
	raw     string
	status  int
	headers http.Header
	flip    bool
	ids     int
}

func setup(t *testing.T) *trial {
	t.Helper()
	record := vmID + " " + firstBoot + "\n"
	f := &trial{
		files: map[string]string{
			bootPath: firstBoot + "\n", original: record, consumed: record, current: record,
			cloudPath: `{"v1":{"cloud_name":"zstack","instance_id":"` + vmID + `","platform":"ec2","subplatform":"metadata (http://169.254.169.254)"},"ds":{"_metadata_api_version":"2021-03-23","meta-data":{"instance-id":"` + vmID + `"}}}`,
		},
		now:    time.Date(2026, 12, 1, 1, 2, 3, 0, time.UTC),
		status: 200, headers: http.Header{typeHeader: {"application/octet-stream"}},
	}
	ch := wire.Challenge{Version: wire.Version, Nonce: strings.Repeat("a", 64), IssuedAt: f.now, ValidUntil: f.now.Add(time.Minute)}
	data, err := json.Marshal(ch)
	if err != nil {
		t.Fatal(err)
	}
	f.data = data
	f.o = observer{
		now: func() time.Time { return f.now }, claim: func(time.Time) error { return nil },
		read: func(path string) ([]byte, error) {
			value, ok := f.files[path]
			if !ok {
				return nil, errors.New(sensitive)
			}
			return []byte(value), nil
		},
		transport: roundTrip(func(req *http.Request) (*http.Response, error) {
			if req.Method != "GET" || req.Header.Get("Pragma") != "no-cache" || req.Header.Get("Authorization") != "" {
				t.Fatal("request escaped profile")
			}
			status, body, headers := f.status, f.raw, f.headers
			switch req.URL.String() {
			case metadata + "meta-data/instance-id":
				f.ids++
				status, body, headers = 200, vmID, http.Header{typeHeader: {"application/octet-stream"}}
				if f.flip && f.ids > 1 {
					body = strings.Repeat("a", 32)
				}
			case metadata + "user-data":
			default:
				t.Fatal("unexpected destination")
			}
			return &http.Response{StatusCode: status, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body)), Header: headers}, nil
		}),
	}
	return f
}

func TestReadback(t *testing.T) {
	for _, tc := range []struct {
		name, state, outcome string
		change               func(*trial)
	}{
		{"first", wire.Present, wire.Consumed, func(f *trial) { f.raw = sensitive }},
		{"empty", wire.Absent, wire.Consumed, func(*trial) {}},
		{"denied", wire.Unknown, wire.Consumed, func(f *trial) { f.status = 403 }},
		{"not found", wire.Unknown, wire.Consumed, func(f *trial) { f.status = 404 }},
		{"redirect", wire.Unknown, wire.Consumed, func(f *trial) { f.status = 302 }},
		{"error page", wire.Unknown, wire.Consumed, func(f *trial) { f.headers.Set(typeHeader, "text/html") }},
		{"partial", wire.Unknown, wire.Consumed, func(f *trial) { f.headers.Set("Content-Range", "bytes */9") }},
		{"cache", wire.Unknown, wire.Consumed, func(f *trial) { f.headers.Set("Age", "0") }},
		{"switched", wire.Unknown, wire.Consumed, func(f *trial) { f.flip = true }},
		{"timeout", wire.Unknown, wire.Consumed, func(f *trial) {
			f.o.transport = roundTrip(func(*http.Request) (*http.Response, error) { return nil, context.DeadlineExceeded })
		}},
		{"unreadable", wire.Unknown, wire.Consumed, func(f *trial) {
			f.o.transport = roundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New(sensitive) })
		}},
		{"pending", wire.Unknown, wire.Pending, func(f *trial) { delete(f.files, consumed) }},
		{"wrong receipt", wire.Unknown, wire.Pending, func(f *trial) { f.files[consumed] = sensitive }},
		{"stale final", wire.Unknown, wire.Pending, func(f *trial) { f.files[bootPath] = secondBoot }},
		{"missing final", wire.Unknown, wire.Pending, func(f *trial) { delete(f.files, current) }},
		{"restart", wire.Absent, wire.Consumed, func(f *trial) { f.files[bootPath] = secondBoot; f.files[current] = vmID + " " + secondBoot + "\n" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			tc.change(f)
			r, err := f.o.observe(t.Context(), f.data)
			if err != nil || r.OriginalChannel != tc.state || r.Outcome != tc.outcome || r.BootID != strings.TrimSpace(f.files[bootPath]) ||
				r.Nonce != strings.Repeat("a", 64) {
				t.Fatal("wrong classification")
			}
			data, err := json.Marshal(r)
			if err != nil || strings.Contains(string(data), sensitive) || strings.Contains(string(data), vmID) {
				t.Fatal("leaked private data")
			}
			if tc.state == wire.Absent && f.ids != 2 {
				t.Fatal("missing ownership reread")
			}
		})
	}
}

func TestReject(t *testing.T) {
	for name, change := range map[string]func(*trial){
		"clone": func(f *trial) {
			f.files[original] = strings.ReplaceAll(f.files[original], vmID, strings.Repeat("a", 32))
		},
		"source": func(f *trial) {
			f.files[cloudPath] = strings.ReplaceAll(f.files[cloudPath], address, "http://localhost")
		},
		"version":             func(f *trial) { f.files[cloudPath] = strings.ReplaceAll(f.files[cloudPath], api, "latest") },
		"bootstrap injection": func(f *trial) { f.data = append([]byte(`{"userData":"`+sensitive+`",`), f.data[1:]...) },
		"boot":                func(f *trial) { f.files[bootPath] = "bad" },
		"clock":               func(f *trial) { f.now = f.now.Add(-time.Second) },
		"expired":             func(f *trial) { f.now = f.now.Add(time.Minute) },
		"replay":              func(f *trial) { f.o.claim = func(time.Time) error { return errors.New(sensitive) } },
		"midflight boot": func(f *trial) {
			transport := f.o.transport
			f.o.transport = roundTrip(func(req *http.Request) (*http.Response, error) {
				f.files[bootPath] = secondBoot
				return transport.RoundTrip(req)
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			change(f)
			r, err := f.o.observe(t.Context(), f.data)
			if err == nil || strings.Contains(err.Error(), sensitive) || r != (wire.Response{}) {
				t.Fatal("unsafe response")
			}
		})
	}
}

func TestRedactedEC2Receipt(t *testing.T) {
	const header = `{"v1":{"cloud_name":"zstack","instance_id":"` + vmID + `","platform":"ec2","subplatform":"metadata (http://169.254.169.254)"},`
	const masked = `"ds":"redacted for non-root user","sensitive_keys":["ds"],`
	const receipt = `"capz_ec2_v1":"2021-03-23 ` + vmID + " " + firstBoot + `"`
	const record = vmID + " " + firstBoot + " capz_ec2_v1\n"
	for name, profile := range map[string]string{
		"ok":                masked + receipt,
		"missing":           masked + `"extra":null`,
		"missing marker":    `"ds":"redacted for non-root user",` + receipt,
		"missing ds":        `"sensitive_keys":["ds"],` + receipt,
		"duplicate marker":  strings.Replace(masked, `["ds"]`, `["ds","ds"]`, 1) + receipt,
		"duplicate receipt": masked + receipt + "," + receipt,
		"wrong ds":          strings.Replace(masked, "redacted for non-root user", "other", 1) + receipt,
		"wrong boot":        masked + strings.Replace(receipt, firstBoot, secondBoot, 1),
		"wrong version":     masked + strings.Replace(receipt, api, "latest", 1),
		"wrong id":          masked + strings.Replace(receipt, vmID, strings.Repeat("2", 32), 1),
		"mixed":             `"ds":{"_metadata_api_version":"2021-03-23","meta-data":{"instance-id":"` + vmID + `"}},` + receipt,
		"mode change":       masked + receipt,
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			f.files[cloudPath] = header + profile + "}"
			if name != "mode change" {
				f.files[original], f.files[current], f.files[consumed] = record, record, record
			}
			response, err := f.o.observe(t.Context(), f.data)
			if name == "ok" {
				if err != nil || response.OriginalChannel != wire.Absent || response.Outcome != wire.Consumed || f.ids != 2 {
					t.Fatal("valid receipt did not undergo live readback")
				}
			} else if err == nil || f.ids != 0 {
				t.Fatal("invalid receipt reached live readback")
			}
		})
	}
}

func TestMissingObject(t *testing.T) {
	page, err := os.ReadFile("testdata/missing.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"matched", "initial-boot", "missing-proof", "other-server", "proxy", "variant", "mixed-results", "last-id", "failed", "length", "encoding", "duplicate", "different-page"} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			if name != "initial-boot" {
				f.files[bootPath] = secondBoot
				f.files[current] = vmID + " " + secondBoot + "\n"
			}
			if name == "missing-proof" {
				delete(f.files, consumed)
			}
			f.raw = string(page)
			f.status = 404
			f.headers = http.Header{typeHeader: {"text/html"}, "Server": {"lighttpd/1.4.67"}}
			base := f.o.transport
			f.o.transport = roundTrip(func(req *http.Request) (*http.Response, error) {
				r, e := base.RoundTrip(req)
				if e != nil {
					return nil, e
				}
				r.Proto = "HTTP/1.1"
				if f.ids == 3 && name == "last-id" {
					r.Body = io.NopCloser(strings.NewReader(strings.Repeat("f", 32)))
				}
				if f.ids == 2 && req.URL.String() == metadata+"user-data" {
					switch name {
					case "other-server":
						r.Header.Set("Server", "other")
					case "proxy":
						r.Header.Set("Via", "proxy")
					case "variant":
						r.Header.Set("Vary", "*")
					case "mixed-results":
						r.StatusCode = 200
						r.Header.Set(typeHeader, "application/octet-stream")
						r.Body = http.NoBody
						r.ContentLength = 0
					case "failed":
						return nil, errors.New("transport failed")
					case "length":
						r.ContentLength--
					case "encoding":
						r.Header.Set("Content-Encoding", "gzip")
					case "duplicate":
						r.Header.Add("Server", "lighttpd/1.4.67")
					case "different-page":
						r.Body = io.NopCloser(strings.NewReader("!" + f.raw[1:]))
					}
				}
				return r, nil
			})
			got, err := f.o.observe(t.Context(), f.data)
			want := wire.Unknown
			if name == "matched" {
				want = wire.Absent
				if f.ids != 3 {
					t.Error("missing identity reread")
				}
			}
			if err != nil || got.OriginalChannel != want {
				t.Fatalf("unexpected classification %q", got.OriginalChannel)
			}
		})
	}
}
