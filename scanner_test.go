package main

import (
	"errors"
	"testing"

	dbtypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/vulnerability"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	ttypes "github.com/aquasecurity/trivy/pkg/types"
	"github.com/stretchr/testify/assert"
)

const (
	digest1 = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	digest2 = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	digest3 = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
)

func TestIncompleteArchiveErr(t *testing.T) {
	t.Parallel()

	missingBlob := "image scan failed: scan error: failed to initialize the struct from the temporary file: " +
		"file blobs/sha256/9e94bb97a736959a44b9bffeeecea3fffcb41d0ccdb940778615580cba7eede0 not found in tar"
	missingTag := "unable to open: tag git.yak-wall.ts.net/containers-mirror/adze:dev not found in tarball"

	if !incompleteArchiveErr(errors.New(missingBlob)) {
		t.Error("incompleteArchiveErr should match a missing blob error")
	}
	if incompleteArchiveErr(nil) {
		t.Error("incompleteArchiveErr should not match nil")
	}
	if incompleteArchiveErr(errors.New("no such image")) {
		t.Error("incompleteArchiveErr should not match unrelated errors")
	}
	if incompleteArchiveErr(errors.New(missingTag)) {
		t.Error("incompleteArchiveErr should not match the 'tag not found in tarball' error")
	}
}

func TestDigestFor(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		ref     string
		digests []string
		want    string
		wantOK  bool
	}{
		{
			name: "matches same repository",
			ref:  "git.yak-wall.ts.net/containers-mirror/adze:dev",
			digests: []string{
				"other.example.com/foo@" + digest1,
				"git.yak-wall.ts.net/containers-mirror/adze@" + digest2,
			},
			want:   "git.yak-wall.ts.net/containers-mirror/adze@" + digest2,
			wantOK: true,
		},
		{
			name:    "no digest for this repository",
			ref:     "git.yak-wall.ts.net/containers-mirror/adze:dev",
			digests: []string{"other.example.com/foo@" + digest1},
			wantOK:  false,
		},
		{
			name:    "matches short names after normalisation",
			ref:     "adze:dev",
			digests: []string{"adze", "docker.io/library/adze@" + digest3},
			want:    "docker.io/library/adze@" + digest3,
			wantOK:  true,
		},
		{
			name:    "unparseable reference",
			ref:     "git.yak-wall.ts.net/containers-mirror/adze:dev:extra",
			digests: []string{"git.yak-wall.ts.net/containers-mirror/adze@" + digest2},
			wantOK:  false,
		},
	}

	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				t.Parallel()
				got, ok := digestFor(tt.ref, tt.digests)
				if ok != tt.wantOK || got != tt.want {
					t.Errorf(
						"digestFor(%q, %v) = (%q, %v), want (%q, %v)",
						tt.ref,
						tt.digests,
						got,
						ok,
						tt.want,
						tt.wantOK,
					)
				}
			},
		)
	}
}

func TestImageOS(t *testing.T) {
	t.Parallel()

	assert.Equal(t, ImageOS{Support: OSSupportUnknown}, imageOS(nil))
	assert.Equal(
		t,
		ImageOS{Family: "alpine", Version: "3.99", Support: OSSupportUnknown},
		imageOS(&ftypes.OS{Family: ftypes.Alpine, Name: "3.99"}),
	)
	assert.Equal(
		t,
		ImageOS{Family: "debian", Version: "9.1", Support: OSSupportEndOfLife},
		imageOS(&ftypes.OS{Family: ftypes.Debian, Name: "9.1", Eosl: true}),
	)
}

func TestSeverity(t *testing.T) {
	t.Parallel()

	vendors := dbtypes.VendorSeverity{
		vulnerability.Debian: dbtypes.SeverityLow,
		vulnerability.RedHat: dbtypes.SeverityHigh,
	}
	detected := func(source dbtypes.SourceID, severities dbtypes.VendorSeverity) ttypes.DetectedVulnerability {
		return ttypes.DetectedVulnerability{
			SeveritySource: source,
			VendorSeverity: severities,
		}
	}

	assert.Equal(t, "LOW", severity(detected(vulnerability.Debian, vendors)), "uses the selected source")
	assert.Equal(t, "HIGH", severity(detected("", vendors)), "falls back in order of precedence")
	assert.Equal(t, "UNKNOWN", severity(detected("", nil)))
}
