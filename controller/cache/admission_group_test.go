package cache

import (
	"strings"
	"testing"

	admission "github.com/neuvector/neuvector/controller/nvk8sapi/nvvalidatewebhookcfg/admission"
	"github.com/neuvector/neuvector/share"
)

func TestAdmissionGroupIDZero(t *testing.T) {
	const digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	zero, nonzero := int64(0), int64(1000)
	for _, tc := range []struct {
		name    string
		change  func(*admission.AdmContainerInfo, *admission.ScannedImageSummary)
		want    bool
		message string
	}{
		{"image supplementary group", nil, true, "would start"},
		{"safe control", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) {
			s.ImageGroupIdentity.RootGroupMembers = nil
		}, false, ""},
		{"primary GID from image config", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) {
			s.ImageGroupIdentity.ConfigUser = "node:root"
			s.ImageGroupIdentity.RootGroupMembers = nil
		}, true, "would start"},
		{"primary GID from passwd", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) {
			s.ImageGroupIdentity.Users[0].GID = 0
			s.ImageGroupIdentity.RootGroupMembers = nil
		}, true, "would start"},
		{"runtime can use passwd GID despite image USER group", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) {
			s.ImageGroupIdentity.ConfigUser = "node:1000"
			s.ImageGroupIdentity.Users[0].GID = 0
			s.ImageGroupIdentity.RootGroupMembers = nil
		}, true, "would start"},
		{"UID override", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) { c.RunAsUser = 1200 }, false, ""},
		{"explicit primary GID zero", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) { c.RunAsGroup = &zero }, true, "would start"},
		{"explicit fsGroup zero under Strict", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) {
			c.FSGroup, c.RunAsGroup, c.StrictSupplementalGroups = &zero, &nonzero, true
		}, true, "would start"},
		{"explicit supplemental GID zero under Strict", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) {
			c.SupplementalGroups, c.RunAsGroup, c.StrictSupplementalGroups = []int64{0}, &nonzero, true
		}, true, "would start"},
		{"Strict suppresses image memberships", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) {
			c.RunAsGroup, c.StrictSupplementalGroups = &nonzero, true
		}, false, ""},
		{"nonzero primary GID does not suppress Merge", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) { c.RunAsGroup = &nonzero }, true, "would start"},
		{"old scan is unknown", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) { s.ImageGroupIdentity = nil }, true, "Cannot verify"},
		{"unscanned is unknown", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) {
			*s = admission.ScannedImageSummary{}
		}, true, "Cannot verify"},
		{"mutable tag is unknown", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) {
			c.Image = "registry.example/repo:latest"
		}, true, "Cannot verify"},
		{"different digest is unknown", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) {
			s.ImageGroupIdentity.ManifestDigest = "sha256:" + strings.Repeat("b", 64)
		}, true, "Cannot verify"},
		{"init containers are checked", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) {
			c.Type = admission.K8sInitContainer
		}, true, "would start"},
		{"ephemeral containers are checked", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) {
			c.Type = admission.K8SEphemeralContainer
		}, true, "would start"},
		{"explicit Windows skipped", func(c *admission.AdmContainerInfo, s *admission.ScannedImageSummary) { c.Windows = true }, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			criteria := []*share.CLUSAdmRuleCriterion{{Name: "runsWithGroupIdZero", Op: share.CriteriaOpEqual, Value: "true"}}
			c := &admission.AdmContainerInfo{RunAsUser: -1, Image: "registry.example/repo@" + digest}
			scan := &admission.ScannedImageSummary{Scanned: true, Digest: digest, ImageGroupIdentity: &share.ImageGroupIdentity{
				ManifestDigest: digest, ConfigUser: "node",
				Users:          []*share.ImageUser{{Name: "node", UID: 1000, GID: 1000}, {Name: "other", UID: 1200, GID: 1200}},
				RootGroupNames: []string{"root"}, RootGroupMembers: []string{"node"},
			}}
			if tc.change != nil {
				tc.change(c, scan)
			}
			obj := &admission.AdmResObject{Namespace: "protected"}
			matched, _ := isAdmissionRuleMet(obj, c, scan, criteria, false, nil, 0)
			if matched != tc.want {
				t.Fatalf("matched = %v, want %v", matched, tc.want)
			}
			if matched {
				if message := fillDenyMessageFromRule(c, &share.CLUSAdmissionRule{Criteria: criteria}, scan); !strings.Contains(message, tc.message) {
					t.Fatalf("reason = %q, want %q", message, tc.message)
				}
				criteria = append(criteria, &share.CLUSAdmRuleCriterion{Name: share.CriteriaKeyNamespace, Op: share.CriteriaOpEqual, Value: "not-protected"})
				if matched, _ := isAdmissionRuleMet(obj, c, scan, criteria, false, nil, 0); matched {
					t.Fatal("the GID 0 deny ignored namespace scope")
				}
			}
		})
	}
}
