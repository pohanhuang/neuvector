package cache

import (
	"slices"
	"strconv"
	"strings"

	admission "github.com/neuvector/neuvector/controller/nvk8sapi/nvvalidatewebhookcfg/admission"
	"github.com/neuvector/neuvector/share"
	"github.com/opencontainers/go-digest"
)

// groupIDZero returns the deny reason, or an empty string for a verified nonmatch.
func groupIDZero(c *admission.AdmContainerInfo, scan *admission.ScannedImageSummary) string {
	if c.Windows {
		return ""
	}
	const found = "The container would start with Linux group ID 0."
	const unknown = "Cannot verify startup group membership; pin a Linux image manifest digest and scan or rescan that image."
	if c.RunAsGroup != nil && *c.RunAsGroup == 0 || c.FSGroup != nil && *c.FSGroup == 0 || slices.Contains(c.SupplementalGroups, 0) {
		return found
	}

	_, requested, pinned := strings.CutLast(c.Image, "@")
	if !pinned {
		return unknown
	}
	ref := digest.Digest(requested)
	if ref.Validate() != nil || ref.Algorithm() != digest.SHA256 || scan == nil || !scan.Scanned || scan.Digest != requested ||
		scan.ImageGroupIdentity == nil || scan.ImageGroupIdentity.ManifestDigest != requested {
		return unknown
	}
	identity := scan.ImageGroupIdentity
	user, group, hasGroup := strings.Cut(identity.ConfigUser, ":")
	if c.RunAsUser >= 0 {
		user, hasGroup = strconv.FormatInt(c.RunAsUser, 10), false
	} else if identity.ConfigUser == "" {
		user = "0" // runtime default
	}
	uid, uidErr := strconv.ParseInt(user, 10, 32)
	if user == "" || strings.Contains(group, ":") || hasGroup && group == "" {
		return unknown
	}
	var account *share.ImageUser
	for _, candidate := range identity.Users {
		if candidate != nil && (uidErr == nil && candidate.UID == uid || uidErr != nil && candidate.Name == user) {
			account = candidate
			break
		}
	}
	if account == nil && uidErr != nil {
		return unknown
	}
	if c.RunAsGroup == nil {
		if hasGroup {
			gid, err := strconv.ParseInt(group, 10, 32)
			if err == nil && gid == 0 || err != nil && slices.Contains(identity.RootGroupNames, group) {
				return found
			}
		}
		// Kubelet can send the image user through CRI without its image-config
		// group. Check the passwd GID as well, or the default 0 for an unmapped UID.
		if identity.ConfigUser == "" && c.RunAsUser < 0 || account == nil || account.GID == 0 {
			return found
		}
	}
	if !c.StrictSupplementalGroups && account != nil && slices.Contains(identity.RootGroupMembers, account.Name) {
		return found
	}
	return ""
}
