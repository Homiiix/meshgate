package hub

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"meshgate/pkg/version"
)

// How long a GitHub release check is reused. The dashboard asks the hub, so
// GitHub is contacted at most a few times an hour.
const (
	versionCacheTTL    = 30 * time.Minute
	versionErrorTTL    = 2 * time.Minute
	versionCheckWindow = 4 * time.Second
)

// VersionStatus is the hub's own version and the latest GitHub release.
type VersionStatus struct {
	Current         string    `json:"current"`
	Latest          string    `json:"latest"`
	UpdateAvailable bool      `json:"update_available"`
	URL             string    `json:"url,omitempty"`
	CheckedAt       time.Time `json:"checked_at"`
	Error           string    `json:"error,omitempty"`
}

// fetchLatestRelease asks GitHub for the latest stable release tag and page.
// It is a variable so tests can answer without the network.
var fetchLatestRelease = func() (tag, htmlURL string, err error) {
	client := &http.Client{Timeout: versionCheckWindow}
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/repos/"+version.RepoSlug+"/releases/latest", nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "meshgate-hub")
	req.Header.Set("Accept", "application/vnd.github+json")
	res, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", "", &releaseHTTPError{status: res.StatusCode}
	}
	var out struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&out); err != nil {
		return "", "", err
	}
	return strings.TrimSpace(out.TagName), strings.TrimSpace(out.HTMLURL), nil
}

type releaseHTTPError struct{ status int }

func (e *releaseHTTPError) Error() string {
	return "GitHub release API status " + strconv.Itoa(e.status)
}

type semver struct {
	nums [3]int
	pre  string
}

func parseSemver(s string) (semver, bool) {
	var out semver
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i] // build metadata is ignored
	}
	if i := strings.IndexByte(s, '-'); i >= 0 {
		out.pre, s = s[i+1:], s[:i]
	}
	fields := strings.Split(s, ".")
	if len(fields) != 3 {
		return out, false
	}
	for i, field := range fields {
		n, err := strconv.Atoi(field)
		if err != nil || n < 0 {
			return out, false
		}
		out.nums[i] = n
	}
	return out, true
}

// newerVersion reports whether latest is a later release than current. A
// final release is newer than a pre-release of the same version.
func newerVersion(latest, current string) bool {
	l, okL := parseSemver(latest)
	c, okC := parseSemver(current)
	if !okL || !okC {
		return false
	}
	for i := range l.nums {
		if l.nums[i] != c.nums[i] {
			return l.nums[i] > c.nums[i]
		}
	}
	if l.pre == c.pre {
		return false
	}
	if l.pre == "" {
		return true // 2.5.0 is newer than 2.5.0-rc1
	}
	if c.pre == "" {
		return false
	}
	return l.pre > c.pre // two pre-releases: simple order (rc2 after rc1)
}

// VersionStatus returns the hub's version and whether GitHub has a newer
// release. The answer is cached; force asks GitHub again.
func (h *Hub) VersionStatus(force bool) VersionStatus {
	h.vmu.Lock()
	defer h.vmu.Unlock()
	ttl := versionCacheTTL
	if h.versionCached.Error != "" {
		ttl = versionErrorTTL
	}
	if !force && !h.versionChecked.IsZero() && time.Since(h.versionChecked) < ttl {
		return h.versionCached
	}
	out := VersionStatus{Current: version.Version, CheckedAt: time.Now()}
	tag, url, err := fetchLatestRelease()
	if err != nil {
		out.Error = err.Error()
	} else {
		out.Latest = strings.TrimPrefix(tag, "v")
		if strings.HasPrefix(url, "https://github.com/") {
			out.URL = url
		}
		out.UpdateAvailable = newerVersion(out.Latest, out.Current)
	}
	h.versionCached = out
	h.versionChecked = time.Now()
	return out
}
