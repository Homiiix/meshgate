package version

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The licences of the linked modules ask that their texts travel with the
// programs. After changing go.mod run scripts/third-party-licenses.sh.
func TestEveryModuleHasItsLicenceText(t *testing.T) {
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	texts, err := os.ReadFile("../../THIRD_PARTY_LICENSES")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`(?m)^\t(\S+ v\S+)`).FindAllStringSubmatch(string(mod), -1)
	if len(found) == 0 {
		t.Fatal("no modules found in go.mod")
	}
	for _, m := range found {
		if !strings.Contains(string(texts), "\n"+m[1]+"\n") {
			t.Errorf("THIRD_PARTY_LICENSES lacks %s; run scripts/third-party-licenses.sh", m[1])
		}
	}
}
