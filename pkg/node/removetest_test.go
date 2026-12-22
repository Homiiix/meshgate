package node

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
)

// The server itself decides whether a tunnel is the test tunnel the hub means.
func TestRemoveTest(t *testing.T) {
	const token = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	test := catalog.TunnelConfig{Name: "tr-abcde", Role: "iran", Method: "vti", LocalIP: "192.0.2.1", RemoteIP: "192.0.2.2", Token: token}
	office := catalog.TunnelConfig{Name: "office", Role: "iran", Method: "xfrm-ipsec", LocalIP: "192.0.2.1", RemoteIP: "192.0.2.2"}
	backup := office
	backup.Method, backup.BackupMethod = "wireguard", "xfrm-ipsec"
	ours := control.RemoveTestPayload{Name: "tr-abcde", ID: control.TestID(token), Method: "vti"}
	byOwner := control.RemoveTestPayload{Name: "tr-abcde"}
	for name, c := range map[string]struct {
		change  func(st *catalog.Store)
		ask     control.RemoveTestPayload
		kept    string
		refused string
	}{
		"removed":        {ask: ours},
		"by the owner":   {ask: byOwner},
		"another secret": {ask: ours, kept: "secret", change: func(st *catalog.Store) { st.Tunnels[0].Token = strings.Repeat("ab", 32) }},
		"another method": {ask: ours, kept: "gre", change: func(st *catalog.Store) { st.Tunnels[0].Method = "gre" }},
		"given a backup": {ask: ours, kept: "backup", change: func(st *catalog.Store) { st.Tunnels[0].BackupMethod = "gre" }},
		"in a group": {ask: ours, kept: "group", change: func(st *catalog.Store) {
			st.Groups = []catalog.Group{{Name: "g", Members: []catalog.GroupMember{{Tunnel: "tr-abcde"}}}}
		}},
		"next to IPsec":        {ask: ours, refused: "office", change: func(st *catalog.Store) { st.Tunnels = append(st.Tunnels, office) }},
		"next to a backup":     {ask: ours, refused: "office", change: func(st *catalog.Store) { st.Tunnels = append(st.Tunnels, backup) }},
		"by the owner, IPsec":  {ask: byOwner, refused: "office", change: func(st *catalog.Store) { st.Tunnels = append(st.Tunnels, office) }},
		"replaced, next to it": {ask: ours, kept: "secret", change: func(st *catalog.Store) { st.Tunnels[0].Token = ""; st.Tunnels = append(st.Tunnels, office) }},
	} {
		t.Run(name, func(t *testing.T) {
			ex := addonExec(t, test)
			st, err := ex.store()
			if err != nil {
				t.Fatal(err)
			}
			if c.change != nil {
				c.change(st)
				if err := st.Save(); err != nil {
					t.Fatal(err)
				}
			}
			r := execute(context.Background(), ex, control.Envelope{OpID: "1", Action: control.ActRemoveTest, Payload: control.MustJSON(c.ask)})
			res := string(r.Result)
			if r.OK != (c.refused == "") || !strings.Contains(r.Error, c.refused) || strings.Contains(res, "kept") != (c.kept != "") || !strings.Contains(res, c.kept) {
				t.Fatalf("%+v %s", r, res)
			}
			if _, _, err := ex.find("tr-abcde"); (err != nil) != (c.kept == "" && c.refused == "") {
				t.Fatalf("still there: %v", err == nil)
			}
		})
	}

	ex := addonExec(t, test)
	if res, err := ex.RemoveTest(control.RemoveTestPayload{Name: "gone", ID: ours.ID}); err != nil || res.Kept != "" {
		t.Errorf("a tunnel that is gone: %+v %v", res, err)
	}
	if err := os.WriteFile(filepath.Join(ex.StoreDir, "state.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ex.RemoveTest(ours); err == nil {
		t.Error("removed without knowing the other tunnels")
	}
	type old struct{ Executor }
	if r := execute(context.Background(), old{ex}, control.Envelope{Action: control.ActRemoveTest}); r.OK || !strings.HasPrefix(r.Error, "unsupported action") {
		t.Errorf("an executor that cannot check: %+v", r)
	}
}

// A test's import never replaces a tunnel, not even one to the same server.
func TestFreshImportRefusesATakenName(t *testing.T) {
	mine := catalog.TunnelConfig{Name: "tr-abcde", Role: "kharej", Method: "gre", LocalIP: "192.0.2.2", RemoteIP: "192.0.2.1", Token: strings.Repeat("ab", 32)}
	ex := addonExec(t, mine)
	link, err := catalog.EncodeSetupLink(catalog.TunnelConfig{Name: "tr-abcde", Role: "iran", Method: "tcp", LocalIP: "192.0.2.1", RemoteIP: "192.0.2.2", Token: strings.Repeat("cd", 32)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ex.Import(control.ImportPayload{Link: link, RemoteIP: "192.0.2.1", Fresh: true}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("err = %v", err)
	}
	if _, tc, err := ex.find("tr-abcde"); err != nil || tc.Token != mine.Token {
		t.Fatalf("%v %+v", err, tc)
	}
}
