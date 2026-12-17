package egress_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"hanzo.ai/cloud/apps/email"
	"hanzo.ai/cloud/apps/git/forgeimport"
	"hanzo.ai/cloud/apps/provider"
	"hanzo.ai/cloud/internal/egress"
	"hanzo.ai/cloud/manifest"
	wire "hanzo.ai/cloud/sdk/egress"
)

// These run real app code, unchanged, with the plugin's default transport swapped
// for the session's, which is all a converted plugin does at start. The apps open
// no connection; the gate makes the call and records it.

func through(t *testing.T, r *rig) {
	t.Helper()
	prev := http.DefaultTransport
	http.DefaultTransport = r.rt
	t.Cleanup(func() { http.DefaultTransport = prev })
}

func TestEmailSendsThroughTheHost(t *testing.T) {
	var got atomic.Value
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.Store(r.Header.Get("Authorization") + "|" + string(b))
		w.Header().Set("X-Message-Id", "m-1")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer up.Close()
	r := newRig(t, "email", ruleFor(up))
	through(t, r)

	sg := email.NewSendGrid(map[string]string{"api-key": "SG.k", "from-email": "a@b.example", "endpoint": up.URL + "/v3/mail/send"}, []string{"c@d.example"})
	id, err := sg.SendWithID(context.Background(), "hi", "body")
	if err != nil || id != "m-1" {
		t.Fatalf("id %q err %v", id, err)
	}
	if v, _ := got.Load().(string); !strings.HasPrefix(v, "Bearer SG.k|") || !strings.Contains(v, `"hi"`) {
		t.Fatalf("upstream saw %q", v)
	}
	c := r.log.wait(t, 1)[0]
	if c.Child != "email" || c.Method != "POST" || c.Status != 202 || c.In == 0 || c.Outcome != "ok" {
		t.Fatalf("record %+v", c)
	}
	if js, _ := json.Marshal(c); strings.Contains(string(js), "SG.k") {
		t.Fatalf("record carries the key: %s", js)
	}
}

func TestEmailCannotReachWhatItIsNotGiven(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer up.Close()
	r := newRig(t, "email", egress.Rule{Hosts: []string{"api.sendgrid.com"}})
	through(t, r)
	sg := email.NewSendGrid(map[string]string{"api-key": "k", "from-email": "a@b.example", "endpoint": up.URL}, []string{"c@d.example"})
	_, err := sg.SendWithID(context.Background(), "s", "b")
	if !errors.Is(err, wire.ErrRefused) || hits.Load() != 0 {
		t.Fatalf("err %v, upstream hit %d times", err, hits.Load())
	}
}

func TestForgeImportListsThroughTheHost(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "token t0k" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Query().Get("page") != "1" {
			io.WriteString(w, `{"data":[]}`)
			return
		}
		io.WriteString(w, `{"data":[{"name":"r1","size":7,"owner":{"login":"o"}},{"name":"r2","size":9,"owner":{"login":"o"}}]}`)
	}))
	defer up.Close()
	r := newRig(t, "git", ruleFor(up))
	through(t, r)
	items, err := forgeimport.Discover(context.Background(), nil, up.URL, "t0k")
	if err != nil || len(items) != 2 || items[1].Repo != "r2" {
		t.Fatalf("%v %v", items, err)
	}
	cs := r.log.wait(t, 2) // two pages
	if cs[0].Method != "GET" || cs[0].Status != 200 || cs[0].Out == 0 {
		t.Fatalf("record %+v", cs[0])
	}
	if js, _ := json.Marshal(cs); strings.Contains(string(js), "t0k") || strings.Contains(string(js), "repos/search") {
		t.Fatalf("records carry the credential or the path: %s", js)
	}
}

func TestDriveClientReadsThroughTheHost(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gtok" {
			w.WriteHeader(401)
			return
		}
		io.WriteString(w, `{"id":"f1","name":"Docs","mimeType":"application/vnd.google-apps.folder"}`)
	}))
	defer up.Close()
	r := newRig(t, "provider", ruleFor(up))
	through(t, r)
	c := provider.NewGoogleDriveClient(up.URL+"/drive/v3", up.URL+"/upload/drive/v3", "gtok", nil)
	it, err := c.GetFolderMeta(context.Background(), "f1")
	if err != nil || it.Name != "Docs" {
		t.Fatalf("%+v %v", it, err)
	}
	if rec := r.log.wait(t, 1)[0]; rec.Child != "provider" || rec.Status != 200 {
		t.Fatalf("record %+v", rec)
	}
}

// The manifest's rows admit the real endpoints of the apps they cover, and an app
// with no row is not on the gate at all.
func TestDeclaredRowsAdmitTheRealEndpoints(t *testing.T) {
	tab := egress.Declared()
	rule, ok := tab.Rule("email")
	if !ok {
		t.Fatal("email has no row")
	}
	for _, u := range []string{"https://api.sendgrid.com/v3/mail/send", "https://email.us-east-1.amazonaws.com/v2/email/outbound-emails", "https://sns.eu-west-1.amazonaws.com/"} {
		p, _ := parse(u)
		if !rule.Permits(p) {
			t.Errorf("email may not reach %s", u)
		}
	}
	for _, u := range []string{"https://evil.example/", "http://169.254.169.254/latest/meta-data"} {
		p, _ := parse(u)
		if rule.Permits(p) {
			t.Errorf("email may reach %s", u)
		}
	}
	for _, a := range manifest.Ungated() {
		if _, ok := tab.Rule(a); ok {
			t.Errorf("%s is listed ungated and has a rule", a)
		}
	}
	if len(manifest.Ungated())+len(manifest.Egress) != len(manifest.Apps) {
		t.Fatal("every app is gated or listed as not")
	}
}

// An org that entered its own SendGrid-compatible endpoint reaches it through the
// host when its connector names that host, and no other org does.
func TestEmailCustomEndpointNeedsTheOrgsGrant(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Message-Id", "m-2")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer up.Close()
	host := strings.Split(hostOf(up), ":")[0]
	l := &log{}
	g := &egress.Gate{Policy: egress.Declared(), Upstream: plain(), Record: l, Grants: grants{"acme|email|" + host + "|POST": true}}
	s := newSession(t, g, "email")
	send := func(org string) error {
		prev := http.DefaultTransport
		http.DefaultTransport = s.Transport(org)
		defer func() { http.DefaultTransport = prev }()
		sg := email.NewSendGrid(map[string]string{"api-key": "k", "from-email": "a@b.example", "endpoint": up.URL}, []string{"c@d.example"})
		_, err := sg.SendWithID(context.Background(), "s", "b")
		return err
	}
	if err := send("acme"); err != nil {
		t.Fatalf("acme: %v", err)
	}
	if err := send("globex"); !errors.Is(err, wire.ErrRefused) {
		t.Fatalf("globex: %v", err)
	}
}
