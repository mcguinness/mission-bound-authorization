package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestAddresses(t *testing.T) {
	for _, c := range []struct{ via, ip, want string }{
		{"local", "192.168.1.1", "127.0.0.1"},
		{"lan", "192.168.1.1", "192.168.1.1"},
		{"lan", "0.0.0.0", ""}, {"lan", "8.8.8.8", ""}, {"lan", "::", ""}, {"lan", "100.65.1.2", ""}, {"other", "", ""},
	} {
		addr, e := address(c.via, c.ip)
		if (c.want == "") != (e != nil) || e == nil && addr.String() != c.want {
			t.Fatalf("%v: %v %v", c, addr, e)
		}
	}
	for _, bad := range []string{"bad", `{"BackendState":"Stopped","TailscaleIPs":["100.66.2.3"]}`, `{"BackendState":"Running","TailscaleIPs":["192.168.1.1"]}`} {
		if _, e := tailIP([]byte(bad)); e == nil {
			t.Fatal(bad)
		}
	}
	addr, e := tailIP([]byte(`{"BackendState":"Running","TailscaleIPs":["::1","100.88.2.3"]}`))
	if e != nil || addr.String() != "100.88.2.3" {
		t.Fatal(addr, e)
	}
}

func TestPage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "index.html")
	handler := page(path)
	check := func(method, url string, status int, body string) {
		t.Helper()
		res := httptest.NewRecorder()
		handler(res, httptest.NewRequest(method, url, nil))
		if res.Code != status || status == 200 && (res.Body.String() != body || res.Header().Get("Cache-Control") != "no-store") {
			t.Fatalf("%s %s: %d %q", method, url, res.Code, res.Body.String())
		}
	}
	check("GET", "/", 404, "")
	for _, body := range []string{"first", "refreshed"} {
		if e := os.WriteFile(path, []byte(body), 0600); e != nil {
			t.Fatal(e)
		}
		check("GET", "/", 200, body)
		check("GET", "/index.html?reload", 200, body)
		check("HEAD", "/", 200, "")
	}
	for _, url := range []string{"/runs.json", "/../README.md", "/%2e%2e/.git/config", "/index.html/", "/page.html"} {
		check("GET", url, 404, "")
	}
	check("POST", "/", 405, "")
	hidden := filepath.Join(dir, "other")
	if e := os.Rename(path, hidden); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(hidden, path); e != nil {
		t.Fatal(e)
	}
	check("GET", "/", 404, "")
}
