package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const command = "GOWORK=off GOEXPERIMENT=jsonv2 CGO_ENABLED=1 go test -mod=readonly -count=1 -json ./..."

var observationModules = []string{".", "issuer/sqlite", "examples/review"}

func testModule(pkg string) string {
	switch {
	case pkg == "example.org/review" || strings.HasPrefix(pkg, "example.org/review/"):
		return "examples/review"
	case pkg == "mission-bound-authorization/issuer/sqlite" || strings.HasPrefix(pkg, "mission-bound-authorization/issuer/sqlite/"):
		return "issuer/sqlite"
	case strings.HasPrefix(pkg, "mission-bound-authorization/"):
		return "."
	}
	return ""
}

type Receipt struct {
	Revision, Tree, Toolchain, Command, Started string
	Modules, Tests                              map[string]string
}

func metadata() (*Receipt, error) {
	tree, e := exec.Command("git", "-C", "..", "rev-parse", goPin+":go-impl").Output()
	if e != nil {
		return nil, e
	}
	version, e := exec.Command("go", "env", "GOVERSION").Output()
	return &Receipt{Revision: goPin, Tree: strings.TrimSpace(string(tree)), Toolchain: strings.TrimSpace(string(version)), Command: command, Modules: map[string]string{}, Tests: map[string]string{}}, e
}
func (r *Receipt) ingest(rd io.Reader) error {
	dec := json.NewDecoder(rd)
	for {
		var ev struct{ Package, Test, Action string }
		if e := dec.Decode(&ev); e != nil {
			if e == io.EOF {
				return nil
			}
			return e
		}
		if ev.Test != "" && (ev.Action == "pass" || ev.Action == "skip" || ev.Action == "fail") {
			key := ev.Package + "::" + ev.Test
			if _, ok := r.Tests[key]; ok {
				return fmt.Errorf("duplicate result %s", key)
			}
			r.Tests[key] = ev.Action
		}
	}
}
func observe(r *Receipt) error {
	dir, e := os.MkdirTemp("", "guide-*")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	archive, e := exec.Command("git", "-C", "..", "archive", goPin+":go-impl").Output()
	if e != nil {
		return e
	}
	unpack := exec.Command("tar", "-xf", "-", "-C", dir)
	unpack.Stdin = bytes.NewReader(archive)
	if e = unpack.Run(); e != nil {
		return e
	}
	r.Started = time.Now().UTC().Format(time.RFC3339Nano)
	for _, m := range observationModules {
		cmd := exec.Command("go", "test", "-mod=readonly", "-count=1", "-json", "./...")
		cmd.Dir = filepath.Join(dir, m)
		cmd.Env = append(os.Environ(), "GOFLAGS=", "GOWORK=off", "GOEXPERIMENT=jsonv2", "CGO_ENABLED=1", "GOTOOLCHAIN=local")
		cmd.Stderr = os.Stderr
		out, err := cmd.Output()
		r.Modules[m] = "pass"
		if err != nil {
			r.Modules[m] = "fail"
			fmt.Fprintf(os.Stderr, "%s: %v\n%s", m, err, out)
		}
		if e = r.ingest(bytes.NewReader(out)); e != nil {
			return e
		}
	}
	return nil
}
func (r *Receipt) check(want *Receipt) (bool, error) {
	if _, e := time.Parse(time.RFC3339Nano, r.Started); e != nil {
		return false, e
	}
	modules := observationModules
	// Before the external example was added we observed only the first two
	// modules. An old receipt may render a stale warning, never current results.
	if r.Revision != want.Revision && len(r.Modules) == 2 {
		modules = modules[:2]
	}
	if len(r.Modules) != len(modules) {
		return false, fmt.Errorf("expected module outcomes for %v", modules)
	}
	for _, m := range modules {
		if v := r.Modules[m]; v != "pass" && v != "fail" {
			return false, fmt.Errorf("invalid module outcome %q", v)
		}
	}
	seen := map[string]bool{}
	for k, v := range r.Tests {
		pkg, name, ok := strings.Cut(k, "::")
		m := testModule(pkg)
		if !ok || m == "" || r.Modules[m] == "" || name == "" || (v != "fail" && v != "pass" && v != "skip") {
			return false, fmt.Errorf("invalid result %q", k)
		}
		seen[m] = true
		if v == "fail" && r.Modules[m] != "fail" {
			return false, fmt.Errorf("failed test in passing module: %s", k)
		}
	}
	for m, v := range r.Modules {
		if v == "pass" && !seen[m] {
			return false, fmt.Errorf("missing results for %s", m)
		}
	}
	return r.Revision != want.Revision || r.Tree != want.Tree || r.Toolchain != want.Toolchain || r.Command != want.Command, nil
}
func writeChanged(path string, b []byte) error {
	if old, e := os.ReadFile(path); e == nil && bytes.Equal(old, b) {
		return nil
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".guide-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
func (g *Guide) attach(path string, run, explicit bool) error {
	if path == "-" {
		if run {
			return fmt.Errorf("-observe requires a receipt file")
		}
		return nil
	}
	want, e := metadata()
	if e != nil {
		return e
	}
	var r Receipt
	if run {
		r = *want
		if e = observe(&r); e != nil {
			return e
		}
	} else {
		data, e := os.ReadFile(path)
		if os.IsNotExist(e) && !explicit {
			return nil
		}
		if e != nil {
			return e
		}
		if e = json.Unmarshal(data, &r); e != nil {
			return e
		}
	}
	g.Stale, e = r.check(want)
	if e != nil {
		return e
	}
	if run {
		b, e := json.MarshalIndent(r, "", "  ")
		if e != nil {
			return e
		}
		if e = writeChanged(path, b); e != nil {
			return e
		}
	}
	g.Run = &r
	return nil
}
