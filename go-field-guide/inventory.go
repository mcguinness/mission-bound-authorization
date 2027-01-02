package main

import (
	"archive/tar"
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os/exec"
	"strings"
)

type GoFile struct {
	Path, Code, Package, Kind string
	Names                     map[string]int
}

// Include the pinned port as a reading index. File presence never creates
// a verified edge or a conformance claim.
func inventory() ([]GoFile, error) {
	raw, err := exec.Command("git", "-C", "..", "archive", goPin, "go-impl").Output()
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(bytes.NewReader(raw))
	var out []GoFile
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if !strings.HasSuffix(h.Name, ".go") {
			continue
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		fs := token.NewFileSet()
		f, err := parser.ParseFile(fs, h.Name, b, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		s := GoFile{h.Name, string(b), f.Name.Name, "Implementation", map[string]int{}}
		if strings.HasSuffix(h.Name, "_test.go") {
			s.Kind = "Test only"
		} else if strings.Contains(h.Name, "/internal/") {
			s.Kind = "Internal package"
		}
		for _, d := range f.Decls {
			name := ""
			switch v := d.(type) {
			case *ast.FuncDecl:
				name = v.Name.Name
				if v.Recv != nil {
					t := v.Recv.List[0].Type
					name = strings.TrimPrefix(string(b[fs.Position(t.Pos()).Offset:fs.Position(t.End()).Offset]), "*") + "." + name
				}
			case *ast.GenDecl:
				for _, spec := range v.Specs {
					switch x := spec.(type) {
					case *ast.TypeSpec:
						s.Names[x.Name.Name] = fs.Position(x.Pos()).Line
					case *ast.ValueSpec:
						for _, id := range x.Names {
							s.Names[id.Name] = fs.Position(id.Pos()).Line
						}
					}
				}
			}
			if name != "" {
				s.Names[name] = fs.Position(d.Pos()).Line
			}
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("missing Go source archive")
	}
	return out, nil
}
