package main

import (
	"bytes"

	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"html/template"
	"log"
	"os"
	"os/exec"

	"strings"
)

const goPin = "b22983835f01ce1cfb27f157a4d6af1b442db646"
const draftPin = "6501e3606eb1cda009f83fe0b79cf004673ff973"

//go:embed page.html
var page string

//go:embed guide.css
var css string

//go:embed guide.js
var js string

//go:embed explorer.js
var explorer string

type Source struct {
	Path, Kind, Code  string
	Line, End         int
	Package, Receiver string
}
type Rule struct {
	ID, Spec, Anchor, Text, Role, Strength string
	Applicability                          struct{ Kind string }
	Reading, Revision, Context             string
	Line                                   int
}

type Guide struct {
	Progress             Progress
	Drift                []Comparison
	Run                  *Receipt
	Stale                bool
	Comparisons          json.RawMessage
	Coverage             []Obligation
	Books                map[string]Book
	Requirements         []Requirement
	Files                []GoFile
	Protocol             []Interaction
	Flows                []Flow
	Links                map[string][]string
	Sections             []Section
	Constants            string
	FrozenTS, ReviewedTS string
	Journey              Journey
	Incoming, Outgoing   map[string][]Edge
	StepsBySource        map[string][]int
	ByRequirement        map[string]string
	Go, Draft, Goal      string
	Cases                []Case
	Sources              map[string]Source
	Rules                map[string]Rule
}

func read(pin, path string) ([]byte, error) {
	b, err := exec.Command("git", "show", pin+":"+path).Output()
	if err != nil {
		return nil, fmt.Errorf("read %s:%s: %w", pin, path, err)
	}
	return b, nil
}

func resolve(path string, b []byte, name string) (Source, error) {
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, path, b, parser.SkipObjectResolution)
	if err != nil {
		return Source{}, err
	}
	var result Source
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		id := fn.Name.Name
		receiver := ""
		if fn.Recv != nil {
			t := fn.Recv.List[0].Type
			if ptr, ok := t.(*ast.StarExpr); ok {
				t = ptr.X
			}
			receiver = string(b[fs.Position(t.Pos()).Offset:fs.Position(t.End()).Offset])
			id = receiver + "." + id
		}
		if id != name {
			continue
		}
		if result.Line != 0 {
			return Source{}, fmt.Errorf("ambiguous %s in %s", name, path)
		}
		kind := "Private implementation"
		if strings.HasSuffix(path, "_test.go") {
			kind = "Test only"
		} else if fn.Name.IsExported() && !strings.Contains(path, "/internal/") {
			kind = "Public API"
		}
		start := fs.Position(fn.Pos())
		end := fs.Position(fn.End())
		result = Source{Path: path, Kind: kind, Code: string(b[start.Offset:end.Offset]), Line: start.Line, End: end.Line, Package: f.Name.Name, Receiver: receiver}
	}
	if result.Line == 0 {
		return Source{}, fmt.Errorf("missing %s in %s", name, path)
	}
	return result, nil
}

func locate(doc, anchor, excerpt string) (int, error) {
	lines := strings.Split(doc, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "#") || !strings.HasSuffix(line, "{#"+anchor+"}") {
			continue
		}
		end := i + 1
		for end < len(lines) && !strings.HasPrefix(lines[end], "#") {
			end++
		}
		if strings.Contains(strings.Join(strings.Fields(strings.Join(lines[i:end], " ")), " "), excerpt) {
			return i + 1, nil
		}
	}
	return 0, fmt.Errorf("missing clause at #%s", anchor)
}

func (g *Guide) rules() (map[string]Rule, error) {
	var ledger struct {
		Source struct {
			Specs map[string]SpecPin
		}
		Requirements []Requirement
	}
	b, err := read(draftPin, "conformance-manifest.json")
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(b, &ledger); err != nil {
		return nil, err
	}
	docs, err := g.library(ledger.Source.Specs, ledger.Requirements)
	if err != nil {
		return nil, err
	}
	wanted := map[string]string{
		"core.submission.proposal-checks-before-evidence":          "submissionAdmission.validateEntry",
		"core.authority-proposal.same-type-subset-under-narrowing": "pairHost.checkCandidate",
		"resource-access.subset.exact-under-exact-literal":         "resourcePairRules.contains",
	}
	out := map[string]Rule{}
	for _, row := range ledger.Requirements {
		r := Rule{ID: row.ID, Anchor: row.Anchor, Spec: row.Spec, Text: row.Text, Role: row.Role, Strength: row.Strength}
		if err := json.Unmarshal(row.Applicability, &r.Applicability); err != nil {
			return nil, err
		}
		key, ok := wanted[r.ID]
		if !ok {
			continue
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("duplicate requirement %s", r.ID)
		}
		pin := ledger.Source.Specs[r.Spec]
		doc := docs[r.Spec]
		r.Revision = pin.Revision
		r.Reading = r.Anchor
		if r.Anchor == "authority-proposal" {
			r.Reading = "proposal-derivation"
		}
		r.Line, err = locate(string(doc), r.Reading, r.Text)
		if err != nil {
			return nil, err
		}
		if r.Anchor != r.Reading {
			parent, err := locate(string(doc), r.Anchor, "")
			if err != nil || parent >= r.Line {
				return nil, fmt.Errorf("missing parent #%s", r.Anchor)
			}
			for _, line := range strings.Split(string(doc), "\n")[parent : r.Line-1] {
				if strings.HasPrefix(line, "## ") || strings.HasPrefix(line, "# ") {
					return nil, fmt.Errorf("clause outside #%s", r.Anchor)
				}
			}
		}
		for _, s := range g.Sections {
			if s.Spec == r.Spec && s.Line == r.Line {
				r.Context = s.Body
			}
		}
		if !strings.Contains(strings.Join(strings.Fields(r.Context), " "), r.Text) {
			return nil, fmt.Errorf("missing section for %s", r.ID)
		}
		out[key] = r
	}
	if len(out) != len(wanted) {
		return nil, fmt.Errorf("missing regional requirement")
	}
	return out, nil
}

func fixtureGoal(b []byte) (string, error) {
	var f struct {
		Intent struct {
			Goal    string
			Targets []string `json:"target_resources"`
		}
		Proposal []struct {
			Type, Resource string
			Actions        []string
		}
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return "", err
	}
	if len(f.Intent.Targets) != 2 || len(f.Proposal) != 2 {
		return "", fmt.Errorf("expected two targets and proposals")
	}
	regions := []string{"east", "west"}
	for i, p := range f.Proposal {
		if p.Resource != f.Intent.Targets[i] || p.Resource != "https://ops.example/infrastructure/"+regions[i] || p.Type != "mission_resource_access" || len(p.Actions) != 1 || p.Actions[0] != "inspect" {
			return "", fmt.Errorf("unexpected proposal %d", i)
		}
	}
	return f.Intent.Goal, nil
}

func collect() (Guide, error) {
	g := Guide{FrozenTS: "0788b4dc172b817c8677b4ebc8c6fbcebb4e7945", ReviewedTS: "d6ba390c848e77091c9781eb44a5d47a00c62105", Go: goPin, Draft: draftPin, Sources: map[string]Source{}}
	fixture := "go-impl/interop/regions.json"
	b, err := read(goPin, fixture)
	if err != nil {
		return g, err
	}
	g.Goal, err = fixtureGoal(b)
	if err != nil {
		return g, err
	}
	g.Sources["regions.json"] = Source{Path: fixture, Kind: "Fixture", Code: string(b), Line: 1, End: strings.Count(strings.TrimSpace(string(b)), "\n") + 1}
	for file, names := range map[string][]string{
		"core/parse":                 {"ParseStrict"},
		"core/anchors":               {"ComputeAnchor"},
		"issuer/sqlite/sqlite":       {"Open"},
		"issuer/regions_test":        {"TestRegionalSubmission"},
		"issuer/submission":          {"NewWithSubmissions", "Issuer.Submit", "Issuer.Submission", "Submissions.Submit", "Submissions.Submission"},
		"issuer/pending":             {"Submissions.admitPending", "Submissions.lookupPending"},
		"kernel/intent":              {"ParseMissionIntent", "parseMissionIntent"},
		"kernel/submission":          {"CompileSubmission", "SubmissionAdmission.Validate", "submissionAdmission.validate", "submissionAdmission.validateEntry", "checkSubmissionTarget"},
		"kernel/submission_test":     {"TestSubmissionPayment", "checkSubmission"},
		"kernel/regions_test":        {"TestRegionalDerivation", "regionalBound", "regionalRequest"},
		"kernel/regions_export_test": {"DeriveRegions", "deriveRegionalCandidates"},
		"kernel/pair":                {"pairHost.deriveWithPolicy", "pairHost.derivePair", "pairHost.checkCandidate"},
		"kernel/resource_pair":       {"resourcePairRules.contains", "resourcePairRules.intersect"},
	} {
		path := "go-impl/" + file + ".go"
		b, err := read(goPin, path)
		if err != nil {
			return g, err
		}
		if file == "kernel/regions_test" {
			g.Constants, err = regionalConstants(b)
			if err != nil {
				return g, err
			}
		}
		for _, name := range names {
			if _, exists := g.Sources[name]; exists {
				return g, fmt.Errorf("ambiguous source key %s", name)
			}
			s, err := resolve(path, b, name)
			if err != nil {
				return g, err
			}
			g.Sources[name] = s
		}
	}
	g.Cases, err = cases(g.Sources["TestRegionalDerivation"])
	if err != nil {
		return g, err
	}
	g.Rules, err = g.rules()
	if err != nil {
		return g, err
	}
	if err = g.loadFlows(); err != nil {
		return g, err
	}
	if err = g.loadJourney(); err != nil {
		return g, err
	}
	if err = g.protocol(); err != nil {
		return g, err
	}
	if g.Comparisons, err = read(goPin, "go-impl/interop/derivation.json"); err != nil {
		return g, err
	}
	if err = g.coverage(); err != nil {
		return g, err
	}
	if err = g.progress(); err != nil {
		return g, err
	}
	g.Files, err = inventory()
	return g, err
}

func render(g Guide) ([]byte, error) {
	t, err := template.New("guide").Parse(page)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	// Only the two embedded application assets are trusted. html/template
	// serializes the guide as JSON in script context, including Go source.
	err = t.Execute(&b, struct {
		Data Guide
		CSS  template.CSS
		JS   template.JS
	}{g, template.CSS(css), template.JS(explorer + "\n" + js)})
	return b.Bytes(), err
}

func build() (Guide, error) {
	g, err := collect()
	if err != nil {
		return g, err
	}
	return g, verify(g)
}

func main() {
	candidate := flag.Bool("review", false, "print candidate fingerprints without building the guide")
	run := flag.Bool("observe", false, "test all modules in an isolated pinned export")
	path := flag.String("runs", "runs.json", "receipt path or - for expected results only")
	port := flag.String("port", "HEAD", "Go comparison revision")
	reference := flag.String("reference", "origin/main", "TypeScript comparison revision")
	drafts := flag.String("drafts", "origin/main", "draft comparison revision")
	report := flag.Bool("drift", false, "print comparison JSON without replacing the guide")
	flag.Parse()
	explicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "runs" {
			explicit = true
		}
	})
	if *candidate {
		g, err := collect()
		if err != nil {
			log.Fatal(err)
		}
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(fingerprints(g)); err != nil {
			log.Fatal(err)
		}
		return
	}
	g, err := build()
	if err != nil {
		log.Fatal(err)
	}
	if err = g.drift(*port, *reference, *drafts); err != nil {
		log.Fatal(err)
	}
	if *report {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err = enc.Encode(g.Drift); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err = g.attach(*path, *run, explicit); err != nil {
		log.Fatal(err)
	}
	b, err := render(g)
	if err != nil {
		log.Fatal(err)
	}
	if err = writeChanged("index.html", b); err != nil {
		log.Fatal(err)
	}
	if g.Run != nil {
		for _, result := range g.Run.Modules {
			if g.Stale || result == "fail" {
				log.Fatal("stale or failed observations, see Runs")
			}
		}
	}
}
