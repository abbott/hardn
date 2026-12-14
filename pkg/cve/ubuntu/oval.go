package ubuntu

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/cve/deb"
)

// The namespaces of the file's root and sections.
const (
	nsDefs   = "http://oval.mitre.org/XMLSchema/oval-definitions-5"
	nsCommon = "http://oval.mitre.org/XMLSchema/oval-common-5"
	nsLinux  = nsDefs + "#linux"
	nsInd    = nsDefs + "#independent"
	nsUnix   = nsDefs + "#unix"
)

var (
	defID    = regexp.MustCompile(`^oval:com\.ubuntu\.([a-z]{3,16}):def:[0-9]+$`)
	cveID    = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	priority = regexp.MustCompile(`^[a-z]{1,16}$`)
	// pkgName is a package name as dpkg allows it.
	pkgName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)

	// pkgCriterion is the one package form: CVE, source, series, note.
	pkgCriterion = regexp.MustCompile(`^\((CVE-[0-9]{4}-[0-9]{4,})\) (\S+) package in ([a-z]+) was vulnerable but has been fixed \(note: '([^'\s]+)'\)\.$`)
	// cvePrefix is any comment naming its CVE first, the form of every
	// package criterion in Canonical's OVAL files.
	cvePrefix = regexp.MustCompile(`^\((CVE-[0-9]{4}-[0-9]{4,})\) `)
	// kernelFixed is a kernel pair's second comment: source, series, note.
	kernelFixed = regexp.MustCompile(`^'([^']+)' kernel in ([a-z]+) was vulnerable but has been fixed \(note: '([^'\s]+)'\)\.$`)
)

// The timestamp's layout: the file names no zone.
const stampLayout = "2006-01-02T15:04:05"

// Elements as decoded. Struct tags match any namespace; the sections' own
// elements are checked by name and namespace where they are dispatched.
type (
	xGenerator struct {
		Timestamps []string `xml:"timestamp"`
	}
	xDefinition struct {
		ID       string      `xml:"id,attr"`
		Class    string      `xml:"class,attr"`
		Metadata []xMetadata `xml:"metadata"`
		Criteria []xCriteria `xml:"criteria"`
	}
	xMetadata struct {
		Titles   []string     `xml:"title"`
		Refs     []xReference `xml:"reference"`
		Advisory []xAdvisory  `xml:"advisory"`
	}
	xReference struct {
		Source string `xml:"source,attr"`
		RefID  string `xml:"ref_id,attr"`
	}
	xAdvisory struct {
		CVEs []xCVE `xml:"cve"`
	}
	xCVE struct {
		ID       string `xml:",chardata"`
		Priority string `xml:"priority,attr"`
		TestRef  string `xml:"test_ref,attr"`
	}
	xCriteria struct {
		Operator  string        `xml:"operator,attr"`
		Negate    string        `xml:"negate,attr"`
		Extends   []xExtend     `xml:"extend_definition"`
		Criteria  []xCriteria   `xml:"criteria"`
		Criterion []xCriterion  `xml:"criterion"`
		Other     []xAnyElement `xml:",any"`
	}
	xExtend struct {
		Ref        string `xml:"definition_ref,attr"`
		Applicable string `xml:"applicability_check,attr"`
		Negate     string `xml:"negate,attr"`
	}
	xCriterion struct {
		TestRef string `xml:"test_ref,attr"`
		Comment string `xml:"comment,attr"`
		Negate  string `xml:"negate,attr"`
	}
	xAnyElement struct {
		XMLName xml.Name
	}
	xTest struct {
		ID             string        `xml:"id,attr"`
		Check          string        `xml:"check,attr"`
		CheckExistence string        `xml:"check_existence,attr"`
		StateOperator  string        `xml:"state_operator,attr"`
		Objects        []xRef        `xml:"object"`
		States         []xRef        `xml:"state"`
		Other          []xAnyElement `xml:",any"`
	}
	xRef struct {
		Object string `xml:"object_ref,attr"`
		State  string `xml:"state_ref,attr"`
	}
	xObject struct {
		ID      string        `xml:"id,attr"`
		Names   []xValue      `xml:"name"`
		VarRefs []string      `xml:"var_ref"`
		Other   []xAnyElement `xml:",any"`
	}
	xState struct {
		ID        string        `xml:"id,attr"`
		Operator  string        `xml:"operator,attr"`
		EVR       []xValue      `xml:"evr"`
		Value     []xValue      `xml:"value"`
		OSRelease []xValue      `xml:"os_release"`
		Other     []xAnyElement `xml:",any"`
	}
	xValue struct {
		Text      string `xml:",chardata"`
		Datatype  string `xml:"datatype,attr"`
		Operation string `xml:"operation,attr"`
		VarRef    string `xml:"var_ref,attr"`
		VarCheck  string `xml:"var_check,attr"`
	}
	xVariable struct {
		ID     string   `xml:"id,attr"`
		Values []string `xml:"value"`
	}
)

// Kept per element of the sections: its kind (namespace and local name)
// and what the resolution reads.
type (
	test struct {
		kind xml.Name
		x    xTest
	}
	object struct {
		kind xml.Name
		x    xObject
	}
	state struct {
		kind xml.Name
		x    xState
	}
	variable struct {
		kind xml.Name
		x    xVariable
	}
)

// pending is a definition read, before its tests are.
type (
	pendingSource struct {
		name string
		why  Why
		cves []pendingCVE
	}
	pendingCVE struct {
		id, priority string
		why          Why
		crits        []pendingCrit
	}
	pendingCrit   struct{ testRef, note string }
	pendingKernel struct {
		name    string
		why     Why
		running []string // uname test refs
		cves    []KernelCVE
		refs    []string // each CVE's variable test ref
	}
)

type parser struct {
	series    string
	generated time.Time
	entries   int
	inventory []string // inventory definitions' ids
	extends   map[string]bool
	names     map[string]bool
	sources   []pendingSource
	kernels   []pendingKernel
	tests     map[string]test
	objects   map[string]object
	states    map[string]state
	variables map[string]variable
	strs      map[string]string
}

// intern returns one copy of each repeated string (test refs, priorities,
// notes): jammy's file names its kernels' 235851 CVEs with a few thousand.
func (p *parser) intern(s string) string {
	if v, ok := p.strs[s]; ok {
		return v
	}
	p.strs[s] = s
	return s
}

// parseXML parses the decompressed file from r, streaming: one definition,
// test, object, state or variable decoded at a time.
func parseXML(r io.Reader) (*Data, error) {
	p := &parser{
		extends:   map[string]bool{},
		names:     map[string]bool{},
		tests:     map[string]test{},
		objects:   map[string]object{},
		states:    map[string]state{},
		variables: map[string]variable{},
		strs:      map[string]string{},
	}
	dec := xml.NewDecoder(r)
	fail := func(err error) (*Data, error) { return nil, fmt.Errorf("ubuntu: oval: %w", err) }

	root, err := firstElement(dec)
	if err != nil {
		return fail(err)
	}
	if root.Name != (xml.Name{Space: nsDefs, Local: "oval_definitions"}) {
		return fail(fmt.Errorf("the root is %s %s, not oval_definitions", root.Name.Space, root.Name.Local))
	}
	seen := map[string]bool{}
	for done := false; !done; {
		tok, err := dec.Token()
		if err != nil {
			return fail(readErr(err))
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Space != nsDefs {
				return fail(fmt.Errorf("a section %s %s", t.Name.Space, t.Name.Local))
			}
			if seen[t.Name.Local] {
				return fail(fmt.Errorf("%s twice", t.Name.Local))
			}
			seen[t.Name.Local] = true
			switch t.Name.Local {
			case "generator":
				err = p.generator(dec, t)
			case "definitions":
				err = eachChild(dec, func(c xml.StartElement) error { return p.definition(dec, c) })
			case "tests":
				err = eachChild(dec, func(c xml.StartElement) error { return p.test(dec, c) })
			case "objects":
				err = eachChild(dec, func(c xml.StartElement) error { return p.object(dec, c) })
			case "states":
				err = eachChild(dec, func(c xml.StartElement) error { return p.state(dec, c) })
			case "variables":
				err = eachChild(dec, func(c xml.StartElement) error { return p.variable(dec, c) })
			default:
				err = fmt.Errorf("a section %s", t.Name.Local)
			}
			if err != nil {
				return fail(err)
			}
		case xml.EndElement:
			done = true
		default:
			if err := between(tok); err != nil {
				return fail(err)
			}
		}
	}
	// Read to the end, so that the decompressor checks the stream's CRC
	// and nothing follows the root.
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fail(readErr(err))
		}
		if _, ok := tok.(xml.StartElement); ok {
			return fail(fmt.Errorf("an element after the root"))
		}
		if err := between(tok); err != nil {
			return fail(err)
		}
	}
	for _, s := range []string{"generator", "definitions", "tests", "objects", "states", "variables"} {
		if !seen[s] {
			return fail(fmt.Errorf("no %s", s))
		}
	}
	d, err := p.resolve()
	if err != nil {
		return fail(err)
	}
	return d, nil
}

// readErr is a decoder's error: io.EOF inside the root is a file cut short.
func readErr(err error) error {
	if errors.Is(err, io.EOF) {
		return fmt.Errorf("cut short: %w", io.ErrUnexpectedEOF)
	}
	return err
}

// between accepts what may stand between elements: blanks and comments.
func between(tok xml.Token) error {
	switch t := tok.(type) {
	case xml.CharData:
		if strings.Trim(string(t), " \t\r\n") != "" {
			return fmt.Errorf("text between elements")
		}
	case xml.Comment:
	case xml.ProcInst:
		return fmt.Errorf("a processing instruction inside the file")
	default:
		return fmt.Errorf("a %T between elements", tok)
	}
	return nil
}

// firstElement reads up to the root: an XML declaration, blanks and
// comments may come before it; a DOCTYPE may not.
func firstElement(dec *xml.Decoder) (xml.StartElement, error) {
	for first := true; ; first = false {
		tok, err := dec.Token()
		if err != nil {
			return xml.StartElement{}, readErr(err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return t, nil
		case xml.ProcInst:
			if !first || t.Target != "xml" {
				return xml.StartElement{}, fmt.Errorf("a processing instruction before the root")
			}
		default:
			if err := between(tok); err != nil {
				return xml.StartElement{}, err
			}
		}
	}
}

// eachChild calls fn for each child element of the element just started,
// up to its end.
func eachChild(dec *xml.Decoder, fn func(xml.StartElement) error) error {
	for {
		tok, err := dec.Token()
		if err != nil {
			return readErr(err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if err := fn(t); err != nil {
				return err
			}
		case xml.EndElement:
			return nil
		default:
			if err := between(tok); err != nil {
				return err
			}
		}
	}
}

func (p *parser) generator(dec *xml.Decoder, start xml.StartElement) error {
	var g xGenerator
	if err := dec.DecodeElement(&g, &start); err != nil {
		return readErr(err)
	}
	if len(g.Timestamps) != 1 {
		return fmt.Errorf("the generator has %d timestamps, not one", len(g.Timestamps))
	}
	t, err := time.Parse(stampLayout, g.Timestamps[0])
	if err != nil {
		return fmt.Errorf("the generator's timestamp %q is not %s", g.Timestamps[0], stampLayout)
	}
	p.generated = t.UTC()
	return nil
}

func (p *parser) definition(dec *xml.Decoder, start xml.StartElement) error {
	if start.Name != (xml.Name{Space: nsDefs, Local: "definition"}) {
		return fmt.Errorf("definitions: a %s %s", start.Name.Space, start.Name.Local)
	}
	var x xDefinition
	if err := dec.DecodeElement(&x, &start); err != nil {
		return readErr(err)
	}
	m := defID.FindStringSubmatch(x.ID)
	if m == nil {
		return fmt.Errorf("a definition id %q", bounded(x.ID))
	}
	switch {
	case p.series == "":
		p.series = m[1]
	case p.series != m[1]:
		return fmt.Errorf("definition %s is not of %s", x.ID, p.series)
	}
	switch x.Class {
	case "inventory":
		p.inventory = append(p.inventory, x.ID)
		return nil
	case "vulnerability":
	default:
		return fmt.Errorf("definition %s: class %q", x.ID, bounded(x.Class))
	}
	if len(x.Metadata) != 1 || len(x.Metadata[0].Titles) != 1 || len(x.Metadata[0].Advisory) != 1 {
		return fmt.Errorf("definition %s: not one metadata, title and advisory", x.ID)
	}
	md := x.Metadata[0]
	name := md.Titles[0]
	if !pkgName.MatchString(name) {
		return fmt.Errorf("definition %s: title %q is not a package name", x.ID, bounded(name))
	}
	if len(md.Refs) != 1 || md.Refs[0].Source != "Package" || md.Refs[0].RefID != name {
		return fmt.Errorf("definition %s: not one Package reference to %s", x.ID, name)
	}
	if p.names[name] {
		return fmt.Errorf("source %s twice", name)
	}
	p.names[name] = true
	cves := md.Advisory[0].CVEs
	p.entries += len(cves)

	why := WhyNone
	var ids []string
	prio := map[string]string{}
	refs := map[string]string{} // a <cve>'s first test_ref
	for _, c := range cves {
		if !cveID.MatchString(c.ID) {
			why = WhyID
			continue
		}
		if _, ok := prio[c.ID]; !ok {
			ids = append(ids, c.ID)
			pr := ""
			if priority.MatchString(c.Priority) {
				pr = p.intern(c.Priority)
			}
			prio[c.ID] = pr
			refs[c.ID] = p.intern(c.TestRef)
		}
	}

	leaves, pairs, ok := shape(x.Criteria, p.extends)
	if !ok {
		src := pendingSource{name: name, why: WhyShape}
		for _, id := range ids {
			src.cves = append(src.cves, pendingCVE{id: id, priority: prio[id], why: WhyShape})
		}
		p.sources = append(p.sources, src)
		return nil
	}
	if pairs != nil {
		k := pendingKernel{name: name, why: why}
		notes := map[string]string{}
		uname := map[string]bool{}
		for _, pair := range pairs {
			run, fixed := pair[0], pair[1]
			fm := kernelFixed.FindStringSubmatch(fixed.Comment)
			if run.Comment != "Is kernel '"+name+"' running?" || fm == nil || fm[1] != name || fm[2] != p.series || run.Negate != "" || fixed.Negate != "" {
				k.why = WhyForm
				continue
			}
			ref := p.intern(fixed.TestRef)
			if n, ok := notes[ref]; ok && n != fm[3] {
				notes[ref] = "" // one test, two notes: its CVEs are Unknown
			} else if !ok {
				notes[ref] = p.intern(fm[3])
			}
			if !uname[run.TestRef] {
				uname[run.TestRef] = true
				k.running = append(k.running, p.intern(run.TestRef))
			}
		}
		for _, id := range ids {
			kc := KernelCVE{ID: id, Priority: prio[id]}
			note, ok := notes[refs[id]]
			switch {
			case !ok:
				kc.Why = WhyNoCriterion
			case note == "":
				kc.Why = WhyForm
			default:
				kc.Fixed = note
			}
			k.cves = append(k.cves, kc)
			k.refs = append(k.refs, refs[id])
		}
		p.kernels = append(p.kernels, k)
		return nil
	}

	src := pendingSource{name: name, why: why}
	at := map[string]int{}
	add := func(id string) *pendingCVE {
		i, ok := at[id]
		if !ok {
			i = len(src.cves)
			at[id] = i
			src.cves = append(src.cves, pendingCVE{id: id, priority: prio[id]})
		}
		return &src.cves[i]
	}
	for _, id := range ids {
		add(id)
	}
	for _, c := range leaves {
		cm := pkgCriterion.FindStringSubmatch(c.Comment)
		if cm == nil {
			if pm := cvePrefix.FindStringSubmatch(c.Comment); pm != nil {
				add(pm[1]).why = WhyForm
			} else {
				src.why = WhyForm
			}
			continue
		}
		pc := add(cm[1])
		if cm[2] != name || cm[3] != p.series || c.Negate != "" {
			pc.why = WhyForm
			continue
		}
		pc.crits = append(pc.crits, pendingCrit{testRef: p.intern(c.TestRef), note: p.intern(cm[4])})
	}
	p.sources = append(p.sources, src)
	return nil
}

// shape reads a vulnerability definition's criteria: one criteria, AND,
// holding the applicability check (an extend_definition, recorded in
// extends) and either the package criteria (one criterion, or an OR of
// criterion) or the kernel pairs (an OR of ANDs of two criterion, or one
// such AND). ok is false for any other shape.
func shape(cs []xCriteria, extends map[string]bool) (leaves []xCriterion, pairs [][2]xCriterion, ok bool) {
	if len(cs) != 1 {
		return nil, nil, false
	}
	root := cs[0]
	if !plain(root, "AND") || len(root.Extends) != 1 {
		return nil, nil, false
	}
	ext := root.Extends[0]
	if ext.Applicable != "true" || ext.Negate != "" {
		return nil, nil, false
	}
	extends[ext.Ref] = true
	switch {
	case len(root.Criterion) == 1 && len(root.Criteria) == 0:
		return root.Criterion, nil, true
	case len(root.Criterion) == 0 && len(root.Criteria) == 1:
	default:
		return nil, nil, false
	}
	body := root.Criteria[0]
	// One AND alone is a kernel's single pair: by its first comment, as an
	// AND of a package's criteria is no form known here.
	if pair, ok := kernelPair(body); ok && strings.HasPrefix(pair[0].Comment, "Is kernel '") {
		return nil, [][2]xCriterion{pair}, true
	}
	if !plain(body, "OR") || len(body.Extends) != 0 {
		return nil, nil, false
	}
	switch {
	case len(body.Criterion) > 0 && len(body.Criteria) == 0:
		return body.Criterion, nil, true
	case len(body.Criterion) == 0 && len(body.Criteria) > 0:
		for _, c := range body.Criteria {
			pair, ok := kernelPair(c)
			if !ok {
				return nil, nil, false
			}
			pairs = append(pairs, pair)
		}
		return nil, pairs, true
	}
	return nil, nil, false
}

// plain reports whether c has operator op (AND is OVAL's default), no
// negation and no element but extend_definition, criteria and criterion.
func plain(c xCriteria, op string) bool {
	return (c.Operator == op || op == "AND" && c.Operator == "") && c.Negate == "" && len(c.Other) == 0
}

func kernelPair(c xCriteria) ([2]xCriterion, bool) {
	if c.Operator != "AND" || !plain(c, "AND") || len(c.Extends) != 0 || len(c.Criteria) != 0 || len(c.Criterion) != 2 {
		return [2]xCriterion{}, false
	}
	return [2]xCriterion{c.Criterion[0], c.Criterion[1]}, true
}

func (p *parser) test(dec *xml.Decoder, start xml.StartElement) error {
	var x xTest
	if err := dec.DecodeElement(&x, &start); err != nil {
		return readErr(err)
	}
	if _, ok := p.tests[x.ID]; ok || x.ID == "" {
		return fmt.Errorf("test %q twice or empty", bounded(x.ID))
	}
	p.tests[x.ID] = test{kind: start.Name, x: x}
	return nil
}

func (p *parser) object(dec *xml.Decoder, start xml.StartElement) error {
	var x xObject
	if err := dec.DecodeElement(&x, &start); err != nil {
		return readErr(err)
	}
	if _, ok := p.objects[x.ID]; ok || x.ID == "" {
		return fmt.Errorf("object %q twice or empty", bounded(x.ID))
	}
	p.objects[x.ID] = object{kind: start.Name, x: x}
	return nil
}

func (p *parser) state(dec *xml.Decoder, start xml.StartElement) error {
	var x xState
	if err := dec.DecodeElement(&x, &start); err != nil {
		return readErr(err)
	}
	if _, ok := p.states[x.ID]; ok || x.ID == "" {
		return fmt.Errorf("state %q twice or empty", bounded(x.ID))
	}
	p.states[x.ID] = state{kind: start.Name, x: x}
	return nil
}

func (p *parser) variable(dec *xml.Decoder, start xml.StartElement) error {
	var x xVariable
	if err := dec.DecodeElement(&x, &start); err != nil {
		return readErr(err)
	}
	if _, ok := p.variables[x.ID]; ok || x.ID == "" {
		return fmt.Errorf("variable %q twice or empty", bounded(x.ID))
	}
	p.variables[x.ID] = variable{kind: start.Name, x: x}
	return nil
}

// resolved is one package test resolved: its binaries and fixed version.
type resolved struct {
	binaries []string
	version  string
	why      Why
}

// resolveFix follows a package criterion's test to its object's binaries
// (a constant variable, or one name) and its state's "less than" version.
func (p *parser) resolveFix(ref string) resolved {
	t, ok := p.tests[ref]
	if !ok {
		return resolved{why: WhyRef}
	}
	x := t.x
	if t.kind != (xml.Name{Space: nsLinux, Local: "dpkginfo_test"}) || x.Check != "at least one" ||
		x.CheckExistence != "at_least_one_exists" || x.StateOperator != "" || len(x.Objects) != 1 || len(x.States) != 1 || len(x.Other) != 0 {
		return resolved{why: WhyTest}
	}
	o, ok := p.objects[x.Objects[0].Object]
	if !ok {
		return resolved{why: WhyRef}
	}
	if o.kind != (xml.Name{Space: nsLinux, Local: "dpkginfo_object"}) || len(o.x.Names) != 1 || len(o.x.VarRefs) != 0 || len(o.x.Other) != 0 {
		return resolved{why: WhyTest}
	}
	var bins []string
	switch n := o.x.Names[0]; {
	case n.VarRef != "":
		if n.VarCheck != "at least one" || strings.TrimSpace(n.Text) != "" || n.Operation != "" {
			return resolved{why: WhyTest}
		}
		v, ok := p.variables[n.VarRef]
		if !ok {
			return resolved{why: WhyRef}
		}
		if v.kind != (xml.Name{Space: nsDefs, Local: "constant_variable"}) || len(v.x.Values) == 0 {
			return resolved{why: WhyTest}
		}
		bins = v.x.Values
	case n.Operation == "" || n.Operation == "equals":
		bins = []string{n.Text}
	default:
		return resolved{why: WhyTest}
	}
	for _, b := range bins {
		if !pkgName.MatchString(b) {
			return resolved{why: WhyTest}
		}
	}
	s, ok := p.states[x.States[0].State]
	if !ok {
		return resolved{why: WhyRef}
	}
	if s.kind != (xml.Name{Space: nsLinux, Local: "dpkginfo_state"}) || len(s.x.EVR) != 1 || len(s.x.Value) != 0 ||
		len(s.x.OSRelease) != 0 || len(s.x.Other) != 0 || s.x.Operator != "" {
		return resolved{why: WhyTest}
	}
	evr := s.x.EVR[0]
	if evr.Datatype != "debian_evr_string" || evr.Operation != "less than" || evr.VarRef != "" {
		return resolved{why: WhyTest}
	}
	if _, err := deb.ParseVersion(evr.Text); err != nil {
		return resolved{why: WhyFixed}
	}
	sorted := append([]string(nil), bins...)
	sort.Strings(sorted)
	return resolved{binaries: sorted, version: p.intern(evr.Text)}
}

// resolveKernelABI follows a kernel pair's variable test to its state's
// "less than" version.
func (p *parser) resolveKernelABI(ref string) (string, Why) {
	t, ok := p.tests[ref]
	if !ok {
		return "", WhyRef
	}
	x := t.x
	if t.kind != (xml.Name{Space: nsInd, Local: "variable_test"}) || x.Check != "all" || x.CheckExistence != "all_exist" ||
		x.StateOperator != "" || len(x.Objects) != 1 || len(x.States) != 1 || len(x.Other) != 0 {
		return "", WhyTest
	}
	o, ok := p.objects[x.Objects[0].Object]
	if !ok {
		return "", WhyRef
	}
	if o.kind != (xml.Name{Space: nsInd, Local: "variable_object"}) || len(o.x.VarRefs) != 1 {
		return "", WhyTest
	}
	s, ok := p.states[x.States[0].State]
	if !ok {
		return "", WhyRef
	}
	if s.kind != (xml.Name{Space: nsInd, Local: "variable_state"}) || len(s.x.Value) != 1 || len(s.x.EVR) != 0 ||
		len(s.x.OSRelease) != 0 || len(s.x.Other) != 0 || s.x.Operator != "" {
		return "", WhyTest
	}
	v := s.x.Value[0]
	if v.Datatype != "debian_evr_string" || v.Operation != "less than" || v.VarRef != "" {
		return "", WhyTest
	}
	if _, err := deb.ParseVersion(v.Text); err != nil {
		return "", WhyFixed
	}
	return p.intern(v.Text), WhyNone
}

// resolveUname follows a kernel pair's uname test to its state's pattern.
func (p *parser) resolveUname(ref string) (string, Why) {
	t, ok := p.tests[ref]
	if !ok {
		return "", WhyRef
	}
	x := t.x
	if t.kind != (xml.Name{Space: nsUnix, Local: "uname_test"}) || len(x.Objects) != 1 || len(x.States) != 1 || len(x.Other) != 0 {
		return "", WhyTest
	}
	if _, ok := p.objects[x.Objects[0].Object]; !ok {
		return "", WhyRef
	}
	s, ok := p.states[x.States[0].State]
	if !ok {
		return "", WhyRef
	}
	if s.kind != (xml.Name{Space: nsUnix, Local: "uname_state"}) || len(s.x.OSRelease) != 1 || s.x.OSRelease[0].Operation != "pattern match" {
		return "", WhyTest
	}
	return p.intern(s.x.OSRelease[0].Text), WhyNone
}

// resolve joins the definitions with the tests, objects, states and
// variables, and builds the Data.
func (p *parser) resolve() (*Data, error) {
	if p.series == "" {
		return nil, fmt.Errorf("no definition")
	}
	if len(p.inventory) != 1 {
		return nil, fmt.Errorf("%d inventory definitions, not one", len(p.inventory))
	}
	for ref := range p.extends {
		if ref != p.inventory[0] {
			return nil, fmt.Errorf("a definition extends %q, not the inventory definition", bounded(ref))
		}
	}
	d := &Data{
		Series:    p.series,
		Generated: p.generated,
		entries:   p.entries,
		bySource:  map[string]int{},
		byBinary:  map[string][]int{},
		kernels:   map[string]int{},
	}
	cache := map[string]resolved{}
	sort.Slice(p.sources, func(i, j int) bool { return p.sources[i].name < p.sources[j].name })
	for _, ps := range p.sources {
		s := Source{Name: ps.name, Why: ps.why}
		bins := map[string]bool{}
		for _, pc := range ps.cves {
			c := CVE{ID: pc.id, Priority: pc.priority, Why: pc.why}
			if c.Why == WhyNone && len(pc.crits) == 0 {
				c.Why = WhyNoCriterion
			}
			for _, cr := range pc.crits {
				if c.Why != WhyNone {
					break
				}
				r, ok := cache[cr.testRef]
				if !ok {
					r = p.resolveFix(cr.testRef)
					cache[cr.testRef] = r
				}
				if r.why != WhyNone {
					c.Why = r.why
					break
				}
				c.Fixes = append(c.Fixes, Fix{Binaries: r.binaries, Version: r.version, Note: cr.note})
			}
			if c.Why != WhyNone {
				c.Fixes = nil
			}
			for _, f := range c.Fixes {
				for _, b := range f.Binaries {
					bins[b] = true
				}
			}
			s.CVEs = append(s.CVEs, c)
		}
		sortCVEs(s.CVEs, func(c CVE) string { return c.ID })
		for b := range bins {
			s.Binaries = append(s.Binaries, b)
		}
		sort.Strings(s.Binaries)
		i := len(d.Sources)
		d.Sources = append(d.Sources, s)
		d.bySource[s.Name] = i
		for _, b := range s.Binaries {
			d.byBinary[b] = append(d.byBinary[b], i)
		}
	}

	sort.Slice(p.kernels, func(i, j int) bool { return p.kernels[i].name < p.kernels[j].name })
	for _, pk := range p.kernels {
		k := Kernel{Name: pk.name, Why: pk.why}
		seen := map[string]bool{}
		for _, ref := range pk.running {
			pat, why := p.resolveUname(ref)
			if why != WhyNone {
				k.Why = why
				continue
			}
			if !seen[pat] {
				seen[pat] = true
				k.Running = append(k.Running, pat)
			}
		}
		sort.Strings(k.Running)
		for i, kc := range pk.cves {
			if kc.Why == WhyNone {
				kc.ABI, kc.Why = p.resolveKernelABI(pk.refs[i])
			}
			if kc.Why != WhyNone {
				kc.Fixed, kc.ABI = "", ""
			}
			k.CVEs = append(k.CVEs, kc)
		}
		sortCVEs(k.CVEs, func(c KernelCVE) string { return c.ID })
		d.kernels[k.Name] = len(d.Kernels)
		d.Kernels = append(d.Kernels, k)
	}
	return d, nil
}

// sortCVEs sorts by year, then number: CVE-2026-14266 before
// CVE-2026-125742.
func sortCVEs[T any](cs []T, id func(T) string) {
	key := func(s string) (int, int) {
		parts := strings.Split(s, "-")
		y, _ := strconv.Atoi(parts[1])
		n, _ := strconv.Atoi(parts[2])
		return y, n
	}
	sort.SliceStable(cs, func(i, j int) bool {
		yi, ni := key(id(cs[i]))
		yj, nj := key(id(cs[j]))
		if yi != yj {
			return yi < yj
		}
		return ni < nj
	})
}

// bounded cuts a string from the file to 64 bytes for an error.
func bounded(s string) string {
	if len(s) > 64 {
		return s[:64] + "…"
	}
	return s
}
