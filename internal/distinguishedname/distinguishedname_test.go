// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package distinguishedname

import (
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	tagUTF8      = 12
	tagNumeric   = 18
	tagPrintable = 19
	tagTeletex   = 20
	tagIA5       = 22
	tagUniversal = 28
	tagBMP       = 30
)

// testAttribute is one attribute of a subject built by hand.
type testAttribute struct {
	oid   string
	tag   int
	value []byte
}

func utf8Attribute(oid, value string) testAttribute {
	return testAttribute{oid: oid, tag: tagUTF8, value: []byte(value)}
}

func tlv(tag byte, content ...[]byte) []byte {
	body := slices.Concat(content...)
	switch {
	case len(body) < 0x80:
		return append([]byte{tag, byte(len(body))}, body...)
	case len(body) < 0x100:
		return append([]byte{tag, 0x81, byte(len(body))}, body...)
	default:
		return append([]byte{tag, 0x82, byte(len(body) >> 8), byte(len(body))}, body...)
	}
}

func derAttribute(t testing.TB, a testAttribute) []byte {
	t.Helper()
	var arcs asn1.ObjectIdentifier
	arc := 0
	for _, c := range a.oid + "." {
		if c == '.' {
			arcs, arc = append(arcs, arc), 0
			continue
		}
		arc = arc*10 + int(c-'0')
	}
	oid, err := asn1.Marshal(arcs)
	if err != nil {
		t.Fatalf("marshal %s: %v", a.oid, err)
	}
	return tlv(0x30, oid, tlv(byte(a.tag), a.value))
}

// derName builds a subject from relative names in the order of a
// certificate.
func derName(t testing.TB, names ...[]testAttribute) []byte {
	t.Helper()
	var content []byte
	for _, name := range names {
		var members [][]byte
		for _, a := range name {
			members = append(members, derAttribute(t, a))
		}
		content = append(content, tlv(0x31, members...)...)
	}
	return tlv(0x30, content)
}

func one(attributes ...testAttribute) []testAttribute { return attributes }

func fromDER(t testing.TB, names ...[]testAttribute) Name {
	t.Helper()
	name, err := FromDER(derName(t, names...))
	if err != nil {
		t.Fatalf("FromDER: %v", err)
	}
	return name
}

func parse(t testing.TB, value string) Name {
	t.Helper()
	name, err := Parse(value)
	if err != nil {
		t.Fatalf("Parse(%q): %v", value, err)
	}
	return name
}

const (
	oidCN      = "2.5.4.3"
	oidC       = "2.5.4.6"
	oidO       = "2.5.4.10"
	oidOU      = "2.5.4.11"
	oidDC      = "0.9.2342.19200300.100.1.25"
	oidUID     = "0.9.2342.19200300.100.1.1"
	oidUnknown = "1.2.3.4"
)

func TestParseReadsTheStringForm(t *testing.T) {
	tests := map[string]struct {
		value string
		want  [][]testAttribute
	}{
		"most specific first":       {"CN=app,O=Bank,C=US", [][]testAttribute{one(utf8Attribute(oidC, "US")), one(utf8Attribute(oidO, "Bank")), one(utf8Attribute(oidCN, "app"))}},
		"escaped separators":        {`CN=a\,b\+c\;d\"e\<f\>g\\h\=i`, [][]testAttribute{one(utf8Attribute(oidCN, `a,b+c;d"e<f>g\h=i`))}},
		"plain equals sign":         {"CN=a=b", [][]testAttribute{one(utf8Attribute(oidCN, "a=b"))}},
		"escaped bytes":             {`CN=\C3\a9t\C3\A9`, [][]testAttribute{one(utf8Attribute(oidCN, "été"))}},
		"escaped number sign":       {`CN=\#1`, [][]testAttribute{one(utf8Attribute(oidCN, "#1"))}},
		"escaped outer spaces":      {`1.2.3.4=\ a\ `, [][]testAttribute{one(utf8Attribute(oidUnknown, " a "))}},
		"unescaped outer spaces":    {"1.2.3.4=  a  ", [][]testAttribute{one(utf8Attribute(oidUnknown, "a"))}},
		"hexadecimal text":          {"CN=#0C03617070", [][]testAttribute{one(utf8Attribute(oidCN, "app"))}},
		"hexadecimal other type":    {"CN=#1403617070", [][]testAttribute{one(testAttribute{oidCN, tagTeletex, []byte("app")})}},
		"dotted known type":         {"2.5.4.3=APP", [][]testAttribute{one(utf8Attribute(oidCN, "app"))}},
		"dotted unknown type":       {"1.2.3.4=app", [][]testAttribute{one(utf8Attribute(oidUnknown, "app"))}},
		"several values":            {"CN=a+UID=1,O=b", [][]testAttribute{one(utf8Attribute(oidO, "b")), one(utf8Attribute(oidUID, "1"), utf8Attribute(oidCN, "a"))}},
		"spaces around separators":  {" CN = a + UID = 1 , O = b ", [][]testAttribute{one(utf8Attribute(oidO, "b")), one(utf8Attribute(oidUID, "1"), utf8Attribute(oidCN, "a"))}},
		"type names ignore case":    {"cn=a,OrganizationIdentifier=b", [][]testAttribute{one(utf8Attribute("2.5.4.97", "b")), one(utf8Attribute(oidCN, "a"))}},
		"empty value":               {"CN=,O=b", [][]testAttribute{one(utf8Attribute(oidO, "b")), one(utf8Attribute(oidCN, ""))}},
		"spaces before hexadecimal": {"CN= #0C0161 ,O=b", [][]testAttribute{one(utf8Attribute(oidO, "b")), one(utf8Attribute(oidCN, "a"))}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if !parse(t, tt.value).Equal(fromDER(t, tt.want...)) {
				t.Fatalf("Parse(%q) does not equal the subject", tt.value)
			}
		})
	}
}

func TestParseKnowsTheAttributeTypes(t *testing.T) {
	const jurisdiction = "1.3.6.1" + ".4.1.311.60.2.1."
	for name, oid := range map[string]string{
		"CN": oidCN, "L": "2.5.4.7", "ST": "2.5.4.8", "O": oidO, "OU": oidOU, "C": oidC, "STREET": "2.5.4.9",
		"DC": oidDC, "UID": oidUID, "serialNumber": "2.5.4.5", "postalCode": "2.5.4.17",
		"organizationIdentifier": "2.5.4.97", "emailAddress": "1.2.840.113549.1.9.1", "title": "2.5.4.12",
		"businessCategory": "2.5.4.15", "jurisdictionC": jurisdiction + "3",
		"jurisdictionST": jurisdiction + "2", "jurisdictionL": jurisdiction + "1",
	} {
		subject := fromDER(t, one(utf8Attribute(oid, "Some  Value")))
		if !parse(t, name+"=some value").Equal(subject) || !parse(t, oid+"=some value").Equal(subject) {
			t.Errorf("%s does not name %s", name, oid)
		}
	}
}

func TestParseRefusesMalformedNames(t *testing.T) {
	for name, value := range map[string]string{
		"empty":                       "",
		"only spaces":                 "  ",
		"no equals sign":              "CN",
		"no equals sign later":        "CN=a,O",
		"no type":                     "=a",
		"trailing comma":              "CN=a,",
		"trailing plus":               "CN=a+",
		"leading comma":               ",CN=a",
		"doubled comma":               "CN=a,,O=b",
		"semicolon":                   "CN=a;O=b",
		"quoted value":                `CN="a"`,
		"less than":                   "CN=a<b",
		"greater than":                "CN=a>b",
		"null character":              "CN=a\x00b",
		"escape at the end":           `CN=a\`,
		"escaped letter":              `CN=\x`,
		"half an escaped byte":        `CN=\C`,
		"escaped bytes not UTF-8":     `CN=\C3`,
		"not UTF-8":                   "CN=\xc3",
		"unknown type":                "S=a",
		"unknown type with a prefix":  "OID.2.5.4.3=a",
		"look-alike type":             "\xc5\xbfT=a",
		"slash form":                  "/CN=a/O=b",
		"slash form, organization":    "/O=Bank/CN=x",
		"single arc":                  "2=a",
		"leading zero in an arc":      "2.05.4=a",
		"empty arc":                   "2..4=a",
		"arc out of range":            "1.40.1=a",
		"first arc out of range":      "3.1.1=a",
		"repeated type":               "CN=a+CN=b",
		"repeated type, dotted":       "CN=a+2.5.4.3=a",
		"hexadecimal without a value": "CN=#",
		"odd hexadecimal":             "CN=#0C016",
		"not hexadecimal":             "CN=#0C01zz",
		"hexadecimal cut short":       "CN=#0C0261",
		"data after the value":        "CN=#0C016100",
		"indefinite length":           "CN=#2C800C01610000",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(value); err == nil {
				t.Fatalf("Parse(%q) succeeded", value)
			}
		})
	}
}

func TestEqualFollowsTheOrderOfTheCertificate(t *testing.T) {
	payroll := [][]testAttribute{
		one(utf8Attribute(oidDC, "com")), one(utf8Attribute(oidDC, "corp")),
		one(utf8Attribute(oidCN, "Service Accounts")), one(utf8Attribute(oidCN, "payroll")),
	}
	pair := [][]testAttribute{one(utf8Attribute(oidCN, "a"), utf8Attribute(oidUID, "1"))}
	tests := map[string]struct {
		value   string
		subject [][]testAttribute
		want    bool
	}{
		"repeated types":               {"CN=payroll,CN=Service Accounts,DC=corp,DC=com", payroll, true},
		"another repeated value":       {"CN=payroll,CN=Users,DC=corp,DC=com", payroll, false},
		"a repeated value missing":     {"CN=payroll,DC=corp,DC=com", payroll, false},
		"a repeated value added":       {"CN=payroll,CN=payroll,CN=Service Accounts,DC=corp,DC=com", payroll, false},
		"repeated types swapped":       {"CN=Service Accounts,CN=payroll,DC=corp,DC=com", payroll, false},
		"reversed":                     {"DC=com,DC=corp,CN=Service Accounts,CN=payroll", payroll, false},
		"shorter":                      {"CN=payroll", payroll, false},
		"same value, another type":     {"OU=payroll,CN=Service Accounts,DC=corp,DC=com", payroll, false},
		"several values in any order":  {"UID=1+CN=a", pair, true},
		"several values, one missing":  {"CN=a", pair, false},
		"several values, one differs":  {"CN=a+UID=2", pair, false},
		"several values against names": {"CN=a+UID=1", [][]testAttribute{one(utf8Attribute(oidUID, "1")), one(utf8Attribute(oidCN, "a"))}, false},
		"names against several values": {"CN=a,UID=1", pair, false},
		"repeated type in one name":    {"OU=a+CN=x", [][]testAttribute{one(utf8Attribute(oidOU, "a"), utf8Attribute(oidOU, "a"))}, false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			registered, subject := parse(t, tt.value), fromDER(t, tt.subject...)
			if registered.Equal(subject) != tt.want || subject.Equal(registered) != tt.want {
				t.Fatalf("%q equal = %v, want %v", tt.value, !tt.want, tt.want)
			}
		})
	}
	if !parse(t, "DC=com,DC=corp,CN=Service Accounts,CN=payroll").Equal(fromDER(t, payroll...).Reversed()) {
		t.Fatal("Reversed does not reverse the order of the names")
	}
}

func TestEqualIgnoresCaseAndSpacesOfKnownTypes(t *testing.T) {
	tests := map[string]struct {
		value   string
		subject testAttribute
		want    bool
	}{
		"case":                      {"CN=PayRoll", utf8Attribute(oidCN, "payroll"), true},
		"case outside ASCII":        {"CN=ÉTÉ", utf8Attribute(oidCN, "été"), true},
		"outer spaces":              {"CN=payroll", utf8Attribute(oidCN, "  payroll "), true},
		"escaped outer spaces":      {`CN=\ payroll\ `, utf8Attribute(oidCN, "payroll"), true},
		"runs of spaces":            {"CN=pay    roll", utf8Attribute(oidCN, "pay roll"), true},
		"a space and none":          {"CN=pay roll", utf8Attribute(oidCN, "payroll"), false},
		"unknown type":              {"1.2.3.4=payroll", utf8Attribute(oidUnknown, "payroll"), true},
		"unknown type, case":        {"1.2.3.4=Payroll", utf8Attribute(oidUnknown, "payroll"), false},
		"unknown type, spaces":      {"1.2.3.4=pay  roll", utf8Attribute(oidUnknown, "pay roll"), false},
		"unknown type, outer space": {"1.2.3.4=payroll", utf8Attribute(oidUnknown, "payroll "), false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if parse(t, tt.value).Equal(fromDER(t, one(tt.subject))) != tt.want {
				t.Fatalf("%q equal = %v, want %v", tt.value, !tt.want, tt.want)
			}
		})
	}
}

func TestEqualKeepsDistinctLettersApart(t *testing.T) {
	const (
		combinedAccent = "e\xcc\x81"
		noBreakSpace   = "\xc2\xa0"
	)
	tests := []struct {
		a, b string
		want bool
	}{
		{"İzmir", "izmir", false},
		{"İzmir", "Izmir", false},
		{"ısparta", "Isparta", false},
		{"ısparta", "isparta", false},
		{"IZMIR", "izmir", true},
		{"İzmir", "İZMİR", false},
		{"İzmir", "İZMiR", true},
		{"straße", "strasse", false},
		{combinedAccent, "é", false},
		{"a\tb", "a b", false},
		{"a" + noBreakSpace + "b", "a b", false},
		{"a\t", "a", false},
		{noBreakSpace + "a", "a", false},
	}
	for _, tt := range tests {
		if got := fromDER(t, one(utf8Attribute(oidCN, tt.a))).Equal(fromDER(t, one(utf8Attribute(oidCN, tt.b)))); got != tt.want {
			t.Errorf("%q and %q equal = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestFromDERDecodesStringTypes(t *testing.T) {
	bmp := func(units ...uint16) []byte {
		var out []byte
		for _, unit := range units {
			out = append(out, byte(unit>>8), byte(unit))
		}
		return out
	}
	readable := []testAttribute{
		{oidCN, tagUTF8, []byte("ab")},
		{oidCN, tagPrintable, []byte("ab")},
		{oidCN, tagIA5, []byte("ab")},
		{oidCN, tagBMP, bmp('a', 'b')},
	}
	for _, a := range readable {
		if fromDER(t, one(a)).HasUndecodedValue() {
			t.Errorf("a value of type %d is not text", a.tag)
		}
		for _, b := range readable {
			if !fromDER(t, one(a)).Equal(fromDER(t, one(b))) {
				t.Errorf("types %d and %d differ", a.tag, b.tag)
			}
		}
		hexadecimal := "CN=#" + hex.EncodeToString(tlv(byte(a.tag), a.value))
		if !parse(t, "CN=ab").Equal(parse(t, hexadecimal)) {
			t.Errorf("%s is not read as text", hexadecimal)
		}
	}
	if !fromDER(t, one(testAttribute{oidCN, tagBMP, bmp(0xe9)})).Equal(parse(t, "CN=é")) {
		t.Error("a BMPString outside ASCII is not read")
	}

	undecoded := map[string]testAttribute{
		"TeletexString":            {oidCN, tagTeletex, []byte("ab")},
		"NumericString":            {oidCN, tagNumeric, []byte("12")},
		"UniversalString":          {oidCN, tagUniversal, []byte{0, 0, 0, 'a', 0, 0, 0, 'b'}},
		"BMPString of odd length":  {oidCN, tagBMP, []byte{0, 'a', 0}},
		"BMPString, surrogate":     {oidCN, tagBMP, bmp(0xd800)},
		"BMPString, paired":        {oidCN, tagBMP, bmp(0xd83d, 0xde00)},
		"UTF8String not UTF-8":     {oidCN, tagUTF8, []byte{'a', 0xc3}},
		"IA5String above ASCII":    {oidCN, tagIA5, []byte{'a', 0xe9}},
		"PrintableString with @":   {oidCN, tagPrintable, []byte("a@b")},
		"constructed UTF8String":   {oidCN, tagUTF8 | 0x20, tlv(tagUTF8, []byte("ab"))},
		"context specific, tag 12": {oidCN, 0x80 | tagUTF8, []byte("ab")},
	}
	for name, a := range undecoded {
		t.Run(name, func(t *testing.T) {
			subject := fromDER(t, one(a))
			if !subject.HasUndecodedValue() {
				t.Fatal("the value counts as text")
			}
			encoded := hex.EncodeToString(tlv(byte(a.tag), a.value))
			if !parse(t, "CN=#"+encoded).Equal(subject) || !parse(t, "CN=#"+strings.ToUpper(encoded)).Equal(subject) {
				t.Fatal("the hexadecimal form does not match")
			}
			for _, text := range []string{"CN=ab", "CN=a", "CN=12", "CN=" + `\#` + encoded, "CN=" + `\#` + strings.ToUpper(encoded)} {
				if parse(t, text).Equal(subject) {
					t.Fatalf("the text %s matches", text)
				}
			}
		})
	}
	if parse(t, `CN=\#140178`).Equal(parse(t, "CN=#140178")) || parse(t, `CN=\#140178`).HasUndecodedValue() {
		t.Error("a text and an undecoded value are equal")
	}

	valid := derName(t, one(utf8Attribute(oidCN, "ab")))
	oid := []byte{0x06, 0x03, 0x55, 0x04, 0x03}
	for name, der := range map[string][]byte{
		"empty input":             nil,
		"cut short":               valid[:len(valid)-1],
		"data after the name":     append(slices.Clone(valid), 0),
		"not a sequence":          tlv(0x31, valid[2:]),
		"name is not a set":       tlv(0x30, tlv(0x30, derAttribute(t, utf8Attribute(oidCN, "ab")))),
		"empty set":               tlv(0x30, tlv(0x31)),
		"attribute no sequence":   tlv(0x30, tlv(0x31, tlv(0x31, oid, tlv(tagUTF8, []byte("ab"))))),
		"no type":                 tlv(0x30, tlv(0x31, tlv(0x30, tlv(tagUTF8, []byte("ab"))))),
		"no value":                tlv(0x30, tlv(0x31, tlv(0x30, oid))),
		"data after the value":    tlv(0x30, tlv(0x31, tlv(0x30, oid, tlv(tagUTF8, []byte("ab")), []byte{5, 0}))),
		"length not minimal":      slices.Concat([]byte{0x30, 0x81, byte(len(valid) - 2)}, valid[2:]),
		"value of another length": tlv(0x30, tlv(0x31, tlv(0x30, oid, []byte{tagUTF8, 9, 'a'}))),
	} {
		if _, err := FromDER(der); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if fromDER(t).Equal(parse(t, "CN=a")) {
		t.Error("an empty subject equals a registered name")
	}
}

func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		"CN=payroll,CN=Users,DC=corp,DC=com", `CN=a\,b+UID=\C3\A9, O = #140178`, "1.2.3=#0C0161", "CN=", "/CN=a", `CN=\`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		name, err := Parse(value)
		if err != nil {
			return
		}
		if !name.Equal(name) || !name.Equal(name.Reversed().Reversed()) {
			t.Fatalf("Parse(%q) does not equal itself", value)
		}
	})
}

func FuzzFromDER(f *testing.F) {
	f.Add(derName(f, one(utf8Attribute(oidCN, "a"), utf8Attribute(oidUID, "1")), one(testAttribute{oidO, tagTeletex, []byte("b")})))
	f.Add([]byte{0x30, 0x02, 0x31, 0x00})
	f.Fuzz(func(t *testing.T, der []byte) {
		if name, err := FromDER(der); err == nil && !name.Equal(name) {
			t.Fatalf("FromDER(%x) does not equal itself", der)
		}
	})
}

// distinctValues are pairwise different in every attribute type, although
// many of them look alike once they are folded, joined or printed. written
// is the string form.
var distinctValues = []struct {
	tag     int
	value   string
	written string
}{
	{tagUTF8, "a", "a"},
	{tagUTF8, "b", "b"},
	{tagUTF8, "a b", "a b"},
	{tagUTF8, "a\tb", "a\tb"},
	{tagUTF8, "a,CN=b", `a\,CN=b`},
	{tagUTF8, "a+CN=b", `a\+CN=b`},
	{tagUTF8, "İ", "İ"},
	{tagUTF8, "i", "i"},
	{tagUTF8, "ı", "ı"},
	{tagUTF8, "#140161", `\#140161`},
	{tagTeletex, "a", "#140161"},
	{tagTeletex, "A", "#140141"},
	{tagUTF8, "", ""},
}

var distinctTypes = []string{oidCN, oidOU, oidDC, oidUnknown}

// modelName is a subject as relative names of (type, value) indexes; its
// equality is decided on the indexes alone.
type modelName [][][2]int

func (m modelName) canonical() modelName {
	out := make(modelName, len(m))
	for i, name := range m {
		out[i] = slices.Clone(name)
		slices.SortFunc(out[i], func(a, b [2]int) int { return slices.Compare(a[:], b[:]) })
	}
	return out
}

func (m modelName) equal(other modelName) bool {
	return slices.EqualFunc(m.canonical(), other.canonical(), func(a, b [][2]int) bool { return slices.Equal(a, b) })
}

func (m modelName) der(t testing.TB) Name {
	names := make([][]testAttribute, 0, len(m))
	for _, name := range m {
		var attributes []testAttribute
		for _, a := range name {
			value := distinctValues[a[1]]
			attributes = append(attributes, testAttribute{distinctTypes[a[0]], value.tag, []byte(value.value)})
		}
		names = append(names, attributes)
	}
	return fromDER(t, names...)
}

// written returns the string form, or false for a subject that has none: one
// that is empty or repeats a type in a relative name.
func (m modelName) written() (string, bool) {
	var names []string
	for _, name := range slices.Backward(m) {
		var attributes []string
		for i, a := range name {
			if slices.ContainsFunc(name[:i], func(b [2]int) bool { return a[0] == b[0] }) {
				return "", false
			}
			attributes = append(attributes, distinctTypes[a[0]]+"="+distinctValues[a[1]].written)
		}
		names = append(names, strings.Join(attributes, "+"))
	}
	return strings.Join(names, ","), len(m) > 0
}

func modelFrom(data []byte) modelName {
	var m modelName
	for _, b := range data {
		a := [2]int{int(b) % len(distinctTypes), int(b>>2) % len(distinctValues)}
		if b >= 0xc0 && len(m) > 0 {
			m[len(m)-1] = append(m[len(m)-1], a)
		} else {
			m = append(m, [][2]int{a})
		}
	}
	return m
}

// requireSameVerdict fails when two subjects compare in another way than
// their attribute sequences do.
func requireSameVerdict(t testing.TB, a, b modelName) {
	t.Helper()
	want := a.equal(b)
	if got := a.der(t).Equal(b.der(t)); got != want {
		t.Fatalf("subjects %v and %v equal = %v, want %v", a, b, got, want)
	}
	if value, ok := a.written(); ok {
		if got := parse(t, value).Equal(b.der(t)); got != want {
			t.Fatalf("%q and the subject %v equal = %v, want %v", value, b, got, want)
		}
	}
}

func FuzzDifferentSubjectsAreNeverEqual(f *testing.F) {
	f.Add([]byte{0, 4}, []byte{4, 0})
	f.Add([]byte{0, 0xc1}, []byte{0, 1})
	f.Add([]byte{0, 0}, []byte{0})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		if len(a) > 32 || len(b) > 32 {
			return
		}
		requireSameVerdict(t, modelFrom(a), modelFrom(b))
	})
}

func TestDifferentSubjectsAreNeverEqual(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	equal := 0
	for range 20000 {
		a := make([]byte, 1+random.IntN(5))
		for i := range a {
			a[i] = byte(random.IntN(256))
		}
		// The other subject is a small change of the first, since two
		// independent ones are hardly ever close.
		b := slices.Clone(a)
		i, j := random.IntN(len(b)), random.IntN(len(b))
		switch random.IntN(6) {
		case 0:
			b[i], b[j] = b[j], b[i]
		case 1:
			b = slices.Delete(b, i, i+1)
		case 2:
			b = slices.Insert(b, i, b[j])
		case 3:
			b[i] ^= 0xc0
		case 4:
			b[i] = byte(random.IntN(256))
		case 5:
			slices.Reverse(b)
		}
		requireSameVerdict(t, modelFrom(a), modelFrom(b))
		if modelFrom(a).equal(modelFrom(b)) {
			equal++
		}
	}
	if equal == 0 || equal == 20000 {
		t.Fatalf("%d of 20000 pairs are equal; the pairs show nothing", equal)
	}
}

// typeNumbered returns the object identifier of a type no name knows.
func typeNumbered(number int) string { return "1.2.3." + strconv.Itoa(number) }

func manyAttributes(count int) (string, []testAttribute) {
	var written []string
	var attributes []testAttribute
	for number := range count {
		written = append(written, typeNumbered(number)+"=a")
		attributes = append(attributes, utf8Attribute(typeNumbered(number), "a"))
	}
	return strings.Join(written, "+"), attributes
}

func requireRefusal(t *testing.T, err error, text string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), text) {
		t.Fatalf("error %v, want one that says %q", err, text)
	}
}

func TestParseLimitsTheLength(t *testing.T) {
	const tooLong = "the name is longer than 8192 bytes"
	longest := "CN=" + strings.Repeat("a", 8189)
	if !parse(t, longest).Equal(fromDER(t, one(utf8Attribute(oidCN, longest[3:])))) {
		t.Fatal("a name of 8192 bytes does not equal its subject")
	}
	// Many relative names are fine as long as the whole name is.
	relative := strings.Repeat("C=,", 2730) + "O="
	if len(relative) != 8192 || len(parse(t, relative).relative) != 2731 {
		t.Fatalf("%d bytes hold %d relative names", len(relative), len(parse(t, relative).relative))
	}
	var subject [][]testAttribute
	subject = append(subject, one(utf8Attribute(oidO, "")))
	for range 2730 {
		subject = append(subject, one(utf8Attribute(oidC, "")))
	}
	if !parse(t, relative).Equal(fromDER(t, subject...)) {
		t.Fatal("the name with the most relative names does not equal its subject")
	}

	_, err := Parse(longest + "a")
	requireRefusal(t, err, tooLong)
	// The refusal must come before the name is read: it costs the same however
	// long and however malformed the name is.
	for name, unit := range map[string]string{"relative names": "CN=a,", "attributes": "CN=a+", "spaces": " ", "escapes": "\\", "not UTF-8": "\xff"} {
		value := strings.Repeat(unit, 1<<20/len(unit))
		_, err := Parse(value)
		requireRefusal(t, err, tooLong)
		if allocations := testing.AllocsPerRun(5, func() { _, _ = Parse(value) }); allocations > 0 {
			t.Errorf("%s: %v allocations for a refused name", name, allocations)
		}
	}
}

func TestRelativeNamesHoldAtMost32Attributes(t *testing.T) {
	const tooMany = "a relative name has more than 32 attributes"
	written, attributes := manyAttributes(32)
	if !parse(t, "CN=b,"+written+",O=c").Equal(fromDER(t, one(utf8Attribute(oidO, "c")), attributes, one(utf8Attribute(oidCN, "b")))) {
		t.Fatal("32 attributes do not equal their subject")
	}
	slices.Reverse(attributes)
	if !parse(t, written).Equal(fromDER(t, attributes)) {
		t.Fatal("32 attributes in another order do not equal their subject")
	}

	written, attributes = manyAttributes(33)
	_, err := Parse(written)
	requireRefusal(t, err, tooMany)
	_, err = FromDER(derName(t, attributes))
	requireRefusal(t, err, tooMany)
	// A repeated type is refused in the string form, but a certificate may hold
	// it, so it counts there as well.
	_, err = FromDER(derName(t, slices.Repeat(one(utf8Attribute(oidOU, "a")), 33)))
	requireRefusal(t, err, tooMany)

	// The work stops at the limit: many more attributes cost no more.
	few := derName(t, slices.Repeat(one(utf8Attribute(oidOU, "")), 33))
	many := derName(t, slices.Repeat(one(utf8Attribute(oidOU, "")), 3000))
	cost := func(der []byte) float64 { return testing.AllocsPerRun(5, func() { _, _ = FromDER(der) }) }
	if cost(many) > cost(few) {
		t.Fatalf("%v allocations for 3000 attributes, %v for 33", cost(many), cost(few))
	}
}

func TestFromDERLimitsTheLength(t *testing.T) {
	sized := func(length int) []byte {
		// The headers of the name, the set, the sequence, the type and the
		// value take 4+4+4+5+4 bytes.
		der := derName(t, one(utf8Attribute(oidCN, strings.Repeat("a", length-21))))
		if len(der) != length {
			t.Fatalf("%d bytes, want %d", len(der), length)
		}
		return der
	}
	if _, err := FromDER(sized(32768)); err != nil {
		t.Fatalf("FromDER of 32768 bytes: %v", err)
	}
	_, err := FromDER(sized(32769))
	requireRefusal(t, err, "the name is longer than 32768 bytes")
	long := derName(t, slices.Repeat([][]testAttribute{one(utf8Attribute(oidCN, ""))}, 5000)...)
	if allocations := testing.AllocsPerRun(5, func() { _, _ = FromDER(long) }); allocations > 0 {
		t.Fatalf("%v allocations for a refused name", allocations)
	}
}

// A name can be registered although its DER encoding is beyond the limit; no
// certificate matches it then.
func TestRegisteredNameWithAnEncodingBeyondTheLimit(t *testing.T) {
	value := strings.TrimSuffix(strings.Repeat("DC=,", 2048), ",")
	if name := parse(t, value); len(name.relative) != 2048 {
		t.Fatalf("%d relative names", len(name.relative))
	}
	der := derName(t, slices.Repeat([][]testAttribute{one(utf8Attribute(oidDC, ""))}, 2048)...)
	if len(der) != 36868 {
		t.Fatalf("%d bytes", len(der))
	}
	if _, err := FromDER(der); !errors.Is(err, ErrEncodingTooLong) {
		t.Fatalf("FromDER: %v", err)
	}
}
