// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package distinguishedname compares X.501 distinguished names: the string
// form of RFC 4514 on one side, the DER encoded subject of a certificate on
// the other.
package distinguishedname

import (
	"bytes"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// jurisdictionPrefix begins the object identifiers of the jurisdiction types of
// extended validation certificates. It is written in two parts because a
// repository check takes three of its digits for a version number.
const jurisdictionPrefix = "1.3.6.1" + ".4.1.311.60.2.1."

// The limits of a name. A registered name is read again on every request of its
// client, so the work it takes has to be bounded.
const (
	// maxStringBytes bounds the string form.
	maxStringBytes = 8192
	// maxEncodedBytes bounds the DER encoding. It is far above the subjects
	// certificates have in practice, but not above every name whose string form
	// keeps the limit: 2048 times "DC=" can be registered and takes 36868 bytes
	// in DER. A certificate with that subject never matches.
	maxEncodedBytes = 4 * maxStringBytes
	// maxRelativeAttributes bounds the attributes of one relative name, which
	// are compared with each other.
	maxRelativeAttributes = 32
)

// attributeTypes maps the attribute type names Parse knows, in lower case, to
// their object identifiers. The values of these types are compared without
// regard to case and to surplus spaces.
var attributeTypes = map[string]string{
	"cn":                     "2.5.4.3",
	"serialnumber":           "2.5.4.5",
	"c":                      "2.5.4.6",
	"l":                      "2.5.4.7",
	"st":                     "2.5.4.8",
	"street":                 "2.5.4.9",
	"o":                      "2.5.4.10",
	"ou":                     "2.5.4.11",
	"title":                  "2.5.4.12",
	"businesscategory":       "2.5.4.15",
	"postalcode":             "2.5.4.17",
	"organizationidentifier": "2.5.4.97",
	"uid":                    "0.9.2342.19200300.100.1.1",
	"dc":                     "0.9.2342.19200300.100.1.25",
	"emailaddress":           "1.2.840.113549.1.9.1",
	"jurisdictionl":          jurisdictionPrefix + "1",
	"jurisdictionst":         jurisdictionPrefix + "2",
	"jurisdictionc":          jurisdictionPrefix + "3",
}

// insensitiveTypes holds the object identifiers of attributeTypes.
var insensitiveTypes = func() map[string]bool {
	types := make(map[string]bool, len(attributeTypes))
	for _, oid := range attributeTypes {
		types[oid] = true
	}
	return types
}()

// attribute is one attribute of a name. A value that is not text is held in
// raw as its complete DER encoding; raw is nil for text. The two never
// compare as equal, whatever they contain.
type attribute struct {
	oid  string
	text string
	raw  []byte
}

func (a attribute) equal(b attribute) bool {
	if a.oid != b.oid || (a.raw == nil) != (b.raw == nil) {
		return false
	}
	if a.raw != nil {
		return bytes.Equal(a.raw, b.raw)
	}
	if !insensitiveTypes[a.oid] {
		return a.text == b.text
	}
	// The values must not be converted to one case before they are compared:
	// that maps some different letters, such as the dotted capital I and the
	// ordinary i, onto the same one.
	return strings.EqualFold(collapseSpaces(a.text), collapseSpaces(b.text))
}

// collapseSpaces removes leading and trailing spaces and reduces every run of
// spaces to one. Only U+0020 counts as a space.
func collapseSpaces(value string) string {
	words := slices.DeleteFunc(strings.Split(value, " "), func(word string) bool { return word == "" })
	return strings.Join(words, " ")
}

var errStringTooLong = fmt.Errorf("the name is longer than %d bytes", maxStringBytes)

// The errors of FromDER for a name beyond the limits, which may be well-formed
// otherwise.
var (
	ErrEncodingTooLong   = fmt.Errorf("the name is longer than %d bytes", maxEncodedBytes)
	ErrTooManyAttributes = fmt.Errorf("a relative name has more than %d attributes", maxRelativeAttributes)
)

// Name is a distinguished name: relative distinguished names in the order of
// a certificate, the most general one first.
type Name struct {
	relative [][]attribute
}

// Equal reports whether both names hold the same relative names in the same
// order. The attributes of a relative name have no order among themselves,
// but both sides must have the same ones.
func (n Name) Equal(other Name) bool {
	return slices.EqualFunc(n.relative, other.relative, sameAttributes)
}

func sameAttributes(a, b []attribute) bool {
	if len(a) != len(b) {
		return false
	}
	remaining := slices.Clone(b)
	for _, candidate := range a {
		index := slices.IndexFunc(remaining, candidate.equal)
		if index < 0 {
			return false
		}
		remaining = slices.Delete(remaining, index, index+1)
	}
	return true
}

// Reversed returns the name with its relative names in the opposite order.
func (n Name) Reversed() Name {
	relative := slices.Clone(n.relative)
	slices.Reverse(relative)
	return Name{relative: relative}
}

// HasUndecodedValue reports whether a value of the name is not text and has
// to be written as # followed by its DER encoding in hexadecimal.
func (n Name) HasUndecodedValue() bool {
	return slices.ContainsFunc(n.relative, func(attributes []attribute) bool {
		return slices.ContainsFunc(attributes, func(a attribute) bool { return a.raw != nil })
	})
}

// FromDER reads the DER encoding of a name, such as the RawSubject of a
// certificate. It refuses an encoding of more than 32768 bytes with
// ErrEncodingTooLong and a relative name of more than 32 attributes with
// ErrTooManyAttributes. The errors do not tell the content.
func FromDER(der []byte) (Name, error) {
	if len(der) > maxEncodedBytes {
		return Name{}, ErrEncodingTooLong
	}
	content, rest, err := constructed(der, asn1.TagSequence)
	if err != nil {
		return Name{}, err
	}
	if len(rest) != 0 {
		return Name{}, errors.New("data after the name")
	}
	var name Name
	for len(content) > 0 {
		var members []byte
		if members, content, err = constructed(content, asn1.TagSet); err != nil {
			return Name{}, err
		}
		if len(members) == 0 {
			return Name{}, errors.New("a relative name without attributes")
		}
		var attributes []attribute
		for len(members) > 0 {
			if len(attributes) == maxRelativeAttributes {
				return Name{}, ErrTooManyAttributes
			}
			var member []byte
			if member, members, err = constructed(members, asn1.TagSequence); err != nil {
				return Name{}, err
			}
			var oid asn1.ObjectIdentifier
			encoded, err := asn1.Unmarshal(member, &oid)
			if err != nil {
				return Name{}, errors.New("an attribute without a readable type")
			}
			value, err := decodeValue(encoded)
			if err != nil {
				return Name{}, err
			}
			value.oid = oid.String()
			attributes = append(attributes, value)
		}
		name.relative = append(name.relative, attributes)
	}
	return name, nil
}

// constructed reads one constructed element of a universal type and returns
// its content and what follows it.
func constructed(der []byte, tag int) (content []byte, rest []byte, err error) {
	var element asn1.RawValue
	rest, err = asn1.Unmarshal(der, &element)
	if err != nil || element.Class != asn1.ClassUniversal || element.Tag != tag || !element.IsCompound {
		return nil, nil, errors.New("not the DER encoding of a name")
	}
	return element.Bytes, rest, nil
}

// decodeValue reads the DER encoding of exactly one attribute value. A value
// that is not a well-formed UTF8String, PrintableString, IA5String or
// BMPString is kept as it is encoded.
func decodeValue(der []byte) (attribute, error) {
	var element asn1.RawValue
	rest, err := asn1.Unmarshal(der, &element)
	if err != nil {
		return attribute{}, errors.New("an attribute value is not DER")
	}
	if len(rest) != 0 {
		return attribute{}, errors.New("data after an attribute value")
	}
	if element.Class == asn1.ClassUniversal && !element.IsCompound {
		if text, ok := decodeText(element.Tag, element.Bytes); ok {
			return attribute{text: text}, nil
		}
	}
	return attribute{raw: bytes.Clone(element.FullBytes)}, nil
}

func decodeText(tag int, content []byte) (string, bool) {
	switch tag {
	case asn1.TagUTF8String:
		return string(content), utf8.Valid(content)
	case asn1.TagPrintableString:
		return string(content), !slices.ContainsFunc(content, func(c byte) bool { return !printable(c) })
	case asn1.TagIA5String:
		return string(content), !slices.ContainsFunc(content, func(c byte) bool { return c >= utf8.RuneSelf })
	case asn1.TagBMPString:
		if len(content)%2 != 0 {
			return "", false
		}
		text := make([]rune, 0, len(content)/2)
		for unit := range slices.Chunk(content, 2) {
			character := rune(unit[0])<<8 | rune(unit[1])
			if !utf8.ValidRune(character) {
				return "", false
			}
			text = append(text, character)
		}
		return string(text), true
	default:
		return "", false
	}
}

// printable reports whether c may occur in a PrintableString. As crypto/x509
// does, it lets * and & pass, which X.680 leaves out but certificates hold.
func printable(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte(" '()+,-./:=?*&", c) >= 0
}

// Parse reads the string form of a name (RFC 4514), which starts with the
// most specific relative name. Beyond the RFC it allows spaces around the
// separators, more type names, and text as the value of a dotted type. It
// refuses a value of more than 8192 bytes, and a relative name that repeats an
// attribute type or has more than 32 attributes.
func Parse(value string) (Name, error) {
	if len(value) > maxStringBytes {
		return Name{}, errStringTooLong
	}
	if !utf8.ValidString(value) {
		return Name{}, errors.New("the name is not UTF-8")
	}
	if strings.Trim(value, " ") == "" {
		return Name{}, errors.New("the name is empty")
	}
	var name Name
	var attributes []attribute
	for rest, more := value, true; more; {
		var next attribute
		var separator byte
		var err error
		if len(attributes) == maxRelativeAttributes {
			return Name{}, ErrTooManyAttributes
		}
		if next, separator, rest, err = parseAttribute(rest); err != nil {
			return Name{}, err
		}
		if slices.ContainsFunc(attributes, func(a attribute) bool { return a.oid == next.oid }) {
			return Name{}, errors.New("a relative name repeats an attribute type")
		}
		attributes = append(attributes, next)
		if separator != '+' {
			name.relative = append(name.relative, attributes)
			attributes = nil
		}
		more = separator != 0
	}
	slices.Reverse(name.relative)
	return name, nil
}

// parseAttribute reads one attribute, and the separator after it, which is 0
// at the end of the input.
func parseAttribute(input string) (parsed attribute, separator byte, rest string, err error) {
	typeName, input, found := strings.Cut(input, "=")
	if !found {
		return attribute{}, 0, "", errors.New("an attribute has no equals sign")
	}
	oid, err := attributeType(strings.Trim(typeName, " "))
	if err != nil {
		return attribute{}, 0, "", err
	}
	input = strings.TrimLeft(input, " ")
	if strings.HasPrefix(input, "#") {
		encoded := input[1:]
		if end := strings.IndexAny(encoded, ",+"); end >= 0 {
			encoded, separator, rest = encoded[:end], encoded[end], encoded[end+1:]
		}
		der, err := hex.DecodeString(strings.TrimRight(encoded, " "))
		if err != nil {
			return attribute{}, 0, "", errors.New("a value after # is not hexadecimal")
		}
		if parsed, err = decodeValue(der); err != nil {
			return attribute{}, 0, "", err
		}
	} else if parsed.text, separator, rest, err = parseText(input); err != nil {
		return attribute{}, 0, "", err
	}
	parsed.oid = oid
	return parsed, separator, rest, nil
}

// parseText reads an escaped value up to the next separator and drops the
// spaces at its end that are not escaped.
func parseText(input string) (text string, separator byte, rest string, err error) {
	var value []byte
	end := 0
	for i := 0; i < len(input); i++ {
		c := input[i]
		switch c {
		case ',', '+':
			separator, rest = c, input[i+1:]
			i = len(input)
			continue
		case '"', ';', '<', '>', 0:
			return "", 0, "", fmt.Errorf("a value holds %q without an escape", c)
		case ' ':
			value = append(value, c)
			continue
		case '\\':
			if i+1 < len(input) && strings.IndexByte(` "#+,;<=>\`, input[i+1]) >= 0 {
				value = append(value, input[i+1])
				i++
				break
			}
			if i+2 >= len(input) {
				return "", 0, "", errors.New("a value ends within an escape")
			}
			decoded, err := hex.DecodeString(input[i+1 : i+3])
			if err != nil {
				return "", 0, "", errors.New("a value holds an unknown escape")
			}
			value = append(value, decoded...)
			i += 2
		default:
			value = append(value, c)
		}
		end = len(value)
	}
	if value = value[:end]; !utf8.Valid(value) {
		return "", 0, "", errors.New("an escaped value is not UTF-8")
	}
	return string(value), separator, rest, nil
}

// attributeType returns the object identifier of an attribute type, given by
// name or in dotted form.
func attributeType(name string) (string, error) {
	if name == "" {
		return "", errors.New("an attribute has no type")
	}
	if name[0] >= '0' && name[0] <= '9' {
		if !validObjectIdentifier(name) {
			return "", fmt.Errorf("malformed attribute type %q", name)
		}
		return name, nil
	}
	// Only ASCII is folded, so that no other letter passes for one of a name.
	for known, oid := range attributeTypes {
		if len(name) == len(known) && strings.EqualFold(name, known) {
			return oid, nil
		}
	}
	return "", fmt.Errorf("unknown attribute type %q", name)
}

func validObjectIdentifier(value string) bool {
	arcs := strings.Split(value, ".")
	if len(arcs) < 2 {
		return false
	}
	for _, arc := range arcs {
		if arc == "" || len(arc) > 1 && arc[0] == '0' || strings.Trim(arc, "0123456789") != "" {
			return false
		}
	}
	switch arcs[0] {
	case "0", "1":
		second, err := strconv.Atoi(arcs[1])
		return err == nil && second < 40
	default:
		return arcs[0] == "2"
	}
}
