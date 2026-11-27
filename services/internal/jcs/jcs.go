// Package jcs is the Go mirror of pulse-core's RFC 8785 JSON
// Canonicalization Scheme. Go services use it to recompute the canonical
// bytes they bind the BAV result to (and, from later milestones, content
// hashes). Duplicate object keys and invalid UTF-8 are rejected.
package jcs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// ErrInvalid wraps every canonicalization failure.
var ErrInvalid = errors.New("jcs: invalid input")

// Transform parses JSON text and returns its canonical form.
func Transform(in []byte) ([]byte, error) {
	if !utf8.Valid(in) {
		return nil, fmt.Errorf("%w: invalid UTF-8", ErrInvalid)
	}
	dec := json.NewDecoder(bytes.NewReader(in))
	dec.UseNumber()
	var out bytes.Buffer
	if err := value(dec, &out); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data", ErrInvalid)
	}
	return out.Bytes(), nil
}

func value(dec *json.Decoder, out *bytes.Buffer) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return emit(dec, tok, out)
}

func emit(dec *json.Decoder, tok json.Token, out *bytes.Buffer) error {
	switch t := tok.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		if t {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case json.Number:
		f, err := strconv.ParseFloat(string(t), 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return fmt.Errorf("%w: number %q", ErrInvalid, string(t))
		}
		out.WriteString(FormatNumber(f))
	case string:
		writeString(t, out)
	case json.Delim:
		switch t {
		case '[':
			out.WriteByte('[')
			first := true
			for dec.More() {
				if !first {
					out.WriteByte(',')
				}
				first = false
				if err := value(dec, out); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil {
				return fmt.Errorf("%w: %v", ErrInvalid, err)
			}
			out.WriteByte(']')
		case '{':
			type member struct {
				key  string
				utf  []uint16
				body []byte
			}
			var ms []member
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return fmt.Errorf("%w: %v", ErrInvalid, err)
				}
				k, ok := kt.(string)
				if !ok {
					return fmt.Errorf("%w: non-string key", ErrInvalid)
				}
				if seen[k] {
					return fmt.Errorf("%w: duplicate key %q", ErrInvalid, k)
				}
				seen[k] = true
				var b bytes.Buffer
				if err := value(dec, &b); err != nil {
					return err
				}
				ms = append(ms, member{k, utf16.Encode([]rune(k)), b.Bytes()})
			}
			if _, err := dec.Token(); err != nil {
				return fmt.Errorf("%w: %v", ErrInvalid, err)
			}
			// RFC 8785 §3.2.3: sort by UTF-16 code units.
			sort.Slice(ms, func(i, j int) bool {
				a, b := ms[i].utf, ms[j].utf
				for x := 0; x < len(a) && x < len(b); x++ {
					if a[x] != b[x] {
						return a[x] < b[x]
					}
				}
				return len(a) < len(b)
			})
			out.WriteByte('{')
			for i, m := range ms {
				if i > 0 {
					out.WriteByte(',')
				}
				writeString(m.key, out)
				out.WriteByte(':')
				out.Write(m.body)
			}
			out.WriteByte('}')
		default:
			return fmt.Errorf("%w: unexpected delimiter %v", ErrInvalid, t)
		}
	default:
		return fmt.Errorf("%w: unexpected token", ErrInvalid)
	}
	return nil
}

func writeString(s string, out *bytes.Buffer) {
	out.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(out, `\u%04x`, r)
			} else {
				out.WriteRune(r)
			}
		}
	}
	out.WriteByte('"')
}

// FormatNumber renders a finite double with the ECMAScript
// Number.prototype.toString algorithm (RFC 8785 §3.2.2.3).
func FormatNumber(f float64) string {
	if f == 0 {
		return "0"
	}
	neg := f < 0
	if neg {
		f = -f
	}
	// Shortest round-trip digits and decimal exponent.
	e := strconv.FormatFloat(f, 'e', -1, 64) // d.ddddde±xx
	mant, expS, _ := strings.Cut(e, "e")
	digits := strings.Replace(mant, ".", "", 1)
	exp, _ := strconv.Atoi(expS)
	k := len(digits)
	n := exp + 1 // position of the decimal point relative to digits
	var s string
	switch {
	case k <= n && n <= 21:
		s = digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		s = digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		s = "0." + strings.Repeat("0", -n) + digits
	default:
		sign := "+"
		if n-1 < 0 {
			sign = "-"
		}
		ex := n - 1
		if ex < 0 {
			ex = -ex
		}
		if k == 1 {
			s = digits + "e" + sign + strconv.Itoa(ex)
		} else {
			s = digits[:1] + "." + digits[1:] + "e" + sign + strconv.Itoa(ex)
		}
	}
	if neg {
		return "-" + s
	}
	return s
}
