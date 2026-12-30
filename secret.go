package main

// Passwords and recovery keys in memory.
//
// A Go string can't be erased, and the daemon runs for months: a password it
// received as a string would linger in its memory until the garbage collector
// happened to reuse the spot. So secrets travel as a secret (a byte slice the
// daemon owns), are decoded straight from the request into it, and are wiped
// when the request is done. Hash functions read them without copying.
//
// This narrows, but can't close, the window: the hash implementations keep
// transient internal state of their own. Nobody else can read the daemon's
// memory while it runs anyway (its hooks refuse ptrace and /proc access).

import (
	"encoding/json"
	"errors"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

// secret is a password or recovery key. It prints as [secret], so it can't
// end up in a log by mistake.
type secret []byte

func (s secret) String() string { return "[secret]" }

// wipe overwrites s with zeros.
func (s secret) wipe() { clear(s) }

// unsafeString views s as a string without copying, for APIs that take a
// string. The string must not outlive s or be kept.
func (s secret) unsafeString() string {
	return unsafe.String(unsafe.SliceData(s), len(s))
}

func (s secret) MarshalJSON() ([]byte, error) { return json.Marshal(s.unsafeString()) }

// UnmarshalJSON decodes a JSON string into a new buffer, without building a
// Go string on the way. The output is never longer than the input, so the
// buffer never has to grow (which would leave a copy behind).
func (s *secret) UnmarshalJSON(data []byte) error {
	if len(data) == 4 && data[0] == 'n' && data[1] == 'u' && data[2] == 'l' && data[3] == 'l' {
		*s = nil
		return nil
	}
	if len(data) < 2 || data[0] != '"' || data[len(data)-1] != '"' {
		return errors.New("password must be a JSON string")
	}
	in := data[1 : len(data)-1]
	out := make(secret, 0, len(in))
	bad := func() error {
		out[:cap(out)].wipe()
		return errors.New("password: invalid JSON string escape")
	}
	for i := 0; i < len(in); i++ {
		c := in[i]
		if c != '\\' {
			out = append(out, c)
			continue
		}
		if i++; i >= len(in) {
			return bad()
		}
		switch in[i] {
		case '"', '\\', '/':
			out = append(out, in[i])
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r, ok := hex4(in[i+1:])
			if !ok {
				return bad()
			}
			i += 4
			if utf16.IsSurrogate(r) {
				if i+6 < len(in) && in[i+1] == '\\' && in[i+2] == 'u' {
					if r2, ok := hex4(in[i+3:]); ok {
						if p := utf16.DecodeRune(r, r2); p != utf8.RuneError {
							r = p
							i += 6
						}
					}
				}
				if utf16.IsSurrogate(r) {
					r = utf8.RuneError
				}
			}
			out = utf8.AppendRune(out, r)
		default:
			return bad()
		}
	}
	*s = out
	return nil
}

// hex4 reads four hex digits.
func hex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var r rune
	for _, c := range b[:4] {
		switch {
		case c >= '0' && c <= '9':
			r = r<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			r = r<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	return r, true
}
