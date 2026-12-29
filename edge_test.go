package jwt

import (
	"errors"
	"strings"
	"testing"
	"time"
)

var edgeKey = []byte(strings.Repeat("k", 32))

func edgeToken(t *testing.T) (string, func() time.Time) {
	t.Helper()
	now := time.Unix(1_800_000_000, 0)
	token, err := Sign(Claims{Subject: "u1", ExpiresAt: now.Add(time.Hour).Unix()}, edgeKey)
	if err != nil {
		t.Fatal(err)
	}
	return token, func() time.Time { return now }
}

// A token has one spelling. The last character of a segment can carry bits
// that belong to no byte; changing them must not leave a token that verifies.
func TestSegmentsHaveOneSpelling(t *testing.T) {
	token, clock := edgeToken(t)
	if _, err := Verify(token, edgeKey, WithClock(clock)); err != nil {
		t.Fatal(err)
	}

	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	parts := strings.Split(token, ".")
	accepted := 0
	for seg := range parts {
		last := parts[seg][len(parts[seg])-1]
		for i := 0; i < len(alphabet); i++ {
			if alphabet[i] == last {
				continue
			}
			changed := append([]string(nil), parts...)
			changed[seg] = parts[seg][:len(parts[seg])-1] + string(alphabet[i])
			if _, err := Verify(strings.Join(changed, "."), edgeKey, WithClock(clock)); err == nil {
				accepted++
				t.Errorf("segment %d ending in %q instead of %q still verifies", seg, alphabet[i], last)
			}
		}
	}
	if accepted > 0 {
		t.Fatalf("%d altered tokens verify", accepted)
	}

	// The segments alone: only the canonical spelling decodes.
	for _, s := range []string{"QQ", "QUI", "QUJD"} { // "A", "AB", "ABC"
		if _, err := decodeSegment(s); err != nil {
			t.Errorf("decodeSegment(%q): %v", s, err)
		}
	}
	for _, s := range []string{"QR", "QUJ", "Q", "QQ=", "QQ==", "Q Q", "QQ\n"} {
		if b, err := decodeSegment(s); err == nil {
			t.Errorf("decodeSegment(%q) = %q, want an error", s, b)
		}
	}
}

// A token is three segments, whatever the header looks like.
func TestSegmentCount(t *testing.T) {
	token, clock := edgeToken(t)
	parts := strings.Split(token, ".")

	for name, bad := range map[string]string{
		"empty":            "",
		"one segment":      parts[0],
		"two segments":     parts[0] + "." + parts[1],
		"four segments":    token + ".x",
		"trailing dot":     token + ".",
		"leading dot":      "." + token,
		"empty header":     "." + parts[1] + "." + parts[2],
		"empty payload":    parts[0] + ".." + parts[2],
		"empty signature":  parts[0] + "." + parts[1] + ".",
		"dots only":        "..",
		"signature dotted": parts[0] + "." + parts[1] + "." + parts[2][:4] + "." + parts[2][4:],
	} {
		if _, err := Verify(bad, edgeKey, WithClock(clock)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v, want ErrMalformed", name, err)
		}
	}
}

// A header other than the one Sign writes is still read and checked.
func TestOtherHeaders(t *testing.T) {
	_, clock := edgeToken(t)
	payload := encodeSegment([]byte(`{"sub":"u1","exp":1800003600}`))

	make := func(header string) string {
		in := encodeSegment([]byte(header)) + "." + payload
		return in + "." + encodeSegment(sign(edgeKey, in))
	}

	for _, header := range []string{
		`{"typ":"JWT","alg":"HS256"}`,
		`{"alg":"HS256"}`,
		`{ "alg" : "HS256", "typ" : "at+jwt", "kid" : "k1" }`,
		`{"alg":"HS256","crit":[]}`,
	} {
		c, err := Verify(make(header), edgeKey, WithClock(clock))
		if err != nil || c.Subject != "u1" {
			t.Errorf("%s: %+v, %v", header, c, err)
		}
	}

	for header, want := range map[string]error{
		`{"alg":"none","typ":"JWT"}`:     ErrAlgMismatch,
		`{"alg":"hs256"}`:                ErrAlgMismatch,
		`{"alg":"HS512"}`:                ErrAlgMismatch,
		`{"typ":"JWT"}`:                  ErrAlgMismatch,
		`{"alg":"HS256","crit":["b64"]}`: ErrUnsupportedCritical,
		`{"alg":"HS256"`:                 ErrMalformed,
		`["HS256"]`:                      ErrMalformed,
		`{"alg":"HS256","crit":"b64"}`:   ErrMalformed,
	} {
		if _, err := Verify(make(header), edgeKey, WithClock(clock)); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", header, err, want)
		}
	}
}
