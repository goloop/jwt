package jwt

import "encoding/base64"

// JWS uses base64url without padding for every segment (RFC 7515 section 2).

// encodeSegment base64url-encodes b without padding.
func encodeSegment(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// decodeSegment decodes a base64url segment without padding. It first checks
// the alphabet by hand: the standard library decoder silently skips CR and LF,
// so a compact-serialization segment could otherwise smuggle line breaks. A
// JWS segment must be pure unpadded base64url, nothing else.
//
// The decoding is strict about the bits past the last byte as well. The last
// character of a segment can carry bits that belong to no byte, and a lenient
// decoder ignores them, so several spellings would decode to one signature:
// a token could be altered and still verify. Only the spelling an encoder
// produces is accepted.
func decodeSegment(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z',
			c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return nil, base64.CorruptInputError(i)
		}
	}
	return strictEncoding.DecodeString(s)
}

var strictEncoding = base64.RawURLEncoding.Strict()
