package scanner

import (
	"context"
	"testing"
)

func TestPIIScanner_PhoneJP(t *testing.T) {
	s := NewPIIScanner()
	ctx := context.Background()
	pos := []string{
		"call 090-1234-5678",
		"call 08012345678",
		"call 070 1234 5678",
		"call 060-1234-5678",
		"office 03-1234-5678",
		"office 011-123-4567",
		"call +81-90-1234-5678",
		"office +81 3 1234 5678",
	}
	for _, txt := range pos {
		fs, _ := s.Scan(ctx, []byte(txt))
		if !hasCategory(fs, "phone_jp") {
			t.Errorf("want phone_jp in %q: %+v", txt, fs)
		}
	}
	neg := []string{
		"order 9012345678 shipped", // no trunk prefix or country code
		"call 020-1234-5678",       // not a mobile or landline prefix
		"call 090-1234-567",        // a mobile missing a digit
		"reference 090123456789",   // longer than a phone number
		"reference 090-1234-56789", // longer than a phone number
		"Ara +90 532 123 45 67",    // Turkish numbers belong to phone_tr
		"call +1 415 555 0132",     // other countries belong to phone
	}
	for _, txt := range neg {
		fs, _ := s.Scan(ctx, []byte(txt))
		if hasCategory(fs, "phone_jp") {
			t.Errorf("should not match phone_jp: %q", txt)
		}
	}
	// A +81 number is phone_jp, not also the generic phone category, and
	// other +-prefixed numbers still answer as phone.
	fs, _ := s.Scan(ctx, []byte("call +81-90-1234-5678"))
	if hasCategory(fs, "phone") {
		t.Errorf("+81 number should not also match phone: %+v", fs)
	}
	fs, _ = s.Scan(ctx, []byte("call +44 20 7946 0958"))
	if !hasCategory(fs, "phone") {
		t.Errorf("want phone for a +44 number: %+v", fs)
	}
	fs, _ = s.Scan(ctx, []byte("Ara +90 532 123 45 67"))
	if !hasCategory(fs, "phone_tr") {
		t.Errorf("want phone_tr for a +90 number: %+v", fs)
	}
}
