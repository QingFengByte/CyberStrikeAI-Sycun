package surfaceingest

import (
	"strings"
	"testing"
)

func TestExtractSurfaceInvalidUTF8(t *testing.T) {
	line := strings.Repeat("a", 80) + strings.Repeat("\xff", 10) + " index.asp"
	hits, truncated := ExtractSurface(line, nil)
	if truncated || len(hits) != 0 {
		t.Fatalf("unexpected result with no seeds: hits=%+v truncated=%v", hits, truncated)
	}
}

func TestExtractSurfaceEmailBoundaries(t *testing.T) {
	seeds := []ScopeSeed{{Domain: "example.com"}}
	for _, line := range []string{
		"\xff user@mail.example.com EXAMPLE.COM",
		"\u0130 user@mail.example.com EXAMPLE.COM", // Lowercasing U+0130 shortens its UTF-8 encoding.
		"user@example.com example.com",
		"example.com user@mail.example.com",
	} {
		hits, truncated := ExtractSurface(line, seeds)
		if truncated || len(hits) != 1 || hits[0].Domain != "example.com" {
			t.Errorf("ExtractSurface(%q): hits=%+v truncated=%v", line, hits, truncated)
		}
	}
}
