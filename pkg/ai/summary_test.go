package ai

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/harekrishnarai/flowlyt/v2/pkg/terminal"
)

// The summary box is measured in terminal cells, not bytes: a multi-byte
// provider or model name must not be split mid-rune or push the border out.
func TestFormatAISummaryKeepsRunesIntact(t *testing.T) {
	lines := formatAISummary(
		AISummary{TotalAnalyzed: 12, LikelyTruePositives: 3, HighConfidence: 2},
		Provider("openai"),
		"模型-日本語-🚀-a-model-name-long-enough-to-be-truncated",
	)
	if len(lines) == 0 {
		t.Fatal("formatAISummary returned no lines")
	}

	wantWidth := terminal.DisplayWidth(lines[0])
	for i, line := range lines {
		if !utf8.ValidString(line) {
			t.Fatalf("line %d is not valid UTF-8 (rune split): %q", i, line)
		}
		if got := terminal.DisplayWidth(line); got != wantWidth {
			t.Errorf("line %d width = %d, want %d: %q", i, got, wantWidth, line)
		}
		if strings.ContainsRune(line, utf8.RuneError) {
			t.Errorf("line %d contains U+FFFD: %q", i, line)
		}
	}
}
