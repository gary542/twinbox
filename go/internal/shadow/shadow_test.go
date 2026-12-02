package shadow_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/twinbox-dev/twinbox/internal/shadow"
)

func TestShadowPrivacyCorpusAllowlistAndPermissions(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "shadow.jsonl")
	rec, err := shadow.NewRecorderWithOptions(outPath, shadow.RecorderOptions{
		AllowFields:   []string{"channel", "text", "customer"},
		OmitResponses: true,
		RetentionDays: 14,
	})
	if err != nil {
		t.Fatalf("new recorder: %v", err)
	}

	synthStripe := strings.Join([]string{"sk", "live", "51GoPrivacyCorpusTest987654"}, "_")
	err = rec.Record("slack_post_message", map[string]any{
		"channel": "ops",
		"text":    "Call alice.smith@corp.example at (415) 555-8291 from 203.0.113.42 using " + synthStripe + " Bearer topSecretToken123456",
		"customer": map[string]any{
			"full_name":      "Alice Smith",
			"street_address": "742 Evergreen Terrace",
			"email":          "alice.smith@corp.example",
		},
		"unstructured_notes": "Confidential M&A Project Phoenix",
	}, map[string]any{"secret": "raw upstream body"}, 200, "allow", "")
	if err != nil {
		t.Fatalf("record: %v", err)
	}

	st, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", perm)
	}

	rawBytes, _ := os.ReadFile(outPath)
	raw := string(rawBytes)
	for _, forbidden := range []string{
		"alice.smith@corp.example",
		"415",
		"203.0.113.42",
		synthStripe,
		"topSecretToken123456",
		"Alice Smith",
		"742 Evergreen Terrace",
		"Project Phoenix",
		"raw upstream body",
	} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("found residual sensitive string %q in shadow recording: %s", forbidden, raw)
		}
	}
	for _, expected := range []string{
		"user_001@synthetic.twinbox.local",
		"+1-555-0101",
		"198.51.100.1",
		"[OMITTED:NOT_ALLOWLISTED]",
		"[OMITTED:DATA_MINIMIZATION]",
		"[REDACTED:FIELD_FULL_NAME]",
	} {
		if !strings.Contains(raw, expected) {
			t.Fatalf("missing expected privacy marker %q in: %s", expected, raw)
		}
	}
}
