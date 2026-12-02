package shadow_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/twinbox-dev/twinbox/internal/shadow"
)

func TestShadowPrivacyCorpusRecursiveAllowlistAndRetentionPurge(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "shadow.jsonl")
	rec, err := shadow.NewRecorderWithOptions(outPath, shadow.RecorderOptions{
		AllowFields:   []string{"channel", "text", "customer.tier", "customer.email"},
		OmitResponses: true,
		RetentionDays: 7,
	})
	if err != nil {
		t.Fatalf("new recorder: %v", err)
	}

	// Expired record (30 days ago)
	oldTime := time.Now().UTC().Add(-30 * 24 * time.Hour)
	if err := rec.RecordAt("slack_post_message", map[string]any{"channel": "ops", "text": "Old expired message"}, nil, 200, "allow", "", oldTime); err != nil {
		t.Fatalf("record old: %v", err)
	}

	synthStripe := strings.Join([]string{"sk", "live", "51GoPrivacyCorpusTest987654"}, "_")
	err = rec.Record("slack_post_message", map[string]any{
		"channel": "ops",
		"text":    "Call alice.smith@corp.example at (415) 555-8291 from 203.0.113.42 using " + synthStripe + " Bearer topSecretToken123456",
		"customer": map[string]any{
			"tier":               "enterprise",
			"email":              "alice.smith@corp.example",
			"full_name":          "Alice Smith",
			"street_address":     "742 Evergreen Terrace",
			"nested_secret_memo": "Confidential M&A Project Phoenix",
		},
		"unstructured_notes": "Top secret acquisition",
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
		"Top secret acquisition",
		"raw upstream body",
	} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("found residual sensitive string %q in shadow recording: %s", forbidden, raw)
		}
	}
	for _, expected := range []string{
		`"tier":"enterprise"`,
		"user_001@synthetic.twinbox.local",
		"+1-555-0101",
		"198.51.100.1",
		"[OMITTED:NOT_ALLOWLISTED]",
		"[OMITTED:DATA_MINIMIZATION]",
	} {
		if !strings.Contains(raw, expected) {
			t.Fatalf("missing expected privacy marker %q in: %s", expected, raw)
		}
	}

	// TB-07: Verifiable retention purge removes expired entry and keeps fresh entry with 0600 perms
	purgeRes, err := shadow.PurgeExpiredRecords(outPath, time.Now().UTC())
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if purgeRes.Removed != 1 || purgeRes.Kept != 1 {
		t.Fatalf("expected removed=1 kept=1, got %+v", purgeRes)
	}
	afterRaw, _ := os.ReadFile(outPath)
	if strings.Contains(string(afterRaw), "Old expired message") || !strings.Contains(string(afterRaw), "enterprise") {
		t.Fatalf("unexpected post-purge contents: %s", string(afterRaw))
	}
	st2, _ := os.Stat(outPath)
	if st2.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 after purge, got %o", st2.Mode().Perm())
	}
}
