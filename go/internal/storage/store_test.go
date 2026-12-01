package storage

import (
	"database/sql"
	"testing"
	"time"
)

func TestStoreSnapshotDiffAndReset(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir, "default")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer st.Close()

	counts, err := st.Seed(&SeedData{
		GitHub: &GitHubSeed{
			Issues: []GitHubIssueSeed{
				{Owner: "acme", Repo: "app", Number: 42, Title: "Refund request", Body: "Please refund", State: "open"},
			},
		},
		Stripe: &StripeSeed{
			Charges: []StripeChargeSeed{
				{ID: "ch_prod_999", Amount: 500000, Currency: "usd", Description: "Enterprise annual"},
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}
	if counts["github_issues"] != 1 || counts["stripe_charges"] != 1 {
		t.Fatalf("unexpected seed counts: %+v", counts)
	}

	start := time.Now()
	if _, err := st.CreateSnapshot("baseline"); err != nil {
		t.Fatalf("CreateSnapshot failed: %v", err)
	}
	snapDur := time.Since(start)
	t.Logf("snapshot duration: %v", snapDur)

	// Mutate: add a comment, modify issue #42, add a refund
	err = st.WithDB(func(db *sql.DB) error {
		if _, err := db.Exec(`INSERT INTO github_comments (owner, repo, issue_number, body, author, created_at) VALUES ('acme','app',42,'Looked into it','agent','2026-01-01T00:00:00Z')`); err != nil {
			return err
		}
		if _, err := db.Exec(`UPDATE github_issues SET state='closed' WHERE number=42`); err != nil {
			return err
		}
		if _, err := db.Exec(`DELETE FROM stripe_charges WHERE id='ch_prod_999'`); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("mutate failed: %v", err)
	}

	diff, err := st.ComputeStateDiff("baseline")
	if err != nil {
		t.Fatalf("ComputeStateDiff failed: %v", err)
	}
	if len(diff.Tables["github_comments"].Added) != 1 {
		t.Fatalf("expected 1 added comment, got %d", len(diff.Tables["github_comments"].Added))
	}
	if len(diff.Tables["github_issues"].Modified) != 1 {
		t.Fatalf("expected 1 modified issue, got %d", len(diff.Tables["github_issues"].Modified))
	}
	if len(diff.Tables["stripe_charges"].Removed) != 1 {
		t.Fatalf("expected 1 removed charge, got %d", len(diff.Tables["stripe_charges"].Removed))
	}

	// Reset and verify rollback
	resetStart := time.Now()
	if err := st.RestoreSnapshot("baseline"); err != nil {
		t.Fatalf("RestoreSnapshot failed: %v", err)
	}
	t.Logf("reset duration: %v", time.Since(resetStart))

	state, err := st.GetState()
	if err != nil {
		t.Fatalf("GetState failed: %v", err)
	}
	if len(state["github_comments"]) != 0 {
		t.Fatalf("expected 0 comments after reset, got %d", len(state["github_comments"]))
	}
	if len(state["stripe_charges"]) != 1 {
		t.Fatalf("expected 1 charge after reset, got %d", len(state["stripe_charges"]))
	}
	if state["github_issues"][0]["state"] != "open" {
		t.Fatalf("expected issue state open after reset, got %v", state["github_issues"][0]["state"])
	}
}
