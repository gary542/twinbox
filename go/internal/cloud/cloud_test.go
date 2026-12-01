package cloud

import (
	"strings"
	"testing"
)

func TestCloudAdapterLoginAndShare(t *testing.T) {
	a := NewAdapter(t.TempDir())
	if st := a.Status(); st.Authenticated || st.Mode != "local" {
		t.Fatalf("unexpected initial status: %+v", st)
	}
	if sh := a.Share("run_1", "Test"); !sh.RequiresLogin || sh.OK {
		t.Fatalf("expected requiresLogin before login, got %+v", sh)
	}
	if res, err := a.Login(true, "", "", ""); err != nil || !res.Authenticated {
		t.Fatalf("demo login failed: res=%+v err=%v", res, err)
	}
	sh := a.Share("run_1", "Test")
	if !sh.OK || sh.RequiresLogin || !strings.HasPrefix(sh.ShareURL, "https://") {
		t.Fatalf("expected valid share URL after login, got %+v", sh)
	}
	if len(EnterpriseCatalog()) < 5 {
		t.Fatalf("expected enterprise catalog entries")
	}
}
