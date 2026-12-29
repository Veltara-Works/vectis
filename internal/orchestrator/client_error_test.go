package orchestrator

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestOrchestratorError(t *testing.T) {
	cases := map[string][2]string{
		`{"error":{"code":"RELEASE_CHANNEL_UNAVAILABLE","message":"release channel unavailable: timeout"}}`: {"RELEASE_CHANNEL_UNAVAILABLE", "release channel unavailable: timeout"},
		`{"error":"plan expired"}`:       {"", "plan expired"},
		`{"error":{"code":"ONLY_CODE"}}`: {"ONLY_CODE", "ONLY_CODE"},
		`not json`:                       {},
		`{"other":1}`:                    {},
	}
	for body, want := range cases {
		if code, msg := orchestratorError([]byte(body)); code != want[0] || msg != want[1] {
			t.Errorf("orchestratorError(%s) = %q, %q, want %q", body, code, msg, want)
		}
	}
}

// A rollback that can't start is an APIError with the reason; one that runs is
// followed through the job ID and the end time in the status. The request says
// whether the database may go back too.
func TestClientRollback(t *testing.T) {
	answers := []struct {
		status int
		body   string
	}{
		{http.StatusConflict, ``},
		{http.StatusConflict, `{"error":{"code":"DATABASE_RESTORE","message":"the database goes back too"}}`},
		{http.StatusAccepted, `{"state":"rolling_back","data":{"job_id":"j1"}}`},
		{http.StatusOK, `{"state":"rolling_back","data":{"last_operation":{"job_id":"j1","type":"rollback"}}}`},
		{http.StatusOK, `{"state":"failed","data":{"last_operation":{"job_id":"j1","type":"rollback","ended_at":"2026-12-28T10:32:24Z","error":"disk full"}}}`},
	}
	n := 0
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			bodies = append(bodies, string(b))
		}
		w.WriteHeader(answers[n].status)
		_, _ = io.WriteString(w, answers[n].body)
		n++
	}))
	defer srv.Close()
	c, ctx := NewClient(srv.URL, "tok"), context.Background()

	_, err := c.Rollback(ctx, false)
	var refused *APIError
	if !errors.As(err, &refused) || refused.Message != "Conflict" {
		t.Errorf("refused without a reason: %#v", err)
	}
	_, err = c.Rollback(ctx, false)
	if !errors.As(err, &refused) || refused.Status != http.StatusConflict || refused.Code != CodeDatabaseRestore || refused.Message != "the database goes back too" {
		t.Errorf("refused rollback: %#v", err)
	}
	if res, err := c.Rollback(ctx, true); err != nil || res.JobID != "j1" || res.Status != "running" {
		t.Errorf("rollback: %+v, %v", res, err)
	}
	if want := []string{`{"restore_database":false}`, `{"restore_database":false}`, `{"restore_database":true}`}; !slices.Equal(bodies, want) {
		t.Errorf("requests %q, want %q", bodies, want)
	}
	if st, err := c.Status(ctx); err != nil || st.JobID != "j1" || st.EndedAt != nil {
		t.Errorf("status while it runs: %+v, %v", st, err)
	}
	if st, err := c.Status(ctx); err != nil || st.EndedAt == nil || st.Error != "disk full" || st.State != "failed" {
		t.Errorf("status at the end: %+v, %v", st, err)
	}
}
