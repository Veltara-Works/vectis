package orchestrator

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOrchestratorErrorMessage(t *testing.T) {
	cases := map[string]string{
		`{"error":{"code":"RELEASE_CHANNEL_UNAVAILABLE","message":"release channel unavailable: timeout"}}`: "release channel unavailable: timeout",
		`{"error":"plan expired"}`:       "plan expired",
		`{"error":{"code":"ONLY_CODE"}}`: "ONLY_CODE",
		`not json`:                       "",
		`{"other":1}`:                    "",
	}
	for body, want := range cases {
		if got := orchestratorErrorMessage([]byte(body)); got != want {
			t.Errorf("orchestratorErrorMessage(%s) = %q, want %q", body, got, want)
		}
	}
}

// A rollback that can't start is an APIError with the reason; one that runs is
// followed through the job ID and the end time in the status.
func TestClientRollback(t *testing.T) {
	answers := []struct {
		status int
		body   string
	}{
		{http.StatusConflict, `{"error":{"code":"NO_SNAPSHOT","message":"there is no update to roll back"}}`},
		{http.StatusAccepted, `{"state":"rolling_back","data":{"job_id":"j1"}}`},
		{http.StatusOK, `{"state":"rolling_back","data":{"last_operation":{"job_id":"j1","type":"rollback"}}}`},
		{http.StatusOK, `{"state":"failed","data":{"last_operation":{"job_id":"j1","type":"rollback","ended_at":"2026-12-28T10:32:24Z","error":"disk full"}}}`},
	}
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(answers[n].status)
		_, _ = io.WriteString(w, answers[n].body)
		n++
	}))
	defer srv.Close()
	c, ctx := NewClient(srv.URL, "tok"), context.Background()

	_, err := c.Rollback(ctx)
	var refused *APIError
	if !errors.As(err, &refused) || refused.Status != http.StatusConflict || refused.Message != "there is no update to roll back" {
		t.Errorf("refused rollback: %v", err)
	}
	if res, err := c.Rollback(ctx); err != nil || res.JobID != "j1" || res.Status != "running" {
		t.Errorf("rollback: %+v, %v", res, err)
	}
	if st, err := c.Status(ctx); err != nil || st.JobID != "j1" || st.EndedAt != nil {
		t.Errorf("status while it runs: %+v, %v", st, err)
	}
	if st, err := c.Status(ctx); err != nil || st.EndedAt == nil || st.Error != "disk full" || st.State != "failed" {
		t.Errorf("status at the end: %+v, %v", st, err)
	}
}
