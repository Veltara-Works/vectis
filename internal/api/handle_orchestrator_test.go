package api

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Veltara-Works/vectis/internal/orchestrator"
)

// The dashboard learns from the code whether it has to ask about the database, and
// from the message why a rollback can't start.
func TestOrchestratorRollback(t *testing.T) {
	for name, tc := range map[string]struct {
		body, sent string
		answer     int
		error      string
		status     int
		want       []string
	}{
		"starts":                     {"", `{"restore_database":false}`, http.StatusAccepted, "", http.StatusOK, []string{`"job_id":"j1"`}},
		"with the database":          {`{"restore_database": true}`, `{"restore_database":true}`, http.StatusAccepted, "", http.StatusOK, []string{`"job_id":"j1"`}},
		"database has to go back":    {`{}`, `{"restore_database":false}`, http.StatusConflict, `"code":"DATABASE_RESTORE","message":"accounts are lost"`, http.StatusConflict, []string{`"DATABASE_RESTORE"`, `"Accounts are lost"`}},
		"nothing to roll back":       {"", `{"restore_database":false}`, http.StatusConflict, `"code":"NO_SNAPSHOT","message":"there is no update"`, http.StatusConflict, []string{`"ROLLBACK_NOT_POSSIBLE"`, `"There is no update"`}},
		"internal trouble":           {"", `{"restore_database":false}`, http.StatusInternalServerError, `"code":"ROLLBACK_FAILED","message":"secret path"`, http.StatusBadGateway, []string{`"ORCHESTRATOR_ERROR"`, `"Failed to rollback update"`}},
		"request that can't be read": {`{"restore_database": "yes"}`, "", 0, "", http.StatusBadRequest, []string{`"INVALID_JSON"`}},
	} {
		t.Run(name, func(t *testing.T) {
			sent := ""
			orch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				sent = string(b)
				w.WriteHeader(tc.answer)
				if tc.error != "" {
					_, _ = io.WriteString(w, `{"error":{`+tc.error+`}}`)
					return
				}
				_, _ = io.WriteString(w, `{"state":"rolling_back","data":{"job_id":"j1"}}`)
			}))
			defer orch.Close()
			s := &Server{orchClient: orchestrator.NewClient(orch.URL, "tok"), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
			rec := httptest.NewRecorder()
			s.handleOrchestratorRollback(rec, httptest.NewRequest(http.MethodPost, "/api/v1/orchestrator/rollback", strings.NewReader(tc.body)))
			if rec.Code != tc.status || sent != tc.sent {
				t.Errorf("status %d, sent %s, want %d, %s", rec.Code, sent, tc.status, tc.sent)
			}
			for _, want := range tc.want {
				if !strings.Contains(rec.Body.String(), want) {
					t.Errorf("answer %s, want %s in it", rec.Body, want)
				}
			}
		})
	}
}

func TestOrchestratorApplyAnswers(t *testing.T) {
	for name, tc := range map[string]struct {
		answer int
		body   string
		status int
		want   string
	}{
		"started":         {http.StatusAccepted, `{"state":"validating","data":{"job_id":"j1"}}`, http.StatusOK, `"job_id":"j1"`},
		"nothing planned": {http.StatusBadRequest, `{"error":{"code":"NO_PLAN","message":"internal hint"}}`, http.StatusConflict, `"NO_PLAN","message":"There is nothing to install`},
		"trouble":         {http.StatusInternalServerError, `{"error":{"code":"X","message":"secret path"}}`, http.StatusBadGateway, `"Failed to apply update"`},
	} {
		t.Run(name, func(t *testing.T) {
			orch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.answer)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer orch.Close()
			s := &Server{orchClient: orchestrator.NewClient(orch.URL, "tok"), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
			rec := httptest.NewRecorder()
			s.handleOrchestratorApply(rec, httptest.NewRequest(http.MethodPost, "/api/v1/orchestrator/apply", nil))
			if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.want) {
				t.Errorf("got %d %s, want %d with %s", rec.Code, rec.Body, tc.status, tc.want)
			}
		})
	}
}
