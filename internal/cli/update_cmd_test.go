package cli

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Veltara-Works/vectis/internal/orchestrator"
)

// TestVerifyManifestBinaryDigest is the REL-1 regression net: the self-update
// path must bind the downloaded binary to the sha256 named by the SIGNED release
// manifest, so an origin compromise cannot serve an older still-signed binary
// behind the current tag. An absent digest is a benign skip (pre-REL-1 manifest);
// a mismatch or malformed digest is attack-class (errReleaseVerification).
func TestVerifyManifestBinaryDigest(t *testing.T) {
	const good = "8bd19c3a278a2cb0602b362d9fd69566c332e053a6c805119ba0cf684601db90"

	// Absent field → benign skip (fall back to the Ed25519 binary signature).
	if err := verifyManifestBinaryDigest("", good); err != nil {
		t.Errorf("empty manifest digest: want nil (skip), got %v", err)
	}
	// Present + matching → pass.
	if err := verifyManifestBinaryDigest(good, good); err != nil {
		t.Errorf("matching digest: want nil, got %v", err)
	}
	// Present + mismatching → attack-class refusal (downgrade defence).
	mismatch := verifyManifestBinaryDigest(good, strings.Repeat("b", 64))
	if mismatch == nil {
		t.Error("mismatching digest: want error, got nil")
	} else if !errors.Is(mismatch, errReleaseVerification) {
		t.Errorf("mismatching digest: want errReleaseVerification, got %v", mismatch)
	}
	// Present but malformed → attack-class refusal (must not be trusted).
	for _, bad := range []string{"sha256:" + good, strings.Repeat("a", 63), strings.ToUpper(good), "not-a-digest"} {
		err := verifyManifestBinaryDigest(bad, good)
		if err == nil {
			t.Errorf("malformed manifest digest %q: want error, got nil", bad)
		} else if !errors.Is(err, errReleaseVerification) {
			t.Errorf("malformed manifest digest %q: want errReleaseVerification, got %v", bad, err)
		}
	}
}

// TestDownloadFile_Bounded is the REL-4 regression net: downloadFile must cap
// the response body so a hostile origin cannot exhaust host disk. A body within
// the cap is written verbatim; a body exceeding maxBinaryDownload is refused
// (not silently truncated). Uses a tiny handler and asserts the size gate via
// the +1 boundary logic, without materialising 512 MiB.
func TestDownloadFile_Bounded(t *testing.T) {
	// Normal path: small body downloads and matches byte-for-byte.
	payload := []byte("genuine-binary-bytes")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	dir := t.TempDir()
	dest := filepath.Join(dir, "vectis.new")
	if err := downloadFile(srv.Client(), srv.URL, dest); err != nil {
		t.Fatalf("downloadFile (normal): %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("downloaded = %q err=%v, want %q", got, err, payload)
	}

	// Oversize path: a body larger than the cap is rejected, not truncated.
	// Lower the cap for the test so we exercise the boundary without moving
	// 512 MiB.
	orig := maxBinaryDownload
	maxBinaryDownload = 64
	defer func() { maxBinaryDownload = orig }()
	srvBig := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, maxBinaryDownload+16))
	}))
	defer srvBig.Close()
	bigDest := filepath.Join(dir, "big.new")
	if err := downloadFile(srvBig.Client(), srvBig.URL, bigDest); err == nil {
		t.Fatal("downloadFile accepted an oversize body; REL-4 regression")
	}
	// The partial download must not be left behind.
	if _, err := os.Stat(bigDest); !os.IsNotExist(err) {
		t.Fatalf("oversize download left a partial file at %s (stat err=%v)", bigDest, err)
	}
}

// TestInstallBinary_DirectRename verifies the fast path: when the caller owns
// the destination directory, installBinary renames into place without ever
// reaching for sudo. The contents must match the source byte-for-byte.
func TestInstallBinary_DirectRename(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "vectis.new")
	dest := filepath.Join(dir, "vectis")

	want := []byte("fake-binary-payload")
	if err := os.WriteFile(src, want, 0o755); err != nil {
		t.Fatalf("write src: %v", err)
	}

	if err := installBinary(src, dest); err != nil {
		t.Fatalf("installBinary: %v", err)
	}

	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read dest: %v", err)
	}
	if string(got) != string(want) {
		t.Errorf("dest contents = %q, want %q", got, want)
	}

	// A rename consumes the source; it must no longer exist.
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Errorf("src still exists after rename (err=%v)", err)
	}
}

func TestWaitForRollback(t *testing.T) {
	end := time.Now()
	type answer struct {
		st  *orchestrator.StatusResult
		err error
	}
	other := answer{st: &orchestrator.StatusResult{State: "idle", JobID: "update", EndedAt: &end}}
	running := answer{st: &orchestrator.StatusResult{State: "rolling_back", JobID: "j1"}}
	away := answer{err: errors.New("connection refused")}
	for name, tc := range map[string]struct {
		answers    []answer // the last one repeats
		status     string
		result, no string // part of the result's error, part of the function's error
	}{
		"success":                      {answers: []answer{running, away, running, {st: &orchestrator.StatusResult{State: "idle", JobID: "j1", EndedAt: &end}}}, status: "success"},
		"failure":                      {answers: []answer{running, {st: &orchestrator.StatusResult{State: "failed", JobID: "j1", EndedAt: &end, Error: "disk full"}}}, status: "failed", result: "disk full"},
		"starts a little later":        {answers: []answer{other, other, running, {st: &orchestrator.StatusResult{State: "idle", JobID: "j1", EndedAt: &end}}}, status: "success"},
		"never starts":                 {answers: []answer{other}, no: "did not start"},
		"interrupted":                  {answers: []answer{running, away, {st: &orchestrator.StatusResult{State: "failed"}}}, no: "was interrupted"},
		"no end in sight":              {answers: []answer{running}, no: "may still be running"},
		"the orchestrator stays away":  {answers: []answer{away}, no: "may still be running"},
		"a short status without a job": {answers: []answer{{st: &orchestrator.StatusResult{State: "idle"}}}, no: "did not start"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			n := 0
			res, err := waitForRollback(ctx, func(context.Context) (*orchestrator.StatusResult, error) {
				a := tc.answers[min(n, len(tc.answers)-1)]
				n++
				return a.st, a.err
			}, "j1", time.Millisecond, 100*time.Millisecond)
			if tc.no != "" {
				if err == nil || !strings.Contains(err.Error(), tc.no) {
					t.Fatalf("got %+v, %v; want an error with %q", res, err, tc.no)
				}
				return
			}
			if err != nil || res.Status != tc.status || res.Error != tc.result || res.JobID != "j1" {
				t.Errorf("got %+v, %v", res, err)
			}
		})
	}
}

// startApply uses the plan that is there, and makes one if there is none.
func TestStartApply(t *testing.T) {
	for _, tc := range []struct {
		name           string
		force, planned bool
		update         bool // there is something to update
		wantCalls      string
		wantStarted    bool
	}{
		{"with a plan", false, true, true, "apply", true},
		{"without a plan", false, false, true, "apply plan apply", true},
		{"without a plan, nothing to update", false, false, false, "apply plan", false},
		{"force", true, true, true, "plan apply", true},
	} {
		var calls []string
		planned := tc.planned
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls = append(calls, strings.TrimPrefix(r.URL.Path, "/internal/"))
			switch {
			case r.URL.Path == "/internal/plan":
				planned = tc.update
				changes := "[]"
				if tc.update {
					changes = `[{"service":"api","type":"update"}]`
				}
				_, _ = w.Write([]byte(`{"state":"idle","data":{"plan":{"changes":` + changes + `}}}`))
			case !planned:
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"code":"NO_PLAN","message":"No plan available"}}`))
			default:
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"state":"validating","data":{"job_id":"j1"}}`))
			}
		}))
		shown := 0
		result, err := startApply(context.Background(), orchestrator.NewClient(ts.URL, "tok"), tc.force, func(*orchestrator.Plan) { shown++ })
		ts.Close()
		if err != nil || (result != nil) != tc.wantStarted || strings.Join(calls, " ") != tc.wantCalls || shown != strings.Count(tc.wantCalls, "plan") {
			t.Errorf("%s: calls %q, shown %d, result %+v, error %v", tc.name, calls, shown, result, err)
		}
	}
}

func TestBusyReason(t *testing.T) {
	now := time.Now()
	soon, past := now.Add(20*time.Second), now.Add(-time.Second)
	for _, tc := range []struct {
		state string
		until *time.Time
		busy  bool
	}{
		{"idle", nil, false}, {"failed", nil, false}, {"completed", nil, false}, {"completed", &past, false}, {"", nil, false},
		{"completed", &soon, true}, {"planning", nil, true}, {"validating", nil, true}, {"applying", nil, true}, {"rolling_back", nil, true}, {"recreating", nil, true},
	} {
		if got := busyReason(&orchestrator.StatusResult{State: tc.state, SelfUpgradeUntil: tc.until}, now); (got != "") != tc.busy {
			t.Errorf("%s: got %q", tc.state, got)
		}
	}
}
