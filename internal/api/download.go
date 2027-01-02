package api

import (
	"net/http"
	"time"
)

// downloadIdle is how long a download may stand still before it is cut off.
const downloadIdle = 2 * time.Minute

// download is an answer that may take longer than the server's WriteTimeout, which
// covers a whole answer. It may take as long as it likes while it makes progress.
type download struct {
	w       http.ResponseWriter
	rc      *http.ResponseController
	written bool
}

func newDownload(w http.ResponseWriter) *download {
	d := &download{w: w, rc: http.NewResponseController(w)}
	d.extend()
	return d
}

// slowAnswer gives a request that deletes a lot of mail the time for that: after the
// server's WriteTimeout the caller would get no answer, although all is done.
func slowAnswer(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(15 * time.Minute))
}

func (d *download) extend() {
	// Not possible in tests without a real connection, where there is no deadline either.
	_ = d.rc.SetWriteDeadline(time.Now().Add(downloadIdle))
}

func (d *download) Write(b []byte) (int, error) {
	d.extend()
	d.written = true
	return d.w.Write(b)
}
