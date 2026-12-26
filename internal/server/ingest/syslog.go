package ingest

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/wire"
)

// maxUnpacking batches are unpacked and stored at a time: with the limits of one
// batch that is what device logs can take of the server's memory.
const maxUnpacking = 4

// syslog takes a batch of the devices' logs (ADR-0030): JSON, packed with gzip, with
// a limit on what travels and another on what comes out of it.
func (s *Server) syslog(w http.ResponseWriter, r *http.Request) {
	b := boxFrom(r)
	if r.Header.Get("Content-Encoding") != "gzip" {
		writeErr(w, http.StatusBadRequest, wire.ErrBadRequest, "content encoding must be gzip")
		return
	}
	packed, err := io.ReadAll(http.MaxBytesReader(w, r.Body, wire.MaxSyslogBody))
	if err != nil {
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			writeErr(w, http.StatusRequestEntityTooLarge, wire.ErrBadRequest, "batch too large")
			return
		}
		writeErr(w, http.StatusRequestTimeout, wire.ErrBadRequest, "batch not read to its end") // the line broke off: the box tries again
		return
	}
	select {
	case s.unpacking <- struct{}{}:
		defer func() { <-s.unpacking }()
	default:
		w.Header().Set("Retry-After", "5")
		writeErr(w, http.StatusTooManyRequests, wire.ErrRateLimited, "slow down")
		return
	}
	var batch wire.SyslogBatch
	if status, msg := unpack(packed, &batch); status != 0 {
		writeErr(w, status, wire.ErrBadRequest, msg)
		return
	}
	resp, err := s.Engine.AbsorbSyslog(r.Context(), b, batch)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, resp)
	case errors.Is(err, core.ErrSyslogOff):
		writeErr(w, http.StatusConflict, wire.ErrSyslogOff, "these logs are not collected")
	case errors.Is(err, core.ErrSyslogBad):
		writeErr(w, http.StatusBadRequest, wire.ErrBadRequest, "not a batch")
	case errors.Is(err, core.ErrSyslogFull):
		w.Header().Set("Retry-After", "300")
		writeErr(w, http.StatusTooManyRequests, wire.ErrRateLimited, "no room for logs at the moment")
	default:
		s.Log.Error("syslog", "box", b.ID, "err", err)
		writeErr(w, http.StatusInternalServerError, wire.ErrInternal, "batch not stored")
	}
}

// unpack reads a packed batch and stops at the limit, whatever the sender says of its
// size: a few kilobytes can hold gigabytes of nothing.
func unpack(packed []byte, into *wire.SyslogBatch) (status int, msg string) {
	z, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return http.StatusBadRequest, "not gzip"
	}
	raw, err := io.ReadAll(io.LimitReader(z, wire.MaxSyslogBatch+1))
	if err != nil {
		return http.StatusBadRequest, "damaged gzip"
	}
	if len(raw) > wire.MaxSyslogBatch {
		return http.StatusRequestEntityTooLarge, "batch too large once unpacked"
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return http.StatusBadRequest, "invalid JSON"
	}
	return 0, ""
}
