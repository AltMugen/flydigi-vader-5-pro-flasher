package mainloader

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"syscall"
	"time"
)

// Windows ERROR_GEN_FAILURE (31) does not say whether the USB status stage
// succeeded. Never resend a data report after failure: the loader may have
// advanced its implicit cursor without the host seeing success.
const winErrorGenFailure syscall.Errno = 31

// An optional diagnostic read is attempted only with time left before the
// existing deadline. HID API itself is synchronous; this is a readiness
// guard, not a guarantee of how long Windows takes to complete the request.
const diagnosticMinRemaining = 5 * time.Second

type stageDiagnosticLoader struct {
	Loader
	ctx          context.Context
	log          io.Writer
	started      time.Time
	acknowledged int
}

func (l *stageDiagnosticLoader) SendFeatureReport(report []byte) error {
	start := time.Now()
	err := l.Loader.SendFeatureReport(report)
	if err == nil {
		if len(report) == loaderReportSize && report[0] == 2 {
			l.acknowledged += int(binary.LittleEndian.Uint16(report[1:3]))
		}
		return nil
	}
	deadline, hasDeadline := l.ctx.Deadline()
	fmt.Fprintf(l.log, "Main Windows SET_REPORT failure: id=%d size=%d acknowledged=%d call=%s elapsed=%s", report[0], len(report), l.acknowledged, time.Since(start), time.Since(l.started))
	if hasDeadline {
		fmt.Fprintf(l.log, " remaining=%s", time.Until(deadline))
	}
	var errno syscall.Errno
	win32 := errors.As(err, &errno)
	if win32 {
		fmt.Fprintf(l.log, " Win32=%d", uintptr(errno))
	}
	fmt.Fprintln(l.log)
	// The loader report 1 GET handler copies the transfer position/status
	// without advancing the pointer (unlike GET_REPORT 2). The same already
	// open handle is used; never enumerate/open another device, send SET or
	// reset. Only attempt it once for generic failure with deadline headroom,
	// not for an invalid/disconnected handle or timeout.
	if len(report) != loaderReportSize || report[0] != 2 || !win32 || errno != winErrorGenFailure || l.ctx.Err() != nil || !hasDeadline || time.Until(deadline) < diagnosticMinRemaining {
		fmt.Fprintln(l.log, "Main diagnostic: cursor probe skipped; no retry or activation.")
		return err
	}
	position := make([]byte, 9)
	position[0] = 1
	n, probeErr := l.Loader.GetFeatureReport(position)
	if probeErr != nil || n != len(position) {
		fmt.Fprintf(l.log, "Main diagnostic GET_REPORT 1 unavailable: size=%d error=%v; no retry or activation.\n", n, probeErr)
	} else {
		// Report ID can be stale on this loader; this is diagnostic evidence
		// only, not a verified write or permission to resume.
		fmt.Fprintf(l.log, "Main diagnostic GET_REPORT 1: report_id=%d offset=0x%05x busy=%d reserved=%x; unverified, no retry or activation.\n", position[0], binary.LittleEndian.Uint32(position[1:5]), position[5], position[6:])
	}
	return err
}
