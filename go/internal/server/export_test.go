package server

import "fmt"

// ResumeAckTestSnapshot is a read-only view of one live resume buffer.
type ResumeAckTestSnapshot struct {
	Active   bool
	AckedOff int64
	EndOff   int64
}

// SnapshotResumeAckForTest exposes one live resume buffer to external tests.
// Keep this helper in a test file so it is absent from production builds.
func SnapshotResumeAckForTest(s *Server) (ResumeAckTestSnapshot, error) {
	if s == nil {
		return ResumeAckTestSnapshot{}, fmt.Errorf("nil server")
	}
	s.resumeMu.Lock()
	defer s.resumeMu.Unlock()
	if len(s.resumeMap) != 1 {
		return ResumeAckTestSnapshot{}, fmt.Errorf("resume session count = %d, want 1", len(s.resumeMap))
	}
	for _, rb := range s.resumeMap {
		rb.mu.Lock()
		defer rb.mu.Unlock()
		return ResumeAckTestSnapshot{
			Active:   rb.ackState == resumeAckActive,
			AckedOff: rb.ackedOff,
			EndOff:   rb.endOff,
		}, nil
	}
	return ResumeAckTestSnapshot{}, fmt.Errorf("resumable session disappeared")
}
