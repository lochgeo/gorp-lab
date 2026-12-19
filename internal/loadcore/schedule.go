package loadcore

import (
	"math"
	"time"
)

// TargetRequests returns the number of requests scheduled for rate (requests
// per second) over duration. Invalid inputs return 0. A positive rate and
// duration that round below one request schedule a single request.
func TargetRequests(rate float64, duration time.Duration) int {
	if rate <= 0 || duration <= 0 || math.IsNaN(rate) || math.IsInf(rate, 0) {
		return 0
	}
	n := int(math.Round(rate * duration.Seconds()))
	if n < 1 {
		n = 1
	}
	return n
}

// ScheduledOffset returns the dispatch offset for zero-based request index at
// the requested rate. Request 0 is dispatched immediately.
func ScheduledOffset(index int, rate float64) time.Duration {
	if index <= 0 || rate <= 0 || math.IsNaN(rate) || math.IsInf(rate, 0) {
		return 0
	}
	return time.Duration(float64(index) * float64(time.Second) / rate)
}
