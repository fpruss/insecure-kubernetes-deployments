package main

import (
	"math"
	"time"
)

const bytesPerMiB = 1024 * 1024

// mib converts a byte count to MiB, rounded to one decimal place.
func mib(b int64) float64 {
	return math.Round(float64(b)/bytesPerMiB*10) / 10
}

// ageDays returns whole days between t and now, floored at 0 so that clock
// skew on a freshly pushed image can't report a negative age.
func ageDays(t time.Time) int {
	if t.IsZero() {
		return 0
	}
	d := int(time.Since(t).Hours() / 24)
	if d < 0 {
		return 0
	}
	return d
}
