package main

import (
	"testing"
	"time"
)

func TestMiB(t *testing.T) {
	cases := []struct {
		in   int64
		want float64
	}{
		{in: 0, want: 0},
		{in: 1024 * 1024, want: 1},
		{in: 157286400, want: 150},
		{in: 1613758, want: 1.5},
	}
	for _, c := range cases {
		if got := mib(c.in); got != c.want {
			t.Errorf("mib(%d) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestAgeDays(t *testing.T) {
	if got := ageDays(time.Time{}); got != 0 {
		t.Errorf("ageDays(zero) = %d, want 0", got)
	}
	if got := ageDays(time.Now().Add(-72 * time.Hour)); got != 3 {
		t.Errorf("ageDays(-72h) = %d, want 3", got)
	}
	if got := ageDays(time.Now().Add(time.Hour)); got != 0 {
		t.Errorf("ageDays(future) = %d, want 0", got)
	}
}
