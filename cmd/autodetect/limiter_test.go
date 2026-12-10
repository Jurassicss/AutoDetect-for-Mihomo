package main

import (
	"testing"
	"time"
)

func TestRequestLimiterRefills(t *testing.T) {
	l := &requestLimiter{rate: 2, burst: 2}
	now := time.Now()
	if !l.allow(now) || !l.allow(now) || l.allow(now) {
		t.Fatal("burst limit incorrect")
	}
	if l.allow(now.Add(400*time.Millisecond)) || !l.allow(now.Add(500*time.Millisecond)) {
		t.Fatal("refill limit incorrect")
	}
}
