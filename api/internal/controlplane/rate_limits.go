package controlplane

import (
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const maxRequestBudgets = 4096

type requestBudget struct {
	refillEvery time.Duration
	burst       float64

	mu      sync.Mutex
	budgets map[string]*telemetryBucket
}

func (a *requestBudget) allow(key string, now time.Time) (bool, time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.budgets == nil {
		a.budgets = make(map[string]*telemetryBucket)
	}
	refill := func(b *telemetryBucket) {
		// Requests may arrive out of order after authentication.
		if elapsed := now.Sub(b.last); elapsed > 0 {
			b.tokens = min(a.burst, b.tokens+float64(elapsed)/float64(a.refillEvery))
			b.last = now
		}
	}
	waitFor := func(tokens float64) time.Duration {
		return time.Duration(math.Ceil(tokens*a.refillEvery.Seconds())) * time.Second
	}
	b := a.budgets[key]
	if b == nil {
		if len(a.budgets) >= maxRequestBudgets {
			// Forget only full buckets so churn cannot reset a spent budget.
			for key, idle := range a.budgets {
				refill(idle)
				if idle.tokens >= a.burst {
					delete(a.budgets, key)
				}
			}
		}
		if len(a.budgets) >= maxRequestBudgets {
			return false, waitFor(1)
		}
		b = &telemetryBucket{tokens: a.burst, last: now}
		a.budgets[key] = b
	}
	refill(b)
	if b.tokens < 1 {
		return false, waitFor(1 - b.tokens)
	}
	b.tokens--
	return true, 0
}

func (s *Server) checkRequestBudget(budget *requestBudget, key string) error {
	if allowed, wait := budget.allow(key, s.currentTime()); !allowed {
		return rateLimitProblem("rate_limited", wait)
	}
	return nil
}

func rateLimitProblem(code string, wait time.Duration) *apiProblem {
	seconds := int(wait / time.Second)
	return &apiProblem{status: http.StatusTooManyRequests, reason: code, retryAfter: seconds,
		message: "Too many requests. Retry after " + strconv.Itoa(seconds) + " seconds."}
}
