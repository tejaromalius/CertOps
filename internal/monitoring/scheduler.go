package monitoring

import (
	"context"
	"math/rand"
	"time"
)

// RunLoop executes fn periodically with +/-10% jitter until ctx is canceled.
func RunLoop(ctx context.Context, interval time.Duration, fn func(context.Context)) {
	if interval <= 0 {
		interval = time.Minute
	}
	fn(ctx)
	for {
		jitter := time.Duration(float64(interval) * (0.9 + 0.2*rand.Float64()))
		timer := time.NewTimer(jitter)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			fn(ctx)
		}
	}
}
