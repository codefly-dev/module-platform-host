package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/codefly-dev/core/wool"

	"accounts/pkg/business"
)

// The Work Context key ring's rotation, as this host is configured to run it
// (module/KEY_ROTATION.md, "The Work Context key ring"). The ring and its
// rules are business.Service's; this file reads the `key-service` group and
// runs the procedure on a timer.

// workContextKeyRotation is the `key-service` group's statement of the
// rotation.
type workContextKeyRotation struct {
	// period is how long a key signs before the next one is published; zero
	// publishes none on a schedule.
	period time.Duration
	// prepublication and retention are the overlap on either side of a
	// promotion.
	prepublication, retention time.Duration
	// withdrawn are the ids of keys that must no longer be believed.
	withdrawn []string
}

// workContextKeyFollowInterval is how often a process reads which key signs:
// the longest a replica goes on signing with a key another replica promoted
// away from, which the ring still publishes as previous.
const workContextKeyFollowInterval = 5 * time.Second

// workContextKeyRotationInterval is how often a process takes the steps of
// the rotation that are due.
const workContextKeyRotationInterval = time.Minute

// configuredWorkContextKeyRotation reads the rotation from the `key-service`
// group.
func configuredWorkContextKeyRotation() (workContextKeyRotation, error) {
	return parseWorkContextKeyRotation(
		workspaceEnv("key-service", "WORK_CONTEXT_KEY_ROTATION"),
		workspaceEnv("key-service", "WORK_CONTEXT_KEY_PREPUBLICATION"),
		workspaceEnv("key-service", "WORK_CONTEXT_KEY_RETENTION"),
		workspaceEnv("key-service", "WORK_CONTEXT_KEYS_WITHDRAWN"),
	)
}

// parseWorkContextKeyRotation refuses a rotation that would refuse live
// capabilities: a retention shorter than the longest capability lifetime
// retires a key while what it signed is alive, and a period shorter than the
// overlap publishes the next key before the last rotation has finished.
func parseWorkContextKeyRotation(period, prepublication, retention, withdrawn string) (workContextKeyRotation, error) {
	out := workContextKeyRotation{prepublication: business.DefaultWorkContextKeyPrepublication, retention: business.DefaultWorkContextKeyRetention}
	duration := func(key, value string) (time.Duration, error) {
		d, err := time.ParseDuration(strings.TrimSpace(value))
		if err != nil || d < 0 {
			return 0, fmt.Errorf("key-service/%s is %q: want a duration such as 15m or 24h", key, value)
		}
		return d, nil
	}
	var err error
	if strings.TrimSpace(prepublication) != "" {
		if out.prepublication, err = duration("WORK_CONTEXT_KEY_PREPUBLICATION", prepublication); err != nil {
			return workContextKeyRotation{}, err
		}
	}
	if strings.TrimSpace(retention) != "" {
		if out.retention, err = duration("WORK_CONTEXT_KEY_RETENTION", retention); err != nil {
			return workContextKeyRotation{}, err
		}
	}
	if out.retention < business.WorkContextMaxTTL {
		return workContextKeyRotation{}, fmt.Errorf("key-service/WORK_CONTEXT_KEY_RETENTION is %s, shorter than the longest Work Context lifetime (%s): a replaced key would be retired while capabilities it signed are alive", out.retention, business.WorkContextMaxTTL)
	}
	if value := strings.TrimSpace(period); value != "" && !strings.EqualFold(value, "never") {
		if out.period, err = duration("WORK_CONTEXT_KEY_ROTATION", period); err != nil {
			return workContextKeyRotation{}, fmt.Errorf("%w, or never", err)
		}
		if overlap := out.prepublication + out.retention; out.period <= overlap {
			return workContextKeyRotation{}, fmt.Errorf("key-service/WORK_CONTEXT_KEY_ROTATION is %s, not longer than the overlap of one rotation (%s published before signing, %s kept after): the next rotation would begin before the last one finished", out.period, out.prepublication, out.retention)
		}
	}
	for _, id := range strings.Split(withdrawn, ",") {
		if id = strings.TrimSpace(id); id != "" {
			out.withdrawn = append(out.withdrawn, id)
		}
	}
	return out, nil
}

// workContextKeyringSteps is the part of business.Service the timer drives.
type workContextKeyringSteps interface {
	WorkContextKeyringRotates() bool
	FollowWorkContextKeyring(ctx context.Context) error
	RotateWorkContextKeys(ctx context.Context, period time.Duration, distrusted []string) ([]business.WorkContextKeyEvent, error)
}

// keepWorkContextKeyring runs the rotation until ctx ends: every follow
// interval this process reads which key signs, and every rotation interval
// it takes the steps that are due. Every replica runs it; the store
// serializes the steps, so the replicas take one between them. The ring
// opens when the servers are built, after this starts, so a tick before that
// does nothing.
func keepWorkContextKeyring(ctx context.Context, ring workContextKeyringSteps, rotation workContextKeyRotation) {
	log := wool.Get(ctx).In("keepWorkContextKeyring")
	follow := time.NewTicker(workContextKeyFollowInterval)
	rotate := time.NewTicker(workContextKeyRotationInterval)
	defer follow.Stop()
	defer rotate.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-follow.C:
			if err := ring.FollowWorkContextKeyring(ctx); err != nil {
				log.Warn("this process could not read which Work Context key signs; it signs with the key it followed last", wool.ErrField(err))
			}
		case <-rotate.C:
			if !ring.WorkContextKeyringRotates() {
				continue
			}
			if _, err := ring.RotateWorkContextKeys(ctx, rotation.period, rotation.withdrawn); err != nil {
				log.Error("a step of the Work Context key rotation was not taken; the next tick takes it", wool.ErrField(err))
			}
		}
	}
}
