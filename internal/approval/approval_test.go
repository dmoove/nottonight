package approval

import (
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// approved returns an approval as Ask creates it after a yes.
func approved(t *testing.T) Approval {
	t.Helper()
	return newApproval("REQUESTID", validRequest(t), time.Now())
}

func assertNothingReleased(t *testing.T, approval Approval, sandboxID, accountID string) {
	t.Helper()
	grant, err := approval.Redeem(sandboxID, accountID)
	if err == nil {
		t.Fatal("redeemed")
	}
	if grant.Policy().IsValid() || grant.Lifetime() != 0 {
		t.Fatal("failed attempt still released a grant")
	}
}

func TestRedeemReleasesWhatWasShown(t *testing.T) {
	request := validRequest(t)
	grant, err := newApproval("REQUESTID", request, time.Now()).Redeem(sandbox, account)
	if err != nil {
		t.Fatal(err)
	}
	if grant.RequestID() != "REQUESTID" || grant.SandboxID() != sandbox || grant.Lifetime() != request.Lifetime {
		t.Errorf("grant differs from the request: %+v", grant)
	}
	if grant.Policy().Document() != request.Policy.Document() || grant.Policy().Account() != account {
		t.Error("policy differs from the request")
	}
}

func TestZeroApprovalReleasesNothing(t *testing.T) {
	assertNothingReleased(t, Approval{}, sandbox, account)
	assertNothingReleased(t, Approval{}, "", "")
}

func TestApprovalWorksOnce(t *testing.T) {
	approval := approved(t)
	duplicate := approval
	if _, err := approval.Redeem(sandbox, account); err != nil {
		t.Fatal(err)
	}
	assertNothingReleased(t, approval, sandbox, account)
	assertNothingReleased(t, duplicate, sandbox, account)
}

func TestParallelAttemptsReleaseOnce(t *testing.T) {
	approval := approved(t)
	var released atomic.Int32
	var attempts sync.WaitGroup
	start := make(chan struct{})
	for range 100 {
		duplicate := approval
		attempts.Go(func() {
			<-start
			if _, err := duplicate.Redeem(sandbox, account); err == nil {
				released.Add(1)
			}
		})
	}
	close(start)
	attempts.Wait()
	if released.Load() != 1 {
		t.Errorf("released %d times", released.Load())
	}
}

func TestFailedAttemptConsumesTheApproval(t *testing.T) {
	for name, attack := range map[string]struct{ sandboxID, accountID string }{
		"other sandbox": {"other", account},
		"no sandbox":    {"", account},
		"other account": {sandbox, otherAccount},
		"no account":    {sandbox, ""},
	} {
		t.Run(name, func(t *testing.T) {
			approval := approved(t)
			assertNothingReleased(t, approval, attack.sandboxID, attack.accountID)
			assertNothingReleased(t, approval, sandbox, account)
		})
	}
}

func TestApprovalExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		inTime, late := approved(t), approved(t)
		time.Sleep(30 * time.Second)
		if _, err := inTime.Redeem(sandbox, account); err != nil {
			t.Errorf("rejected in time: %v", err)
		}
		time.Sleep(time.Nanosecond)
		assertNothingReleased(t, late, sandbox, account)
		assertNothingReleased(t, late, sandbox, account)
	})
}

// The times have no monotonic part, like the wall clock after a suspend.
func TestWithinComparesTheWallClock(t *testing.T) {
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for offset, want := range map[time.Duration]bool{
		0:                                true,
		30 * time.Second:                 true,
		30*time.Second + time.Nanosecond: false,
		8 * time.Hour:                    false,
		-time.Nanosecond:                 false,
		-time.Hour:                       false,
	} {
		if got := within(start, start.Add(offset), 30*time.Second); got != want {
			t.Errorf("offset %v: got %v", offset, got)
		}
	}
}

// The two clocks disagree after a suspend and after the clock was set.
func TestEitherClockCanObject(t *testing.T) {
	const limit = 30 * time.Second
	for name, clocks := range map[string]struct {
		monotonic, wall time.Duration
		want            bool
	}{
		"both in time":       {time.Second, time.Second, true},
		"computer suspended": {time.Second, 8 * time.Hour, false},
		"clock set back":     {time.Second, -time.Hour, false},
		"set back, but late": {time.Hour, time.Second, false},
	} {
		if got := bothWithin(clocks.monotonic, clocks.wall, limit); got != clocks.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func TestRevalidateRejectsZeroPolicy(t *testing.T) {
	if _, err := revalidate(Request{}.Policy); err == nil {
		t.Error("accepted a policy that was never validated")
	}
}
