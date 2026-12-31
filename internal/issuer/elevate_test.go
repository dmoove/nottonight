package issuer

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dmoove/nottonight/internal/approval"
)

func TestElevateIssuesExactlyWhatWasApproved(t *testing.T) {
	play(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer) {
		credentials, err := issuer.Elevate(t.Context(), approve(t, account, time.Minute), sandbox)
		if err != nil {
			t.Fatal(err)
		}
		if credentials.AccessKeyID() != "KEYID" || credentials.SecretAccessKey() != secretKey ||
			credentials.SessionToken() != token || !credentials.Expires().Equal(time.Now().Add(time.Minute)) {
			t.Error("the credentials differ from the answer of STS")
		}
		assertOrders(t, aws, 1)
		order := aws.placedOrders()[0]
		if order.Policy != validated(t, account).Document() {
			t.Errorf("STS received another policy: %s", order.Policy)
		}
		if order.Lifetime != time.Minute {
			t.Errorf("STS received the lifetime %s", order.Lifetime)
		}
	})
}

func TestElevateDescription(t *testing.T) {
	play(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer) {
		approved, shown := approveAndShow(t, account, time.Minute)
		if _, err := issuer.Elevate(t.Context(), approved, sandbox); err != nil {
			t.Fatal(err)
		}
		assertOrders(t, aws, 1)
		description := aws.placedOrders()[0].Description
		requestID, found := strings.CutPrefix(description, "nottonight elevate ")
		if !found || len(requestID) != 26 || !strings.Contains(shown, requestID) {
			t.Errorf("the description %q does not contain the request ID that was shown", description)
		}
		if strings.Contains(description, goal) {
			t.Error("the agent can write into CloudTrail")
		}
	})
}

func TestElevateRejectsApprovals(t *testing.T) {
	for name, attack := range map[string]func(t *testing.T, issuer *Issuer) (Credentials, error){
		"nobody approved": func(t *testing.T, issuer *Issuer) (Credentials, error) {
			return issuer.Elevate(t.Context(), approval.Approval{}, sandbox)
		},
		"other sandbox": func(t *testing.T, issuer *Issuer) (Credentials, error) {
			return issuer.Elevate(t.Context(), approve(t, account, time.Minute), "other")
		},
		"other account": func(t *testing.T, issuer *Issuer) (Credentials, error) {
			return issuer.Elevate(t.Context(), approve(t, foreignAccount, time.Minute), sandbox)
		},
		"expired": func(t *testing.T, issuer *Issuer) (Credentials, error) {
			approved := approve(t, account, time.Minute)
			time.Sleep(31 * time.Second)
			return issuer.Elevate(t.Context(), approved, sandbox)
		},
	} {
		t.Run(name, func(t *testing.T) {
			play(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer) {
				credentials, err := attack(t, issuer)
				assertRefused(t, credentials, err, CauseApproval)
				assertOrders(t, aws, 0)
			})
		})
	}
}

func TestApprovalIssuesOnce(t *testing.T) {
	play(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer) {
		approved := approve(t, account, time.Minute)
		if _, err := issuer.Elevate(t.Context(), approved, sandbox); err != nil {
			t.Fatal(err)
		}
		credentials, err := issuer.Elevate(t.Context(), approved, sandbox)
		assertRefused(t, credentials, err, CauseApproval)
		assertOrders(t, aws, 1)
	})
}

func TestParallelAttemptsIssueOnce(t *testing.T) {
	play(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer) {
		approved := approve(t, account, time.Minute)
		var issued atomic.Int32
		var attempts sync.WaitGroup
		for range 100 {
			attempts.Go(func() {
				if _, err := issuer.Elevate(t.Context(), approved, sandbox); err == nil {
					issued.Add(1)
				}
			})
		}
		attempts.Wait()
		if issued.Load() != 1 {
			t.Errorf("%d attempts got credentials", issued.Load())
		}
		assertOrders(t, aws, 1)
	})
}

// TestEveryFailureConsumesTheApproval: an approval must not survive a failure,
// however early it happens (FR-11).
func TestEveryFailureConsumesTheApproval(t *testing.T) {
	broken := errors.New("broken")
	for name, test := range map[string]struct {
		breaks, repairs func(aws *fakeAWS)
		orders          int
	}{
		"session": {
			func(aws *fakeAWS) { aws.sessionError = broken },
			func(aws *fakeAWS) { aws.sessionError = nil }, 0,
		},
		"identity": {
			func(aws *fakeAWS) { aws.identityError = broken },
			func(aws *fakeAWS) { aws.identityError = nil }, 0,
		},
		"account": {
			func(aws *fakeAWS) { aws.account = foreignAccount },
			func(aws *fakeAWS) { aws.account = account }, 0,
		},
		"lifetime": {
			func(aws *fakeAWS) { aws.remaining = time.Second },
			func(aws *fakeAWS) { aws.remaining = time.Hour }, 0,
		},
		"answer": {
			func(aws *fakeAWS) { aws.answer = failWith(broken) },
			func(aws *fakeAWS) { aws.answer = nil }, 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			play(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer) {
				approved := approve(t, account, time.Minute)
				test.breaks(aws)
				if _, err := issuer.Elevate(t.Context(), approved, sandbox); err == nil {
					t.Fatal("the first attempt did not fail")
				}
				test.repairs(aws)
				credentials, err := issuer.Elevate(t.Context(), approved, sandbox)
				assertRefused(t, credentials, err, CauseApproval)
				assertOrders(t, aws, test.orders)
			})
		})
	}
}
