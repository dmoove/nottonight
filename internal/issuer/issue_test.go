package issuer

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dmoove/nottonight/internal/issuer/internal/awssts"
)

func failWith(err error) func(context.Context, awssts.Order) (awssts.Issued, error) {
	return func(context.Context, awssts.Order) (awssts.Issued, error) { return awssts.Issued{}, err }
}

func TestBaselineTakesNoInput(t *testing.T) {
	play(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer) {
		credentials, err := issuer.Baseline(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if credentials.SessionToken() != token {
			t.Error("the credentials differ from the answer of STS")
		}
		assertOrders(t, aws, 1)
		want, err := baselineDocument(account)
		if err != nil {
			t.Fatal(err)
		}
		order := aws.placedOrders()[0]
		if order.Policy != want || order.Lifetime != 240*time.Second || order.Description != "nottonight baseline" {
			t.Errorf("unexpected request: %+v", order)
		}
	})
}

func TestSessionExpiresTooSoon(t *testing.T) {
	playBothWays(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer, issue way) {
		aws.remaining = baselineLifetime - time.Second
		credentials, err := issue(t, t.Context(), issuer)
		assertRefused(t, credentials, err, CauseLifetime)
		assertOrders(t, aws, 0)
	})
}

func TestSessionLastsJustLongEnough(t *testing.T) {
	playBothWays(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer, issue way) {
		aws.remaining = baselineLifetime
		if _, err := issue(t, t.Context(), issuer); err != nil {
			t.Fatal(err)
		}
		assertOrders(t, aws, 1)
		if got := aws.placedOrders()[0].Lifetime; got != baselineLifetime {
			t.Errorf("the lifetime was changed to %s", got)
		}
	})
}

func TestEndOfSessionIsUnknown(t *testing.T) {
	playBothWays(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer, issue way) {
		aws.endUnknown = true
		credentials, err := issue(t, t.Context(), issuer)
		assertRefused(t, credentials, err, CauseLifetime)
		assertOrders(t, aws, 0)
	})
}

func TestSTSRejectsTheRequest(t *testing.T) {
	for name, test := range map[string]struct {
		err    error
		cause  Cause
		detail string
	}{
		"session too short": {&awssts.Error{Operation: "GetScopedCredentials", Code: "InsufficientSessionLifetime"}, CauseLifetime, "InsufficientSessionLifetime"},
		"denied":            {&awssts.Error{Operation: "GetScopedCredentials", Code: "AccessDenied"}, CauseSTS, "AccessDenied"},
		"unknown error":     {errors.New("message with arn:aws:iam::111122223333:role/secret"), CauseSTS, ""},
	} {
		t.Run(name, func(t *testing.T) {
			playBothWays(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer, issue way) {
				aws.answer = failWith(test.err)
				credentials, err := issue(t, t.Context(), issuer)
				assertRefused(t, credentials, err, test.cause)
				var refused *Refused
				if !errors.As(err, &refused) || !strings.Contains(refused.Detail, test.detail) || strings.Contains(refused.Detail, "arn:") {
					t.Errorf("unexpected refusal %#v", refused)
				}
				assertOrders(t, aws, 1) // not repeated, not with a shorter lifetime
			})
		})
	}
}

func TestIncompleteAnswer(t *testing.T) {
	for name, remove := range map[string]func(*awssts.Issued){
		"access key ID": func(issued *awssts.Issued) { issued.AccessKeyID = "" },
		"secret key":    func(issued *awssts.Issued) { issued.SecretAccessKey = "" },
		"session token": func(issued *awssts.Issued) { issued.SessionToken = "" },
		"expiry":        func(issued *awssts.Issued) { issued.Expires = time.Time{} },
	} {
		t.Run(name, func(t *testing.T) {
			playBothWays(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer, issue way) {
				aws.answer = func(_ context.Context, order awssts.Order) (awssts.Issued, error) {
					issued := completeAnswer(order)
					remove(&issued)
					return issued, nil
				}
				credentials, err := issue(t, t.Context(), issuer)
				assertRefused(t, credentials, err, CauseResponse)
			})
		})
	}
}

// hangingCalls are the calls to AWS that may get no answer.
var hangingCalls = map[string]func(aws *fakeAWS){
	"session":  func(aws *fakeAWS) { aws.sessionHangs = true },
	"identity": func(aws *fakeAWS) { aws.identityHangs = true },
	"credentials": func(aws *fakeAWS) {
		aws.answer = func(ctx context.Context, _ awssts.Order) (awssts.Issued, error) {
			<-ctx.Done()
			return awssts.Issued{}, ctx.Err()
		}
	},
}

func assertWaited(t *testing.T, start time.Time) {
	t.Helper()
	if waited := time.Since(start); waited != 20*time.Second {
		t.Errorf("waited %s", waited)
	}
}

func TestAWSHangs(t *testing.T) {
	for name, hang := range hangingCalls {
		t.Run(name, func(t *testing.T) {
			playBothWays(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer, issue way) {
				hang(aws)
				start := time.Now()
				credentials, err := issue(t, t.Context(), issuer)
				assertRefused(t, credentials, err, CauseTimeout)
				assertWaited(t, start)
			})
		})
	}
}

func TestAWSHangsAtStart(t *testing.T) {
	for _, name := range []string{"session", "identity"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				aws := newFakeAWS()
				hangingCalls[name](aws)
				// Ends the test if the issuer has no limit of its own.
				ctx, end := context.WithTimeout(t.Context(), time.Hour)
				defer end()
				start := time.Now()
				if issuer, err := newIssuer(ctx, aws, account); err == nil || issuer != nil {
					t.Error("the issuer starts")
				}
				assertWaited(t, start)
			})
		})
	}
}

// TestLateAnswer: the answer is complete, but nobody waits for it any more.
func TestLateAnswer(t *testing.T) {
	playBothWays(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer, issue way) {
		aws.answer = func(_ context.Context, order awssts.Order) (awssts.Issued, error) {
			time.Sleep(21 * time.Second)
			return completeAnswer(order), nil
		}
		credentials, err := issue(t, t.Context(), issuer)
		assertRefused(t, credentials, err, CauseTimeout)
	})
}

func TestClientGivesUp(t *testing.T) {
	playBothWays(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer, issue way) {
		ctx, giveUp := context.WithCancel(t.Context())
		aws.answer = func(ctx context.Context, _ awssts.Order) (awssts.Issued, error) {
			giveUp()
			return awssts.Issued{}, ctx.Err()
		}
		credentials, err := issue(t, ctx, issuer)
		assertRefused(t, credentials, err, CauseCancelled)
	})
}

// TestClientGaveUpBefore: nobody waits for the credentials, so none may be
// requested.
func TestClientGaveUpBefore(t *testing.T) {
	playBothWays(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer, issue way) {
		ctx, giveUp := context.WithCancel(t.Context())
		giveUp()
		credentials, err := issue(t, ctx, issuer)
		assertRefused(t, credentials, err, CauseCancelled)
		assertOrders(t, aws, 0)
	})
}

// TestDangerousLifetimes: approvals cannot contain these values. This is the
// last barrier, because without a duration STS returns credentials that live as
// long as the session.
func TestDangerousLifetimes(t *testing.T) {
	play(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer) {
		aws.remaining = 24 * time.Hour
		source, err := aws.Session(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, lifetime := range []time.Duration{0, -time.Second, 999 * time.Millisecond, 1500 * time.Millisecond, 15*time.Minute + time.Second} {
			credentials, err := issue(t.Context(), source, awssts.Order{Policy: "{}", Lifetime: lifetime})
			assertRefused(t, credentials, err, CauseLifetime)
		}
		assertOrders(t, aws, 0)
	})
}
