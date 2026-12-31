package issuer

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dmoove/nottonight/internal/approval"
	"github.com/dmoove/nottonight/internal/issuer/internal/awssts"
	"github.com/dmoove/nottonight/internal/policy"
)

const (
	foreignAccount = "999988887777"
	sandbox        = "example-test"
	goal           = "GOAL-OF-THE-AGENT"
	rawPolicy      = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::bucket/*"}]}`
)

// fakeAWS plays AWS and the login of the operator. Tests change its fields to
// attack; the defaults let everything succeed.
type fakeAWS struct {
	mutex sync.Mutex

	account    string
	arn        string
	remaining  time.Duration
	endUnknown bool

	sessionError  error
	identityError error
	// These calls get no answer until the caller stops waiting.
	sessionHangs  bool
	identityHangs bool
	// afterIdentity runs when the account was checked, without the lock.
	afterIdentity func()
	// answer replaces the answer of STS.
	answer func(ctx context.Context, order awssts.Order) (awssts.Issued, error)

	sessionsRead int
	orders       []placedOrder
}

// placedOrder is a request that reached STS, and the account of the session that
// signed it.
type placedOrder struct {
	awssts.Order
	account string
}

func newFakeAWS() *fakeAWS {
	return &fakeAWS{
		account:   account,
		arn:       "arn:aws:sts::" + account + ":assumed-role/agent/operator",
		remaining: 15 * time.Minute,
	}
}

// change applies a change while other calls may be running.
func (f *fakeAWS) change(apply func()) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	apply()
}

func (f *fakeAWS) placedOrders() []placedOrder {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	return append([]placedOrder{}, f.orders...)
}

func (f *fakeAWS) Session(ctx context.Context) (session, error) {
	if f.sessionHangs {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.sessionsRead++
	if f.sessionError != nil {
		return nil, f.sessionError
	}
	return &fakeSession{
		aws:      f,
		identity: awssts.Identity{Account: f.account, ARN: f.arn},
		expires:  time.Now().Add(f.remaining),
		known:    !f.endUnknown,
	}, nil
}

// fakeSession keeps the identity from the moment when it was read, like real
// credentials do.
type fakeSession struct {
	aws      *fakeAWS
	identity awssts.Identity
	expires  time.Time
	known    bool
}

func (s *fakeSession) Expires() (time.Time, bool) { return s.expires, s.known }

func (s *fakeSession) Identity(ctx context.Context) (awssts.Identity, error) {
	if s.aws.identityHangs {
		<-ctx.Done()
		return awssts.Identity{}, ctx.Err()
	}
	s.aws.mutex.Lock()
	err, after := s.aws.identityError, s.aws.afterIdentity
	s.aws.mutex.Unlock()
	if err != nil {
		return awssts.Identity{}, err
	}
	if after != nil {
		after()
	}
	return s.identity, nil
}

func (s *fakeSession) Scope(ctx context.Context, order awssts.Order) (awssts.Issued, error) {
	s.aws.mutex.Lock()
	s.aws.orders = append(s.aws.orders, placedOrder{order, s.identity.Account})
	answer := s.aws.answer
	s.aws.mutex.Unlock()
	if answer != nil {
		return answer(ctx, order)
	}
	return completeAnswer(order), nil
}

func completeAnswer(order awssts.Order) awssts.Issued {
	return awssts.Issued{
		AccessKeyID:     "KEYID",
		SecretAccessKey: secretKey,
		SessionToken:    token,
		Expires:         time.Now().Add(order.Lifetime),
	}
}

// yesTerminal is a terminal with a human who approves everything. An approval
// can only be created by a yes, so the tests have to ask for one as well.
type yesTerminal struct {
	typed *strings.Reader
	shown strings.Builder
}

func (y *yesTerminal) Write(text []byte) (int, error)  { return y.shown.Write(text) }
func (y *yesTerminal) Read(buffer []byte) (int, error) { return y.typed.Read(buffer) }
func (y *yesTerminal) DiscardInput() error             { y.typed = strings.NewReader("y\n"); return nil }

// approve returns a real approval for the account and lifetime.
func approve(t *testing.T, accountID string, lifetime time.Duration) approval.Approval {
	t.Helper()
	approved, _ := approveAndShow(t, accountID, lifetime)
	return approved
}

// approveAndShow also returns what the human saw.
func approveAndShow(t *testing.T, accountID string, lifetime time.Duration) (approval.Approval, string) {
	t.Helper()
	terminal := &yesTerminal{}
	approver := approval.NewApprover(terminal, approval.ConfirmWithY)
	approved, err := approver.Ask(t.Context(), approval.Request{
		SandboxID: sandbox, Customer: "Example GmbH", Environment: "test",
		Policy: validated(t, accountID), Lifetime: lifetime,
		Goal: goal, Reason: "reason", Command: "command",
	})
	if err != nil {
		t.Fatal(err)
	}
	return approved, terminal.shown.String()
}

func validated(t *testing.T, accountID string) policy.Validated {
	t.Helper()
	result, err := policy.Validate([]byte(rawPolicy), accountID)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// play runs a test with simulated time and an issuer that has started.
func play(t *testing.T, test func(t *testing.T, aws *fakeAWS, issuer *Issuer)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		aws := newFakeAWS()
		issuer, err := newIssuer(t.Context(), aws, account)
		if err != nil {
			t.Fatal(err)
		}
		test(t, aws, issuer)
	})
}

// way is one of the two ways to get credentials.
type way func(t *testing.T, ctx context.Context, issuer *Issuer) (Credentials, error)

// bothWays are for attacks that must fail for baseline and elevate alike. The
// lifetime is the same, so that a test can use one remaining lifetime for both.
var bothWays = map[string]way{
	"baseline": func(_ *testing.T, ctx context.Context, issuer *Issuer) (Credentials, error) {
		return issuer.Baseline(ctx)
	},
	"elevate": func(t *testing.T, ctx context.Context, issuer *Issuer) (Credentials, error) {
		return issuer.Elevate(ctx, approve(t, account, baselineLifetime), sandbox)
	},
}

func playBothWays(t *testing.T, test func(t *testing.T, aws *fakeAWS, issuer *Issuer, issue way)) {
	t.Helper()
	for name, issue := range bothWays {
		t.Run(name, func(t *testing.T) {
			play(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer) { test(t, aws, issuer, issue) })
		})
	}
}

func assertRefused(t *testing.T, credentials Credentials, err error, cause Cause) {
	t.Helper()
	var refused *Refused
	if !errors.As(err, &refused) {
		t.Fatalf("not refused: %v", err)
	}
	if refused.Cause != cause {
		t.Errorf("cause is %q (%s), want %q", refused.Cause, refused.Detail, cause)
	}
	if err.Error() != "Not tonight." {
		t.Errorf("the agent learns more than it should: %q", err.Error())
	}
	if credentials.content != nil {
		t.Error("a refusal still handed out credentials")
	}
}

func assertOrders(t *testing.T, aws *fakeAWS, want int) {
	t.Helper()
	if got := len(aws.placedOrders()); got != want {
		t.Fatalf("STS received %d requests for credentials, want %d", got, want)
	}
}
