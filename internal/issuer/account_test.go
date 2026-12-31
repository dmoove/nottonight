package issuer

import (
	"errors"
	"testing"
	"time"

	"github.com/dmoove/nottonight/internal/issuer/internal/awssts"
)

// wrongIdentities are answers after which nothing may be issued.
var wrongIdentities = map[string]func(aws *fakeAWS){
	"other account": func(aws *fakeAWS) { aws.account = foreignAccount },
	"no account":    func(aws *fakeAWS) { aws.account = "" },
	"no ARN":        func(aws *fakeAWS) { aws.arn = "" },
	"other partition": func(aws *fakeAWS) {
		aws.arn = "arn:aws-cn:sts::" + account + ":assumed-role/agent/operator"
	},
	"call fails": func(aws *fakeAWS) {
		aws.identityError = &awssts.Error{Operation: "GetCallerIdentity", Code: "ExpiredToken"}
	},
}

func TestWrongAccountAtStart(t *testing.T) {
	for name, attack := range wrongIdentities {
		t.Run(name, func(t *testing.T) {
			aws := newFakeAWS()
			attack(aws)
			if issuer, err := newIssuer(t.Context(), aws, account); err == nil || issuer != nil {
				t.Error("the issuer starts")
			}
		})
	}
}

func TestSessionThatCannotBeReadAtStart(t *testing.T) {
	aws := newFakeAWS()
	aws.sessionError = errors.New("no session")
	if issuer, err := newIssuer(t.Context(), aws, account); err == nil || issuer != nil {
		t.Error("the issuer starts")
	}
}

func TestInvalidCustomerAccountAtStart(t *testing.T) {
	for _, invalid := range []string{"", "*", "11112222333", account + "\n"} {
		aws := newFakeAWS()
		aws.account = invalid // AWS and the setting agree, but it is no account ID.
		if issuer, err := newIssuer(t.Context(), aws, invalid); err == nil || issuer != nil {
			t.Errorf("the issuer starts with account %q", invalid)
		}
	}
}

func TestAccountSwitchAfterStart(t *testing.T) {
	for name, attack := range wrongIdentities {
		t.Run(name, func(t *testing.T) {
			playBothWays(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer, issue way) {
				attack(aws)
				credentials, err := issue(t, t.Context(), issuer)
				assertRefused(t, credentials, err, CauseAccount)
				assertOrders(t, aws, 0)
			})
		})
	}
}

// TestApprovalForTheWrongAccount: session and approval agree with each other.
// Only the account that the broker was started for tells that both are wrong.
func TestApprovalForTheWrongAccount(t *testing.T) {
	play(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer) {
		aws.account = foreignAccount
		credentials, err := issuer.Elevate(t.Context(), approve(t, foreignAccount, time.Minute), sandbox)
		assertRefused(t, credentials, err, CauseAccount)
		assertOrders(t, aws, 0)
	})
}

func TestCheckedSessionIsTheUsedSession(t *testing.T) {
	playBothWays(t, func(t *testing.T, aws *fakeAWS, issuer *Issuer, issue way) {
		before := aws.sessionsRead
		aws.afterIdentity = func() { aws.change(func() { aws.account = foreignAccount }) }
		if _, err := issue(t, t.Context(), issuer); err != nil {
			t.Fatal(err)
		}
		assertOrders(t, aws, 1)
		if used := aws.placedOrders()[0].account; used != account {
			t.Errorf("the credentials come from a session of account %s that was not checked", used)
		}
		if read := aws.sessionsRead - before; read != 1 {
			t.Errorf("the session was read %d times, so different ones can be mixed", read)
		}
	})
}
