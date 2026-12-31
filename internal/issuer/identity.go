package issuer

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/dmoove/nottonight/internal/issuer/internal/awssts"
)

// accountPattern matches an AWS account ID. \A and \z anchor the whole text.
var accountPattern = regexp.MustCompile(`\A[0-9]{12}\z`)

// supportedPartition is the start of every ARN in the standard partition of AWS.
const supportedPartition = "arn:aws:"

// checkIdentity rejects a session that AWS did not confirm as one of the
// customer account (FR-10). An answer without an account is a mismatch too.
//
// It also rejects sessions of other partitions, such as aws-cn or aws-us-gov:
// the baseline policy denies the values of API keys by ARN, and these denies
// would match nothing there.
func checkIdentity(identity awssts.Identity, account string) error {
	if identity.Account != account {
		return fmt.Errorf("the session belongs to account %q, not to %q", identity.Account, account)
	}
	if !strings.HasPrefix(identity.ARN, supportedPartition) {
		return errors.New("the session does not belong to the AWS partition \"aws\"")
	}
	return nil
}
