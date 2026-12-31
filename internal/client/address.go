package client

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
)

// The variables that connect the sandbox with the broker. They are no flags,
// because flags are visible in the list of processes and in the shell history.
const (
	// URLVariable names the variable with the address of the broker.
	URLVariable = "NOTTONIGHT_URL"
	// TokenVariable names the variable with the token of the run.
	TokenVariable = "NOTTONIGHT_TOKEN"
)

// brokerHosts are the names under which the broker answers. It refuses all others
// anyway, so an address with another name could only be a mistake.
var brokerHosts = []string{"host.docker.internal", "localhost", "127.0.0.1"}

// checkAddress accepts only http://<host>:<port> with a host of the list. It
// rejects everything else, also user name, path and query. The text is compared
// piece by piece and not parsed as a URL: a parser accepts many spellings, and
// each of them would need a check of its own.
func checkAddress(address string) error {
	if address == "" {
		return fmt.Errorf("%s is not set", URLVariable)
	}
	faulty := fmt.Errorf("%s must have the form http://host.docker.internal:<port>", URLVariable)
	rest, found := strings.CutPrefix(address, "http://")
	if !found {
		return faulty
	}
	host, port, err := net.SplitHostPort(rest)
	if err != nil || !slices.Contains(brokerHosts, host) {
		return faulty
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return faulty
	}
	return nil
}

// checkToken rejects a missing token and characters that no token contains. A
// line break could otherwise add a header.
func checkToken(token string) error {
	if token == "" {
		return errors.New(TokenVariable + " is not set")
	}
	for _, char := range token {
		if char <= ' ' || char > '~' {
			return errors.New(TokenVariable + " contains a character that no token has")
		}
	}
	return nil
}
