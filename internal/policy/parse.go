package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
)

// object holds the members of a JSON object. Unlike encoding/json, it is read
// without accepting duplicate keys or ignoring upper and lower case.
type object map[string]json.RawMessage

// parsePolicy reads the requested policy strictly: only Version and Statement
// are permitted, and the version must be the one this package generates. An
// element that is ignored here could mean something to a reader of the request.
func parsePolicy(raw []byte) ([]Statement, error) {
	policy, err := parseObject(raw, "Version", "Statement")
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	version, err := parseString(policy["Version"])
	if err != nil {
		return nil, fmt.Errorf("Version: %w", err)
	}
	if version != policyVersion {
		return nil, fmt.Errorf("Version must be %q", policyVersion)
	}
	items, err := parseList(policy["Statement"])
	if err != nil {
		return nil, fmt.Errorf("Statement: %w", err)
	}
	statements := make([]Statement, 0, len(items))
	for i, item := range items {
		statement, err := parseStatement(item)
		if err != nil {
			return nil, fmt.Errorf("statement %d: %w", i+1, err)
		}
		statements = append(statements, statement)
	}
	return statements, nil
}

// parseStatement reads one statement. Only Allow is accepted, and elements such
// as NotAction, NotResource or Principal are rejected as unknown, because a
// negation would permit everything that nobody listed.
func parseStatement(raw json.RawMessage) (Statement, error) {
	members, err := parseObject(raw, "Effect", "Action", "Resource", "Condition")
	if err != nil {
		return Statement{}, err
	}
	effect, err := parseString(members["Effect"])
	if err != nil {
		return Statement{}, fmt.Errorf("Effect: %w", err)
	}
	if effect != effectAllow {
		return Statement{}, fmt.Errorf("Effect must be %q", effectAllow)
	}
	actions, err := parseStrings(members["Action"])
	if err != nil {
		return Statement{}, fmt.Errorf("Action: %w", err)
	}
	resources, err := parseStrings(members["Resource"])
	if err != nil {
		return Statement{}, fmt.Errorf("Resource: %w", err)
	}
	statement := Statement{Actions: actions, Resources: resources}
	if rawConditions, exists := members["Condition"]; exists {
		statement.Conditions, err = parseConditions(rawConditions)
		if err != nil {
			return Statement{}, fmt.Errorf("Condition: %w", err)
		}
	}
	return statement, nil
}

// parseConditions returns the conditions in the order in which they appear in
// the generated document.
func parseConditions(raw json.RawMessage) ([]Condition, error) {
	operators, err := parseObject(raw)
	if err != nil {
		return nil, err
	}
	var conditions []Condition
	for _, operator := range slices.Sorted(maps.Keys(operators)) {
		keys, err := parseObject(operators[operator])
		if err != nil {
			return nil, fmt.Errorf("%q: %w", operator, err)
		}
		for _, key := range slices.Sorted(maps.Keys(keys)) {
			values, err := parseStrings(keys[key])
			if err != nil {
				return nil, fmt.Errorf("%q: %w", key, err)
			}
			conditions = append(conditions, Condition{Operator: operator, Key: key, Values: values})
		}
	}
	return conditions, nil
}

// parseObject reads exactly one non-empty JSON object. If names are given, no
// other member is permitted.
//
//nolint:cyclop,gocognit // One strict token loop; splitting it would scatter the checks.
func parseObject(raw []byte, permitted ...string) (object, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	start, err := decoder.Token()
	if err != nil {
		return nil, errors.New("missing or invalid JSON")
	}
	if start != json.Delim('{') {
		return nil, errors.New("must be a JSON object")
	}
	members := object{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, errors.New("invalid JSON")
		}
		name, isString := token.(string)
		if !isString {
			return nil, errors.New("invalid JSON")
		}
		if len(permitted) > 0 && !slices.Contains(permitted, name) {
			return nil, fmt.Errorf("element %q is not supported", name)
		}
		if _, exists := members[name]; exists {
			return nil, fmt.Errorf("element %q appears twice", name)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, errors.New("invalid JSON")
		}
		members[name] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, errors.New("invalid JSON")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected data after the JSON object")
	}
	if len(members) == 0 {
		return nil, errors.New("must not be empty")
	}
	return members, nil
}

// parseList reads a non-empty JSON list. The prefix check keeps null from
// silently becoming an empty list.
func parseList(raw json.RawMessage) ([]json.RawMessage, error) {
	if !bytes.HasPrefix(raw, []byte("[")) {
		return nil, errors.New("must be a list")
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, errors.New("invalid JSON")
	}
	if len(items) == 0 {
		return nil, errors.New("must not be empty")
	}
	return items, nil
}

// parseStrings reads a string or a list of strings, as IAM permits both.
func parseStrings(raw json.RawMessage) ([]string, error) {
	if bytes.HasPrefix(raw, []byte(`"`)) {
		value, err := parseString(raw)
		return []string{value}, err
	}
	items, err := parseList(raw)
	if err != nil {
		return nil, err
	}
	values := make([]string, 0, len(items))
	for _, item := range items {
		value, err := parseString(item)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, nil
}

// parseString reads a JSON string of printable ASCII. Look-alike or invisible
// characters could make the shown policy differ from what a human believes.
func parseString(raw json.RawMessage) (string, error) {
	// Without this check, null would silently become an empty string.
	if !bytes.HasPrefix(raw, []byte(`"`)) {
		return "", errors.New("must be a string")
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", errors.New("invalid JSON")
	}
	if !isPrintableASCII(value) {
		return "", fmt.Errorf("%+q contains characters that are not printable ASCII", value)
	}
	return value, nil
}

// isPrintableASCII reports whether text consists of space to tilde only.
func isPrintableASCII(text string) bool {
	for i := range len(text) {
		if text[i] < ' ' || text[i] > '~' {
			return false
		}
	}
	return true
}
