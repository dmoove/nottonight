# Design

## Context

Implements FR-05, FR-10 and the action part of FR-12 from `docs/spec.md`. See `docs/architecture.md` for the package rules. The account condition was tested in `spikes/baseline-policy`.

## Goals / Non-Goals

**Goals:** pure logic, small enough to review in one sitting, one type that proves a policy was validated.

**Non-Goals:** understanding what an action does. The package does not know whether an action exists.

## Decisions

### `Validated` cannot be built outside the package
All fields are private and `Validate` is the only constructor. The zero value reports `IsValid() == false`. Later packages take `Validated`, so a raw request cannot reach them by mistake. Getters return copies.

### Own object parser on top of `encoding/json`
`encoding/json` accepts duplicate keys, matches names case-insensitively and turns `null` into an empty string. Objects are therefore read key by key, and every value is checked for its type.

### Validation is idempotent
FR-11 requires a second validation at issuance. The account condition is accepted in a request if it is exactly what the broker would set. So the generated document can go through the same function again, and there is no second code path.

### Blocklist by service, name and prefix
FR-12 says the list is incomplete. Broad rules leave fewer gaps than single entries, so some harmless actions are blocked too:

| Rule | Reason |
|---|---|
| every action starting with `Delete`, `Terminate`, `Purge` | AWS adds delete actions all the time |
| `cloudformation`, `codebuild`, `eks`: only `Describe`, `Get`, `List`, `BatchGet` | almost every write there is an indirect path or cluster access |
| `AddPermission`, `PutResourcePolicy` in every service | opens access |
| `ssm:GetParameter*` | may return a secret; the policy does not show it |

`lambda:InvokeFunction` and `states:StartExecution` stay possible. They run existing code with its own role, which is a normal work step, and the human sees the action.

### `Resource: "*"` stays possible
FR-05 only forbids wildcards in actions, and some actions support no other resource. Pointing this out to the human is up to `approval`.

### One error at a time
The first violation ends the validation. Messages quote agent input with `%q`, which escapes control characters.

## Risks / Trade-offs

- [The blocklist misses a path] → short lifetime, human approval, and the agent role as upper bound. Not solvable here.
- [`ForAllValues:StringEquals` is also true if the key is missing] → it only ever narrows an allow, but less than it seems. `approval` should point this out.
- [Overwriting data, e.g. `s3:PutObject`] → not blocked; it is an ordinary write.
