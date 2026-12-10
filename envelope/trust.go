package envelope

// Trust is how much the operator trusts the author of a piece of text.
// Levels from lowest to highest: unknown, external, contributor,
// collaborator, member, owner.
type Trust string

// Trust levels.
const (
	TrustUnknown      Trust = "unknown"
	TrustExternal     Trust = "external"
	TrustContributor  Trust = "contributor"
	TrustCollaborator Trust = "collaborator"
	TrustMember       Trust = "member"
	TrustOwner        Trust = "owner"
)

var trustRank = map[Trust]int{
	TrustUnknown:      0,
	TrustExternal:     1,
	TrustContributor:  2,
	TrustCollaborator: 3,
	TrustMember:       4,
	TrustOwner:        5,
}

// TrustLevels lists every valid level from lowest to highest.
func TrustLevels() []Trust {
	return []Trust{TrustUnknown, TrustExternal, TrustContributor, TrustCollaborator, TrustMember, TrustOwner}
}

// Valid reports whether t is a defined trust level.
func (t Trust) Valid() bool {
	_, ok := trustRank[t]
	return ok
}

// Rank orders trust levels. Undefined levels rank as unknown.
func (t Trust) Rank() int {
	return trustRank[t]
}

// AtLeast reports whether t is at or above level.
func (t Trust) AtLeast(level Trust) bool {
	return t.Rank() >= level.Rank()
}

// Lowest returns the least trusted level in ts, or unknown if ts is empty.
func Lowest(ts []Trust) Trust {
	if len(ts) == 0 {
		return TrustUnknown
	}
	low := ts[0]
	for _, t := range ts[1:] {
		if t.Rank() < low.Rank() {
			low = t
		}
	}
	if !low.Valid() {
		return TrustUnknown
	}
	return low
}
