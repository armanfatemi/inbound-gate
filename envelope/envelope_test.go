package envelope

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func compileSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(Schema()))
	if err != nil {
		t.Fatalf("schema is not valid JSON: %v", err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("envelope.schema.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("envelope.schema.json")
	if err != nil {
		t.Fatalf("schema does not compile: %v", err)
	}
	return s
}

func validate(t *testing.T, s *jsonschema.Schema, raw []byte) error {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	return s.Validate(v)
}

func sample() Envelope {
	return Envelope{
		GateVersion: "0.1.0",
		EnvelopeID:  "env_01HZX",
		ReceivedAt:  time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
		Source:      Source{ID: "github-main", Kind: "github", Verified: true, DeliveryID: "d-1"},
		Event: Event{
			Type:       "issues.opened",
			Structural: map[string]any{"repo": "org/app", "number": 42},
		},
		Untrusted: []Field{{
			Name:           "issue.title",
			Author:         Author{ID: "someuser", Trust: TrustExternal},
			Text:           "Please fix",
			OriginalSHA256: strings.Repeat("a", 64),
			Modifications:  []Modification{{Kind: "invisible_chars_removed", Count: 12}},
		}},
		Detectors:     []DetectorResult{},
		Policy:        Decision{Rule: "external-issues", Action: ActionDeliver},
		ContentSHA256: strings.Repeat("b", 64),
	}
}

func TestMarshalledEnvelopeMatchesSchema(t *testing.T) {
	s := compileSchema(t)
	raw, err := json.Marshal(sample())
	if err != nil {
		t.Fatal(err)
	}
	if err := validate(t, s, raw); err != nil {
		t.Fatalf("sample envelope fails schema: %v", err)
	}
}

func TestEmptyEnvelopeListsMarshalAsArrays(t *testing.T) {
	e := sample()
	e.Untrusted = nil
	e.Detectors = nil
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"untrusted":[]`)) || !bytes.Contains(raw, []byte(`"detectors":[]`)) {
		t.Fatalf("nil lists must marshal as []: %s", raw)
	}
	if err := validate(t, compileSchema(t), raw); err != nil {
		t.Fatalf("envelope with empty lists fails schema: %v", err)
	}
}

func TestGoldenExamples(t *testing.T) {
	s := compileSchema(t)
	files, err := filepath.Glob("testdata/valid/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no valid golden files: %v", err)
	}
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		if err := validate(t, s, raw); err != nil {
			t.Errorf("%s should be valid: %v", f, err)
		}
		var e Envelope
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Errorf("%s does not decode into Envelope: %v", f, err)
		}
	}
	bad, _ := filepath.Glob("testdata/invalid/*.json")
	if len(bad) == 0 {
		t.Fatal("no invalid golden files")
	}
	for _, f := range bad {
		raw, _ := os.ReadFile(f)
		if err := validate(t, s, raw); err == nil {
			t.Errorf("%s should be rejected by the schema", f)
		}
	}
}

func TestTrustRank(t *testing.T) {
	order := []Trust{TrustUnknown, TrustExternal, TrustContributor, TrustCollaborator, TrustMember, TrustOwner}
	for i := 1; i < len(order); i++ {
		if order[i].Rank() <= order[i-1].Rank() {
			t.Fatalf("%s should rank above %s", order[i], order[i-1])
		}
	}
	if Trust("bogus").Valid() || Trust("bogus").Rank() != TrustUnknown.Rank() {
		t.Fatal("unknown trust strings must rank as unknown and be invalid")
	}
	if !TrustMember.AtLeast(TrustCollaborator) || TrustExternal.AtLeast(TrustContributor) {
		t.Fatal("AtLeast wrong")
	}
	if Lowest(nil) != TrustUnknown {
		t.Fatal("lowest of nothing must be unknown")
	}
	if Lowest([]Trust{TrustOwner, TrustExternal, TrustMember}) != TrustExternal {
		t.Fatal("Lowest wrong")
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	body := []byte(`{"hello":"world"}`)
	key := []byte("secret-key")
	now := time.Unix(1_800_000_000, 0)
	header := Sign(body, now, key)
	if err := Verify(body, header, now.Add(30*time.Second), DefaultTolerance, key); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
}

func TestVerifyRejects(t *testing.T) {
	body := []byte(`{"a":1}`)
	key := []byte("k1")
	now := time.Unix(1_800_000_000, 0)
	h := Sign(body, now, key)

	cases := map[string]struct {
		body   []byte
		header string
		at     time.Time
		keys   [][]byte
		want   error
	}{
		"tampered body":   {[]byte(`{"a":2}`), h, now, [][]byte{key}, ErrSignatureMismatch},
		"wrong key":       {body, h, now, [][]byte{[]byte("k2")}, ErrSignatureMismatch},
		"too old":         {body, h, now.Add(DefaultTolerance + time.Second), [][]byte{key}, ErrTimestampOutOfRange},
		"from the future": {body, h, now.Add(-DefaultTolerance - time.Second), [][]byte{key}, ErrTimestampOutOfRange},
		"empty header":    {body, "", now, [][]byte{key}, ErrMalformedHeader},
		"no timestamp":    {body, "v1=abcd", now, [][]byte{key}, ErrMalformedHeader},
		"no signature":    {body, "t=1800000000", now, [][]byte{key}, ErrMalformedHeader},
		"bad timestamp":   {body, "t=abc,v1=00", now, [][]byte{key}, ErrMalformedHeader},
		"no keys":         {body, h, now, nil, ErrNoKeys},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			err := Verify(c.body, c.header, c.at, DefaultTolerance, c.keys...)
			if err != c.want {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func TestKeyRotation(t *testing.T) {
	body := []byte("x")
	now := time.Unix(1_800_000_000, 0)
	oldKey, newKey := []byte("old"), []byte("new")
	h := Sign(body, now, newKey, oldKey)
	if err := Verify(body, h, now, DefaultTolerance, oldKey); err != nil {
		t.Fatalf("consumer still on old key must verify during rotation: %v", err)
	}
	if err := Verify(body, h, now, DefaultTolerance, newKey); err != nil {
		t.Fatalf("consumer on new key must verify: %v", err)
	}
}

func TestZeroToleranceDisablesTimestampCheck(t *testing.T) {
	body := []byte("x")
	h := Sign(body, time.Unix(1, 0), []byte("k"))
	if err := Verify(body, h, time.Now(), 0, []byte("k")); err != nil {
		t.Fatalf("tolerance 0 must skip the age check: %v", err)
	}
}

func TestDecode(t *testing.T) {
	raw, _ := json.Marshal(sample())
	e, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if e.Untrusted[0].Author.Trust != TrustExternal {
		t.Fatal("decode lost trust")
	}
	if _, err := Decode([]byte(`{"gate_version":"0.1.0","surprise":1}`)); err == nil {
		t.Fatal("unknown top-level fields must be rejected so consumers notice contract changes")
	}
}
