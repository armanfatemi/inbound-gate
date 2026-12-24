package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Signature schemes for generic sources. GitLab sources use two of them.
const (
	SchemeHMAC             = "hmac" // the default: described by the other signature keys
	SchemeStandardWebhooks = "standard-webhooks"
	SchemeStripe           = "stripe"
	SchemeToken            = "token"
)

// TokenOnly reports whether the source accepts a shared token instead of a
// signature over the body.
func (s *Source) TokenOnly() bool {
	return (s.Kind == KindGeneric || s.Kind == KindGitLab) && s.Signature.Scheme == SchemeToken && len(s.Secrets) > 0
}

// Signed reports whether requests carry a signature the gate checks.
func (s *Source) Signed() bool { return len(s.Secrets) > 0 && !s.TokenOnly() }

// Rotating reports whether a previous secret is accepted as well.
func (s *Source) Rotating() bool { return len(s.Secrets) > 1 }

// presets holds what each preset scheme fixes. A key set in the config must
// agree with it, and is filled in from it for display.
var presets = map[string]Signature{
	SchemeStandardWebhooks: {
		Header: "webhook-signature", TimestampHeader: "webhook-timestamp", SignedPayload: "{id}.{timestamp}.{body}",
		Prefix: "v1,", Encoding: "base64", Algorithm: "sha256",
	},
	SchemeStripe: {
		Header: "Stripe-Signature", SignedPayload: "{timestamp}.{body}",
		Prefix: "v1=", Encoding: "hex", Algorithm: "sha256",
	},
}

func (s *Signature) isHMAC() bool { return s.Scheme == "" || s.Scheme == SchemeHMAC }

// resolveScheme checks a preset scheme's settings and secrets and fills in
// the values it fixes.
func resolveScheme(errs *errList, where string, src *Source) {
	sig := &src.Signature
	switch sig.Scheme {
	case SchemeStandardWebhooks, SchemeStripe:
		want := presets[sig.Scheme]
		for _, k := range []struct {
			key       string
			got, want string
			fold      bool
		}{
			{"header", sig.Header, want.Header, true},
			{"prefix", sig.Prefix, want.Prefix, false},
			{"encoding", sig.Encoding, want.Encoding, false},
			{"algorithm", sig.Algorithm, want.Algorithm, false},
			{"timestamp_header", sig.TimestampHeader, want.TimestampHeader, true},
			{"signed_payload", sig.SignedPayload, want.SignedPayload, false},
		} {
			if k.got == "" || k.got == k.want || k.fold && strings.EqualFold(k.got, k.want) {
				continue
			}
			errs.add("%s: signature.%s contradicts scheme %s, which fixes it; remove it, or remove scheme to describe the signature yourself", where, k.key, sig.Scheme)
		}
		if sig.Tolerance < 0 {
			errs.add("%s: signature.tolerance must be positive", where)
		}
		want.Scheme, want.Tolerance = sig.Scheme, sig.Tolerance
		if want.Tolerance == 0 {
			want.Tolerance = Duration(5 * time.Minute)
		}
		*sig = want
	case SchemeToken:
		if sig.Encoding != "" || sig.Algorithm != "" || sig.TimestampHeader != "" || sig.SignedPayload != "" || sig.Tolerance != 0 {
			errs.add("%s: scheme token compares a header with the secret and signs nothing; only signature.header and signature.prefix apply", where)
		}
		// Header values reach the envelope and logs through these keys.
		for _, k := range []struct{ key, header string }{{"delivery_id", src.DeliveryID.Header}, {"event_type", src.EventType.Header}} {
			if k.header != "" && strings.EqualFold(k.header, sig.Header) {
				errs.add("%s: %s must not read signature.header, which carries the secret token", where, k.key)
			}
		}
	default:
		errs.add("%s: unknown signature.scheme %q (hmac, standard-webhooks, stripe or token)", where, sig.Scheme)
		return
	}

	for i, s := range src.Secrets {
		key, err := schemeKey(sig.Scheme, s)
		if err != nil {
			name := "secret"
			if i > 0 {
				name = "previous secret"
			}
			errs.add("%s: %s: %v", where, name, err)
			continue
		}
		src.Secrets[i] = key
	}
}

// schemeKey turns a secret as the provider shows it into the key the scheme
// uses. Errors never quote the secret.
func schemeKey(scheme string, secret []byte) ([]byte, error) {
	s := string(secret)
	switch scheme {
	case SchemeStandardWebhooks:
		if strings.HasPrefix(s, "whpk_") || strings.HasPrefix(s, "whsk_") {
			return nil, errors.New("this is an asymmetric (ed25519) key, which the gate does not support; ask the sender for a whsec_ secret")
		}
		s = strings.TrimRight(strings.TrimPrefix(s, "whsec_"), "=")
		key, err := base64.RawStdEncoding.DecodeString(s)
		if err != nil || len(key) == 0 {
			return nil, errors.New("scheme standard-webhooks needs a base64 secret, usually starting with whsec_; copy it exactly as the sender shows it")
		}
		return key, nil
	case SchemeToken:
		if strings.TrimSpace(s) != s {
			return nil, errors.New("the token starts or ends with white space, which HTTP headers cannot carry")
		}
	}
	return secret, nil
}

// previousSecret resolves the secret being rotated out, if one is set.
func previousSecret(getenv func(string) string, src *Source) ([]byte, error) {
	if src.PreviousSecretEnv == "" && src.PreviousSecretFile == "" {
		return nil, nil
	}
	if src.SecretEnv == "" && src.SecretFile == "" {
		return nil, errors.New("previous_secret_env and previous_secret_file need a current secret_env or secret_file")
	}
	if src.PreviousSecretEnv != "" && src.PreviousSecretFile != "" {
		return nil, errors.New("set previous_secret_env or previous_secret_file, not both")
	}
	key, err := secret(getenv, src.PreviousSecretEnv, src.PreviousSecretFile)
	if err != nil {
		return nil, fmt.Errorf("previous secret: %w", err)
	}
	return key, nil
}
