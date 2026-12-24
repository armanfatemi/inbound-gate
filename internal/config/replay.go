package config

import "time"

// slackTolerance is the age Slack tells receivers to allow.
const slackTolerance = 5 * time.Minute

// checkReplayWindow makes sure that a signed request is remembered for as
// long as its timestamp is accepted. A timestamp may lie the tolerance ahead
// as well as behind, so that is twice the tolerance. Linear sources have
// their own check: they allow less ahead.
func checkReplayWindow(errs *errList, where string, src *Source, dedupe time.Duration) {
	var tolerance time.Duration
	switch sig := src.Signature; {
	case len(src.Secrets) == 0:
		return
	case src.Kind == KindSlack:
		tolerance = slackTolerance
	case sig.Scheme == SchemeStandardWebhooks, sig.Scheme == SchemeStripe, sig.TimestampHeader != "":
		tolerance = sig.Tolerance.D()
	}
	if dedupe < 2*tolerance {
		errs.add("%s: storage.dedupe_window (%s) must be at least twice the signature tolerance (%s), or a request could be replayed after the gate forgot it; the default window is 72h", where, dedupe, tolerance)
	}
}
