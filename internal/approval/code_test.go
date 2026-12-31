package approval

import (
	"strings"
	"testing"
	"testing/synctest"
)

// Every code of a run is asked for once. Then nothing can be approved any more.
func TestCodeIsNeverReused(t *testing.T) {
	play(t, ConfirmWithCode, func(t *testing.T, s *scene) {
		shown := ""
		s.terminal.onWrite = func(text string) {
			if match := shownCode.FindStringSubmatch(text); match != nil {
				shown = match[1]
			}
		}
		request := validRequest(t)
		used := map[string]bool{}
		for range 10_000 {
			shown = ""
			result := s.ask(t.Context(), request)
			if used[shown] || shown == "" {
				t.Fatalf("code %q after %d requests was used before", shown, len(used))
			}
			used[shown] = true
			s.terminal.enter("\n")
			s.assertDenied(result, CauseAnswer)
		}

		shown = ""
		result := s.ask(t.Context(), request)
		synctest.Wait()
		if shown != "" {
			t.Errorf("asked again with code %q", shown)
		}
		s.assertDenied(result, CauseCodesExhausted)
		if !strings.HasSuffix(s.terminal.text(), "All codes are used. Restart the broker.\n") {
			t.Error("the terminal does not say what to do")
		}
	})
}
