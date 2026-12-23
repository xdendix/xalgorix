package browser

import (
	"strings"
	"sync"
	"time"
)

// ExecSignal is a captured client-side JavaScript execution signal. Today that
// is a JavaScript dialog, console call, or DOM marker observed during
// navigation. These distinguish an executed payload from mere HTTP reflection.
type ExecSignal struct {
	Kind    string    // "dialog:alert" | "dialog:confirm" | "dialog:prompt" | "dialog:beforeunload"
	Message string    // the dialog text (carries the payload's nonce)
	URL     string    // page URL that raised it
	At      time.Time // capture time
	Gen     uint64    // clearExecSignals generation (0 = untagged)
}

const maxExecSignalsPerCtx = 50

var (
	execSignalsMu    sync.Mutex
	execSignals      = map[string][]ExecSignal{}
	execSignalGen    = map[string]uint64{}
	execSignalNonces = map[string]map[string]uint64{}
)

func registerExecSignalNonce(ctxID, nonce string, gen uint64) bool {
	if ctxID == "" || strings.TrimSpace(nonce) == "" {
		return false
	}
	execSignalsMu.Lock()
	defer execSignalsMu.Unlock()
	nonces := execSignalNonces[ctxID]
	if nonces == nil {
		nonces = make(map[string]uint64)
		execSignalNonces[ctxID] = nonces
	}
	key := strings.ToLower(strings.TrimSpace(nonce))
	if _, exists := nonces[key]; exists {
		return false
	}
	nonces[key] = gen
	return true
}

func beginExecSignalVerification(ctxID, nonce string) (uint64, bool) {
	if ctxID == "" || strings.TrimSpace(nonce) == "" {
		return 0, false
	}
	key := strings.ToLower(strings.TrimSpace(nonce))
	execSignalsMu.Lock()
	defer execSignalsMu.Unlock()
	nonces := execSignalNonces[ctxID]
	if nonces != nil {
		if _, exists := nonces[key]; exists {
			return execSignalGen[ctxID], false
		}
	} else {
		nonces = make(map[string]uint64)
		execSignalNonces[ctxID] = nonces
	}
	delete(execSignals, ctxID)
	execSignalGen[ctxID]++
	gen := execSignalGen[ctxID]
	nonces[key] = gen
	return gen, true
}

// execSignalGenForMessage attributes delayed CDP events to the generation whose
// nonce appears in the event, rather than the generation active when the event
// callback eventually runs.
func execSignalGenForMessage(ctxID, message string) uint64 {
	execSignalsMu.Lock()
	defer execSignalsMu.Unlock()
	gen := execSignalGen[ctxID]
	lowerMessage := strings.ToLower(message)
	longest := 0
	for nonce, candidate := range execSignalNonces[ctxID] {
		if hasNonceBoundary(lowerMessage, nonce) &&
			(len(nonce) > longest || (len(nonce) == longest && candidate > gen)) {
			longest = len(nonce)
			gen = candidate
		}
	}
	return gen
}

func hasNonceBoundary(message, nonce string) bool {
	for offset := 0; offset <= len(message)-len(nonce); {
		i := strings.Index(message[offset:], nonce)
		if i < 0 {
			return false
		}
		pos := offset + i
		end := pos + len(nonce)
		if (pos == 0 || isNonceBoundary(message[pos-1])) && (end == len(message) || isNonceBoundary(message[end])) {
			return true
		}
		offset = pos + 1
	}
	return false
}

func recordExecSignal(ctxID string, s ExecSignal) {
	if ctxID == "" {
		return
	}
	execSignalsMu.Lock()
	defer execSignalsMu.Unlock()
	if s.Gen != 0 && s.Gen != execSignalGen[ctxID] {
		return
	}
	sigs := append(execSignals[ctxID], s)
	if len(sigs) > maxExecSignalsPerCtx {
		sigs = sigs[len(sigs)-maxExecSignalsPerCtx:]
	}
	execSignals[ctxID] = sigs
}

// clearExecSignals drops all recorded signals for a context. Callers verifying
// a payload clear first so a stale dialog from an earlier navigation cannot
// produce a false positive.
func clearExecSignals(ctxID string) uint64 {
	execSignalsMu.Lock()
	defer execSignalsMu.Unlock()
	delete(execSignals, ctxID)
	execSignalGen[ctxID]++
	return execSignalGen[ctxID]
}

func cleanupExecSignalContext(ctxID string) {
	if ctxID == "" {
		return
	}
	execSignalsMu.Lock()
	delete(execSignals, ctxID)
	delete(execSignalGen, ctxID)
	delete(execSignalNonces, ctxID)
	execSignalsMu.Unlock()
}

// execSignalsFor returns a copy of the recorded signals for a context.
func execSignalsFor(ctxID string) []ExecSignal {
	execSignalsMu.Lock()
	defer execSignalsMu.Unlock()
	src := execSignals[ctxID]
	if len(src) == 0 {
		return nil
	}
	out := make([]ExecSignal, len(src))
	copy(out, src)
	return out
}

// matchExecNonce returns the first signal whose message contains the nonce
// (case-insensitive substring), which proves that the specific injected
// payload — not some unrelated dialog — executed.
const minExecNonceLen = 4

func isNonceBoundary(b byte) bool {
	return !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_')
}

func matchExecNonce(signals []ExecSignal, nonce string) (ExecSignal, bool) {
	nonce = strings.TrimSpace(nonce)
	if len(nonce) < minExecNonceLen {
		return ExecSignal{}, false
	}
	ln := strings.ToLower(nonce)
	for _, s := range signals {
		lm := strings.ToLower(s.Message)
		for off := 0; off <= len(lm)-len(ln); {
			i := strings.Index(lm[off:], ln)
			if i < 0 {
				break
			}
			pos := off + i
			end := pos + len(ln)
			if (pos == 0 || isNonceBoundary(lm[pos-1])) && (end == len(lm) || isNonceBoundary(lm[end])) {
				return s, true
			}
			off = pos + 1
		}
	}
	return ExecSignal{}, false
}
