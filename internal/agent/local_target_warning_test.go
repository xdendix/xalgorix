package agent

import (
	"bytes"
	"log"
	"strings"
	"testing"

	"github.com/xdendix/xalgorix/v4/internal/config"
)

func TestLocalTargetOptInWarning(t *testing.T) {
	var output bytes.Buffer
	oldWriter, oldFlags, oldPrefix := log.Writer(), log.Flags(), log.Prefix()
	log.SetOutput(&output)
	log.SetFlags(0)
	log.SetPrefix("")
	t.Cleanup(func() {
		log.SetOutput(oldWriter)
		log.SetFlags(oldFlags)
		log.SetPrefix(oldPrefix)
	})

	warnLocalTargetOptIn(&config.Config{AllowLocalTargets: true})
	if !strings.Contains(output.String(), "[WARNING] XALGORIX_ALLOW_LOCAL_TARGETS=true") {
		t.Fatalf("warning output = %q", output.String())
	}
	output.Reset()
	warnLocalTargetOptIn(&config.Config{})
	if output.Len() != 0 {
		t.Fatalf("unexpected warning while local-target opt-in is disabled: %q", output.String())
	}
}
