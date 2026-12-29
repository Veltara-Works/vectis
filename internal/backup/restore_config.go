package backup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/Veltara-Works/vectis/internal/orchestrator"
)

// ErrConfigNotWritten means that everything in the backup is restored and the
// services are running, but with the generated configuration from before.
var ErrConfigNotWritten = errors.New("the server has not written its configuration for the restored data")

const (
	valkeyContainer       = "vectis-valkey"
	orchestratorContainer = "vectis-orchestrator"

	// valkeyReadyTimeout is for Valkey to load its data after the start.
	valkeyReadyTimeout = 30 * time.Second
	// configWriteTimeout is more than the two minutes the orchestrator allows itself.
	configWriteTimeout = 3 * time.Minute
	// composeTimeout includes the download of the images on a new server, or for the
	// backup of another release.
	composeTimeout = 30 * time.Minute
)

// writeServerConfig has the server write its generated configuration from the
// restored database and config.yaml. The files on the server are from before the
// restore: with them, Rspamd doesn't sign mail from the restored domains.
//
// The orchestrator writes these files when it starts under another release than
// the one it noted in Valkey last, and always when there is no note. This removes
// the note and starts it, while the mail services are still stopped. It is the
// restored release that writes, so this works for a backup of an older release too.
func (m *Manager) writeServerConfig(ctx context.Context) error {
	if err := m.compose(ctx, "up", "-d", "valkey"); err != nil {
		return err
	}
	if err := m.forgetNotedRelease(ctx); err != nil {
		return err
	}
	if err := m.compose(ctx, "up", "-d", "orchestrator"); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, configWriteTimeout)
	defer cancel()
	return waitForConfig(ctx, time.Second, m.orchestratorHealthy, func(ctx context.Context) (string, error) {
		return m.valkeyCLI(ctx, "GET", orchestrator.LastSeenVersionKey)
	})
}

// forgetNotedRelease removes the orchestrator's note, as soon as Valkey answers.
func (m *Manager) forgetNotedRelease(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, valkeyReadyTimeout)
	defer cancel()
	for {
		_, err := m.valkeyCLI(ctx, "DEL", orchestrator.LastSeenVersionKey)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("valkey did not answer: %w", err)
		case <-time.After(time.Second):
		}
	}
}

// waitForConfig returns when the orchestrator has written the configuration. It
// notes its release when that went well, and is healthy only once it has tried.
func waitForConfig(ctx context.Context, every time.Duration, healthy func(context.Context) bool, noted func(context.Context) (string, error)) error {
	for {
		tried := healthy(ctx) // before the look at the note, not after it
		release, err := noted(ctx)
		if err == nil && release != "" {
			return nil
		}
		if err == nil && tried {
			return errors.New("the orchestrator could not write it, see: sudo docker logs " + orchestratorContainer)
		}
		select {
		case <-ctx.Done():
			return errors.New("the orchestrator did not write it in time, see: sudo docker logs " + orchestratorContainer)
		case <-time.After(every):
		}
	}
}

func (m *Manager) orchestratorHealthy(ctx context.Context) bool {
	out, err := exec.CommandContext(ctx, "docker", "inspect",
		"--format", "{{if .State.Health}}{{.State.Health.Status}}{{end}}", orchestratorContainer).Output()
	return err == nil && strings.TrimSpace(string(out)) == "healthy"
}

// valkeyCLI runs one command in the Valkey container. The password goes through
// the environment, so that it doesn't show up in a process list.
func (m *Manager) valkeyCLI(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", append([]string{
		"exec", "-e", "REDISCLI_AUTH", valkeyContainer, "valkey-cli", "-e"}, args...)...)
	cmd.Env = append(os.Environ(), "REDISCLI_AUTH="+m.cfg.ValkeyPassword)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("valkey-cli %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

// compose runs docker compose to its end, also after Ctrl-C. If it gets stopped while
// it replaces a container, that container keeps a temporary name for good.
func (m *Manager) compose(ctx context.Context, args ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), composeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", append([]string{"compose", "-f", m.cfg.ComposePath}, args...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // the terminal sends Ctrl-C to the whole process group
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("docker compose %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}
