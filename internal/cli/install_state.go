package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Veltara-Works/vectis/internal/config"
	"github.com/Veltara-Works/vectis/internal/engine"
	"github.com/Veltara-Works/vectis/internal/orchestrator"
)

// otherVersionProblem says why `vectis install` can't go on where Vectis already runs
// in another version, or "". Only an update takes a snapshot first and can be undone.
// installed tells whether the server in the live compose has ever been started: what an
// installation that failed left behind may be replaced.
func otherVersionProblem(live []byte, cli string, installed bool) string {
	running := engine.ComposeImageTag(live)
	if !installed || running == "" || running == cli {
		return ""
	}
	how := "To update it:\n\n    sudo vectis update plan\n    sudo vectis update apply\n\n" +
		"  If its installation never finished, do the same. Two minutes later, when the\n" +
		"  update has replaced its own service too, run: sudo vectis install"
	if order, err := orchestrator.CompareReleaseTags(cli, running); err == nil && order < 0 {
		how = "This program is older than the server. To get the latest one: sudo vectis update self"
	}
	return fmt.Sprintf("Vectis %s is already installed here, and this program is %s. Nothing was changed.\n\n  %s",
		running, cli, how)
}

// orchestratorEverStarted reports whether the server has run before.
func orchestratorEverStarted() bool {
	started, err := dockerInspect("vectis-orchestrator", "{{.State.StartedAt}}")
	return err == nil && !strings.HasPrefix(started, "0001-")
}

// reserveStarting reserves the orchestrator, and waits for one that runs but doesn't
// answer yet: at its start it may recreate containers, and two programs that do that at
// the same time can lose one. An orchestrator that never answers doesn't stop a repair.
func reserveStarting(timeout, pause time.Duration, waiting func(), reserve func() (*orchReservation, error), running func() bool) (*orchReservation, error) {
	deadline := time.Now().Add(timeout)
	for try := 0; ; try++ {
		res, err := reserve()
		if res != nil || err != nil || !running() || !time.Now().Before(deadline) {
			return res, err
		}
		if try == 0 {
			waiting()
		}
		time.Sleep(pause)
	}
}

// splitFilterFiles separates the files of the spam filter, the only ones that follow
// the domains and their lists, from all others.
func splitFilterFiles(files []engine.GeneratedFile) (filter, rest []engine.GeneratedFile) {
	for _, f := range files {
		if strings.HasPrefix(f.RelPath, "rspamd/") {
			filter = append(filter, f)
		} else {
			rest = append(rest, f)
		}
	}
	return filter, rest
}

// installFilterFiles returns the spam filter's files for the domains in the database. If
// that can't be read, it returns the error and the files that don't exist yet, made
// without domains: Docker needs all of them, and those of a running server stay.
func installFilterFiles(genDir string, cfg *config.VectisConfig, secrets *config.VectisSecrets,
	read func() (domainData, error)) ([]engine.GeneratedFile, error) {
	data, readErr := read()
	all, err := engine.Generate(data.templateData(cfg, secrets))
	if err != nil {
		return nil, err
	}
	filter, _ := splitFilterFiles(all)
	if readErr != nil {
		filter = slices.DeleteFunc(filter, func(f engine.GeneratedFile) bool {
			_, err := os.Lstat(filepath.Join(genDir, f.RelPath))
			return err == nil
		})
	}
	return filter, readErr
}

func readInstalledDomains(secrets *config.VectisSecrets) (domainData, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := openPool(ctx, secrets, "", slog.New(slog.DiscardHandler))
	if err != nil {
		return domainData{}, err
	}
	defer pool.Close()
	return readDomainData(ctx, pool)
}

// modifiedOnly drops new files: nothing has loaded an older version of them.
func modifiedOnly(diffs []engine.FileDiff) []engine.FileDiff {
	return slices.DeleteFunc(slices.Clone(diffs), func(d engine.FileDiff) bool { return d.Status != "modified" })
}

// onlyRunning drops the actions for services that didn't run before: they start with
// the files as they are now.
func onlyRunning(actions []engine.ServiceAction, before []containerState) []engine.ServiceAction {
	return slices.DeleteFunc(actions, func(a engine.ServiceAction) bool {
		return !slices.ContainsFunc(before, func(c containerState) bool { return c.Service == a.Service && c.State == "running" })
	})
}

// containerState is one service in `docker compose ps --format json`.
type containerState struct {
	Service string
	State   string
	Health  string
}

func parseContainerStates(out []byte) ([]containerState, error) {
	var states []containerState
	if out = bytes.TrimSpace(out); bytes.HasPrefix(out, []byte("[")) { // one list: Compose before 2.21
		if err := json.Unmarshal(out, &states); err != nil {
			return nil, fmt.Errorf("read the state of the services: %w", err)
		}
	} else {
		for dec := json.NewDecoder(bytes.NewReader(out)); dec.More(); {
			var c containerState
			if err := dec.Decode(&c); err != nil {
				return nil, fmt.Errorf("read the state of the services: %w", err)
			}
			states = append(states, c)
		}
	}
	if len(states) == 0 {
		return nil, fmt.Errorf("docker lists no services")
	}
	return states, nil
}

// sortStates names the services that are still starting and those that don't work.
func sortStates(states []containerState) (starting, broken []string) {
	for _, c := range states {
		switch health := healthOrNone(c.Health); {
		case isUp(c.State, health):
		case c.State == "running" && health == "starting":
			starting = append(starting, c.Service)
		case c.State == "running":
			broken = append(broken, c.Service+" ("+health+")")
		default:
			broken = append(broken, c.Service+" ("+c.State+")")
		}
	}
	slices.Sort(starting)
	slices.Sort(broken)
	return starting, broken
}

// waitForServices waits until every service works and returns those that don't by then.
// It doesn't wait for ClamAV alone, which loads its signatures for minutes.
func waitForServices(timeout, pause time.Duration, list func() ([]containerState, error)) (starting, broken []string, err error) {
	for deadline := time.Now().Add(timeout); ; time.Sleep(pause) {
		var states []containerState
		if states, err = list(); err == nil {
			starting, broken = sortStates(states)
			if len(broken) == 0 && (len(starting) == 0 || slices.Equal(starting, []string{"clamav"})) {
				return starting, nil, nil
			}
		}
		if !time.Now().Before(deadline) {
			return starting, broken, err
		}
	}
}

// addMissing adds the services of the compose file that have no container: Docker
// doesn't list those at all.
func addMissing(states []containerState, services string) []containerState {
	for _, name := range strings.Fields(services) {
		if !slices.ContainsFunc(states, func(c containerState) bool { return c.Service == name }) {
			states = append(states, containerState{Service: name, State: "missing"})
		}
	}
	return states
}

func composeStates(composePath string) func() ([]containerState, error) {
	return func() ([]containerState, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		compose := func(args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, "docker", append([]string{"compose", "-f", composePath}, args...)...).Output()
		}
		out, err := compose("ps", "-a", "--format", "json")
		var services []byte
		if err == nil {
			services, err = compose("config", "--services")
		}
		if err != nil {
			return nil, fmt.Errorf("read the state of the services: %w", err)
		}
		states, err := parseContainerStates(out)
		if err != nil {
			return nil, err
		}
		return addMissing(states, string(services)), nil
	}
}
