package cli

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"

	"github.com/Veltara-Works/vectis/internal/config"
	"github.com/Veltara-Works/vectis/internal/engine"
	"github.com/Veltara-Works/vectis/internal/orchestrator"
	"github.com/Veltara-Works/vectis/internal/repository"
	"github.com/Veltara-Works/vectis/internal/version"
)

// domainData is what the generated config files take from the database.
type domainData struct {
	domains   []repository.Domain
	spamLists []engine.SpamListInfo
}

func readDomainData(ctx context.Context, pool *pgxpool.Pool) (domainData, error) {
	domains, err := repository.NewDomainRepo(pool).List(ctx, nil)
	var entries []repository.SpamListJoined
	if err == nil {
		entries, err = repository.NewSpamListRepo(pool).ListAll(ctx)
	}
	if err != nil {
		return domainData{}, fmt.Errorf("failed to read the domains and their spam lists: %w", err)
	}
	return domainData{domains: domains, spamLists: engine.SpamListInfosFrom(entries)}, nil
}

func (d domainData) templateData(cfg *config.VectisConfig, secrets *config.VectisSecrets) *engine.TemplateData {
	data := engine.NewTemplateData(cfg, secrets, d.domains)
	data.SpamListEntries = d.spamLists
	return data
}

// applyDomainChange makes the running server follow a domain that was just added
// or removed: it rewrites the config files that differ from before, among them
// the list of domains Rspamd signs for, and reloads Rspamd (#433). Postfix and
// Dovecot look domains up in the database. The domain is added or removed either
// way, so an error says how to finish.
func applyDomainChange(ctx context.Context, cmd *cobra.Command, pool *pgxpool.Pool, before domainData) error {
	configDir, _ := cmd.Flags().GetString("config-dir")
	finish := func(when string, err error) error {
		live, _ := os.ReadFile(filepath.Join(configDir, composeRelPath))
		return fmt.Errorf("%w. %s, %s", err, when, howToFinish(version.Version, engine.ComposeImageTag(live)))
	}
	const now, later = "To finish", "When that is over"

	// Config apply and updates write these files too.
	unlock, err := lockConfigApply(configDir)
	if err != nil {
		return finish(later, err)
	}
	defer unlock()
	res, err := reserveOrchestrator(cmd)
	if err != nil {
		return finish(later, err)
	}
	defer res.release()

	live, err := os.ReadFile(filepath.Join(configDir, composeRelPath))
	if err != nil {
		return finish(now, fmt.Errorf("read live compose: %w", err))
	}
	if running := engine.ComposeImageTag(live); running != version.Version {
		return finish(now, fmt.Errorf("this command is %s, but the server runs %s", version.Version, running))
	}
	cfg, secrets, err := config.LoadAll(configDir)
	if err != nil {
		return finish(now, err)
	}
	after, err := readDomainData(ctx, pool)
	if err != nil {
		return finish(now, err)
	}
	diffs, err := writeDomainChange(defaultOutputDir, cfg, secrets, before, after)
	if err != nil {
		return finish(now, err)
	}
	for _, r := range engine.ExecuteActions(engine.DetermineActions(diffs)) {
		if !r.Success {
			return fmt.Errorf("%s did not reload (%s). To finish, run: sudo docker restart vectis-%s",
				r.Service, strings.TrimSpace(r.Error), r.Service)
		}
	}
	return nil
}

// howToFinish says how to write the files later: they have to come from the release
// the server runs, which this command isn't always of.
func howToFinish(cli, running string) string {
	order, err := orchestrator.CompareReleaseTags(cli, running)
	switch {
	case cli == running || running == "":
		return "run: sudo vectis config apply"
	case err == nil && order < 0 && !strings.Contains(running, "-rc"):
		// As after an update from the dashboard. It gets the latest stable release.
		return "run: sudo vectis update self && sudo vectis config apply"
	default: // for one, after a rollback; the server's own api can write them. Before v0.1.73 it restarted more than it had to.
		return `click "Reload Config" on the dashboard; mail and web may restart briefly`
	}
}

// writeDomainChange writes the generated files that differ between before and
// after, and no others: config.yaml may hold edits that wait for a config apply.
func writeDomainChange(outputDir string, cfg *config.VectisConfig, secrets *config.VectisSecrets, before, after domainData) ([]engine.FileDiff, error) {
	old, err := engine.Generate(before.templateData(cfg, secrets))
	if err != nil {
		return nil, err
	}
	files, err := engine.Generate(after.templateData(cfg, secrets))
	if err != nil {
		return nil, err
	}

	previous := make(map[string][]byte, len(old))
	for _, f := range old {
		previous[f.RelPath] = f.Content
	}
	var changed []engine.GeneratedFile
	var diffs []engine.FileDiff
	for _, f := range files {
		if !bytes.Equal(previous[f.RelPath], f.Content) {
			changed = append(changed, f)
			diffs = append(diffs, engine.FileDiff{RelPath: f.RelPath, Status: "modified"})
		}
	}
	return diffs, engine.WriteFiles(outputDir, changed)
}
