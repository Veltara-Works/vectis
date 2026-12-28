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
	if err != nil {
		return domainData{}, err
	}
	entries, err := repository.NewSpamListRepo(pool).ListAll(ctx)
	if err != nil {
		return domainData{}, err
	}
	return domainData{domains: domains, spamLists: engine.SpamListInfosFrom(entries)}, nil
}

// applyDomainChange makes the running server follow a domain that was just added
// or removed: it rewrites the config files that differ from before, among them
// the list of domains Rspamd signs for, and reloads Rspamd (#433). Postfix and
// Dovecot look domains up in the database. The domain is added or removed either
// way, so an error says how to finish.
func applyDomainChange(ctx context.Context, cmd *cobra.Command, pool *pgxpool.Pool, before domainData) error {
	configDir, _ := cmd.Flags().GetString("config-dir")
	finish := func(err error) error {
		return fmt.Errorf("%w. To finish, run: sudo vectis config apply", err)
	}

	// Config apply and updates write these files too.
	unlock, err := lockConfigApply(configDir)
	if err != nil {
		return finish(err)
	}
	defer unlock()
	res, err := reserveOrchestrator(cmd)
	if err != nil {
		return finish(err)
	}
	defer res.release()

	live, err := os.ReadFile(filepath.Join(configDir, composeRelPath))
	if err != nil {
		return finish(fmt.Errorf("read live compose: %w", err))
	}
	if running := engine.ComposeImageTag(live); running != version.Version {
		return fmt.Errorf("this CLI is %s, but the server runs %s. To finish, run: sudo vectis update apply", version.Version, running)
	}
	cfg, secrets, err := config.LoadAll(configDir)
	if err != nil {
		return finish(err)
	}
	after, err := readDomainData(ctx, pool)
	if err != nil {
		return finish(err)
	}
	diffs, err := writeDomainChange(defaultOutputDir, cfg, secrets, before, after)
	if err != nil {
		return finish(err)
	}
	for _, r := range engine.ExecuteActions(engine.DetermineActions(diffs)) {
		if !r.Success {
			return fmt.Errorf("%s did not reload (%s). To finish, run: sudo docker restart vectis-%s",
				r.Service, strings.TrimSpace(r.Error), r.Service)
		}
	}
	return nil
}

// writeDomainChange writes the generated files that differ between before and
// after, and no others: config.yaml may hold edits that wait for a config apply.
func writeDomainChange(outputDir string, cfg *config.VectisConfig, secrets *config.VectisSecrets, before, after domainData) ([]engine.FileDiff, error) {
	render := func(d domainData) ([]engine.GeneratedFile, error) {
		data := engine.NewTemplateData(cfg, secrets, d.domains)
		data.SpamListEntries = d.spamLists
		return engine.Generate(data)
	}
	old, err := render(before)
	if err != nil {
		return nil, err
	}
	files, err := render(after)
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
