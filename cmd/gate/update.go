package gate

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/viper"
	"github.com/urfave/cli/v2"
	"go.minekube.com/gate/pkg/gate"
	gateconfig "go.minekube.com/gate/pkg/gate/config"
	"go.minekube.com/gate/pkg/update"
)

func updateCommand() *cli.Command {
	return &cli.Command{
		Name:  "update",
		Usage: "Check for a newer Gate build and replace this executable",
		Description: `Downloads the build published for this platform and replaces this
executable after verifying its size and sha256.

The build manifest and the optional download proxy come from the "update"
section of the config file. A running Gate keeps the old executable until it
is restarted.`,
		Flags: []cli.Flag{
			&cli.BoolFlag{
				Name:  "check",
				Usage: "Only report whether an update is available",
			},
		},
		Action: func(c *cli.Context) error {
			log, err := newLogger(false, 0)
			if err != nil {
				return cli.Exit(err, 1)
			}

			v, err := initViper(c, c.String("config"))
			if err != nil {
				return cli.Exit(err, 1)
			}
			cfg := gateconfig.DefaultConfig
			if loaded, err := gate.LoadConfig(v); err == nil {
				cfg = *loaded
			} else if !(errors.As(err, &viper.ConfigFileNotFoundError{}) || os.IsNotExist(err)) || c.IsSet("config") {
				return cli.Exit(fmt.Errorf("error reading config file %q: %w", v.ConfigFileUsed(), err), 2)
			}

			updater := update.New(cfg.Update, log, nil)
			if c.Bool("check") {
				res, err := updater.Check(c.Context)
				if err != nil {
					return cli.Exit(err, 1)
				}
				log.Info("update check", "current", res.CurrentCommit, "remote", res.RemoteCommit,
					"version", res.Version, "updateAvailable", res.Available)
				return nil
			}
			res, err := updater.CheckAndApply(c.Context)
			if err != nil {
				return cli.Exit(err, 1)
			}
			if res.Updated {
				log.Info("Gate executable replaced; restart the running Gate to use it",
					"version", res.Version, "commit", res.RemoteCommit)
			} else {
				log.Info("Gate is up to date", "commit", res.CurrentCommit)
			}
			return nil
		},
	}
}
