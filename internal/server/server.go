// Package server is the central runtime: the public mTLS ingest, the overlay-only
// console and status API, the state machine and the webhook worker.
package server

import (
	"flag"
	"fmt"
	"os"
)

const usage = `usage: excubra server <command> [flags]

  run                       start the server (default)
  user   add <login> [--role admin|techniker] | passwd | reset | disable | enable <login> | role <login> <role> | list
  key    new [--count N] [--note text] [--expires-days D]
  token  new --name X [--tenants a,b] | list | revoke <id>
  source add --site S --name X --address A | list   (an application that reports itself)
  tenant add <slug> <name> | list
  site   add <tenant_id> <slug> <name> | list
  box    list | assign <box_id> <site_id> | unassign <box_id>
  remote status | enable <site_id> <cidr> | net add <site_id> <cidr> [note] | net remove <site_id> <cidr>
  report <tenant_id> [YYYY-MM]   (the monthly report as Markdown, default last month)
  backup <dir>
  prune  --keep <days>

Every command reads /etc/excubra/server.env or --env-file.
`

// Main dispatches the `excubra server` subcommands.
func Main(args []string) error {
	sub := "run"
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "run":
		fs := flag.NewFlagSet("excubra server run", flag.ContinueOnError)
		envFile := fs.String("env-file", "", "KEY=value file with EXCUBRA_* settings (default /etc/excubra/server.env if present)")
		if err := fs.Parse(args); err != nil {
			return err
		}
		return run(*envFile)
	case "user":
		return userCmd(args)
	case "key":
		return keyCmd(args)
	case "token":
		return tokenCmd(args)
	case "source":
		return sourceCmd(args)
	case "tenant":
		return tenantCmd(args)
	case "site":
		return siteCmd(args)
	case "box":
		return boxCmd(args)
	case "release":
		return releaseCmd(args)
	case "selftest":
		return selftestCmd(args)
	case "update":
		return updateCmd(args)
	case "setting":
		return settingCmd(args)
	case "remote":
		return remoteCmd(args)
	case "ai":
		return aiCmd(args)
	case "report":
		return reportCmd(args)
	case "mcp":
		return mcpCmd(args)
	case "backup":
		return backupCmd(args)
	case "prune":
		return pruneCmd(args)
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	default:
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("server: unknown subcommand %q", sub)
	}
}
