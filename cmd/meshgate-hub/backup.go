package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"meshgate/pkg/hub"
)

// Keep backup secrets off argv, out of JSON and away from the HTTP API.
// A pipe supplies newline-terminated lines; even -yes requires confirmation.
func backupPhrase(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	original, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err == nil {
		quiet := *original
		quiet.Lflag &^= unix.ECHO | unix.ECHONL
		if err := unix.IoctlSetTermios(fd, unix.TCSETS, &quiet); err != nil {
			return "", err
		}
		fmt.Fprint(os.Stderr, prompt)
	} else if !errors.Is(err, unix.ENOTTY) {
		return "", err
	}
	terminal := err == nil
	line, err := in().ReadSlice('\n')
	if terminal {
		err = errors.Join(err, unix.IoctlSetTermios(fd, unix.TCSETS, original))
		fmt.Fprintln(os.Stderr)
	}
	if err != nil {
		return "", errors.New("could not read backup passphrase: supply a complete line, twice for backup")
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r"), nil
}

func cmdBackup(o *opts, cmd string, args []string) error {
	usage := cmd + " FILE [-dir DIR] [-json]"
	pos, err := parse(flags(o, cmd, usage), args, 1, 1)
	if err != nil {
		return err
	}
	if o.dir == "" || pos[0] == "" {
		return usageErr(usage)
	}
	pass, err := backupPhrase("Backup passphrase (at least 12 characters): ")
	if err != nil {
		return err
	}
	var info hub.BackupInfo
	var message string
	switch cmd {
	case "backup":
		again, err2 := backupPhrase("Repeat backup passphrase: ")
		if err2 != nil {
			return err2
		}
		if pass != again {
			return errors.New("passphrases do not match")
		}
		info, err = hub.CreateBackup(o.dir, pos[0], pass)
		message = "Encrypted hub backup created. Store the passphrase separately and run meshgate-hub backup-verify before moving."
	case "backup-verify":
		info, err = hub.ReadBackup(pos[0], pass, "")
		message = "Backup verified. No changes made."
	case "restore":
		info, err = hub.ReadBackup(pos[0], pass, o.dir)
		message = "Restored without starting the hub. Disable the old hub before starting this one. Sign in again and issue fresh join tokens."
	}
	if err != nil {
		return err
	}
	if o.json {
		return printJSON(info)
	}
	fmt.Printf("%s\nMeshGate %s · %s · %d servers, %d tunnels, %d groups\nPinned certificate SHA-256: %s\n", message, info.Version, info.Created.Format(time.RFC3339), info.Nodes, info.Pairs, info.Groups, info.CertSHA256)
	return nil
}
