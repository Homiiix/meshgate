package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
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
	var line []byte
	if err == nil {
		interrupted := make(chan os.Signal, 1)
		signal.Notify(interrupted, os.Interrupt, unix.SIGTERM, unix.SIGHUP, unix.SIGQUIT, unix.SIGTSTP)
		defer signal.Stop(interrupted)
		quiet := *original
		quiet.Lflag &^= unix.ECHO | unix.ECHONL
		if err := unix.IoctlSetTermios(fd, unix.TCSETS, &quiet); err != nil {
			return "", err
		}
		// Either prompt or read can block indefinitely. On interruption discard the
		// partial line and restore echo before the one-shot CLI exits.
		type result struct {
			data []byte
			err  error
		}
		done := make(chan result, 1)
		go func() {
			if _, e := fmt.Fprint(os.Stderr, prompt); e != nil {
				done <- result{err: e}
				return
			}
			b, e := in().ReadSlice('\n')
			done <- result{b, e}
		}()
		select {
		case <-interrupted:
			// Do not drain or write stderr: it may be the blocked descriptor.
			_ = unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH)
			if err := unix.IoctlSetTermios(fd, unix.TCSETS, original); err != nil {
				return "", err
			}
			return "", errQuiet
		case r := <-done:
			line, err = r.data, r.err
		}
		err = errors.Join(err, unix.IoctlSetTermios(fd, unix.TCSETS, original))
		fmt.Fprintln(os.Stderr)
	} else if errors.Is(err, unix.ENOTTY) {
		line, err = in().ReadSlice('\n')
	} else {
		return "", err
	}
	if err != nil {
		return "", errors.New("could not read backup passphrase: supply a complete line, twice for backup")
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r"), nil
}

func cmdBackup(o *opts, cmd string, args []string) error {
	usage := cmd + " FILE [-dir DIR] [-json]"
	if cmd == "restore" {
		o.dir = "" // never inherit the live hub directory
		usage = "restore FILE -dir NEW_DIR [-json]"
	}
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
