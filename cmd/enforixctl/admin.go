package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

var stdin = bufio.NewReader(os.Stdin)

func prompt(label string, echo bool) string {
	fmt.Fprint(os.Stderr, label)
	if !echo {
		defer noEcho()()
		defer fmt.Fprintln(os.Stderr)
	}
	s, _ := stdin.ReadString('\n')
	return strings.TrimRight(s, "\r\n")
}

func newPassword() string {
	for {
		a, b := prompt("New password (10+ characters): ", false), prompt("Repeat new password: ", false)
		if a == b {
			return a
		}
		fmt.Fprintln(os.Stderr, "Passwords do not match.")
	}
}

func printKey(b json.RawMessage) {
	var x map[string]any
	json.Unmarshal(b, &x)
	if k, ok := x["recovery_key"].(string); ok {
		fmt.Printf("\nENFORIX RECOVERY KEY (shown once; print it and store it safely, away from this PC):\n\n    %s\n\n", k)
	}
}

func adminCmd(sub string) {
	switch sub {
	case "status", "":
		show(do("admin.state", nil))
	case "create":
		u := prompt("ENFORIX administrator user name: ", true)
		e := prompt("Recovery e-mail: ", true)
		printKey(do("admin.create", map[string]string{"user": u, "email": e, "password": newPassword()}))
	case "change":
		old := prompt("Current password: ", false)
		u := prompt("New ENFORIX administrator user name: ", true)
		e := prompt("Recovery e-mail: ", true)
		printKey(do("admin.change", map[string]string{"password": old, "user": u, "email": e, "new_password": newPassword()}))
	case "password":
		do("admin.state", nil)
		old := prompt("Current password: ", false)
		show(do("admin.change_password", map[string]string{"password": old, "new_password": newPassword()}))
	case "recovery-key":
		printKey(do("admin.recovery_key", nil))
	case "reset-key":
		k := prompt("Recovery key: ", true)
		printKey(do("admin.reset_with_key", map[string]string{"recovery_key": k, "new_password": newPassword()}))
		fmt.Println("Password reset.")
	case "reset-email":
		show(do("admin.reset_request", nil))
		c := prompt("Code from the e-mail: ", true)
		do("admin.reset_with_code", map[string]string{"code": c, "new_password": newPassword()})
		fmt.Println("Password reset.")
	default:
		fail("unknown admin command: " + sub)
	}
}
