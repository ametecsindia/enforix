package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// noEcho hides typed passwords; returns the restore function.
func noEcho() func() {
	h := windows.Handle(os.Stdin.Fd())
	var m uint32
	if windows.GetConsoleMode(h, &m) != nil {
		return func() {}
	}
	windows.SetConsoleMode(h, m&^windows.ENABLE_ECHO_INPUT)
	return func() { windows.SetConsoleMode(h, m) }
}
