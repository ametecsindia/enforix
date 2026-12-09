//go:build !windows

package main

func noEcho() func() { return func() {} } // dev harness only
