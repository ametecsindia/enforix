//go:build !windows

package main

import "fmt"

func main() { fmt.Println("enforix-service runs on Windows only; build with GOOS=windows") }
