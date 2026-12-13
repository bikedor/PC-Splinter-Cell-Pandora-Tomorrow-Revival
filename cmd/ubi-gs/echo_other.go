//go:build !windows

package main

// consoleEchoOff is a no-op off Windows (the server's admin tool is used on the Windows VPS).
func consoleEchoOff() func() { return func() {} }
