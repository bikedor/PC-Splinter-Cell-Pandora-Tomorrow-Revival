//go:build windows

package main

import "golang.org/x/sys/windows"

// consoleEchoOff turns typed-character echo off on the console; the returned func turns it back on.
func consoleEchoOff() func() {
	h, err := windows.GetStdHandle(windows.STD_INPUT_HANDLE)
	if err != nil {
		return func() {}
	}
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil {
		return func() {} // not a console (piped input): nothing to hide
	}
	if windows.SetConsoleMode(h, mode&^windows.ENABLE_ECHO_INPUT) != nil {
		return func() {}
	}
	return func() { windows.SetConsoleMode(h, mode) }
}
