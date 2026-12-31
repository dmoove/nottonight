//go:build !unix

package main

// hangingProcess is only needed where a test can send signals.
func hangingProcess() int { return 0 }
