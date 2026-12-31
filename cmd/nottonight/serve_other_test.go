//go:build !unix

package main

// hangingProcess is only needed where a test can send signals.
func hangingProcess() int { return 0 }

// inodes returns nothing where descriptors have no comparable identity.
func inodes() []uint64 { return nil }
