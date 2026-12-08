package main

import "errors"

const (
	exitValid            = 0
	exitUsageOrParse     = 1
	exitChainInvalid     = 2
	exitHostnameMismatch = 3
	exitExpired          = 4
	exitRevoked          = 5
	exitKeyMismatch      = 6
)

// maxInputBytes caps how much of a certificate file is read.
// x.509 material is small; an unbounded read is an easy way to turn
// a diagnostic tool into a memory-exhaustion target.
const maxInputBytes = 4 << 20 // 4 MiB

var (
	errEmptyInput     = errors.New("input is empty")
	errInputTooLarge  = errors.New("input is too large")
	errNoCertificates = errors.New("no CERTIFICATE PEM block or DER certificate found")
)
